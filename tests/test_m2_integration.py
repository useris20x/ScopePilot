"""M2 AC-5: role output → parse → classify → failover, against a real DB.

Each scenario launches a real attempt through scheduler.dispatch_pass on
the FakeRunner (state persisted in runner.json), then feeds the output the
backend "emitted" through the coordinator's parse → binding →
classify → next_pool_member path. The only test seam is the text the
runner returns; nothing in outputs.py or accounts.py is stubbed.
"""

import json

import pytest

from scopepilot import accounts, outputs, scheduler
from scopepilot.errors import FenceError
from helpers import (attempt_row, free_account_slots, make_account,
                     make_task, pool)

pytestmark = pytest.mark.integration

GRANT = ("p1", "worker", "fake")
POOL = "w"
CANDIDATE = "c" * 40


def report_for(att, **over):
    """A schema-valid worker_report bound to a real attempt row."""
    doc = {
        "schema_version": 1,
        "project_id": att["project_id"],
        "task_id": att["task_id"],
        "task_revision": f"{att['task_id']}-r{att['task_revision']}",
        "attempt_id": att["attempt_id"],
        "candidate_sha": CANDIDATE,
        "changed_files": [{"path": "src/x.py", "change": "modified"}],
        "ac_map": [{"criterion_id": "AC1", "code": ["src/x.py"],
                    "tests": ["tests/test_x.py"]}],
        "checks": [{"spec": "chk@1", "exit_status": 0, "status": "pass"}],
        "risks": [],
    }
    doc.update(over)
    return doc


def dispatch(env, task_id):
    make_task(env, task_id, selector=pool(POOL))
    out = scheduler.dispatch_pass(env.conn, "p1", {"fake": env.runner},
                                  now=env.clock.now())
    assert out["waiting"] == []
    (attempt_id,) = out["launched"]
    return attempt_row(env, attempt_id)


def finish_with_output(env, att, text):
    """The adapter finished: outcome 'completed', output captured on the
    handle record — the seam where a real backend hands text to the
    coordinator (spec §6.2). Persisted through the runner's own state."""
    handle = att["external_handle"]
    state = env.runner._load()
    state["handles"][handle].update(status="finished", output=text)
    env.runner._save(state)
    assert env.runner.collect(handle)["outcome"] == "completed"


def collect_and_parse(env, att, role="worker"):
    text = env.runner.inspect(att["external_handle"]).get("output")
    return outputs.parse_output(role, text)


def failover(env, failed, tried):
    # tried_accounts is a required keyword arg of next_pool_member —
    # callers must state what was already attempted, or members get
    # revisited
    return accounts.next_pool_member(
        env.conn, pool(POOL), failed, project_id="p1", role="worker",
        backend="fake", now=env.clock.now(), tried_accounts=tried)


def three_member_pool(env):
    for aid in ("acc-a", "acc-b", "acc-c"):
        make_account(env, aid, pools=[POOL], grants=[GRANT])


# AC-5 (valid): a bound report passes parse + expect and reaches the
# submission boundary — no failover is needed.
def test_valid_report_binds_and_submits(env):
    three_member_pool(env)
    att = dispatch(env, "t1")
    finish_with_output(env, att, json.dumps(report_for(att)))

    r = collect_and_parse(env, att)
    assert r.ok and r.schema == "worker_report"
    bound = r.expect(project_id="p1", task_id="t1", task_revision="t1-r1",
                     attempt_id=att["attempt_id"], candidate_sha=CANDIDATE)
    assert bound.ok

    receipt = scheduler.submit_candidate(
        env.conn, attempt_id=att["attempt_id"], candidate_sha=CANDIDATE,
        idempotency_key="k1", now=env.clock.now())
    assert receipt == f"sub-{att['attempt_id']}"
    assert attempt_row(env, att["attempt_id"])["state"] == "submitted"
    assert free_account_slots(env, att["account_id"]) == 1


# AC-5 (empty/invalid): an unusable artifact is incorrect_result, consumes
# budget, and the failover pick is the next pool member — the failed
# account is skipped even after its slot frees and it is eligible again.
@pytest.mark.parametrize("text,expected_error", [
    ("", outputs.EMPTY),
    ("all done, shipping shortly", outputs.NOT_JSON),
    ('{"task_id": "t1",', outputs.NOT_JSON),          # truncated tail
])
def test_unusable_output_classifies_and_fails_over(env, text,
                                                   expected_error):
    three_member_pool(env)
    att = dispatch(env, "t1")
    assert att["account_id"] == "acc-a"
    assert free_account_slots(env, "acc-a") == 0      # attempt is live

    finish_with_output(env, att, text)
    r = collect_and_parse(env, att)
    assert r.error == expected_error

    f = outputs.classify_failure(r, "attempt exited", exit_code=1)
    assert f.error_class == "incorrect_result"
    assert f.counts_against_budget is True

    # failover pick while acc-a still holds its slot: skipped as failed
    assert failover(env, "acc-a", tried=()) == "acc-b"

    # the coordinator stops the failed attempt: fence bumped, slot freed
    scheduler.stop_attempt(env.conn, att["attempt_id"], now=env.clock.now())
    assert free_account_slots(env, "acc-a") == 1
    assert accounts.eligibility(env.conn, "acc-a", project_id="p1",
                                role="worker", backend="fake",
                                now=env.clock.now()) is None
    # acc-a is eligible again but still not revisited — the tried set,
    # not capacity, is what prevents the retry loop
    assert failover(env, "acc-a", tried={"acc-a"}) == "acc-b"
    assert failover(env, "acc-b", tried={"acc-a", "acc-b"}) == "acc-c"
    assert failover(env, "acc-c",
                    tried={"acc-a", "acc-b", "acc-c"}) is None


# AC-5 + AC-2 (malformed tail): the parser judges the FINAL object
# candidate. A valid report followed by a trailing candidate that cannot
# stand — malformed python-dict/brace junk, or strict JSON that fails
# the schema — yields not_json / schema_invalid; the earlier valid
# report never substitutes. It classifies as chargeable bad work and
# the pool fails over.
@pytest.mark.parametrize("tail,expected_error", [
    ("\n{'task_id': 'wrong'}", outputs.NOT_JSON),   # python-dict tail
    ("\n{not_json}", outputs.NOT_JSON),             # unquoted junk tail
    ("\n" + json.dumps({"partial": True}),          # strict JSON, but
     outputs.SCHEMA_INVALID),                       # not a worker report
])
def test_bad_tail_after_valid_report_is_unusable(env, tail,
                                                 expected_error):
    three_member_pool(env)
    att = dispatch(env, "t1")
    finish_with_output(env, att, json.dumps(report_for(att)) + tail)

    r = collect_and_parse(env, att)
    assert r.error == expected_error
    assert r.doc != report_for(att)    # earlier valid doc never returned

    f = outputs.classify_failure(r, "attempt exited", exit_code=1)
    assert f.error_class == "incorrect_result"
    assert f.counts_against_budget is True

    scheduler.stop_attempt(env.conn, att["attempt_id"],
                           now=env.clock.now())
    # full cycle: the tried set, not capacity, exhausts the pool
    assert failover(env, "acc-a", tried=()) == "acc-b"
    assert failover(env, "acc-b", tried={"acc-a", "acc-b"}) == "acc-c"
    assert failover(env, "acc-c",
                    tried={"acc-a", "acc-b", "acc-c"}) is None


# AC-5 (wrong binding): a schema-valid artifact for another subject is
# rejected at binding, classified as bad work even when the log mentions
# quota, and the stale attempt can never submit.
def test_misbound_report_is_rejected_and_fails_over(env):
    three_member_pool(env)
    att = dispatch(env, "t1")
    alien = report_for(att, task_id="t-other",
                       task_revision="t-other-r1")
    finish_with_output(env, att, json.dumps(alien))

    r = collect_and_parse(env, att)
    assert r.ok                                   # valid doc, wrong subject
    misbound = r.expect(task_id="t1", task_revision="t1-r1",
                        attempt_id=att["attempt_id"])
    assert misbound.error == outputs.BINDING_MISMATCH
    assert "task_id" in misbound.detail

    # provider-looking log noise never excuses a misbound artifact
    f = outputs.classify_failure(misbound, "HTTP 429 rate limit")
    assert f.error_class == "incorrect_result"
    assert f.counts_against_budget is True

    scheduler.stop_attempt(env.conn, att["attempt_id"], now=env.clock.now())
    with pytest.raises(FenceError):      # the misbound work cannot submit
        scheduler.submit_candidate(
            env.conn, attempt_id=att["attempt_id"],
            candidate_sha=CANDIDATE, idempotency_key="k-late",
            now=env.clock.now())
    assert failover(env, "acc-a", tried={"acc-a"}) == "acc-b"


# AC-5 + AC-3: an evidenced provider-side loss does not consume the task
# budget; the coordinator cools the account and the pool redispatches to a
# fresh member through the real select path.
def test_quota_loss_spares_budget_and_pool_redispatches(env):
    three_member_pool(env)
    att = dispatch(env, "t1")
    finish_with_output(env, att, "")

    r = collect_and_parse(env, att)
    assert r.error == outputs.EMPTY
    f = outputs.classify_failure(r, "HTTP 429 rate limit exceeded", exit_code=1)
    assert f.error_class == "quota"
    assert f.counts_against_budget is False

    # provider rate limit → cooldown for the bound identity (spec §6.1)
    accounts.set_health(env.conn, "acc-a", "cooldown",
                        cooldown_until=env.clock.now() + 300,
                        now=env.clock.now())
    scheduler.stop_attempt(env.conn, att["attempt_id"], now=env.clock.now())

    out = scheduler.dispatch_pass(env.conn, "p1", {"fake": env.runner},
                                  now=env.clock.now())
    (attempt_id,) = out["launched"]
    assert attempt_row(env, attempt_id)["account_id"] == "acc-b"
