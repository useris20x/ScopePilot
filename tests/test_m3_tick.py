"""M3-TICK: autopilot tick + daemon loop (AC-1, AC-2).

Each scenario drives a real DB, the real scheduler/gates/promotion code
and a disposable canonical repo through autopilot.tick; the only seam is
the text the FakeRunner handle "emits" (and, for AC-2, real subprocesses
of `python3 -m scopepilot.autopilot`). Nothing in autopilot.py, the
scheduler, gates or accounts is stubbed.
"""

import fcntl
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from scopepilot import contracts, decisions, gitops, scheduler, verifier
from scopepilot.autopilot import TickReport, run_forever, tick
from scopepilot.db import tx
from scopepilot.errors import Conflict
from scopepilot.policy import load_policy
from helpers import (attempt_row, make_account, make_project, make_repo,
                     make_task, pool, push_candidate, task_row)

pytestmark = pytest.mark.integration

ROOT = Path(__file__).resolve().parents[1]
GRANT = ("p1", "worker", "fake")
CGRANT = ("p1", "critic", "fake")


def do_tick(env, policy=None, **kw):
    return tick(env.conn, "p1", {"fake": env.runner}, now=env.clock.now(),
                policy=policy or load_policy(), **kw)


def finish(env, att, output, log=None, exit_code=None):
    """The adapter finished: outcome 'completed' with output (and an
    optional backend log) recorded on the handle — the seam where a real
    backend hands text to the coordinator."""
    handle = att["external_handle"]
    state = env.runner._load()
    state["handles"][handle].update(status="finished", output=output)
    if log is not None:
        state["handles"][handle]["log"] = log
    if exit_code is not None:
        state["handles"][handle]["exit_code"] = exit_code
    env.runner._save(state)
    assert env.runner.collect(handle)["outcome"] == "completed"


def report_for(att, **over):
    """A schema-valid worker_report bound to a real attempt row."""
    doc = {
        "schema_version": 1,
        "project_id": "p1",
        "task_id": att["task_id"],
        "task_revision": f"{att['task_id']}-r{att['task_revision']}",
        "attempt_id": att["attempt_id"],
        "candidate_sha": "c" * 40,
        "changed_files": [{"path": "src/x.py", "change": "modified"}],
        "ac_map": [{"criterion_id": "AC-1", "code": ["src/x.py"],
                    "tests": ["tests/test_x.py"]}],
        "checks": [{"spec": "chk@1", "exit_status": 0, "status": "pass"}],
        "risks": [],
    }
    doc.update(over)
    return doc


def verdict_for(task_id, rev, sha, **over):
    """A schema-valid critic verdict bound to task_id-r<rev>."""
    doc = {
        "schema_version": 1,
        "review_job_id": f"R-{task_id}",
        "gate": "task",
        "project_id": "p1",
        "subject_revision": f"{task_id}-r{rev}",
        "criteria_revision": f"{task_id}-r{rev}",
        "candidate_sha": sha,
        "verdict": "PASS",
        "criterion_evidence": {},
        "findings": [],
        "assumptions": [],
    }
    doc.update(over)
    return doc


def evidence_for(env, canon, sha, criteria=("AC-1",)):
    """Run a real trusted check and shape its cr-* id as criterion evidence."""
    row = env.conn.execute(
        "SELECT 1 FROM check_definitions WHERE check_id='m3-gate-evidence'"
        " AND version=1").fetchone()
    if row is None:
        verifier.define_check(
            env.conn, project_id="p1", check_id="m3-gate-evidence",
            argv=["python3", "-c", "pass"], now=env.clock.now())
    result = verifier.run_check(
        env.conn, canonical_repo=canon, sha=sha,
        check_spec="m3-gate-evidence@1",
        workdirs_dir=str(env.tmp_path / "evidence-wd"), project_id="p1",
        now=env.clock.now())
    assert result["exit_status"] == 0
    assert verifier.result_binding_ok(
        env.conn, result, project_id="p1", sha=sha, canonical_repo=canon,
        require_expected_exit=True)
    return {c: [result["result_id"]] for c in criteria}


def worker_pool(env, n=3):
    for aid in ("acc-a", "acc-b", "acc-c")[:n]:
        make_account(env, aid, pools=("workers",), grants=(GRANT,))


def table_counts(env):
    return {t: env.conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
            for t in ("attempts", "submissions", "verdicts", "promotions",
                      "tasks", "events")}


def _cli_env():
    e = dict(os.environ)
    e["PYTHONPATH"] = str(ROOT) + os.pathsep + e.get("PYTHONPATH", "")
    return e


# ---------------------------------------------------------------- AC-1

@pytest.mark.unit
def test_ac1_report_shape_and_dict_access():
    """AC-1: TickReport lists each step in order and is inspectable both
    as attributes and as a mapping."""
    r = TickReport()
    assert list(r.as_dict()) == [
        "defaults_applied", "reconciled", "promotions_reconciled",
        "collected", "submitted", "verified", "critics_queued",
        "verdicts_recorded", "integrated", "dispatched"]
    assert r["collected"] == [] and r.get("submitted") == []
    assert r.get("missing", 7) == 7 and "verified" in r
    assert r.idle and not r.did_work
    r.dispatched = {"launched": ["a"], "waiting": []}
    assert r.did_work and not r.idle
    with pytest.raises(KeyError):
        r["nope"]


def test_ac1_idle_project_tick_is_a_noop(env):
    make_project(env, "p1")
    r = do_tick(env)
    assert r.idle
    assert r.defaults_applied == [] and r.collected == []
    assert r.dispatched == {"launched": [], "waiting": []}


def test_ac1_full_pipeline_dispatch_to_staged(env):
    """AC-1 steps 3-9: collect worker output -> submit -> verify -> queue
    critic -> collect verdict -> approve -> integrate -> dispatch."""
    canon, base, seed = make_repo(env.tmp_path)
    worker_pool(env, 1)
    make_account(env, "c1", pools=("critics",), grants=(CGRANT,))
    make_task(env, "t1", selector=pool("workers"), base_sha=base,
              allowed_paths=["src/x.py"], criteria=("AC-1",))
    policy = load_policy()

    # step 9: dispatch
    r1 = do_tick(env, policy)
    (att_id,) = r1.dispatched["launched"]
    att = attempt_row(env, att_id)
    assert att["state"] == "running" and att["account_id"] == "acc-a"

    # worker finishes with a valid bound report
    sha = push_candidate(seed, att_id, {"src/x.py": "x = 1\n"}, base=base)
    finish(env, att, json.dumps(report_for(att, candidate_sha=sha)))

    r2 = do_tick(env, policy)
    # step 3 collect + step 4 submit + step 5 verify + step 6 queue critic
    assert r2.collected == [{"attempt_id": att_id, "task_id": "t1",
                           "role": "worker", "candidate_sha": sha}]
    assert r2.submitted == [f"sub-{att_id}"]
    assert r2.verified == [{"attempt_id": att_id, "task_id": "t1",
                          "problems": [], "check_results": []}]
    critic_id = f"critic-t1-r1-{att_id}"
    assert r2.critics_queued == [critic_id]
    assert task_row(env, "t1")["status"] == "verified"
    assert task_row(env, critic_id)["status"] == "in_progress"
    # step 9 dispatched the critic task onto the critics pool
    (catt_id,) = r2.dispatched["launched"]
    catt = attempt_row(env, catt_id)
    assert catt["role"] == "critic" and catt["account_id"] == "c1"
    assert attempt_row(env, att_id)["state"] == "completed"

    # critic PASSes the submission
    finish(env, catt, json.dumps(verdict_for(
        "t1", 1, sha, criterion_evidence=evidence_for(env, canon, sha))))
    r3 = do_tick(env, policy)
    assert len(r3.verdicts_recorded) == 1
    assert r3.integrated == [{"task_id": "t1", "task_revision": 1,
                            "staging_sha": sha}]
    assert task_row(env, "t1")["status"] == "staged"
    assert task_row(env, critic_id)["status"] == "delivered"
    assert attempt_row(env, catt_id)["state"] == "completed"

    # idempotent: a second tick with no new input does nothing
    counts = table_counts(env)
    r4 = do_tick(env, policy)
    assert r4.idle and not r4.did_work
    assert r4.collected == [] and r4.submitted == []
    assert r4.verified == [] and r4.critics_queued == []
    assert r4.verdicts_recorded == [] and r4.integrated == []
    assert r4.dispatched["launched"] == []
    assert table_counts(env) == counts        # no new rows at all


def test_ac1_quota_loss_cools_account_and_fails_over_spares_budget(env):
    """AC-1: quota is an infra/provider loss — account cools, the task
    retries on next_pool_member with tried_accounts, budget untouched."""
    worker_pool(env)
    make_task(env, "t1", selector=pool("workers"))
    r1 = do_tick(env)
    att = attempt_row(env, r1.dispatched["launched"][0])
    assert att["account_id"] == "acc-a"

    finish(env, att, "", log="HTTP 429 rate limit exceeded", exit_code=1)
    r2 = do_tick(env)

    row = env.conn.execute(
        "SELECT health, cooldown_until FROM accounts"
        " WHERE account_id='acc-a'").fetchone()
    assert row["health"] == "cooldown"
    assert row["cooldown_until"] == env.clock.now() + 3600
    task = task_row(env, "t1")
    assert task["repair_count"] == 0            # infra loss: no budget hit
    assert json.loads(task["account_selector"]) == {
        "mode": "exact", "id": "acc-b"}        # failover pinned for retry
    # retried on acc-b in the same tick's dispatch pass
    new_att = attempt_row(env, r2.dispatched["launched"][0])
    assert new_att["account_id"] == "acc-b" and new_att["task_id"] == "t1"

    ev = env.conn.execute(
        "SELECT payload FROM events WHERE kind='attempt.failed'"
        " AND attempt_id=?", (att["attempt_id"],)).fetchone()
    payload = json.loads(ev["payload"])
    assert payload["error_class"] == "quota"
    assert payload["counts_against_budget"] is False
    assert payload["failed_account"] == "acc-a"
    assert payload["next_account"] == "acc-b"
    assert payload["tried_accounts"] == ["acc-a"]


def test_ac1_auth_loss_marks_account_expired(env):
    worker_pool(env)
    make_task(env, "t1", selector=pool("workers"))
    att = attempt_row(env, do_tick(env).dispatched["launched"][0])
    finish(env, att, "", log="401 unauthorized", exit_code=1)
    r = do_tick(env)
    health = env.conn.execute(
        "SELECT health FROM accounts WHERE account_id='acc-a'"
    ).fetchone()["health"]
    assert health == "expired"
    assert task_row(env, "t1")["repair_count"] == 0
    assert attempt_row(env, r.dispatched["launched"][0])["account_id"] \
        == "acc-b"


def test_ac1_bad_output_counts_budget_and_exhausts_pool(env):
    """AC-1: unusable output is incorrect_result — it consumes the repair
    budget, fails over through every untried member, then parks the task
    so an already-tried account is never re-dispatched."""
    worker_pool(env)
    make_task(env, "t1", selector=pool("workers"))
    att = attempt_row(env, do_tick(env).dispatched["launched"][0])

    tried = []
    for _ in range(3):
        finish(env, att, "no json here", log="attempt exited", exit_code=1)
        r = do_tick(env)
        tried.append(att["account_id"])
        att = (attempt_row(env, r.dispatched["launched"][0])
               if r.dispatched["launched"] else None)

    assert tried == ["acc-a", "acc-b", "acc-c"]
    task = task_row(env, "t1")
    assert task["repair_count"] == 3            # each bad result charged
    assert task["status"] == "waiting"          # pool exhausted: no retry
    # and it stays parked: a further tick changes nothing
    counts = table_counts(env)
    r = do_tick(env)
    assert r.idle
    assert table_counts(env) == counts


def test_ac1_tier_c_auto_approves_and_integrates(env):
    """AC-1 step 6: a verified task whose tier's critic pool is 'none'
    goes straight to approved, and step 8 integrates it."""
    canon, base, seed = make_repo(env.tmp_path)
    worker_pool(env, 1)
    make_task(env, "t1", selector=pool("workers"), base_sha=base,
              allowed_paths=["src/x.py"])
    env.conn.execute("UPDATE tasks SET risk='low' WHERE task_id='t1'")

    r1 = do_tick(env)
    att = attempt_row(env, r1.dispatched["launched"][0])
    sha = push_candidate(seed, att["attempt_id"], {"src/x.py": "x = 1\n"},
                         base=base)
    finish(env, att, json.dumps(report_for(att, candidate_sha=sha)))

    r2 = do_tick(env)
    assert r2.critics_queued == []              # tier C: no critic needed
    assert r2.verdicts_recorded == []
    assert r2.integrated == [{"task_id": "t1", "task_revision": 1,
                            "staging_sha": sha}]
    assert task_row(env, "t1")["status"] == "staged"
    ev = env.conn.execute(
        "SELECT 1 FROM events WHERE kind='task.auto_approved'").fetchone()
    assert ev is not None


def test_ac1_pass_with_blocking_findings_recycles_task(env):
    """AC-1 step 7: a PASS verdict carrying open P1/P2 findings is
    overridden to CHANGES_REQUIRED, recycling the task for a repair."""
    canon, base, seed = make_repo(env.tmp_path)
    worker_pool(env, 1)
    make_account(env, "c1", pools=("critics",), grants=(CGRANT,))
    make_task(env, "t1", selector=pool("workers"), base_sha=base,
              allowed_paths=["src/x.py"], criteria=("AC-1",))
    policy = load_policy()

    r1 = do_tick(env, policy)
    att = attempt_row(env, r1.dispatched["launched"][0])
    sha = push_candidate(seed, att["attempt_id"], {"src/x.py": "x = 1\n"},
                         base=base)
    finish(env, att, json.dumps(report_for(att, candidate_sha=sha)))
    r2 = do_tick(env, policy)
    catt = attempt_row(env, r2.dispatched["launched"][0])

    blocking = {"id": "F1", "rule": "AC-1", "severity": "P1",
                "status": "open", "evidence": "src/x.py",
                "consequence": "criterion unmet", "clearance": "fix it",
                "owner": "worker"}
    finish(env, catt, json.dumps(verdict_for(
        "t1", 1, sha, verdict="PASS", findings=[blocking],
        criterion_evidence=evidence_for(env, canon, sha))))
    r3 = do_tick(env, policy)

    assert len(r3.verdicts_recorded) == 1
    v = env.conn.execute("SELECT verdict FROM verdicts").fetchone()
    assert v["verdict"] == "CHANGES_REQUIRED"   # blocking findings override
    task = task_row(env, "t1")
    assert task["repair_count"] == 1
    # recycled to eligible and re-dispatched for a repair attempt
    assert task["status"] == "in_progress"
    assert r3.dispatched["launched"]


def test_ac1_critic_failure_fails_over_critic_pool(env):
    """AC-1: failover also applies to critic tasks — a failed critic
    attempt retries on the next critic pool member."""
    canon, base, seed = make_repo(env.tmp_path)
    worker_pool(env, 1)
    make_account(env, "c1", pools=("critics",), grants=(CGRANT,))
    make_account(env, "c2", pools=("critics",), grants=(CGRANT,))
    make_task(env, "t1", selector=pool("workers"), base_sha=base,
              allowed_paths=["src/x.py"])
    policy = load_policy()

    att = attempt_row(env, do_tick(env, policy).dispatched["launched"][0])
    sha = push_candidate(seed, att["attempt_id"], {"src/x.py": "x = 1\n"},
                         base=base)
    finish(env, att, json.dumps(report_for(att, candidate_sha=sha)))
    r2 = do_tick(env, policy)
    critic_id = r2.critics_queued[0]
    catt = attempt_row(env, r2.dispatched["launched"][0])
    assert catt["account_id"] == "c1"

    finish(env, catt, "not a verdict")
    r3 = do_tick(env, policy)
    task = task_row(env, critic_id)
    assert json.loads(task["account_selector"]) == {
        "mode": "exact", "id": "c2"}
    new_catt = attempt_row(env, r3.dispatched["launched"][0])
    assert new_catt["task_id"] == critic_id
    assert new_catt["account_id"] == "c2"


def test_ac1_rejected_verdict_fails_critic_attempt_and_fails_over(env):
    """AC-1 steps 3/7 (critic F3): a critic verdict stays 'running' until
    step 7 records it; if gates.record_verdict rejects it (e.g. an
    unknown adjudicates target), the critic attempt is failed and retried
    on the next critic pool member instead of wedging the worker task."""
    canon, base, seed = make_repo(env.tmp_path)
    worker_pool(env, 1)
    make_account(env, "c1", pools=("critics",), grants=(CGRANT,))
    make_account(env, "c2", pools=("critics",), grants=(CGRANT,))
    make_task(env, "t1", selector=pool("workers"), base_sha=base,
              allowed_paths=["src/x.py"], criteria=("AC-1",))
    policy = load_policy()

    att = attempt_row(env, do_tick(env, policy).dispatched["launched"][0])
    sha = push_candidate(seed, att["attempt_id"], {"src/x.py": "x = 1\n"},
                         base=base)
    finish(env, att, json.dumps(report_for(att, candidate_sha=sha)))
    r2 = do_tick(env, policy)
    critic_id = r2.critics_queued[0]
    catt = attempt_row(env, r2.dispatched["launched"][0])
    assert catt["account_id"] == "c1"

    # schema-valid and bound, but adjudicates names an unknown verdict id
    finish(env, catt, json.dumps(verdict_for(
        "t1", 1, sha, adjudicates="v-unknown",
        criterion_evidence=evidence_for(env, canon, sha))))
    r3 = do_tick(env, policy)
    assert r3.verdicts_recorded == []
    assert attempt_row(env, catt["attempt_id"])["state"] == "failed"
    assert task_row(env, critic_id)["status"] == "in_progress"
    catt2 = attempt_row(env, r3.dispatched["launched"][0])
    assert catt2["task_id"] == critic_id and catt2["account_id"] == "c2"

    # c2 supplies a clean verdict -> t1 reaches staged
    finish(env, catt2, json.dumps(verdict_for(
        "t1", 1, sha, criterion_evidence=evidence_for(env, canon, sha))))
    r4 = do_tick(env, policy)
    assert len(r4.verdicts_recorded) == 1
    assert task_row(env, "t1")["status"] == "staged"
    assert task_row(env, critic_id)["status"] == "delivered"
    assert attempt_row(env, catt2["attempt_id"])["state"] == "completed"


def test_ac1_crash_after_record_verdict_completes_critic_without_duplicates(
        env):
    """AC-1 step 7 (M3-CRITIC F1): if record_verdict committed before a
    crash (or via a concurrent manual verdict) while the critic attempt
    was still 'running', the next tick completes the critic attempt and
    integrates to staging with zero duplicate critic attempts."""
    from scopepilot import gates
    canon, base, seed = make_repo(env.tmp_path)
    worker_pool(env, 1)
    make_account(env, "c1", pools=("critics",), grants=(CGRANT,))
    make_account(env, "c2", pools=("critics",), grants=(CGRANT,))
    make_task(env, "t1", selector=pool("workers"), base_sha=base,
              allowed_paths=["src/x.py"], criteria=("AC-1",))
    policy = load_policy()

    att = attempt_row(env, do_tick(env, policy).dispatched["launched"][0])
    sha = push_candidate(seed, att["attempt_id"], {"src/x.py": "x = 1\n"},
                         base=base)
    finish(env, att, json.dumps(report_for(att, candidate_sha=sha)))
    r2 = do_tick(env, policy)
    critic_id = r2.critics_queued[0]
    catt = attempt_row(env, r2.dispatched["launched"][0])
    finish(env, catt, json.dumps(verdict_for(
        "t1", 1, sha, criterion_evidence=evidence_for(env, canon, sha))))

    # simulate a crash right after gates.record_verdict committed its tx
    # but before _finish_critic_attempt ran: t1 is 'approved', catt is
    # still 'running'
    gates.record_verdict(
        env.conn, review_job_id="R-t1", gate="task", project_id="p1",
        subject_revision="t1-r1", criteria_revision="1", verdict="PASS",
        criterion_evidence=evidence_for(env, canon, sha), candidate_sha=sha,
        now=env.clock.now())
    assert task_row(env, "t1")["status"] == "approved"
    assert attempt_row(env, catt["attempt_id"])["state"] == "running"

    r3 = do_tick(env, policy)
    assert attempt_row(env, catt["attempt_id"])["state"] == "completed"
    assert task_row(env, critic_id)["status"] == "delivered"
    assert task_row(env, "t1")["status"] == "staged"
    assert r3.dispatched["launched"] == []
    n_crit = env.conn.execute(
        "SELECT COUNT(*) FROM attempts WHERE role='critic'").fetchone()[0]
    assert n_crit == 1
    assert do_tick(env, policy).idle


def test_ac_f4_crash_after_atomic_inconclusive_verdict_replays_cleanly(env):
    """AC-F4 (AC-1 step 7): the verdict.consumed marker now commits in
    record_verdict's own transaction. Simulated crash: an INCONCLUSIVE
    verdict was recorded with attempt_id while the critic attempt stayed
    'running'. The next tick finishes the attempt without a second
    record_verdict call — the verdict stays INCONCLUSIVE and exactly
    one retry critic is queued."""
    from scopepilot import gates
    canon, base, seed = make_repo(env.tmp_path)
    worker_pool(env, 1)
    make_account(env, "c1", pools=("critics",), grants=(CGRANT,))
    make_task(env, "t1", selector=pool("workers"), base_sha=base,
              allowed_paths=["src/x.py"], criteria=("AC-1",))
    policy = load_policy()

    att = attempt_row(env, do_tick(env, policy).dispatched["launched"][0])
    sha = push_candidate(seed, att["attempt_id"], {"src/x.py": "x = 1\n"},
                         base=base)
    finish(env, att, json.dumps(report_for(att, candidate_sha=sha)))
    r2 = do_tick(env, policy)
    critic_id = r2.critics_queued[0]
    catt = attempt_row(env, r2.dispatched["launched"][0])
    finish(env, catt, json.dumps(verdict_for(
        "t1", 1, sha, verdict="INCONCLUSIVE", criterion_evidence={})))

    # crash window: verdict + marker committed atomically by
    # record_verdict, but the critic attempt was left 'running'
    gates.record_verdict(
        env.conn, review_job_id="R-t1", gate="task", project_id="p1",
        subject_revision="t1-r1", criteria_revision="1",
        verdict="INCONCLUSIVE", candidate_sha=sha,
        attempt_id=catt["attempt_id"], now=env.clock.now())
    assert attempt_row(env, catt["attempt_id"])["state"] == "running"

    r3 = do_tick(env, policy)
    # the marker makes the replay a no-op: no second record_verdict, the
    # stored verdict is still INCONCLUSIVE, and exactly one review retry
    # critic task was queued (reviews_used is now 1)
    assert r3.verdicts_recorded == []
    assert r3.critics_queued == [f"critic-t1-r1-{att['attempt_id']}-1"]
    rows = env.conn.execute("SELECT verdict FROM verdicts").fetchall()
    assert [v["verdict"] for v in rows] == ["INCONCLUSIVE"]
    assert env.conn.execute(
        "SELECT COUNT(*) FROM events WHERE kind='verdict.failed'"
    ).fetchone()[0] == 0
    assert attempt_row(env, catt["attempt_id"])["state"] == "completed"
    assert task_row(env, critic_id)["status"] == "delivered"
    task = task_row(env, "t1")
    assert task["status"] == "verified" and task["reviews_used"] == 1
    assert env.conn.execute(
        "SELECT COUNT(*) FROM attempts WHERE role='critic'"
    ).fetchone()[0] == 2                     # original + retry critic
    assert do_tick(env, policy).idle


def test_ac_f5_crash_after_atomic_adjudicating_verdict_replays_cleanly(env):
    """AC-F5 (AC-1 step 7): same crash for an adjudicating verdict. The
    replay must not re-run record_verdict — a second adjudication would
    raise 'already adjudicated once' and fail over. Exactly one new
    verdict row (beyond the prerequisite verdict) and no failover."""
    from scopepilot import gates
    canon, base, seed = make_repo(env.tmp_path)
    worker_pool(env, 1)
    make_account(env, "c1", pools=("critics",), grants=(CGRANT,))
    make_task(env, "t1", selector=pool("workers"), base_sha=base,
              allowed_paths=["src/x.py"], criteria=("AC-1",))
    policy = load_policy()

    att = attempt_row(env, do_tick(env, policy).dispatched["launched"][0])
    sha = push_candidate(seed, att["attempt_id"], {"src/x.py": "x = 1\n"},
                         base=base)
    finish(env, att, json.dumps(report_for(att, candidate_sha=sha)))
    r2 = do_tick(env, policy)
    catt1 = attempt_row(env, r2.dispatched["launched"][0])

    # prerequisite verdict: the first review is INCONCLUSIVE, so the
    # retry critic adjudicates it with a deciding PASS
    finish(env, catt1, json.dumps(verdict_for(
        "t1", 1, sha, verdict="INCONCLUSIVE", criterion_evidence={})))
    r3 = do_tick(env, policy)
    (v1,) = r3.verdicts_recorded
    catt2 = attempt_row(env, r3.dispatched["launched"][0])
    finish(env, catt2, json.dumps(verdict_for(
        "t1", 1, sha, review_job_id="R-t1-adj", adjudicates=v1,
        criterion_evidence=evidence_for(env, canon, sha))))

    # crash window: adjudicating verdict + marker committed atomically;
    # catt2 left 'running'
    gates.record_verdict(
        env.conn, review_job_id="R-t1-adj", gate="task", project_id="p1",
        subject_revision="t1-r1", criteria_revision="1", verdict="PASS",
        criterion_evidence=evidence_for(env, canon, sha), candidate_sha=sha,
        adjudicates=v1, attempt_id=catt2["attempt_id"],
        now=env.clock.now())
    assert attempt_row(env, catt2["attempt_id"])["state"] == "running"

    r4 = do_tick(env, policy)
    assert r4.verdicts_recorded == []
    assert env.conn.execute(
        "SELECT COUNT(*) FROM verdicts").fetchone()[0] == 2
    assert env.conn.execute(
        "SELECT COUNT(*) FROM events WHERE kind='verdict.failed'"
    ).fetchone()[0] == 0                     # no duplicate adjudication
    assert env.conn.execute(
        "SELECT COUNT(*) FROM attempts WHERE role='critic'"
    ).fetchone()[0] == 2                     # no failover critic attempt
    assert attempt_row(env, catt2["attempt_id"])["state"] == "completed"
    assert task_row(env, "t1")["status"] == "staged"
    assert do_tick(env, policy).idle


def test_ac_f6_verdict_and_consumed_marker_commit_atomically(
        env, monkeypatch):
    """AC-F6 (AC-1 step 7): verdict.consumed is written inside
    record_verdict's transaction — an exception before COMMIT persists
    neither the verdict row nor the marker event."""
    from scopepilot import gates
    make_project(env, "p1")
    make_task(env, "m1-gated-task", selector={"mode": "exact", "id": "unused"},
              criteria=("AC-1",))
    canon, head, seed = make_repo(env.tmp_path / "verdict-repo")
    repos = os.path.join(env.data_dir, "repos")
    os.makedirs(repos, exist_ok=True)
    canonical = os.path.join(repos, "p1.git")
    os.rename(canon, canonical)
    gitops.git("remote", "set-url", "origin", canonical, cwd=seed)
    canon = canonical
    evidence = evidence_for(env, canon, head)
    real_record_event = gates.record_event

    def boom(conn, kind, actor, **kw):
        if kind == "verdict.consumed":
            raise RuntimeError("crash inside verdict tx")
        return real_record_event(conn, kind, actor, **kw)

    monkeypatch.setattr(gates, "record_event", boom)
    with pytest.raises(RuntimeError, match="crash inside verdict tx"):
        gates.record_verdict(
            env.conn, review_job_id="R-m1", gate="milestone",
            project_id="p1", subject_revision="M1",
            criteria_revision="M1", verdict="PASS", candidate_sha=head,
            criterion_evidence=evidence, canonical_repo=canon,
            attempt_id="att-1", now=env.clock.now())
    assert env.conn.execute(
        "SELECT COUNT(*) FROM verdicts").fetchone()[0] == 0
    assert env.conn.execute(
        "SELECT COUNT(*) FROM events WHERE kind LIKE 'verdict.%'"
    ).fetchone()[0] == 0


def test_ac1_superseded_revision_mid_critic_retires_critic_without_failover(
        env):
    """AC-1 step 7 (M3-CRITIC F3): if a task is revised while its critic
    attempt is in flight, the old revision's critic verdict is retired
    cleanly without burning the critic pool in an unwinnable failover."""
    canon, base, seed = make_repo(env.tmp_path)
    worker_pool(env, 1)
    make_account(env, "c1", pools=("critics",), grants=(CGRANT,))
    make_account(env, "c2", pools=("critics",), grants=(CGRANT,))
    make_task(env, "t1", selector=pool("workers"), base_sha=base,
              allowed_paths=["src/x.py"], criteria=("AC-1",))
    policy = load_policy()

    att = attempt_row(env, do_tick(env, policy).dispatched["launched"][0])
    sha = push_candidate(seed, att["attempt_id"], {"src/x.py": "x = 1\n"},
                         base=base)
    finish(env, att, json.dumps(report_for(att, candidate_sha=sha)))
    r2 = do_tick(env, policy)
    critic_id = r2.critics_queued[0]
    catt = attempt_row(env, r2.dispatched["launched"][0])

    # revise t1 to r2 while c1 is reviewing r1
    assert contracts.revise_task(
        env.conn, "t1", project_id="p1", now=env.clock.now()) == 2
    finish(env, catt, json.dumps(verdict_for(
        "t1", 1, sha, criterion_evidence=evidence_for(env, canon, sha))))

    r3 = do_tick(env, policy)
    assert r3.verdicts_recorded == []
    assert attempt_row(env, catt["attempt_id"])["state"] == "completed"
    assert task_row(env, critic_id)["status"] == "delivered"
    # no failover onto c2 for the superseded r1 critic task
    n_crit = env.conn.execute(
        "SELECT COUNT(*) FROM attempts WHERE role='critic'").fetchone()[0]
    assert n_crit == 1
    assert do_tick(env, policy).idle


def test_ac1_inconclusive_verdict_queues_retry_critic_and_reaches_staging(
        env):
    """AC-1 steps 6-7 (critic F1): an INCONCLUSIVE verdict consumes the
    one review retry — a new critic task (round suffix) is queued and
    dispatched for the same submission, and its PASS reaches staging."""
    canon, base, seed = make_repo(env.tmp_path)
    worker_pool(env, 1)
    make_account(env, "c1", pools=("critics",), grants=(CGRANT,))
    make_task(env, "t1", selector=pool("workers"), base_sha=base,
              allowed_paths=["src/x.py"], criteria=("AC-1",))
    policy = load_policy()

    att = attempt_row(env, do_tick(env, policy).dispatched["launched"][0])
    sha = push_candidate(seed, att["attempt_id"], {"src/x.py": "x = 1\n"},
                         base=base)
    finish(env, att, json.dumps(report_for(att, candidate_sha=sha)))
    r2 = do_tick(env, policy)
    critic_id = f"critic-t1-r1-{att['attempt_id']}"
    assert r2.critics_queued == [critic_id]
    catt = attempt_row(env, r2.dispatched["launched"][0])
    assert catt["task_id"] == critic_id

    # first critic cannot decide: INCONCLUSIVE uses the review retry
    finish(env, catt, json.dumps(verdict_for(
        "t1", 1, sha, verdict="INCONCLUSIVE", criterion_evidence={})))
    r3 = do_tick(env, policy)
    assert len(r3.verdicts_recorded) == 1
    task = task_row(env, "t1")
    assert task["status"] == "verified" and task["reviews_used"] == 1
    # the retry critic task queued and dispatched on the same tick
    retry_id = f"{critic_id}-1"
    assert r3.critics_queued == [retry_id]
    catt2 = attempt_row(env, r3.dispatched["launched"][0])
    assert catt2["task_id"] == retry_id and catt2["account_id"] == "c1"

    # second review decides (even reusing the same review_job_id R-t1):
    # PASS -> approved -> integrated to staging
    finish(env, catt2, json.dumps(verdict_for(
        "t1", 1, sha, criterion_evidence=evidence_for(env, canon, sha))))
    r4 = do_tick(env, policy)
    assert len(r4.verdicts_recorded) == 1
    assert r4.integrated == [{"task_id": "t1", "task_revision": 1,
                            "staging_sha": sha}]
    assert task_row(env, "t1")["status"] == "staged"
    assert task_row(env, retry_id)["status"] == "delivered"

    counts = table_counts(env)
    r5 = do_tick(env, policy)
    assert r5.idle and table_counts(env) == counts


def test_ac1_second_inconclusive_recycles_instead_of_wedging(env):
    """AC-1 step 7 (critic F1): a second INCONCLUSIVE on the same
    submission exhausts the review retry allowance — it is recorded as
    CHANGES_REQUIRED so the worker task recycles for a repair instead of
    staying 'verified' forever."""
    canon, base, seed = make_repo(env.tmp_path)
    worker_pool(env, 1)
    make_account(env, "c1", pools=("critics",), grants=(CGRANT,))
    make_task(env, "t1", selector=pool("workers"), base_sha=base,
              allowed_paths=["src/x.py"], criteria=("AC-1",))
    policy = load_policy()

    att = attempt_row(env, do_tick(env, policy).dispatched["launched"][0])
    sha = push_candidate(seed, att["attempt_id"], {"src/x.py": "x = 1\n"},
                         base=base)
    finish(env, att, json.dumps(report_for(att, candidate_sha=sha)))
    r2 = do_tick(env, policy)
    catt = attempt_row(env, r2.dispatched["launched"][0])

    finish(env, catt, json.dumps(verdict_for(
        "t1", 1, sha, verdict="INCONCLUSIVE", criterion_evidence={})))
    r3 = do_tick(env, policy)
    catt2 = attempt_row(env, r3.dispatched["launched"][0])
    assert task_row(env, "t1")["reviews_used"] == 1

    # the retry critic also cannot decide: the retry allowance is spent
    finish(env, catt2, json.dumps(verdict_for(
        "t1", 1, sha, verdict="INCONCLUSIVE", criterion_evidence={},
        review_job_id="R-t1-retry")))
    r4 = do_tick(env, policy)

    assert len(r4.verdicts_recorded) == 1
    verdicts = env.conn.execute(
        "SELECT verdict FROM verdicts ORDER BY rowid").fetchall()
    assert [v["verdict"] for v in verdicts] == [
        "INCONCLUSIVE", "CHANGES_REQUIRED"]
    task = task_row(env, "t1")
    assert task["status"] == "in_progress"      # recycled + redispatched
    assert task["repair_count"] == 1
    new_att = attempt_row(env, r4.dispatched["launched"][0])
    assert new_att["task_id"] == "t1" and new_att["role"] == "worker"


def test_ac1_superseded_task_revision_releases_slots_and_does_not_livelock(
        env):
    """AC-1 step 4 (critic F2): a finished attempt on a superseded task
    revision cannot submit (FenceError) — it is abandoned once, its
    slots go to the new revision, and the next tick is fully idle."""
    canon, base, seed = make_repo(env.tmp_path)
    worker_pool(env, 1)
    make_task(env, "t1", selector=pool("workers"), base_sha=base,
              allowed_paths=["src/x.py"])

    r1 = do_tick(env)
    att = attempt_row(env, r1.dispatched["launched"][0])
    assert att["task_revision"] == 1 and att["account_id"] == "acc-a"

    # scope change lands while r1 is running: r2 becomes the live
    # revision (r2 inherits r1's scope; revise_task accepts no list
    # kwargs because it json.loads already-updated columns eagerly)
    assert contracts.revise_task(
        env.conn, "t1", project_id="p1", now=env.clock.now()) == 2
    contracts.approve_plan(env.conn, "p1", milestone_revision="M1",
                           now=env.clock.now())

    # the r1 attempt still finishes with a valid report bound to t1-r1
    sha = push_candidate(seed, att["attempt_id"], {"src/x.py": "x = 1\n"},
                         base=base)
    finish(env, att, json.dumps(report_for(att, candidate_sha=sha)))

    r2 = do_tick(env)
    # submit refused the stale revision once; the attempt is finished and
    # its slots freed instead of being re-collected and re-failed forever
    assert r2.submitted == []
    att = attempt_row(env, att["attempt_id"])
    assert att["state"] == "abandoned"
    evs = env.conn.execute(
        "SELECT COUNT(*) AS n FROM events WHERE kind='submit.failed'"
        " AND attempt_id=?", (att["attempt_id"],)).fetchone()["n"]
    assert evs == 1
    # the freed slots went straight to the live revision's dispatch
    (new_id,) = r2.dispatched["launched"]
    new_att = attempt_row(env, new_id)
    assert new_att["task_id"] == "t1" and new_att["task_revision"] == 2
    assert new_att["account_id"] == "acc-a"
    held = env.conn.execute(
        "SELECT attempt_id FROM account_slots WHERE account_id='acc-a'"
        " AND attempt_id IS NOT NULL").fetchone()
    assert held["attempt_id"] == new_id

    # no livelock: a tick with no new input is completely idle
    counts = table_counts(env)
    r3 = do_tick(env)
    assert r3.idle
    assert r3.collected == [] and r3.dispatched["launched"] == []
    assert table_counts(env) == counts


def test_ac1_verify_rejection_recycles_and_redispatches(env):
    """AC-1 step 5: an out-of-scope candidate is rejected by the
    verifier, recycled (charged) and re-dispatched in the same tick."""
    canon, base, seed = make_repo(env.tmp_path)
    worker_pool(env, 1)
    make_task(env, "t1", selector=pool("workers"), base_sha=base,
              allowed_paths=["src/x.py"])

    att = attempt_row(env, do_tick(env).dispatched["launched"][0])
    sha = push_candidate(seed, att["attempt_id"],
                         {"etc/evil.txt": "x\n"}, base=base)
    finish(env, att, json.dumps(report_for(att, candidate_sha=sha)))

    r2 = do_tick(env)
    assert r2.submitted == [f"sub-{att['attempt_id']}"]
    assert r2.verified[0]["problems"] == ["out-of-scope:etc/evil.txt"]
    task = task_row(env, "t1")
    assert task["repair_count"] == 1
    assert task["status"] == "in_progress"
    assert len(r2.dispatched["launched"]) == 1  # repair attempt launched


def test_ac1_due_decision_default_applied_once(env):
    """Routine decisions are resolved immediately and never repeated by ticks."""
    make_project(env, "p1")
    qid = decisions.ask(env.conn, project_id="p1",
                        decision_class="technical", owner="o",
                        default_action="resume", default_authorized=True,
                        deadline=env.clock.now() - 1, now=env.clock.now())
    row = env.conn.execute("SELECT status, answer, answered_by FROM decisions WHERE question_id=?", (qid,)).fetchone()
    assert tuple(row) == ("defaulted", "resume", "coordinator")
    assert do_tick(env).defaults_applied == []
    assert do_tick(env).defaults_applied == []


def test_ac1_reconcile_releases_orphaned_reservation(env):
    """AC-1 step 2: a reserved attempt the runner never launched is
    released and the task re-dispatched — crash reconciliation."""
    worker_pool(env, 1)
    make_task(env, "t1", selector=pool("workers"))
    env.runner._save({"handles": {}})           # probe can answer 'never'
    task = task_row(env, "t1")
    with tx(env.conn):
        att, _ = scheduler.reserve(env.conn, task, now=env.clock.now())
    assert att["state"] == "reserved"

    r = do_tick(env)
    assert r.reconciled["released"] == [att["attempt_id"]]
    assert attempt_row(env, att["attempt_id"])["state"] == "abandoned"
    # the task was re-dispatched on the same tick
    assert r.dispatched["launched"]


# ---------------------------------------------------------------- AC-2

def test_ac2_run_forever_once_and_max_ticks(env):
    """AC-2: once=True runs exactly one tick; max_ticks bounds the loop;
    the pid file is released on exit."""
    make_project(env, "p1")
    pid = os.path.join(env.data_dir, "autopilot.pid")

    reports = run_forever(env.data_dir, "p1", once=True, conn=env.conn,
                        runners={"fake": env.runner}, clock=env.clock)
    assert len(reports) == 1 and isinstance(reports[0], TickReport)
    assert not os.path.exists(pid)

    reports = run_forever(env.data_dir, "p1", interval_s=0.01,
                        max_ticks=3, conn=env.conn,
                        runners={"fake": env.runner}, clock=env.clock)
    assert len(reports) == 3 and all(r.idle for r in reports)


def test_ac2_second_daemon_refused_by_pid_lock(env):
    """AC-2: the pid lock in data_dir refuses a second daemon, in-process
    and via the CLI (exit 2)."""
    lock = os.path.join(env.data_dir, "autopilot.pid")
    fd = os.open(lock, os.O_CREAT | os.O_RDWR)
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    try:
        with pytest.raises(Conflict, match="already running"):
            run_forever(env.data_dir, "p1", once=True, conn=env.conn,
                        runners={"fake": env.runner}, clock=env.clock)
        proc = subprocess.run(
            [sys.executable, "-m", "scopepilot.autopilot",
             "--data-dir", env.data_dir, "--project", "p1", "--once"],
            env=_cli_env(), capture_output=True, text=True)
        assert proc.returncode == 2
        assert "already running" in proc.stderr
    finally:
        os.close(fd)


def test_ac2_cli_once_entry_point(env):
    """AC-2: `python3 -m scopepilot.autopilot --once` works as a
    subprocess entry point and exits 0."""
    make_project(env, "p1")
    proc = subprocess.run(
        [sys.executable, "-m", "scopepilot.autopilot",
         "--data-dir", env.data_dir, "--project", "p1", "--once"],
        env=_cli_env(), capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    assert not os.path.exists(
        os.path.join(env.data_dir, "autopilot.pid"))


def test_ac2_sigterm_finishes_tick_and_exits_cleanly(env):
    """AC-2: SIGTERM does not kill mid-tick — the daemon sets a flag,
    finishes the current tick and exits 0, removing the pid file."""
    make_project(env, "p1")
    proc = subprocess.Popen(
        [sys.executable, "-m", "scopepilot.autopilot",
         "--data-dir", env.data_dir, "--project", "p1",
         "--interval", "0.2"],
        env=_cli_env(), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    pid_file = os.path.join(env.data_dir, "autopilot.pid")
    deadline = time.time() + 10
    while (not os.path.exists(pid_file) and time.time() < deadline
           and proc.poll() is None):
        time.sleep(0.05)
    assert os.path.exists(pid_file)            # daemon locked and ticking
    proc.send_signal(signal.SIGTERM)
    _, err = proc.communicate(timeout=15)
    assert proc.returncode == 0, err
    assert not os.path.exists(pid_file)
