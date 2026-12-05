"""M27F-CM: project policy critic_model selection, authorization, and integration."""

import json

import pytest

from scopepilot import accounts, autopilot, gates, scheduler
from scopepilot.policy import load_policy
from scopepilot.runners import LocalRunner
from helpers import (attempt_row, exact, make_account, make_task, pool,
                     push_candidate, task_row)
from test_m27_auto import (finish_fake_runner, make_canonical,
                           report_for as worker_report_for)
from test_m3_tick import evidence_for, verdict_for

WORKER_GRANT = ("p1", "worker", "fake")
CRITIC_GRANT = ("p1", "critic", "fake")


def _tick(env, policy=None, *, runners=None):
    return autopilot.tick(
        env.conn, "p1", runners or {"fake": env.runner},
        now=env.clock.now(), policy=policy or load_policy())


def _enroll_catalog_critic(env, account_id, models, *, pools=("pool:critic",),
                           backend="fake"):
    make_account(env, account_id, pools=pools,
                 grants=[("p1", "critic", backend)])
    accounts.upsert_catalog_meta(
        env.conn, account_id, agent_id="go", now=env.clock.now())
    accounts.sync_account_models(
        env.conn, account_id,
        {
            mid: {
                "tier": "paid" if paid else "free",
                "paid": paid,
                "roles": list(roles),
            }
            for mid, paid, roles in models
        },
        now=env.clock.now())


def _verified_tier_b_submission(env, *, worker_id="w1",
                                critic_accounts=()):
    canon, base, seed = make_canonical(env)
    make_account(env, worker_id, pools=("workers",), grants=[WORKER_GRANT])
    for acct_id, models in critic_accounts:
        _enroll_catalog_critic(env, acct_id, models)
    make_task(env, "t1", selector=pool("workers"), backend="fake",
              base_sha=base, allowed_paths=("src/x.py",), criteria=("AC-1",))
    env.conn.execute("UPDATE tasks SET risk='B' WHERE task_id='t1'")

    policy = load_policy()
    out = scheduler.dispatch_pass(
        env.conn, "p1", {"fake": env.runner}, now=env.clock.now(),
        policy=policy)
    (att_id,) = out["launched"]
    att = attempt_row(env, att_id)
    sha = push_candidate(seed, att_id, {"src/x.py": "x = 1\n"}, base=base)
    doc = worker_report_for(att, sha)
    scheduler.submit_candidate(
        env.conn, attempt_id=att_id, candidate_sha=sha,
        idempotency_key=f"sub-{att_id}",
        report_digest=scheduler.packet_digest(doc), report=doc,
        now=env.clock.now(), runner=env.runner)
    gates.verify_submission(
        env.conn, canonical_repo=canon,
        workdirs_dir=str(env.data_dir + "/workdirs"),
        attempt_id=att_id, now=env.clock.now())
    scheduler.release_slots(env.conn, att_id)
    env.conn.execute(
        "UPDATE attempts SET state='completed' WHERE attempt_id=?",
        (att_id,))
    assert task_row(env, "t1")["status"] == "verified"
    return canon, base, seed, att, sha


# --------------------------------------------------------------------- AC-1

@pytest.mark.unit
@pytest.mark.parametrize("critic_model", [
    "gemini-4-argon",
    "   ",
    " gemini-4-argon ",
])
def test_ac1_pool_and_retry_exact_copy_non_empty_string_verbatim(
        env, critic_model):
    """AC-1: any non-empty string projects.policy['critic_model'] (including
    whitespace-only or unstripped strings) is copied verbatim as 'model' in
    both pool and review-retry exact critic selectors."""
    _verified_tier_b_submission(env)
    make_account(env, "c1", pools=("pool:critic",), grants=[CRITIC_GRANT])
    make_account(env, "c2", pools=("pool:critic",), grants=[CRITIC_GRANT])
    env.conn.execute(
        "UPDATE projects SET policy=? WHERE project_id='p1'",
        (json.dumps({"critic_model": critic_model}),))
    policy = load_policy()

    queued = autopilot._queue_critics(env.conn, "p1", policy, env.clock.now())
    assert len(queued) == 1
    cid = queued[0]
    pool_sel = json.loads(task_row(env, cid)["account_selector"])
    assert pool_sel == {
        "mode": "pool", "name": "pool:critic", "model": critic_model}

    # Simulate an INCONCLUSIVE review on c1 and verify retry exact copies verbatim
    env.conn.execute(
        "INSERT INTO attempts (attempt_id, project_id, task_id, task_revision,"
        " role, backend, account_id, state, base_sha, created_at, updated_at)"
        " VALUES ('att-c1', 'p1', ?, 1, 'critic', 'fake', 'c1', 'completed',"
        " 'base', '1', '1')", (cid,))
    env.conn.execute(
        "UPDATE tasks SET reviews_used=1 WHERE task_id='t1'")

    retried = autopilot._queue_critics(env.conn, "p1", policy, env.clock.now())
    assert retried == [f"{cid}-1"]
    retry_sel = json.loads(task_row(env, retried[0])["account_selector"])
    assert retry_sel == {"mode": "exact", "id": "c2", "model": critic_model}


@pytest.mark.unit
@pytest.mark.parametrize("raw_policy", [
    "",
    "{}",
    json.dumps({"mode": "live"}),
    json.dumps({"critic_model": ""}),
    json.dumps({"critic_model": None}),
    json.dumps({"critic_model": 123}),
    json.dumps({"critic_model": True}),
    json.dumps({"critic_model": ["gemini-4-argon"]}),
    json.dumps({"critic_model": {"id": "gemini-4-argon"}}),
    "{not-valid-json",
    "[]",
])
def test_ac1_missing_empty_or_non_string_policy_omits_model_key(
        env, raw_policy):
    """AC-1: absent, empty, non-string or malformed project policy
    critic_model omits the 'model' key from both pool and retry-exact selectors."""
    _verified_tier_b_submission(
        env, critic_accounts=[
            ("c1", [("gemini-4-argon", False, ("critic",))]),
            ("c2", [("gemini-4-argon", False, ("critic",))]),
        ])
    env.conn.execute(
        "UPDATE projects SET policy=? WHERE project_id='p1'", (raw_policy,))
    policy = load_policy()

    queued = autopilot._queue_critics(env.conn, "p1", policy, env.clock.now())
    assert len(queued) == 1
    cid = queued[0]
    assert json.loads(task_row(env, cid)["account_selector"]) == {
        "mode": "pool", "name": "pool:critic"}
    assert "model" not in json.loads(task_row(env, cid)["account_selector"])

    # Simulate an INCONCLUSIVE review on c1 and verify retry exact omits model
    env.conn.execute(
        "INSERT INTO attempts (attempt_id, project_id, task_id, task_revision,"
        " role, backend, account_id, state, base_sha, created_at, updated_at)"
        " VALUES ('att-c1', 'p1', ?, 1, 'critic', 'fake', 'c1', 'completed',"
        " 'base', '1', '1')", (cid,))
    env.conn.execute(
        "UPDATE tasks SET reviews_used=1 WHERE task_id='t1'")

    retried = autopilot._queue_critics(env.conn, "p1", policy, env.clock.now())
    assert retried == [f"{cid}-1"]
    retry_sel = json.loads(task_row(env, retried[0])["account_selector"])
    assert retry_sel == {"mode": "exact", "id": "c2"}
    assert "model" not in retry_sel


@pytest.mark.unit
def test_ac1_review_retry_exact_and_single_member_fallback_preserve_model(env):
    """AC-1: review-retry exact selector carries policy critic_model when an
    untried eligible member exists, and single-eligible-member pool fallback
    also retains critic_model."""
    _canon, _base, _seed, att, sha = _verified_tier_b_submission(
        env, critic_accounts=[
            ("c1", [("gemini-4-argon", False, ("critic",))]),
            ("c2", [("gpt-6.1-terra", False, ("critic",))]),
            ("c3", [("gemini-4-argon", False, ("critic",))]),
        ])
    env.conn.execute(
        "UPDATE projects SET policy=? WHERE project_id='p1'",
        (json.dumps({"critic_model": "gemini-4-argon"}),))
    policy = load_policy()

    r1 = _tick(env, policy)
    critic_id = f"critic-t1-r1-{att['attempt_id']}"
    assert r1.critics_queued == [critic_id]
    assert json.loads(task_row(env, critic_id)["account_selector"]) == {
        "mode": "pool", "name": "pool:critic", "model": "gemini-4-argon"}
    catt1 = attempt_row(env, r1.dispatched["launched"][0])
    assert catt1["account_id"] == "c1"

    # INCONCLUSIVE triggers review retry; c2 lacks gemini-4-argon so exact c3 wins
    finish_fake_runner(env, catt1, json.dumps(verdict_for(
        "t1", 1, sha, verdict="INCONCLUSIVE", criterion_evidence={})))
    r2 = _tick(env, policy)
    retry_id = f"{critic_id}-1"
    assert r2.critics_queued == [retry_id]
    assert json.loads(task_row(env, retry_id)["account_selector"]) == {
        "mode": "exact", "id": "c3", "model": "gemini-4-argon"}
    catt2 = attempt_row(env, r2.dispatched["launched"][0])
    assert catt2["account_id"] == "c3"

    # When no untried account offers critic_model, retry keeps pool + model
    env.conn.execute(
        "UPDATE accounts SET enabled=0 WHERE account_id='c3'")
    env.conn.execute(
        "UPDATE tasks SET reviews_used=2 WHERE task_id='t1'")
    r3_queued = autopilot._queue_critics(
        env.conn, "p1", policy, env.clock.now())
    assert r3_queued == [f"{critic_id}-2"]
    assert json.loads(task_row(env, r3_queued[0])["account_selector"]) == {
        "mode": "pool", "name": "pool:critic", "model": "gemini-4-argon"}


# --------------------------------------------------------------------- AC-2

@pytest.mark.unit
@pytest.mark.parametrize("critic_model,acct_models,expected_wait", [
    ("gemini-4-argon", [("gpt-6.1-terra", False, ("critic",))], "pool-empty"),
    ("gemini-4-argon", [("gemini-4-argon", False, ("worker",))], "pool-empty"),
    ("gemini-4-argon", [("gemini-4-argon", True, ("critic",))], "pool-empty"),
    ("swe-2-high-lightning", [("swe-2-high-lightning", True, ("critic",))],
     "spend-refused"),
    ("unlisted-policy-model", [("unlisted-policy-model", False, ("critic",))],
     "spend-refused"),
])
def test_ac2_unauthorized_accounts_fail_closed_for_critic_model(
        env, critic_model, acct_models, expected_wait):
    """AC-2: pinned critic_model fails closed at dispatch when no account in
    the pool is authorized (unoffered, role-disallowed, paid at $0, or unlisted)."""
    _canon, _base, _seed, att, _sha = _verified_tier_b_submission(
        env, critic_accounts=[("c-unauth", acct_models)])
    env.conn.execute(
        "UPDATE projects SET policy=? WHERE project_id='p1'",
        (json.dumps({"critic_model": critic_model}),))
    policy = load_policy()

    r1 = _tick(env, policy)
    critic_id = f"critic-t1-r1-{att['attempt_id']}"
    assert r1.critics_queued == [critic_id]
    assert json.loads(task_row(env, critic_id)["account_selector"]) == {
        "mode": "pool", "name": "pool:critic", "model": critic_model}
    assert r1.dispatched["launched"] == []
    assert (critic_id, expected_wait) in r1.dispatched["waiting"]
    assert env.conn.execute(
        "SELECT COUNT(*) FROM attempts WHERE role='critic'"
    ).fetchone()[0] == 0


@pytest.mark.unit
def test_ac2_exact_retry_selector_fails_closed_when_account_loses_auth(env):
    """AC-2: a pinned critic_model on a review-retry exact selector fails
    closed at dispatch if the pinned account lacks authorization."""
    _canon, _base, _seed, att, sha = _verified_tier_b_submission(
        env, critic_accounts=[
            ("c1", [("gemini-4-argon", False, ("critic",))]),
            ("c2", [("gemini-4-argon", False, ("critic",))]),
        ])
    env.conn.execute(
        "UPDATE projects SET policy=? WHERE project_id='p1'",
        (json.dumps({"critic_model": "gemini-4-argon"}),))
    policy = load_policy()

    r1 = _tick(env, policy)
    critic_id = f"critic-t1-r1-{att['attempt_id']}"
    catt1 = attempt_row(env, r1.dispatched["launched"][0])
    assert catt1["account_id"] == "c1"

    # Mark c1 finished (non-dispatchable) and queue retry, then revoke c2's model
    env.conn.execute("UPDATE tasks SET status='delivered' WHERE task_id=?", (critic_id,))
    env.conn.execute("UPDATE tasks SET reviews_used=1 WHERE task_id='t1'")
    retry_id = autopilot._queue_critics(
        env.conn, "p1", policy, env.clock.now())[0]
    assert retry_id == f"{critic_id}-1"
    assert json.loads(task_row(env, retry_id)["account_selector"]) == {
        "mode": "exact", "id": "c2", "model": "gemini-4-argon"}

    # Revoke c2's catalog offering of gemini-4-argon before dispatch
    env.conn.execute(
        "DELETE FROM account_models WHERE account_id='c2'")
    accounts.sync_account_models(
        env.conn, "c2",
        {"gpt-6.1-terra": {"tier": "free", "paid": False, "roles": ["critic"]}},
        now=env.clock.now())
    res = scheduler.dispatch_pass(
        env.conn, "p1", {"fake": env.runner},
        now=env.clock.now(), policy=policy)
    assert res["launched"] == []
    assert (retry_id, "model-not-offered") in res["waiting"]


@pytest.mark.unit
def test_ac2_local_runner_catalog_model_authorization_unchanged(env):
    """AC-2: LocalRunner._catalog_model still authorizes matching catalog
    models and refuses unauthorized/unoffered pinned critic models."""
    _canon, _base, _seed, att, _sha = _verified_tier_b_submission(
        env, critic_accounts=[
            ("c-ok", [("gemini-4-argon", False, ("critic",))]),
        ])
    env.conn.execute(
        "UPDATE projects SET policy=? WHERE project_id='p1'",
        (json.dumps({"critic_model": "gemini-4-argon"}),))
    policy = load_policy()

    autopilot._queue_critics(env.conn, "p1", policy, env.clock.now())
    captured = {}

    class CaptureRunner:
        name = "fake"

        def start(self, packet):
            captured["packet"] = dict(packet)
            return "cap-1"

    res = scheduler.dispatch_pass(
        env.conn, "p1", {"fake": CaptureRunner()},
        now=env.clock.now(), policy=policy)
    assert len(res["launched"]) == 1
    packet = captured["packet"]
    assert packet["model"] == "gemini-4-argon"

    launcher = "opencode run -m opencode-go/{model} {packet}"
    assert LocalRunner._catalog_model(
        packet, launcher,
        {"models": {"gemini-4-argon": {
            "paid": False, "status": "available"}}}) == "gemini-4-argon"
    with pytest.raises(RuntimeError, match="not offered"):
        LocalRunner._catalog_model(
            packet, launcher,
            {"models": {"gpt-6.1-terra": {
                "paid": False, "status": "available"}}})
    with pytest.raises(RuntimeError, match="not authorized at dispatch"):
        LocalRunner._catalog_model(
            packet, launcher,
            {"manual": True, "authorized_model": "gpt-6.1-terra"})


# --------------------------------------------------------------------- AC-3

@pytest.mark.integration
def test_ac3_integration_tick_over_verified_tier_b_authorizes_policy_model(
        env):
    """AC-3 integration: one autopilot tick over a verified tier-B task
    creates a critic whose dispatch authorizes projects.policy['critic_model'],
    binds the model into attempt/packet, and advances to staged on PASS."""
    _canon, _base, _seed, att, sha = _verified_tier_b_submission(
        env, critic_accounts=[
            ("c-no", [("gpt-6.1-terra", False, ("critic",))]),
            ("c-yes", [("gemini-4-argon", False, ("critic",))]),
        ])
    env.conn.execute(
        "UPDATE projects SET policy=? WHERE project_id='p1'",
        (json.dumps({"critic_model": "gemini-4-argon"}),))
    policy = load_policy()

    launched_packets = []
    real_start = env.runner.start

    def recording_start(packet):
        launched_packets.append(dict(packet))
        return real_start(packet)

    env.runner.start = recording_start

    t1 = _tick(env, policy)
    critic_id = f"critic-t1-r1-{att['attempt_id']}"
    assert t1.critics_queued == [critic_id]
    critic_task = task_row(env, critic_id)
    assert critic_task["risk"] == "B"
    assert json.loads(critic_task["account_selector"]) == {
        "mode": "pool", "name": "pool:critic", "model": "gemini-4-argon"}

    assert len(t1.dispatched["launched"]) == 1
    catt_id = t1.dispatched["launched"][0]
    catt = attempt_row(env, catt_id)
    assert catt["task_id"] == critic_id
    assert catt["account_id"] == "c-yes"
    assert json.loads(catt["account_selector"]) == {
        "mode": "pool", "name": "pool:critic", "model": "gemini-4-argon"}

    assert len(launched_packets) == 1
    assert launched_packets[0]["model"] == "gemini-4-argon"

    auth_ev = env.conn.execute(
        "SELECT payload FROM events WHERE attempt_id=?"
        " AND kind='dispatch.authorized'", (catt_id,)).fetchone()
    assert auth_ev is not None
    assert json.loads(auth_ev["payload"])["model"] == "gemini-4-argon"

    res_ev = env.conn.execute(
        "SELECT payload FROM events WHERE attempt_id=?"
        " AND kind='attempt.reserved'", (catt_id,)).fetchone()
    assert res_ev is not None
    assert json.loads(res_ev["payload"])["model"] == "gemini-4-argon"

    finish_fake_runner(env, catt, json.dumps(verdict_for(
        "t1", 1, sha, criterion_evidence=evidence_for(env, _canon, sha))))
    t2 = _tick(env, policy)
    assert len(t2.verdicts_recorded) == 1
    assert t2.integrated == [
        {"task_id": "t1", "task_revision": 1, "staging_sha": sha}]
    assert task_row(env, "t1")["status"] == "staged"
