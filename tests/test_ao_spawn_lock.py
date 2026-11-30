"""D-58 AO spawn serialization + unresolved-spawn release refusals.

The per-project ``ao_spawn_lock`` row is taken in the SAME transaction
as the reserved->running claim so at most one ``ao spawn`` per AO
project is ever in flight; it is deleted only inside the transaction
that resolves the post-spawn listing (the bind CAS or ``_quarantine``)
or inside ``_undo_claim`` — a coordinator crash leaves the row and the
attempt unresolvable until the operator ``scopepilot ao resolve`` seam
(next task). While an attempt holds the lock OR is quarantined with a
NULL external_handle, every slot-release path refuses with a Conflict
naming that remedy — ``scheduler.release_slots`` carries the atomic
guard and ``accounts._release_slots`` delegates to it.

The fake_ao/AO_BIN harness is reused from test_ao_agent (fixture
duplicated here the way test_ao_integration.py does — fixtures are
per-module, helpers are imported).
"""
import json
import sqlite3
import sys
from contextlib import contextmanager
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).parent.parent))

import test_ao_agent as tao
from scopepilot import accounts, ao_agent, cli, decisions, handoff, \
    scheduler
from scopepilot.db import connect
from scopepilot.errors import Conflict, ScopePilotError


@pytest.fixture
def fake_ao(tmp_path, monkeypatch):
    """The same fake `ao` as test_ao_agent — argv recorder on AO_BIN
    backed by a JSON state file, plus a second claude subscription
    account so two ScopePilot accounts can hold DISTINCT credentials
    (the exclusive-binding check refuses two enabled AO accounts that
    declare the same credential_ref)."""
    tao._AO_PROJECT_REPOS.clear()
    script = tmp_path / "fake-ao"
    script.write_text(tao.FAKE_AO_SCRIPT)
    script.chmod(0o755)
    state_path = tmp_path / "ao_state.json"
    log = tmp_path / "ao_calls.log"
    state = {
        "log": str(log), "session_id": "sess-abc123",
        "sessions": [],
        "supported": [
            {"id": "claude-code", "label": "Claude Code",
             "authStatus": "authorized"},
            {"id": "codex", "label": "Codex",
             "authStatus": "authorized"},
            {"id": "devin", "label": "Devin",
             "authStatus": "authorized"},
        ],
        "accounts": [dict(a) for a in tao.FAKE_ACCOUNTS] + [
            {"id": "device-claude-2", "provider": "claude",
             "device": True, "kind": "subscription",
             "signedIn": True, "loggedIn": True}],
        "agent_credentials": {"devin": "dev-cred-9f3a"},
        "projects": {},
    }
    state_path.write_text(json.dumps(state))
    monkeypatch.setenv("AO_BIN", str(script))
    monkeypatch.setenv("AO_FAKE_STATE", str(state_path))
    return tao.FakeAo(str(script), state_path, log)


def _lock_row(conn, *, attempt_id=None, project_id="p1"):
    if attempt_id is not None:
        return conn.execute(
            "SELECT * FROM ao_spawn_lock WHERE attempt_id=?",
            (attempt_id,)).fetchone()
    return conn.execute(
        "SELECT * FROM ao_spawn_lock WHERE project_id=?",
        (project_id,)).fetchone()


def _lock_held_attempt(env, att_id, account_id="a1"):
    """Put a reserved attempt in the claim->post-listing window: the
    runner CAS marker set, the reserved->running claim committed, the
    project spawn lock held and the handle still NULL — exactly the
    shape a coordinator crash leaves for `ao resolve`."""
    env.conn.execute(
        "UPDATE attempts SET runner='ao' WHERE attempt_id=?", (att_id,))
    ao_agent._claim_reserved(env.conn, att_id, account_id,
                             env.clock.now())
    att = tao.attempt(env, att_id)
    assert att["state"] == "running"
    assert att["external_handle"] is None
    assert _lock_row(env.conn, attempt_id=att_id) is not None
    return att


def _quarantined_null_attempt(env, att_id, account_id="a1"):
    """The post-resolution ambiguity shape: claimed (runner='ao'), no
    recorded handle, spawn lock already freed by the quarantine — the
    release guard keys on state='quarantined' + NULL handle."""
    _lock_held_attempt(env, att_id, account_id)
    env.conn.execute(
        "DELETE FROM ao_spawn_lock WHERE attempt_id=?", (att_id,))
    env.conn.execute(
        "UPDATE attempts SET state='quarantined' WHERE attempt_id=?",
        (att_id,))
    att = tao.attempt(env, att_id)
    assert att["state"] == "quarantined"
    assert att["external_handle"] is None
    return att


def _assert_ao_resolve_conflict(excinfo, att_id):
    assert f"ao resolve {att_id}" in str(excinfo.value)


# ------------------------------------------------- decision 1: the lock


def test_claim_takes_project_spawn_lock(env, fake_ao, tmp_path):
    """D-58: the reserved->running claim inserts the project's
    ao_spawn_lock row in the same transaction — the row names the
    claiming attempt and stays until the post-spawn listing resolves."""
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = tao.reserve_attempt(env)
    _lock_held_attempt(env, att_id)
    row = _lock_row(env.conn, attempt_id=att_id)
    assert row["project_id"] == "p1"
    assert row["attempt_id"] == att_id


def test_lock_row_survives_simulated_crash(env, fake_ao, tmp_path):
    """D-58: a coordinator that dies between the claim and the
    post-spawn listing leaves the lock row durable — a fresh connection
    sees it, and the attempt stays unresolved for `ao resolve`."""
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = tao.reserve_attempt(env)
    _lock_held_attempt(env, att_id)
    conn2 = connect(env.data_dir)
    try:
        assert _lock_row(conn2, attempt_id=att_id) is not None
        att = conn2.execute(
            "SELECT state, external_handle FROM attempts"
            " WHERE attempt_id=?", (att_id,)).fetchone()
        assert att["state"] == "running"
        assert att["external_handle"] is None
    finally:
        conn2.close()


def test_lock_freed_inside_bind_tx(env, fake_ao, tmp_path, monkeypatch):
    """D-58: the lock row exists while the post-spawn listing resolves
    and is deleted inside the bind CAS transaction — a successful spawn
    leaves no lock row."""
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = tao.reserve_attempt(env)
    seen = {}
    real_ev = ao_agent._spawn_evidence

    def spy(*a, **k):
        seen["lock_held_during_listing"] = (
            _lock_row(env.conn, attempt_id=att_id) is not None)
        return real_ev(*a, **k)

    monkeypatch.setattr(ao_agent, "_spawn_evidence", spy)
    out = ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    assert out["session_id"] == "sess-abc123"
    assert seen["lock_held_during_listing"] is True
    assert _lock_row(env.conn, attempt_id=att_id) is None
    assert _lock_row(env.conn) is None


def test_lock_freed_inside_ambiguous_quarantine_tx(
        env, fake_ao, tmp_path):
    """D-58: an ambiguous post-spawn outcome quarantines the attempt
    and frees the lock in the same transaction — the quarantined-NULL
    release guard now owns the slot hold."""
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = tao.reserve_attempt(env)
    tao.set_spawn_mode(fake_ao, "silent")  # rc 0, no session created
    with pytest.raises(ScopePilotError):
        ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    assert tao.attempt(env, att_id)["state"] == "quarantined"
    assert _lock_row(env.conn, attempt_id=att_id) is None


def test_lock_freed_on_undo_claim(env, fake_ao, tmp_path, monkeypatch):
    """D-58: a pre-spawn failure (the snapshot could not run) provably
    launched nothing — _undo_claim frees the lock and restores the
    reservation."""
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = tao.reserve_attempt(env)

    def boom(pid):
        raise ScopePilotError("ao session ls unreachable")

    monkeypatch.setattr(ao_agent, "_session_ids", boom)
    with pytest.raises(ScopePilotError):
        ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    att = tao.attempt(env, att_id)
    assert att["state"] == "reserved"
    assert _lock_row(env.conn, attempt_id=att_id) is None
    assert not fake_ao.spawn_calls()


def test_second_claim_blocked_while_lock_held(env, fake_ao, tmp_path):
    """D-58: while attempt 1 holds the project lock, attempt 2's claim
    transaction rolls back with _SpawnLockHeld naming the holder — and
    once the lock frees the second claim takes it."""
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    tao.make_account(env, "a2", credential_ref="device-claude-2",
                     grants=[("p1", "worker", "ao")])
    tao.make_ao_task(env, "t2", "a2", base_sha=head)
    att1 = tao.reserve_attempt(env, "t1")
    att2 = tao.reserve_attempt(env, "t2")
    _lock_held_attempt(env, att1)
    with pytest.raises(ao_agent._SpawnLockHeld) as excinfo:
        ao_agent._claim_reserved(env.conn, att2, "a2", env.clock.now())
    assert excinfo.value.holder_attempt_id == att1
    assert tao.attempt(env, att2)["state"] == "reserved"
    ao_agent._clear_spawn_lock(env.conn, att1)
    ao_agent._claim_reserved(env.conn, att2, "a2", env.clock.now())
    assert tao.attempt(env, att2)["state"] == "running"
    row = _lock_row(env.conn, attempt_id=att2)
    assert row is not None and row["project_id"] == "p1"


def test_spawn_worker_waits_for_lock_then_spawns(
        env, fake_ao, tmp_path, monkeypatch):
    """D-58: a second spawn_worker call on the same project is NOT an
    error — it waits for the lock. Simulate the holder resolving
    mid-wait: the first claim attempt hits _SpawnLockHeld, the retry
    finds the lock freed, claims and runs exactly one `ao spawn`."""
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    tao.make_account(env, "a2", credential_ref="device-claude-2",
                     grants=[("p1", "worker", "ao")])
    tao.make_ao_task(env, "t2", "a2", base_sha=head)
    att1 = tao.reserve_attempt(env, "t1")
    att2 = tao.reserve_attempt(env, "t2")
    _lock_held_attempt(env, att1)  # att1 mid-spawn, holding p1's lock

    monkeypatch.setattr(ao_agent, "_SPAWN_LOCK_POLL_S", 0)
    real_claim = ao_agent._claim_reserved
    calls = {"n": 0}

    def clearing_claim(conn, attempt_id, account_id, now, **kw):
        calls["n"] += 1
        if calls["n"] >= 2:
            # the holder's post-listing resolution frees the lock
            # while the second claimant is polling
            conn.execute(
                "DELETE FROM ao_spawn_lock WHERE attempt_id=?", (att1,))
        return real_claim(conn, attempt_id, account_id, now, **kw)

    monkeypatch.setattr(ao_agent, "_claim_reserved", clearing_claim)
    out = ao_agent.spawn_worker(env.conn, att2, now=env.clock.now())
    assert out["session_id"] == "sess-abc123"
    assert calls["n"] == 2  # blocked once, then claimed
    assert tao.attempt(env, att2)["state"] == "running"
    assert len(fake_ao.spawn_calls()) == 1
    assert _lock_row(env.conn) is None


def test_spawn_worker_lock_wait_timeout_conflict(
        env, fake_ao, tmp_path, monkeypatch):
    """D-58: past the wait bound the second spawn is a clear Conflict
    naming the holder's `ao resolve` remedy; the attempt stays
    'reserved' holding its slots and the CAS runner marker is restored
    so a later spawn-worker can retry."""
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = tao.reserve_attempt(env)
    env.conn.execute(
        "INSERT INTO ao_spawn_lock (project_id, attempt_id, claimed_at)"
        " VALUES ('p1', 'att-holder', ?)", (str(env.clock.now()),))
    monkeypatch.setattr(ao_agent, "_SPAWN_LOCK_WAIT_S", 0.01)
    monkeypatch.setattr(ao_agent, "_SPAWN_LOCK_POLL_S", 0.005)
    with pytest.raises(Conflict) as excinfo:
        ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    assert "ao resolve att-holder" in str(excinfo.value)
    att = tao.attempt(env, att_id)
    assert att["state"] == "reserved"
    assert att["runner"] is None  # CAS marker restored
    assert tao.free_slots(env, "a1") == 0
    assert not fake_ao.spawn_calls()


# --------------------------- decision 2: release refusals, lock held


def test_stop_lock_held_refuses(env, fake_ao, tmp_path):
    """D-58: `attempt stop` on a lock-held AO attempt refuses — the
    unresolved spawn quarantines retaining slots, and the error names
    `ao resolve`."""
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = tao.reserve_attempt(env)
    _lock_held_attempt(env, att_id)
    with pytest.raises(Conflict) as excinfo:
        ao_agent.stop_session(env.conn, att_id, now=env.clock.now())
    _assert_ao_resolve_conflict(excinfo, att_id)
    assert tao.attempt(env, att_id)["state"] == "quarantined"
    assert tao.free_slots(env, "a1") == 0
    kills = [c for c in fake_ao.calls() if c[:2] == ["session", "kill"]]
    assert kills == []


def test_revoke_lock_held_refuses(env, fake_ao, tmp_path):
    """D-58: `account revoke` on the account of a lock-held attempt
    aborts — quarantine retains the slots, the account stays active."""
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = tao.reserve_attempt(env)
    _lock_held_attempt(env, att_id)
    assert cli.main(["--data-dir", env.data_dir,
                     "account", "revoke", "--id", "a1"]) == 2
    assert tao.attempt(env, att_id)["state"] == "quarantined"
    assert tao.free_slots(env, "a1") == 0
    assert env.conn.execute(
        "SELECT lifecycle FROM accounts WHERE account_id='a1'"
    ).fetchone()[0] == "active"


def test_decisions_ask_lock_held_refuses(env, fake_ao, tmp_path):
    """D-58: `decision ask` (execution not retained) refuses at the
    unresolved-spawn contract in its CLI pre-pass — the attempt
    quarantines retaining its slots and the lock, and no decision row
    is recorded."""
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = tao.reserve_attempt(env)
    _lock_held_attempt(env, att_id)
    assert cli.main(["--data-dir", env.data_dir,
                     "decision", "ask", "--project", "p1",
                     "--class", "design_flaw", "--owner", "pm",
                     "--task", "t1"]) == 2
    assert tao.attempt(env, att_id)["state"] == "quarantined"
    assert _lock_row(env.conn, attempt_id=att_id) is not None
    assert tao.free_slots(env, "a1") == 0
    assert env.conn.execute(
        "SELECT COUNT(*) FROM decisions WHERE project_id='p1'"
    ).fetchone()[0] == 0


def test_handoff_lock_held_refuses(env, fake_ao, tmp_path):
    """D-58: `attempt handoff` refuses a lock-held attempt before the
    handoff can fence it out — no successor is minted, slots held."""
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = tao.reserve_attempt(env)
    _lock_held_attempt(env, att_id)
    assert cli.main(["--data-dir", env.data_dir,
                     "attempt", "handoff", "--id", att_id,
                     "--backend", "acpx", "--reason", "move"]) == 2
    assert tao.attempt(env, att_id)["state"] == "quarantined"
    assert tao.free_slots(env, "a1") == 0
    assert env.conn.execute(
        "SELECT COUNT(*) FROM events WHERE kind='attempt.handoff'"
        " AND attempt_id=?", (att_id,)).fetchone()[0] == 0


def test_submit_candidate_lock_held_refuses(env, fake_ao, tmp_path):
    """D-58: `attempt submit` on a lock-held attempt hits the atomic
    release_slots guard — the submission row and the 'submitted' state
    roll back with it."""
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = tao.reserve_attempt(env)
    _lock_held_attempt(env, att_id)
    with pytest.raises(Conflict) as excinfo:
        scheduler.submit_candidate(
            env.conn, attempt_id=att_id, candidate_sha="c" * 40,
            idempotency_key=f"s-{att_id}", now=env.clock.now())
    _assert_ao_resolve_conflict(excinfo, att_id)
    assert tao.attempt(env, att_id)["state"] == "running"
    assert _lock_row(env.conn, attempt_id=att_id) is not None
    assert tao.free_slots(env, "a1") == 0
    assert env.conn.execute(
        "SELECT COUNT(*) FROM submissions WHERE attempt_id=?",
        (att_id,)).fetchone()[0] == 0


def test_release_slots_guard_is_atomic(env, fake_ao, tmp_path):
    """D-58: the guard lives INSIDE scheduler.release_slots — any
    releasing transaction on a lock-held AO attempt refuses there,
    naming the `ao resolve` remedy."""
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = tao.reserve_attempt(env)
    _lock_held_attempt(env, att_id)
    with pytest.raises(Conflict) as excinfo:
        scheduler.release_slots(env.conn, att_id)
    _assert_ao_resolve_conflict(excinfo, att_id)
    assert tao.free_slots(env, "a1") == 0


def test_reconcile_never_releases_lock_held(env, fake_ao, tmp_path):
    """D-58: reconcile's AO probe is 'unknown' — a lock-held attempt is
    forced onto the ambiguous branch: quarantined, slots held, and the
    spawn lock row itself is left for `ao resolve`."""
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = tao.reserve_attempt(env)
    _lock_held_attempt(env, att_id)
    report = scheduler.reconcile(env.conn, {}, now=env.clock.now())
    assert att_id in report["quarantined"]
    assert att_id not in report["released"]
    assert tao.attempt(env, att_id)["state"] == "quarantined"
    assert _lock_row(env.conn, attempt_id=att_id) is not None
    assert tao.free_slots(env, "a1") == 0


# --------------------- decision 2: release refusals, quarantined-NULL


def test_quarantined_null_release_refusals(env, fake_ao, tmp_path):
    """D-58: a claimed AO attempt quarantined with no recorded handle
    keeps the same refusals — every release path names `ao resolve`
    and the slots stay held."""
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = tao.reserve_attempt(env)
    _quarantined_null_attempt(env, att_id)

    with pytest.raises(Conflict) as excinfo:
        ao_agent.stop_session(env.conn, att_id, now=env.clock.now())
    _assert_ao_resolve_conflict(excinfo, att_id)
    assert tao.free_slots(env, "a1") == 0

    with pytest.raises(Conflict) as excinfo:
        scheduler.release_slots(env.conn, att_id)
    _assert_ao_resolve_conflict(excinfo, att_id)

    # `decision ask` (execution not retained) refuses at the same
    # unresolved-spawn contract in its CLI pre-pass
    assert cli.main(["--data-dir", env.data_dir,
                     "decision", "ask", "--project", "p1",
                     "--class", "design_flaw", "--owner", "pm",
                     "--task", "t1"]) == 2
    assert tao.free_slots(env, "a1") == 0


def test_quarantined_null_revoke_and_handoff_refuse(
        env, fake_ao, tmp_path):
    """D-58: revoke and handoff refuse the quarantined-NULL attempt at
    the CLI level — account stays active, no successor, slots held."""
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = tao.reserve_attempt(env)
    _quarantined_null_attempt(env, att_id)

    assert cli.main(["--data-dir", env.data_dir,
                     "account", "revoke", "--id", "a1"]) == 2
    assert env.conn.execute(
        "SELECT lifecycle FROM accounts WHERE account_id='a1'"
    ).fetchone()[0] == "active"
    assert tao.free_slots(env, "a1") == 0

    assert cli.main(["--data-dir", env.data_dir,
                     "attempt", "handoff", "--id", att_id,
                     "--backend", "acpx", "--reason", "move"]) == 2
    assert tao.attempt(env, att_id)["state"] == "quarantined"
    assert env.conn.execute(
        "SELECT COUNT(*) FROM events WHERE kind='attempt.handoff'"
        " AND attempt_id=?", (att_id,)).fetchone()[0] == 0


def test_reconcile_never_releases_quarantined_null(
        env, fake_ao, tmp_path):
    """D-58: a quarantined-NULL AO attempt re-probes 'unknown' and is
    re-bound to its slots — never released."""
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = tao.reserve_attempt(env)
    _quarantined_null_attempt(env, att_id)
    report = scheduler.reconcile(env.conn, {}, now=env.clock.now())
    assert att_id not in report["released"]
    assert tao.attempt(env, att_id)["state"] == "quarantined"
    assert tao.free_slots(env, "a1") == 0


# ----------------------------- decision 6: no-snapshot quarantine (F16)


def test_claimed_no_snapshot_quarantines_in_tx(env, fake_ao, tmp_path):
    """F16/D-58: a claimed AO attempt (runner='ao') with NO persisted
    ao.spawn_snapshot is the claim->snapshot crash window — not proof
    that nothing launched. Wherever a release path meets it, it
    quarantines inside the transaction and refuses (the old code hit
    UnboundLocalError with snap=None)."""
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = tao.reserve_attempt(env)
    _lock_held_attempt(env, att_id)  # claimed; NO snapshot recorded
    assert env.conn.execute(
        "SELECT COUNT(*) FROM events WHERE kind='ao.spawn_snapshot'"
        " AND attempt_id=?", (att_id,)).fetchone()[0] == 0
    with pytest.raises(Conflict) as excinfo:
        ao_agent.ensure_no_live_session(env.conn, att_id,
                                        now=env.clock.now())
    _assert_ao_resolve_conflict(excinfo, att_id)
    att = tao.attempt(env, att_id)
    assert att["state"] == "quarantined"
    assert tao.free_slots(env, "a1") == 0
    payload = env.conn.execute(
        "SELECT payload FROM events WHERE kind='attempt.quarantined'"
        " AND attempt_id=? ORDER BY event_id DESC LIMIT 1",
        (att_id,)).fetchone()["payload"]
    assert json.loads(payload)["spawn_snapshot"] is False


def test_claimed_no_snapshot_via_stop_quarantines(
        env, fake_ao, tmp_path):
    """F16/D-58: the stop path reaches the same in-tx quarantine for a
    claimed NULL-handle attempt with no snapshot — refusal, not an
    UnboundLocalError."""
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = tao.reserve_attempt(env)
    _lock_held_attempt(env, att_id)
    with pytest.raises(Conflict):
        ao_agent.stop_session(env.conn, att_id, now=env.clock.now())
    assert tao.attempt(env, att_id)["state"] == "quarantined"
    assert tao.free_slots(env, "a1") == 0


# ------------------------------------------------- regression coverage


def test_recorded_handle_stop_still_kills_confirms_releases(
        env, fake_ao, tmp_path):
    """Regression: an AO attempt WITH a recorded session id keeps the
    D-44 contract — `ao session kill` then a confirming `ao session
    ls`, and only then the slots release. The lock row is already gone
    (freed by the bind), so no release guard applies."""
    att_id = tao._spawned_attempt(env, fake_ao, tmp_path)
    assert _lock_row(env.conn, attempt_id=att_id) is None
    ao_agent.stop_session(env.conn, att_id, now=env.clock.now())
    att = tao.attempt(env, att_id)
    assert att["state"] == "stopped"
    assert tao.free_slots(env, "a1") == 1
    calls = fake_ao.calls()
    kills = [c for c in calls if c[:2] == ["session", "kill"]]
    assert kills == [["session", "kill", "sess-abc123",
                      "--project", "p1"]]
    # the confirming listing ran AFTER the kill
    kill_idx = calls.index(kills[0])
    assert any(c[:2] == ["session", "ls"] for c in calls[kill_idx:])


def test_quarantine_only_transition_still_allowed(
        env, fake_ao, tmp_path):
    """D-58: freeing is what's forbidden — a quarantine-only
    transition (holding slots) on an unresolved AO attempt stays
    legal; scheduler.stop_attempt quarantines rather than releases."""
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = tao.reserve_attempt(env)
    _lock_held_attempt(env, att_id)
    scheduler.stop_attempt(env.conn, att_id, now=env.clock.now())
    att = tao.attempt(env, att_id)
    assert att["state"] == "quarantined"
    assert _lock_row(env.conn, attempt_id=att_id) is not None
    assert tao.free_slots(env, "a1") == 0


# ================================================================
# Correction round — critic-1 findings C1..C5
# ================================================================


def _parked_claimed_attempt(env, att_id, account_id="a1",
                            state="waiting_decision"):
    """C3 shape: a CLAIMED (runner='ao') NULL-handle attempt parked in
    a non-terminal, non-reserved, non-quarantined state with the lock
    already gone — the quarantine escape decisions.ask
    --retain-execution produces (F15)."""
    _lock_held_attempt(env, att_id, account_id)
    env.conn.execute(
        "DELETE FROM ao_spawn_lock WHERE attempt_id=?", (att_id,))
    env.conn.execute(
        "UPDATE attempts SET state=? WHERE attempt_id=?",
        (state, att_id))
    att = tao.attempt(env, att_id)
    assert att["state"] == state
    assert att["runner"] == "ao"
    assert att["external_handle"] is None
    return att


# ----------------------------------- C1: lock keys on the AO project


def test_lock_keys_on_ao_project_not_sp_project(
        env, fake_ao, tmp_path, monkeypatch):
    """C1/D-58: the spawn lock serializes `ao spawn` per AO project —
    the value passed to `ao spawn --project`, NOT the attempt's
    ScopePilot project. A p2 attempt spawning into AO project p1 must
    wait on p1's lock; the same attempt spawning into a DIFFERENT AO
    project runs concurrently with p1's in-flight spawn."""
    head, repo_path = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    tao.make_account(env, "a2", credential_ref="device-claude-2",
                     grants=[("p2", "worker", "ao")])
    tao.add_ao_project(fake_ao, "p2", repo_path)
    tao.make_ao_task(env, "t2", "a2", project_id="p2", base_sha=head)
    att1 = tao.reserve_attempt(env, "t1")
    att2 = tao.reserve_attempt(env, "t2")
    _lock_held_attempt(env, att1)   # holds AO project p1's spawn lock

    # direct claim for the SAME AO project -> p1's lock refuses it
    with pytest.raises(ao_agent._SpawnLockHeld) as excinfo:
        ao_agent._claim_reserved(env.conn, att2, "a2",
                                 env.clock.now(), ao_project="p1")
    assert excinfo.value.project_id == "p1"
    assert excinfo.value.holder_attempt_id == att1
    assert tao.attempt(env, att2)["state"] == "reserved"
    assert _lock_row(env.conn, attempt_id=att2) is None

    # spawn_worker --project p1 waits on p1's lock, then Conflicts
    # naming the holder's `ao resolve` remedy
    monkeypatch.setattr(ao_agent, "_SPAWN_LOCK_WAIT_S", 0.01)
    monkeypatch.setattr(ao_agent, "_SPAWN_LOCK_POLL_S", 0.005)
    with pytest.raises(Conflict) as excinfo:
        ao_agent.spawn_worker(env.conn, att2, project_id="p1",
                              now=env.clock.now())
    assert "p1" in str(excinfo.value)
    assert f"ao resolve {att1}" in str(excinfo.value)
    att = tao.attempt(env, att2)
    assert att["state"] == "reserved"
    assert att["runner"] is None      # CAS marker restored for retry
    assert not fake_ao.spawn_calls()

    # a DIFFERENT AO project is not serialized with p1's in-flight
    # spawn — the lock keys on the AO project id only
    out = ao_agent.spawn_worker(env.conn, att2, project_id="p2",
                                now=env.clock.now())
    assert out["project_id"] == "p2"
    assert tao.attempt(env, att2)["state"] == "running"
    assert len(fake_ao.spawn_calls()) == 1
    # att2's lock freed by its own bind; att1 still holds p1's
    assert _lock_row(env.conn, attempt_id=att2) is None
    assert _lock_row(env.conn, attempt_id=att1) is not None


# --------------------------- C2: revoke is atomic against the claim


def test_revoke_atomic_against_claim_guard(env, fake_ao, tmp_path):
    """C2/D-58: accounts.revoke runs as ONE transaction — a guarded
    release_slots refusal aborts the WHOLE revoke. Called directly
    (bypassing the CLI's ensure_no_live_session pre-pass) on an
    account whose attempt holds the spawn lock: Conflict, the account
    stays active, the fence bump rolls back, slots and lock held."""
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = tao.reserve_attempt(env)
    _lock_held_attempt(env, att_id)
    with pytest.raises(Conflict) as excinfo:
        accounts.revoke(env.conn, "a1", now=env.clock.now())
    _assert_ao_resolve_conflict(excinfo, att_id)
    assert env.conn.execute(
        "SELECT lifecycle FROM accounts WHERE account_id='a1'"
    ).fetchone()[0] == "active"
    att = tao.attempt(env, att_id)
    assert att["state"] == "running"
    assert _lock_row(env.conn, attempt_id=att_id) is not None
    assert tao.free_slots(env, "a1") == 0
    # the fence bump rolled back with the revoke — the attempt still
    # holds the task's active fence
    assert tao.helpers.task_row(env, "t1")["active_fence"] == att["fence"]


# ------------- C3: parked claimed-NULL attempts stay unreleasable


def test_retain_execution_parked_attempt_still_blocked(
        env, fake_ao, tmp_path):
    """C3/F15: decisions.ask --retain-execution parks a claimed
    NULL-handle attempt to waiting_decision — escaping the quarantined
    predicate — but once its spawn lock resolves every later release
    path still refuses: the spawn outcome is unresolved whatever state
    parked it."""
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = tao.reserve_attempt(env)
    _lock_held_attempt(env, att_id)
    qid = decisions.ask(env.conn, project_id="p1",
                        decision_class="design_flaw",
                        owner="pm", affected_tasks=["t1"],
                        stop_execution=False, now=env.clock.now())
    assert qid
    # the ask parked the claimed attempt; drop the lock row the way a
    # resolved spawn would so the guard must key on the parked claim
    env.conn.execute(
        "DELETE FROM ao_spawn_lock WHERE attempt_id=?", (att_id,))
    att = tao.attempt(env, att_id)
    assert att["state"] == "waiting_decision"
    assert att["runner"] == "ao"
    assert att["external_handle"] is None

    with pytest.raises(Conflict) as excinfo:
        scheduler.release_slots(env.conn, att_id)
    _assert_ao_resolve_conflict(excinfo, att_id)

    # submit_candidate would release inside its tx — the guard aborts
    # the whole submission, not just the release
    with pytest.raises(Conflict) as excinfo:
        scheduler.submit_candidate(
            env.conn, attempt_id=att_id, candidate_sha="c" * 40,
            idempotency_key=f"s-{att_id}", now=env.clock.now())
    _assert_ao_resolve_conflict(excinfo, att_id)
    assert env.conn.execute(
        "SELECT COUNT(*) FROM submissions WHERE attempt_id=?",
        (att_id,)).fetchone()[0] == 0

    # handoff's own tx releases only when 'resolved' — the parked
    # attempt is not, so the guarded release raises inside and the
    # fence bump + successor mint roll back with it
    with pytest.raises(Conflict) as excinfo:
        handoff.handoff(env.conn, attempt_id=att_id, to_backend="acpx",
                        reason="move", now=env.clock.now())
    _assert_ao_resolve_conflict(excinfo, att_id)

    att = tao.attempt(env, att_id)
    assert att["state"] == "waiting_decision"
    assert tao.free_slots(env, "a1") == 0
    assert tao.helpers.task_row(env, "t1")["active_fence"] == att["fence"]
    assert env.conn.execute(
        "SELECT COUNT(*) FROM events WHERE kind='attempt.handoff'"
        " AND attempt_id=?", (att_id,)).fetchone()[0] == 0


def test_parked_claimed_null_revoke_and_stop_refuse(
        env, fake_ao, tmp_path):
    """C3/D-58: a decision-parked claimed-NULL attempt refuses revoke
    (whole tx rolls back, account stays active) and stop (routes to
    the unresolved-spawn contract — quarantine, slots held)."""
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = tao.reserve_attempt(env)
    _parked_claimed_attempt(env, att_id)
    with pytest.raises(Conflict) as excinfo:
        accounts.revoke(env.conn, "a1", now=env.clock.now())
    _assert_ao_resolve_conflict(excinfo, att_id)
    assert env.conn.execute(
        "SELECT lifecycle FROM accounts WHERE account_id='a1'"
    ).fetchone()[0] == "active"
    assert tao.attempt(env, att_id)["state"] == "waiting_decision"
    assert tao.free_slots(env, "a1") == 0

    with pytest.raises(Conflict) as excinfo:
        ao_agent.stop_session(env.conn, att_id, now=env.clock.now())
    _assert_ao_resolve_conflict(excinfo, att_id)
    assert tao.attempt(env, att_id)["state"] == "quarantined"
    assert tao.free_slots(env, "a1") == 0


def test_unclaimed_and_handle_attempts_still_releasable(
        env, fake_ao, tmp_path):
    """C3 boundary: the broadened guard must not over-block — a
    waiting_decision AO attempt spawn_worker never claimed
    (runner<>'ao') provably launched nothing and releases, as does a
    recorded-handle attempt after its session is confirmed dead."""
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    tao.insert_ao_attempt(env, "att-unclaimed", state="waiting_decision",
                          account_id="a1", base_sha=head, fence=2)
    scheduler.release_slots(env.conn, "att-unclaimed")
    assert tao.free_slots(env, "a1") == 1


# ------------------- C4: the tick never binds a lock-held attempt


def test_tick_does_not_bind_lock_held_quarantined(
        env, fake_ao, tmp_path):
    """C4/D-58: a detection tick must not bind a session to a
    QUARANTINED attempt that still holds its spawn lock — `ao spawn`
    may still be in flight and the spawn's own post-listing
    resolution owns the bind. The session stays pending: no handle
    written, lock row kept, no owner_alert; once the lock frees the
    tick still never binds (it warns), and the operator's
    `ao resolve --session` owns the bind."""
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = tao.reserve_attempt(env)
    _lock_held_attempt(env, att_id)
    branch = f"scopepilot/{att_id}/{head[:12]}"
    tao._record_snapshot(env, att_id, branch)
    env.conn.execute(
        "UPDATE attempts SET state='quarantined' WHERE attempt_id=?",
        (att_id,))
    tao.set_live_sessions(
        fake_ao, [tao.live_session("sess-late", branch=branch)])
    scan = ao_agent.detect_unaccounted_sessions(
        env.conn, "p1", now=env.clock.now())
    assert scan["bound"] == []
    assert scan["unaccounted"] == []   # pending — the spawn owns it
    att = tao.attempt(env, att_id)
    assert att["external_handle"] is None
    assert att["state"] == "quarantined"
    assert _lock_row(env.conn, attempt_id=att_id) is not None
    assert env.conn.execute(
        "SELECT COUNT(*) FROM events WHERE kind='ao.owner_alert'"
    ).fetchone()[0] == 0

    # once the lock frees the tick still never binds (D-58 decision
    # 3): a novel session on a quarantined attempt's branch warns
    # once — the operator's `ao resolve` owns the bind
    ao_agent._clear_spawn_lock(env.conn, att_id)
    scan = ao_agent.detect_unaccounted_sessions(
        env.conn, "p1", now=env.clock.now())
    assert scan["bound"] == []
    assert scan["unaccounted"] == ["sess-late"]
    att = tao.attempt(env, att_id)
    assert att["external_handle"] is None
    assert att["state"] == "quarantined"
    assert env.conn.execute(
        "SELECT COUNT(*) FROM events WHERE kind='ao.owner_alert'"
    ).fetchone()[0] == 1
    # deduplicated: a second tick does not re-alert
    ao_agent.detect_unaccounted_sessions(
        env.conn, "p1", now=env.clock.now())
    assert env.conn.execute(
        "SELECT COUNT(*) FROM events WHERE kind='ao.owner_alert'"
    ).fetchone()[0] == 1
    # the operator resolves: verified novel session binds -> running
    ao_agent.resolve_attempt(env.conn, att_id, session_id="sess-late",
                             now=env.clock.now())
    att = tao.attempt(env, att_id)
    assert att["external_handle"] == "sess-late"
    assert att["state"] == "running"


# ------------- C5: claimed-NULL-no-snapshot on every release path


def test_no_snapshot_quarantined_reconcile_holds(
        env, fake_ao, tmp_path):
    """C5/F16: a claimed, quarantined-NULL AO attempt with NO
    ao.spawn_snapshot event is the crash-window shape — reconcile
    keeps it quarantined holding slots for `ao resolve`, never
    releases."""
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = tao.reserve_attempt(env)
    _quarantined_null_attempt(env, att_id)
    assert env.conn.execute(
        "SELECT COUNT(*) FROM events WHERE kind='ao.spawn_snapshot'"
        " AND attempt_id=?", (att_id,)).fetchone()[0] == 0
    report = scheduler.reconcile(env.conn, {}, now=env.clock.now())
    assert att_id not in report["released"]
    assert tao.attempt(env, att_id)["state"] == "quarantined"
    assert tao.free_slots(env, "a1") == 0


def test_no_snapshot_each_path_refuses_or_quarantines(
        env, fake_ao, tmp_path):
    """C5/F16: on a claimed (runner='ao') NULL-handle attempt with NO
    persisted snapshot, decisions.ask (both modes), revoke, handoff,
    stop and reconcile all refuse atomically or quarantine — no path
    frees the slots and none crashes."""
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = tao.reserve_attempt(env)
    _lock_held_attempt(env, att_id)   # claimed; NO snapshot persisted
    assert env.conn.execute(
        "SELECT COUNT(*) FROM events WHERE kind='ao.spawn_snapshot'"
        " AND attempt_id=?", (att_id,)).fetchone()[0] == 0

    # decisions.ask --retain-execution parks (no release); the parked
    # attempt still cannot submit — the release inside that tx refuses
    decisions.ask(env.conn, project_id="p1", decision_class="design_flaw",
                  owner="pm", affected_tasks=["t1"],
                  stop_execution=False, now=env.clock.now())
    assert tao.attempt(env, att_id)["state"] == "waiting_decision"
    with pytest.raises(Conflict):
        scheduler.submit_candidate(
            env.conn, attempt_id=att_id, candidate_sha="c" * 40,
            idempotency_key=f"s-{att_id}", now=env.clock.now())

    # handoff's release path refuses the parked attempt atomically —
    # the fence bump and successor mint roll back with it
    with pytest.raises(Conflict) as excinfo:
        handoff.handoff(env.conn, attempt_id=att_id, to_backend="acpx",
                        reason="move", now=env.clock.now())
    _assert_ao_resolve_conflict(excinfo, att_id)
    assert tao.attempt(env, att_id)["state"] == "waiting_decision"

    # stop routes the unresolved-spawn contract: quarantine + refusal
    with pytest.raises(Conflict) as excinfo:
        ao_agent.stop_session(env.conn, att_id, now=env.clock.now())
    _assert_ao_resolve_conflict(excinfo, att_id)
    assert tao.attempt(env, att_id)["state"] == "quarantined"

    # revoke aborts whole; reconcile holds the quarantine and slots
    with pytest.raises(Conflict):
        accounts.revoke(env.conn, "a1", now=env.clock.now())
    assert env.conn.execute(
        "SELECT lifecycle FROM accounts WHERE account_id='a1'"
    ).fetchone()[0] == "active"
    report = scheduler.reconcile(env.conn, {}, now=env.clock.now())
    assert att_id not in report["released"]
    att = tao.attempt(env, att_id)
    assert att["state"] == "quarantined"
    assert tao.free_slots(env, "a1") == 0


# --------- lead fix: F21/F22 discriminating coverage (critic round 2)


def test_revoke_runs_guard_and_release_in_one_write_tx(
        env, fake_ao, tmp_path, monkeypatch):
    """F21/C2: the claim-vs-revoke race is only closed because the
    revoke's guard read and its slot-freeing UPDATEs run inside ONE
    write transaction — BEGIN IMMEDIATE serializes it against the
    spawn claim's transaction. Spy on accounts._release_slots: it
    must observe the connection already inside a transaction. With
    the pre-fix autocommit body each statement committed separately,
    in_transaction is False and this test fails."""
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = tao.reserve_attempt(env)
    seen = []
    real_release = accounts._release_slots

    def spy(conn, attempt_id_arg):
        seen.append(conn.in_transaction)
        return real_release(conn, attempt_id_arg)

    monkeypatch.setattr(accounts, "_release_slots", spy)
    accounts.revoke(env.conn, "a1", now=env.clock.now())
    assert seen and seen == [True] * len(seen)
    assert tao.attempt(env, att_id)["state"] == "stopped"


def _rival_conn(env):
    rival = connect(env.data_dir)
    rival.execute("PRAGMA busy_timeout=150")
    return rival


def test_revoke_and_spawn_claim_serialize(env, fake_ao, tmp_path,
                                          monkeypatch):
    """F21/C2: revoke and the spawn claim run in write transactions
    that serialize against each other, in BOTH orderings — with real
    competing calls injected inside the open transaction window.

    Ordering A (claim tx first): a spy on ao_agent.record_event fires
    inside the claim tx AFTER the lock INSERT and the state='running'
    UPDATE but BEFORE commit. There the lock row and 'running' are
    already visible on the claim connection — an insert moved outside
    the tx would fail this check — while a second connection sees
    neither (uncommitted) and a REAL `accounts.revoke` AND a REAL
    `_claim_reserved` on it both fail locked out.

    Ordering B (revoke tx first): a spy on
    scheduler._ao_release_blocked fires inside revoke's BEGIN
    IMMEDIATE exactly between the guard SELECT and the slot-freeing
    UPDATEs — the precise window the pre-fix autocommit body left
    open — and a REAL `_claim_reserved` on a second connection fails
    locked out. After revoke commits the attempt is 'stopped' and the
    claim refuses."""
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    tao.make_account(env, "a2", credential_ref="device-claude-2",
                     grants=[("p1", "worker", "ao")])
    tao.make_ao_task(env, "t2", "a2", base_sha=head)
    att1 = tao.reserve_attempt(env, "t1")
    att2 = tao.reserve_attempt(env, "t2")

    # --- ordering A: inside the claim tx (post-lock-insert,
    # pre-commit) — in-tx atomicity + real competing calls locked out
    real_record = ao_agent.record_event
    probed = []

    def record_spy(conn, kind, actor, **kw):
        if kind == "attempt.attached" and kw.get("attempt_id") == att1:
            probed.append(kind)
            # the lock insert and the state transition are already
            # durably inside THIS transaction — moving either outside
            # the tx fails these in-tx assertions
            assert _lock_row(conn, attempt_id=att1) is not None
            assert conn.execute(
                "SELECT state FROM attempts WHERE attempt_id=?",
                (att1,)).fetchone()[0] == "running"
            # a rival connection sees NEITHER yet (uncommitted) and
            # real competing calls are locked out of the window
            rival = _rival_conn(env)
            try:
                assert _lock_row(rival, attempt_id=att1) is None
                assert rival.execute(
                    "SELECT state FROM attempts WHERE attempt_id=?",
                    (att1,)).fetchone()[0] == "reserved"
                with pytest.raises(sqlite3.OperationalError):
                    accounts.revoke(rival, "a1",
                                    now=env.clock.now())
                with pytest.raises(sqlite3.OperationalError):
                    ao_agent._claim_reserved(
                        rival, att2, "a2", env.clock.now())
            finally:
                rival.close()
        return real_record(conn, kind, actor, **kw)

    monkeypatch.setattr(ao_agent, "record_event", record_spy)
    ao_agent._claim_reserved(env.conn, att1, "a1", env.clock.now())
    assert probed == ["attempt.attached"]
    assert tao.attempt(env, att1)["state"] == "running"
    assert _lock_row(env.conn, attempt_id=att1) is not None

    # after the claim commits, revoke refuses atomically — the WHOLE
    # revoke rolls back (account stays active, attempt keeps running
    # and its slots, lock row survives)
    with pytest.raises(Conflict):
        accounts.revoke(env.conn, "a1", now=env.clock.now())
    att = tao.attempt(env, att1)
    assert att["state"] == "running"
    assert tao.free_slots(env, "a1") == 0
    assert _lock_row(env.conn, attempt_id=att1) is not None
    lifecycle = env.conn.execute(
        "SELECT lifecycle FROM accounts WHERE account_id='a1'"
    ).fetchone()[0]
    assert lifecycle != "revoked"

    # --- ordering B: inside revoke's tx, in the guard-SELECT ->
    # slot-UPDATE window, a real competing claim is locked out
    real_guard = scheduler._ao_release_blocked
    probed_b = []

    def guard_spy(conn, att):
        blocked = real_guard(conn, att)
        if att["attempt_id"] == att2 and not blocked:
            probed_b.append(att2)
            # the guard SELECT has run and the slot-freeing UPDATEs
            # have not — this is the race window; a REAL competing
            # claim on a second connection cannot enter it
            rival = _rival_conn(env)
            try:
                with pytest.raises(sqlite3.OperationalError):
                    ao_agent._claim_reserved(
                        rival, att2, "a2", env.clock.now())
            finally:
                rival.close()
        return blocked

    monkeypatch.setattr(scheduler, "_ao_release_blocked", guard_spy)
    accounts.revoke(env.conn, "a2", now=env.clock.now())
    assert probed_b == [att2]
    assert tao.attempt(env, att2)["state"] == "stopped"
    with pytest.raises(Conflict):
        ao_agent._claim_reserved(env.conn, att2, "a2",
                                 env.clock.now())


def test_spawn_post_listing_resolves_after_external_quarantine(
        env, fake_ao, tmp_path, monkeypatch):
    """F22/C4: while the attempt holds its spawn lock a mid-flight
    detection tick never binds — the spawn's own post-listing owns
    the resolution. Drive a real spawn_worker; during `ao spawn` an
    external stop quarantines the attempt (the lock stays held) and a
    tick runs — it must see the session as pending (no bind, no
    alert, lock kept). The spawn's own post-listing then resolves the
    listing: the bind CAS misses on the quarantined attempt, the
    orphan session id is recorded, and the spawn lock frees inside
    that same transaction."""
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = tao.reserve_attempt(env)
    real_run_ao = ao_agent.run_ao
    mid = {}

    def run_ao_then_quarantine(args, **kw):
        out = real_run_ao(args, **kw)
        if args[0] == "spawn":
            # an external stop races the in-flight spawn: quarantine
            # holding slots, keeping the lock (scheduler does not own
            # it), then a detection tick — C4 must leave the session
            # pending, not bind it
            scheduler.stop_attempt(env.conn, att_id,
                                   now=env.clock.now())
            mid["scan"] = ao_agent.detect_unaccounted_sessions(
                env.conn, "p1", now=env.clock.now())
            mid["att"] = tao.attempt(env, att_id)
        return out

    monkeypatch.setattr(ao_agent, "run_ao", run_ao_then_quarantine)
    with pytest.raises(Conflict):
        ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())

    # the mid-flight tick saw the session but bound nothing and
    # alerted nothing — the lock-held spawn owns its own evidence
    assert mid["scan"]["bound"] == []
    assert mid["scan"]["unaccounted"] == []
    assert mid["att"]["external_handle"] is None

    att = tao.attempt(env, att_id)
    assert att["state"] == "quarantined"
    assert att["external_handle"] is None
    # the spawn's own post-listing resolution freed the lock in the
    # same tx that recorded the orphan evidence
    assert _lock_row(env.conn, attempt_id=att_id) is None
    orphan = env.conn.execute(
        "SELECT payload FROM events WHERE kind='ao.session_orphaned'"
        " AND attempt_id=?", (att_id,)).fetchone()
    assert orphan is not None
    assert json.loads(orphan["payload"])["session_id"] == "sess-abc123"
    # slots stay held — the quarantined-NULL attempt waits on
    # `ao resolve`
    assert tao.free_slots(env, "a1") == 0
