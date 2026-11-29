"""D-58 decisions 3/4/5: warn-only detection tick + `ao resolve`.

Decision 3: ``detect_unaccounted_sessions`` NEVER binds — binding
happens only in ``spawn_worker``'s post-spawn listing or via the
operator seam ``scopepilot ao resolve ATTEMPT``. The tick keeps only
the pending suppression for a still-in-flight spawn's own session;
everything else produces one deduplicated ``ao.owner_alert`` per
unrecorded live session id — including a novel session on a
quarantined attempt's ``scopepilot/`` branch (F4).

Decision 4: ``ao resolve`` is the ONLY resolution path for a
lock-held or quarantined-NULL AO attempt. ``--session ID`` verifies
the id against a FRESH ``ao session ls`` plus the persisted
``ao.spawn_snapshot`` before_ids, then binds under CAS — 'running'
while fence+account are current, else 'quarantined' with the handle
recorded. ``--none`` requires ZERO live sessions on the attempt's
branch not proven to be the attempt's own (M9F AC-1 — baseline ids,
orchestrator roles and terminated rows prove nothing), then in one transaction drops the lock,
stops the attempt and releases its slots (the F18/A5 deadlock fix).

Decision 5: a stop of a resolve-bound attempt routes through the
existing ``ensure_session_dead`` kill+confirm contract; a kill that
fails or a session still listed keeps quarantine and slots (F6/A2).

The fake_ao/AO_BIN harness is reused via ``import test_ao_agent``
(the way test_ao_spawn_lock.py and test_ao_integration.py do it).
"""
import io
import json
import os
import shutil
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).parent.parent))

import test_ao_agent as tao
import test_ao_spawn_lock as tsl
from scopepilot import ao_agent, cli, db, scheduler
from scopepilot.errors import Conflict, ScopePilotError


@pytest.fixture
def fake_ao(tmp_path, monkeypatch):
    """The same fake `ao` as test_ao_agent/test_ao_spawn_lock."""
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


def _branch(att_id, head):
    """The dedicated --branch spawn_worker passes for an attempt."""
    return f"scopepilot/{att_id}/{head[:12]}"


def _lock_row(conn, att_id):
    return conn.execute(
        "SELECT 1 FROM ao_spawn_lock WHERE attempt_id=?",
        (att_id,)).fetchone()


def _alerts(env, pid="p1"):
    return [json.loads(r["payload"])["session_id"] for r in
            env.conn.execute(
                "SELECT payload FROM events"
                " WHERE kind='ao.owner_alert' AND project_id=?",
                (pid,))]


def _quarantined_attempt(env, fake_ao, tmp_path, *, snapshot=True):
    """The unresolved-spawn shape `ao resolve` exists for: claimed,
    quarantined, NULL handle, (optionally) a persisted snapshot and a
    novel live session sitting on its dedicated branch."""
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = tao.reserve_attempt(env)
    tsl._quarantined_null_attempt(env, att_id)
    branch = _branch(att_id, head)
    if snapshot:
        tao._record_snapshot(env, att_id, branch)
    return att_id, branch


# ------------------------- decision 3: the tick never binds


def test_tick_never_binds_novel_session_on_quarantined_branch(
        env, fake_ao, tmp_path):
    """D-58 (3): a NOVEL session on a quarantined attempt's dedicated
    branch produces ao.owner_alert — never external_handle (the old
    candidate/bind pass would have bound it)."""
    att_id, branch = _quarantined_attempt(env, fake_ao, tmp_path)
    tao.set_live_sessions(fake_ao, [
        tao.live_session("sess-late", branch=branch)])
    st = ao_agent.status(env.conn, "p1", now=env.clock.now())
    assert st["bound_sessions"] == []
    assert st["unaccounted_sessions"] == ["sess-late"]
    att = tao.attempt(env, att_id)
    assert att["external_handle"] is None
    assert att["state"] == "quarantined"
    assert _alerts(env) == ["sess-late"]
    # deduplicated: the second tick lists it again but warns once
    st = ao_agent.status(env.conn, "p1", now=env.clock.now())
    assert st["unaccounted_sessions"] == ["sess-late"]
    assert env.conn.execute(
        "SELECT COUNT(*) FROM events WHERE kind='ao.owner_alert'"
    ).fetchone()[0] == 1


def test_tick_pending_suppression_for_inflight_spawn(
        env, fake_ao, tmp_path):
    """D-58 (3): the ONE suppression survives — a novel session on a
    lock-held attempt's branch inside the resolve window is PENDING
    (the spawn's own post-listing owns the bind): no alert, no bind."""
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = tao.reserve_attempt(env)
    tsl._lock_held_attempt(env, att_id)
    branch = _branch(att_id, head)
    tao._record_snapshot(env, att_id, branch)
    tao.set_live_sessions(fake_ao, [
        tao.live_session("sess-late", branch=branch)])
    scan = ao_agent.detect_unaccounted_sessions(
        env.conn, "p1", now=env.clock.now())
    assert scan["bound"] == []
    assert scan["unaccounted"] == []
    att = tao.attempt(env, att_id)
    assert att["external_handle"] is None
    assert _lock_row(env.conn, att_id) is not None
    assert _alerts(env) == []


def test_tick_novel_session_on_running_attempt_without_lock_warns(
        env, fake_ao, tmp_path):
    """D-58 (3): the pending suppression needs an in-flight spawn — a
    claimed 'running' attempt holding NO lock warns even inside the
    resolve window."""
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = tao.reserve_attempt(env)
    branch = _branch(att_id, head)
    env.conn.execute(
        "UPDATE attempts SET state='running', runner='ao',"
        " external_handle=NULL WHERE attempt_id=?", (att_id,))
    tao._record_snapshot(env, att_id, branch)
    tao.set_live_sessions(fake_ao, [
        tao.live_session("sess-late", branch=branch)])
    # A fresh snapshot without a lock is not proof of an in-flight spawn.
    scan = ao_agent.detect_unaccounted_sessions(
        env.conn, "p1", now=env.clock.now())
    assert scan["bound"] == [] and scan["unaccounted"] == ["sess-late"]
    # The alert remains deduplicated after the window.
    env.clock.advance(3600)
    st = ao_agent.status(env.conn, "p1", now=env.clock.now())
    assert st["unaccounted_sessions"] == ["sess-late"]
    assert tao.attempt(env, att_id)["external_handle"] is None
    assert _alerts(env) == ["sess-late"]


# ------------------------- decision 4: ao resolve --session


def test_resolve_session_binds_running(env, fake_ao, tmp_path):
    """D-58 (4): `ao resolve --session` on a quarantined-NULL attempt
    binds the verified novel session and resolves to 'running' while
    fence+account are current — recording ao.session_bound via
    'ao resolve'."""
    att_id, branch = _quarantined_attempt(env, fake_ao, tmp_path)
    tao.set_live_sessions(fake_ao, [
        tao.live_session("sess-late", branch=branch)])
    out = ao_agent.resolve_attempt(
        env.conn, att_id, session_id="sess-late", now=env.clock.now())
    assert out == {"attempt_id": att_id, "resolution": "bound",
                   "session_id": "sess-late", "state": "running"}
    att = tao.attempt(env, att_id)
    assert att["state"] == "running"
    assert att["external_handle"] == "sess-late"
    assert tao.free_slots(env, "a1") == 0  # running keeps its slots
    ev = env.conn.execute(
        "SELECT payload FROM events WHERE kind='ao.session_bound'"
        " AND attempt_id=?", (att_id,)).fetchone()
    assert ev is not None
    payload = json.loads(ev["payload"])
    assert payload["session_id"] == "sess-late"
    assert payload["via"] == "ao resolve"


def test_resolve_session_on_lock_held_attempt(env, fake_ao, tmp_path):
    """D-58 (4): a lock-held attempt (the crash window) resolves the
    same way — the lock row is deleted inside the bind transaction."""
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = tao.reserve_attempt(env)
    tsl._lock_held_attempt(env, att_id)
    env.clock.advance(181)
    env.conn.execute("UPDATE ao_spawn_lock SET owner_start='0', spawn_pid=?, spawn_start='0', spawn_pid_ns=? WHERE attempt_id=?", (os.getpid(), ao_agent._pid_ns_link("self"), att_id))
    branch = _branch(att_id, head)
    tao._record_snapshot(env, att_id, branch)
    tao.set_live_sessions(fake_ao, [
        tao.live_session("sess-late", branch=branch)])
    out = ao_agent.resolve_attempt(
        env.conn, att_id, session_id="sess-late", now=env.clock.now())
    assert out["state"] == "running"
    att = tao.attempt(env, att_id)
    assert att["external_handle"] == "sess-late"
    assert _lock_row(env.conn, att_id) is None


def test_resolve_session_stale_fence_keeps_quarantine(
        env, fake_ao, tmp_path):
    """D-58 (4): fence revoked before the resolve (stop/handoff raced
    the spawn) — the handle is recorded as evidence but the attempt
    keeps its quarantine; it is never resurrected to 'running'."""
    att_id, branch = _quarantined_attempt(env, fake_ao, tmp_path)
    env.conn.execute(  # what stop/handoff does to the fence
        "INSERT INTO fences (created_at) VALUES (?)",
        (str(env.clock.now()),))
    env.conn.execute(
        "UPDATE tasks SET active_fence=(SELECT max(fence) FROM fences)"
        " WHERE task_id='t1'")
    tao.set_live_sessions(fake_ao, [
        tao.live_session("sess-late", branch=branch)])
    out = ao_agent.resolve_attempt(
        env.conn, att_id, session_id="sess-late", now=env.clock.now())
    assert out["state"] == "quarantined"
    att = tao.attempt(env, att_id)
    assert att["state"] == "quarantined"
    assert att["external_handle"] == "sess-late"
    assert tao.free_slots(env, "a1") == 0


def test_resolve_session_refuses_every_unverified_id(
        env, fake_ao, tmp_path):
    """D-58 (4): each verification failure is a Conflict and NOTHING
    is written — absent from the listing, terminated, orchestrator
    role, wrong branch, wrong harness, or present in before_ids."""
    att_id, branch = _quarantined_attempt(env, fake_ao, tmp_path)
    tao._record_snapshot(  # re-record with a baseline holding sess-old
        env, att_id, branch, before=["sess-old"])
    tao.set_live_sessions(fake_ao, [
        tao.live_session("sess-late", branch=branch),
        tao.live_session("sess-dead", branch=branch, terminated=True),
        tao.live_session("sess-orch", branch=branch,
                         role="orchestrator"),
        tao.live_session("sess-other-branch",
                         branch="scopepilot/other/deadbeef1234"),
        tao.live_session("sess-wrong-harness", branch=branch,
                         harness="droid"),
        tao.live_session("sess-old", branch=branch)])
    for sid in ("sess-missing", "sess-dead", "sess-orch",
                "sess-other-branch", "sess-wrong-harness", "sess-old"):
        with pytest.raises(Conflict) as excinfo:
            ao_agent.resolve_attempt(
                env.conn, att_id, session_id=sid, now=env.clock.now())
        assert sid in str(excinfo.value)
        att = tao.attempt(env, att_id)
        assert att["state"] == "quarantined"
        assert att["external_handle"] is None
    assert env.conn.execute(
        "SELECT COUNT(*) FROM events WHERE kind='ao.session_bound'"
    ).fetchone()[0] == 0


def test_resolve_session_refuses_session_recorded_elsewhere(
        env, fake_ao, tmp_path):
    """D-58 (4): a session id already recorded on ANOTHER attempt can
    never be bound twice."""
    att_id, branch = _quarantined_attempt(env, fake_ao, tmp_path)
    tao.make_account(env, "a2", credential_ref="device-claude-2",
                     grants=[("p1", "worker", "ao")])
    tao.make_ao_task(env, "t2", "a2")
    tao.insert_ao_attempt(env, "att-other", task_id="t2",
                          state="running", account_id="a2", fence=2)
    env.conn.execute(
        "UPDATE attempts SET external_handle='sess-late'"
        " WHERE attempt_id='att-other'")
    tao.set_live_sessions(fake_ao, [
        tao.live_session("sess-late", branch=branch)])
    with pytest.raises(Conflict):
        ao_agent.resolve_attempt(
            env.conn, att_id, session_id="sess-late",
            now=env.clock.now())
    assert tao.attempt(env, att_id)["external_handle"] is None


def test_resolve_session_missing_snapshot_fails_closed(
        env, fake_ao, tmp_path):
    """D-58 (4): without the persisted ao.spawn_snapshot novelty is
    unverifiable — --session refuses even when a matching live session
    exists."""
    att_id, branch = _quarantined_attempt(
        env, fake_ao, tmp_path, snapshot=False)
    tao.set_live_sessions(fake_ao, [
        tao.live_session("sess-late", branch=branch)])
    with pytest.raises(Conflict) as excinfo:
        ao_agent.resolve_attempt(
            env.conn, att_id, session_id="sess-late",
            now=env.clock.now())
    assert "snapshot" in str(excinfo.value)
    att = tao.attempt(env, att_id)
    assert att["state"] == "quarantined"
    assert att["external_handle"] is None


def test_resolve_eligibility_refusals(env, fake_ao, tmp_path):
    """D-58 (4): the seam exists ONLY for backend='ao' + NULL handle +
    (quarantined OR lock-held) — every other shape is a Conflict and
    no verification listing even runs."""
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = tao.reserve_attempt(env)

    # a recorded-handle attempt has nothing to resolve
    tao.insert_ao_attempt(env, "att-bound", task_id="t1",
                          state="running", account_id="a1", fence=2)
    env.conn.execute(
        "UPDATE attempts SET external_handle='sess-x'"
        " WHERE attempt_id='att-bound'")
    with pytest.raises(Conflict):
        ao_agent.resolve_attempt(env.conn, "att-bound",
                                 session_id="sess-y",
                                 now=env.clock.now())

    # a reserved attempt holds no lock and is not quarantined
    with pytest.raises(Conflict):
        ao_agent.resolve_attempt(env.conn, att_id, session_id="sess-y",
                                 now=env.clock.now())
    # a claimed 'running' attempt without the lock is not eligible
    env.conn.execute(
        "UPDATE attempts SET state='running', runner='ao'"
        " WHERE attempt_id=?", (att_id,))
    with pytest.raises(Conflict):
        ao_agent.resolve_attempt(env.conn, att_id, session_id="sess-y",
                                 now=env.clock.now())
    # a decision-parked claimed-NULL attempt: not quarantined, no lock
    env.conn.execute(
        "UPDATE attempts SET state='waiting_decision'"
        " WHERE attempt_id=?", (att_id,))
    with pytest.raises(Conflict):
        ao_agent.resolve_attempt(env.conn, att_id, session_id="sess-y",
                                 now=env.clock.now())
    # a non-ao backend attempt is not eligible either
    tao.helpers.make_task(env, "t2", selector=tao.helpers.exact("a1"),
                          backend="fake")
    tao.insert_ao_attempt(env, "att-fake", task_id="t2",
                          state="quarantined", account_id="a1",
                          backend="fake")
    with pytest.raises(Conflict):
        ao_agent.resolve_attempt(env.conn, "att-fake",
                                 session_id="sess-y",
                                 now=env.clock.now())
    assert not fake_ao.calls()


# ------------------------- decision 4: ao resolve --none


def test_resolve_none_releases_slots(env, fake_ao, tmp_path):
    """D-58 (4)/F18-A5: `ao resolve --none` on a quarantined-NULL
    attempt whose fresh listing shows ZERO live sessions on its
    branch stops the attempt and releases its slots in one
    transaction — the only release path this shape has."""
    att_id, branch = _quarantined_attempt(env, fake_ao, tmp_path)
    tao.set_live_sessions(fake_ao, [])
    out = ao_agent.resolve_attempt(env.conn, att_id, none=True,
                                   now=env.clock.now())
    assert out == {"attempt_id": att_id, "resolution": "none",
                   "state": "stopped"}
    att = tao.attempt(env, att_id)
    assert att["state"] == "stopped"
    assert tao.free_slots(env, "a1") == 1
    # the pending intent is abandoned — a reconcile must not re-hold
    # the freed slots as a pending quarantine
    intent = env.conn.execute(
        "SELECT status FROM dispatch_intents WHERE attempt_id=?",
        (att_id,)).fetchone()
    assert intent["status"] == "abandoned"
    assert env.conn.execute(
        "SELECT payload FROM events WHERE kind='ao.resolved'"
        " AND attempt_id=?", (att_id,)).fetchone() is not None
    report = scheduler.reconcile(env.conn, {}, now=env.clock.now())
    assert att_id not in report["quarantined"]
    assert tao.free_slots(env, "a1") == 1


def test_resolve_none_clears_lock_row(env, fake_ao, tmp_path):
    """D-58 (4): --none on a lock-held attempt drops the lock row in
    the same transaction — the project's spawn serialization frees."""
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = tao.reserve_attempt(env)
    tsl._lock_held_attempt(env, att_id)
    env.clock.advance(181)
    env.conn.execute("UPDATE ao_spawn_lock SET owner_start='0', spawn_pid=?, spawn_start='0', spawn_pid_ns=? WHERE attempt_id=?", (os.getpid(), ao_agent._pid_ns_link("self"), att_id))
    tao._record_snapshot(env, att_id, _branch(att_id, head))
    tao.set_live_sessions(fake_ao, [])
    out = ao_agent.resolve_attempt(env.conn, att_id, none=True,
                                   now=env.clock.now())
    assert out["state"] == "stopped"
    assert _lock_row(env.conn, att_id) is None
    assert tao.free_slots(env, "a1") == 1


def test_resolve_none_novel_session_conflict_names_ids(
        env, fake_ao, tmp_path):
    """D-58 (4): a novel session on the attempt's branch in the fresh
    listing refuses --none, naming the ids — nothing is written."""
    att_id, branch = _quarantined_attempt(env, fake_ao, tmp_path)
    tao.set_live_sessions(fake_ao, [
        tao.live_session("sess-n1", branch=branch),
        tao.live_session("sess-n2", branch=branch)])
    with pytest.raises(Conflict) as excinfo:
        ao_agent.resolve_attempt(env.conn, att_id, none=True,
                                 now=env.clock.now())
    assert "sess-n1" in str(excinfo.value)
    assert "sess-n2" in str(excinfo.value)
    att = tao.attempt(env, att_id)
    assert att["state"] == "quarantined"
    assert att["external_handle"] is None
    assert tao.free_slots(env, "a1") == 0


def test_resolve_none_blocks_unproven_same_branch_sessions(
        env, fake_ao, tmp_path):
    """M9F AC-1/D-58 (4): --none refuses while ANY live session on the
    attempt's branch is not proven to be the attempt's own. A session
    in the pre-spawn baseline only proves it predates this spawn — NOT
    that it belongs to this attempt — and an orchestrator-role row
    proves nothing either: both block. Terminated same-branch rows also
    block; only sessions on other branches are ignored."""
    att_id, branch = _quarantined_attempt(env, fake_ao, tmp_path)
    env.conn.execute("DELETE FROM events WHERE kind='ao.spawn_snapshot'"
                     " AND attempt_id=?", (att_id,))
    tao._record_snapshot(env, att_id, branch, before=["sess-old"])
    tao.set_live_sessions(fake_ao, [
        tao.live_session("sess-old", branch=branch),  # baseline
        tao.live_session("sess-foreign", branch="ao/foreign/root")])
    with pytest.raises(Conflict, match="sess-old"):
        ao_agent.resolve_attempt(env.conn, att_id, none=True,
                                 now=env.clock.now())
    assert tao.attempt(env, att_id)["state"] == "quarantined"
    assert tao.free_slots(env, "a1") == 0
    # an orchestrator-role row on the same branch blocks too
    tao.set_live_sessions(fake_ao, [
        tao.live_session("sess-orch", branch=branch,
                         role="orchestrator")])
    with pytest.raises(Conflict, match="sess-orch"):
        ao_agent.resolve_attempt(env.conn, att_id, none=True,
                                 now=env.clock.now())
    assert tao.free_slots(env, "a1") == 0
    # A terminated row still lacks proof of ownership.
    tao.set_live_sessions(fake_ao, [
        tao.live_session("sess-foreign", branch="ao/foreign/root"),
        tao.live_session("sess-dead", branch=branch, terminated=True)])
    with pytest.raises(Conflict, match="sess-dead"):
        ao_agent.resolve_attempt(env.conn, att_id, none=True, now=env.clock.now())
    assert tao.free_slots(env, "a1") == 0
    tao.set_live_sessions(fake_ao, [tao.live_session("sess-foreign", branch="ao/foreign/root")])
    out = ao_agent.resolve_attempt(env.conn, att_id, none=True, now=env.clock.now())
    assert out["state"] == "stopped"
    assert tao.free_slots(env, "a1") == 1


def test_resolve_none_missing_snapshot_fails_closed(
        env, fake_ao, tmp_path):
    """D-58 (4)/F16: no persisted snapshot — the branch is derived
    from the attempt's recorded base/checkpoint and --none refuses
    while ANY live session sits on it (every row is unproven without
    a baseline), resolving only on a clean listing."""
    att_id, branch = _quarantined_attempt(
        env, fake_ao, tmp_path, snapshot=False)
    tao.set_live_sessions(fake_ao, [
        tao.live_session("sess-late", branch=branch)])
    with pytest.raises(Conflict) as excinfo:
        ao_agent.resolve_attempt(env.conn, att_id, none=True,
                                 now=env.clock.now())
    assert "sess-late" in str(excinfo.value)
    assert tao.attempt(env, att_id)["state"] == "quarantined"
    assert tao.free_slots(env, "a1") == 0
    # a session on a DIFFERENT branch is not the attempt's — the clean
    # listing resolves
    tao.set_live_sessions(fake_ao, [
        tao.live_session("sess-foreign", branch="ao/foreign/root")])
    out = ao_agent.resolve_attempt(env.conn, att_id, none=True,
                                   now=env.clock.now())
    assert out["state"] == "stopped"
    assert tao.free_slots(env, "a1") == 1


def test_resolve_requires_session_or_none(env, fake_ao, tmp_path):
    """D-58 (4): bare resolve_attempt with neither selector is a
    Conflict — an explicit operator choice is required."""
    att_id, _ = _quarantined_attempt(env, fake_ao, tmp_path)
    with pytest.raises(Conflict):
        ao_agent.resolve_attempt(env.conn, att_id,
                                 now=env.clock.now())
    assert tao.attempt(env, att_id)["state"] == "quarantined"


# ------------------- decision 5: stop of a resolve-bound attempt


def test_stop_resolve_bound_attempt_kills_confirms_releases(
        env, fake_ao, tmp_path):
    """D-58 (5): an attempt whose session was bound by `ao resolve`
    keeps the D-44 stop contract — `ao session kill`, then a
    confirming `ao session ls`, then release."""
    att_id, branch = _quarantined_attempt(env, fake_ao, tmp_path)
    tao.set_live_sessions(fake_ao, [
        tao.live_session("sess-late", branch=branch)])
    ao_agent.resolve_attempt(env.conn, att_id, session_id="sess-late",
                             now=env.clock.now())
    calls_before = len(fake_ao.calls())
    ao_agent.stop_session(env.conn, att_id, now=env.clock.now())
    att = tao.attempt(env, att_id)
    assert att["state"] == "stopped"
    assert tao.free_slots(env, "a1") == 1
    calls = fake_ao.calls()[calls_before:]
    kills = [c for c in calls if c[:2] == ["session", "kill"]]
    assert kills == [["session", "kill", "sess-late",
                      "--project", "p1"]]
    kill_idx = calls.index(kills[0])
    assert any(c[:2] == ["session", "ls"] for c in calls[kill_idx:])


def test_stop_resolve_bound_zombie_keeps_quarantine(
        env, fake_ao, tmp_path, monkeypatch):
    """D-58 (5)/F6-A2: a kill that returns rc 0 but leaves the session
    listed live keeps the resolve-bound attempt quarantined with its
    slots held — release NEVER happens on a kill error."""
    att_id, branch = _quarantined_attempt(env, fake_ao, tmp_path)
    tao.set_live_sessions(fake_ao, [
        tao.live_session("sess-late", branch=branch)])
    ao_agent.resolve_attempt(env.conn, att_id, session_id="sess-late",
                             now=env.clock.now())
    real_run_ao = ao_agent.run_ao

    def zombie_kill(args, **kw):
        if args[:2] == ["session", "kill"]:
            return ""  # rc 0, but the session stays listed
        return real_run_ao(args, **kw)

    monkeypatch.setattr(ao_agent, "run_ao", zombie_kill)
    with pytest.raises(Conflict):
        ao_agent.stop_session(env.conn, att_id, now=env.clock.now())
    att = tao.attempt(env, att_id)
    assert att["state"] == "quarantined"
    assert att["external_handle"] == "sess-late"
    assert tao.free_slots(env, "a1") == 0


def test_stop_resolve_bound_kill_failure_keeps_quarantine(
        env, fake_ao, tmp_path, monkeypatch):
    """D-58 (5)/F6-A2: a kill that itself fails is unresolved even if
    a later listing would show the session gone — Conflict, quarantine
    kept, slots held."""
    att_id, branch = _quarantined_attempt(env, fake_ao, tmp_path)
    tao.set_live_sessions(fake_ao, [
        tao.live_session("sess-late", branch=branch)])
    ao_agent.resolve_attempt(env.conn, att_id, session_id="sess-late",
                             now=env.clock.now())

    def failing(args, **kw):
        if args[:2] == ["session", "kill"]:
            raise ScopePilotError("ao session kill failed (rc=3)")
        raise AssertionError("no other ao call may run")

    monkeypatch.setattr(ao_agent, "run_ao", failing)
    with pytest.raises(Conflict):
        ao_agent.stop_session(env.conn, att_id, now=env.clock.now())
    att = tao.attempt(env, att_id)
    assert att["state"] == "quarantined"
    assert tao.free_slots(env, "a1") == 0


def test_cli_resolve_session_end_to_end(env, fake_ao, tmp_path):
    """D-58 (4): the `scopepilot ao resolve ATTEMPT --session ID`
    subparser wires through to resolve_attempt — rc 0 and the attempt
    resolves to 'running' with the session bound."""
    att_id, branch = _quarantined_attempt(env, fake_ao, tmp_path)
    tao.set_live_sessions(fake_ao, [
        tao.live_session("sess-late", branch=branch)])
    assert cli.main(["--data-dir", env.data_dir, "ao", "resolve",
                     att_id, "--session", "sess-late"]) == 0
    att = tao.attempt(env, att_id)
    assert att["state"] == "running"
    assert att["external_handle"] == "sess-late"


def test_cli_resolve_none_end_to_end(env, fake_ao, tmp_path):
    """D-58 (4): `scopepilot ao resolve ATTEMPT --none` releases the
    quarantined-NULL attempt's slots — rc 0, state 'stopped'."""
    att_id, _ = _quarantined_attempt(env, fake_ao, tmp_path)
    tao.set_live_sessions(fake_ao, [])
    assert cli.main(["--data-dir", env.data_dir, "ao", "resolve",
                     att_id, "--none"]) == 0
    assert tao.attempt(env, att_id)["state"] == "stopped"
    assert tao.free_slots(env, "a1") == 1


def test_cli_resolve_conflict_is_rc2(env, fake_ao, tmp_path):
    """D-58 (4): an ineligible attempt or a failed verification maps
    to the standard error exit code."""
    att_id, _ = _quarantined_attempt(env, fake_ao, tmp_path)
    tao.set_live_sessions(fake_ao, [])
    assert cli.main(["--data-dir", env.data_dir, "ao", "resolve",
                     att_id, "--session", "sess-missing"]) == 2
    assert tao.attempt(env, att_id)["state"] == "quarantined"


def test_cli_resolve_requires_a_selector(env, fake_ao, tmp_path):
    """D-58 (4): exactly one of --session/--none is required at the
    argument level — argparse exits non-zero on neither or both."""
    att_id, _ = _quarantined_attempt(env, fake_ao, tmp_path)
    with pytest.raises(SystemExit):
        cli.main(["--data-dir", env.data_dir, "ao", "resolve", att_id])
    with pytest.raises(SystemExit):
        cli.main(["--data-dir", env.data_dir, "ao", "resolve", att_id,
                  "--session", "sess-x", "--none"])


@pytest.mark.parametrize("state", ["running", "quarantined"])
@pytest.mark.parametrize("mode", ["none", "session"])
def test_fresh_spawn_lock_blocks_operator_resolution(env, fake_ao, tmp_path, state, mode):
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = tao.reserve_attempt(env)
    tsl._lock_held_attempt(env, att_id)
    if state == "quarantined":
        env.conn.execute("UPDATE attempts SET state='quarantined' WHERE attempt_id=?", (att_id,))
    branch = _branch(att_id, head)
    tao._record_snapshot(env, att_id, branch)
    sessions = [] if mode == "none" else [tao.live_session("sess-late", branch=branch)]
    tao.set_live_sessions(fake_ao, sessions)
    kwargs = {"none": True} if mode == "none" else {"session_id": "sess-late"}
    with pytest.raises(Conflict, match="(?i)(in.flight|resolve window|retry)"):
        ao_agent.resolve_attempt(env.conn, att_id, now=env.clock.now(), **kwargs)
    assert _lock_row(env.conn, att_id) is not None
    assert tao.free_slots(env, "a1") == 0
    assert tao.attempt(env, att_id)["external_handle"] is None


@pytest.mark.parametrize("payload", [[], {}, {"data": {}}, {"data": ["bad"]}])
@pytest.mark.parametrize("operation", ["none", "kill"])
def test_malformed_listing_never_releases_capacity(env, fake_ao, tmp_path, monkeypatch, payload, operation):
    att_id, branch = _quarantined_attempt(env, fake_ao, tmp_path)
    if operation == "kill":
        env.conn.execute("UPDATE attempts SET external_handle='sess-late' WHERE attempt_id=?", (att_id,))
    original = ao_agent.run_ao
    def malformed(argv, **kwargs):
        if argv[:2] == ["session", "ls"]:
            return payload
        if argv[:2] == ["session", "kill"]:
            return ""  # successful kill; only confirmation is malformed
        return original(argv, **kwargs)
    monkeypatch.setattr(ao_agent, "run_ao", malformed)
    with pytest.raises((Conflict, ScopePilotError)):
        if operation == "none":
            ao_agent.resolve_attempt(env.conn, att_id, none=True, now=env.clock.now())
        else:
            ao_agent.ensure_session_dead(env.conn, att_id, now=env.clock.now())
    assert tao.free_slots(env, "a1") == 0
    assert tao.attempt(env, att_id)["state"] == "quarantined"


@pytest.mark.parametrize("field", ["id", "projectId", "role", "isTerminated"])
@pytest.mark.parametrize("operation", ["none", "kill"])
def test_missing_required_row_field_cannot_prove_absence(
        env, fake_ao, tmp_path, monkeypatch, field, operation):
    att_id, branch = _quarantined_attempt(env, fake_ao, tmp_path)
    if operation == "kill":
        env.conn.execute("UPDATE attempts SET external_handle='sess-late' WHERE attempt_id=?", (att_id,))
    row = tao.live_session("sess-late", branch=branch)
    del row[field]
    monkeypatch.setattr(ao_agent, "run_ao", lambda argv, **kw: {"data": [row]} if argv[:2] == ["session", "ls"] else "")
    with pytest.raises((Conflict, ScopePilotError)):
        if operation == "none":
            ao_agent.resolve_attempt(env.conn, att_id, none=True, now=env.clock.now())
        else:
            ao_agent.ensure_session_dead(env.conn, att_id, now=env.clock.now())
    assert tao.free_slots(env, "a1") == 0
    assert tao.attempt(env, att_id)["state"] == "quarantined"


@pytest.mark.parametrize("field", ["branch", "harness"])
@pytest.mark.parametrize("snapshot", [True, False])
def test_optional_missing_match_field_cannot_prove_none(
        env, fake_ao, tmp_path, monkeypatch, field, snapshot):
    att_id, branch = _quarantined_attempt(env, fake_ao, tmp_path, snapshot=snapshot)
    row = tao.live_session("sess-late", branch=branch)
    del row[field]
    monkeypatch.setattr(ao_agent, "run_ao", lambda argv, **kw: {"data": [row]})
    with pytest.raises(Conflict, match="sess-late"):
        ao_agent.resolve_attempt(env.conn, att_id, none=True, now=env.clock.now())
    assert tao.free_slots(env, "a1") == 0


def test_optional_fields_may_be_absent_when_identity_confirms_kill(
        env, fake_ao, tmp_path, monkeypatch):
    att_id, branch = _quarantined_attempt(env, fake_ao, tmp_path)
    env.conn.execute("UPDATE attempts SET external_handle='sess-late' WHERE attempt_id=?", (att_id,))
    row = tao.live_session("other-session", branch=branch)
    del row["branch"]
    del row["harness"]
    monkeypatch.setattr(ao_agent, "run_ao", lambda argv, **kw: {"data": [row]} if argv[:2] == ["session", "ls"] else "")
    assert ao_agent.ensure_session_dead(env.conn, att_id, now=env.clock.now())


@pytest.mark.parametrize("mode", ["none", "session"])
def test_override_project_persisted_for_ambiguous_spawn_resolution(env, fake_ao, tmp_path, mode):
    head, repo = tao._ao_env(env, fake_ao, tmp_path)
    tao.add_ao_project(fake_ao, "other-project", repo)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = tao.reserve_attempt(env)
    tao.set_spawn_mode(fake_ao, "fail")
    with pytest.raises(ScopePilotError):
        ao_agent.spawn_worker(env.conn, att_id, project_id="other-project", now=env.clock.now())
    assert tao.attempt(env, att_id)["state"] == "quarantined"
    assert _lock_row(env.conn, att_id) is None
    if mode == "none":
        with pytest.raises(Conflict, match="sess-abc123"):
            ao_agent.resolve_attempt(env.conn, att_id, none=True, now=env.clock.now())
        assert tao.free_slots(env, "a1") == 0
    else:
        result = ao_agent.resolve_attempt(env.conn, att_id, session_id="sess-abc123", now=env.clock.now())
        assert result["session_id"] == "sess-abc123"
    assert fake_ao.calls()[-1] == ["session", "ls", "--project", "other-project", "--json"]
    if mode == "session":
        ao_agent.stop_session(env.conn, att_id, now=env.clock.now())
        assert ["session", "kill", "sess-abc123", "--project", "other-project"] in fake_ao.calls()
        assert fake_ao.calls()[-1] == ["session", "ls", "--project", "other-project", "--json"]
        assert tao.free_slots(env, "a1") == 1


def test_tick_quarantined_lock_holder_is_pending(env, fake_ao, tmp_path):
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = tao.reserve_attempt(env)
    tsl._lock_held_attempt(env, att_id)
    env.conn.execute("UPDATE attempts SET state='quarantined' WHERE attempt_id=?", (att_id,))
    branch = _branch(att_id, head)
    tao._record_snapshot(env, att_id, branch)
    tao.set_live_sessions(fake_ao, [tao.live_session("sess-late", branch=branch)])
    result = ao_agent.detect_unaccounted_sessions(env.conn, "p1", now=env.clock.now())
    assert result["unaccounted"] == []
    assert _alerts(env) == []


def test_unparseable_lock_timestamp_fails_closed(env, fake_ao, tmp_path):
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = tao.reserve_attempt(env)
    tsl._lock_held_attempt(env, att_id)
    env.conn.execute("UPDATE ao_spawn_lock SET claimed_at='invalid' WHERE attempt_id=?", (att_id,))
    tao._record_snapshot(env, att_id, _branch(att_id, head))
    with pytest.raises(Conflict):
        ao_agent.resolve_attempt(env.conn, att_id, none=True, now=env.clock.now())
    assert _lock_row(env.conn, att_id) is not None
    assert tao.free_slots(env, "a1") == 0


def test_resolution_cannot_release_during_overlapping_spawn(
        env, fake_ao, tmp_path, monkeypatch):
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = tao.reserve_attempt(env)
    entered, resume = threading.Event(), threading.Event()
    real_run = ao_agent.run_ao
    outcome = []

    def paused_run(args, **kwargs):
        if args[0] == "spawn":
            entered.set()
            if not resume.wait(10):
                raise RuntimeError("test did not resume spawn")
        return real_run(args, **kwargs)

    def spawn():
        conn = db.connect(env.data_dir)
        try:
            outcome.append(ao_agent.spawn_worker(
                conn, att_id, now=env.clock.now()))
        except Exception as exc:
            outcome.append(exc)
        finally:
            conn.close()

    monkeypatch.setattr(ao_agent, "run_ao", paused_run)
    worker = threading.Thread(target=spawn)
    worker.start()
    try:
        assert entered.wait(10), outcome
        env.clock.advance(181)
        with pytest.raises(Conflict, match="in flight"):
            ao_agent.resolve_attempt(env.conn, att_id, none=True,
                                     now=env.clock.now())
        assert _lock_row(env.conn, att_id) is not None
        assert tao.free_slots(env, "a1") == 0
    finally:
        resume.set()
        worker.join(15)
    assert not worker.is_alive()
    assert len(outcome) == 1 and isinstance(outcome[0], dict), outcome
    assert tao.attempt(env, att_id)["external_handle"] == "sess-abc123"
    assert tao.free_slots(env, "a1") == 0


def test_stale_lock_alert_is_change_only_and_preserves_capacity(env, fake_ao, tmp_path):
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = tao.reserve_attempt(env)
    tsl._lock_held_attempt(env, att_id)
    env.clock.advance(181)
    for _ in range(2):
        ao_agent.detect_unaccounted_sessions(env.conn, "p1", now=env.clock.now())
    row = env.conn.execute("SELECT spawn_stale FROM ao_spawn_lock WHERE attempt_id=?", (att_id,)).fetchone()
    assert row[0] == 1
    alerts = env.conn.execute("SELECT payload FROM events WHERE kind='ao.owner_alert' AND attempt_id=?", (att_id,)).fetchall()
    assert len(alerts) == 1 and json.loads(alerts[0][0])["alert"] == "spawn_stale"
    assert tao.free_slots(env, "a1") == 0


@pytest.mark.parametrize("mode", ["none", "session"])
def test_missing_process_identity_never_resolves(env, fake_ao, tmp_path, mode):
    """D-71: unknown process identities block both resolve forms —
    a lock migrated before process tracking carries NULL identities
    for owner AND child, and resolution can never prove the spawn
    finished."""
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = tao.reserve_attempt(env)
    tsl._lock_held_attempt(env, att_id)
    env.conn.execute(
        "UPDATE ao_spawn_lock SET owner_pid=NULL, owner_start=NULL,"
        " spawn_pid=NULL, spawn_start=NULL, claimed_at=?,"
        " created_at=NULL"
        " WHERE attempt_id=?",
        (str(time.time()), att_id))
    env.clock.advance(181)
    with pytest.raises(Conflict, match="identity"):
        ao_agent.resolve_attempt(env.conn, att_id, now=env.clock.now(), **({"none": True} if mode == "none" else {"session_id": "s"}))
    assert _lock_row(env.conn, att_id) is not None
    assert tao.free_slots(env, "a1") == 0


@pytest.mark.parametrize("mode", ["none", "session"])
def test_migrated_lock_refuses_paused_pre_migration_coordinator(
        env, fake_ao, tmp_path, mode):
    """D-71/F3: a pre-migration coordinator can hold the lock while
    PAUSED after its claim but before run_ao — at that instant no
    spawn child exists anywhere and its own argv shows no `ao spawn`,
    yet it can resume and launch one. A real SIGSTOPed process models
    exactly that state: both resolve forms must still refuse and the
    lock and slots stay held — absence of a spawn-signature process is
    NOT evidence the holder is gone."""
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = tao.reserve_attempt(env)
    tsl._lock_held_attempt(env, att_id)
    env.conn.execute(
        "UPDATE ao_spawn_lock SET owner_pid=NULL, owner_start=NULL,"
        " spawn_pid=NULL, spawn_start=NULL, claimed_at=?,"
        " created_at=NULL"
        " WHERE attempt_id=?",
        (str(env.clock.now()), att_id))
    # the paused pre-migration coordinator: claimed the lock, stopped
    # before any `ao spawn` child was ever launched — a /proc scan for
    # a spawn argv would find nothing and wrongly release
    coordinator = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        os.kill(coordinator.pid, signal.SIGSTOP)
        branch = _branch(att_id, head)
        tao._record_snapshot(env, att_id, branch)
        if mode == "session":
            tao.set_live_sessions(
                fake_ao, [tao.live_session("sess-late", branch=branch)])
            kwargs = {"session_id": "sess-late"}
        else:
            tao.set_live_sessions(fake_ao, [])
            kwargs = {"none": True}
        with pytest.raises(Conflict, match="identity"):
            ao_agent.resolve_attempt(
                env.conn, att_id, now=env.clock.now(), **kwargs)
        assert _lock_row(env.conn, att_id) is not None
        assert tao.free_slots(env, "a1") == 0
    finally:
        try:
            os.kill(coordinator.pid, signal.SIGCONT)
        except OSError:
            pass
        coordinator.kill()
        coordinator.wait()


def test_v6_database_migrates_preserving_unknown_lock(tmp_path):
    """Migration preserves unknown identity, regardless of claim time,
    and records as observed_boot_id the boot the migrated lock was
    first observed under — never boot_id, which is a creation-time
    record a migrated row cannot have (D-98)."""
    conn = db.connect(str(tmp_path / "old"))
    conn.execute("CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)")
    for version in range(1, 7):
        for stmt in db.MIGRATIONS[version].split(";"):
            if stmt.strip():
                conn.execute(stmt)
        conn.execute("INSERT INTO schema_migrations VALUES (?, '')", (version,))
    conn.execute("INSERT INTO ao_spawn_lock VALUES ('p', 'a', ?)",
                 (str(time.time()),))
    assert db.migrate(conn) == [7, 8, 9, 10]
    lock = conn.execute("SELECT * FROM ao_spawn_lock").fetchone()
    assert lock["owner_pid"] is None and lock["spawn_stale"] == 0
    # the migration records the boot it observed the legacy row under —
    # only a LATER changed id is reboot evidence for it (D-98)
    assert lock["boot_id"] is None
    assert lock["observed_boot_id"] == db._kernel_boot_id()
    # a migrated row carries NO coordinator-recorded creation time and
    # no wall clock is ever consulted anyway (D-98)
    assert lock["created_at"] is None
    with pytest.raises(Conflict, match="identity"):
        ao_agent._check_resolve_lock(lock, "a", 1000)
    # A backdated claim cannot establish process identity or a reboot —
    # even with the recorded boot id stripped, the caller-supplied
    # claimed_at is never trusted (D-97/F5).
    conn.execute(
        "UPDATE ao_spawn_lock SET claimed_at='1', observed_boot_id=NULL")
    lock = conn.execute("SELECT * FROM ao_spawn_lock").fetchone()
    with pytest.raises(Conflict, match="identity"):
        ao_agent._check_resolve_lock(lock, "a", 1000)
    assert db.migrate(conn) == []
    conn.close()


@pytest.mark.parametrize("live_identity", ["owner", "spawn"])
@pytest.mark.parametrize("mode", ["none", "session"])
def test_either_live_process_prevents_resolution(env, fake_ao, tmp_path, live_identity, mode):
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = tao.reserve_attempt(env)
    tsl._lock_held_attempt(env, att_id)
    start = ao_agent._proc_start(os.getpid())
    assert start is not None
    env.conn.execute("UPDATE ao_spawn_lock SET owner_pid=?, owner_start=?, spawn_pid=?, spawn_start=? WHERE attempt_id=?",
                     (os.getpid(), start if live_identity == "owner" else "0", os.getpid(), start if live_identity == "spawn" else "0", att_id))
    env.clock.advance(181)
    with pytest.raises(Conflict, match="in flight"):
        ao_agent.resolve_attempt(env.conn, att_id, now=env.clock.now(), **({"none": True} if mode == "none" else {"session_id": "s"}))
    assert tao.free_slots(env, "a1") == 0


def test_missing_procfs_does_not_confirm_process_gone(monkeypatch):
    monkeypatch.setattr(ao_agent.os.path, "exists", lambda path: False)
    assert not ao_agent._process_gone(999999999, "1")


@pytest.mark.parametrize("field", ["branch", "harness"])
def test_blank_match_field_is_unknown_even_for_known_id(env, fake_ao, tmp_path, monkeypatch, field):
    att_id, branch = _quarantined_attempt(env, fake_ao, tmp_path)
    row = tao.live_session("old", branch=branch)
    row[field] = "   "
    monkeypatch.setattr(ao_agent, "run_ao", lambda argv, **kw: {"data": [row]})
    with pytest.raises(Conflict, match="unknown"):
        ao_agent.resolve_attempt(env.conn, att_id, none=True, now=env.clock.now())
    assert tao.free_slots(env, "a1") == 0


def test_resolve_none_refuses_novel_same_branch_different_harness(
        env, fake_ao, tmp_path):
    """D-58: any novel live session on the attempt branch retains slots."""
    att_id, branch = _quarantined_attempt(env, fake_ao, tmp_path)
    row = tao.live_session("sess-other-harness", branch=branch)
    row["harness"] = "another-harness"
    tao.set_live_sessions(fake_ao, [row])
    with pytest.raises(Conflict, match="sess-other-harness"):
        ao_agent.resolve_attempt(env.conn, att_id, none=True, now=env.clock.now())
    assert tao.free_slots(env, "a1") == 0


def test_post_gate_io_error_quarantines(env, fake_ao, tmp_path,
                                        monkeypatch):
    """D-71/F2: an OSError from communicate() AFTER the gate released
    the child is AMBIGUOUS, never pre-exec — the gated process may
    already be running `ao`, so the claim quarantines holding its
    slots instead of being undone. A pre-exec classification would
    restore 'reserved' and free the spawn lock while the child
    could still create a session."""
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = tao.reserve_attempt(env)
    real_popen = subprocess.Popen

    class PostGateBoom(real_popen):
        def communicate(self, *a, **kw):
            # only the gated spawn child ([python, -c, gate, fd, ao...])
            if self.args[1:2] == ["-c"]:
                raise OSError("injected post-gate I/O failure")
            return super().communicate(*a, **kw)

    monkeypatch.setattr(ao_agent.subprocess, "Popen", PostGateBoom)
    with pytest.raises(ScopePilotError) as excinfo:
        ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    assert getattr(excinfo.value, "ambiguous", False)
    assert not getattr(excinfo.value, "pre_exec", False)
    att = tao.attempt(env, att_id)
    assert att["state"] == "quarantined"
    assert att["external_handle"] is None
    assert tao.free_slots(env, "a1") == 0


@pytest.mark.parametrize("mode", ["none", "session"])
def test_claim_child_window_resolves_after_owner_exit(
        env, fake_ao, tmp_path, mode):
    """F3/D-71: a coordinator that crashed between the lock claim and
    register_child leaves a lock with owner identity but NULL spawn
    identity. Once the owner is confirmed gone the gated child PROVABLY
    never exec'd `ao` — its only gate byte died with the owner — so
    resolution is evidence-based, not a permanent deadlock."""
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = tao.reserve_attempt(env)
    tsl._lock_held_attempt(env, att_id)  # owner recorded, spawn NULL
    # crash in the claim->register window: the owner process is gone
    env.conn.execute(
        "UPDATE ao_spawn_lock SET owner_start='0' WHERE attempt_id=?",
        (att_id,))
    branch = _branch(att_id, head)
    tao._record_snapshot(env, att_id, branch)
    if mode == "session":
        tao.set_live_sessions(fake_ao, [
            tao.live_session("sess-late", branch=branch)])
        out = ao_agent.resolve_attempt(
            env.conn, att_id, session_id="sess-late",
            now=env.clock.now())
        assert out["state"] == "running"
        assert tao.attempt(env, att_id)["external_handle"] == "sess-late"
    else:
        tao.set_live_sessions(fake_ao, [])
        out = ao_agent.resolve_attempt(
            env.conn, att_id, none=True, now=env.clock.now())
        assert out["state"] == "stopped"
        assert tao.free_slots(env, "a1") == 1
    assert _lock_row(env.conn, att_id) is None


def test_claim_child_window_blocks_while_owner_lives(
        env, fake_ao, tmp_path):
    """F3/D-71: the same NULL-spawn-identity lock still refuses while
    the recorded owner process is alive — a live coordinator may yet
    register the child and release the gate."""
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = tao.reserve_attempt(env)
    tsl._lock_held_attempt(env, att_id)  # owner = this process, alive
    tao._record_snapshot(env, att_id, _branch(att_id, head))
    tao.set_live_sessions(fake_ao, [])
    with pytest.raises(Conflict, match="in flight"):
        ao_agent.resolve_attempt(env.conn, att_id, none=True,
                                 now=env.clock.now())
    assert _lock_row(env.conn, att_id) is not None
    assert tao.free_slots(env, "a1") == 0


@pytest.mark.parametrize("mode", ["none", "session"])
def test_backdated_migrated_lock_with_live_child_refuses(env, fake_ao, tmp_path, monkeypatch, mode):
    """A live ungated pre-migration child — argv still carrying the
    `ao spawn --project <p>` signature — plus a backdated claim can
    never resolve: the caller-supplied wall-clock claim time is not
    trusted creation evidence (F5/D-71/D-97/D-98). The recorded boot
    id is stripped AND the current kernel boot id is unreadable, so no
    reboot evidence can exist at all — the lock still stays held."""
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = tao.reserve_attempt(env)
    tsl._lock_held_attempt(env, att_id)
    child = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(60)",
         "spawn", "--project", "p1"])
    try:
        env.conn.execute(
            "UPDATE ao_spawn_lock SET owner_pid=NULL, owner_start=NULL,"
            " spawn_pid=NULL, spawn_start=NULL, claimed_at='1',"
            " boot_id=NULL, created_at=NULL WHERE attempt_id=?", (att_id,))
        monkeypatch.setattr(ao_agent, "_kernel_boot_id", lambda: None)
        tao._record_snapshot(env, att_id, _branch(att_id, head))
        tao.set_live_sessions(fake_ao, [tao.live_session("s", branch=_branch(att_id, head))])
        with pytest.raises(Conflict, match="identity"):
            ao_agent.resolve_attempt(env.conn, att_id, now=env.clock.now(),
                                     **({"none": True} if mode == "none" else {"session_id": "s"}))
        assert child.poll() is None
        assert _lock_row(env.conn, att_id) is not None
        assert tao.free_slots(env, "a1") == 0
    finally:
        child.kill()
        child.wait()


def test_paused_spawned_process_holds_slots_past_window(
        env, fake_ao, tmp_path):
    """D-71/AC-2: a REAL spawned AO process paused past the 180 s window
    still blocks `ao resolve` — the recorded spawn_pid+start identity
    proves it alive, and age never releases. The owner identity is
    stamped dead so ONLY the spawned process can block: this fails if
    spawn-process identity protection is removed. SIGCONT lets the
    spawn finish and bind, still holding the slots."""
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = tao.reserve_attempt(env)
    tao.set_spawn_mode(fake_ao, "sleep", sleep_seconds=5)
    outcome = []

    def spawn():
        conn = db.connect(env.data_dir)
        try:
            outcome.append(ao_agent.spawn_worker(
                conn, att_id, now=env.clock.now()))
        except Exception as exc:
            outcome.append(exc)
        finally:
            conn.close()

    worker = threading.Thread(target=spawn)
    worker.start()
    pid = None
    try:
        # wait for the gated child's identity to be recorded, then for
        # it to have exec'd the real fake-ao binary
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            row = env.conn.execute(
                "SELECT spawn_pid FROM ao_spawn_lock WHERE attempt_id=?",
                (att_id,)).fetchone()
            if row is not None and row["spawn_pid"]:
                pid = row["spawn_pid"]
                break
            time.sleep(0.01)
        assert pid, "the spawn child identity was never recorded"
        deadline = time.monotonic() + 15
        execd = False
        while time.monotonic() < deadline:
            try:
                with open(f"/proc/{pid}/cmdline", "rb") as f:
                    execd = b"fake-ao" in f.read()
            except OSError:
                execd = False
            if execd:
                break
            time.sleep(0.01)
        assert execd, "the spawn child never exec'd the fake ao"
        os.kill(pid, signal.SIGSTOP)
        try:
            env.clock.advance(181)
            # stamp the recorded owner dead (start-time mismatch), so
            # only the still-alive spawned process can block resolution
            env.conn.execute(
                "UPDATE ao_spawn_lock SET owner_start='0'"
                " WHERE attempt_id=?", (att_id,))
            with pytest.raises(Conflict, match="in flight"):
                ao_agent.resolve_attempt(env.conn, att_id, none=True,
                                         now=env.clock.now())
            assert _lock_row(env.conn, att_id) is not None
            assert tao.free_slots(env, "a1") == 0
        finally:
            os.kill(pid, signal.SIGCONT)
        worker.join(30)
    finally:
        if worker.is_alive():
            if pid is not None:
                try:
                    os.kill(pid, signal.SIGKILL)
                except OSError:
                    pass
            worker.join(15)
    assert not worker.is_alive()
    assert len(outcome) == 1 and isinstance(outcome[0], dict), outcome
    assert tao.attempt(env, att_id)["external_handle"] == "sess-abc123"
    assert tao.free_slots(env, "a1") == 0

@pytest.mark.parametrize("failure", ["kill", "cleanup_communicate", "cleanup_timeout"])
def test_timeout_cleanup_failure_retains_lock(env, fake_ao, tmp_path, monkeypatch, failure):
    """Once released, timeout cleanup failures cannot undo the claim."""
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = tao.reserve_attempt(env)
    real_popen = subprocess.Popen
    children = []

    class TimeoutChild(real_popen):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.calls = 0
            if self.args[1:2] == ["-c"]:
                children.append(self)

        def communicate(self, *args, **kwargs):
            if self.args[1:2] == ["-c"]:
                self.calls += 1
                if self.calls == 1:
                    raise subprocess.TimeoutExpired(self.args, 120)
                if failure == "cleanup_communicate":
                    raise OSError("cleanup communicate failed")
                if failure == "cleanup_timeout":
                    raise subprocess.TimeoutExpired(self.args, 120)
            return super().communicate(*args, **kwargs)

        def kill(self):
            if self.args[1:2] == ["-c"] and failure == "kill":
                raise OSError("kill failed")
            return super().kill()

    monkeypatch.setattr(ao_agent.subprocess, "Popen", TimeoutChild)
    try:
        with pytest.raises(ScopePilotError) as excinfo:
            ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
        assert getattr(excinfo.value, "ambiguous", False)
        assert not getattr(excinfo.value, "pre_exec", False)
        assert tao.attempt(env, att_id)["state"] == "quarantined"
        assert _lock_row(env.conn, att_id) is not None
        assert tao.free_slots(env, "a1") == 0
    finally:
        for child in children:
            if child.poll() is None:
                real_popen.kill(child)
            real_popen.wait(child)


def test_registration_failure_classification(fake_ao, monkeypatch):
    """Before gate release only a successfully reaped child is pre-exec."""
    real_popen = subprocess.Popen
    children = []
    fail_cleanup = [False]

    class RegistrationChild(real_popen):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            children.append(self)

        def kill(self):
            if fail_cleanup[0]:
                raise OSError("kill failed")
            return super().kill()

    monkeypatch.setattr(ao_agent.subprocess, "Popen", RegistrationChild)
    def reject(pid):
        raise ScopePilotError("registration failed")
    try:
        with pytest.raises(ScopePilotError) as excinfo:
            ao_agent.run_ao(["spawn"], on_spawn=reject)
        assert getattr(excinfo.value, "pre_exec", False)
        fail_cleanup[0] = True
        with pytest.raises(ScopePilotError) as excinfo:
            ao_agent.run_ao(["spawn"], on_spawn=reject)
        assert getattr(excinfo.value, "ambiguous", False)
        assert not getattr(excinfo.value, "pre_exec", False)
    finally:
        for child in children:
            if child.poll() is None:
                real_popen.kill(child)
            real_popen.wait(child)


def test_gate_write_failure_after_delivery_retains_lock(env, fake_ao, tmp_path, monkeypatch):
    """A gate write error cannot prove that the release byte was not delivered."""
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = tao.reserve_attempt(env)
    real_write = os.write
    real_popen = subprocess.Popen
    children = []

    class CaptureChild(real_popen):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            if self.args[1:2] == ["-c"]:
                children.append(self)

    def deliver_then_fail(fd, data):
        result = real_write(fd, data)
        if data == b"1":
            raise OSError("gate delivery uncertain")
        return result

    monkeypatch.setattr(ao_agent.subprocess, "Popen", CaptureChild)
    monkeypatch.setattr(ao_agent.os, "write", deliver_then_fail)
    try:
        with pytest.raises(ScopePilotError) as excinfo:
            ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
        assert getattr(excinfo.value, "ambiguous", False)
        assert _lock_row(env.conn, att_id) is not None
        assert tao.attempt(env, att_id)["state"] == "quarantined"
        assert tao.free_slots(env, "a1") == 0
    finally:
        for child in children:
            if child.poll() is None:
                real_popen.kill(child)
            real_popen.wait(child)


# ------------------- D-89/F6: procfs view must cover the recorded ns


@pytest.mark.parametrize("view", ["different_ns", "restricted", "absent",
                                  "ancestor_procfs", "coincident_pid",
                                  "foreign_numbering", "unreadable_status",
                                  "subtree_mount", "descendant_overlay",
                                  "escaped_mount", "root_overmount",
                                  "malformed_mountinfo",
                                  "unreadable_mountinfo"])
@pytest.mark.parametrize("mode", ["none", "session"])
def test_unproven_procfs_view_retains_lock(
        env, fake_ao, tmp_path, monkeypatch, view, mode):
    """D-89/D-98/F6: a missing /proc/<pid> is death evidence ONLY when
    the resolver's procfs view is proven to cover the lock's recorded
    pid namespace — /proc/self/status NSpid with exactly one entry
    equal to os.getpid() (the mount serves this task's own namespace)
    AND the /proc/self/ns/pid inode equal to the recorded writer's. A
    different resolver namespace, an ancestor procfs (multi-entry
    NSpid — including one that keeps a COINCIDENT numeric pid for this
    task), a mount numbering this task under a foreign pid, an
    unreadable status, a restricted (hidepid) or subtree (non-root)
    mount, a DESCENDANT overlay at /proc/<pid> (conceals a live task's
    entries while the root mount and every identity check still
    pass), an escaped mountinfo path under /proc, a second mount over
    / (covered mounts stay listed), a malformed or unreadable
    mountinfo table and a missing namespace all keep the lock and the
    slots — the recorded processes then resolve normally once the
    view is proven."""
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = tao.reserve_attempt(env)
    tsl._lock_held_attempt(env, att_id)
    # both recorded processes are dead under a covering view — only
    # the procfs-view proof can be the blocker here
    env.conn.execute(
        "UPDATE ao_spawn_lock SET owner_start='0', spawn_pid=?,"
        " spawn_start='0', spawn_pid_ns=? WHERE attempt_id=?",
        (os.getpid(), ao_agent._pid_ns_link("self"), att_id))
    branch = _branch(att_id, head)
    tao._record_snapshot(env, att_id, branch)
    proc_root = ("30 24 0:24 / /proc rw,nosuid,nodev,noexec,relatime"
                 " - proc proc rw")
    seam = {"different_ns": ("_resolver_pid_ns", lambda: "pid:[1]"),
            "absent": ("_resolver_pid_ns", lambda: None),
            "restricted": ("_proc_mount_options",
                           lambda *_: ["rw", "hidepid=2"]),
            "subtree_mount": ("_proc_mount_options", lambda *_: None),
            # an ancestor procfs numbers this task once per namespace
            # level — NSpid has multiple entries and coverage fails
            # even when the ancestor view coincidentally keeps THIS
            # task's numeric pid (the D-98 counterexample)
            "ancestor_procfs": ("_self_nspid",
                                lambda: [424242, os.getpid()]),
            "coincident_pid": ("_self_nspid",
                               lambda: [os.getpid(), os.getpid()]),
            "foreign_numbering": ("_self_nspid",
                                  lambda: [os.getpid() + 1]),
            "unreadable_status": ("_self_nspid", lambda: None),
            # a whole root procfs mount plus a DESCENDANT mount over a
            # task dir — the overlay shadows that task's entries while
            # the /proc mount, NSpid and namespace checks all pass
            "descendant_overlay": ("_self_mountinfo", lambda *_: [
                proc_root,
                "40 30 0:40 / /proc/424242 rw,relatime"
                " - tmpfs tmpfs rw"]),
            # an octal-escaped path under /proc cannot be compared —
            # unproven
            "escaped_mount": ("_self_mountinfo", lambda *_: [
                proc_root,
                "40 30 0:40 / /proc/hidden\\040dir rw,relatime"
                " - tmpfs tmpfs rw"]),
            # a second mount over / shadows the covered table entries
            "root_overmount": ("_self_mountinfo", lambda *_: [
                "20 0 0:20 / / rw,relatime - ext4 /dev/root rw",
                proc_root,
                "40 0 0:40 / / rw,relatime - tmpfs tmpfs rw"]),
            # an unparseable or unreadable table is an unproven view
            "malformed_mountinfo": ("_self_mountinfo",
                                    lambda *_: ["junk without a dash"]),
            "unreadable_mountinfo": ("_self_mountinfo", lambda *_: None)}
    attr, forged = seam[view]
    real = getattr(ao_agent, attr)
    monkeypatch.setattr(ao_agent, attr, forged)
    if mode == "none":
        tao.set_live_sessions(fake_ao, [])
        kwargs = {"none": True}
    else:
        tao.set_live_sessions(fake_ao, [
            tao.live_session("sess-late", branch=branch)])
        kwargs = {"session_id": "sess-late"}
    with pytest.raises(Conflict):
        ao_agent.resolve_attempt(
            env.conn, att_id, now=env.clock.now(), **kwargs)
    assert _lock_row(env.conn, att_id) is not None
    assert tao.free_slots(env, "a1") == 0
    assert tao.attempt(env, att_id)["external_handle"] is None
    # control: the same lock resolves once the covering view is restored
    monkeypatch.setattr(ao_agent, attr, real)
    out = ao_agent.resolve_attempt(
        env.conn, att_id, now=env.clock.now(), **kwargs)
    assert out["state"] == ("stopped" if mode == "none" else "running")
    assert _lock_row(env.conn, att_id) is None


@pytest.mark.parametrize("mode", ["none", "session"])
def test_dead_spawn_process_same_view_resolves(
        env, fake_ao, tmp_path, mode):
    """D-89/F6: a REAL spawn child recorded with its pid namespace —
    alive it refuses resolution; killed, its absence inside the proven
    covering view is authoritative and resolution proceeds."""
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = tao.reserve_attempt(env)
    tsl._lock_held_attempt(env, att_id)
    child = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        start = ao_agent._proc_start(child.pid)
        pid_ns = ao_agent._pid_ns_link(child.pid)
        assert start is not None and pid_ns is not None
        # owner proven dead by start mismatch; the child carries its
        # real pid+start+namespace identity
        env.conn.execute(
            "UPDATE ao_spawn_lock SET owner_start='0', spawn_pid=?,"
            " spawn_start=?, spawn_pid_ns=? WHERE attempt_id=?",
            (child.pid, start, pid_ns, att_id))
        branch = _branch(att_id, head)
        tao._record_snapshot(env, att_id, branch)
        if mode == "none":
            tao.set_live_sessions(fake_ao, [])
            kwargs = {"none": True}
        else:
            tao.set_live_sessions(fake_ao, [
                tao.live_session("sess-late", branch=branch)])
            kwargs = {"session_id": "sess-late"}
        with pytest.raises(Conflict, match="in flight"):
            ao_agent.resolve_attempt(
                env.conn, att_id, now=env.clock.now(), **kwargs)
        child.kill()
        child.wait()
        out = ao_agent.resolve_attempt(
            env.conn, att_id, now=env.clock.now(), **kwargs)
        assert out["state"] == ("stopped" if mode == "none" else "running")
        assert _lock_row(env.conn, att_id) is None
    finally:
        if child.poll() is None:
            child.kill()
            child.wait()


# ------------------- D-89/F3: reboot is the only legacy recovery


@pytest.mark.parametrize("field", ["boot_id", "observed_boot_id"])
@pytest.mark.parametrize("recorded", ["changed", "same"])
@pytest.mark.parametrize("mode", ["none", "session"])
def test_migrated_lock_releases_only_after_recorded_reboot(
        env, fake_ao, tmp_path, mode, recorded, field):
    """D-89/D-98/F3: a migrated lock with unknown identity releases
    only when a ScopePilot-recorded boot identity differs from the
    current kernel boot_id — boot_id written at creation, or
    observed_boot_id written at first sight — independent proof every
    pre-migration process is dead. The SAME recorded boot (no reboot
    since the record) retains the lock whatever the claim clock says."""
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = tao.reserve_attempt(env)
    tsl._lock_held_attempt(env, att_id)
    boot = ("boot-before-restart" if recorded == "changed"
            else db._kernel_boot_id())
    env.conn.execute(
        "UPDATE ao_spawn_lock SET owner_pid=NULL, owner_start=NULL,"
        " spawn_pid=NULL, spawn_start=NULL, claimed_at='1', boot_id=NULL,"
        f" observed_boot_id=NULL, created_at=NULL, {field}=?"
        " WHERE attempt_id=?",
        (boot, att_id))
    branch = _branch(att_id, head)
    tao._record_snapshot(env, att_id, branch)
    if mode == "none":
        tao.set_live_sessions(fake_ao, [])
        kwargs = {"none": True}
    else:
        tao.set_live_sessions(fake_ao, [
            tao.live_session("sess-late", branch=branch)])
        kwargs = {"session_id": "sess-late"}
    if recorded == "same":
        with pytest.raises(Conflict, match="identity"):
            ao_agent.resolve_attempt(
                env.conn, att_id, now=env.clock.now(), **kwargs)
        assert _lock_row(env.conn, att_id) is not None
        assert tao.free_slots(env, "a1") == 0
        return
    out = ao_agent.resolve_attempt(
        env.conn, att_id, now=env.clock.now(), **kwargs)
    assert out["state"] == ("stopped" if mode == "none" else "running")
    assert _lock_row(env.conn, att_id) is None
    if mode == "none":
        assert tao.free_slots(env, "a1") == 1


@pytest.mark.parametrize("field", ["boot_id", "observed_boot_id"])
@pytest.mark.parametrize("mode", ["none", "session"])
def test_realtime_jump_same_boot_never_releases(
        env, fake_ao, tmp_path, monkeypatch, mode, field):
    """D-98/F8/F10: an ACTUAL large forward realtime correction within
    ONE boot releases nothing. Here every ``time.time()`` read leaps
    ~31 years ahead AND any ``/proc/stat`` btime lookup reports the
    correspondingly shifted boot epoch — exactly the condition the
    removed ``btime > created_at + 300`` inference released on. The
    ScopePilot-recorded boot identity still equals the readable
    current kernel boot_id, so the lock stays held: same boot, no
    reboot, whatever any wall clock reports."""
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = tao.reserve_attempt(env)
    tsl._lock_held_attempt(env, att_id)
    pre_jump = time.time()
    jump = 10 ** 9
    env.conn.execute(
        "UPDATE ao_spawn_lock SET owner_pid=NULL, owner_start=NULL,"
        " spawn_pid=NULL, spawn_start=NULL, claimed_at='1', boot_id=NULL,"
        f" observed_boot_id=NULL, created_at=?, {field}=?"
        " WHERE attempt_id=?",
        (str(pre_jump), db._kernel_boot_id(), att_id))
    # the realtime correction: every wall-clock read reports ~31
    # years later while the kernel boot identity is unchanged
    monkeypatch.setattr(time, "time", lambda: pre_jump + jump)
    # and a kernel btime lookup — the removed fallback's input —
    # reports the shifted boot epoch that made it infer a reboot
    real_open = open

    def fake_open(file, *args, **kwargs):
        if file == "/proc/stat":
            return io.StringIO(f"btime {int(pre_jump + jump)}\n")
        return real_open(file, *args, **kwargs)

    monkeypatch.setattr("builtins.open", fake_open)
    monkeypatch.setattr(io, "open", fake_open)
    env.clock.advance(10 ** 6)   # caller clock far past any old margin
    branch = _branch(att_id, head)
    tao._record_snapshot(env, att_id, branch)
    if mode == "none":
        tao.set_live_sessions(fake_ao, [])
        kwargs = {"none": True}
    else:
        tao.set_live_sessions(fake_ao, [
            tao.live_session("sess-late", branch=branch)])
        kwargs = {"session_id": "sess-late"}
    with pytest.raises(Conflict, match="identity"):
        ao_agent.resolve_attempt(
            env.conn, att_id, now=env.clock.now(), **kwargs)
    assert _lock_row(env.conn, att_id) is not None
    assert tao.free_slots(env, "a1") == 0


@pytest.mark.parametrize("mode", ["none", "session"])
def test_legacy_lock_releases_only_after_observed_boot_change(
        env, fake_ao, tmp_path, monkeypatch, mode):
    """D-98/F3/F8: a legacy lock with NO recorded boot identity gets
    the CURRENT kernel boot_id stamped as observed_boot_id the first
    time ScopePilot observes it (here: `ao status`), stays
    legacy_unknown under that same boot, holds when the current id is
    unreadable, and releases only after a LATER boot_id change —
    never on age, timestamps or operator assertion."""
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = tao.reserve_attempt(env)
    tsl._lock_held_attempt(env, att_id)
    env.conn.execute(
        "UPDATE ao_spawn_lock SET owner_pid=NULL, owner_start=NULL,"
        " spawn_pid=NULL, spawn_start=NULL, claimed_at='1', boot_id=NULL,"
        " observed_boot_id=NULL, created_at=NULL WHERE attempt_id=?",
        (att_id,))
    branch = _branch(att_id, head)
    tao._record_snapshot(env, att_id, branch)
    if mode == "none":
        tao.set_live_sessions(fake_ao, [])
        kwargs = {"none": True}
    else:
        tao.set_live_sessions(fake_ao, [
            tao.live_session("sess-late", branch=branch)])
        kwargs = {"session_id": "sess-late"}
    # first observation: status surfaces legacy_unknown AND stamps the
    # boot it observed the row under
    st = ao_agent.status(env.conn, "p1", now=env.clock.now())
    assert st["legacy_locks"] == [{
        "attempt_id": att_id, "project_id": "p1",
        "claimed_at": "1", "status": "legacy_unknown",
        "operator_action": "reboot the host, or wait for the session"
                           " to finish"}]
    row = env.conn.execute(
        "SELECT observed_boot_id, boot_id FROM ao_spawn_lock"
        " WHERE attempt_id=?", (att_id,)).fetchone()
    assert row["boot_id"] is None
    assert row["observed_boot_id"] == db._kernel_boot_id()
    # same boot as the observation: still held
    with pytest.raises(Conflict, match="identity"):
        ao_agent.resolve_attempt(
            env.conn, att_id, now=env.clock.now(), **kwargs)
    assert _lock_row(env.conn, att_id) is not None
    assert tao.free_slots(env, "a1") == 0
    # unreadable current boot_id: held, and the observation survives
    monkeypatch.setattr(ao_agent, "_kernel_boot_id", lambda: None)
    with pytest.raises(Conflict, match="identity"):
        ao_agent.resolve_attempt(
            env.conn, att_id, now=env.clock.now(), **kwargs)
    assert _lock_row(env.conn, att_id) is not None
    # a LATER changed kernel boot_id is the only release evidence
    monkeypatch.setattr(
        ao_agent, "_kernel_boot_id", lambda: "boot-after-restart")
    out = ao_agent.resolve_attempt(
        env.conn, att_id, now=env.clock.now(), **kwargs)
    assert out["state"] == ("stopped" if mode == "none" else "running")
    assert _lock_row(env.conn, att_id) is None


@pytest.mark.parametrize("claimed_at", ["invalid", ""])
@pytest.mark.parametrize("mode", ["none", "session"])
def test_migrated_lock_missing_claim_data_refuses(
        env, fake_ao, tmp_path, claimed_at, mode):
    """D-89/D-97/F3: unknown identity + no recorded boot + no
    coordinator-recorded creation time = no reboot evidence — the
    lock stays held whatever the caller-supplied claim clock says."""
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = tao.reserve_attempt(env)
    tsl._lock_held_attempt(env, att_id)
    env.conn.execute(
        "UPDATE ao_spawn_lock SET owner_pid=NULL, owner_start=NULL,"
        " spawn_pid=NULL, spawn_start=NULL, claimed_at=?, boot_id=NULL,"
        " created_at=NULL"
        " WHERE attempt_id=?", (claimed_at, att_id))
    branch = _branch(att_id, head)
    tao._record_snapshot(env, att_id, branch)
    kwargs = {"none": True} if mode == "none" else {"session_id": "s"}
    with pytest.raises(Conflict, match="identity"):
        ao_agent.resolve_attempt(
            env.conn, att_id, now=env.clock.now(), **kwargs)
    assert _lock_row(env.conn, att_id) is not None
    assert tao.free_slots(env, "a1") == 0


def test_status_exposes_legacy_unknown_lock(
        env, fake_ao, tmp_path):
    """D-89/F3: `ao status` surfaces a retained unknown-identity lock
    as legacy_unknown with the exact operator action; a recorded-boot
    change removes it (the lock is then resolvable)."""
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = tao.reserve_attempt(env)
    tsl._lock_held_attempt(env, att_id)
    env.conn.execute(
        "UPDATE ao_spawn_lock SET owner_pid=NULL, owner_start=NULL,"
        " spawn_pid=NULL, spawn_start=NULL WHERE attempt_id=?",
        (att_id,))
    st = ao_agent.status(env.conn, "p1", now=env.clock.now())
    assert st["legacy_locks"] == [{
        "attempt_id": att_id, "project_id": "p1",
        "claimed_at": str(env.clock.now()),
        "status": "legacy_unknown",
        "operator_action": "reboot the host, or wait for the session"
                           " to finish"}]
    # after the recorded boot ends the lock is resolvable — no longer
    # reported as a retained legacy lock
    env.conn.execute(
        "UPDATE ao_spawn_lock SET boot_id='boot-before-restart'"
        " WHERE attempt_id=?", (att_id,))
    st = ao_agent.status(env.conn, "p1", now=env.clock.now())
    assert st["legacy_locks"] == []


@pytest.mark.parametrize("field", ["boot_id", "observed_boot_id"])
@pytest.mark.parametrize("mode", ["none", "session"])
def test_reboot_inference_never_overrides_live_identity(
        env, fake_ao, tmp_path, field, mode):
    """D-97/D-98/F7/F9: a recorded coordinator AND spawn child both
    PROVEN ALIVE retain the lock against POSITIVE reboot evidence —
    the recorded boot identity is readable AND different from the
    current kernel boot_id, so the reboot inference is true here. If
    the reboot check ran before the live-identity check this test
    would release: the discriminating proof that liveness is checked
    first, in both resolve modes."""
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = tao.reserve_attempt(env)
    tsl._lock_held_attempt(env, att_id)
    child = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        owner_start = ao_agent._proc_start(os.getpid())
        child_start = ao_agent._proc_start(child.pid)
        pid_ns = ao_agent._pid_ns_link("self")
        assert (owner_start is not None and child_start is not None
                and pid_ns is not None)
        env.conn.execute(
            "UPDATE ao_spawn_lock SET owner_pid=?, owner_start=?,"
            " owner_pid_ns=?, spawn_pid=?, spawn_start=?,"
            " spawn_pid_ns=?, claimed_at='1', boot_id=NULL,"
            f" observed_boot_id=NULL, {field}='boot-before-restart'"
            " WHERE attempt_id=?",
            (os.getpid(), owner_start, pid_ns,
             child.pid, child_start, pid_ns, att_id))
        # the recorded boot identity IS stale — reboot evidence is
        # positive — and yet the live owner/child must still hold
        lock = env.conn.execute(
            "SELECT * FROM ao_spawn_lock WHERE attempt_id=?",
            (att_id,)).fetchone()
        assert ao_agent._reboot_since_lock(lock)
        branch = _branch(att_id, head)
        tao._record_snapshot(env, att_id, branch)
        if mode == "none":
            tao.set_live_sessions(fake_ao, [])
            kwargs = {"none": True}
        else:
            tao.set_live_sessions(fake_ao, [
                tao.live_session("sess-late", branch=branch)])
            kwargs = {"session_id": "sess-late"}
        with pytest.raises(Conflict, match="still alive"):
            ao_agent.resolve_attempt(
                env.conn, att_id, now=env.clock.now(), **kwargs)
        assert _lock_row(env.conn, att_id) is not None
        assert tao.free_slots(env, "a1") == 0
        assert tao.attempt(env, att_id)["external_handle"] is None
    finally:
        if child.poll() is None:
            child.kill()
            child.wait()


@pytest.mark.parametrize("mode", ["none", "session"])
@pytest.mark.parametrize("created", ["skewed_future", "backdated",
                                     "nan", "nonfinite", "none"])
def test_created_at_never_establishes_reboot(
        env, fake_ao, tmp_path, mode, created):
    """D-98/F8: created_at is dead data — the btime comparison it once
    anchored is gone, so NO value can establish a reboot: a
    far-past value (which the removed inference would have released
    on), a skewed-future, non-finite or absent one all keep the lock
    until a ScopePilot-recorded boot identity changes."""
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = tao.reserve_attempt(env)
    tsl._lock_held_attempt(env, att_id)
    value = {"skewed_future": str(time.time() + 10 ** 9),
             "backdated": "1",            # ~epoch: definitively pre-boot
             "nan": "nan",
             "nonfinite": "inf",
             "none": None}[created]
    env.conn.execute(
        "UPDATE ao_spawn_lock SET owner_pid=NULL, owner_start=NULL,"
        " spawn_pid=NULL, spawn_start=NULL, claimed_at='1',"
        " boot_id=NULL, observed_boot_id=NULL, created_at=?"
        " WHERE attempt_id=?",
        (value, att_id))
    branch = _branch(att_id, head)
    tao._record_snapshot(env, att_id, branch)
    if mode == "none":
        tao.set_live_sessions(fake_ao, [])
        kwargs = {"none": True}
    else:
        tao.set_live_sessions(fake_ao, [
            tao.live_session("sess-late", branch=branch)])
        kwargs = {"session_id": "sess-late"}
    with pytest.raises(Conflict, match="identity"):
        ao_agent.resolve_attempt(
            env.conn, att_id, now=env.clock.now(), **kwargs)
    assert _lock_row(env.conn, att_id) is not None
    assert tao.free_slots(env, "a1") == 0


def test_claim_stamps_boot_id_at_creation(env, fake_ao, tmp_path):
    """D-98: the claim records the CURRENT kernel boot_id on the lock
    at creation, BEFORE any spawn runs — the creation-time record a
    later different boot_id releases against. observed_boot_id stays
    NULL (no observation needed) and no wall-clock creation time is
    recorded."""
    head, _ = tao._ao_env(env, fake_ao, tmp_path)
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = tao.reserve_attempt(env)
    tsl._lock_held_attempt(env, att_id)
    row = env.conn.execute(
        "SELECT boot_id, observed_boot_id, created_at FROM ao_spawn_lock"
        " WHERE attempt_id=?", (att_id,)).fetchone()
    assert row["boot_id"] == db._kernel_boot_id()
    assert row["observed_boot_id"] is None
    assert row["created_at"] is None


def test_real_foreign_procfs_view_retains_lock(tmp_path):
    """D-98/F6 real boundary: a resolver inside a REAL nested pid
    namespace still sees the ANCESTOR's procfs mount — /proc/self
    status there shows an NSpid per namespace level, so coverage is
    unproven for BOTH the recorded host namespace and the child's own,
    even though the child's numeric pid (1) coincides with a live pid
    in that mount. With the child's own procfs mounted, coverage of
    its own namespace IS proven and a truly absent pid inside it is
    authoritative death evidence. Requires rootless user+pid unshare —
    when the host forbids it this test SKIPS and is never counted as
    proof."""
    if not shutil.which("unshare"):
        pytest.skip("unshare(1) unavailable — real boundary not proven")
    host_ns = ao_agent._pid_ns_link("self")
    assert host_ns is not None
    probe = (
        "import json, os, sys\n"
        f"sys.path.insert(0, {str(Path(__file__).parent.parent)!r})\n"
        "from scopepilot import ao_agent\n"
        "child_ns = ao_agent._resolver_pid_ns()\n"
        "proc1 = os.path.exists('/proc/1')\n"
        "same1 = proc1 and os.path.samefile('/proc/self', '/proc/1')\n"
        "print(json.dumps({"
        " 'nspid': ao_agent._self_nspid(),"
        " 'pid': os.getpid(),"
        " 'child_ns': child_ns,"
        " 'proc1': proc1, 'same1': same1,"
        " 'host_covered': ao_agent._procfs_view_covers(sys.argv[1]),"
        " 'child_covered': ao_agent._procfs_view_covers(child_ns),"
        " 'dead_gone': ao_agent._process_gone(999999999, '1', child_ns)"
        "}))\n")

    def run(extra_args):
        proc = subprocess.run(
            ["unshare", "--user", "--map-root-user", "--pid", "--fork",
             *extra_args, sys.executable, "-c", probe, host_ns],
            capture_output=True, text=True, timeout=30)
        if proc.returncode != 0:
            pytest.skip(
                "host forbids user/pid unshare — real boundary not "
                f"proven: {proc.stderr.strip()}")
        return json.loads(proc.stdout.strip().splitlines()[-1])

    # ancestor procfs (no --mount-proc): the child is pid 1 in its own
    # namespace but the mount keeps serving the ancestor's — NSpid has
    # one entry per level, so coverage is unproven for any recorded
    # namespace; /proc/1 exists in that view as a DIFFERENT task (the
    # coincident numeric pid) yet absence can never be death evidence
    out = run([])
    assert out["pid"] == 1 and out["child_ns"] != host_ns
    assert len(out["nspid"]) > 1
    assert out["host_covered"] is False
    assert out["child_covered"] is False
    assert out["dead_gone"] is False
    if out["proc1"]:
        assert out["same1"] is False

    # the child's own procfs: NSpid is a single entry equal to
    # getpid() — the mount serves its own namespace, so coverage of it
    # is proven and a truly absent pid inside it is authoritative
    out = run(["--mount-proc"])
    assert out["nspid"] == [out["pid"]]
    assert out["child_covered"] is True
    assert out["dead_gone"] is True
    # but the recorded host namespace is not the child's own — still
    # unproven, the lock would stay held
    assert out["host_covered"] is False


def test_real_descendant_procfs_overlay_holds(tmp_path):
    """D-98/F6 real boundary: inside a private mount namespace a REAL
    bind mount over /proc/<live-pid> conceals that task's entries —
    its stat file disappears while the whole-procfs root mount, the
    NSpid proof and the namespace-inode check all still pass. The
    view must then be unproven: the hidden LIVE task is neither
    proven alive nor proven gone, so the lock stays held. Requires
    rootless user+mount unshare — when the host forbids it or the
    overlay cannot be established this test SKIPS and is never
    counted as proof."""
    if not shutil.which("unshare"):
        pytest.skip("unshare(1) unavailable — real boundary not proven")
    host_ns = ao_agent._pid_ns_link("self")
    assert host_ns is not None
    probe = (
        "import ctypes, json, os, subprocess, sys\n"
        f"sys.path.insert(0, {str(Path(__file__).parent.parent)!r})\n"
        "from scopepilot import ao_agent\n"
        "ns, base = sys.argv[1], sys.argv[2]\n"
        "sleepy = subprocess.Popen(\n"
        "    [sys.executable, '-c', 'import time; time.sleep(30)'])\n"
        "start = ao_agent._proc_start(sleepy.pid)\n"
        "cover = os.path.join(base, 'cover')\n"
        "os.makedirs(cover, exist_ok=True)\n"
        "before = ao_agent._procfs_view_covers(ns)\n"
        "libc = ctypes.CDLL('libc.so.6', use_errno=True)\n"
        "rc = libc.mount(cover.encode(),\n"
        "              f'/proc/{sleepy.pid}'.encode(),\n"
        "              None, 4096, None)\n"      # MS_BIND
        "hidden = (rc == 0\n"
        "        and not os.path.exists(f'/proc/{sleepy.pid}/stat'))\n"
        "print(json.dumps({\n"
        " 'before': before,\n"
        " 'established': hidden,\n"
        " 'covered_after': ao_agent._procfs_view_covers(ns),\n"
        " 'gone_after': ao_agent._process_gone(\n"
        "     sleepy.pid, start or '0', ns),\n"
        " 'alive_after': ao_agent._process_alive(\n"
        "     sleepy.pid, start or '0', ns),\n"
        "}))\n"
        "sleepy.kill(); sleepy.wait()\n")
    proc = subprocess.run(
        ["unshare", "--user", "--map-root-user", "--mount",
         sys.executable, "-c", probe, host_ns, str(tmp_path)],
        capture_output=True, text=True, timeout=30)
    if proc.returncode != 0:
        pytest.skip(
            "host forbids user/mount unshare — real boundary not "
            f"proven: {proc.stderr.strip()}")
    out = json.loads(proc.stdout.strip().splitlines()[-1])
    if not out["established"]:
        pytest.skip("a real descendant overlay over /proc/<pid> could "
                    "not be established — boundary not proven")
    # the covering view admits the host pid namespace before the
    # overlay; after it, EVERY task-dir proof fails closed — the
    # concealed LIVE task is neither alive-proven nor gone-proven
    assert out["before"] is True
    assert out["covered_after"] is False
    assert out["gone_after"] is False
    assert out["alive_after"] is False
