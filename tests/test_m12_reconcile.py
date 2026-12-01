"""AC-X1 (M12 merge seam): the D-146 fence-before-probe mark that
``scheduler.reconcile`` leaves on a quarantined row must roll back for
``backend='ao'`` attempts — the D-58 ``ao resolve`` seam authenticates
the quarantined attempt by ``attempts.fence == tasks.active_fence``,
so a persisted mark would orphan it in quarantine forever. Non-AO
quarantines keep the mark (runner evidence, not an operator bind,
resolves them; reattach restores ``prior`` itself), and the
'quarantined' state — never the fence — stays the no-authority gate.
"""
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).parent.parent))

import helpers
from scopepilot import accounts, ao_agent, scheduler
from scopepilot.db import tx
from scopepilot.errors import Conflict
from test_ao_agent import (attempt, fake_ao, free_slots, live_session,
                           make_account, make_ao_task, reserve_attempt,
                           set_live_sessions, _ao_env, _record_snapshot)


def _running_null_handle(env, att_id):
    """Simulate the crash window: the session launched but the handle
    was never recorded (same shape the AO spawn claim leaves)."""
    env.conn.execute(
        "UPDATE attempts SET state='running', runner='ao',"
        " external_handle=NULL WHERE attempt_id=?", (att_id,))


def _fence_owner(env, fence):
    return env.conn.execute(
        "SELECT attempt_id FROM fences WHERE fence=?",
        (fence,)).fetchone()


def _orphan_mark(env, att_id, monkeypatch):
    """Crash a reconcile pass AFTER its fence bump commits: the mark
    stays on attempts.fence — a newer same-attempt fences row over the
    task's still-live reservation fence — with no decision ever
    recorded for it (D-173/F3)."""
    real_probe = scheduler._probe_start_evidence

    def crash(*args, **kwargs):
        raise RuntimeError(
            "simulated coordinator crash after the committed fence mark")

    monkeypatch.setattr(scheduler, "_probe_start_evidence", crash)
    with pytest.raises(RuntimeError):
        scheduler.reconcile(env.conn, {"fake": env.runner},
                            now=env.clock.now())
    monkeypatch.setattr(scheduler, "_probe_start_evidence", real_probe)


def test_ac_x1_ao_quarantine_rolls_back_reconcile_mark(
        env, fake_ao, tmp_path):
    """AC-X1 (unit): reconcile quarantines the NULL-handle AO attempt
    under ambiguous evidence AND drops its own D-146 mark — the
    attempt's fence is the task's active_fence again, so the operator
    `ao resolve` fence check stays meaningful. Slots stay held."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    _running_null_handle(env, att_id)
    rep = scheduler.reconcile(env.conn, {"fake": env.runner},
                              now=env.clock.now())
    assert rep["quarantined"] == [att_id]
    att = attempt(env, att_id)
    task = helpers.task_row(env, "t1")
    assert att["state"] == "quarantined"
    # the fix under test: the mark is rolled back for backend='ao'
    assert att["fence"] == task["active_fence"]
    assert free_slots(env, "a1") == 0          # reservation still held


def test_ac_x1_non_ao_quarantine_keeps_reconcile_mark(env, fake_ao):
    """AC-X1 (unit, D-146 preserved): a non-AO attempt quarantined by
    the same ambiguous evidence KEEPS the reconciling mark — a
    quarantined non-AO attempt holds no submission authority until
    runner evidence resolves it."""
    helpers.make_account(env, "f1", grants=[("p1", "worker", "fake")])
    helpers.make_task(env, "tf", selector=helpers.exact("f1"),
                      backend="fake")
    task = env.conn.execute(
        "SELECT * FROM tasks WHERE task_id='tf'").fetchone()
    env.runner._save({"handles": {}})          # probe -> 'never'
    with tx(env.conn):
        att, reason = scheduler.reserve(
            env.conn, task, now=env.clock.now())
    aid = att["attempt_id"]
    # an unsettled launch intent degrades the 'never' to 'unknown'
    scheduler._write_launch_intent(env.conn, aid)
    rep = scheduler.reconcile(env.conn, {"fake": env.runner},
                              now=env.clock.now())
    assert aid in rep["quarantined"]
    att = helpers.attempt_row(env, aid)
    assert att["state"] == "quarantined"
    assert att["fence"] != helpers.task_row(env, "tf")["active_fence"]
    assert helpers.free_account_slots(env, "f1") == 0


def test_ac_x1_repeated_reconcile_stays_resolvable(
        env, fake_ao, tmp_path):
    """AC-X1 (unit): a second reconcile pass re-marks the still-
    quarantined AO attempt and rolls the mark back again (CAS on our
    own bump) — the fence stays current, never drifts to a stale
    chain value."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    _running_null_handle(env, att_id)
    for _ in range(2):
        rep = scheduler.reconcile(env.conn, {"fake": env.runner},
                                  now=env.clock.now())
        assert rep["quarantined"] == [att_id]
    att = attempt(env, att_id)
    assert att["state"] == "quarantined"
    assert att["fence"] == helpers.task_row(env, "t1")["active_fence"]


def test_ac_x1_mid_spawn_crash_resolves_via_ao_resolve(
        env, fake_ao, tmp_path):
    """AC-X1 (integration, AC-2/D-58 through the merge seam): spawned
    session + unrecorded handle -> reconcile quarantines (mark rolled
    back) -> the tick warns about the live session -> `ao resolve
    --session` binds it back to 'running' with submission authority
    (fence == active) and the task in_progress."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    env.runner.start({"attempt_id": "unrelated", "packet_digest": "d"})
    ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    _running_null_handle(env, att_id)
    rep = scheduler.reconcile(env.conn, {"fake": env.runner},
                              now=env.clock.now())
    assert rep["quarantined"] == [att_id]
    st = ao_agent.status(env.conn, "p1", now=env.clock.now())
    assert st["bound_sessions"] == []
    assert st["unaccounted_sessions"] == ["sess-abc123"]
    out = ao_agent.resolve_attempt(env.conn, att_id,
                                   session_id="sess-abc123",
                                   now=env.clock.now())
    assert out["state"] == "running"
    att = attempt(env, att_id)
    task = helpers.task_row(env, "t1")
    assert att["state"] == "running"
    assert att["external_handle"] == "sess-abc123"
    assert att["fence"] == task["active_fence"]  # submission authority
    assert task["status"] == "in_progress"


def test_ac_x1_stopped_quarantined_ao_never_resurrected(
        env, fake_ao, tmp_path):
    """AC-X1 (integration, D-58 stale-fence ruling preserved): a
    quarantined AO attempt stopped while ambiguous has its task fence
    revoked through the REAL stop path — the rolled-back fence lets
    stop_attempt see the attempt still owns the task — so `ao resolve
    --session` afterwards records the session as evidence but keeps
    quarantine: a superseded attempt is never resurrected."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    env.runner.start({"attempt_id": "unrelated", "packet_digest": "d"})
    ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    _running_null_handle(env, att_id)
    scheduler.reconcile(env.conn, {"fake": env.runner},
                        now=env.clock.now())
    scheduler.stop_attempt(env.conn, att_id, now=env.clock.now())
    ao_agent.resolve_attempt(env.conn, att_id, session_id="sess-abc123",
                             now=env.clock.now())
    att = attempt(env, att_id)
    assert att["state"] == "quarantined"
    assert att["external_handle"] == "sess-abc123"
    assert att["fence"] != helpers.task_row(env, "t1")["active_fence"]


def test_ac_x1_f3_orphan_mark_then_ao_resolve_runs(
        env, fake_ao, tmp_path, monkeypatch):
    """AC-X1-F3 (integration, D-173): a crash after the committed
    fence bump leaves an orphaned reconcile mark — attempts.fence is
    a NEWER same-attempt fences row while tasks.active_fence still
    holds the attempt's own reservation fence. The next reconcile
    recognises the dead pass's mark, judges staleness against the
    live fence and restores it, so `ao resolve --session` resumes the
    attempt to 'running' instead of stranding it quarantined."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    _running_null_handle(env, att_id)
    live = helpers.task_row(env, "t1")["active_fence"]
    _orphan_mark(env, att_id, monkeypatch)
    att = attempt(env, att_id)
    # the old mark: a newer fences row owned by THIS attempt sits on
    # attempts.fence over the still-live reservation fence — not
    # evidence of supersession
    assert att["fence"] != live
    assert _fence_owner(env, att["fence"])["attempt_id"] == att_id
    assert _fence_owner(env, live)["attempt_id"] == att_id
    rep = scheduler.reconcile(env.conn, {"fake": env.runner},
                              now=env.clock.now())
    assert rep["quarantined"] == [att_id]
    att = attempt(env, att_id)
    assert att["state"] == "quarantined"
    # the dead pass's mark is unwrapped, not restored: the fence is the
    # task's live fence again, so the resolve fence check can pass
    assert att["fence"] == live
    assert free_slots(env, "a1") == 0          # reservation still held
    out = ao_agent.resolve_attempt(env.conn, att_id,
                                   session_id="sess-abc123",
                                   now=env.clock.now())
    assert out["state"] == "running"
    att = attempt(env, att_id)
    task = helpers.task_row(env, "t1")
    assert att["state"] == "running"
    assert att["external_handle"] == "sess-abc123"
    assert att["fence"] == task["active_fence"]
    assert task["status"] == "in_progress"


def test_ac_x1_f3_stop_through_orphan_mark_never_resurrected(
        env, fake_ao, tmp_path, monkeypatch):
    """AC-X1-F3 (integration, D-173+D-146): a real stop landing while
    the dead pass's mark sits on the row revokes the task fence
    THROUGH the mark — the orphan hides ownership from stop's
    fence-current check the same way — so no later reconcile can
    restore authority and `ao resolve` keeps the stopped attempt
    quarantined (superseded is never resurrected)."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    _running_null_handle(env, att_id)
    _orphan_mark(env, att_id, monkeypatch)
    scheduler.stop_attempt(env.conn, att_id, now=env.clock.now())
    # revocation landed THROUGH the mark: a fresh ownerless fence
    active = helpers.task_row(env, "t1")["active_fence"]
    assert active != attempt(env, att_id)["fence"]
    assert _fence_owner(env, active)["attempt_id"] is None
    scheduler.reconcile(env.conn, {"fake": env.runner},
                        now=env.clock.now())
    out = ao_agent.resolve_attempt(env.conn, att_id,
                                   session_id="sess-abc123",
                                   now=env.clock.now())
    assert out["state"] == "quarantined"
    att = attempt(env, att_id)
    assert att["state"] == "quarantined"
    assert att["fence"] != helpers.task_row(env, "t1")["active_fence"]


def test_ac_x1_f3_non_ao_orphan_mark_stays_stale(
        env, tmp_path, monkeypatch):
    """AC-X1-F3 (unit, D-173 scoped by D-146): the unwrap exists only
    because the D-58 `ao resolve` seam authenticates by fence —
    a NON-AO attempt's orphaned mark keeps its stale reading
    (fail-closed): 'unknown' evidence quarantines it and the mark
    persists, exactly as the D-146 crash-mark rule requires. Only an
    operator bind needs the fence back; runner evidence does not."""
    helpers.make_account(env, "f1", grants=[("p1", "worker", "fake")])
    helpers.make_task(env, "tf", selector=helpers.exact("f1"),
                      backend="fake")
    task = env.conn.execute(
        "SELECT * FROM tasks WHERE task_id='tf'").fetchone()
    with tx(env.conn):
        att, _reason = scheduler.reserve(
            env.conn, task, now=env.clock.now())
    aid = att["attempt_id"]
    live = helpers.task_row(env, "tf")["active_fence"]
    env.runner._save({"handles": {}})          # probe -> 'never'
    # an unsettled launch intent degrades the 'never' to 'unknown'
    scheduler._write_launch_intent(env.conn, aid)
    _orphan_mark(env, aid, monkeypatch)
    assert helpers.attempt_row(env, aid)["fence"] != live
    rep = scheduler.reconcile(env.conn, {"fake": env.runner},
                              now=env.clock.now())
    assert aid in rep["quarantined"]
    att = helpers.attempt_row(env, aid)
    assert att["state"] == "quarantined"
    # stale mark kept (fail-closed): the pass's own mark persists,
    # never the live reservation fence
    assert att["fence"] != live
    assert _fence_owner(env, att["fence"])["attempt_id"] == aid
    assert helpers.free_account_slots(env, "f1") == 0


def test_ac_x1_f3_chained_dead_marks_collapse(
        env, fake_ao, tmp_path, monkeypatch):
    """AC-X1-F3 (unit, D-173): two consecutive dead passes leave a
    mark CHAIN (new mark over the older orphan over the live fence) —
    the surviving pass still unwraps to the task's live fence, not to
    the newest dead mark, so `ao resolve` binds normally."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    _running_null_handle(env, att_id)
    live = helpers.task_row(env, "t1")["active_fence"]
    _orphan_mark(env, att_id, monkeypatch)
    m1 = attempt(env, att_id)["fence"]
    _orphan_mark(env, att_id, monkeypatch)
    m2 = attempt(env, att_id)["fence"]
    assert m1 != live and m2 != live and m1 != m2
    scheduler.reconcile(env.conn, {"fake": env.runner},
                        now=env.clock.now())
    att = attempt(env, att_id)
    assert att["state"] == "quarantined"
    assert att["fence"] == live
    out = ao_agent.resolve_attempt(env.conn, att_id,
                                   session_id="sess-abc123",
                                   now=env.clock.now())
    assert out["state"] == "running"


def test_ac_x1_f3_successor_owned_fence_not_unwrapped(
        env, fake_ao, tmp_path, monkeypatch):
    """AC-X1-F3 (unit, D-173+D-156): the unwrap keys on fence
    OWNERSHIP — a task fence owned by a DIFFERENT attempt (a real
    successor's reservation fence) is never mistaken for this
    attempt's live fence under the mark. The orphaned attempt keeps
    no authority: `ao resolve` binds the session as evidence but
    cannot resume it."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    _running_null_handle(env, att_id)
    _orphan_mark(env, att_id, monkeypatch)
    cur = env.conn.execute(
        "INSERT INTO fences (attempt_id, created_at) VALUES"
        " ('successor-att', ?)", (str(env.clock.now()),))
    env.conn.execute(
        "UPDATE tasks SET active_fence=? WHERE task_id='t1'",
        (cur.lastrowid,))
    scheduler.reconcile(env.conn, {"fake": env.runner},
                        now=env.clock.now())
    att = attempt(env, att_id)
    assert att["state"] == "quarantined"
    assert att["fence"] != helpers.task_row(env, "t1")["active_fence"]
    out = ao_agent.resolve_attempt(env.conn, att_id,
                                   session_id="sess-abc123",
                                   now=env.clock.now())
    assert out["state"] == "quarantined"
    assert attempt(env, att_id)["state"] == "quarantined"


# --------------------------- AC-X1-F4: resolve vs in-flight reconcile mark


def _resolve_during_verify(env, monkeypatch, att_id, session_id, during):
    """`ao resolve --session` with `during()` run in the verify window
    — the `_session_ls` seam is the only code point between the
    attempt-row capture at the top of resolve_attempt and the bind
    transaction at the bottom of _resolve_session. One-shot: the real
    listing is restored before `during()` runs, so a later retry sees
    the unpatched seam."""
    real_ls = ao_agent._session_ls

    def ls(project):
        monkeypatch.setattr(ao_agent, "_session_ls", real_ls)
        rows = real_ls(project)
        during()
        return rows

    monkeypatch.setattr(ao_agent, "_session_ls", ls)
    return ao_agent.resolve_attempt(
        env.conn, att_id, session_id=session_id, now=env.clock.now())


def _assert_resolve_untouched(env, att_id):
    """Nothing was written: still quarantined, no bound handle, the
    spawn lock row retained, the pending intent alive, no bind event."""
    att = attempt(env, att_id)
    assert att["state"] == "quarantined"
    assert att["external_handle"] is None
    assert env.conn.execute(
        "SELECT 1 FROM ao_spawn_lock WHERE attempt_id=?",
        (att_id,)).fetchone() is not None
    assert env.conn.execute(
        "SELECT 1 FROM dispatch_intents WHERE attempt_id=?"
        " AND status='pending'", (att_id,)).fetchone() is not None
    assert env.conn.execute(
        "SELECT 1 FROM events WHERE kind='ao.session_bound'"
        " AND attempt_id=?", (att_id,)).fetchone() is None
    assert env.conn.execute(
        "SELECT 1 FROM events WHERE kind='ao.resolved'"
        " AND attempt_id=?", (att_id,)).fetchone() is None
    return att


def _dead_owner_lock(env, att_id):
    """Rewrite the claim-time lock row as a dead coordinator's crash
    remnant — same flock file (free), an owner pid that provably no
    longer exists and no recorded spawn child — so `ao resolve`'s
    spawn-lock check passes on the crash shape it exists for."""
    proc = subprocess.Popen(["sleep", "60"])
    try:
        start = ao_agent._proc_start(proc.pid)
        assert start is not None
    finally:
        proc.terminate()
        proc.wait()
    env.conn.execute(
        "UPDATE ao_spawn_lock SET owner_pid=?, owner_start=?,"
        " spawn_pid=NULL, spawn_start=NULL, spawn_pid_ns=NULL"
        " WHERE attempt_id=?", (proc.pid, start, att_id))


def _f4_quarantined(env, fake_ao, tmp_path):
    """The F4 race substrate: a real claimed AO attempt stranded
    mid-spawn — runner CAS marker set, spawn lock held by a DEAD
    coordinator, the live session never bound, quarantined on
    ambiguous evidence. This is the shape `ao resolve` exists for."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    env.conn.execute(
        "UPDATE attempts SET runner='ao' WHERE attempt_id=?", (att_id,))
    ao_agent._claim_reserved(env.conn, att_id, "a1", env.clock.now())
    branch = ao_agent._worker_branch(att_id, head)
    _record_snapshot(env, att_id, branch)
    set_live_sessions(
        fake_ao, [live_session("sess-abc123", branch=branch)])
    env.conn.execute(
        "UPDATE attempts SET state='quarantined' WHERE attempt_id=?",
        (att_id,))
    _dead_owner_lock(env, att_id)
    return att_id


def test_ac_x1_f4_mark_in_flight_at_bind_refuses_then_retry_runs(
        env, fake_ao, tmp_path, monkeypatch):
    """AC-X1-F4 (integration, D-176): a reconcile mark taken AFTER
    resolve captured the attempt row and still on the row at bind
    time makes the captured fence evidence stale — resolve writes
    nothing, retains the spawn lock and refuses with a retryable
    message; once the dead pass's mark is restored the retry binds
    the session to 'running' — no stranded session."""
    att_id = _f4_quarantined(env, fake_ao, tmp_path)
    live = helpers.task_row(env, "t1")["active_fence"]

    def take_mark():
        _orphan_mark(env, att_id, monkeypatch)   # crash after the bump

    with pytest.raises(Conflict) as ei:
        _resolve_during_verify(
            env, monkeypatch, att_id, "sess-abc123", take_mark)
    assert "retry" in str(ei.value)
    att = _assert_resolve_untouched(env, att_id)
    assert att["fence"] != live               # the mark stayed on the row
    # the real machinery unorphans and restores the live fence
    rep = scheduler.reconcile(env.conn, {"fake": env.runner},
                              now=env.clock.now())
    assert rep["quarantined"] == [att_id]
    assert attempt(env, att_id)["fence"] == live
    out = ao_agent.resolve_attempt(env.conn, att_id,
                                   session_id="sess-abc123",
                                   now=env.clock.now())
    assert out["state"] == "running"
    att = attempt(env, att_id)
    task = helpers.task_row(env, "t1")
    assert att["external_handle"] == "sess-abc123"
    assert att["fence"] == task["active_fence"]
    assert task["status"] == "in_progress"


def test_ac_x1_f4_capture_under_mark_then_restore_refuses(
        env, fake_ao, tmp_path, monkeypatch):
    """AC-X1-F4 (integration, D-176): resolve CAPTURES the attempt row
    while a reconcile mark sits on it, and the dead pass's restore
    lands inside the verify window — the fence on record differs from
    the captured mark, so resolve refuses retryably rather than
    burning the session as inert quarantine evidence. The retry binds
    to 'running'."""
    att_id = _f4_quarantined(env, fake_ao, tmp_path)
    live = helpers.task_row(env, "t1")["active_fence"]
    _orphan_mark(env, att_id, monkeypatch)     # mark present at capture
    assert attempt(env, att_id)["fence"] != live

    def restore_mark():
        rep = scheduler.reconcile(env.conn, {"fake": env.runner},
                                  now=env.clock.now())
        assert rep["quarantined"] == [att_id]

    with pytest.raises(Conflict) as ei:
        _resolve_during_verify(
            env, monkeypatch, att_id, "sess-abc123", restore_mark)
    assert "retry" in str(ei.value)
    att = _assert_resolve_untouched(env, att_id)
    assert att["fence"] == live               # restored, not clobbered
    out = ao_agent.resolve_attempt(env.conn, att_id,
                                   session_id="sess-abc123",
                                   now=env.clock.now())
    assert out["state"] == "running"
    assert attempt(env, att_id)["external_handle"] == "sess-abc123"


def test_ac_x1_f4_persisted_mark_refuses_via_orphan_check(
        env, fake_ao, tmp_path, monkeypatch):
    """AC-X1-F4 (unit, D-176): the fence unchanged between capture and
    bind is not enough — when the captured value IS a reconcile mark
    still sitting on the row, the orphan-mark check on the fresh row
    refuses the bind (a 'running' write under a live mark could never
    be unwrapped: reconcile skips running+handle rows, stranding
    submission authority on the dead mark's fence)."""
    att_id = _f4_quarantined(env, fake_ao, tmp_path)
    live = helpers.task_row(env, "t1")["active_fence"]
    _orphan_mark(env, att_id, monkeypatch)     # mark present at capture
    mark = attempt(env, att_id)["fence"]
    assert mark != live
    with pytest.raises(Conflict) as ei:
        # no mid-verify hook: captured mark == on-record mark, so only
        # the orphan detection — not fence inequality — can catch this
        ao_agent.resolve_attempt(env.conn, att_id,
                                 session_id="sess-abc123",
                                 now=env.clock.now())
    assert "retry" in str(ei.value)
    att = _assert_resolve_untouched(env, att_id)
    assert att["fence"] == mark
    rep = scheduler.reconcile(env.conn, {"fake": env.runner},
                              now=env.clock.now())
    assert rep["quarantined"] == [att_id]
    out = ao_agent.resolve_attempt(env.conn, att_id,
                                   session_id="sess-abc123",
                                   now=env.clock.now())
    assert out["state"] == "running"


def test_ac_x1_f4_mark_restored_mid_verify_resolves_running(
        env, fake_ao, tmp_path, monkeypatch):
    """AC-X1-F4 (integration, D-176): a reconcile pass that marks and
    RESTORES the fence inside the verify window leaves the row exactly
    as captured — the guard must not over-refuse: resolve binds the
    session to 'running' on the first call, no stranded session."""
    att_id = _f4_quarantined(env, fake_ao, tmp_path)
    live = helpers.task_row(env, "t1")["active_fence"]

    def full_pass():
        rep = scheduler.reconcile(env.conn, {"fake": env.runner},
                                  now=env.clock.now())
        assert rep["quarantined"] == [att_id]

    out = _resolve_during_verify(
        env, monkeypatch, att_id, "sess-abc123", full_pass)
    assert out["state"] == "running"
    att = attempt(env, att_id)
    task = helpers.task_row(env, "t1")
    assert att["state"] == "running"
    assert att["external_handle"] == "sess-abc123"
    assert att["fence"] == live == task["active_fence"]
    assert task["status"] == "in_progress"


# --------------------------- AC-X1-F5: resolve --none vs reconcile mark


def _resolve_none_during_verify(env, monkeypatch, att_id, during):
    """`ao resolve --none` with `during()` run in the verify window —
    the `_session_ls` seam is the only code point between the
    attempt-row capture at the top of resolve_attempt and the stop
    transaction at the bottom of _resolve_none. One-shot: the real
    listing is restored before `during()` runs."""
    real_ls = ao_agent._session_ls

    def ls(project):
        monkeypatch.setattr(ao_agent, "_session_ls", real_ls)
        rows = real_ls(project)
        during()
        return rows

    monkeypatch.setattr(ao_agent, "_session_ls", ls)
    return ao_agent.resolve_attempt(
        env.conn, att_id, none=True, now=env.clock.now())


def _no_reconciled_event(env, att_id):
    """AC-X1-F1 (D-180): a reconcile pass whose decision CAS matched
    zero rows decided nothing for this attempt — the row's owner is
    the concurrent resolution — so no attempt.reconciled event may
    exist for it."""
    assert env.conn.execute(
        "SELECT 1 FROM events WHERE kind='attempt.reconciled'"
        " AND attempt_id=?", (att_id,)).fetchone() is None


def _assert_none_released(env, att_id):
    """The --none resolution landed completely: stopped, slots freed,
    the spawn lock row and the pending intent gone, the resolution
    event recorded."""
    att = attempt(env, att_id)
    assert att["state"] == "stopped"
    assert free_slots(env, "a1") == 1
    assert env.conn.execute(
        "SELECT 1 FROM ao_spawn_lock WHERE attempt_id=?",
        (att_id,)).fetchone() is None
    assert env.conn.execute(
        "SELECT 1 FROM dispatch_intents WHERE attempt_id=?"
        " AND status='pending'", (att_id,)).fetchone() is None
    assert env.conn.execute(
        "SELECT 1 FROM events WHERE kind='ao.resolved'"
        " AND attempt_id=?", (att_id,)).fetchone() is not None
    return att


def test_ac_x1_f5_mark_then_none_refuses_retry_stops_and_releases(
        env, fake_ao, tmp_path, monkeypatch):
    """AC-X1-F5a (integration, D-178): `ao resolve --none` gets the
    same in-transaction guard as --session — a committed reconcile
    mark sitting on the row makes the captured fence evidence stale
    (the orphan-mark check sees the attempt's live fence under it), so
    --none writes nothing, keeps the spawn lock and refuses retryably.
    Once the dead pass's mark is unwrapped and restored the retry
    stops the attempt and releases its slots."""
    att_id = _f4_quarantined(env, fake_ao, tmp_path)
    set_live_sessions(fake_ao, [])          # nothing on the branch
    live = helpers.task_row(env, "t1")["active_fence"]
    _orphan_mark(env, att_id, monkeypatch)
    assert attempt(env, att_id)["fence"] != live
    with pytest.raises(Conflict) as ei:
        ao_agent.resolve_attempt(env.conn, att_id, none=True,
                                 now=env.clock.now())
    assert "retry" in str(ei.value)
    att = _assert_resolve_untouched(env, att_id)
    assert att["fence"] != live             # the mark stayed on the row
    # the real machinery unorphans and restores the live fence
    rep = scheduler.reconcile(env.conn, {"fake": env.runner},
                              now=env.clock.now())
    assert rep["quarantined"] == [att_id]
    assert attempt(env, att_id)["fence"] == live
    out = ao_agent.resolve_attempt(env.conn, att_id, none=True,
                                   now=env.clock.now())
    assert out["state"] == "stopped"
    _assert_none_released(env, att_id)


def test_ac_x1_f5_mark_lands_during_none_verify_refuses(
        env, fake_ao, tmp_path, monkeypatch):
    """AC-X1-F5a (unit, D-178): a reconcile mark landing BETWEEN the
    attempt-row capture and the --none transaction is caught by fence
    inequality — the captured fence differs from the on-record mark —
    so --none refuses retryably with nothing written and the lock
    retained. The retry stops and releases."""
    att_id = _f4_quarantined(env, fake_ao, tmp_path)
    set_live_sessions(fake_ao, [])
    live = helpers.task_row(env, "t1")["active_fence"]

    def take_mark():
        _orphan_mark(env, att_id, monkeypatch)   # crash after the bump

    with pytest.raises(Conflict) as ei:
        _resolve_none_during_verify(env, monkeypatch, att_id, take_mark)
    assert "retry" in str(ei.value)
    att = _assert_resolve_untouched(env, att_id)
    assert att["fence"] != live
    rep = scheduler.reconcile(env.conn, {"fake": env.runner},
                              now=env.clock.now())
    assert rep["quarantined"] == [att_id]
    out = ao_agent.resolve_attempt(env.conn, att_id, none=True,
                                   now=env.clock.now())
    assert out["state"] == "stopped"
    _assert_none_released(env, att_id)


def test_ac_x1_f5_none_between_mark_and_write_stays_stopped(
        env, fake_ao, tmp_path, monkeypatch):
    """AC-X1-F5b (integration, D-178): the operator's --none commits
    its stop between reconcile's committed mark and the pass's
    ambiguous write — here the attempt was already superseded through
    the real stop path (ownerless task fence), so the guard has no
    orphaned mark to refuse on. The conditional UPDATE sees the row
    no longer matches what the pass marked, so reconcile drops only
    its own mark, re-holds no slots and records no quarantine: the
    attempt stays stopped and its slots stay released."""
    att_id = _f4_quarantined(env, fake_ao, tmp_path)
    set_live_sessions(fake_ao, [])
    live = helpers.task_row(env, "t1")["active_fence"]
    # supersede through the REAL stop path: the task fence is revoked
    # to an ownerless value while the attempt keeps 'quarantined'
    # holding its slots — the shape where --none may still commit
    # under a live mark (the live fence is not this attempt's own,
    # so there is no orphaned mark to unwrap)
    scheduler.stop_attempt(env.conn, att_id, now=env.clock.now())
    active = helpers.task_row(env, "t1")["active_fence"]
    assert active != live
    assert _fence_owner(env, active)["attempt_id"] is None
    assert attempt(env, att_id)["state"] == "quarantined"

    real_probe = scheduler._probe_start_evidence

    def none_between_mark_and_write(*args, **kwargs):
        # runs after the pass's fence-bump committed and before its
        # decision transaction opens — exactly the F5 window
        monkeypatch.setattr(
            scheduler, "_probe_start_evidence", real_probe)
        out = ao_agent.resolve_attempt(
            env.conn, att_id, none=True, now=env.clock.now())
        assert out["state"] == "stopped"
        return real_probe(*args, **kwargs)

    monkeypatch.setattr(
        scheduler, "_probe_start_evidence", none_between_mark_and_write)
    rep = scheduler.reconcile(env.conn, {"fake": env.runner},
                              now=env.clock.now())
    # no quarantine was recorded: the pass's ambiguous write saw the
    # operator's committed stop and dropped only its own mark
    assert att_id not in rep["quarantined"]
    att = _assert_none_released(env, att_id)
    assert att["fence"] == live             # the pass's mark dropped
    assert scheduler.status(env.conn)["worker_slots_free"] == 2
    # AC-X1-F1: the rejected CAS decided nothing — no reconciled event
    _no_reconciled_event(env, att_id)


def test_ac_x1_f5_reattach_refuses_over_concurrent_mark(
        env, fake_ao, tmp_path, monkeypatch):
    """AC-X1-F5 (unit, D-178, tier-A concurrency): a second reconcile
    pass's committed mark landing inside this pass's probe window is
    "the operator acted" case for the reattach write — the row's fence
    no longer matches the mark this pass left, so the conditioned
    UPDATE writes nothing, the pass drops only its own mark (the
    foreign bump is left alone) and records no reattach."""
    helpers.make_account(env, "f1", grants=[("p1", "worker", "fake")])
    helpers.make_task(env, "tf", selector=helpers.exact("f1"),
                      backend="fake")
    task = env.conn.execute(
        "SELECT * FROM tasks WHERE task_id='tf'").fetchone()
    with tx(env.conn):
        att, _reason = scheduler.reserve(
            env.conn, task, now=env.clock.now())
    aid = att["attempt_id"]
    # durable handle so the pass's probe reads 'launched'
    env.runner.start({"attempt_id": aid, "packet_digest": "d"})

    real_probe = scheduler._probe_start_evidence
    foreign_mark = {}

    def pass2_marks(*args, **kwargs):
        # a concurrent coordinator's own committed fence bump, taken
        # between this pass's mark and its decision transaction
        monkeypatch.setattr(
            scheduler, "_probe_start_evidence", real_probe)
        cur = env.conn.execute(
            "INSERT INTO fences (attempt_id, created_at) VALUES (?, ?)",
            (aid, str(env.clock.now())))
        foreign_mark["fence"] = cur.lastrowid
        env.conn.execute(
            "UPDATE attempts SET fence=? WHERE attempt_id=?",
            (cur.lastrowid, aid))
        return real_probe(*args, **kwargs)

    monkeypatch.setattr(
        scheduler, "_probe_start_evidence", pass2_marks)
    rep = scheduler.reconcile(env.conn, {"fake": env.runner},
                              now=env.clock.now())
    # no reattach over the foreign mark: nothing was written — the
    # attempt keeps the concurrent pass's fence, its 'reserved' state
    # and its unrecorded handle
    assert aid not in rep["reattached"]
    assert aid not in rep["quarantined"]
    att = helpers.attempt_row(env, aid)
    assert att["fence"] == foreign_mark["fence"]
    assert att["state"] == "reserved"
    assert att["external_handle"] is None
    assert helpers.task_row(env, "tf")["status"] == "reserved"
    # AC-X1-F1: the rejected CAS decided nothing — no reconciled event
    _no_reconciled_event(env, aid)


def test_ac_x1_f5_reattach_refuses_over_concurrent_state_change(
        env, fake_ao, tmp_path, monkeypatch):
    """AC-X1-F5 (unit, D-178): the reattach write's state condition —
    a concurrent claim moved the row 'reserved'->'running' BETWEEN the
    pass's mark and its decision write while the mark's fence still
    sits on the row, so only the state clause sees the row changed:
    the conditioned UPDATE writes nothing, the pass drops its own
    mark and the concurrent claim's outcome is left alone."""
    helpers.make_account(env, "f1", grants=[("p1", "worker", "fake")])
    helpers.make_task(env, "tf", selector=helpers.exact("f1"),
                      backend="fake")
    task = env.conn.execute(
        "SELECT * FROM tasks WHERE task_id='tf'").fetchone()
    with tx(env.conn):
        att, _reason = scheduler.reserve(
            env.conn, task, now=env.clock.now())
    aid = att["attempt_id"]
    live = helpers.task_row(env, "tf")["active_fence"]
    env.runner.start({"attempt_id": aid, "packet_digest": "d"})

    real_probe = scheduler._probe_start_evidence

    def claim_lands(*args, **kwargs):
        # a concurrent launch claim committed inside the probe window:
        # 'reserved' -> 'running' with a not-yet-recorded handle — the
        # fence still carries this pass's mark
        monkeypatch.setattr(
            scheduler, "_probe_start_evidence", real_probe)
        env.conn.execute(
            "UPDATE attempts SET state='running' WHERE attempt_id=?",
            (aid,))
        return real_probe(*args, **kwargs)

    monkeypatch.setattr(
        scheduler, "_probe_start_evidence", claim_lands)
    rep = scheduler.reconcile(env.conn, {"fake": env.runner},
                              now=env.clock.now())
    assert aid not in rep["reattached"]
    assert aid not in rep["quarantined"]
    att = helpers.attempt_row(env, aid)
    # the claim's outcome is untouched — its 'running' state and its
    # still-unrecorded handle — and only the pass's mark was dropped
    assert att["state"] == "running"
    assert att["external_handle"] is None
    assert att["fence"] == live
    # AC-X1-F1: the rejected CAS decided nothing — no reconciled event
    _no_reconciled_event(env, aid)


# --------------------------- AC-X1-F2: stale-launched CAS (D-180)


def test_ac_x1_f2_stop_between_mark_and_stale_write_stays_stopped(
        env, monkeypatch):
    """AC-X1-F2 (D-180): the launched+stale quarantine write is held
    to the same CAS discipline as the ambiguous branch — the row is
    written only while it still carries the state and mark the pass
    saw. The operator's account revoke commits BETWEEN the pass's
    committed mark and its decision write: the REAL stop path revokes
    the task fence, releases every slot and leaves the attempt
    'stopped' — so the conditioned UPDATE matches zero rows, the pass
    drops only its own mark, re-holds no slots, reports no quarantine
    and records no attempt.reconciled event (AC-X1-F1)."""
    helpers.make_account(env, "f1", grants=[("p1", "worker", "fake")])
    helpers.make_task(env, "tf", selector=helpers.exact("f1"),
                      backend="fake")
    task = env.conn.execute(
        "SELECT * FROM tasks WHERE task_id='tf'").fetchone()
    with tx(env.conn):
        att, _ = scheduler.reserve(
            env.conn, task, now=env.clock.now())
    aid = att["attempt_id"]
    prior = att["fence"]
    # the launch landed durably — the pass's probe reads 'launched' —
    # but the child can never be proven dead, so the stale-launched
    # branch's release proof fails and only its quarantine write is
    # under test
    env.runner.start({"attempt_id": aid, "packet_digest": "d"})

    def bad_cancel(handle):
        raise RuntimeError("cannot verify termination")
    env.runner.cancel = bad_cancel

    real_probe = scheduler._probe_start_evidence

    def revoke_between_mark_and_write(*args, **kwargs):
        # the operator's stop commits inside the probe window — after
        # this pass's fence bump committed, before its decision write
        monkeypatch.setattr(
            scheduler, "_probe_start_evidence", real_probe)
        accounts.revoke(env.conn, "f1", now=env.clock.now())
        return real_probe(*args, **kwargs)

    monkeypatch.setattr(
        scheduler, "_probe_start_evidence", revoke_between_mark_and_write)
    rep = scheduler.reconcile(env.conn, {"fake": env.runner},
                              now=env.clock.now())
    # the operator's resolution stands untouched: still 'stopped',
    # slots stay released, nothing reported quarantined/released/
    # reattached and only the pass's own mark was dropped
    assert aid not in rep["quarantined"]
    assert aid not in rep["released"]
    assert aid not in rep["reattached"]
    att = helpers.attempt_row(env, aid)
    assert att["state"] == "stopped"
    assert att["fence"] == prior             # the pass's mark dropped
    assert helpers.free_account_slots(env, "f1") == 1
    assert scheduler.status(env.conn)["worker_slots_free"] == 2
    _no_reconciled_event(env, aid)


# --------------------------- AC-X1-G: decision-transaction ownership guard
# (D-181)


def _reserved_fake_attempt(env):
    """A fake-backend worker attempt freshly reserved: the account and
    worker slot rows bound, the task 'reserved', the dispatch intent
    pending."""
    helpers.make_account(env, "f1", grants=[("p1", "worker", "fake")])
    helpers.make_task(env, "tf", selector=helpers.exact("f1"),
                      backend="fake")
    task = env.conn.execute(
        "SELECT * FROM tasks WHERE task_id='tf'").fetchone()
    with tx(env.conn):
        att, _reason = scheduler.reserve(
            env.conn, task, now=env.clock.now())
    return att["attempt_id"]


def _foreign_mark_during_probe(env, monkeypatch, att_id):
    """A second reconcile pass's committed fence mark landing inside
    this pass's probe window — after its own mark committed, before
    its decision transaction opens (the same seam the F5 tests use).
    Returns the dict the foreign fence is recorded into."""
    real_probe = scheduler._probe_start_evidence
    foreign = {}

    def pass2_marks(*args, **kwargs):
        monkeypatch.setattr(
            scheduler, "_probe_start_evidence", real_probe)
        cur = env.conn.execute(
            "INSERT INTO fences (attempt_id, created_at) VALUES (?, ?)",
            (att_id, str(env.clock.now())))
        foreign["fence"] = cur.lastrowid
        env.conn.execute(
            "UPDATE attempts SET fence=? WHERE attempt_id=?",
            (cur.lastrowid, att_id))
        return real_probe(*args, **kwargs)

    monkeypatch.setattr(
        scheduler, "_probe_start_evidence", pass2_marks)
    return foreign


def _assert_pass_wrote_nothing(env, rep, att_id, state, foreign):
    """AC-X1-G (D-181): the guarded pass decided nothing — the row is
    what the foreign mark left (its state, the foreign fence), its
    holds are untouched, no report entry was recorded and no
    attempt.reconciled event exists for it."""
    assert att_id not in rep["released"]
    assert att_id not in rep["quarantined"]
    assert att_id not in rep["reattached"]
    att = helpers.attempt_row(env, att_id)
    assert att["state"] == state
    assert att["fence"] == foreign["fence"]
    assert helpers.free_account_slots(env, "f1") == 0
    assert scheduler.status(env.conn)["worker_slots_free"] == 1
    _no_reconciled_event(env, att_id)


def test_ac_x1_g1_never_release_guarded_by_foreign_mark(
        env, monkeypatch):
    """AC-X1-G1 (D-181): a corroborated 'never' heads for the release
    path, whose writes key on attempt_id alone — the ownership guard
    is its only fence discipline. A second pass's committed mark
    landing inside the probe window means the row is no longer what
    this pass marked: nothing is released, the foreign mark and the
    reservation's holds stand, no event is recorded."""
    aid = _reserved_fake_attempt(env)
    env.runner._save({"handles": {}})          # probe -> 'never'
    foreign = _foreign_mark_during_probe(env, monkeypatch, aid)
    rep = scheduler.reconcile(env.conn, {"fake": env.runner},
                              now=env.clock.now())
    _assert_pass_wrote_nothing(env, rep, aid, "reserved", foreign)
    # the task is not recycled and the pending intent is untouched
    assert helpers.task_row(env, "tf")["status"] == "reserved"
    assert env.conn.execute(
        "SELECT 1 FROM dispatch_intents WHERE attempt_id=?"
        " AND status='pending'", (aid,)).fetchone() is not None


def test_ac_x1_g2_stale_launched_release_guarded_by_foreign_mark(
        env, monkeypatch):
    """AC-X1-G2 (D-181): the stale-launched release proof would pass —
    durable handle, cancellation verified terminal — but the release
    writes key on attempt_id alone, so the guard is its only fence
    discipline. The foreign mark in the probe window leaves the row
    quarantined under the foreign fence: no release, no slot freeing,
    no cancel sent, no event."""
    aid = _reserved_fake_attempt(env)
    env.runner.start({"attempt_id": aid, "packet_digest": "d"})
    # held quarantined while ambiguous — stale at decision
    env.conn.execute(
        "UPDATE attempts SET state='quarantined' WHERE attempt_id=?",
        (aid,))
    foreign = _foreign_mark_during_probe(env, monkeypatch, aid)
    rep = scheduler.reconcile(env.conn, {"fake": env.runner},
                              now=env.clock.now())
    _assert_pass_wrote_nothing(env, rep, aid, "quarantined", foreign)
    # cancel was never even sent — the child is still live evidence
    assert env.runner.inspect(f"fake-{aid}")["status"] == "running"
    assert helpers.task_row(env, "tf")["status"] == "reserved"


def test_ac_x1_g3_stale_launched_quarantine_guarded_by_foreign_mark(
        env, monkeypatch):
    """AC-X1-G3 (D-181): stale-launched with termination UNVERIFIED
    heads for the quarantine write — the guard also covers it. The
    foreign mark in the probe window leaves the row reserved under
    the foreign fence: no quarantine write, no slot re-hold, no
    report entry, no event."""
    aid = _reserved_fake_attempt(env)
    env.runner.start({"attempt_id": aid, "packet_digest": "d"})

    def bad_cancel(handle):
        raise RuntimeError("cannot verify termination")
    env.runner.cancel = bad_cancel
    # superseded while ambiguous: the task's active fence no longer
    # names this attempt's reservation fence
    scheduler._bump_task_fence(env.conn, "tf", 1, env.clock.now())
    foreign = _foreign_mark_during_probe(env, monkeypatch, aid)
    rep = scheduler.reconcile(env.conn, {"fake": env.runner},
                              now=env.clock.now())
    _assert_pass_wrote_nothing(env, rep, aid, "reserved", foreign)


def test_ac_x1_g4_ambiguous_quarantine_guarded_by_foreign_mark(
        env, monkeypatch):
    """AC-X1-G4 (D-181): an unsettled launch intent degrades the
    'never' probe to 'unknown' — the ambiguous quarantine write. The
    foreign mark in the probe window leaves the row reserved under
    the foreign fence: no quarantine write, no re-hold, no event."""
    aid = _reserved_fake_attempt(env)
    env.runner._save({"handles": {}})          # probe -> 'never'
    scheduler._write_launch_intent(env.conn, aid)   # -> 'unknown'
    foreign = _foreign_mark_during_probe(env, monkeypatch, aid)
    rep = scheduler.reconcile(env.conn, {"fake": env.runner},
                              now=env.clock.now())
    _assert_pass_wrote_nothing(env, rep, aid, "reserved", foreign)


def test_ac_x1_g5_reattach_guarded_by_foreign_mark(env, monkeypatch):
    """AC-X1-G5 (D-181): 'launched' with a live task fence heads for
    the reattach write — the guard also covers it. The foreign mark
    in the probe window leaves the row reserved under the foreign
    fence: no running write, no launched intent, no task promotion,
    no event."""
    aid = _reserved_fake_attempt(env)
    env.runner.start({"attempt_id": aid, "packet_digest": "d"})
    foreign = _foreign_mark_during_probe(env, monkeypatch, aid)
    rep = scheduler.reconcile(env.conn, {"fake": env.runner},
                              now=env.clock.now())
    _assert_pass_wrote_nothing(env, rep, aid, "reserved", foreign)
    att = helpers.attempt_row(env, aid)
    assert att["external_handle"] is None
    assert helpers.task_row(env, "tf")["status"] == "reserved"
    assert env.conn.execute(
        "SELECT 1 FROM dispatch_intents WHERE attempt_id=?"
        " AND status='pending'", (aid,)).fetchone() is not None
