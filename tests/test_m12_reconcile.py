"""AC-X1 (M12 merge seam): the D-146 fence-before-probe mark that
``scheduler.reconcile`` leaves on a quarantined row must roll back for
``backend='ao'`` attempts — the D-58 ``ao resolve`` seam authenticates
the quarantined attempt by ``attempts.fence == tasks.active_fence``,
so a persisted mark would orphan it in quarantine forever. Non-AO
quarantines keep the mark (runner evidence, not an operator bind,
resolves them; reattach restores ``prior`` itself), and the
'quarantined' state — never the fence — stays the no-authority gate.
"""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).parent.parent))

import helpers
from scopepilot import ao_agent, scheduler
from scopepilot.db import tx
from test_ao_agent import (attempt, fake_ao, free_slots, live_session,
                           make_account, make_ao_task, reserve_attempt,
                           set_live_sessions, _ao_env)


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
