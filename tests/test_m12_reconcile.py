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
