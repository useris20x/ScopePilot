"""Lead regression for stale probe evidence during a planning start."""
from scopepilot import scheduler
from test_m5p_slots import _plan_task, _reserve, _setup, _worker_slot
import helpers


def test_ac_s3_probe_never_becomes_stale_before_reconcile_checks_guard(env):
    _setup(env)
    task = _plan_task(env, 'plan-architect', role='architect')
    attempt, _ = _reserve(env, task)
    aid = attempt['attempt_id']
    guard = scheduler.track_start(aid)
    guard.__enter__()
    def stale_probe(_):
        # The probe sampled "never" while start was in flight; before its
        # result is consumed the start actually spawns and the guard clears.
        env.runner.start({'attempt_id': aid})
        guard.__exit__(None, None, None)
        return 'never'
    env.runner.probe = stale_probe
    # A just-spawned provider may not have published its handle yet.
    env.runner.handle_for = lambda _: None
    result = scheduler.reconcile(env.conn, {'fake': env.runner}, now=env.clock.now())
    assert aid not in result['released']
    assert helpers.free_account_slots(env, 'arch-1') == 0
    assert _worker_slot(env, aid) is not None


def test_ac_s3_start_begins_and_finishes_during_probe(env):
    _setup(env)
    task = _plan_task(env, 'plan-architect', role='architect')
    attempt, _ = _reserve(env, task)
    aid = attempt['attempt_id']
    def stale_probe(_):
        # Probe samples "never"; an entire start happens before it returns.
        with scheduler.track_start(aid):
            env.runner.start({'attempt_id': aid})
        return 'never'
    env.runner.probe = stale_probe
    # A just-spawned provider may not have published its handle yet.
    env.runner.handle_for = lambda _: None
    result = scheduler.reconcile(env.conn, {'fake': env.runner}, now=env.clock.now())
    assert aid not in result['released']
    assert helpers.free_account_slots(env, 'arch-1') == 0
    assert _worker_slot(env, aid) is not None
