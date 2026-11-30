"""Lead regression for stale probe evidence during a planning start."""
from scopepilot import scheduler
from test_m5p_slots import _plan_task, _reserve, _setup, _worker_slot
import helpers
import os
import pytest
from scopepilot.runners import LocalRunner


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


def test_ac_s3_ambiguous_spawn_exception_preserves_intent(tmp_path, monkeypatch):
    runner = LocalRunner(str(tmp_path / 'local.json'))
    runner._save({'handles': {}})
    def ambiguous(*args, **kwargs):
        raise RuntimeError('spawn outcome unknown')
    monkeypatch.setattr('scopepilot.runners.subprocess.Popen', ambiguous)
    with pytest.raises(RuntimeError):
        runner.start({'attempt_id': 'a', 'launcher': 'sleep 1'})
    assert runner.probe('a') == 'unknown'


def test_ac_s3_directory_fsync_failure_fails_closed(tmp_path, monkeypatch):
    runner = LocalRunner(str(tmp_path / 'local.json'))
    original_fsync = os.fsync
    def fail_directory(fd):
        if os.path.isdir(f'/proc/self/fd/{fd}'):
            raise OSError('directory fsync failed')
        return original_fsync(fd)
    monkeypatch.setattr('scopepilot.runners.os.fsync', fail_directory)
    with pytest.raises(OSError, match='directory fsync failed'):
        runner._intents.write('a', 'local')


def test_ac_s3_probe_does_not_miss_handle_published_while_sampling(tmp_path, monkeypatch):
    """A start can publish its handle and remove intent during a probe."""
    from scopepilot.runners import FakeRunner
    runner = FakeRunner(str(tmp_path / 'runner.json'))
    runner._save({'handles': {}})
    runner._intents.write('race', 'fake')
    original_load = runner._load

    def load_before_publication():
        snapshot = original_load()
        runner._save({'handles': {'fake-race': {'attempt_id': 'race'}}})
        runner._intents.clear('race')
        return snapshot

    monkeypatch.setattr(runner, '_load', load_before_publication)
    assert runner.probe('race') != 'never'


def test_ac_r1_uses_latest_inbox_candidate_when_canonical_is_stale(env, tmp_path):
    """Sandbox pushes may advance inbox after an earlier canonical mirror."""
    import json
    import os
    import test_m5_planner as t
    t._setup(env)
    files = t._result_files(env)
    calls = []

    def collect(handle):
        attempt_id = t._handles(env)[handle]['attempt_id']
        if not calls:
            t._push_result(env, files, handle, json.dumps(t._plan_doc([t._task('OLD')])))
            hook = os.path.join(env.data_dir, 'inbox', f'{attempt_id}.git', 'hooks', 'pre-receive')
            os.unlink(hook)  # emulate sandbox: canonical is unmounted during next push
            t._push_result(env, files, handle, json.dumps(t._plan_doc([t._task('NEW')])))
        else:
            t._push_result(env, files, handle, json.dumps(t._verdict_doc()))
        calls.append(handle)
        return {'outcome': 'completed', 'handle': handle}

    env.runner.collect = collect
    report = t._run(env, tmp_path)
    assert report['outcome'] == 'planned'
    assert report['tasks_proposed'] == ['NEW']


def test_ac_s3_timed_out_planner_start_keeps_durable_guard_across_coordinators(env, monkeypatch):
    """A second coordinator cannot see the first process's start registry."""
    import threading
    from scopepilot import planner
    _setup(env)
    task = _plan_task(env, 'plan-architect', role='architect')
    attempt, _ = _reserve(env, task)
    aid = attempt['attempt_id']
    env.runner._save({'handles': {}})
    entered = threading.Event()
    proceed = threading.Event()
    original_start = env.runner.start

    def delayed_start(packet):
        entered.set()
        assert proceed.wait(5)
        return original_start(packet)

    env.runner.start = delayed_start
    wrapped = planner._PlanRunner(env.runner, 'plan', clock=env.clock,
                                  deadline=env.clock.now() + 0.05,
                                  cap_seconds=0.05, result_file='scopepilot-plan.json')
    try:
        assert scheduler.launch(env.conn, wrapped, attempt, now=env.clock.now()) is None
        assert entered.wait(1)
        # Reconcile in a separate process has no access to in-memory activity.
        monkeypatch.setattr(scheduler, '_start_activity', lambda _: (0, 0))
        result = scheduler.reconcile(env.conn, {'fake': env.runner}, now=env.clock.now())
        assert aid not in result['released']
        assert helpers.free_account_slots(env, 'arch-1') == 0
        assert _worker_slot(env, aid) is not None
    finally:
        proceed.set()


@pytest.mark.xfail(strict=True, reason="D-147 cut: follow-up")
def test_ac_s3_ambiguous_detached_start_keeps_scheduler_intent(tmp_path):
    """An unknown start outcome is not proof of launch or non-spawn."""
    from scopepilot import planner

    class FinishedThread:
        def join(self):
            pass

    class UnknownRunner:
        def probe(self, attempt_id):
            return 'unknown'

    class Clock:
        def now(self):
            return 0

    intent = tmp_path / 'launch-intents' / 'attempt.json'
    intent.parent.mkdir()
    intent.write_text('{}')
    wrapper = planner._PlanRunner(
        UnknownRunner(), 'plan', clock=Clock(), deadline=10,
        cap_seconds=10, result_file='scopepilot-plan.json',
        data_dir=str(tmp_path))
    wrapper._reap_start({'e': RuntimeError('ambiguous spawn')},
                        FinishedThread(), 'attempt')
    assert intent.exists()
