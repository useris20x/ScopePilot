"""Lead regression for stale probe evidence during a planning start."""
from scopepilot import scheduler
from test_m5p_slots import _plan_task, _reserve, _setup, _worker_slot
import helpers
import json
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
    packet = helpers.make_local_packet(
        tmp_path, attempt_id='a', launcher='sleep 1')
    def ambiguous(*args, **kwargs):
        raise RuntimeError('spawn outcome unknown')
    monkeypatch.setattr('scopepilot.runners.subprocess.Popen', ambiguous)
    with pytest.raises(RuntimeError, match='spawn outcome unknown'):
        runner.start(packet)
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


def test_ac_s3_reaper_discharges_on_probe_never(tmp_path):
    """A raised detached start is discharged only on a durable 'never'."""
    from scopepilot import planner

    class FinishedThread:
        def join(self):
            pass

    class NeverRunner:
        def probe(self, attempt_id):
            return 'never'

    class Clock:
        def now(self):
            return 0

    intent = tmp_path / 'launch-intents' / 'attempt.json'
    intent.parent.mkdir()
    intent.write_text('{}')
    wrapper = planner._PlanRunner(
        NeverRunner(), 'plan', clock=Clock(), deadline=10,
        cap_seconds=10, result_file='scopepilot-plan.json',
        data_dir=str(tmp_path))
    wrapper._reap_start({'e': RuntimeError('proven non-spawn')},
                        FinishedThread(), 'attempt')
    assert not intent.exists()


def test_ac_s3_reaper_discharges_on_persisted_handle(tmp_path):
    """A raised detached start whose handle DID persist is a verified
    start: the reaper cancel-verifies the child, then discharges."""
    from scopepilot import planner
    cancelled = []

    class FinishedThread:
        def join(self):
            pass

    class HandleRunner:
        def probe(self, attempt_id):
            return 'launched'

        def handle_for(self, attempt_id):
            return 'h-attempt'

        def inspect(self, handle):
            return {'status': 'cancelled'}

        def cancel(self, handle):
            cancelled.append(handle)

    class Clock:
        def now(self):
            return 0

    intent = tmp_path / 'launch-intents' / 'attempt.json'
    intent.parent.mkdir()
    intent.write_text('{}')
    wrapper = planner._PlanRunner(
        HandleRunner(), 'plan', clock=Clock(), deadline=10,
        cap_seconds=10, result_file='scopepilot-plan.json',
        data_dir=str(tmp_path))
    wrapper._reap_start({'e': RuntimeError('ack lost after spawn')},
                        FinishedThread(), 'attempt')
    assert cancelled == ['h-attempt']
    assert not intent.exists()


def test_ac_s3_missing_handle_detached_start_keeps_scheduler_intent(tmp_path):
    """A detached start that returned without a handle is ambiguous
    too — no verified start, no proven never: the intent survives."""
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
    wrapper._reap_start({'v': None}, FinishedThread(), 'attempt')
    assert intent.exists()


def test_ac_s3_reaper_returned_unpersisted_handle_keeps_scheduler_intent(
        tmp_path):
    """A detached start that RETURNED a handle the runner never
    persisted is not a verified start: the orphan is still
    cancel-verified, but the bare return value is not durable
    corroboration — the intent survives (D-148)."""
    from scopepilot import planner
    cancelled = []

    class FinishedThread:
        def join(self):
            pass

    class EphemeralRunner:
        def probe(self, attempt_id):
            return 'never'   # nothing durable — a live child may exist

        def handle_for(self, attempt_id):
            return None      # the returned handle was never persisted

        def inspect(self, handle):
            return {'status': 'gone'}

        def cancel(self, handle):
            cancelled.append(handle)

    class Clock:
        def now(self):
            return 0

    intent = tmp_path / 'launch-intents' / 'attempt.json'
    intent.parent.mkdir()
    intent.write_text('{}')
    wrapper = planner._PlanRunner(
        EphemeralRunner(), 'plan', clock=Clock(), deadline=10,
        cap_seconds=10, result_file='scopepilot-plan.json',
        data_dir=str(tmp_path))
    wrapper._reap_start({'v': 'h-ephemeral'}, FinishedThread(), 'attempt')
    assert cancelled == ['h-ephemeral']      # orphan still kill-requested
    assert intent.exists()


def test_ac_s3_reaper_returned_persisted_handle_discharges(tmp_path):
    """A detached start that returned a handle the runner DID persist
    is a verified start: cancel-verify it, then discharge."""
    from scopepilot import planner
    cancelled = []

    class FinishedThread:
        def join(self):
            pass

    class PersistedRunner:
        def probe(self, attempt_id):
            return 'launched'

        def handle_for(self, attempt_id):
            return 'h-persisted'

        def inspect(self, handle):
            return {'status': 'cancelled'}

        def cancel(self, handle):
            cancelled.append(handle)

    class Clock:
        def now(self):
            return 0

    intent = tmp_path / 'launch-intents' / 'attempt.json'
    intent.parent.mkdir()
    intent.write_text('{}')
    wrapper = planner._PlanRunner(
        PersistedRunner(), 'plan', clock=Clock(), deadline=10,
        cap_seconds=10, result_file='scopepilot-plan.json',
        data_dir=str(tmp_path))
    wrapper._reap_start({'v': 'h-persisted'}, FinishedThread(), 'attempt')
    assert cancelled == ['h-persisted']
    assert not intent.exists()


def test_ac_s3_launch_discharges_on_claimed_handle_only_with_durable_evidence(
        env):
    """A returned-but-unpersisted handle keeps the launch intent until
    the claim binds external_handle — equivalent durable corroboration
    — while a declined claim leaves the residue guarding the orphan
    resolution."""
    from scopepilot.runners import FakeRunner

    class Unpersisted(FakeRunner):
        def handle_for(self, attempt_id):
            return None      # record exists on disk only via _load

    _setup(env)
    runner = Unpersisted(str(env.tmp_path / 'unp.json'))
    runner._save({'handles': {}})
    task = _plan_task(env, 'plan-architect', role='architect')
    attempt, _ = _reserve(env, task)
    aid = attempt['attempt_id']
    handle = scheduler.launch(env.conn, runner, attempt,
                              now=env.clock.now())
    # the claim made the handle durable: intent discharged, running
    assert handle == f'fake-{aid}'
    att = helpers.attempt_row(env, aid)
    assert att['state'] == 'running'
    assert att['external_handle'] == handle
    assert not scheduler._launch_intent_exists(env.conn, aid)


def test_ac_s3_raised_detached_start_quarantines_both_slots_across_coordinators(
        env, monkeypatch):
    """A timed-out planner start whose detached thread RAISED
    ambiguously keeps the scheduler launch intent — a second
    coordinator (own sqlite connection, no access to this process's
    start registry) reads durable 'unknown' residue and keeps the
    quarantine retaining BOTH slot holds."""
    import threading
    from scopepilot import planner
    from scopepilot.db import connect
    from scopepilot.runners import FakeRunner

    class AmbiguousRaise(FakeRunner):
        """start raises AFTER its durable intent is planted, without
        proving non-spawn — LocalRunner's ambiguous-Popen semantics."""

        def start(self, packet):
            self._intents.write(packet['attempt_id'], 'fake')
            raise RuntimeError('spawn outcome unknown')

    _setup(env)
    runner = AmbiguousRaise(str(env.tmp_path / 'amb.json'))
    runner._save({'handles': {}})
    task = _plan_task(env, 'plan-architect', role='architect')
    attempt, _ = _reserve(env, task)
    aid = attempt['attempt_id']
    entered = threading.Event()
    proceed = threading.Event()
    orig_start = runner.start

    def gated(packet):
        entered.set()
        assert proceed.wait(15)
        return orig_start(packet)

    runner.start = gated
    reaped = threading.Event()
    wrapped = planner._PlanRunner(
        runner, 'plan', clock=env.clock,
        deadline=env.clock.now() + 0.05, cap_seconds=0.05,
        result_file='scopepilot-plan.json', data_dir=env.data_dir)
    orig_reap = wrapped._reap_start

    def watched(box, t, attempt_id):
        try:
            orig_reap(box, t, attempt_id)
        finally:
            reaped.set()

    wrapped._reap_start = watched
    try:
        assert scheduler.launch(env.conn, wrapped, attempt,
                                now=env.clock.now()) is None
        assert entered.wait(5)
        # the outer timeout kept the durable guard; the ambiguous
        # launch is already quarantined holding both slots
        assert scheduler._launch_intent_exists(env.conn, aid)
        assert helpers.attempt_row(env, aid)['state'] == 'quarantined'
        proceed.set()
        assert reaped.wait(10)
        # the raised thread left the intent in place — 'unknown'
        # residue, never discharged on a guessed outcome
        assert scheduler._launch_intent_exists(env.conn, aid)
        assert runner.probe(aid) == 'unknown'
        # foreign coordinator: durable state only — its own connection
        # and no visibility into this process's start registry
        monkeypatch.setattr(scheduler, '_start_activity',
                            lambda _: (0, 0))
        conn2 = connect(env.data_dir)
        try:
            rep = scheduler.reconcile(conn2, {'fake': runner},
                                      now=env.clock.now())
        finally:
            conn2.close()
        assert aid in rep['quarantined']
        assert aid not in rep['released']
        att = helpers.attempt_row(env, aid)
        assert att['state'] == 'quarantined'
        assert helpers.free_account_slots(env, 'arch-1') == 0
        assert _worker_slot(env, aid) is not None
        # the ambiguous residue holds until evidence resolves it — a
        # proven 'never' (both intents discharged) releases both slots
        scheduler._clear_launch_intent(env.conn, aid)
        runner._intents.clear(aid)
        conn2 = connect(env.data_dir)
        try:
            rep = scheduler.reconcile(conn2, {'fake': runner},
                                      now=env.clock.now())
        finally:
            conn2.close()
        assert aid in rep['released']
        assert helpers.free_account_slots(env, 'arch-1') == 1
    finally:
        proceed.set()


def test_ac_s3_timeout_before_runner_intent_keeps_scheduler_guard(env, monkeypatch):
    """A runner without _intents may not publish its durable start record yet."""
    import threading
    from scopepilot import planner
    _setup(env)
    task = _plan_task(env, 'plan-architect', role='architect')
    attempt, _ = _reserve(env, task)
    aid = attempt['attempt_id']
    entered, proceed = threading.Event(), threading.Event()

    class DelayedRunner:
        name = 'fake'
        def start(self, packet):
            entered.set()
            assert proceed.wait(10)
            raise RuntimeError('ambiguous')
        def probe(self, attempt_id):
            return 'never'
        def handle_for(self, attempt_id):
            return None

    runner = DelayedRunner()
    wrapper = planner._PlanRunner(runner, 'plan', clock=env.clock,
        deadline=env.clock.now() + 0.05, cap_seconds=0.05,
        result_file='scopepilot-plan.json', data_dir=env.data_dir)
    try:
        assert scheduler.launch(env.conn, wrapper, attempt, now=env.clock.now()) is None
        assert entered.wait(1)
        assert scheduler._launch_intent_exists(env.conn, aid)
        monkeypatch.setattr(scheduler, '_start_activity', lambda _: (0, 0))
        result = scheduler.reconcile(env.conn, {'fake': runner}, now=env.clock.now())
        assert aid not in result['released']
        assert helpers.free_account_slots(env, 'arch-1') == 0
        assert _worker_slot(env, aid) is not None
    finally:
        proceed.set()


def test_ac_s3_synchronous_ambiguous_raise_keeps_durable_scheduler_intent(env):
    """A raised start without durable settlement must retain its guard."""
    _setup(env)
    task = _plan_task(env, 'plan-architect', role='architect')
    attempt, _ = _reserve(env, task)
    aid = attempt['attempt_id']

    class AmbiguousRunner:
        name = 'fake'

        def start(self, packet):
            raise RuntimeError('spawn outcome unknown')

        def probe(self, attempt_id):
            return 'unknown'

        def handle_for(self, attempt_id):
            return None

    assert scheduler.launch(env.conn, AmbiguousRunner(), attempt,
                            now=env.clock.now()) is None
    assert helpers.attempt_row(env, aid)['state'] == 'quarantined'
    assert scheduler._launch_intent_exists(env.conn, aid)
    assert helpers.free_account_slots(env, 'arch-1') == 0
    assert _worker_slot(env, aid) is not None


def test_ac_s3_settled_raise_residue_releases_on_proven_never(
        env, monkeypatch):
    """D-151: a synchronous ambiguous raise retains the launch intent
    marked SETTLED — the start call provably completed, so only the
    runner's durable spawn evidence remains open. Once the runner can
    prove 'never', a foreign coordinator (own connection, no access to
    this process's start registry) releases BOTH slot holds; an
    UNSETTLED residue would still hold."""
    from scopepilot.db import connect
    _setup(env)
    task = _plan_task(env, 'plan-architect', role='architect')
    attempt, _ = _reserve(env, task)
    aid = attempt['attempt_id']

    class FlippingRunner:
        name = 'fake'
        verdict = 'unknown'      # 'unknown' until its store exists

        def start(self, packet):
            raise RuntimeError('spawn outcome unknown')

        def probe(self, attempt_id):
            return self.verdict

        def handle_for(self, attempt_id):
            return None

    runner = FlippingRunner()
    assert scheduler.launch(env.conn, runner, attempt,
                            now=env.clock.now()) is None
    assert helpers.attempt_row(env, aid)['state'] == 'quarantined'
    # the retained intent exists AND is settled — the owning launch's
    # start call is durably finished
    intent = os.path.join(env.data_dir, 'launch-intents', f'{aid}.json')
    assert scheduler._launch_intent_exists(env.conn, aid)
    assert json.loads(open(intent).read()).get('settled') is True
    assert helpers.free_account_slots(env, 'arch-1') == 0
    assert _worker_slot(env, aid) is not None
    # durable 'never' lands later: a foreign coordinator may release
    runner.verdict = 'never'
    monkeypatch.setattr(scheduler, '_start_activity', lambda _: (0, 0))
    conn2 = connect(env.data_dir)
    try:
        rep = scheduler.reconcile(conn2, {'fake': runner},
                                  now=env.clock.now())
    finally:
        conn2.close()
    assert aid in rep['released']
    att = helpers.attempt_row(env, aid)
    assert att['state'] == 'stopped'
    assert helpers.free_account_slots(env, 'arch-1') == 1


def test_ac_s3_reaper_marks_retained_intent_settled(tmp_path):
    """A joined-but-ambiguous detached start leaves a SETTLED residue:
    the start call is durably finished, so a later corroborated 'never'
    can release — only a still-in-flight start keeps it UNSETTLED."""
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
    assert json.loads(intent.read_text()).get('settled') is True


def test_ac_s3_returned_unpersisted_handle_residue_stays_unsettled(
        tmp_path):
    """A detached start that RETURNED a handle never durably recorded
    is positive spawn evidence: the residue must stay UNSETTLED so a
    later bare 'never' can never free the reservation under a possibly
    live unrecorded child."""
    from scopepilot import planner

    class FinishedThread:
        def join(self):
            pass

    class EphemeralRunner:
        def probe(self, attempt_id):
            return 'never'

        def handle_for(self, attempt_id):
            return None

        def inspect(self, handle):
            return {'status': 'gone'}

        def cancel(self, handle):
            pass

    class Clock:
        def now(self):
            return 0

    intent = tmp_path / 'launch-intents' / 'attempt.json'
    intent.parent.mkdir()
    intent.write_text('{}')
    wrapper = planner._PlanRunner(
        EphemeralRunner(), 'plan', clock=Clock(), deadline=10,
        cap_seconds=10, result_file='scopepilot-plan.json',
        data_dir=str(tmp_path))
    wrapper._reap_start({'v': 'h-ephemeral'}, FinishedThread(), 'attempt')
    assert intent.exists()
    assert not json.loads(intent.read_text()).get('settled')
