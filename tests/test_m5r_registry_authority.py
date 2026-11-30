"""Lead regression for stale probe evidence during a planning start."""
from scopepilot import scheduler
from test_m5p_slots import _plan_task, _reserve, _setup, _worker_slot
import helpers
import json
import os
import pytest
from scopepilot.runners import LocalRunner


def test_d156_local_inflight_start_vetoes_release_on_never(
        env, monkeypatch):
    """D-156: the start registry only vetoes. While this process still
    counts the start as in flight (0, 1), a 'never' sample cannot release;
    both holds stay and the attempt is quarantined."""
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
    # Local registry still counts the start in flight: veto the release.
    runner.verdict = 'never'
    monkeypatch.setattr(scheduler, '_start_activity', lambda _: (0, 1))
    conn2 = connect(env.data_dir)
    try:
        rep = scheduler.reconcile(conn2, {'fake': runner},
                                  now=env.clock.now())
    finally:
        conn2.close()
    assert aid not in rep['released']
    assert aid in rep['quarantined']
    att = helpers.attempt_row(env, aid)
    assert att['state'] == 'quarantined'
    assert helpers.free_account_slots(env, 'arch-1') == 0
    assert _worker_slot(env, aid) is not None


def test_ac2_live_start_count_vetoes_never_release_unit(env):
    """AC-2 (unit, single connection): a start still executing in THIS
    process — live count nonzero at both registry edges — vetoes a
    corroborated 'never' even with a settled, unchanged launch intent
    and no durable handle: the registry only ever vetoes, so reconcile
    quarantines and BOTH holds stay."""
    _setup(env)
    task = _plan_task(env, 'plan-architect', role='architect')
    attempt, _ = _reserve(env, task)
    aid = attempt['attempt_id']
    env.runner._save({'handles': {}})
    scheduler._write_launch_intent(env.conn, aid)
    scheduler._settle_launch_intent(env.conn, aid)
    with scheduler.track_start(aid):
        rep = scheduler.reconcile(env.conn, {'fake': env.runner},
                                  now=env.clock.now())
    assert aid not in rep['released']
    assert aid in rep['quarantined']
    assert helpers.attempt_row(env, aid)['state'] == 'quarantined'
    assert helpers.free_account_slots(env, 'arch-1') == 0
    assert _worker_slot(env, aid) is not None


def test_ac2_completed_start_mid_window_vetoes_never_release(
        env, monkeypatch):
    """AC-2 (unit, single connection): a start that begins AND ends
    inside the probe window — the completed count changes between the
    two registry edges — stales the 'never' even with a settled,
    unchanged launch intent and no durable handle: the spawn may have
    landed between the edges, so reconcile quarantines and BOTH holds
    stay."""
    _setup(env)
    task = _plan_task(env, 'plan-architect', role='architect')
    attempt, _ = _reserve(env, task)
    aid = attempt['attempt_id']
    env.runner._save({'handles': {}})
    scheduler._write_launch_intent(env.conn, aid)
    scheduler._settle_launch_intent(env.conn, aid)
    probe = env.runner.probe
    def start_completes_mid_sample(a):
        result = probe(a)
        assert result == 'never'
        # a detached start for this attempt begins and ends inside the
        # sample window — completed count 0 -> 1 between the edges
        with scheduler.track_start(a):
            pass
        return result
    monkeypatch.setattr(env.runner, 'probe', start_completes_mid_sample)
    rep = scheduler.reconcile(env.conn, {'fake': env.runner},
                              now=env.clock.now())
    assert aid not in rep['released']
    assert aid in rep['quarantined']
    assert helpers.attempt_row(env, aid)['state'] == 'quarantined'
    assert helpers.free_account_slots(env, 'arch-1') == 0
    assert _worker_slot(env, aid) is not None
