import json
import os

from scopepilot import scheduler
from scopepilot.db import connect, tx
from test_m5p_slots import _setup, _plan_task, _reserve, _worker_slot
import helpers

def test_stale_never_before_foreign_settlement(env, monkeypatch):
    _setup(env)
    task = _plan_task(env, 'plan-architect', role='architect')
    attempt, _ = _reserve(env, task)
    aid = attempt['attempt_id']
    env.runner._save({'handles': {}})
    scheduler._write_launch_intent(env.conn, aid)
    probe = env.runner.probe
    def sampled_then_settled(a):
        result = probe(a)
        assert result == 'never'
        # The other coordinator starts after the snapshot, writes its own
        # durable intent, then its ambiguous start raises and is settled.
        env.runner._intents.write(a, 'fake')
        scheduler._settle_launch_intent(env.conn, a)
        assert probe(a) == 'unknown'
        return result
    monkeypatch.setattr(env.runner, 'probe', sampled_then_settled)
    monkeypatch.setattr(scheduler, '_start_activity', lambda _: (0, 0))
    result = scheduler.reconcile(env.conn, {'fake': env.runner}, now=env.clock.now())
    assert aid not in result['released']
    assert helpers.free_account_slots(env, 'arch-1') == 0
    assert _worker_slot(env, aid) is not None


def test_ac1_intent_settles_mid_probe_quarantines(env, monkeypatch):
    """AC-1 (unit, single connection): a launch intent present at BOTH
    probe edges whose settledness flips inside the window — a foreign
    coordinator's start completing mid-sample — stales the 'never':
    the sample predates the settled launch decision it would otherwise
    trust, so reconcile quarantines and keeps BOTH holds. No runner-
    side intent is written: the scheduler-intent binding alone vetoes.
    """
    _setup(env)
    task = _plan_task(env, 'plan-architect', role='architect')
    attempt, _ = _reserve(env, task)
    aid = attempt['attempt_id']
    env.runner._save({'handles': {}})
    scheduler._write_launch_intent(env.conn, aid)
    probe = env.runner.probe
    def settle_mid_sample(a):
        result = probe(a)
        assert result == 'never'
        # the foreign launch's 'settled' mark lands between the two
        # intent samples — same record, new settledness and write
        # identity (os.replace → new inode)
        scheduler._settle_launch_intent(env.conn, a)
        return result
    monkeypatch.setattr(env.runner, 'probe', settle_mid_sample)
    monkeypatch.setattr(scheduler, '_start_activity', lambda _: (0, 0))
    rep = scheduler.reconcile(env.conn, {'fake': env.runner},
                              now=env.clock.now())
    assert aid not in rep['released']
    assert aid in rep['quarantined']
    assert helpers.attempt_row(env, aid)['state'] == 'quarantined'
    assert helpers.free_account_slots(env, 'arch-1') == 0
    assert _worker_slot(env, aid) is not None


def test_ac3_settled_intent_then_never_releases_unit(env, monkeypatch):
    """AC-3 (unit): a SETTLED launch intent observed BEFORE the probe
    sample and identical at both edges leaves a corroborated 'never'
    trustworthy — quiet registry, no durable handle."""
    _setup(env)
    task = _plan_task(env, 'plan-architect', role='architect')
    attempt, _ = _reserve(env, task)
    aid = attempt['attempt_id']
    env.runner._save({'handles': {}})
    scheduler._write_launch_intent(env.conn, aid)
    scheduler._settle_launch_intent(env.conn, aid)
    monkeypatch.setattr(scheduler, '_start_activity', lambda _: (0, 0))
    probe, before, after, ib, ia = scheduler._probe_start_evidence(
        env.conn, env.runner, aid)
    assert probe == 'never'
    assert ib == ia and ib[0] is True
    assert scheduler._corroborate_never(
        env.conn, env.runner, aid, probe, before, after,
        ib, ia) == 'never'


def test_ac3_settled_intent_then_never_releases_two_coordinators(
        env, monkeypatch):
    """AC-3 (integration, two coordinator connections): the foreign
    launch's retained intent is SETTLED before a second coordinator's
    reconcile probes — unchanged across the sample, registry quiet, no
    durable handle — so the corroborated 'never' releases the
    reservation and both slot holds."""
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
    intent = os.path.join(env.data_dir, 'launch-intents', f'{aid}.json')
    assert json.loads(open(intent).read()).get('settled') is True
    runner.verdict = 'never'
    monkeypatch.setattr(scheduler, '_start_activity', lambda _: (0, 0))
    conn2 = connect(env.data_dir)
    try:
        rep = scheduler.reconcile(conn2, {'fake': runner},
                                  now=env.clock.now())
    finally:
        conn2.close()
    assert aid in rep['released']
    assert helpers.attempt_row(env, aid)['state'] == 'stopped'
    assert helpers.free_account_slots(env, 'arch-1') == 1
    assert _worker_slot(env, aid) is None


def test_ac4_settled_intent_rewrite_mid_sample_quarantines(
        env, monkeypatch):
    """AC-4: the settled residue REWRITTEN inside the probe window —
    same settledness, new write identity (mtime/ino) — stales the
    'never': the launch decision it records may postdate the sample,
    so the reservation quarantines, not releases."""
    _setup(env)
    task = _plan_task(env, 'plan-architect', role='architect')
    attempt, _ = _reserve(env, task)
    aid = attempt['attempt_id']
    env.runner._save({'handles': {}})
    scheduler._write_launch_intent(env.conn, aid)
    scheduler._settle_launch_intent(env.conn, aid)
    probe = env.runner.probe
    def rewrite_mid_sample(a):
        result = probe(a)
        assert result == 'never'
        # foreign coordinator rewrites its settled residue — identity
        # changes (os.replace → new inode), settledness does not
        scheduler._settle_launch_intent(env.conn, a)
        return result
    monkeypatch.setattr(env.runner, 'probe', rewrite_mid_sample)
    monkeypatch.setattr(scheduler, '_start_activity', lambda _: (0, 0))
    rep = scheduler.reconcile(env.conn, {'fake': env.runner},
                              now=env.clock.now())
    assert aid not in rep['released']
    assert aid in rep['quarantined']
    assert helpers.free_account_slots(env, 'arch-1') == 0
    assert _worker_slot(env, aid) is not None


def test_ac4_intent_appearing_mid_sample_quarantines(env, monkeypatch):
    """AC-4: no intent at the first edge, then a foreign coordinator's
    already-settled intent APPEARS inside the probe window — the
    'never' predates that launch decision and cannot release."""
    _setup(env)
    task = _plan_task(env, 'plan-architect', role='architect')
    attempt, _ = _reserve(env, task)
    aid = attempt['attempt_id']
    env.runner._save({'handles': {}})
    probe = env.runner.probe
    def intent_appears(a):
        result = probe(a)
        assert result == 'never'
        scheduler._write_launch_intent(env.conn, a)
        scheduler._settle_launch_intent(env.conn, a)
        return result
    monkeypatch.setattr(env.runner, 'probe', intent_appears)
    monkeypatch.setattr(scheduler, '_start_activity', lambda _: (0, 0))
    rep = scheduler.reconcile(env.conn, {'fake': env.runner},
                              now=env.clock.now())
    assert aid not in rep['released']
    assert aid in rep['quarantined']
    assert helpers.free_account_slots(env, 'arch-1') == 0
    assert _worker_slot(env, aid) is not None


def test_ac4_d146_bump_then_intent_aborts_before_spawn(
        env, monkeypatch):
    """AC-4/D-146 ordering 1: the reconcile fence bump commits BEFORE
    the launch intent is written — the launch's pre-spawn authority
    re-check then sees its fence superseded and aborts before
    runner.start; the just-written intent is discharged."""
    _setup(env)
    task = _plan_task(env, 'plan-architect', role='architect')
    attempt, _ = _reserve(env, task)
    aid = attempt['attempt_id']
    spawned = []

    class SentryRunner:
        name = 'fake'

        def start(self, packet):
            spawned.append(packet)
            return 'h'

        def probe(self, attempt_id):
            return 'never'

        def handle_for(self, attempt_id):
            return None

    real_write = scheduler._write_launch_intent
    def bump_then_write(conn, attempt_id):
        # reconcile's D-146 mark lands first, in its own committed tx
        with tx(conn):
            cur = conn.execute(
                "INSERT INTO fences (attempt_id, created_at)"
                " VALUES (?, ?)", (attempt_id, str(env.clock.now())))
            conn.execute(
                "UPDATE attempts SET fence=? WHERE attempt_id=?",
                (cur.lastrowid, attempt_id))
        real_write(conn, attempt_id)
    monkeypatch.setattr(
        scheduler, '_write_launch_intent', bump_then_write)
    assert scheduler.launch(env.conn, SentryRunner(), attempt,
                            now=env.clock.now()) is None
    assert spawned == []
    assert not scheduler._launch_intent_exists(env.conn, aid)
    assert helpers.attempt_row(env, aid)['state'] == 'reserved'


def test_ac4_d146_intent_then_bump_quarantines(env):
    """AC-4/D-146 ordering 2: the durable launch intent lands BEFORE
    reconcile's fence bump — the corroboration reads the surviving
    UNSETTLED residue, so the 'never' probe is untrusted and the
    reservation quarantines holding both slots."""
    _setup(env)
    task = _plan_task(env, 'plan-architect', role='architect')
    attempt, _ = _reserve(env, task)
    aid = attempt['attempt_id']
    env.runner._save({'handles': {}})
    scheduler._write_launch_intent(env.conn, aid)
    rep = scheduler.reconcile(env.conn, {'fake': env.runner},
                              now=env.clock.now())
    assert aid not in rep['released']
    assert aid in rep['quarantined']
    assert helpers.attempt_row(env, aid)['state'] == 'quarantined'
    assert helpers.free_account_slots(env, 'arch-1') == 0
    assert _worker_slot(env, aid) is not None


def test_d156_settlement_between_probe_and_decision_quarantines(
        env, monkeypatch):
    """D-156: a foreign launch decision that lands BETWEEN the
    post-probe intent sample and the corroboration's decision read —
    durable runner intent present, scheduler intent written AND
    settled, local registry quiet — stales the 'never': the sample
    predates the settled record it would otherwise accept, so the
    reservation quarantines holding both slots."""
    _setup(env)
    task = _plan_task(env, 'plan-architect', role='architect')
    attempt, _ = _reserve(env, task)
    aid = attempt['attempt_id']
    env.runner._save({'handles': {}})
    real_sample = scheduler._launch_intent_sample
    calls = {'n': 0}

    def settle_before_decision(conn, a):
        calls['n'] += 1
        if calls['n'] == 3:
            # third sample = the decision-time re-sample: the whole
            # foreign launch decision lands after the post-probe edge
            env.runner._intents.write(a, 'fake')
            scheduler._write_launch_intent(conn, a)
            scheduler._settle_launch_intent(conn, a)
        return real_sample(conn, a)
    monkeypatch.setattr(
        scheduler, '_launch_intent_sample', settle_before_decision)
    monkeypatch.setattr(scheduler, '_start_activity', lambda _: (0, 0))
    rep = scheduler.reconcile(env.conn, {'fake': env.runner},
                              now=env.clock.now())
    assert calls['n'] == 3
    assert aid not in rep['released']
    assert aid in rep['quarantined']
    assert helpers.attempt_row(env, aid)['state'] == 'quarantined'
    assert helpers.free_account_slots(env, 'arch-1') == 0
    assert _worker_slot(env, aid) is not None


def test_d156_settled_never_vetoes_late_intent_change(
        env, monkeypatch):
    """D-156: the _start_settled_never discharge path re-samples the
    intent at decision — a settle landing after the post-probe edge
    keeps the residue (returns False) instead of clearing the intent
    on stale evidence."""
    _setup(env)
    task = _plan_task(env, 'plan-architect', role='architect')
    attempt, _ = _reserve(env, task)
    aid = attempt['attempt_id']
    env.runner._save({'handles': {}})
    scheduler._write_launch_intent(env.conn, aid)
    real_sample = scheduler._launch_intent_sample
    calls = {'n': 0}

    def settle_before_decision(conn, a):
        calls['n'] += 1
        if calls['n'] == 3:
            scheduler._settle_launch_intent(conn, a)
        return real_sample(conn, a)
    monkeypatch.setattr(
        scheduler, '_launch_intent_sample', settle_before_decision)
    assert not scheduler._start_settled_never(env.conn, env.runner, aid)
    assert calls['n'] == 3
    assert helpers.attempt_row(env, aid)['state'] == 'reserved'


def test_d156_settled_never_vetoes_persisted_handle(env):
    """D-156: a persisted durable handle outranks a 'never' probe in
    _start_settled_never — the discharge path must not clear the
    intent on contradicted evidence."""
    _setup(env)
    task = _plan_task(env, 'plan-architect', role='architect')
    attempt, _ = _reserve(env, task)
    aid = attempt['attempt_id']

    class ContradictoryRunner:
        name = 'fake'

        def probe(self, attempt_id):
            return 'never'

        def handle_for(self, attempt_id):
            return 'h-1'

    scheduler._write_launch_intent(env.conn, aid)
    assert not scheduler._start_settled_never(
        env.conn, ContradictoryRunner(), aid)


def test_d156_intent_stat_error_fails_closed(env, monkeypatch):
    """D-156: only ENOENT is absence — a launch-intents path that is a
    regular file makes os.stat raise ENOTDIR, which must veto release
    even though the error sample is identical at every edge."""
    _setup(env)
    task = _plan_task(env, 'plan-architect', role='architect')
    attempt, _ = _reserve(env, task)
    aid = attempt['attempt_id']
    env.runner._save({'handles': {}})
    with open(os.path.join(env.data_dir, 'launch-intents'), 'w') as f:
        f.write('not a directory')
    assert scheduler._launch_intent_sample(env.conn, aid) == \
        scheduler._LAUNCH_INTENT_ERROR
    monkeypatch.setattr(scheduler, '_start_activity', lambda _: (0, 0))
    rep = scheduler.reconcile(env.conn, {'fake': env.runner},
                              now=env.clock.now())
    assert aid not in rep['released']
    assert aid in rep['quarantined']
    assert helpers.attempt_row(env, aid)['state'] == 'quarantined'
    assert helpers.free_account_slots(env, 'arch-1') == 0
    assert _worker_slot(env, aid) is not None


def test_d156_malformed_intent_fails_closed(env, monkeypatch):
    """D-156: an intent record that cannot be parsed — unparseable
    JSON, then valid non-dict JSON — is never 'settled' and never
    absent: identical at every edge it still vetoes release."""
    _setup(env)
    task = _plan_task(env, 'plan-architect', role='architect')
    attempt, _ = _reserve(env, task)
    aid = attempt['attempt_id']
    env.runner._save({'handles': {}})
    path = os.path.join(env.data_dir, 'launch-intents', f'{aid}.json')
    os.makedirs(os.path.dirname(path), exist_ok=True)
    monkeypatch.setattr(scheduler, '_start_activity', lambda _: (0, 0))
    for content in ('{"attempt_id": not json', '42'):
        with open(path, 'w') as f:
            f.write(content)
        assert scheduler._launch_intent_sample(env.conn, aid) == \
            scheduler._LAUNCH_INTENT_ERROR
        rep = scheduler.reconcile(env.conn, {'fake': env.runner},
                                  now=env.clock.now())
        assert aid not in rep['released']
        assert aid in rep['quarantined']
        assert helpers.attempt_row(env, aid)['state'] == 'quarantined'
        assert helpers.free_account_slots(env, 'arch-1') == 0
        assert _worker_slot(env, aid) is not None
