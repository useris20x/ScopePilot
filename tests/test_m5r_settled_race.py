from scopepilot import scheduler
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
