"""D-258: local slot release requires independent scope observation."""
import pytest

from scopepilot import scheduler
from helpers import attempt_row, exact, make_account, make_task


def launched(env):
    make_account(env, "scope-account", grants=[("p1", "worker", "local")])
    make_task(env, "scope-task", selector=exact("scope-account"), backend="local")
    return scheduler.dispatch_pass(
        env.conn, "p1", {"local": env.runner}, now=env.clock.now()
    )["launched"][0]


def assert_held(env, aid):
    assert attempt_row(env, aid)["state"] == "quarantined"
    for table in ("account_slots", "worker_slots"):
        assert env.conn.execute(
            f"SELECT count(*) FROM {table} WHERE attempt_id=?", (aid,)
        ).fetchone()[0] == 1


@pytest.mark.integration
def test_runner_without_load_cannot_release(env, monkeypatch):
    aid = launched(env)

    class RunnerWithoutLoad:
        def cancel(self, handle):
            env.runner.cancel(handle)

        def inspect(self, handle):
            return env.runner.inspect(handle)

        def observe_scope_state(self, record):
            return "gone", {}

    monkeypatch.setattr(scheduler, "_observe_scope_state", lambda rec: ("gone", {}))
    scheduler.stop_attempt(env.conn, aid, now=env.clock.now(), runner=RunnerWithoutLoad())
    assert_held(env, aid)


@pytest.mark.integration
@pytest.mark.parametrize("observation", ["live", "ambiguous"])
def test_runner_gone_cannot_override_observer(env, monkeypatch, observation):
    aid = launched(env)
    calls = []

    def observe(record):
        calls.append(record)
        return observation, {"reason": "unavailable"}

    monkeypatch.setattr(scheduler, "_observe_scope_state", observe)
    scheduler.stop_attempt(env.conn, aid, now=env.clock.now(), runner=env.runner)
    assert env.runner.observe_scope_state(env.runner.inspect(f"fake-{aid}"))[0] == "gone"
    assert calls and calls[0]["attempt_id"] == aid
    assert_held(env, aid)
    scan = scheduler._classify_legacy_local_attempt(
        env.runner, attempt_row(env, aid), conn=env.conn)
    assert scan["classification"] != "modern"


@pytest.mark.integration
def test_observed_gone_allows_release(env, monkeypatch):
    aid = launched(env)
    monkeypatch.setattr(scheduler, "_observe_scope_state", lambda rec: ("gone", {}))
    scheduler.stop_attempt(env.conn, aid, now=env.clock.now(), runner=env.runner)
    assert attempt_row(env, aid)["state"] == "stopped"
    for table in ("account_slots", "worker_slots"):
        assert env.conn.execute(
            f"SELECT count(*) FROM {table} WHERE attempt_id=?", (aid,)
        ).fetchone()[0] == 0
