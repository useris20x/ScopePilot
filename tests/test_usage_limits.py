import json
import os
import signal
import time

import pytest

from scopepilot import accounts, scheduler
from scopepilot.db import tx
from scopepilot.runners import LocalRunner
from helpers import (attempt_row, exact, free_account_slots, make_account,
                     make_task, task_row)

pytestmark = pytest.mark.integration

GRANT = ("p1", "worker", "fake")
GRANT_LOCAL = ("p1", "worker", "local")


def _dispatch(env):
    return scheduler.dispatch_pass(env.conn, "p1", {"fake": env.runner},
                                   now=env.clock.now())


def test_disabled_account_ineligible_then_enable(env):
    make_account(env, "a1", grants=[GRANT])
    accounts.set_enabled(env.conn, "a1", False, now=env.clock.now())
    make_task(env, "t1", selector=exact("a1"))
    assert _dispatch(env)["waiting"] == [("t1", "disabled")]
    accounts.set_enabled(env.conn, "a1", True, now=env.clock.now())
    assert len(_dispatch(env)["launched"]) == 1


def test_five_hour_limit_blocks_and_recovers(env):
    make_account(env, "a1", grants=[GRANT])
    accounts.set_limits(env.conn, "a1", limit_5h=60, now=env.clock.now())
    make_task(env, "t1", selector=exact("a1"))
    att = _dispatch(env)["launched"][0]
    env.clock.advance(70)                        # attempt burned 70s
    scheduler.stop_attempt(env.conn, att, now=env.clock.now())

    make_task(env, "t2", selector=exact("a1"))
    waiting = _dispatch(env)["waiting"]
    assert ("t2", "limit-5h") in waiting         # t1 also re-waits (recycled)
    env.clock.advance(5 * 3600 + 1)              # window rolls off
    # capacity-1 account: one launches, the other waits for the slot
    assert len(_dispatch(env)["launched"]) == 1


def test_live_attempt_accrues_against_limit(env):
    """A running attempt's accrued time counts before it finishes."""
    make_account(env, "a1", grants=[GRANT], capacity=2)
    accounts.set_limits(env.conn, "a1", limit_5h=100, now=env.clock.now())
    make_task(env, "t1", selector=exact("a1"))
    _dispatch(env)
    env.clock.advance(120)                       # running attempt at 120s
    make_task(env, "t2", selector=exact("a1"))
    assert _dispatch(env)["waiting"] == [("t2", "limit-5h")]


def test_week_limit(env):
    make_account(env, "a1", grants=[GRANT])
    accounts.set_limits(env.conn, "a1", limit_week=60, now=env.clock.now())
    make_task(env, "t1", selector=exact("a1"))
    att = _dispatch(env)["launched"][0]
    env.clock.advance(70)
    scheduler.stop_attempt(env.conn, att, now=env.clock.now())
    make_task(env, "t2", selector=exact("a1"))
    assert ("t2", "limit-week") in _dispatch(env)["waiting"]


def test_project_budget_cap(env):
    """First project can't burn everything: per-project seconds cap."""
    make_account(env, "a1", grants=[GRANT], capacity=2)
    make_task(env, "t1", selector=exact("a1"))
    env.conn.execute(
        "UPDATE projects SET policy='{\"project_seconds_limit\": 60}'"
        " WHERE project_id='p1'")
    att = _dispatch(env)["launched"][0]
    env.clock.advance(70)
    scheduler.stop_attempt(env.conn, att, now=env.clock.now())
    make_task(env, "t2", selector=exact("a1"))
    assert ("t2", "project-budget") in _dispatch(env)["waiting"]


def test_usage_report(env):
    make_account(env, "a1", grants=[GRANT])
    accounts.set_limits(env.conn, "a1", limit_5h=300, limit_week=3600,
                        now=env.clock.now())
    rep = accounts.usage_report(env.conn, "a1", now=env.clock.now())
    assert rep[0]["account_id"] == "a1"
    assert rep[0]["limit_5h_s"] == 300
    assert rep[0]["enabled"] is True


def test_localrunner_process_lifecycle(env):
    """Spawn a real (harmless) process: launch → inspect → cancel."""
    runner = LocalRunner(str(env.tmp_path / "local.json"))
    handle = runner.start({
        "attempt_id": "at1", "task_id": "t1", "task_revision": 1,
        "base_sha": None, "allowed_paths": [],
        "launcher": "sleep 30"})
    assert handle == "local-at1"
    assert runner.inspect(handle)["status"] == "running"
    assert runner.probe("at1") == "launched"
    runner.cancel(handle)
    time.sleep(0.2)
    assert runner.inspect(handle)["status"] == "exited"


def test_localrunner_packet_file_placeholder(env):
    """{packet_file} writes the packet JSON and substitutes the path."""
    runner = LocalRunner(str(env.tmp_path / "local.json"))
    handle = runner.start({
        "attempt_id": "atp", "task_id": "t1", "task_revision": 1,
        "base_sha": None, "allowed_paths": [],
        "launcher": "python3 -c 'import time; time.sleep(30)' --file {packet_file}"})
    pid = runner.inspect(handle)["pid"]
    with open(f"/proc/{pid}/cmdline", "rb") as f:
        argv = f.read().decode().split("\0")
    pf = argv[argv.index("--file") + 1]
    assert pf.endswith(".json")
    packet = json.loads(open(pf).read())
    assert packet["packet"]["attempt_id"] == "atp"
    assert "implement the task contract" in packet["prompt"]
    runner.cancel(handle)


def test_localrunner_no_launcher_rejected(env):
    runner = LocalRunner(str(env.tmp_path / "local.json"))
    with pytest.raises(RuntimeError, match="launcher"):
        runner.start({"attempt_id": "at2", "launcher": None})


def test_local_backend_dispatch_with_launcher(env):
    """End to end: local account with a launcher dispatches a process."""
    make_account(env, "l1", grants=[GRANT_LOCAL])
    env.conn.execute("UPDATE accounts SET launcher='sleep 30'"
                     " WHERE account_id='l1'")
    make_task(env, "t1", selector=exact("l1"), backend="local")
    runner = LocalRunner(str(env.tmp_path / "local.json"))
    out = scheduler.dispatch_pass(env.conn, "p1", {"local": runner},
                                  now=env.clock.now())
    att = attempt_row(env, out["launched"][0])
    assert att["external_handle"].startswith("local-")
    info = runner.inspect(att["external_handle"])
    runner.cancel(att["external_handle"])
    assert info["status"] == "running"
