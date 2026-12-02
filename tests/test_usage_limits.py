import json
import os
import signal
import subprocess
import time
from pathlib import Path

import pytest

from scopepilot import accounts, gitops, scheduler
from scopepilot.db import tx
from scopepilot.runners import LocalRunner
from helpers import (attempt_row, exact, free_account_slots, make_account,
                     make_local_packet, make_project, make_task, task_row)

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
    handle = runner.start(make_local_packet(
        env.tmp_path, attempt_id="at1", launcher="sleep 30"))
    try:
        assert handle == "local-at1"
        assert runner.inspect(handle)["status"] == "running"
        assert runner.probe("at1") == "launched"
    finally:
        runner.cancel(handle)
    time.sleep(0.2)
    assert runner.inspect(handle)["status"] == "exited"


def test_localrunner_packet_file_placeholder(env, monkeypatch):
    """{packet_file} writes the packet JSON and substitutes the path."""
    bindir = env.tmp_path / "bin"
    bindir.mkdir()
    packet = make_local_packet(
        env.tmp_path, attempt_id="atp",
        launcher="fake-provider --file {packet_file}")
    capture = os.path.join(packet["inbox"], "home", "argv.txt")
    exe = bindir / "fake-provider"
    exe.write_text("#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$HOME/argv.txt\"\n")
    exe.chmod(0o755)
    monkeypatch.setenv(
        "PATH", str(bindir) + os.pathsep + os.environ.get("PATH", ""))

    runner = LocalRunner(str(env.tmp_path / "local.json"))
    handle = runner.start(packet)
    try:
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and not os.path.exists(capture):
            time.sleep(0.05)
        assert os.path.exists(capture)
        with open(capture) as f:
            argv = f.read().splitlines()
        pf = argv[argv.index("--file") + 1]
        assert pf.endswith(".json")
        written = json.loads(open(pf).read())
        assert written["packet"]["attempt_id"] == "atp"
        assert "implement the task contract" in written["prompt"]
    finally:
        runner.cancel(handle)


def test_localrunner_no_launcher_rejected(env):
    runner = LocalRunner(str(env.tmp_path / "local.json"))
    with pytest.raises(RuntimeError, match="launcher"):
        runner.start(make_local_packet(
            env.tmp_path, attempt_id="at2", launcher=None))


def test_local_backend_dispatch_with_launcher(env, monkeypatch):
    """End to end: local account with a launcher dispatches a sandboxed process."""
    make_project(env, "p1")
    canon = gitops.init_canonical(os.path.join(env.data_dir, "repos"), "p1")
    seed = str(env.tmp_path / "seed")
    gitops.git("clone", canon, seed)
    (Path(seed) / "README.md").write_text("seed\n")
    gitops.git("add", "-A", cwd=seed)
    gitops.git("-c", "user.email=t@t", "-c", "user.name=t",
               "commit", "-m", "seed", cwd=seed)
    base_sha = gitops.git("rev-parse", "HEAD", cwd=seed)
    gitops.git("fetch", seed, "HEAD:refs/heads/staging", cwd=canon)

    make_account(env, "l1", grants=[GRANT_LOCAL])
    env.conn.execute("UPDATE accounts SET launcher='sleep 30'"
                     " WHERE account_id='l1'")
    make_task(env, "t1", selector=exact("l1"), backend="local",
              base_sha=base_sha)

    spawned_argvs = []
    real_popen = subprocess.Popen

    def spy(argv, *args, **kwargs):
        if len(argv) > 4 and argv[1] == "-c":
            try:
                embedded = json.loads(argv[4])
            except (TypeError, json.JSONDecodeError):
                embedded = None
            if embedded and os.path.basename(str(embedded[0])) == "bwrap":
                spawned_argvs.append(embedded)
        return real_popen(argv, *args, **kwargs)

    monkeypatch.setattr("scopepilot.runners.subprocess.Popen", spy)
    runner = LocalRunner(str(env.tmp_path / "local.json"))
    out = scheduler.dispatch_pass(env.conn, "p1", {"local": runner},
                                  now=env.clock.now())
    att = attempt_row(env, out["launched"][0])
    assert att["external_handle"].startswith("local-")
    assert spawned_argvs
    assert os.path.basename(str(spawned_argvs[0][0])) == "bwrap"
    info = runner.inspect(att["external_handle"])
    try:
        assert info["status"] == "running"
    finally:
        runner.cancel(att["external_handle"])
