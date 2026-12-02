"""M20-FX1: exit-gated quota classification and AcpxRunner diagnostics."""

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from scopepilot import gitops, scheduler
from scopepilot.autopilot import tick
from scopepilot.outputs import classify_failure, parse_output
from scopepilot.policy import load_policy
from scopepilot.runners import (AcpxRunner, _OUTPUT_TAIL_BYTES,
                               _output_log_tails)
from helpers import attempt_row, exact, make_account, make_task

ROOT = Path(__file__).resolve().parents[1]
FAKE_GRANT = ("p1", "worker", "fake")
ACPX_GRANT = ("p1", "worker", "acpx")


def _health(conn, account_id):
    row = conn.execute(
        "SELECT health, cooldown_until FROM accounts WHERE account_id=?",
        (account_id,)).fetchone()
    return row["health"], row["cooldown_until"]


def _make_canonical_repo(env):
    repos = os.path.join(env.data_dir, "repos")
    canonical = gitops.init_canonical(repos, "p1")
    seed = str(env.tmp_path / "seed")
    gitops.git("clone", canonical, seed)
    (Path(seed) / "README.md").write_text("seed\n")
    gitops.git("add", "-A", cwd=seed)
    gitops.git("-c", "user.email=t@t", "-c", "user.name=t",
               "commit", "-m", "seed", cwd=seed)
    head = gitops.git("rev-parse", "HEAD", cwd=seed)
    gitops.git("fetch", seed, "HEAD:refs/heads/staging", cwd=canonical)
    return head


def _wait_exited(runner, handle):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        info = runner.inspect(handle)
        if info["status"] != "running":
            return info
        time.sleep(0.02)
    pytest.fail(f"{handle} did not exit: {runner.inspect(handle)}")


@pytest.mark.unit
def test_ac_d1_f1_quota_text_requires_known_nonzero_integer_exit():
    bad_output = parse_output("worker", "not a worker report")

    for log in (
        "HTTP 429 rate limit exceeded",
        "authentication failed",
        "ordinary failure: worker exited without report",
    ):
        unknown = classify_failure(bad_output, log, exit_code=None)
        assert unknown.error_class == "unknown", log
        assert unknown.counts_against_budget

    bool_exit = classify_failure(
        bad_output, "HTTP 429 rate limit exceeded", exit_code=True)
    assert bool_exit.error_class == "unknown"
    assert bool_exit.counts_against_budget

    missing_log = classify_failure(bad_output, None, exit_code=1)
    assert missing_log.error_class == "unknown"
    assert missing_log.counts_against_budget

    empty_log = classify_failure(bad_output, "", exit_code=1)
    assert empty_log.error_class == "unknown"
    assert empty_log.counts_against_budget

    killed_sig = classify_failure(
        bad_output, "", exit_code=None, exit_signal="SIGTERM")
    assert killed_sig.error_class == "killed"
    assert not killed_sig.counts_against_budget

    unavailable_neg = classify_failure(bad_output, None, exit_code=-15)
    assert unavailable_neg.error_class == "unknown"
    assert unavailable_neg.counts_against_budget

    quota = classify_failure(
        bad_output, "HTTP 429 rate limit exceeded", exit_code=1)
    assert quota.error_class == "quota"
    assert not quota.counts_against_budget

    auth = classify_failure(
        bad_output, "authentication failed", exit_code=1)
    assert auth.error_class == "auth"
    assert not auth.counts_against_budget

    ordinary = classify_failure(
        bad_output, "ordinary failure: worker exited without report",
        exit_code=1)
    assert ordinary.error_class == "incorrect_result"
    assert ordinary.counts_against_budget

    assert classify_failure(
        bad_output, "HTTP 429 rate limit exceeded", exit_code=0
    ).error_class == "incorrect_result"


@pytest.mark.integration
@pytest.mark.parametrize("log_text", [
    "HTTP 429 rate limit exceeded",
    "authentication failed",
    "ordinary failure",
])
def test_ac_d1_f1_fake_runner_unknown_exit_does_not_cooldown(env, log_text):
    make_account(env, "fake-account", grants=[FAKE_GRANT])
    make_task(env, "fake-task", selector=exact("fake-account"))
    launched = scheduler.dispatch_pass(
        env.conn, "p1", {"fake": env.runner}, now=env.clock.now())
    [attempt_id] = launched["launched"]
    handle = attempt_row(env, attempt_id)["external_handle"]
    state = env.runner._load()
    state["handles"][handle].update(
        status="finished", output="not json",
        log=log_text, exit_code=None)
    env.runner._save(state)

    tick(env.conn, "p1", {"fake": env.runner}, now=env.clock.now(),
         policy=load_policy())

    assert _health(env.conn, "fake-account") == ("ok", None)
    event = env.conn.execute(
        "SELECT payload FROM events WHERE kind='attempt.failed'"
        " AND attempt_id=?", (attempt_id,)).fetchone()
    assert json.loads(event["payload"])["error_class"] == "unknown"

    cli_env = dict(os.environ)
    cli_env["PYTHONPATH"] = str(ROOT) + os.pathsep + cli_env.get(
        "PYTHONPATH", "")
    shown = subprocess.run(
        [sys.executable, "-m", "scopepilot", "--data-dir", env.data_dir,
         "attempt", "show", attempt_id],
        cwd=ROOT, env=cli_env, text=True, capture_output=True, timeout=20)
    assert shown.returncode == 0, shown.stderr
    assert json.loads(shown.stdout)["exit_code"] is None


@pytest.mark.unit
def test_ac_d1_f2_sanitized_output_log_tails_are_bounded(tmp_path):
    output_path = tmp_path / "events.ndjson"
    log_path = tmp_path / "stderr.log"
    output_path.write_bytes(("é" * (_OUTPUT_TAIL_BYTES // 2 + 10)).encode("utf-8"))
    log_path.write_text("rate limit <redacted>\n")

    tails = _output_log_tails(str(output_path), str(log_path))

    assert len(tails["output"].encode("utf-8")) <= _OUTPUT_TAIL_BYTES
    assert "\ufffd" not in tails["output"]
    assert tails["log"] == "rate limit <redacted>\n"
    assert _output_log_tails(str(output_path), str(tmp_path / "missing"))[
        "log"] is None
    assert _output_log_tails(None, None) == {"output": None, "log": None}

    unreadable = tmp_path / "unreadable.log"
    unreadable.write_text("secret\n")
    unreadable.chmod(0o000)
    try:
        if os.geteuid() != 0:
            assert _output_log_tails(str(output_path), str(unreadable))[
                "log"] is None
    finally:
        unreadable.chmod(0o600)


def _make_fake_acpx(tmp_path):
    fake_acpx = tmp_path / "bin" / "acpx"
    fake_acpx.parent.mkdir(exist_ok=True)
    fake_acpx.write_text(
        "#!/bin/sh\n"
        "if [ \"$1\" = \"--version\" ]; then printf '0.23.0\\n'; exit 0; fi\n"
        "printf 'provider rate limit HTTP 429 CANARYVALUE123\\n' >&2\n"
        "exit 1\n")
    fake_acpx.chmod(0o755)
    return str(fake_acpx)


@pytest.mark.integration
def test_ac_d1_f2_acpx_logs_reach_scheduler_and_missing_logs_stay_unknown(
        env, tmp_path, monkeypatch):
    from test_acpx_runner import require_sandbox

    require_sandbox()
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("GIT_CONFIG_KEY_0", "safe.bareRepository")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", "all")
    head = _make_canonical_repo(env)
    make_account(env, "quota-account", grants=[ACPX_GRANT])
    make_account(env, "missing-account", grants=[ACPX_GRANT])
    make_task(env, "quota-task", selector=exact("quota-account"),
              backend="acpx", base_sha=head)
    make_task(env, "missing-task", selector=exact("missing-account"),
              backend="acpx", base_sha=head)

    profile_dir = os.path.join(env.data_dir, "profiles", "acpx")
    runner = AcpxRunner(profile_dir, acpx_path=_make_fake_acpx(tmp_path))

    launched = scheduler.dispatch_pass(
        env.conn, "p1", {"acpx": runner}, now=env.clock.now())
    assert len(launched["launched"]) == 2
    attempts = {
        row["task_id"]: row for row in env.conn.execute(
            "SELECT * FROM attempts WHERE attempt_id IN (?, ?)",
            tuple(launched["launched"])).fetchall()
    }
    for row in attempts.values():
        _wait_exited(runner, row["external_handle"])

    quota_attempt = attempts["quota-task"]
    quota_result = runner.collect(quota_attempt["external_handle"])
    assert quota_result["exit_code"] == 1
    assert "rate limit" in quota_result["log"]
    assert "CANARYVALUE123" not in quota_result["log"]
    assert len(quota_result["log"].encode("utf-8")) <= _OUTPUT_TAIL_BYTES

    missing_attempt = attempts["missing-task"]
    missing_handle = missing_attempt["external_handle"]
    missing_record = runner._load()["handles"][missing_handle]
    os.unlink(missing_record["err_path"])
    missing_result = runner.collect(missing_handle)
    assert missing_result["outcome"] == "unknown"
    assert missing_result["exit_code"] == 1
    assert missing_result["log"] is None

    tick(env.conn, "p1", {"acpx": runner}, now=env.clock.now(),
         policy=load_policy())

    assert _health(env.conn, "quota-account") == (
        "cooldown", env.clock.now() + 3600)
    assert _health(env.conn, "missing-account") == ("ok", None)
    failures = {
        row["attempt_id"]: json.loads(row["payload"])["error_class"]
        for row in env.conn.execute(
            "SELECT attempt_id, payload FROM events"
            " WHERE kind='attempt.failed'")
    }
    assert failures[quota_attempt["attempt_id"]] == "quota"
    assert failures[missing_attempt["attempt_id"]] == "unknown"

    cli_env = dict(os.environ)
    cli_env["PYTHONPATH"] = str(ROOT) + os.pathsep + cli_env.get(
        "PYTHONPATH", "")
    shown = subprocess.run(
        [sys.executable, "-m", "scopepilot", "--data-dir", env.data_dir,
         "attempt", "show", quota_attempt["attempt_id"]],
        cwd=ROOT, env=cli_env, text=True, capture_output=True, timeout=20)
    assert shown.returncode == 0, shown.stderr
    assert json.loads(shown.stdout)["exit_code"] == 1


@pytest.mark.integration
def test_ac_d1_f1_f2_acpx_unreadable_log_and_missing_exit_stay_unknown(
        env, tmp_path, monkeypatch):
    from test_acpx_runner import require_sandbox

    require_sandbox()
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("GIT_CONFIG_KEY_0", "safe.bareRepository")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", "all")
    head = _make_canonical_repo(env)
    make_account(env, "unreadable-account", grants=[ACPX_GRANT])
    make_account(env, "unknown-exit-account", grants=[ACPX_GRANT])
    make_task(env, "unreadable-task", selector=exact("unreadable-account"),
              backend="acpx", base_sha=head)
    make_task(env, "unknown-exit-task", selector=exact("unknown-exit-account"),
              backend="acpx", base_sha=head)

    fake_acpx = _make_fake_acpx(tmp_path)
    profile_dir = os.path.join(env.data_dir, "profiles", "acpx")
    runner = AcpxRunner(profile_dir, acpx_path=fake_acpx)

    launched = scheduler.dispatch_pass(
        env.conn, "p1", {"acpx": runner}, now=env.clock.now())
    assert len(launched["launched"]) == 2
    attempts = {
        row["task_id"]: row for row in env.conn.execute(
            "SELECT * FROM attempts WHERE attempt_id IN (?, ?)",
            tuple(launched["launched"])).fetchall()
    }
    for row in attempts.values():
        _wait_exited(runner, row["external_handle"])

    unreadable_attempt = attempts["unreadable-task"]
    unreadable_handle = unreadable_attempt["external_handle"]
    unreadable_record = runner._load()["handles"][unreadable_handle]
    os.chmod(unreadable_record["err_path"], 0o000)

    unknown_exit_attempt = attempts["unknown-exit-task"]
    unknown_exit_handle = unknown_exit_attempt["external_handle"]
    unknown_exit_record = runner._load()["handles"][unknown_exit_handle]
    os.unlink(os.path.join(unknown_exit_record["attempt_dir"], "exit_code"))
    reconstructed = AcpxRunner(profile_dir, acpx_path=fake_acpx)

    try:
        if os.geteuid() != 0:
            unreadable_result = reconstructed.collect(unreadable_handle)
            assert unreadable_result["outcome"] == "unknown"
            assert unreadable_result["exit_code"] == 1
            assert unreadable_result["log"] is None

        unknown_exit_result = reconstructed.collect(unknown_exit_handle)
        assert unknown_exit_result["exit_code"] is None
        assert "rate limit" in unknown_exit_result["log"]
        assert "CANARYVALUE123" not in unknown_exit_result["log"]

        tick(env.conn, "p1", {"acpx": reconstructed}, now=env.clock.now(),
             policy=load_policy())
    finally:
        os.chmod(unreadable_record["err_path"], 0o600)

    if os.geteuid() != 0:
        assert _health(env.conn, "unreadable-account") == ("ok", None)
    assert _health(env.conn, "unknown-exit-account") == ("ok", None)

    failures = {
        row["attempt_id"]: json.loads(row["payload"])["error_class"]
        for row in env.conn.execute(
            "SELECT attempt_id, payload FROM events"
            " WHERE kind='attempt.failed'")
    }
    if os.geteuid() != 0:
        assert failures[unreadable_attempt["attempt_id"]] == "unknown"
    assert failures[unknown_exit_attempt["attempt_id"]] == "unknown"
