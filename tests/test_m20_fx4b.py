"""M20-FX4B (AC-D1-F3-R2): CLI stop runner threading and AcpxRunner collect diagnostics."""

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).parent.parent))

import helpers
import test_ao_agent as tao
from scopepilot import ao_agent, gitops, scheduler
from scopepilot.runners import (
    _OUTPUT_TAIL_BYTES, AcpxRunner, FakeRunner,
)

ROOT = Path(__file__).resolve().parents[1]
FAKE_GRANT = ("p1", "worker", "fake")
ACPX_GRANT = ("p1", "worker", "acpx")


def _run_cli(*args, extra_env=None):
    command_env = dict(os.environ)
    command_env["PYTHONPATH"] = (
        str(ROOT) + os.pathsep + command_env.get("PYTHONPATH", ""))
    if extra_env:
        command_env.update(extra_env)
    return subprocess.run(
        [sys.executable, str(ROOT / "tests/m21_fake_cli.py"), *args],
        cwd=ROOT, env=command_env, text=True, capture_output=True, timeout=20)


def _end_event(env, attempt_id):
    row = env.conn.execute(
        "SELECT payload FROM events WHERE kind='attempt.ended'"
        " AND attempt_id=? ORDER BY event_id DESC LIMIT 1",
        (attempt_id,)).fetchone()
    assert row is not None
    return json.loads(row["payload"])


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


def _make_fake_acpx(tmp_path):
    fake_acpx = tmp_path / "bin" / "acpx"
    fake_acpx.parent.mkdir(parents=True, exist_ok=True)
    fake_acpx.write_text(
        "#!/bin/sh\n"
        "if [ \"$1\" = \"--version\" ]; then printf '0.23.0\\n'; exit 0; fi\n"
        "pfile=''\n"
        "cmd='prompt'\n"
        "while [ $# -gt 0 ]; do\n"
        "    case \"$1\" in\n"
        "        -f|--file) pfile=\"$2\"; shift 2 ;;\n"
        "        cancel) cmd='cancel'; shift ;;\n"
        "        *) shift ;;\n"
        "    esac\n"
        "done\n"
        "if [ \"$cmd\" = \"cancel\" ]; then exit 0; fi\n"
        "prompt=$(cat \"$pfile\" 2>/dev/null)\n"
        "case \"$prompt\" in\n"
        "    *SCENARIO=exit0*)\n"
        "        printf '%s\\n' '{\"result\":{\"stopReason\":\"end_turn\"}}'\n"
        "        printf 'worker finished CANARYSECRETVALUE\\n' >&2\n"
        "        exit 0\n"
        "        ;;\n"
        "    *SCENARIO=exit5*)\n"
        "        printf 'worker failed CANARYSECRETVALUE\\n' >&2\n"
        "        exit 5\n"
        "        ;;\n"
        "    *SCENARIO=secrets_sleep*)\n"
        "        printf '%s\\n' '{\"error\":{\"message\":\"authentication failed: CANARYSECRETVALUE\"}}'\n"
        "        printf 'provider rate limit sk-RUNNINGSECRET123456\\n' >&2\n"
        "        sleep 30\n"
        "        ;;\n"
        "    *SCENARIO=large_sleep*)\n"
        "        i=0\n"
        "        while [ \"$i\" -lt 2300 ]; do\n"
        "            printf '%s\\n' '{\"error\":{\"code\":\"rate limit\"}}'\n"
        "            i=$((i + 1))\n"
        "        done\n"
        "        printf 'rate limit CANARYLARGE999\\n' >&2\n"
        "        sleep 30\n"
        "        ;;\n"
        "esac\n"
        "exit 1\n")
    fake_acpx.chmod(0o755)
    return str(fake_acpx)


def _wait_exited(runner, handle):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        info = runner.inspect(handle)
        if info["status"] != "running":
            return info
        time.sleep(0.02)
    pytest.fail(f"{handle} did not exit: {runner.inspect(handle)}")


def _wait_for_log_marker(path, marker="rate limit", min_size=1):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        try:
            text = Path(path).read_text(errors="replace")
            size = Path(path).stat().st_size
        except OSError:
            text = ""
            size = 0
        if marker in text and size >= min_size:
            return text
        time.sleep(0.02)
    pytest.fail(f"{path} never received {marker!r} (min_size={min_size})")


def _setup_fake_ao(base_dir, monkeypatch, *, fail_kill=False,
                   session_id="sess-abc123"):
    base_dir.mkdir(parents=True, exist_ok=True)
    script = base_dir / "fake-ao"
    if fail_kill:
        # Force `ao session kill` to exit 0 without terminating the row so
        # confirmation sees the session still live and quarantines.
        patched = tao.FAKE_AO_SCRIPT.replace(
            'if args[:2] == ["session", "kill"]:\n'
            '    sid = args[2]\n'
            '    proj = opt("--project")\n'
            '    for s in st.get("live_sessions", []):\n'
            '        if s.get("id") == sid and (proj is None\n'
            '                                   or s.get("projectId") == proj):\n'
            '            s["isTerminated"] = True\n'
            '            s["status"] = "terminated"\n'
            '            save()\n'
            '            emit({"status": "ok"})',
            'if args[:2] == ["session", "kill"]:\n'
            '    emit({"status": "ok"})',
        )
        script.write_text(patched)
    else:
        script.write_text(tao.FAKE_AO_SCRIPT)
    script.chmod(0o755)
    state_path = base_dir / "ao_state.json"
    log = base_dir / "ao_calls.log"
    state = {
        "log": str(log),
        "session_id": session_id,
        "live_sessions": [],
        "supported": [
            {"id": "claude-code", "label": "Claude Code",
             "authStatus": "authorized"},
            {"id": "codex", "label": "Codex",
             "authStatus": "authorized"},
        ],
        "accounts": tao.FAKE_ACCOUNTS,
        "projects": {"p1": {"path": str(base_dir.parent / "ao-repo")}},
    }
    state_path.write_text(json.dumps(state))
    monkeypatch.setenv("AO_BIN", str(script))
    monkeypatch.setenv("AO_FAKE_STATE", str(state_path))
    return str(script), str(state_path), str(log)


@pytest.mark.integration
def test_ac_d1_f3_r2_cli_stop_supplies_non_ao_runner_diagnostics(
        env, tmp_path, monkeypatch):
    """AC-D1-F3-R2: real CLI `attempt stop` supplies runner diagnostics for
    both FakeRunner and AcpxRunner attempts rather than defaulting to
    runner=None."""
    # 1) FakeRunner via real CLI subprocess
    cli_fake = FakeRunner(f"{env.data_dir}/fake-runner.json")
    helpers.make_account(env, "a-fake", grants=[FAKE_GRANT])
    helpers.make_task(env, "t-fake", selector=helpers.exact("a-fake"))
    launched_fake = scheduler.dispatch_pass(
        env.conn, "p1", {"fake": cli_fake}, now=env.clock.now())
    fake_att = launched_fake["launched"][0]
    fake_handle = helpers.attempt_row(env, fake_att)["external_handle"]
    last_out = env.clock.now() - 2
    state = cli_fake._load()
    state["handles"][fake_handle].update(
        status="finished", exit_code=7, last_output_at=last_out, log_bytes=37,
        collect_evidence={"last_output_at": last_out, "log_bytes": 37})
    cli_fake._save(state)

    res_fake = _run_cli(
        "--data-dir", env.data_dir, "attempt", "stop", "--id", fake_att)
    assert res_fake.returncode == 0, res_fake.stderr

    fake_row = helpers.attempt_row(env, fake_att)
    assert fake_row["state"] == "stopped"
    assert fake_row["exit_code"] == 7
    assert fake_row["exit_signal"] is None
    assert fake_row["wall_seconds"] is not None
    assert fake_row["last_output_at"] == last_out
    assert fake_row["log_bytes"] == 37
    assert helpers.free_account_slots(env, "a-fake") == 1
    fake_ev = _end_event(env, fake_att)
    assert fake_ev["diagnostics"]["exit_code"] == 7
    assert fake_ev["null_reasons"] == {
        "exit_signal": "process ended with an exit code"}

    # 2) AcpxRunner via real CLI subprocess
    from test_acpx_runner import require_sandbox

    require_sandbox()
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("GIT_CONFIG_KEY_0", "safe.bareRepository")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", "all")
    head = _make_canonical_repo(env)
    helpers.make_account(env, "a-acpx", grants=[ACPX_GRANT])
    helpers.make_task(env, "t-acpx", selector=helpers.exact("a-acpx"),
                      backend="acpx", base_sha=head)
    profile_dir = os.path.join(env.data_dir, "profiles", "acpx")
    acpx_runner = AcpxRunner(profile_dir, acpx_path=_make_fake_acpx(tmp_path))
    orig_start = acpx_runner.start
    monkeypatch.setattr(
        acpx_runner, "start",
        lambda packet: orig_start(dict(packet, prompt="SCENARIO=exit5")))

    launched_acpx = scheduler.dispatch_pass(
        env.conn, "p1", {"acpx": acpx_runner}, now=env.clock.now())
    acpx_att = launched_acpx["launched"][0]
    acpx_handle = helpers.attempt_row(env, acpx_att)["external_handle"]
    _wait_exited(acpx_runner, acpx_handle)

    res_acpx = _run_cli(
        "--data-dir", env.data_dir, "attempt", "stop", "--id", acpx_att)
    assert res_acpx.returncode == 0, res_acpx.stderr

    acpx_row = helpers.attempt_row(env, acpx_att)
    assert acpx_row["state"] == "stopped"
    assert acpx_row["exit_code"] == 5
    assert acpx_row["exit_signal"] is None
    assert acpx_row["log_bytes"] > 0
    assert acpx_row["last_output_at"] is not None
    assert helpers.free_account_slots(env, "a-acpx") == 1
    acpx_ev = _end_event(env, acpx_att)
    assert acpx_ev["diagnostics"]["exit_code"] == 5
    assert acpx_ev["null_reasons"] == {
        "exit_signal": "process ended with an exit code"}


@pytest.mark.integration
def test_ac_d1_f3_r2_cancelled_acpx_preserves_nonnegative_exit_and_unknown(
        env, tmp_path, monkeypatch):
    """AC-D1-F3-R2: cancelled AcpxRunner preserves a durably known nonnegative
    exit code (including 0) in collect() and terminal diagnostics, while missing
    exit status remains None with no invented value."""
    from test_acpx_runner import require_sandbox

    require_sandbox()
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("GIT_CONFIG_KEY_0", "safe.bareRepository")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", "all")
    head = _make_canonical_repo(env)
    scheduler.ensure_worker_slots(env.conn, 3)

    for aid in ("a-zero", "a-five", "a-unknown"):
        helpers.make_account(env, aid, grants=[ACPX_GRANT])
    helpers.make_task(env, "t-zero", selector=helpers.exact("a-zero"),
                      backend="acpx", base_sha=head)
    helpers.make_task(env, "t-five", selector=helpers.exact("a-five"),
                      backend="acpx", base_sha=head)
    helpers.make_task(env, "t-unknown", selector=helpers.exact("a-unknown"),
                      backend="acpx", base_sha=head)

    fake_acpx = _make_fake_acpx(tmp_path)
    profile_dir = os.path.join(env.data_dir, "profiles", "acpx")
    runner = AcpxRunner(profile_dir, acpx_path=fake_acpx)
    orig_start = runner.start
    scenarios = {
        "t-zero": "SCENARIO=exit0",
        "t-five": "SCENARIO=exit5",
        "t-unknown": "SCENARIO=exit5",
    }
    monkeypatch.setattr(
        runner, "start",
        lambda packet: orig_start(
            dict(packet, prompt=scenarios[packet["task_id"]])))

    launched = scheduler.dispatch_pass(
        env.conn, "p1", {"acpx": runner}, now=env.clock.now())
    assert len(launched["launched"]) == 3
    attempts = {
        row["task_id"]: row for row in env.conn.execute(
            "SELECT * FROM attempts WHERE attempt_id IN (?, ?, ?)",
            tuple(launched["launched"])).fetchall()
    }
    for row in attempts.values():
        _wait_exited(runner, row["external_handle"])
        runner.cancel(row["external_handle"])

    # Drop durable exit_code on t-unknown to verify unknown stays None.
    unknown_handle = attempts["t-unknown"]["external_handle"]
    unknown_dir = runner._load()["handles"][unknown_handle]["attempt_dir"]
    os.unlink(os.path.join(unknown_dir, "exit_code"))

    reconstructed = AcpxRunner(profile_dir, acpx_path=fake_acpx)

    col_zero = reconstructed.collect(attempts["t-zero"]["external_handle"])
    assert col_zero["status"] == "cancelled"
    assert col_zero["outcome"] == "permanent_failure"
    assert col_zero["exit_code"] == 0
    assert col_zero["exit_signal"] is None
    assert col_zero["log_bytes"] > 0
    assert "CANARYSECRETVALUE" not in (col_zero["log"] or "")

    col_five = reconstructed.collect(attempts["t-five"]["external_handle"])
    assert col_five["status"] == "cancelled"
    assert col_five["exit_code"] == 5
    assert col_five["exit_signal"] is None

    col_unknown = reconstructed.collect(unknown_handle)
    assert col_unknown["status"] == "cancelled"
    assert col_unknown["outcome"] == "permanent_failure"
    assert col_unknown["exit_code"] is None
    assert col_unknown["exit_signal"] is None
    assert col_unknown["log_bytes"] > 0

    # Real CLI stop records durable exit_code=0 for cancelled t-zero,
    # and real CLI handoff preserves exit_code=5 for cancelled t-five.
    res_zero = _run_cli(
        "--data-dir", env.data_dir, "attempt", "stop",
        "--id", attempts["t-zero"]["attempt_id"])
    assert res_zero.returncode == 0, res_zero.stderr
    row_zero = helpers.attempt_row(env, attempts["t-zero"]["attempt_id"])
    assert row_zero["exit_code"] == 0
    assert row_zero["exit_signal"] is None
    assert _end_event(env, attempts["t-zero"]["attempt_id"])["null_reasons"] == {
        "exit_signal": "process ended with an exit code"}

    res_five = _run_cli(
        "--data-dir", env.data_dir, "attempt", "handoff",
        "--id", attempts["t-five"]["attempt_id"],
        "--backend", "fake", "--reason", "cancelled handoff")
    assert res_five.returncode == 0, res_five.stderr
    row_five = helpers.attempt_row(env, attempts["t-five"]["attempt_id"])
    assert row_five["exit_code"] == 5
    assert row_five["exit_signal"] is None

    res_unknown = _run_cli(
        "--data-dir", env.data_dir, "attempt", "stop",
        "--id", attempts["t-unknown"]["attempt_id"])
    assert res_unknown.returncode == 0, res_unknown.stderr
    row_unknown = helpers.attempt_row(
        env, attempts["t-unknown"]["attempt_id"])
    assert row_unknown["exit_code"] is None
    assert row_unknown["exit_signal"] is None
    assert row_unknown["log_bytes"] > 0
    assert _end_event(
        env, attempts["t-unknown"]["attempt_id"])["null_reasons"] == {
        "exit_code": "runner did not provide terminal diagnostics",
        "exit_signal": "runner did not provide terminal diagnostics",
    }


@pytest.mark.integration
def test_ac_d1_f3_r2_running_acpx_exposes_logs_without_inventing_exit(
        env, tmp_path, monkeypatch):
    """AC-D1-F3-R2/F9: a still-running AcpxRunner exposes live log_bytes,
    last_output_at, and sanitized bounded tails as provisional evidence while
    keeping every terminal diagnostic NULL, and CLI stop records accurate null
    reasons."""
    from test_acpx_runner import require_sandbox

    require_sandbox()
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("GIT_CONFIG_KEY_0", "safe.bareRepository")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", "all")
    head = _make_canonical_repo(env)
    helpers.make_account(env, "a-run", grants=[ACPX_GRANT])
    helpers.make_task(env, "t-run", selector=helpers.exact("a-run"),
                      backend="acpx", base_sha=head)

    fake_acpx = _make_fake_acpx(tmp_path)
    profile_dir = os.path.join(env.data_dir, "profiles", "acpx")
    runner = AcpxRunner(profile_dir, acpx_path=fake_acpx)
    orig_start = runner.start
    monkeypatch.setattr(
        runner, "start",
        lambda packet: orig_start(
            dict(packet, prompt="SCENARIO=large_sleep")))

    launched = scheduler.dispatch_pass(
        env.conn, "p1", {"acpx": runner}, now=env.clock.now())
    att_id = launched["launched"][0]
    handle = helpers.attempt_row(env, att_id)["external_handle"]
    rec = runner._load()["handles"][handle]

    try:
        _wait_for_log_marker(rec["err_path"], marker="rate limit")
        _wait_for_log_marker(
            rec["log_path"], marker="rate limit",
            min_size=_OUTPUT_TAIL_BYTES + 1)
        assert runner.inspect(handle)["status"] == "running"

        reconstructed = AcpxRunner(profile_dir, acpx_path=fake_acpx)
        col = reconstructed.collect(handle)
        assert col["outcome"] == "unknown"
        assert col["status"] == "running"
        assert col["exit_code"] is None
        assert col["exit_signal"] is None
        assert col["log_bytes"] > _OUTPUT_TAIL_BYTES
        assert col["last_output_at"] is not None
        assert col["output"] is not None
        assert len(col["output"].encode("utf-8")) <= _OUTPUT_TAIL_BYTES
        assert len(col["output"].encode("utf-8")) > _OUTPUT_TAIL_BYTES // 2
        assert "rate limit" in col["log"]
        assert "CANARYLARGE999" not in col["log"]

        res = _run_cli(
            "--data-dir", env.data_dir, "attempt", "stop", "--id", att_id)
        assert res.returncode == 0, res.stderr

        row = helpers.attempt_row(env, att_id)
        assert row["state"] == "stopped"
        assert row["exit_code"] is None
        assert row["exit_signal"] is None
        assert row["log_bytes"] is None
        assert row["last_output_at"] is None
        assert row["wall_seconds"] is not None

        ev = _end_event(env, att_id)
        assert ev["diagnostics"]["exit_code"] is None
        assert ev["diagnostics"]["exit_signal"] is None
        assert ev["diagnostics"]["log_bytes"] is None
        assert ev["diagnostics"]["last_output_at"] is None
        assert ev["provisional_diagnostics"]["log_bytes"] > _OUTPUT_TAIL_BYTES
        assert ev["provisional_diagnostics"]["last_output_at"] is not None
        assert ev["null_reasons"] == {
            "exit_code": "running_at_terminal_record",
            "exit_signal": "running_at_terminal_record",
            "last_output_at": "running_at_terminal_record",
            "log_bytes": "running_at_terminal_record",
        }
    finally:
        runner.cancel(handle)

    # Cancelled by signal preserves signal and null exit_code (no invented value).
    col_sig = runner.collect(handle)
    assert col_sig["status"] == "cancelled"
    assert col_sig["exit_code"] is None
    assert col_sig["exit_signal"] in ("SIGTERM", "SIGKILL")
    assert col_sig["log_bytes"] > _OUTPUT_TAIL_BYTES


@pytest.mark.integration
def test_ac_d1_f3_r2_ao_stop_preserves_kill_confirm_and_quarantine(
        env, tmp_path, monkeypatch):
    """AC-D1-F3-R2: CLI `attempt stop` preserves AO kill+confirm release,
    unconfirmed-kill quarantine, and unresolved-spawn quarantine."""
    repo = tmp_path / "ao-repo"
    repo.mkdir()
    gitops.git("init", cwd=str(repo))
    (repo / "README.md").write_text("seed\n")
    gitops.git("add", "-A", cwd=str(repo))
    gitops.git("-c", "user.email=t@t", "-c", "user.name=t",
               "commit", "-m", "seed", cwd=str(repo))
    head = gitops.git("rev-parse", "HEAD", cwd=str(repo))

    helpers.make_project(env, "p1")
    env.conn.execute(
        "UPDATE projects SET policy=? WHERE project_id='p1'",
        (json.dumps({"ao_repo_path": str(repo)}),))
    env.conn.commit()
    scheduler.ensure_worker_slots(env.conn, 3)

    # 1) Confirmed kill via real CLI subprocess -> stopped + slots released
    script, state_path, log_path = _setup_fake_ao(tmp_path / "ok", monkeypatch)
    ao_env = {"AO_BIN": script, "AO_FAKE_STATE": state_path}
    tao.make_account(
        env, "a-ao1", grants=[("p1", "worker", "ao")],
        credential_ref="device-claude", harness="claude-code")
    tao.make_ao_task(env, "t-ao1", "a-ao1", base_sha=head)
    att1 = tao.reserve_attempt(env, "t-ao1")
    ao_agent.spawn_worker(env.conn, att1, now=env.clock.now())
    assert helpers.attempt_row(env, att1)["external_handle"] == "sess-abc123"

    res_ok = _run_cli(
        "--data-dir", env.data_dir, "attempt", "stop", "--id", att1,
        extra_env=ao_env)
    assert res_ok.returncode == 0, res_ok.stderr
    row1 = helpers.attempt_row(env, att1)
    assert row1["state"] == "stopped"
    assert helpers.free_account_slots(env, "a-ao1") == 1
    assert helpers.task_row(env, "t-ao1")["active_fence"] != row1["fence"]
    calls = [json.loads(line)
             for line in Path(log_path).read_text().splitlines()]
    assert ["session", "kill", "sess-abc123", "--project", "p1"] in calls
    assert env.conn.execute(
        "SELECT 1 FROM events WHERE kind='ao.session_dead' AND attempt_id=?",
        (att1,)).fetchone() is not None
    assert _end_event(env, att1)["null_reasons"]["exit_code"] == (
        "runner adapter was not supplied to terminal transition")

    # 2) Unconfirmed kill (session stays live) -> refused + quarantined
    script_bad, state_bad, _ = _setup_fake_ao(
        tmp_path / "bad", monkeypatch, fail_kill=True,
        session_id="sess-abc124")
    ao_bad_env = {"AO_BIN": script_bad, "AO_FAKE_STATE": state_bad}
    tao.make_account(
        env, "a-ao2", grants=[("p1", "worker", "ao")],
        credential_ref="device-codex", harness="codex")
    tao.make_ao_task(env, "t-ao2", "a-ao2", base_sha=head)
    att2 = tao.reserve_attempt(env, "t-ao2")
    ao_agent.spawn_worker(env.conn, att2, now=env.clock.now())

    res_bad = _run_cli(
        "--data-dir", env.data_dir, "attempt", "stop", "--id", att2,
        extra_env=ao_bad_env)
    assert res_bad.returncode == 2
    row2 = helpers.attempt_row(env, att2)
    assert row2["state"] == "quarantined"
    assert helpers.free_account_slots(env, "a-ao2") == 0
    assert env.conn.execute(
        "SELECT 1 FROM events WHERE kind='ao.session_kill_unresolved'"
        " AND attempt_id=?", (att2,)).fetchone() is not None

    # 3) Unresolved NULL-handle claimed AO attempt -> refused + quarantined
    tao.make_account(
        env, "a-ao3", grants=[("p1", "worker", "ao")],
        credential_ref="acct-3", harness="claude-code")
    tao.make_ao_task(env, "t-ao3", "a-ao3", base_sha=head)
    att3 = tao.reserve_attempt(env, "t-ao3")
    with env.conn:
        env.conn.execute(
            "UPDATE attempts SET state='running', runner='ao',"
            " external_handle=NULL WHERE attempt_id=?", (att3,))
    old_fence = helpers.attempt_row(env, att3)["fence"]

    res_null = _run_cli(
        "--data-dir", env.data_dir, "attempt", "stop", "--id", att3,
        extra_env=ao_env)
    assert res_null.returncode == 2
    assert "ao resolve" in res_null.stderr
    row3 = helpers.attempt_row(env, att3)
    assert row3["state"] == "quarantined"
    assert helpers.free_account_slots(env, "a-ao3") == 0
    assert helpers.task_row(env, "t-ao3")["active_fence"] != old_fence
