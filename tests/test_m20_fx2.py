"""M20-FX2 AC-D1-F3 terminal diagnostics tests."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from scopepilot import accounts, handoff, scheduler
from scopepilot.autopilot import tick
from scopepilot.policy import load_policy
from scopepilot.runners import FakeRunner
from helpers import exact, make_account, make_task


ROOT = Path(__file__).resolve().parents[1]
GRANT = ("p1", "worker", "fake")


def _run_cli(*args):
    command_env = dict(os.environ)
    command_env["PYTHONPATH"] = (
        str(ROOT) + os.pathsep + command_env.get("PYTHONPATH", ""))
    return subprocess.run(
        [sys.executable, str(ROOT / "tests/m21_fake_cli.py"), *args],
        cwd=ROOT, env=command_env, text=True, capture_output=True, timeout=20)


def _launch(env, task_id="t1", account_id="a1", runner=None):
    make_account(env, account_id, grants=[GRANT])
    make_task(env, task_id, selector=exact(account_id))
    result = scheduler.dispatch_pass(
        env.conn, "p1", {"fake": runner or env.runner}, now=env.clock.now())
    return result["launched"][0]


def _cli_runner(env):
    return FakeRunner(f"{env.data_dir}/fake-runner.json")


def _persist_fake_handle_state(runner, env, attempt_id, **fields):
    row = env.conn.execute(
        "SELECT external_handle FROM attempts WHERE attempt_id=?",
        (attempt_id,)).fetchone()
    handle = row["external_handle"]
    state = runner._load()
    if fields.get("status") in ("finished", "cancelled"):
        fields["collect_evidence"] = {
            key: fields[key] for key in ("last_output_at", "log_bytes") if key in fields}
    state["handles"][handle].update(fields)
    runner._save(state)
    return handle


def _set_diagnostics(env, monkeypatch, attempt_id, *, exit_code=7):
    _persist_fake_handle_state(
        env.runner, env, attempt_id, status="finished")
    evidence = {
        "exit_code": exit_code,
        "last_output_at": env.clock.now() - 2,
        "log_bytes": 37,
    }
    monkeypatch.setattr(env.runner, "collect",
                        lambda _handle: dict(evidence))


def _end_event(env, attempt_id):
    row = env.conn.execute(
        "SELECT payload FROM events WHERE kind='attempt.ended'"
        " AND attempt_id=? ORDER BY event_id DESC LIMIT 1",
        (attempt_id,)).fetchone()
    assert row is not None
    return json.loads(row["payload"])


@pytest.mark.unit
def test_ac_d1_f3_unit_runner_diagnostics_are_not_invented():
    class DiagnosticRunner:
        def inspect(self, handle):
            assert handle == "h1"
            return {"exit_code": 4, "log_bytes": 15}

        def collect(self, handle):
            assert handle == "h1"
            return {"last_output_at": 123.5}

    evidence = scheduler._attempt_end_diagnostics(
        {"external_handle": "h1"}, DiagnosticRunner())
    assert evidence["exit_code"] == 4
    assert evidence["log_bytes"] == 15
    assert evidence["last_output_at"] == 123.5
    assert "exit_signal" not in evidence


@pytest.mark.unit
def test_ac_d1_f3_unit_signal_and_exit_null_reasons(env):
    att_sig = _launch(env, task_id="t-sig", account_id="a-sig")
    scheduler.record_attempt_end(
        env.conn, att_sig, now=env.clock.now() + 4,
        diagnostics={"exit_code": -15, "last_output_at": env.clock.now(),
                     "log_bytes": 0})
    row = env.conn.execute(
        "SELECT exit_code, exit_signal, wall_seconds, log_bytes"
        " FROM attempts WHERE attempt_id=?", (att_sig,)).fetchone()
    assert row["exit_code"] is None
    assert row["exit_signal"] == "SIGTERM"
    assert row["wall_seconds"] == pytest.approx(4)
    assert row["log_bytes"] == 0
    assert _end_event(env, att_sig)["null_reasons"]["exit_code"] == (
        "process ended by signal")

    att_none = _launch(env, task_id="t-none", account_id="a-none")
    scheduler.record_attempt_end(env.conn, att_none, now=None)
    nulls = _end_event(env, att_none)["null_reasons"]
    assert "wall_seconds" in nulls
    assert "exit_code" in nulls and "exit_signal" in nulls


@pytest.mark.integration
def test_ac_d1_f3_stop_records_runner_diagnostics(env, monkeypatch):
    attempt_id = _launch(env)
    _set_diagnostics(env, monkeypatch, attempt_id)
    ended = env.clock.now() + 10

    scheduler.stop_attempt(
        env.conn, attempt_id, now=ended, runner=env.runner)

    row = env.conn.execute(
        "SELECT exit_code, exit_signal, wall_seconds, last_output_at,"
        " log_bytes FROM attempts WHERE attempt_id=?", (attempt_id,)).fetchone()
    assert row["exit_code"] == 7
    assert row["exit_signal"] is None
    assert row["wall_seconds"] == pytest.approx(10)
    assert row["last_output_at"] == env.clock.now() - 2
    assert row["log_bytes"] == 37
    assert _end_event(env, attempt_id)["null_reasons"]["exit_signal"] == (
        "process ended with an exit code")


@pytest.mark.integration
def test_ac_d1_f3_autopilot_stop_records_runner_diagnostics(env, monkeypatch):
    attempt_id = _launch(env)
    env.clock.advance(12)
    last_out = env.clock.now() - 3
    _persist_fake_handle_state(
        env.runner, env, attempt_id, status="finished", output="not valid json",
        log="worker crashed", exit_code=1, last_output_at=last_out,
        log_bytes=42)

    seen = []
    real_stop = scheduler.stop_attempt

    def spy_stop(*args, **kwargs):
        seen.append((kwargs.get("runner"), kwargs.get("diagnostics")))
        return real_stop(*args, **kwargs)

    monkeypatch.setattr(scheduler, "stop_attempt", spy_stop)

    tick(env.conn, "p1", {"fake": env.runner}, now=env.clock.now(),
         policy=load_policy())

    assert len(seen) == 1
    assert seen[0][0] is env.runner
    assert seen[0][1]["exit_code"] == 1
    assert seen[0][1]["log_bytes"] == 42

    row = env.conn.execute(
        "SELECT state, exit_code, exit_signal, wall_seconds, last_output_at,"
        " log_bytes FROM attempts WHERE attempt_id=?", (attempt_id,)).fetchone()
    assert row["state"] == "failed"
    assert row["exit_code"] == 1
    assert row["exit_signal"] is None
    assert row["wall_seconds"] == pytest.approx(12)
    assert row["last_output_at"] == last_out
    assert row["log_bytes"] == 42
    assert _end_event(env, attempt_id)["null_reasons"]["exit_signal"] == (
        "process ended with an exit code")


@pytest.mark.integration
def test_ac_d1_f3_revoke_records_runner_diagnostics(env, monkeypatch):
    attempt_id = _launch(env)
    _set_diagnostics(env, monkeypatch, attempt_id, exit_code=0)

    accounts.revoke(
        env.conn, "a1", now=env.clock.now() + 8,
        runners={"fake": env.runner})

    row = env.conn.execute(
        "SELECT exit_code, wall_seconds, last_output_at, log_bytes"
        " FROM attempts WHERE attempt_id=?", (attempt_id,)).fetchone()
    assert row["exit_code"] == 0
    assert row["wall_seconds"] == pytest.approx(8)
    assert row["last_output_at"] == env.clock.now() - 2
    assert row["log_bytes"] == 37
    assert _end_event(env, attempt_id)["diagnostics"]["exit_code"] == 0


@pytest.mark.integration
def test_ac_d1_f3_cli_revoke_records_runner_diagnostics(env):
    cli_runner = _cli_runner(env)
    attempt_id = _launch(env, runner=cli_runner)
    last_out = env.clock.now() - 1
    _persist_fake_handle_state(
        cli_runner, env, attempt_id, status="finished", exit_code=9,
        last_output_at=last_out, log_bytes=55)

    result = _run_cli(
        "--data-dir", env.data_dir, "account", "revoke", "--id", "a1")
    assert result.returncode == 0, result.stderr

    row = env.conn.execute(
        "SELECT state, exit_code, exit_signal, wall_seconds, last_output_at,"
        " log_bytes FROM attempts WHERE attempt_id=?", (attempt_id,)).fetchone()
    assert row["state"] == "stopped"
    assert row["exit_code"] == 9
    assert row["exit_signal"] is None
    assert row["wall_seconds"] is not None
    assert row["last_output_at"] == last_out
    assert row["log_bytes"] == 55
    ev = _end_event(env, attempt_id)
    assert ev["diagnostics"]["exit_code"] == 9
    assert ev["null_reasons"]["exit_signal"] == (
        "process ended with an exit code")


@pytest.mark.integration
def test_m21_f7_cli_revoke_does_not_finalize_inspect_only_logs(env):
    runner = _cli_runner(env)
    attempt_id = _launch(env, runner=runner)
    handle = _persist_fake_handle_state(
        runner, env, attempt_id, status="finished", exit_code=0,
        last_output_at=1, log_bytes=3)
    state = runner._load()
    state["handles"][handle]["collect_evidence"] = {}
    runner._save(state)
    result = _run_cli("--data-dir", env.data_dir, "account", "revoke", "--id", "a1")
    assert result.returncode == 0, result.stderr
    row = env.conn.execute(
        "SELECT exit_code, last_output_at, log_bytes FROM attempts WHERE attempt_id=?",
        (attempt_id,)).fetchone()
    assert tuple(row) == (0, None, None)


@pytest.mark.integration
def test_ac_d1_f3_handoff_records_runner_diagnostics(env, monkeypatch):
    attempt_id = _launch(env)
    _set_diagnostics(env, monkeypatch, attempt_id, exit_code=3)

    successor = handoff.handoff(
        env.conn, attempt_id=attempt_id, to_backend="ao",
        reason="operator handoff", now=env.clock.now() + 6,
        runner=env.runner)

    assert successor
    row = env.conn.execute(
        "SELECT state, exit_code, wall_seconds, log_bytes FROM attempts"
        " WHERE attempt_id=?", (attempt_id,)).fetchone()
    assert row["state"] == "stopped"
    assert row["exit_code"] == 3
    assert row["wall_seconds"] == pytest.approx(6)
    assert row["log_bytes"] == 37


@pytest.mark.integration
def test_ac_d1_f3_cli_handoff_records_runner_diagnostics(env):
    cli_runner = _cli_runner(env)
    attempt_id = _launch(env, runner=cli_runner)
    last_out = env.clock.now() - 2
    _persist_fake_handle_state(
        cli_runner, env, attempt_id, status="cancelled", exit_code=-15,
        last_output_at=last_out, log_bytes=21)

    result = _run_cli(
        "--data-dir", env.data_dir, "attempt", "handoff",
        "--id", attempt_id, "--backend", "ao", "--reason", "cli handoff")
    assert result.returncode == 0, result.stderr

    row = env.conn.execute(
        "SELECT state, exit_code, exit_signal, wall_seconds, last_output_at,"
        " log_bytes FROM attempts WHERE attempt_id=?", (attempt_id,)).fetchone()
    assert row["state"] == "stopped"
    assert row["exit_code"] is None
    assert row["exit_signal"] == "SIGTERM"
    assert row["wall_seconds"] is not None
    assert row["last_output_at"] == last_out
    assert row["log_bytes"] == 21
    ev = _end_event(env, attempt_id)
    assert ev["diagnostics"]["exit_signal"] == "SIGTERM"
    assert ev["null_reasons"]["exit_code"] == "process ended by signal"


@pytest.mark.integration
def test_ac_d1_f3_direct_submission_records_runner_diagnostics(
        env, monkeypatch):
    attempt_id = _launch(env)
    _set_diagnostics(env, monkeypatch, attempt_id, exit_code=0)

    scheduler.submit_candidate(
        env.conn, attempt_id=attempt_id, candidate_sha="c" * 40,
        idempotency_key="direct-submit", now=env.clock.now() + 5,
        runner=env.runner)

    row = env.conn.execute(
        "SELECT state, exit_code, wall_seconds, last_output_at, log_bytes"
        " FROM attempts WHERE attempt_id=?", (attempt_id,)).fetchone()
    assert row["state"] == "submitted"
    assert row["exit_code"] == 0
    assert row["wall_seconds"] == pytest.approx(5)
    assert row["last_output_at"] == env.clock.now() - 2
    assert row["log_bytes"] == 37


@pytest.mark.integration
def test_ac_d1_f3_cli_submission_records_runner_diagnostics(env):
    cli_runner = _cli_runner(env)
    attempt_id = _launch(env, runner=cli_runner)
    last_out = env.clock.now() - 1
    _persist_fake_handle_state(
        cli_runner, env, attempt_id, status="finished", exit_code=0,
        last_output_at=last_out, log_bytes=64)

    result = _run_cli(
        "--data-dir", env.data_dir, "attempt", "submit",
        "--id", attempt_id, "--candidate", "d" * 40,
        "--idempotency-key", "cli-submit-diag")
    assert result.returncode == 0, result.stderr

    row = env.conn.execute(
        "SELECT state, exit_code, exit_signal, wall_seconds, last_output_at,"
        " log_bytes FROM attempts WHERE attempt_id=?", (attempt_id,)).fetchone()
    assert row["state"] == "submitted"
    assert row["exit_code"] == 0
    assert row["exit_signal"] is None
    assert row["wall_seconds"] is not None
    assert row["last_output_at"] == last_out
    assert row["log_bytes"] == 64
    ev = _end_event(env, attempt_id)
    assert ev["diagnostics"]["exit_code"] == 0
    assert ev["null_reasons"]["exit_signal"] == (
        "process ended with an exit code")


@pytest.mark.integration
def test_ac_d1_f3_cli_submission_explains_unavailable_runner_evidence(env):
    attempt_id = _launch(env)
    result = _run_cli(
        "--data-dir", env.data_dir, "attempt", "submit",
        "--id", attempt_id, "--candidate", "d" * 40,
        "--idempotency-key", "cli-submit")
    assert result.returncode == 0, result.stderr
    reasons = _end_event(env, attempt_id)["null_reasons"]
    assert reasons["exit_code"] == "runner did not provide terminal diagnostics"
    assert reasons["last_output_at"] == (
        "runner did not provide terminal diagnostics")
    assert reasons["log_bytes"] == "runner did not provide terminal diagnostics"

    # When the backend has no runner adapter (e.g. operator-supervised ao),
    # the submission event explicitly explains that no adapter was supplied.
    make_account(env, "a-ao", grants=[("p1", "worker", "ao")])
    make_task(env, "t-ao", backend="ao", selector=exact("a-ao"))
    ao_att = scheduler.new_attempt_id()
    with env.conn:
        cur = env.conn.execute(
            "INSERT INTO fences (created_at) VALUES (?)",
            (str(env.clock.now()),))
        fence = cur.lastrowid
        env.conn.execute(
            "UPDATE tasks SET active_fence=?, status='in_progress'"
            " WHERE task_id='t-ao'", (fence,))
        env.conn.execute(
            "INSERT INTO attempts (attempt_id, project_id, task_id,"
            " task_revision, account_id, role, backend, state,"
            " external_handle, fence, created_at, updated_at)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (ao_att, "p1", "t-ao", 1, "a-ao", "worker", "ao", "running",
             "ao-sess-1", fence, env.clock.now(), str(env.clock.now())))
    res_ao = _run_cli(
        "--data-dir", env.data_dir, "attempt", "submit",
        "--id", ao_att, "--candidate", "e" * 40,
        "--idempotency-key", "cli-submit-ao")
    assert res_ao.returncode == 0, res_ao.stderr
    ao_reasons = _end_event(env, ao_att)["null_reasons"]
    assert ao_reasons["exit_code"] == (
        "runner adapter was not supplied to submission")


@pytest.mark.integration
def test_ac_d1_f3_autopilot_submit_records_runner_diagnostics(
        env, monkeypatch):
    attempt_id = _launch(env)
    env.clock.advance(15)
    last_out = env.clock.now() - 2
    report_doc = {
        "schema_version": 1,
        "project_id": "p1",
        "task_id": "t1",
        "task_revision": "t1-r1",
        "attempt_id": attempt_id,
        "candidate_sha": "a" * 40,
        "changed_files": [{"path": "README.md", "change": "modified"}],
        "ac_map": [],
        "checks": [],
        "risks": [],
    }
    _persist_fake_handle_state(
        env.runner, env, attempt_id, status="finished",
        output=json.dumps(report_doc),
        log="done", exit_code=0, last_output_at=last_out, log_bytes=88)

    seen = []
    real_submit = scheduler.submit_candidate

    def spy_submit(*args, **kwargs):
        seen.append((kwargs.get("runner"), kwargs.get("diagnostics")))
        return real_submit(*args, **kwargs)

    monkeypatch.setattr(scheduler, "submit_candidate", spy_submit)

    report = tick(env.conn, "p1", {"fake": env.runner}, now=env.clock.now(),
                  policy=load_policy())

    assert len(report.submitted) == 1
    assert len(seen) == 1
    assert seen[0][0] is env.runner
    assert seen[0][1]["exit_code"] == 0
    assert seen[0][1]["log_bytes"] == 88

    row = env.conn.execute(
        "SELECT state, exit_code, exit_signal, wall_seconds, last_output_at,"
        " log_bytes FROM attempts WHERE attempt_id=?", (attempt_id,)).fetchone()
    assert row["state"] == "submitted"
    assert row["exit_code"] == 0
    assert row["exit_signal"] is None
    assert row["wall_seconds"] == pytest.approx(15)
    assert row["last_output_at"] == last_out
    assert row["log_bytes"] == 88
    assert _end_event(env, attempt_id)["null_reasons"]["exit_signal"] == (
        "process ended with an exit code")


@pytest.mark.integration
def test_ac_d1_f3_launch_failure_records_non_spawn_reason(env, monkeypatch):
    make_account(env, "a1", grants=[GRANT])
    make_task(env, "t1", selector=exact("a1"))

    def reject_packet(*_args):
        raise RuntimeError("packet rejected")

    monkeypatch.setattr(
        scheduler, "_launch_packet", reject_packet)

    scheduler.dispatch_pass(
        env.conn, "p1", {"fake": env.runner}, now=env.clock.now())
    attempt_id = env.conn.execute(
        "SELECT attempt_id FROM attempts WHERE state='failed'").fetchone()[0]

    row = env.conn.execute(
        "SELECT state, wall_seconds, exit_code, exit_signal, last_output_at,"
        " log_bytes FROM attempts WHERE attempt_id=?", (attempt_id,)).fetchone()
    assert row["state"] == "failed"
    assert row["wall_seconds"] == pytest.approx(0)
    assert row["exit_code"] is None and row["exit_signal"] is None
    assert row["last_output_at"] is None and row["log_bytes"] is None
    reasons = _end_event(env, attempt_id)["null_reasons"]
    assert reasons["exit_code"] == (
        "launch created no child; process diagnostics do not apply")
    assert reasons["log_bytes"] == (
        "launch created no child; process diagnostics do not apply")

    # Also verify runner.start() raising with durable probe == 'never'.
    monkeypatch.undo()
    env.conn.execute(
        "UPDATE tasks SET status='deferred' WHERE task_id='t1'")
    env.conn.commit()
    env.runner._save({"handles": {}})
    make_account(env, "a2", grants=[GRANT])
    make_task(env, "t2", selector=exact("a2"))
    env.runner.fail_next_start()
    scheduler.dispatch_pass(
        env.conn, "p1", {"fake": env.runner}, now=env.clock.now() + 5)
    att2 = env.conn.execute(
        "SELECT attempt_id FROM attempts WHERE task_id='t2'"
        " AND state='failed'").fetchone()[0]
    reasons2 = _end_event(env, att2)["null_reasons"]
    assert reasons2["exit_code"] == "runner proved the process was never launched"
    assert reasons2["log_bytes"] == "runner proved the process was never launched"
