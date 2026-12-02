"""M20-FX5 (D-223): AC-D1-F7, AC-D1-F8, and AC-D1-F3-R3 regression suite."""

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from scopepilot import accounts, gitops, handoff, scheduler
from scopepilot.autopilot import tick
from scopepilot.outputs import BINDING_MISMATCH, classify_failure, parse_output
from scopepilot.policy import load_policy
from scopepilot.runners import AcpxRunner, _OUTPUT_TAIL_BYTES, _output_log_stats
from helpers import attempt_row, exact, make_account, make_task, task_row

ROOT = Path(__file__).resolve().parents[1]
FAKE_GRANT = ("p1", "worker", "fake")
ACPX_GRANT = ("p1", "worker", "acpx")


def _end_event(conn, attempt_id):
    row = conn.execute(
        "SELECT payload FROM events WHERE kind='attempt.ended'"
        " AND attempt_id=? ORDER BY event_id DESC LIMIT 1",
        (attempt_id,)).fetchone()
    assert row is not None
    return json.loads(row["payload"])


def _diag_events(conn, attempt_id):
    return [
        (r["kind"], json.loads(r["payload"]))
        for r in conn.execute(
            "SELECT kind, payload FROM events"
            " WHERE attempt_id=? AND kind IN"
            " ('attempt.ended','attempt.diagnostics_backfilled',"
            "  'attempt.diagnostics_updated')"
            " ORDER BY event_id",
            (attempt_id,)).fetchall()
    ]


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
        "    *SCENARIO=silent*)\n"
        "        exit 1\n"
        "        ;;\n"
        "    *SCENARIO=exit5*)\n"
        "        printf 'worker failed CANARYSECRETVALUE\\n' >&2\n"
        "        exit 5\n"
        "        ;;\n"
        "    *SCENARIO=sleep_log*)\n"
        "        printf '%s\\n' '{\"type\":\"status\",\"status\":\"working\"}'\n"
        "        printf 'running log output CANARYSLEEP123\\n' >&2\n"
        "        while [ ! -f done.flag ]; do sleep 0.05; done\n"
        "        printf 'late log after stop CANARYLATE456\\n' >&2\n"
        "        exit 7\n"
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


def _wait_for_log(path, min_size=1):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        try:
            if Path(path).stat().st_size >= min_size:
                return
        except OSError:
            pass
        time.sleep(0.02)
    pytest.fail(f"{path} never reached size {min_size}")


# ---------------------------------------------------------------- Unit (F7/F8/F3)


@pytest.mark.unit
def test_ac_d1_f7_unit_output_log_stats_missing_and_unstatable(tmp_path):
    """AC-D1-F7: missing/unstatable output files yield log_bytes=None (never 0
    or a partial sum), while existing zero-byte files sum to known 0."""
    missing1 = tmp_path / "missing1.ndjson"
    missing2 = tmp_path / "missing2.log"

    # Critic probe: two nonexistent paths must not produce {'log_bytes': 0, 'last_output_at': None}.
    both_missing = _output_log_stats(str(missing1), str(missing2))
    assert both_missing != {"log_bytes": 0, "last_output_at": None}
    assert both_missing == {"log_bytes": None, "last_output_at": None}
    assert _output_log_stats(None, "") == {
        "log_bytes": None, "last_output_at": None}

    # Existing zero-byte files sum to known 0 with newest mtime.
    z1 = tmp_path / "z1.ndjson"
    z2 = tmp_path / "z2.log"
    z1.write_bytes(b"")
    z2.write_bytes(b"")
    os.utime(z1, (100, 100))
    os.utime(z2, (200, 200))
    assert _output_log_stats(str(z1), str(z2)) == {
        "log_bytes": 0, "last_output_at": 200}

    # One existing + one missing: no partial sum, preserve known last_output_at.
    a = tmp_path / "events.ndjson"
    a.write_bytes(b"12345")
    os.utime(a, (150, 150))
    assert _output_log_stats(str(a), str(missing2)) == {
        "log_bytes": None, "last_output_at": 150}
    assert _output_log_stats(str(missing1), str(a)) == {
        "log_bytes": None, "last_output_at": 150}

    # A directory is not a regular output file: log_bytes must be None.
    d = tmp_path / "subdir"
    d.mkdir()
    assert _output_log_stats(str(a), str(d)) == {
        "log_bytes": None, "last_output_at": 150}

    # Unstatable file (chmod 000 parent directory) yields log_bytes=None.
    locked = tmp_path / "locked"
    locked.mkdir()
    hidden = locked / "stderr.log"
    hidden.write_bytes(b"abc")
    locked.chmod(0o000)
    try:
        if os.geteuid() != 0:
            assert _output_log_stats(str(a), str(hidden)) == {
                "log_bytes": None, "last_output_at": 150}
            assert _output_log_stats(str(hidden), str(missing2)) == {
                "log_bytes": None, "last_output_at": None}
    finally:
        locked.chmod(0o700)


@pytest.mark.unit
def test_ac_d1_f8_unit_classify_failure_exact_empty_vs_whitespace():
    """AC-D1-F8: known-empty means exact ''; whitespace-only + signal is not
    killed and becomes unknown unless another evidenced class applies."""
    bad_output = parse_output("worker", "not json")

    # Critic probe: log " \n" with exit code -15 must not return killed.
    probe = classify_failure(bad_output, " \n", exit_code=-15)
    assert probe.error_class != "killed"
    assert probe.error_class == "unknown"
    assert probe.counts_against_budget

    for ws in (" \n", "   \t\r\n"):
        assert classify_failure(
            bad_output, ws, exit_code=None, exit_signal="SIGTERM"
        ).error_class == "unknown"
        assert classify_failure(
            bad_output, ws, exit_code=1, exit_signal="SIGKILL"
        ).error_class == "unknown"
        assert classify_failure(
            bad_output, ws, exit_code=1
        ).error_class == "unknown"

    # Strictly empty log ("") + signal remains killed (non-budget).
    killed = classify_failure(bad_output, "", exit_code=-15)
    assert killed.error_class == "killed"
    assert not killed.counts_against_budget
    assert classify_failure(
        bad_output, "", exit_code=None, exit_signal="SIGKILL"
    ).error_class == "killed"

    # Unavailable log (None) + signal remains unknown.
    assert classify_failure(
        bad_output, None, exit_code=-15
    ).error_class == "unknown"

    # Evidenced classes still apply when present (e.g. binding mismatch / quota).
    misbound = parse_output("worker", json.dumps({
        "schema_version": 1, "project_id": "p1", "task_id": "t1",
        "task_revision": "t1-r1", "attempt_id": "a1",
        "candidate_sha": "c" * 40,
        "changed_files": [], "ac_map": [], "checks": [], "risks": [],
    })).expect(project_id="other")
    assert misbound.error == BINDING_MISMATCH
    assert classify_failure(
        misbound, " \n", exit_code=-15
    ).error_class == "incorrect_result"
    assert classify_failure(
        bad_output, " \nHTTP 429 rate limit exceeded\n", exit_code=-15
    ).error_class == "quota"
    # F1 regression: unknown exit never quota from text.
    assert classify_failure(
        bad_output, "HTTP 429 rate limit exceeded", exit_code=None
    ).error_class == "unknown"


@pytest.mark.unit
def test_ac_d1_f3_r3_unit_attempt_end_diagnostics_running_vs_ao():
    class RunningRunner:
        def inspect(self, handle):
            return {"status": "running", "exit_code": 9, "log_bytes": 42}

        def collect(self, handle):
            return {"status": "running", "last_output_at": 123.0}

    non_ao = {"external_handle": "h1", "backend": "acpx"}
    diag = scheduler._attempt_end_diagnostics(
        non_ao, RunningRunner(),
        unavailable_reason="runner did not provide terminal diagnostics")
    assert diag.get("exit_code") is None
    assert diag.get("exit_signal") is None
    assert diag["log_bytes"] == 42
    assert diag["last_output_at"] == 123.0
    assert diag["unknown_reasons"] == {
        "exit_code": "running_at_terminal_record",
        "exit_signal": "running_at_terminal_record",
    }

    ao_att = {"external_handle": "sess-1", "backend": "ao"}
    ao_diag = scheduler._attempt_end_diagnostics(
        ao_att, RunningRunner(),
        unavailable_reason="runner did not provide terminal diagnostics")
    assert ao_diag["unknown_reasons"]["exit_code"] == (
        "runner did not provide terminal diagnostics")


# ---------------------------------------------------------- Integration (F7/F8/F3)


@pytest.mark.integration
def test_ac_d1_f7_integration_acpx_unavailable_logs_persist_null_and_reason(
        env, tmp_path, monkeypatch):
    """AC-D1-F7: missing/unstatable Acpx files persist log_bytes IS NULL and
    null_reasons['log_bytes'] == 'log_unavailable' (zero-byte files stay 0)."""
    from test_acpx_runner import require_sandbox

    require_sandbox()
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("GIT_CONFIG_KEY_0", "safe.bareRepository")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", "all")
    head = _make_canonical_repo(env)
    scheduler.ensure_worker_slots(env.conn, 4)

    for aid in ("a-both", "a-one", "a-zero", "a-tick"):
        make_account(env, aid, grants=[ACPX_GRANT])
    make_task(env, "t-both", selector=exact("a-both"),
              backend="acpx", base_sha=head)
    make_task(env, "t-one", selector=exact("a-one"),
              backend="acpx", base_sha=head)
    make_task(env, "t-zero", selector=exact("a-zero"),
              backend="acpx", base_sha=head)
    make_task(env, "t-tick", selector=exact("a-tick"),
              backend="acpx", base_sha=head)

    fake_acpx = _make_fake_acpx(tmp_path)
    profile_dir = os.path.join(env.data_dir, "profiles", "acpx")
    runner = AcpxRunner(profile_dir, acpx_path=fake_acpx)
    scenarios = {
        "t-both": "SCENARIO=exit5",
        "t-one": "SCENARIO=exit5",
        "t-zero": "SCENARIO=silent",
        "t-tick": "SCENARIO=exit5",
    }
    orig_start = runner.start
    monkeypatch.setattr(
        runner, "start",
        lambda packet: orig_start(
            dict(packet, prompt=scenarios[packet["task_id"]])))

    launched = scheduler.dispatch_pass(
        env.conn, "p1", {"acpx": runner}, now=env.clock.now())
    assert len(launched["launched"]) == 4
    attempts = {
        row["task_id"]: row for row in env.conn.execute(
            "SELECT * FROM attempts WHERE attempt_id IN (?, ?, ?, ?)",
            tuple(launched["launched"])).fetchall()
    }
    handles = runner._load()["handles"]
    for row in attempts.values():
        _wait_exited(runner, row["external_handle"])

    # 1) Both output files missing -> log_bytes IS NULL, last_output_at IS NULL.
    rec_both = handles[attempts["t-both"]["external_handle"]]
    os.unlink(rec_both["log_path"])
    os.unlink(rec_both["err_path"])
    col_both = runner.collect(attempts["t-both"]["external_handle"])
    assert col_both["log_bytes"] is None
    assert col_both["last_output_at"] is None
    assert col_both["unknown_reasons"]["log_bytes"] == "log_unavailable"

    scheduler.stop_attempt(
        env.conn, attempts["t-both"]["attempt_id"],
        now=env.clock.now() + 5, runner=runner)
    row_both = attempt_row(env, attempts["t-both"]["attempt_id"])
    assert row_both["exit_code"] == 5
    assert row_both["log_bytes"] is None
    assert row_both["last_output_at"] is None
    ev_both = _end_event(env.conn, attempts["t-both"]["attempt_id"])
    assert ev_both["null_reasons"]["log_bytes"] == "log_unavailable"
    assert ev_both["null_reasons"]["last_output_at"] == "log_unavailable"

    # 2) Only stderr.log missing -> log_bytes IS NULL (no partial sum),
    # while events.ndjson mtime is preserved as last_output_at.
    rec_one = handles[attempts["t-one"]["external_handle"]]
    expected_mtime = os.stat(rec_one["log_path"]).st_mtime
    os.unlink(rec_one["err_path"])
    scheduler.stop_attempt(
        env.conn, attempts["t-one"]["attempt_id"],
        now=env.clock.now() + 5, runner=runner)
    row_one = attempt_row(env, attempts["t-one"]["attempt_id"])
    assert row_one["log_bytes"] is None
    assert row_one["last_output_at"] == pytest.approx(expected_mtime)
    ev_one = _end_event(env.conn, attempts["t-one"]["attempt_id"])
    assert ev_one["null_reasons"] == {
        "exit_signal": "process ended with an exit code",
        "log_bytes": "log_unavailable",
    }

    # 3) Existing zero-byte files sum to known 0.
    scheduler.stop_attempt(
        env.conn, attempts["t-zero"]["attempt_id"],
        now=env.clock.now() + 5, runner=runner)
    row_zero = attempt_row(env, attempts["t-zero"]["attempt_id"])
    assert row_zero["log_bytes"] == 0
    assert row_zero["last_output_at"] is not None

    # 4) Autopilot collection with missing Acpx files persists NULL + log_unavailable.
    rec_tick = handles[attempts["t-tick"]["external_handle"]]
    os.unlink(rec_tick["log_path"])
    os.unlink(rec_tick["err_path"])
    env.clock.advance(5)
    tick(env.conn, "p1", {"acpx": runner}, now=env.clock.now(),
         policy=load_policy())
    row_tick = attempt_row(env, attempts["t-tick"]["attempt_id"])
    assert row_tick["state"] == "failed"
    assert row_tick["log_bytes"] is None
    ev_tick = _end_event(env.conn, attempts["t-tick"]["attempt_id"])
    assert ev_tick["null_reasons"]["log_bytes"] == "log_unavailable"


@pytest.mark.integration
def test_ac_d1_f8_integration_whitespace_log_with_signal_not_killed(env):
    """AC-D1-F8: through real sqlite + autopilot tick, whitespace-only log
    with signal (-15) classifies unknown (budget-consuming), not killed."""
    scheduler.ensure_worker_slots(env.conn, 3)
    make_account(env, "a-ws", grants=[FAKE_GRANT])
    make_account(env, "a-empty", grants=[FAKE_GRANT])
    make_account(env, "a-none", grants=[FAKE_GRANT])
    make_task(env, "t-ws", selector=exact("a-ws"))
    make_task(env, "t-empty", selector=exact("a-empty"))
    make_task(env, "t-none", selector=exact("a-none"))

    launched = scheduler.dispatch_pass(
        env.conn, "p1", {"fake": env.runner}, now=env.clock.now())
    attempts = {
        row["task_id"]: row for row in env.conn.execute(
            "SELECT * FROM attempts WHERE attempt_id IN (?, ?, ?)",
            tuple(launched["launched"])).fetchall()
    }
    state = env.runner._load()
    state["handles"][attempts["t-ws"]["external_handle"]].update(
        status="finished", output="not json", log=" \n", exit_code=-15)
    state["handles"][attempts["t-empty"]["external_handle"]].update(
        status="finished", output="not json", log="", exit_code=-15)
    state["handles"][attempts["t-none"]["external_handle"]].update(
        status="finished", output="not json", log=None, exit_code=-15)
    env.runner._save(state)

    env.clock.advance(5)
    tick(env.conn, "p1", {"fake": env.runner}, now=env.clock.now(),
         policy=load_policy())

    def fail_ev(tid):
        row = env.conn.execute(
            "SELECT payload FROM events WHERE kind='attempt.failed'"
            " AND attempt_id=?", (attempts[tid]["attempt_id"],)).fetchone()
        return json.loads(row["payload"])

    ws_ev = fail_ev("t-ws")
    assert ws_ev["error_class"] == "unknown"
    assert ws_ev["counts_against_budget"] is True
    assert task_row(env, "t-ws")["repair_count"] == 1

    empty_ev = fail_ev("t-empty")
    assert empty_ev["error_class"] == "killed"
    assert empty_ev["counts_against_budget"] is False
    assert task_row(env, "t-empty")["repair_count"] == 0

    none_ev = fail_ev("t-none")
    assert none_ev["error_class"] == "unknown"
    assert none_ev["counts_against_budget"] is True
    assert task_row(env, "t-none")["repair_count"] == 1


@pytest.mark.integration
def test_ac_d1_f3_r3_integration_running_stop_revoke_handoff_and_backfill(
        env):
    """AC-D1-F3-R3: (a) stop/revoke/handoff while running -> NULLs +
    running_at_terminal_record; (d) still-running reconcile never invents
    exit/signal; (b) after exit, reconcile backfills NULLs + records event;
    (c) pre-existing non-NULL values are never overwritten."""
    original_collect = env.runner.collect

    def collect_with_terminal_logs(handle):
        result = original_collect(handle)
        observation = env.runner.inspect(handle)
        if observation.get("status") in ("finished", "cancelled"):
            result.update({k: observation[k] for k in ("last_output_at", "log_bytes")
                           if k in observation})
        return result

    env.runner.collect = collect_with_terminal_logs
    scheduler.ensure_worker_slots(env.conn, 4)
    for aid in ("a-stop", "a-rev", "a-ho", "a-keep"):
        make_account(env, aid, grants=[FAKE_GRANT])
    make_task(env, "t-stop", selector=exact("a-stop"))
    make_task(env, "t-rev", selector=exact("a-rev"))
    make_task(env, "t-ho", selector=exact("a-ho"))
    make_task(env, "t-keep", selector=exact("a-keep"))

    launched = scheduler.dispatch_pass(
        env.conn, "p1", {"fake": env.runner}, now=env.clock.now())
    assert len(launched["launched"]) == 4
    atts = {
        row["task_id"]: row for row in env.conn.execute(
            "SELECT * FROM attempts WHERE attempt_id IN (?, ?, ?, ?)",
            tuple(launched["launched"])).fetchall()
    }
    t0 = env.clock.now()
    # Give a-keep durable output fields while still running; also verify
    # bogus exit_code on a running handle is never recorded as terminal exit.
    state = env.runner._load()
    state["handles"][atts["t-keep"]["external_handle"]].update(
        status="running", exit_code=99, last_output_at=t0 - 1, log_bytes=25)
    env.runner._save(state)

    env.clock.advance(5)
    t_term = env.clock.now()

    # (a) stop, revoke, handoff while non-AO runner still reports running.
    scheduler.stop_attempt(
        env.conn, atts["t-stop"]["attempt_id"],
        now=t_term, runner=env.runner)
    accounts.revoke(
        env.conn, "a-rev", now=t_term, runners={"fake": env.runner})
    handoff.handoff(
        env.conn, attempt_id=atts["t-ho"]["attempt_id"], to_backend="ao",
        reason="switch", now=t_term, runner=env.runner)
    scheduler.stop_attempt(
        env.conn, atts["t-keep"]["attempt_id"],
        now=t_term, runner=env.runner)

    for tid in ("t-stop", "t-rev", "t-ho"):
        row = attempt_row(env, atts[tid]["attempt_id"])
        assert row["state"] == "stopped"
        assert row["exit_code"] is None
        assert row["exit_signal"] is None
        assert row["last_output_at"] is None
        assert row["log_bytes"] is None
        ev = _end_event(env.conn, atts[tid]["attempt_id"])
        assert ev["null_reasons"] == {
            "exit_code": "running_at_terminal_record",
            "exit_signal": "running_at_terminal_record",
            "last_output_at": "running_at_terminal_record",
            "log_bytes": "running_at_terminal_record",
        }

    keep_row = attempt_row(env, atts["t-keep"]["attempt_id"])
    assert keep_row["exit_code"] is None
    assert keep_row["exit_signal"] is None
    assert keep_row["last_output_at"] is None
    assert keep_row["log_bytes"] is None
    keep_ev = _end_event(env.conn, atts["t-keep"]["attempt_id"])
    assert keep_ev["provisional_diagnostics"] == {
        "last_output_at": t0 - 1,
        "log_bytes": 25,
    }
    assert keep_ev["null_reasons"] == {
        "exit_code": "running_at_terminal_record",
        "exit_signal": "running_at_terminal_record",
        "last_output_at": "running_at_terminal_record",
        "log_bytes": "running_at_terminal_record",
    }

    # (d) Reconcile while still running does not invent exit/signal or emit backfill.
    env.clock.advance(5)
    rep_still = scheduler.reconcile(
        env.conn, {"fake": env.runner}, now=env.clock.now())
    assert rep_still["backfilled"] == []
    for tid in ("t-stop", "t-rev", "t-ho", "t-keep"):
        row = attempt_row(env, atts[tid]["attempt_id"])
        assert row["exit_code"] is None
        assert row["exit_signal"] is None
        assert [k for k, _ in _diag_events(env.conn, atts[tid]["attempt_id"])] == [
            "attempt.ended"]

    # (b) Processes end: reconcile fills NULL fields with final evidence and
    # records backfill events; (c) once filled, known final values are never overwritten.
    env.clock.advance(5)
    t_done = env.clock.now()
    state = env.runner._load()
    state["handles"][atts["t-stop"]["external_handle"]].update(
        status="finished", exit_code=0, last_output_at=t_done - 2,
        log_bytes=120)
    state["handles"][atts["t-rev"]["external_handle"]].update(
        status="cancelled", exit_code=-15, last_output_at=t_done - 1,
        log_bytes=0)
    # t-ho ended without providing exit/log evidence -> honest unavailable reasons.
    state["handles"][atts["t-ho"]["external_handle"]].update(
        status="finished")
    # t-keep now finishes with changed final log_bytes/last_output_at; the
    # earlier live values were provisional, so every NULL terminal field fills.
    state["handles"][atts["t-keep"]["external_handle"]].update(
        status="finished", exit_code=7, last_output_at=9999.0, log_bytes=888)
    env.runner._save(state)

    rep_fill = scheduler.reconcile(
        env.conn, {"fake": env.runner}, now=t_done)
    assert set(rep_fill["backfilled"]) == {
        atts["t-stop"]["attempt_id"],
        atts["t-rev"]["attempt_id"],
        atts["t-keep"]["attempt_id"],
    }

    r_stop = attempt_row(env, atts["t-stop"]["attempt_id"])
    assert r_stop["exit_code"] == 0
    assert r_stop["exit_signal"] is None
    assert r_stop["last_output_at"] == t_done - 2
    assert r_stop["log_bytes"] == 120
    ev_stop = _diag_events(env.conn, atts["t-stop"]["attempt_id"])
    assert ev_stop[-1][0] == "attempt.diagnostics_backfilled"
    assert ev_stop[-1][1]["filled"] == {
        "exit_code": 0, "last_output_at": t_done - 2, "log_bytes": 120}
    assert ev_stop[-1][1]["null_reasons"] == {
        "exit_signal": "process ended with an exit code"}

    r_rev = attempt_row(env, atts["t-rev"]["attempt_id"])
    assert r_rev["exit_code"] is None
    assert r_rev["exit_signal"] == "SIGTERM"
    assert r_rev["last_output_at"] == t_done - 1
    assert r_rev["log_bytes"] == 0
    ev_rev = _diag_events(env.conn, atts["t-rev"]["attempt_id"])
    assert ev_rev[-1][0] == "attempt.diagnostics_backfilled"
    assert ev_rev[-1][1]["filled"] == {
        "exit_signal": "SIGTERM", "last_output_at": t_done - 1, "log_bytes": 0}
    assert ev_rev[-1][1]["null_reasons"] == {
        "exit_code": "process ended by signal"}

    r_ho = attempt_row(env, atts["t-ho"]["attempt_id"])
    assert r_ho["exit_code"] is None and r_ho["exit_signal"] is None
    assert r_ho["last_output_at"] is None and r_ho["log_bytes"] is None
    ev_ho = _diag_events(env.conn, atts["t-ho"]["attempt_id"])
    assert ev_ho[-1][0] == "attempt.diagnostics_updated"
    assert ev_ho[-1][1]["filled"] == {}
    assert ev_ho[-1][1]["null_reasons"] == {
        "exit_code": "runner did not provide terminal diagnostics",
        "exit_signal": "runner did not provide terminal diagnostics",
        "last_output_at": "runner did not provide terminal diagnostics",
        "log_bytes": "runner did not provide terminal diagnostics",
    }

    r_keep = attempt_row(env, atts["t-keep"]["attempt_id"])
    assert r_keep["exit_code"] == 7
    assert r_keep["exit_signal"] is None
    assert r_keep["last_output_at"] == 9999.0
    assert r_keep["log_bytes"] == 888
    ev_keep = _diag_events(env.conn, atts["t-keep"]["attempt_id"])
    assert ev_keep[-1][0] == "attempt.diagnostics_backfilled"
    assert ev_keep[-1][1]["filled"] == {
        "exit_code": 7, "last_output_at": 9999.0, "log_bytes": 888}

    # Mutate runner state and re-run reconcile -> non-NULLs stay unchanged and idempotent.
    state["handles"][atts["t-keep"]["external_handle"]].update(
        exit_code=44, exit_signal="SIGKILL", last_output_at=12345.0,
        log_bytes=9999)
    env.runner._save(state)
    rep_again = scheduler.reconcile(
        env.conn, {"fake": env.runner}, now=t_done + 5)
    assert rep_again["backfilled"] == []
    keep_after = attempt_row(env, atts["t-keep"]["attempt_id"])
    assert keep_after["exit_code"] == 7
    assert keep_after["exit_signal"] is None
    assert keep_after["last_output_at"] == 9999.0
    assert keep_after["log_bytes"] == 888
    assert len(_diag_events(env.conn, atts["t-ho"]["attempt_id"])) == 2


@pytest.mark.integration
def test_ac_d1_f3_r3_integration_acpx_cli_stop_and_reconcile_backfill(
        env, tmp_path, monkeypatch):
    """AC-D1-F3-R3/F9: real AcpxRunner + CLI `attempt stop` while running keeps
    live log_bytes/last_output_at provisional rather than terminal; after process
    termination CLI `reconcile` installs the final values and never overwrites
    those known terminal values later."""
    from test_acpx_runner import require_sandbox

    require_sandbox()
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("GIT_CONFIG_KEY_0", "safe.bareRepository")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", "all")
    head = _make_canonical_repo(env)
    make_account(env, "a-acpx", grants=[ACPX_GRANT])
    make_task(env, "t-acpx", selector=exact("a-acpx"),
              backend="acpx", base_sha=head)

    fake_acpx = _make_fake_acpx(tmp_path)
    profile_dir = os.path.join(env.data_dir, "profiles", "acpx")
    runner = AcpxRunner(profile_dir, acpx_path=fake_acpx)
    orig_start = runner.start
    monkeypatch.setattr(
        runner, "start",
        lambda packet: orig_start(dict(packet, prompt="SCENARIO=sleep_log")))

    launched = scheduler.dispatch_pass(
        env.conn, "p1", {"acpx": runner}, now=env.clock.now())
    att_id = launched["launched"][0]
    handle = attempt_row(env, att_id)["external_handle"]
    rec = runner._load()["handles"][handle]
    _wait_for_log(rec["log_path"], min_size=1)
    _wait_for_log(rec["err_path"], min_size=1)
    assert runner.inspect(handle)["status"] == "running"

    cmd_env = dict(os.environ)
    cmd_env["PYTHONPATH"] = str(ROOT) + os.pathsep + cmd_env.get("PYTHONPATH", "")
    cmd_env["PATH"] = str(tmp_path / "bin") + os.pathsep + cmd_env.get("PATH", "")

    try:
        res_stop = subprocess.run(
            [sys.executable, "-m", "scopepilot", "--data-dir", env.data_dir,
             "attempt", "stop", "--id", att_id],
            cwd=ROOT, env=cmd_env, text=True, capture_output=True, timeout=20)
        assert res_stop.returncode == 0, res_stop.stderr

        row_running = attempt_row(env, att_id)
        assert row_running["state"] == "stopped"
        assert row_running["exit_code"] is None
        assert row_running["exit_signal"] is None
        assert row_running["log_bytes"] is None
        assert row_running["last_output_at"] is None
        end_ev = _end_event(env.conn, att_id)
        provisional = end_ev["provisional_diagnostics"]
        assert provisional["log_bytes"] > 0
        assert provisional["last_output_at"] is not None
        assert end_ev["null_reasons"] == {
            "exit_code": "running_at_terminal_record",
            "exit_signal": "running_at_terminal_record",
            "last_output_at": "running_at_terminal_record",
            "log_bytes": "running_at_terminal_record",
        }

        # Reconcile while still running preserves NULL exit/signal.
        res_rec1 = subprocess.run(
            [sys.executable, "-m", "scopepilot", "--data-dir", env.data_dir,
             "reconcile"],
            cwd=ROOT, env=cmd_env, text=True, capture_output=True, timeout=20)
        assert res_rec1.returncode == 0, res_rec1.stderr
        assert json.loads(res_rec1.stdout)["backfilled"] == []
        assert attempt_row(env, att_id)["exit_code"] is None
        assert attempt_row(env, att_id)["exit_signal"] is None
    finally:
        (Path(rec["cwd"]) / "done.flag").write_text("go\n")

    _wait_exited(runner, handle)
    final_stats = runner.collect(handle)
    assert final_stats["log_bytes"] > provisional["log_bytes"]
    res_rec2 = subprocess.run(
        [sys.executable, "-m", "scopepilot", "--data-dir", env.data_dir,
         "reconcile"],
        cwd=ROOT, env=cmd_env, text=True, capture_output=True, timeout=20)
    assert res_rec2.returncode == 0, res_rec2.stderr
    assert att_id in json.loads(res_rec2.stdout)["backfilled"]

    res_show = subprocess.run(
        [sys.executable, "-m", "scopepilot", "--data-dir", env.data_dir,
         "attempt", "show", att_id],
        cwd=ROOT, env=cmd_env, text=True, capture_output=True, timeout=20)
    assert res_show.returncode == 0, res_show.stderr
    shown = json.loads(res_show.stdout)
    assert shown["exit_code"] == 7
    assert shown["log_bytes"] == final_stats["log_bytes"]
    assert shown["last_output_at"] == pytest.approx(
        final_stats["last_output_at"])
    assert shown["log_bytes"] != provisional["log_bytes"]

    row_after = attempt_row(env, att_id)
    assert row_after["exit_code"] == 7
    assert row_after["exit_signal"] is None
    assert row_after["log_bytes"] == final_stats["log_bytes"]
    assert row_after["last_output_at"] == pytest.approx(
        final_stats["last_output_at"])
    events = _diag_events(env.conn, att_id)
    assert events[-1][0] == "attempt.diagnostics_backfilled"
    assert events[-1][1]["filled"]["exit_code"] == 7
    assert events[-1][1]["filled"]["log_bytes"] == final_stats["log_bytes"]
    assert events[-1][1]["filled"]["last_output_at"] == pytest.approx(
        final_stats["last_output_at"])
    assert events[-1][1]["null_reasons"] == {
        "exit_signal": "process ended with an exit code"}
