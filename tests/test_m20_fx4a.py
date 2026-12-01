"""M20-FX4A (AC-D1-F6): unavailable runner logs remain unknown, not killed."""

import json
import os
import time
from pathlib import Path

import pytest

from scopepilot import gitops, scheduler
from scopepilot.autopilot import tick
from scopepilot.outputs import BINDING_MISMATCH, classify_failure, parse_output
from scopepilot.policy import load_policy
from scopepilot.runners import (AcpxRunner, _OUTPUT_TAIL_BYTES,
                                _output_log_tails)
from helpers import attempt_row, exact, make_account, make_task, task_row

FAKE_GRANT = ("p1", "worker", "fake")
ACPX_GRANT = ("p1", "worker", "acpx")


def _health(conn, account_id):
    row = conn.execute(
        "SELECT health, cooldown_until FROM accounts WHERE account_id=?",
        (account_id,)).fetchone()
    return row["health"], row["cooldown_until"]


def _failure_event(conn, attempt_id):
    row = conn.execute(
        "SELECT payload FROM events WHERE kind='attempt.failed'"
        " AND attempt_id=?", (attempt_id,)).fetchone()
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
    fake_acpx.parent.mkdir(exist_ok=True)
    fake_acpx.write_text(
        "#!/bin/sh\n"
        "if [ \"$1\" = \"--version\" ]; then printf '0.23.0\\n'; exit 0; fi\n"
        "pfile=''\n"
        "while [ $# -gt 0 ]; do\n"
        "    case \"$1\" in\n"
        "        -f|--file) pfile=\"$2\"; shift 2 ;;\n"
        "        *) shift ;;\n"
        "    esac\n"
        "done\n"
        "prompt=$(cat \"$pfile\" 2>/dev/null)\n"
        "case \"$prompt\" in\n"
        "    *SCENARIO=silent*)\n"
        "        exit 1\n"
        "        ;;\n"
        "    *SCENARIO=quota_exit1*)\n"
        "        printf 'provider rate limit HTTP 429 CANARYVALUE123\\n' >&2\n"
        "        exit 1\n"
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


@pytest.mark.unit
def test_ac_d1_f6_unit_output_log_tails_three_states_and_bounds(tmp_path):
    missing = tmp_path / "missing.log"
    empty = tmp_path / "empty.log"
    empty.write_bytes(b"")
    nonempty = tmp_path / "events.ndjson"
    nonempty.write_bytes(("é" * (_OUTPUT_TAIL_BYTES // 2 + 10)).encode("utf-8"))
    short = tmp_path / "stderr.log"
    short.write_text("rate limit <redacted>\n")
    directory = tmp_path / "dir_not_file"
    directory.mkdir()

    assert _output_log_tails(None, None) == {"output": None, "log": None}
    assert _output_log_tails("", str(missing)) == {"output": None, "log": None}
    assert _output_log_tails(str(directory), str(missing)) == {
        "output": None, "log": None}

    empty_tails = _output_log_tails(str(empty), str(empty))
    assert empty_tails == {"output": "", "log": ""}

    bounded = _output_log_tails(str(nonempty), str(short))
    assert bounded["output"] is not None
    assert len(bounded["output"].encode("utf-8")) <= _OUTPUT_TAIL_BYTES
    assert "\ufffd" not in bounded["output"]
    assert bounded["log"] == "rate limit <redacted>\n"

    unreadable = tmp_path / "unreadable.log"
    unreadable.write_text("secret\n")
    unreadable.chmod(0o000)
    try:
        if os.geteuid() != 0:
            assert _output_log_tails(str(empty), str(unreadable)) == {
                "output": "", "log": None}
    finally:
        unreadable.chmod(0o600)


@pytest.mark.unit
def test_ac_d1_f6_unit_classify_failure_unavailable_vs_known_empty():
    bad_output = parse_output("worker", "not json")

    # Signal + unavailable log must stay unknown (never killed/quota/auth).
    for kwargs in (
        {"exit_code": -15},
        {"exit_code": None, "exit_signal": "SIGKILL"},
        {"exit_code": 1, "exit_signal": "SIGTERM"},
        {"exit_code": 1},
        {"exit_code": None},
        {"exit_code": 0},
    ):
        res = classify_failure(bad_output, None, **kwargs)
        assert res.error_class == "unknown", kwargs
        assert res.counts_against_budget

    # Signal + strictly empty log ("") is killed (non-budget).
    sig_neg = classify_failure(bad_output, "", exit_code=-15)
    assert sig_neg.error_class == "killed"
    assert not sig_neg.counts_against_budget

    sig_named = classify_failure(
        bad_output, "", exit_code=None, exit_signal="SIGTERM")
    assert sig_named.error_class == "killed"
    assert not sig_named.counts_against_budget

    # Signal + whitespace-only nonempty log is unknown (never killed).
    for ws_log in (" \n", "   \n"):
        ws_neg = classify_failure(bad_output, ws_log, exit_code=-15)
        assert ws_neg.error_class == "unknown"
        assert ws_neg.counts_against_budget

        ws_named = classify_failure(
            bad_output, ws_log, exit_code=None, exit_signal="SIGTERM")
        assert ws_named.error_class == "unknown"
        assert ws_named.counts_against_budget

    # Known-empty log without signal stays unknown.
    no_sig_empty = classify_failure(bad_output, "", exit_code=1)
    assert no_sig_empty.error_class == "unknown"
    assert no_sig_empty.counts_against_budget

    # Existing F1 rules remain intact.
    quota = classify_failure(
        bad_output, "HTTP 429 rate limit exceeded", exit_code=1)
    assert quota.error_class == "quota"
    assert not quota.counts_against_budget

    assert classify_failure(
        bad_output, "HTTP 429 rate limit exceeded", exit_code=None
    ).error_class == "unknown"
    assert classify_failure(
        bad_output, "HTTP 429 rate limit exceeded", exit_code=True
    ).error_class == "unknown"
    assert classify_failure(
        bad_output, "HTTP 429 rate limit exceeded", exit_code=0
    ).error_class == "incorrect_result"

    # Binding mismatch still wins over unavailable log + signal.
    misbound = parse_output("worker", json.dumps({
        "schema_version": 1, "project_id": "p1", "task_id": "t1",
        "task_revision": "t1-r1", "attempt_id": "a1",
        "candidate_sha": "c" * 40,
        "changed_files": [], "ac_map": [], "checks": [], "risks": [],
    })).expect(project_id="other")
    assert misbound.error == BINDING_MISMATCH
    mismatch_res = classify_failure(misbound, None, exit_code=-15)
    assert mismatch_res.error_class == "incorrect_result"
    assert mismatch_res.counts_against_budget


@pytest.mark.unit
def test_ac_d1_f6_unit_autopilot_preserves_unavailable_log_for_classify(env):
    scheduler.ensure_worker_slots(env.conn, 3)
    make_account(env, "a-missing", grants=[FAKE_GRANT])
    make_account(env, "a-none", grants=[FAKE_GRANT])
    make_account(env, "a-empty", grants=[FAKE_GRANT])
    make_task(env, "t-missing", selector=exact("a-missing"))
    make_task(env, "t-none", selector=exact("a-none"))
    make_task(env, "t-empty", selector=exact("a-empty"))

    launched = scheduler.dispatch_pass(
        env.conn, "p1", {"fake": env.runner}, now=env.clock.now())
    assert len(launched["launched"]) == 3
    attempts = {
        row["task_id"]: row for row in env.conn.execute(
            "SELECT * FROM attempts WHERE attempt_id IN (?, ?, ?)",
            tuple(launched["launched"])).fetchall()
    }
    state = env.runner._load()
    # Omitted "log" key -> unavailable (must not be coerced to "").
    state["handles"][attempts["t-missing"]["external_handle"]].update(
        status="finished", output="not json", exit_code=-15)
    # Explicit None "log" -> unavailable.
    state["handles"][attempts["t-none"]["external_handle"]].update(
        status="finished", output="not json", log=None, exit_code=-15)
    # Explicit "" "log" -> known-empty.
    state["handles"][attempts["t-empty"]["external_handle"]].update(
        status="finished", output="not json", log="", exit_code=-15)
    env.runner._save(state)

    tick(env.conn, "p1", {"fake": env.runner}, now=env.clock.now(),
         policy=load_policy())

    missing_ev = _failure_event(env.conn, attempts["t-missing"]["attempt_id"])
    assert missing_ev["error_class"] == "unknown"
    assert missing_ev["counts_against_budget"] is True
    assert attempt_row(env, attempts["t-missing"]["attempt_id"])[
        "log_bytes"] is None

    none_ev = _failure_event(env.conn, attempts["t-none"]["attempt_id"])
    assert none_ev["error_class"] == "unknown"
    assert none_ev["counts_against_budget"] is True
    assert attempt_row(env, attempts["t-none"]["attempt_id"])[
        "log_bytes"] is None

    empty_ev = _failure_event(env.conn, attempts["t-empty"]["attempt_id"])
    assert empty_ev["error_class"] == "killed"
    assert empty_ev["counts_against_budget"] is False
    assert attempt_row(env, attempts["t-empty"]["attempt_id"])[
        "log_bytes"] == 0


@pytest.mark.integration
def test_ac_d1_f6_integration_fakerunner_signal_missing_log_no_killed_or_cooldown(
        env):
    scheduler.ensure_worker_slots(env.conn, 3)
    make_account(env, "a-missing", grants=[FAKE_GRANT])
    make_account(env, "a-empty", grants=[FAKE_GRANT])
    make_account(env, "a-quota", grants=[FAKE_GRANT])
    make_task(env, "t-missing", selector=exact("a-missing"))
    make_task(env, "t-empty", selector=exact("a-empty"))
    make_task(env, "t-quota", selector=exact("a-quota"))

    r1 = tick(env.conn, "p1", {"fake": env.runner}, now=env.clock.now(),
              policy=load_policy())
    assert len(r1.dispatched["launched"]) == 3
    attempts = {
        row["task_id"]: row for row in env.conn.execute(
            "SELECT * FROM attempts WHERE attempt_id IN (?, ?, ?)",
            tuple(r1.dispatched["launched"])).fetchall()
    }
    state = env.runner._load()
    state["handles"][attempts["t-missing"]["external_handle"]].update(
        status="finished", output="not json", exit_code=-15)
    state["handles"][attempts["t-empty"]["external_handle"]].update(
        status="finished", output="not json", log="", exit_code=-15)
    state["handles"][attempts["t-quota"]["external_handle"]].update(
        status="finished", output="not json",
        log="HTTP 429 rate limit exceeded", exit_code=1)
    env.runner._save(state)

    env.clock.advance(10)
    tick(env.conn, "p1", {"fake": env.runner}, now=env.clock.now(),
         policy=load_policy())

    assert _failure_event(
        env.conn, attempts["t-missing"]["attempt_id"])["error_class"] == "unknown"
    assert _health(env.conn, "a-missing") == ("ok", None)
    assert task_row(env, "t-missing")["repair_count"] == 1

    assert _failure_event(
        env.conn, attempts["t-empty"]["attempt_id"])["error_class"] == "killed"
    assert _health(env.conn, "a-empty") == ("ok", None)
    assert task_row(env, "t-empty")["repair_count"] == 0

    assert _failure_event(
        env.conn, attempts["t-quota"]["attempt_id"])["error_class"] == "quota"
    assert _health(env.conn, "a-quota") == ("cooldown", env.clock.now() + 3600)
    assert task_row(env, "t-quota")["repair_count"] == 0


@pytest.mark.integration
def test_ac_d1_f6_integration_acpx_missing_and_unreadable_log_with_signal(
        env, tmp_path, monkeypatch):
    from test_acpx_runner import require_sandbox

    require_sandbox()
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("GIT_CONFIG_KEY_0", "safe.bareRepository")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", "all")
    head = _make_canonical_repo(env)

    # Allow 4 concurrent worker slots for the 4 parallel acpx scenarios.
    scheduler.ensure_worker_slots(env.conn, 4)

    for aid in ("acc-missing", "acc-unreadable", "acc-empty", "acc-quota"):
        make_account(env, aid, grants=[ACPX_GRANT])
    make_task(env, "t-missing", selector=exact("acc-missing"),
              backend="acpx", base_sha=head)
    make_task(env, "t-unreadable", selector=exact("acc-unreadable"),
              backend="acpx", base_sha=head)
    make_task(env, "t-empty", selector=exact("acc-empty"),
              backend="acpx", base_sha=head)
    make_task(env, "t-quota", selector=exact("acc-quota"),
              backend="acpx", base_sha=head)

    fake_acpx = _make_fake_acpx(tmp_path)
    profile_dir = os.path.join(env.data_dir, "profiles", "acpx")
    runner = AcpxRunner(profile_dir, acpx_path=fake_acpx)

    scenarios = {
        "t-missing": "SCENARIO=quota_exit1",
        "t-unreadable": "SCENARIO=quota_exit1",
        "t-empty": "SCENARIO=silent",
        "t-quota": "SCENARIO=quota_exit1",
    }
    orig_start = runner.start

    def start_with_scenario(packet):
        packet = dict(packet, prompt=scenarios[packet["task_id"]])
        return orig_start(packet)

    monkeypatch.setattr(runner, "start", start_with_scenario)
    launched = scheduler.dispatch_pass(
        env.conn, "p1", {"acpx": runner}, now=env.clock.now())
    assert len(launched["launched"]) == 4
    attempts = {
        row["task_id"]: row for row in env.conn.execute(
            "SELECT * FROM attempts WHERE attempt_id IN (?, ?, ?, ?)",
            tuple(launched["launched"])).fetchall()
    }

    handles_state = runner._load()["handles"]
    for row in attempts.values():
        _wait_exited(runner, row["external_handle"])

    # Simulate durable signal termination (-15) on missing/unreadable/empty.
    for tid in ("t-missing", "t-unreadable", "t-empty"):
        rec = handles_state[attempts[tid]["external_handle"]]
        Path(rec["attempt_dir"], "exit_code").write_text("-15\n")

    missing_rec = handles_state[attempts["t-missing"]["external_handle"]]
    os.unlink(missing_rec["err_path"])

    unreadable_rec = handles_state[attempts["t-unreadable"]["external_handle"]]
    os.chmod(unreadable_rec["err_path"], 0o000)

    reconstructed = AcpxRunner(profile_dir, acpx_path=fake_acpx)
    try:
        missing_col = reconstructed.collect(
            attempts["t-missing"]["external_handle"])
        assert missing_col["exit_signal"] == "SIGTERM"
        assert missing_col["log"] is None

        if os.geteuid() != 0:
            unreadable_col = reconstructed.collect(
                attempts["t-unreadable"]["external_handle"])
            assert unreadable_col["exit_signal"] == "SIGTERM"
            assert unreadable_col["log"] is None

        empty_col = reconstructed.collect(
            attempts["t-empty"]["external_handle"])
        assert empty_col["exit_signal"] == "SIGTERM"
        assert empty_col["log"] == ""

        quota_col = reconstructed.collect(
            attempts["t-quota"]["external_handle"])
        assert quota_col["exit_code"] == 1
        assert "rate limit" in quota_col["log"]
        assert "CANARYVALUE123" not in quota_col["log"]

        env.clock.advance(5)
        tick(env.conn, "p1", {"acpx": reconstructed}, now=env.clock.now(),
             policy=load_policy())
    finally:
        os.chmod(unreadable_rec["err_path"], 0o600)

    assert _failure_event(
        env.conn, attempts["t-missing"]["attempt_id"])["error_class"] == "unknown"
    assert _health(env.conn, "acc-missing") == ("ok", None)

    if os.geteuid() != 0:
        assert _failure_event(
            env.conn, attempts["t-unreadable"]["attempt_id"]
        )["error_class"] == "unknown"
        assert _health(env.conn, "acc-unreadable") == ("ok", None)

    assert _failure_event(
        env.conn, attempts["t-empty"]["attempt_id"])["error_class"] == "killed"
    assert _health(env.conn, "acc-empty") == ("ok", None)

    assert _failure_event(
        env.conn, attempts["t-quota"]["attempt_id"])["error_class"] == "quota"
    assert _health(env.conn, "acc-quota") == ("cooldown", env.clock.now() + 3600)
