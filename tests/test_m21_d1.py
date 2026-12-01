"""M21-D1: AC-D1-F7 unavailable-log provenance, AC-D1-F9 provisional
vs final terminal diagnostics, and AC-D1-A1 evidence packaging."""

import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from scopepilot import accounts, scheduler
from scopepilot.autopilot import _attempt_diagnostics, tick
from scopepilot.policy import load_policy
from helpers import attempt_row, exact, make_account, make_task

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / "architect" / "M21-d1-evidence.md"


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


def _evidence_package():
    text = EVIDENCE.read_text()
    match = re.search(r"```json\n(.*?)\n```", text, re.S)
    assert match, "evidence file must embed one JSON evidence package"
    return json.loads(match.group(1))


@pytest.mark.unit
def test_ac_d1_f7_unit_unavailable_log_blocks_tail_byte_derivation():
    """AC-D1-F7: an explicit unavailable byte count is never replaced by
    len(log_tail); legacy FakeRunner-shaped evidence keeps its fallback."""
    unavailable_col = {
        "outcome": "permanent_failure",
        "status": "exited",
        "exit_code": 1,
        "output": None,
        "log": "abc",
        "log_bytes": None,
        "last_output_at": None,
        "unknown_reasons": {
            "log_bytes": "log_unavailable",
            "last_output_at": "log_unavailable",
        },
    }
    diag = _attempt_diagnostics(
        unavailable_col,
        {"status": "exited", "log_bytes": 999, "last_output_at": 55.0},
        None, "abc", 100.0)
    assert diag["log_bytes"] is None
    assert diag["last_output_at"] is None
    assert diag["unknown_reasons"]["log_bytes"] == "log_unavailable"
    assert diag["unknown_reasons"]["last_output_at"] == "log_unavailable"

    fake_shaped = _attempt_diagnostics(
        {"outcome": "completed"}, {"status": "finished"}, "out", "abc", 100.0)
    assert fake_shaped["log_bytes"] == 3
    assert fake_shaped["last_output_at"] == 100.0
    assert "unknown_reasons" not in fake_shaped


@pytest.mark.unit
def test_ac_d1_f9_unit_running_runner_stats_are_provisional_not_terminal():
    """AC-D1-F9: live runner observations remain available but are labelled
    provisional so record_attempt_end keeps terminal columns NULL."""

    class RunningRunner:
        def inspect(self, handle):
            return {
                "status": "running", "exit_code": 99,
                "last_output_at": 123.0, "log_bytes": 42,
            }

        def collect(self, handle):
            return {"outcome": "unknown", "status": "running"}

    diag = scheduler._attempt_end_diagnostics(
        {"external_handle": "h1", "backend": "fake"}, RunningRunner(),
        unavailable_reason="runner did not provide terminal diagnostics")
    assert diag.get("exit_code") is None
    assert diag.get("exit_signal") is None
    assert diag["last_output_at"] == 123.0
    assert diag["log_bytes"] == 42
    assert diag["provisional_diagnostics"] == {
        "last_output_at": 123.0,
        "log_bytes": 42,
    }
    assert diag["unknown_reasons"] == {
        "exit_code": "running_at_terminal_record",
        "exit_signal": "running_at_terminal_record",
    }

    class RunningExitedRunner(RunningRunner):
        def collect(self, handle):
            return {
                "outcome": "permanent_failure", "status": "exited",
                "exit_code": 7, "last_output_at": 130.0, "log_bytes": 50,
            }

    finalized = scheduler._attempt_end_diagnostics(
        {"external_handle": "h1", "backend": "fake"}, RunningExitedRunner(),
        unavailable_reason="runner did not provide terminal diagnostics")
    assert finalized["exit_code"] == 7
    assert finalized["last_output_at"] == 130.0
    assert finalized["log_bytes"] == 50
    assert "provisional_diagnostics" not in finalized

    caller_final = scheduler._attempt_end_diagnostics(
        {"external_handle": "h1", "backend": "fake"}, RunningRunner(),
        diagnostics={"exit_code": 7, "last_output_at": 200.0, "log_bytes": 77},
        unavailable_reason="runner did not provide terminal diagnostics")
    assert caller_final["exit_code"] == 7
    assert caller_final["last_output_at"] == 200.0
    assert caller_final["log_bytes"] == 77
    assert "provisional_diagnostics" not in caller_final


@pytest.mark.integration
def test_ac_d1_f7_integration_autopilot_persists_unavailable_log_as_null(env):
    """AC-D1-F7: through real sqlite + autopilot collection, unavailable
    runner output files persist NULL/log_unavailable rather than tail bytes."""

    class IncompleteEvidenceRunner:
        def __init__(self, fake):
            self._fake = fake

        def __getattr__(self, name):
            return getattr(self._fake, name)

        def start(self, packet):
            return self._fake.start(packet)

        def inspect(self, handle):
            return {"status": "exited"}

        def collect(self, handle):
            return {
                "outcome": "permanent_failure",
                "status": "exited",
                "handle": handle,
                "exit_code": 1,
                "exit_signal": None,
                "output": "not json",
                "log": "abc",
                "log_bytes": None,
                "last_output_at": None,
                "unknown_reasons": {
                    "log_bytes": "log_unavailable",
                    "last_output_at": "log_unavailable",
                },
            }

    make_account(env, "a-f7", grants=[("p1", "worker", "fake")])
    make_task(env, "t-f7", selector=exact("a-f7"))
    runner = IncompleteEvidenceRunner(env.runner)
    launched = scheduler.dispatch_pass(
        env.conn, "p1", {"fake": runner}, now=env.clock.now())
    att_id = launched["launched"][0]

    env.clock.advance(5)
    tick(env.conn, "p1", {"fake": runner}, now=env.clock.now(),
         policy=load_policy())

    row = attempt_row(env, att_id)
    assert row["state"] == "failed"
    assert row["exit_code"] == 1
    assert row["log_bytes"] is None
    assert row["last_output_at"] is None
    ev = _end_event(env.conn, att_id)
    assert ev["diagnostics"]["log_bytes"] is None
    assert ev["diagnostics"]["last_output_at"] is None
    assert ev["null_reasons"]["log_bytes"] == "log_unavailable"
    assert ev["null_reasons"]["last_output_at"] == "log_unavailable"


@pytest.mark.integration
def test_ac_d1_f9_integration_provisional_stop_then_final_reconcile(env):
    """AC-D1-F9: a stop while running stores live log stats only as
    provisional event evidence; reconcile fills final values after exit,
    while values recorded after terminal exit are never overwritten."""
    for aid in ("a-provisional", "a-final"):
        make_account(env, aid, grants=[("p1", "worker", "fake")])
    make_task(env, "t-provisional", selector=exact("a-provisional"))
    make_task(env, "t-final", selector=exact("a-final"))
    launched = scheduler.dispatch_pass(
        env.conn, "p1", {"fake": env.runner}, now=env.clock.now())
    rows = {
        row["task_id"]: row for row in env.conn.execute(
            "SELECT * FROM attempts WHERE attempt_id IN (?, ?)",
            tuple(launched["launched"])).fetchall()
    }
    provisional = rows["t-provisional"]
    final = rows["t-final"]

    t0 = env.clock.now()
    state = env.runner._load()
    state["handles"][provisional["external_handle"]].update(
        status="running", exit_code=99, last_output_at=t0 - 1,
        log_bytes=25)
    state["handles"][final["external_handle"]].update(
        status="finished", exit_code=5, last_output_at=t0 + 1,
        log_bytes=77)
    env.runner._save(state)

    env.clock.advance(5)
    t_stop = env.clock.now()
    scheduler.stop_attempt(
        env.conn, provisional["attempt_id"], now=t_stop, runner=env.runner)
    scheduler.stop_attempt(
        env.conn, final["attempt_id"], now=t_stop, runner=env.runner)

    row_prov = attempt_row(env, provisional["attempt_id"])
    assert row_prov["exit_code"] is None
    assert row_prov["exit_signal"] is None
    assert row_prov["last_output_at"] is None
    assert row_prov["log_bytes"] is None
    ev_prov = _end_event(env.conn, provisional["attempt_id"])
    assert ev_prov["provisional_diagnostics"] == {
        "last_output_at": t0 - 1,
        "log_bytes": 25,
    }
    assert ev_prov["null_reasons"] == {
        "exit_code": "running_at_terminal_record",
        "exit_signal": "running_at_terminal_record",
        "last_output_at": "running_at_terminal_record",
        "log_bytes": "running_at_terminal_record",
    }

    row_final = attempt_row(env, final["attempt_id"])
    assert row_final["exit_code"] == 5
    assert row_final["last_output_at"] == t0 + 1
    assert row_final["log_bytes"] == 77
    assert "provisional_diagnostics" not in _end_event(
        env.conn, final["attempt_id"])

    env.clock.advance(5)
    t_done = env.clock.now()
    state = env.runner._load()
    state["handles"][provisional["external_handle"]].update(
        status="finished", exit_code=7, last_output_at=t_done - 2,
        log_bytes=120)
    state["handles"][final["external_handle"]].update(
        exit_code=9, last_output_at=9999.0, log_bytes=9999)
    env.runner._save(state)

    rep = scheduler.reconcile(
        env.conn, {"fake": env.runner}, now=t_done)
    assert rep["backfilled"] == [provisional["attempt_id"]]

    row_prov_after = attempt_row(env, provisional["attempt_id"])
    assert row_prov_after["exit_code"] == 7
    assert row_prov_after["last_output_at"] == t_done - 2
    assert row_prov_after["log_bytes"] == 120
    events = _diag_events(env.conn, provisional["attempt_id"])
    assert events[-1][0] == "attempt.diagnostics_backfilled"
    assert events[-1][1]["filled"] == {
        "exit_code": 7,
        "last_output_at": t_done - 2,
        "log_bytes": 120,
    }

    row_final_after = attempt_row(env, final["attempt_id"])
    assert row_final_after["exit_code"] == 5
    assert row_final_after["last_output_at"] == t0 + 1
    assert row_final_after["log_bytes"] == 77
    assert [k for k, _ in _diag_events(env.conn, final["attempt_id"])] == [
        "attempt.ended"]


@pytest.mark.integration
def test_ac_d1_f9_integration_acpx_cli_stop_provisional_then_final(
        env, tmp_path, monkeypatch):
    """AC-D1-F9: real AcpxRunner + CLI stop keeps growing live log stats out
    of terminal columns; after the child exits CLI reconcile installs the
    larger final byte count/mtime."""
    from test_acpx_runner import require_sandbox
    from test_m20_fx5 import (
        _make_canonical_repo, _make_fake_acpx, _wait_exited, _wait_for_log)
    from scopepilot.runners import AcpxRunner

    require_sandbox()
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("GIT_CONFIG_KEY_0", "safe.bareRepository")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", "all")
    head = _make_canonical_repo(env)
    make_account(env, "a-acpx-f9", grants=[("p1", "worker", "acpx")])
    make_task(env, "t-acpx-f9", selector=exact("a-acpx-f9"),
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
    cmd_env["PYTHONPATH"] = str(ROOT) + os.pathsep + cmd_env.get(
        "PYTHONPATH", "")
    cmd_env["PATH"] = str(tmp_path / "bin") + os.pathsep + cmd_env.get(
        "PATH", "")

    try:
        stopped = subprocess.run(
            [sys.executable, "-m", "scopepilot", "--data-dir", env.data_dir,
             "attempt", "stop", "--id", att_id],
            cwd=ROOT, env=cmd_env, text=True, capture_output=True, timeout=20)
        assert stopped.returncode == 0, stopped.stderr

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

        early_reconcile = subprocess.run(
            [sys.executable, "-m", "scopepilot", "--data-dir", env.data_dir,
             "reconcile"],
            cwd=ROOT, env=cmd_env, text=True, capture_output=True, timeout=20)
        assert early_reconcile.returncode == 0, early_reconcile.stderr
        assert json.loads(early_reconcile.stdout)["backfilled"] == []
        assert attempt_row(env, att_id)["log_bytes"] is None
    finally:
        (Path(rec["cwd"]) / "done.flag").write_text("go\n")

    _wait_exited(runner, handle)
    final_stats = runner.collect(handle)
    assert final_stats["log_bytes"] > provisional["log_bytes"]

    final_reconcile = subprocess.run(
        [sys.executable, "-m", "scopepilot", "--data-dir", env.data_dir,
         "reconcile"],
        cwd=ROOT, env=cmd_env, text=True, capture_output=True, timeout=20)
    assert final_reconcile.returncode == 0, final_reconcile.stderr
    assert att_id in json.loads(final_reconcile.stdout)["backfilled"]

    shown_proc = subprocess.run(
        [sys.executable, "-m", "scopepilot", "--data-dir", env.data_dir,
         "attempt", "show", att_id],
        cwd=ROOT, env=cmd_env, text=True, capture_output=True, timeout=20)
    assert shown_proc.returncode == 0, shown_proc.stderr
    shown = json.loads(shown_proc.stdout)
    assert shown["exit_code"] == 7
    assert shown["log_bytes"] == final_stats["log_bytes"]
    assert shown["last_output_at"] == pytest.approx(
        final_stats["last_output_at"])
    assert shown["log_bytes"] != provisional["log_bytes"]

    events = _diag_events(env.conn, att_id)
    assert events[-1][0] == "attempt.diagnostics_backfilled"
    assert events[-1][1]["filled"]["exit_code"] == 7
    assert events[-1][1]["filled"]["log_bytes"] == final_stats["log_bytes"]


@pytest.mark.unit
def test_ac_d1_a1_unit_evidence_package_contains_nonlog_process_records():
    """AC-D1-A1: the packaged evidence is self-describing non-log ledger,
    decision, verification and critic evidence for the M20 split/routing."""
    pkg = _evidence_package()
    assert pkg["schema_version"] == 1
    assert pkg["package_id"] == "m20-ac-d1-a1-nonlog-evidence"
    assert pkg["worker_logs_inspected"] is False
    assert {s["kind"] for s in pkg["sources"]} >= {
        "ledger", "decisions", "lead_report", "critic_report"}
    assert all(not s["path"].endswith(".log") for s in pkg["sources"])
    assert {"D-208", "D-211", "D-216", "D-219", "D-221", "D-223", "D-226"} <= {
        d["id"] for d in pkg["decisions"]}

    tasks = {t["task"]: t for t in pkg["tasks"]}
    assert tasks["M20"]["kind"] == "lead"
    assert tasks["M20"]["agent"] == "devin"
    assert tasks["M20"]["model"] == "swe-2-1-high"
    assert tasks["M20-CRITIC"]["kind"] == "critic"
    assert tasks["M20-CRITIC"]["review_of"] == "M20"
    assert tasks["M20-CRITIC"]["agent"] == "codex"
    workers = [
        t for t in pkg["tasks"]
        if t["kind"] == "worker" and t["team"] == "M20"]
    assert workers
    assert all(t["owns"] for t in workers)
    assert all(t["agent"] in {"devin", "devin-kk", "agy", "copilot"}
               for t in workers)

    final_critique = pkg["final_critic_round"]
    assert final_critique["critic_attempt"] == 4
    assert final_critique["unresolved"] == ["F7", "F9", "A1"]
    assert final_critique["source_fingerprint"] == (
        "0906fdb00e3be736d91799b4f0c5eecf09d7822d73ea0a9ebe35107c848cb06c")
    assert pkg["lead_authorship_caveat"]["production_code_authored"] is False


@pytest.mark.integration
def test_ac_d1_a1_integration_evidence_package_crosschecks_repo_and_terminal_values():
    """AC-D1-A1: the evidence package corroborates its embedded records
    against the host's non-log ledger/decision/report files and the real git
    object, while distinguishing mutable-source hashes as provisional."""
    pkg = _evidence_package()
    sources = {s["kind"]: s for s in pkg["sources"]}
    paths = {kind: Path(src["path"]) for kind, src in sources.items()}
    if not all(path.exists() for path in paths.values()):
        pytest.skip("host team-run evidence files are not present")

    for kind in ("lead_report", "critic_report"):
        digest = hashlib.sha256(paths[kind].read_bytes()).hexdigest()
        assert digest == sources[kind]["sha256"]

    ledger = json.loads(paths["ledger"].read_text())
    for packaged in pkg["tasks"]:
        current = ledger["tasks"][packaged["task"]]
        for key in ("kind", "team", "agent", "model", "workspace", "owns",
                    "review_of", "tier", "rationale", "prompt_file"):
            assert current.get(key) == packaged.get(key), (
                packaged["task"], key)
    critic = ledger["tasks"]["M20-CRITIC"]["attempts"][-1]
    assert critic["account"] == pkg["final_critic_round"]["critic_account"]
    assert critic["report_file_sha256"] == (
        pkg["final_critic_round"]["report_file_sha256"])
    report = json.loads(paths["critic_report"].read_text())
    assert [f["id"] for f in report["findings"] if f["status"] == "open"] == [
        "F7", "F9"]
    assert [a["id"] for a in report["assumptions"] if a["status"] == "open"] == [
        "A1"]

    decisions_text = paths["decisions"].read_text()
    for decision in pkg["decisions"]:
        assert decision["excerpt"].splitlines()[0] in decisions_text

    head = pkg["final_source"]["head"]
    fingerprint = pkg["final_source"]["fingerprint"]
    assert head == "73ca2348864af2986e161d241c6bc20cf30b2a0a"
    assert fingerprint == (
        "0906fdb00e3be736d91799b4f0c5eecf09d7822d73ea0a9ebe35107c848cb06c")
    subprocess.run(
        ["git", "cat-file", "-e", f"{head}^{{commit}}"],
        cwd=ROOT, check=True, capture_output=True)
    base = subprocess.run(
        ["git", "merge-base", "HEAD", head], cwd=ROOT, check=True,
        text=True, capture_output=True).stdout.strip()
    assert base == head

    verification = pkg["final_source"]["required_verification"]
    assert verification["passed"] is True
    assert verification["covers_required"] is True
    assert verification["summary"] == "1642 passed, 3 deselected"
    assert verification["terminal_status"] == "final"
    provisional = pkg["provisional_observations"]
    assert provisional
    assert all(obs["status"] == "provisional" for obs in provisional)
    assert any(obs["subject"] == "ledger.json sha256" for obs in provisional)
