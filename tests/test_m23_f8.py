"""M23-F8 (AC-F8): D-249 final collect-only log statistics across collector,
stop, and scheduler reconcile/backfill when collect omits `status`."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from scopepilot import scheduler
from scopepilot.runners import FakeRunner
from helpers import attempt_row, exact, make_account, make_task


ROOT = Path(__file__).resolve().parents[1]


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


def _run_fake_cli(*args):
    cmd_env = dict(os.environ)
    cmd_env["PYTHONPATH"] = (
        str(ROOT) + os.pathsep + cmd_env.get("PYTHONPATH", ""))
    return subprocess.run(
        [sys.executable, str(ROOT / "tests/m21_fake_cli.py"), *args],
        cwd=ROOT, env=cmd_env, text=True, capture_output=True, timeout=20)


class _ModeRunner:
    """Delegate runner calls to FakeRunner while overriding inspect/collect."""

    def __init__(self, inner):
        self._inner = inner
        self.modes = {}

    def __getattr__(self, name):
        return getattr(self._inner, name)

    def start(self, packet):
        return self._inner.start(packet)

    def cancel(self, handle):
        return self._inner.cancel(handle)

    def inspect(self, handle):
        mode = self.modes.get(handle)
        if mode is None:
            return self._inner.inspect(handle)
        return dict(mode["inspect"])

    def collect(self, handle):
        mode = self.modes.get(handle)
        if mode is None:
            return self._inner.collect(handle)
        return dict(mode["collect"])


@pytest.mark.unit
@pytest.mark.parametrize("terminal_status", ["exited", "finished", "cancelled"])
@pytest.mark.parametrize(
    "collect_payload,expected_values",
    [
        ({"exit_code": 0}, {"exit_code": 0}),
        ({"status": None, "exit_code": 7}, {"exit_code": 7}),
        ({"exit_signal": "SIGTERM"}, {"exit_signal": "SIGTERM"}),
        ({}, {}),
        ({"exit_code": 0, "log_bytes": 42},
         {"exit_code": 0, "log_bytes": 42}),
        ({"exit_code": 0, "last_output_at": 222.0},
         {"exit_code": 0, "last_output_at": 222.0}),
        ({"exit_code": 0, "last_output_at": 222.0, "log_bytes": 42},
         {"exit_code": 0, "last_output_at": 222.0, "log_bytes": 42}),
    ],
)
def test_ac_f8_unit_collect_only_log_stats_when_collect_has_no_status(
        terminal_status, collect_payload, expected_values):
    """AC-F8 unit: when inspect confirms a terminal status with log stats and
    collect omits `status`, only collect-supplied log_bytes/last_output_at (and
    collect unknown_reasons) survive the D-249 filter."""

    class ProbeRunner:
        def inspect(self, _handle):
            return {
                "status": terminal_status,
                "last_output_at": 111.0,
                "log_bytes": 999,
                "unknown_reasons": {
                    "last_output_at": "stale_inspect_reason",
                    "log_bytes": "stale_inspect_reason",
                },
            }

        def collect(self, _handle):
            return dict(collect_payload)

    runner = ProbeRunner()
    values, reasons, errors, observed, confirmed, contradictory = (
        scheduler._collect_runner_diagnostics("h-f8", runner))

    assert errors == []
    assert contradictory is False
    assert observed == terminal_status
    assert confirmed is True
    assert values == expected_values
    assert reasons == {}

    diag = scheduler._attempt_end_diagnostics(
        {"external_handle": "h-f8", "backend": "fake"},
        runner,
        unavailable_reason="runner did not provide terminal diagnostics",
    )
    assert "provisional_diagnostics" not in diag
    for key in ("last_output_at", "log_bytes"):
        if key in expected_values:
            assert diag[key] == expected_values[key]
        else:
            assert diag.get(key) is None
            assert diag["unknown_reasons"][key] == (
                "runner did not provide terminal diagnostics")


@pytest.mark.unit
def test_ac_f8_unit_collect_without_status_keeps_collect_unknown_reasons():
    """AC-F8 unit: collect's own unknown_reasons are preserved while inspect's
    log stats and reasons are excluded."""

    class ReasonRunner:
        def inspect(self, _handle):
            return {
                "status": "exited",
                "last_output_at": 50.0,
                "log_bytes": 300,
                "unknown_reasons": {"log_bytes": "inspect_only_reason"},
            }

        def collect(self, _handle):
            return {
                "exit_code": 1,
                "unknown_reasons": {
                    "last_output_at": "log_unavailable",
                    "log_bytes": "log_unavailable",
                },
            }

    values, reasons, errors, observed, confirmed, contradictory = (
        scheduler._collect_runner_diagnostics("h-f8-reason", ReasonRunner()))
    assert (errors, observed, confirmed, contradictory) == (
        [], "exited", True, False)
    assert values == {"exit_code": 1}
    assert reasons == {
        "last_output_at": "log_unavailable",
        "log_bytes": "log_unavailable",
    }


@pytest.mark.integration
def test_ac_f8_integration_reconcile_backfill_collect_without_status_drops_inspect_logs(
        env):
    """AC-F8 integration: scheduler.reconcile -> _backfill_terminal_diagnostics
    with terminal inspect supplying log_bytes/last_output_at and collect
    omitting `status` must never persist inspect-only log stats, and only
    persists log stats later supplied by collect itself without overwriting."""
    runner = _ModeRunner(env.runner)
    scheduler.ensure_worker_slots(env.conn, 2)
    for aid in ("a-f8-prov", "a-f8-partial"):
        make_account(env, aid, grants=[("p1", "worker", "fake")])
    make_task(env, "t-f8-prov", selector=exact("a-f8-prov"))
    make_task(env, "t-f8-partial", selector=exact("a-f8-partial"))

    launched = scheduler.dispatch_pass(
        env.conn, "p1", {"fake": runner}, now=env.clock.now())
    rows = {
        r["task_id"]: r for r in env.conn.execute(
            "SELECT * FROM attempts WHERE attempt_id IN (?, ?)",
            tuple(launched["launched"])).fetchall()
    }
    att_prov = rows["t-f8-prov"]["attempt_id"]
    att_partial = rows["t-f8-partial"]["attempt_id"]
    h_prov = rows["t-f8-prov"]["external_handle"]
    h_partial = rows["t-f8-partial"]["external_handle"]

    t0 = env.clock.now()
    # att_prov stops while running -> all diagnostics NULL with provisional evidence.
    runner.modes[h_prov] = {
        "inspect": {"status": "running", "exit_code": 91,
                    "last_output_at": t0 - 1, "log_bytes": 11},
        "collect": {"status": "running"},
    }
    # att_partial stops while inspect is terminal with logs, collect has no status/logs.
    runner.modes[h_partial] = {
        "inspect": {"status": "exited", "last_output_at": t0 - 2,
                    "log_bytes": 22},
        "collect": {"exit_code": 5},
    }

    env.clock.advance(5)
    t_stop = env.clock.now()
    scheduler.stop_attempt(env.conn, att_prov, now=t_stop, runner=runner)
    scheduler.stop_attempt(env.conn, att_partial, now=t_stop, runner=runner)

    r_prov_stop = attempt_row(env, att_prov)
    assert (r_prov_stop["exit_code"], r_prov_stop["last_output_at"],
            r_prov_stop["log_bytes"]) == (None, None, None)
    assert _end_event(env.conn, att_prov)["provisional_diagnostics"] == {
        "last_output_at": t0 - 1,
        "log_bytes": 11,
    }

    r_part_stop = attempt_row(env, att_partial)
    assert r_part_stop["exit_code"] == 5
    assert r_part_stop["last_output_at"] is None
    assert r_part_stop["log_bytes"] is None

    # Reconcile backfill phase 1 (the D-249 / M21-F8 regression):
    # inspect is terminal with log_bytes/last_output_at, collect has NO status
    # and NO log stats. att_prov backfills exit_code=7 only; neither attempt
    # persists inspect-only log_bytes or last_output_at.
    env.clock.advance(5)
    t_r1 = env.clock.now()
    runner.modes[h_prov] = {
        "inspect": {"status": "exited", "last_output_at": t_r1 - 1,
                    "log_bytes": 333},
        "collect": {"exit_code": 7},
    }
    runner.modes[h_partial] = {
        "inspect": {"status": "finished", "last_output_at": t_r1 - 1,
                    "log_bytes": 444},
        "collect": {"exit_code": 99},
    }
    rep1 = scheduler.reconcile(env.conn, {"fake": runner}, now=t_r1)
    assert rep1["backfilled"] == [att_prov]

    r_prov_r1 = attempt_row(env, att_prov)
    assert r_prov_r1["exit_code"] == 7
    assert r_prov_r1["exit_signal"] is None
    assert r_prov_r1["last_output_at"] is None
    assert r_prov_r1["log_bytes"] is None

    prov_events = _diag_events(env.conn, att_prov)
    assert prov_events[-1][0] == "attempt.diagnostics_backfilled"
    assert prov_events[-1][1]["filled"] == {"exit_code": 7}
    assert prov_events[-1][1]["diagnostics"] == {
        "exit_code": 7,
        "exit_signal": None,
        "last_output_at": None,
        "log_bytes": None,
    }
    assert prov_events[-1][1]["null_reasons"]["last_output_at"] == (
        "runner did not provide terminal diagnostics")
    assert prov_events[-1][1]["null_reasons"]["log_bytes"] == (
        "runner did not provide terminal diagnostics")

    r_part_r1 = attempt_row(env, att_partial)
    assert r_part_r1["exit_code"] == 5
    assert r_part_r1["last_output_at"] is None
    assert r_part_r1["log_bytes"] is None
    assert [k for k, _ in _diag_events(env.conn, att_partial)] == [
        "attempt.ended"]

    # Reconcile phase 2: inspect changes terminal status & log stats, collect
    # still lacks status and log stats -> nothing backfilled, logs stay NULL.
    env.clock.advance(5)
    t_r2 = env.clock.now()
    runner.modes[h_prov] = {
        "inspect": {"status": "cancelled", "last_output_at": t_r2 - 1,
                    "log_bytes": 555},
        "collect": {"exit_code": 88},
    }
    rep2 = scheduler.reconcile(env.conn, {"fake": runner}, now=t_r2)
    assert rep2["backfilled"] == []
    assert attempt_row(env, att_prov)["last_output_at"] is None
    assert attempt_row(env, att_prov)["log_bytes"] is None
    assert attempt_row(env, att_prov)["exit_code"] == 7

    # Reconcile phase 3: collect (STILL without status) supplies its own log
    # stats distinct from inspect's decoy values. Only collect-supplied fields
    # backfill, and already-persisted exit_code is never overwritten.
    env.clock.advance(5)
    t_r3 = env.clock.now()
    runner.modes[h_prov] = {
        "inspect": {"status": "exited", "last_output_at": 9999.0,
                    "log_bytes": 9999},
        "collect": {"exit_code": 77, "last_output_at": t_r3 - 2,
                    "log_bytes": 512},
    }
    runner.modes[h_partial] = {
        "inspect": {"status": "finished", "last_output_at": 8888.0,
                    "log_bytes": 8888},
        "collect": {"log_bytes": 640},
    }
    rep3 = scheduler.reconcile(env.conn, {"fake": runner}, now=t_r3)
    assert set(rep3["backfilled"]) == {att_prov, att_partial}

    r_prov_r3 = attempt_row(env, att_prov)
    assert (r_prov_r3["exit_code"], r_prov_r3["last_output_at"],
            r_prov_r3["log_bytes"]) == (7, t_r3 - 2, 512)
    assert _diag_events(env.conn, att_prov)[-1][1]["filled"] == {
        "last_output_at": t_r3 - 2,
        "log_bytes": 512,
    }

    r_part_r3 = attempt_row(env, att_partial)
    assert (r_part_r3["exit_code"], r_part_r3["last_output_at"],
            r_part_r3["log_bytes"]) == (5, None, 640)
    assert _diag_events(env.conn, att_partial)[-1][1]["filled"] == {
        "log_bytes": 640,
    }

    # Reconcile phase 4: subsequent mutations never overwrite filled values.
    runner.modes[h_prov] = {
        "inspect": {"status": "exited", "exit_code": 66,
                    "last_output_at": 7777.0, "log_bytes": 7777},
        "collect": {"status": "exited", "exit_code": 66,
                    "last_output_at": 7777.0, "log_bytes": 7777},
    }
    runner.modes[h_partial] = {
        "inspect": {"status": "exited", "exit_code": 66,
                    "last_output_at": 7777.0, "log_bytes": 7777},
        "collect": {"exit_code": 66, "log_bytes": 7777},
    }
    rep4 = scheduler.reconcile(env.conn, {"fake": runner}, now=t_r3 + 5)
    assert rep4["backfilled"] == []
    assert (attempt_row(env, att_prov)["exit_code"],
            attempt_row(env, att_prov)["last_output_at"],
            attempt_row(env, att_prov)["log_bytes"]) == (7, t_r3 - 2, 512)
    assert (attempt_row(env, att_partial)["exit_code"],
            attempt_row(env, att_partial)["last_output_at"],
            attempt_row(env, att_partial)["log_bytes"]) == (5, None, 640)


@pytest.mark.integration
def test_ac_f8_integration_cli_reconcile_backfill_collect_without_status(env):
    """AC-F8 integration: end-to-end CLI `reconcile` and `attempt show` using
    FakeRunner (whose collect omits `status`) verify inspect-only log stats are
    never persisted by backfill while collect-supplied stats are."""
    cli_runner = FakeRunner(f"{env.data_dir}/fake-runner.json")
    make_account(env, "a-f8-cli", grants=[("p1", "worker", "fake")])
    make_task(env, "t-f8-cli", selector=exact("a-f8-cli"))
    launched = scheduler.dispatch_pass(
        env.conn, "p1", {"fake": cli_runner}, now=env.clock.now())
    att_id = launched["launched"][0]
    handle = attempt_row(env, att_id)["external_handle"]

    t0 = env.clock.now()
    state = cli_runner._load()
    state["handles"][handle].update(
        status="running", last_output_at=t0 - 1, log_bytes=19)
    cli_runner._save(state)

    stop_res = _run_fake_cli(
        "--data-dir", env.data_dir, "attempt", "stop", "--id", att_id)
    assert stop_res.returncode == 0, stop_res.stderr
    assert attempt_row(env, att_id)["state"] == "stopped"
    assert attempt_row(env, att_id)["exit_code"] is None
    assert attempt_row(env, att_id)["last_output_at"] is None
    assert attempt_row(env, att_id)["log_bytes"] is None

    # Terminal inspect has log_bytes/last_output_at; collect has no status
    # and only exit_code=7 (no log stats).
    t1 = t0 + 10
    state = cli_runner._load()
    state["handles"][handle].update(
        status="finished", last_output_at=t1, log_bytes=333,
        collect_evidence={"exit_code": 7})
    cli_runner._save(state)

    rec1 = _run_fake_cli("--data-dir", env.data_dir, "reconcile")
    assert rec1.returncode == 0, rec1.stderr
    assert json.loads(rec1.stdout)["backfilled"] == [att_id]

    show1 = _run_fake_cli("--data-dir", env.data_dir, "attempt", "show", att_id)
    assert show1.returncode == 0, show1.stderr
    shown1 = json.loads(show1.stdout)
    assert shown1["exit_code"] == 7
    assert shown1["last_output_at"] is None
    assert shown1["log_bytes"] is None

    # Later collect (still without status) provides distinct log stats.
    t2 = t1 + 5
    state = cli_runner._load()
    state["handles"][handle].update(
        status="finished", last_output_at=9999.0, log_bytes=9999,
        collect_evidence={"exit_code": 99, "last_output_at": t2,
                          "log_bytes": 512})
    cli_runner._save(state)

    rec2 = _run_fake_cli("--data-dir", env.data_dir, "reconcile")
    assert rec2.returncode == 0, rec2.stderr
    assert json.loads(rec2.stdout)["backfilled"] == [att_id]

    show2 = _run_fake_cli("--data-dir", env.data_dir, "attempt", "show", att_id)
    assert show2.returncode == 0, show2.stderr
    shown2 = json.loads(show2.stdout)
    assert shown2["exit_code"] == 7
    assert shown2["last_output_at"] == pytest.approx(t2)
    assert shown2["log_bytes"] == 512
