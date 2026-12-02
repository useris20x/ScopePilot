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


@pytest.mark.unit
def test_m21_f4_unit_unknown_gone_missing_exception_and_contradictory_are_provisional():
    """M21-F4 unit: runner-derived diagnostics are final only when inspect/collect
    explicitly confirm exited/cancelled/finished with no errors or contradiction;
    caller-supplied independent final diagnostics are always preserved."""

    class UnknownPartialRunner:
        def inspect(self, _h):
            return {"status": "unknown", "exit_code": 99,
                    "last_output_at": 111.0, "log_bytes": 42}

        def collect(self, _h):
            return {"outcome": "unknown", "status": "unknown"}

    class GonePartialRunner:
        def inspect(self, _h):
            return {"status": "gone", "last_output_at": 112.0, "log_bytes": 43}

        def collect(self, _h):
            return {"outcome": "unknown", "status": "gone"}

    class MissingStatusRunner:
        def inspect(self, _h):
            return {"exit_code": 4, "log_bytes": 15}

        def collect(self, _h):
            return {"last_output_at": 123.5}

    class CollectRaisesRunner:
        def inspect(self, _h):
            return {"status": "exited", "exit_code": 0,
                    "last_output_at": 115.0, "log_bytes": 55}

        def collect(self, _h):
            raise RuntimeError("collect crashed")

    class InspectRaisesRunner:
        def inspect(self, _h):
            raise OSError("inspect crashed")

        def collect(self, _h):
            return {"status": "exited", "exit_code": 0,
                    "last_output_at": 116.0, "log_bytes": 56}

    class ContradictoryRunner:
        def inspect(self, _h):
            return {"status": "exited", "exit_code": 0,
                    "last_output_at": 117.0, "log_bytes": 57}

        def collect(self, _h):
            return {"status": "running", "last_output_at": 118.0, "log_bytes": 58}

    att = {"external_handle": "h1", "backend": "fake"}
    for runner, expected_prov in (
        (UnknownPartialRunner(), {"last_output_at": 111.0, "log_bytes": 42}),
        (GonePartialRunner(), {"last_output_at": 112.0, "log_bytes": 43}),
        (MissingStatusRunner(), {"last_output_at": 123.5, "log_bytes": 15}),
        (CollectRaisesRunner(), {"last_output_at": 115.0, "log_bytes": 55}),
        (InspectRaisesRunner(), {"last_output_at": 116.0, "log_bytes": 56}),
        (ContradictoryRunner(), {"last_output_at": 118.0, "log_bytes": 58}),
    ):
        diag = scheduler._attempt_end_diagnostics(
            att, runner,
            unavailable_reason="runner did not provide terminal diagnostics")
        assert diag.get("exit_code") is None
        assert diag.get("exit_signal") is None
        assert diag["provisional_diagnostics"] == expected_prov

        # Caller-supplied independent final diagnostics stay final even when
        # the runner is unconfirmed or throws.
        caller = scheduler._attempt_end_diagnostics(
            att, runner,
            diagnostics={"exit_code": 7, "last_output_at": 200.0, "log_bytes": 77},
            unavailable_reason="runner did not provide terminal diagnostics")
        assert caller["exit_code"] == 7
        assert caller["last_output_at"] == 200.0
        assert caller["log_bytes"] == 77
        assert "provisional_diagnostics" not in caller

    # Confirmed terminal statuses (exited, cancelled, finished) stay final.
    for term_status in ("exited", "cancelled", "finished"):
        class ConfirmedRunner:
            def inspect(self, _h, st=term_status):
                return {"status": st}

            def collect(self, _h, st=term_status):
                return {"status": st, "exit_code": 0,
                        "last_output_at": 300.0, "log_bytes": 90}

        fin = scheduler._attempt_end_diagnostics(
            att, ConfirmedRunner(),
            unavailable_reason="runner did not provide terminal diagnostics")
        assert fin["exit_code"] == 0
        assert fin["last_output_at"] == 300.0
        assert fin["log_bytes"] == 90
        assert "provisional_diagnostics" not in fin


@pytest.mark.unit
def test_m21_f5_unit_running_inspect_stats_excluded_when_collect_exits_without_logs():
    """M21-F5 unit: when inspect observes running log stats and collect later
    reports a terminal status without replacement log stats, the running-state
    log stats are never finalized; confirmed terminal exit_code and collect-
    observed log stats are preserved."""
    att = {"external_handle": "h1", "backend": "fake"}

    for term_status in ("exited", "cancelled", "finished"):
        class RunningThenTerminalNoLogsRunner:
            def inspect(self, _h):
                return {"status": "running", "exit_code": 99,
                        "last_output_at": 1.0, "log_bytes": 3}

            def collect(self, _h, st=term_status):
                return {"status": st, "exit_code": 0}

        runner = RunningThenTerminalNoLogsRunner()
        (values, reasons, errors, observed_status,
         confirmed_terminal, contradictory) = \
            scheduler._collect_runner_diagnostics("h1", runner)
        assert confirmed_terminal is True
        assert contradictory is False
        assert errors == []
        assert observed_status == term_status
        assert values == {"exit_code": 0}
        assert reasons == {}

        diag = scheduler._attempt_end_diagnostics(
            att, runner,
            unavailable_reason="runner did not provide terminal diagnostics")
        assert diag["exit_code"] == 0
        assert diag.get("last_output_at") is None
        assert diag.get("log_bytes") is None
        assert "provisional_diagnostics" not in diag
        assert diag["unknown_reasons"]["last_output_at"] == (
            "runner did not provide terminal diagnostics")
        assert diag["unknown_reasons"]["log_bytes"] == (
            "runner did not provide terminal diagnostics")

    class PartialCollectLogRunner:
        def inspect(self, _h):
            return {"status": "running", "last_output_at": 1.0, "log_bytes": 3,
                    "unknown_reasons": {"log_bytes": "stale_running_reason"}}

        def collect(self, _h):
            return {"status": "exited", "exit_code": 5, "log_bytes": 42}

    values, reasons, _errs, _st, confirmed, _contra = \
        scheduler._collect_runner_diagnostics("h1", PartialCollectLogRunner())
    assert confirmed is True
    assert values == {"exit_code": 5, "log_bytes": 42}
    assert reasons == {}

    diag_partial = scheduler._attempt_end_diagnostics(
        att, PartialCollectLogRunner(),
        unavailable_reason="runner did not provide terminal diagnostics")
    assert diag_partial["exit_code"] == 5
    assert diag_partial["log_bytes"] == 42
    assert diag_partial.get("last_output_at") is None
    assert diag_partial["unknown_reasons"] == {
        "last_output_at": "runner did not provide terminal diagnostics",
    }

    class ExplicitUnavailableCollectRunner:
        def inspect(self, _h):
            return {"status": "running", "last_output_at": 1.0, "log_bytes": 3}

        def collect(self, _h):
            return {
                "status": "exited", "exit_code": 0,
                "last_output_at": None, "log_bytes": None,
                "unknown_reasons": {
                    "last_output_at": "log_unavailable",
                    "log_bytes": "log_unavailable",
                },
            }

    values, reasons, _errs, _st, confirmed, _contra = \
        scheduler._collect_runner_diagnostics(
            "h1", ExplicitUnavailableCollectRunner())
    assert confirmed is True
    assert values == {"exit_code": 0}
    assert reasons == {
        "last_output_at": "log_unavailable",
        "log_bytes": "log_unavailable",
    }


@pytest.mark.integration
def test_m21_f4_integration_backfill_skips_unconfirmed_fills_once_and_never_overwrites(
        env):
    """M21-F4 integration: unknown/missing/error runners at stop keep terminal
    columns NULL and are skipped by backfill until an explicit terminal status
    is confirmed; backfill fills NULLs once and never overwrites non-NULL values."""

    class MatrixRunner:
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
            if mode.get("inspect_error"):
                raise RuntimeError("inspect failed")
            return dict(mode["inspect"])

        def collect(self, handle):
            mode = self.modes.get(handle)
            if mode is None:
                return self._inner.collect(handle)
            if mode.get("collect_error"):
                raise RuntimeError("collect failed")
            return dict(mode["collect"])

    runner = MatrixRunner(env.runner)
    scheduler.ensure_worker_slots(env.conn, 4)
    for aid in ("a-unk", "a-miss", "a-err", "a-fin"):
        make_account(env, aid, grants=[("p1", "worker", "fake")])
    make_task(env, "t-unk", selector=exact("a-unk"))
    make_task(env, "t-miss", selector=exact("a-miss"))
    make_task(env, "t-err", selector=exact("a-err"))
    make_task(env, "t-fin", selector=exact("a-fin"))

    launched = scheduler.dispatch_pass(
        env.conn, "p1", {"fake": runner}, now=env.clock.now())
    rows = {
        r["task_id"]: r for r in env.conn.execute(
            "SELECT * FROM attempts WHERE attempt_id IN (?, ?, ?, ?)",
            tuple(launched["launched"])).fetchall()
    }
    t0 = env.clock.now()
    runner.modes[rows["t-unk"]["external_handle"]] = {
        "inspect": {"status": "unknown", "exit_code": 99,
                    "last_output_at": t0 - 1, "log_bytes": 25},
        "collect": {"outcome": "unknown", "status": "unknown"},
    }
    runner.modes[rows["t-miss"]["external_handle"]] = {
        "inspect": {"exit_code": 4, "log_bytes": 30},
        "collect": {"last_output_at": t0 - 2},
    }
    runner.modes[rows["t-err"]["external_handle"]] = {
        "inspect": {"status": "exited", "exit_code": 0,
                    "last_output_at": t0 - 3, "log_bytes": 40},
        "collect_error": True,
    }
    runner.modes[rows["t-fin"]["external_handle"]] = {
        "inspect": {"status": "finished", "exit_code": 5,
                    "last_output_at": t0 + 1, "log_bytes": 77},
        "collect": {"outcome": "permanent_failure", "status": "finished",
                    "last_output_at": t0 + 1, "log_bytes": 77},
    }

    env.clock.advance(5)
    t_stop = env.clock.now()
    for tid in ("t-unk", "t-miss", "t-err", "t-fin"):
        scheduler.stop_attempt(
            env.conn, rows[tid]["attempt_id"], now=t_stop, runner=runner)

    # Unconfirmed runners must keep NULL terminal columns and provisional event stats.
    for tid, exp_prov in (
        ("t-unk", {"last_output_at": t0 - 1, "log_bytes": 25}),
        ("t-miss", {"last_output_at": t0 - 2, "log_bytes": 30}),
        ("t-err", {"last_output_at": t0 - 3, "log_bytes": 40}),
    ):
        row = attempt_row(env, rows[tid]["attempt_id"])
        assert row["exit_code"] is None
        assert row["exit_signal"] is None
        assert row["last_output_at"] is None
        assert row["log_bytes"] is None
        ev = _end_event(env.conn, rows[tid]["attempt_id"])
        assert ev["provisional_diagnostics"] == exp_prov

    # Confirmed terminal runner recorded final columns immediately.
    fin_row = attempt_row(env, rows["t-fin"]["attempt_id"])
    assert fin_row["exit_code"] == 5
    assert fin_row["last_output_at"] == t0 + 1
    assert fin_row["log_bytes"] == 77

    # Reconcile while still unconfirmed (including contradictory status) skips all 3.
    env.clock.advance(5)
    runner.modes[rows["t-unk"]["external_handle"]]["inspect"]["log_bytes"] = 99
    runner.modes[rows["t-err"]["external_handle"]] = {
        "inspect": {"status": "exited", "exit_code": 0, "log_bytes": 88},
        "collect": {"status": "running", "log_bytes": 89},
    }
    rep_skip = scheduler.reconcile(env.conn, {"fake": runner}, now=env.clock.now())
    assert rep_skip["backfilled"] == []
    for tid in ("t-unk", "t-miss", "t-err"):
        row = attempt_row(env, rows[tid]["attempt_id"])
        assert row["log_bytes"] is None
        assert row["last_output_at"] is None
        assert row["exit_code"] is None

    # Confirm explicit terminal statuses: backfill fills NULLs once; t-fin never overwritten.
    env.clock.advance(5)
    t_done = env.clock.now()
    runner.modes[rows["t-unk"]["external_handle"]] = {
        "inspect": {"status": "exited"},
        "collect": {"status": "exited", "exit_code": 7,
                    "last_output_at": t_done - 1, "log_bytes": 120},
    }
    runner.modes[rows["t-miss"]["external_handle"]] = {
        "inspect": {"status": "cancelled"},
        "collect": {"status": "cancelled", "exit_code": -15,
                    "last_output_at": t_done - 2, "log_bytes": 64},
    }
    runner.modes[rows["t-err"]["external_handle"]] = {
        "inspect": {"status": "finished"},
        "collect": {"status": "finished", "exit_code": 0,
                    "last_output_at": t_done - 3, "log_bytes": 256},
    }
    runner.modes[rows["t-fin"]["external_handle"]] = {
        "inspect": {"status": "finished", "exit_code": 99,
                    "last_output_at": 9999.0, "log_bytes": 9999},
        "collect": {"status": "finished", "exit_code": 99,
                    "last_output_at": 9999.0, "log_bytes": 9999},
    }
    rep_fill = scheduler.reconcile(env.conn, {"fake": runner}, now=t_done)
    assert set(rep_fill["backfilled"]) == {
        rows["t-unk"]["attempt_id"],
        rows["t-miss"]["attempt_id"],
        rows["t-err"]["attempt_id"],
    }

    r_unk = attempt_row(env, rows["t-unk"]["attempt_id"])
    assert (r_unk["exit_code"], r_unk["last_output_at"], r_unk["log_bytes"]) == (
        7, t_done - 1, 120)
    r_miss = attempt_row(env, rows["t-miss"]["attempt_id"])
    assert (r_miss["exit_code"], r_miss["exit_signal"],
            r_miss["last_output_at"], r_miss["log_bytes"]) == (
        None, "SIGTERM", t_done - 2, 64)
    r_err = attempt_row(env, rows["t-err"]["attempt_id"])
    assert (r_err["exit_code"], r_err["last_output_at"], r_err["log_bytes"]) == (
        0, t_done - 3, 256)
    r_fin = attempt_row(env, rows["t-fin"]["attempt_id"])
    assert (r_fin["exit_code"], r_fin["last_output_at"], r_fin["log_bytes"]) == (
        5, t0 + 1, 77)

    # Mutate all runners and reconcile again -> zero overwrites, zero backfills.
    for tid in ("t-unk", "t-miss", "t-err"):
        runner.modes[rows[tid]["external_handle"]] = {
            "inspect": {"status": "exited", "exit_code": 44,
                        "last_output_at": 8888.0, "log_bytes": 8888},
            "collect": {"status": "exited", "exit_code": 44,
                        "last_output_at": 8888.0, "log_bytes": 8888},
        }
    rep_again = scheduler.reconcile(
        env.conn, {"fake": runner}, now=t_done + 5)
    assert rep_again["backfilled"] == []
    assert attempt_row(env, rows["t-unk"]["attempt_id"])["log_bytes"] == 120
    assert attempt_row(env, rows["t-miss"]["attempt_id"])["exit_signal"] == "SIGTERM"
    assert attempt_row(env, rows["t-err"]["attempt_id"])["exit_code"] == 0


@pytest.mark.integration
def test_m21_f5_integration_running_inspect_then_exited_collect_no_stats_and_backfill(
        env):
    """M21-F5 integration: inspect={running, log_bytes, last_output_at}
    followed by collect={exited, exit_code only} persists exit_code as final
    while leaving log_bytes/last_output_at NULL across stop and reconcile;
    confirmed collect log stats backfill once and are never overwritten."""

    class TransitionRunner:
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

    runner = TransitionRunner(env.runner)
    scheduler.ensure_worker_slots(env.conn, 2)
    for aid in ("a-f5-stop", "a-f5-prov"):
        make_account(env, aid, grants=[("p1", "worker", "fake")])
    make_task(env, "t-f5-stop", selector=exact("a-f5-stop"))
    make_task(env, "t-f5-prov", selector=exact("a-f5-prov"))

    launched = scheduler.dispatch_pass(
        env.conn, "p1", {"fake": runner}, now=env.clock.now())
    rows = {
        r["task_id"]: r for r in env.conn.execute(
            "SELECT * FROM attempts WHERE attempt_id IN (?, ?)",
            tuple(launched["launched"])).fetchall()
    }
    att_stop = rows["t-f5-stop"]["attempt_id"]
    att_prov = rows["t-f5-prov"]["attempt_id"]
    h_stop = rows["t-f5-stop"]["external_handle"]
    h_prov = rows["t-f5-prov"]["external_handle"]

    t0 = env.clock.now()
    runner.modes[h_stop] = {
        "inspect": {"status": "running", "exit_code": 99,
                    "last_output_at": t0 - 1, "log_bytes": 3},
        "collect": {"status": "exited", "exit_code": 0},
    }
    runner.modes[h_prov] = {
        "inspect": {"status": "running", "exit_code": 88,
                    "last_output_at": t0 - 2, "log_bytes": 7},
        "collect": {"status": "running"},
    }

    env.clock.advance(5)
    t_stop = env.clock.now()
    scheduler.stop_attempt(env.conn, att_stop, now=t_stop, runner=runner)
    scheduler.stop_attempt(env.conn, att_prov, now=t_stop, runner=runner)

    # t-f5-stop finalized exit_code=0 from collect, but dropped inspect's
    # running-state log stats.
    r_stop = attempt_row(env, att_stop)
    assert r_stop["exit_code"] == 0
    assert r_stop["exit_signal"] is None
    assert r_stop["last_output_at"] is None
    assert r_stop["log_bytes"] is None
    ev_stop = _end_event(env.conn, att_stop)
    assert ev_stop["diagnostics"]["exit_code"] == 0
    assert ev_stop["diagnostics"]["last_output_at"] is None
    assert ev_stop["diagnostics"]["log_bytes"] is None
    assert ev_stop["null_reasons"]["last_output_at"] == (
        "runner did not provide terminal diagnostics")
    assert ev_stop["null_reasons"]["log_bytes"] == (
        "runner did not provide terminal diagnostics")

    # t-f5-prov stopped while running kept everything NULL and provisional.
    r_prov = attempt_row(env, att_prov)
    assert r_prov["exit_code"] is None
    assert r_prov["last_output_at"] is None
    assert r_prov["log_bytes"] is None
    assert _end_event(env.conn, att_prov)["provisional_diagnostics"] == {
        "last_output_at": t0 - 2,
        "log_bytes": 7,
    }

    # Reconcile when t-f5-prov transitions to inspect={running, logs} +
    # collect={exited, exit_code only}: only exit_code backfills; log stats
    # stay NULL on both attempts.
    env.clock.advance(5)
    t_r1 = env.clock.now()
    runner.modes[h_prov] = {
        "inspect": {"status": "running", "last_output_at": t0 - 2,
                    "log_bytes": 7},
        "collect": {"status": "exited", "exit_code": 4},
    }
    rep1 = scheduler.reconcile(env.conn, {"fake": runner}, now=t_r1)
    assert rep1["backfilled"] == [att_prov]

    r_prov_r1 = attempt_row(env, att_prov)
    assert r_prov_r1["exit_code"] == 4
    assert r_prov_r1["last_output_at"] is None
    assert r_prov_r1["log_bytes"] is None
    r_stop_r1 = attempt_row(env, att_stop)
    assert r_stop_r1["exit_code"] == 0
    assert r_stop_r1["last_output_at"] is None
    assert r_stop_r1["log_bytes"] is None

    # Repeat reconcile with no new collect log stats -> no backfill.
    rep2 = scheduler.reconcile(env.conn, {"fake": runner}, now=t_r1 + 1)
    assert rep2["backfilled"] == []

    # When terminal collect supplies log stats, backfill fills NULLs once
    # and never overwrites already-confirmed exit_code.
    env.clock.advance(5)
    t_r2 = env.clock.now()
    runner.modes[h_stop] = {
        "inspect": {"status": "running", "last_output_at": t0 - 1,
                    "log_bytes": 3},
        "collect": {"status": "exited", "exit_code": 88,
                    "last_output_at": t_r2 - 1, "log_bytes": 150},
    }
    runner.modes[h_prov] = {
        "inspect": {"status": "exited"},
        "collect": {"status": "exited", "exit_code": 99,
                    "last_output_at": t_r2 - 2, "log_bytes": 200},
    }
    rep3 = scheduler.reconcile(env.conn, {"fake": runner}, now=t_r2)
    assert set(rep3["backfilled"]) == {att_stop, att_prov}

    r_stop_r2 = attempt_row(env, att_stop)
    assert (r_stop_r2["exit_code"], r_stop_r2["last_output_at"],
            r_stop_r2["log_bytes"]) == (0, t_r2 - 1, 150)
    r_prov_r2 = attempt_row(env, att_prov)
    assert (r_prov_r2["exit_code"], r_prov_r2["last_output_at"],
            r_prov_r2["log_bytes"]) == (4, t_r2 - 2, 200)

    # Subsequent mutations in collect never overwrite final values.
    for h in (h_stop, h_prov):
        runner.modes[h] = {
            "inspect": {"status": "exited", "exit_code": 77,
                        "last_output_at": 9999.0, "log_bytes": 9999},
            "collect": {"status": "exited", "exit_code": 77,
                        "last_output_at": 9999.0, "log_bytes": 9999},
        }
    rep4 = scheduler.reconcile(env.conn, {"fake": runner}, now=t_r2 + 5)
    assert rep4["backfilled"] == []
    assert (attempt_row(env, att_stop)["exit_code"],
            attempt_row(env, att_stop)["last_output_at"],
            attempt_row(env, att_stop)["log_bytes"]) == (0, t_r2 - 1, 150)
    assert (attempt_row(env, att_prov)["exit_code"],
            attempt_row(env, att_prov)["last_output_at"],
            attempt_row(env, att_prov)["log_bytes"]) == (4, t_r2 - 2, 200)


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
    original_collect = env.runner.collect

    def collect_with_terminal_logs(handle):
        result = original_collect(handle)
        observation = env.runner.inspect(handle)
        if observation.get("status") == "finished":
            result.update({k: observation[k] for k in ("last_output_at", "log_bytes")
                           if k in observation})
        return result

    env.runner.collect = collect_with_terminal_logs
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


@pytest.mark.unit
def test_m21_f6_unit_terminal_inspect_stats_excluded_when_collect_lacks_logs():
    """M21-F6: even when inspect itself is terminal, a terminal collect can
    finalize only log statistics supplied by that collect operation."""
    att = {"external_handle": "h1", "backend": "fake"}

    class TerminalInspectNoCollectLogs:
        def inspect(self, _h):
            return {"status": "exited", "last_output_at": 1.0, "log_bytes": 3}

        def collect(self, _h):
            return {"status": "exited", "exit_code": 0}

    runner = TerminalInspectNoCollectLogs()
    (values, reasons, errors, observed, confirmed, contradictory) = \
        scheduler._collect_runner_diagnostics("h1", runner)
    assert (confirmed, contradictory, errors, observed) == (True, False, [], "exited")
    assert values == {"exit_code": 0}
    assert reasons == {}
    diag = scheduler._attempt_end_diagnostics(
        att, runner, unavailable_reason="runner did not provide terminal diagnostics")
    assert diag["exit_code"] == 0
    assert diag.get("last_output_at") is None
    assert diag.get("log_bytes") is None
    assert "provisional_diagnostics" not in diag

    class TerminalInspectCollectLogs:
        def inspect(self, _h):
            return {"status": "exited", "last_output_at": 1.0, "log_bytes": 3}

        def collect(self, _h):
            return {"status": "exited", "exit_code": 0,
                    "last_output_at": 2.0, "log_bytes": 9}

    values, *_ = scheduler._collect_runner_diagnostics(
        "h1", TerminalInspectCollectLogs())
    assert values == {"exit_code": 0, "last_output_at": 2.0, "log_bytes": 9}


@pytest.mark.integration
def test_m21_f6_integration_terminal_inspect_stats_stay_null_through_stop(env):
    """M21-F6 integration: the critic probe shape persists only collect-owned
    log statistics as terminal diagnostics through real scheduler stop."""
    class TransitionRunner:
        def __init__(self, inner):
            self._inner = inner
            self.mode = None
        def __getattr__(self, name):
            return getattr(self._inner, name)
        def inspect(self, handle):
            return dict(self.mode["inspect"]) if self.mode else self._inner.inspect(handle)
        def collect(self, handle):
            return dict(self.mode["collect"]) if self.mode else self._inner.collect(handle)

    runner = TransitionRunner(env.runner)
    make_account(env, "a-f6", grants=[("p1", "worker", "fake")])
    make_task(env, "t-f6", selector=exact("a-f6"))
    out = scheduler.dispatch_pass(env.conn, "p1", {"fake": runner}, now=env.clock.now())
    att = attempt_row(env, out["launched"][0])
    runner.mode = {
        "inspect": {"status": "exited", "last_output_at": 1.0, "log_bytes": 3},
        "collect": {"status": "exited", "exit_code": 0},
    }
    env.clock.advance(5)
    scheduler.stop_attempt(env.conn, att["attempt_id"], now=env.clock.now(), runner=runner)
    row = attempt_row(env, att["attempt_id"])
    assert row["exit_code"] == 0
    assert row["last_output_at"] is None
    assert row["log_bytes"] is None
    ev = _end_event(env.conn, att["attempt_id"])
    assert ev["diagnostics"]["last_output_at"] is None
    assert ev["diagnostics"]["log_bytes"] is None


@pytest.mark.unit
def test_m21_f7_unit_terminal_inspect_collect_without_status():
    class Runner:
        def inspect(self, handle):
            return {"status": "exited", "log_bytes": 3, "last_output_at": 1}

        def collect(self, handle):
            return {"exit_code": 0}

    values, reasons, errors, observed, confirmed, contradictory = (
        scheduler._collect_runner_diagnostics("h", Runner()))
    assert (values, reasons, errors, observed, confirmed, contradictory) == (
        {"exit_code": 0}, {}, [], "exited", True, False)


@pytest.mark.integration
def test_m21_f7_integration_collect_without_status_does_not_finalize_inspect_logs(env):
    class Runner:
        def __init__(self, inner):
            self.inner = inner
            self.terminal = False

        def __getattr__(self, name):
            return getattr(self.inner, name)

        def inspect(self, handle):
            if self.terminal:
                return {"status": "exited", "log_bytes": 3, "last_output_at": 1}
            return self.inner.inspect(handle)

        def collect(self, handle):
            if self.terminal:
                return {"exit_code": 0}
            return self.inner.collect(handle)

    runner = Runner(env.runner)
    make_account(env, "a-f7", grants=[("p1", "worker", "fake")])
    make_task(env, "t-f7", selector=exact("a-f7"))
    out = scheduler.dispatch_pass(env.conn, "p1", {"fake": runner}, now=env.clock.now())
    att = attempt_row(env, out["launched"][0])
    runner.terminal = True
    env.clock.advance(5)
    scheduler.stop_attempt(env.conn, att["attempt_id"], now=env.clock.now(), runner=runner)
    row = attempt_row(env, att["attempt_id"])
    assert row["exit_code"] == 0
    assert row["last_output_at"] is None
    assert row["log_bytes"] is None
    diagnostics = _end_event(env.conn, att["attempt_id"])["diagnostics"]
    assert diagnostics["last_output_at"] is None
    assert diagnostics["log_bytes"] is None
