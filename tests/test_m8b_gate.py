"""M8B-GATE: AC-L1 ``scopepilot shadow follow`` and tier-A AC-G1
``scopepilot cutover`` / ``--revert``.

AC-L1: ``shadow follow P --ledger L [--once] [--interval S]`` runs one
import + shadow tick per cycle — the ledger is data only (bytes and
mtime never touched) — refuses a project not in shadow mode, and stops
cleanly on --once, max_cycles or SIGTERM/SIGINT.

AC-G1 (tier A): ``cutover P --approval TEXT`` flips shadow->live in
ONE db.tx() only when the latest shadow-compare report exists, is
newer than the last teamrun.import (sha bound AND strictly newer by
both the report's own created_at compare clock and its file mtime),
and carries zero cap/spend violations and zero 'unmapped' mismatches —
with the declared violation counts agreeing with what the gates
derive from the rows (D-168).
Every refusal names its gate in a cutover.refused event while the
project row stays untouched; the approval text is stored as DATA on
cutover.approved. ``--revert`` returns live->shadow unconditionally.
Neither command ever writes the source ledger, and nothing here is a
real deployment cutover.

Ledgers are synthetic fixtures; nothing below is stubbed at the
sqlite/FakeRunner/FakeClock boundary in the integration tests.
"""

import hashlib
import json
import os
import signal
import time

import pytest

from scopepilot import accounts, autopilot, cli, cutover, shadow_compare
from scopepilot import teamrun_import
from scopepilot.errors import Conflict, NotFound
from scopepilot.policy import load_policy, project_mode
from helpers import make_account, make_project
from test_m8a_compare import _ledger, _task

POLICY = """
spend_limit_usd = 0

[roles]
worker = { mode = "pool", name = "workers" }
critic = { mode = "pool", name = "critics" }

[tiers]
A = "critics"
B = "critics"
C = "none"

[models]
"backend-default" = { paid = false }
"""

CAPPED = POLICY + """
[projects.p1]
caps = { workers = 1 }
"""


def _load(env, text=POLICY):
    p = env.tmp_path / "policy.toml"
    p.write_text(text)
    return load_policy(p)


def _set_mode(env, pid, mode="shadow", **extra):
    env.conn.execute(
        "UPDATE projects SET policy=? WHERE project_id=?",
        (json.dumps({"mode": mode, **extra}), pid))


def _mode(env, pid):
    row = env.conn.execute(
        "SELECT policy FROM projects WHERE project_id=?",
        (pid,)).fetchone()
    return project_mode(row["policy"]) if row else None


def _report_path(env, pid="p1"):
    return os.path.join(env.data_dir, "shadow-compare", pid + ".json")


def _events(env, kind, pid="p1"):
    rows = env.conn.execute(
        "SELECT payload FROM events WHERE kind=? AND project_id=?"
        " ORDER BY event_id", (kind, pid)).fetchall()
    return [json.loads(r["payload"]) for r in rows]


def _write_report(env, pid="p1", *, ledger=None, sha=None, tasks=(),
                  doc=None, mtime=None, created_at=None):
    """Write a shadow-compare document at the canonical path — the
    gate's input fixture, without running a compare.

    ``tasks`` rows are full report rows ({task_id, matched, mismatches,
    shadow}); the totals block, the mismatches section and the
    declared cap_spend_violations/unmapped counts are derived the way
    a real compare emits them — through the gates' own counting
    functions, so fixture and gate can never disagree on what was
    counted. ``created_at`` is the compare clock stamped on the
    document (real wall time by default); ``doc`` writes a verbatim
    document instead — the way to feed the gate deliberately
    malformed evidence."""
    path = _report_path(env, pid)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if doc is None:
        if sha is None and ledger is not None:
            sha = hashlib.sha256(open(ledger, "rb").read()).hexdigest()
        rows = list(tasks)
        bad = [r for r in rows if not r["matched"]]
        doc = {"report": "shadow-compare", "project_id": pid,
               "created_at": float(
                   time.time() if created_at is None else created_at),
               "ledger_sha256": sha,
               "totals": {"tasks": len(rows),
                          "matched": len(rows) - len(bad),
                          "mismatched": len(bad)},
               "mismatches": [{"task_id": r["task_id"],
                               "codes": list(r["mismatches"])}
                              for r in bad],
               "tasks": rows}
        doc["totals"]["cap_spend_violations"] = len(
            cutover._cap_spend_violations(doc))
        doc["totals"]["unmapped"] = len(cutover._unmapped(doc))
    with open(path, "w", encoding="utf-8") as f:
        json.dump(doc, f)
    if mtime is not None:
        os.utime(path, (mtime, mtime))
    return path


def _row(tid, *, shadow=None, matched=True, codes=()):
    """A complete report task row: the shape _validate_report demands
    and _build_report emits."""
    return {"task_id": tid, "matched": matched,
            "mismatches": list(codes), "shadow": shadow}


def _enroll_mapped(env, account_id="acctA", agent="devin", capacity=1):
    """Enroll + verify + grant + pool an account carrying the
    D-148/F4 teamrun_agent mapping the compare resolves."""
    accounts.enroll(env.conn, account_id=account_id, provider="p",
                    harness="h", alias=account_id, owner="o",
                    teamrun_agent=agent, capacity=capacity,
                    now=env.clock.now())
    accounts.verify(env.conn, account_id, assurance="provider-verified",
                    verification_type="canary", now=env.clock.now())
    accounts.grant(env.conn, account_id, "p1", "worker", "fake")
    accounts.add_to_pool(env.conn, "workers", account_id)


def _ledger_stat(path):
    return open(path, "rb").read(), os.stat(path).st_mtime_ns


# --------------------------------------------------------------- AC-L1


@pytest.mark.unit
def test_ac_l1_unit_follow_refuses_non_shadow(env):
    """AC-L1: 'shadow follow' observes only — a live or default-mode
    project is refused before any import or tick runs, and a missing
    project is a plain NotFound. Nothing is recorded either way."""
    make_project(env, "p1")                      # live by default
    ledger = _ledger(env.tmp_path, {"t": _task()})
    with pytest.raises(Conflict):
        cutover.follow(env.conn, "p1", ledger, {"fake": env.runner},
                       clock=env.clock, once=True)
    _set_mode(env, "p1", "live")
    with pytest.raises(Conflict):
        cutover.follow(env.conn, "p1", ledger, {"fake": env.runner},
                       clock=env.clock, once=True)
    with pytest.raises(NotFound):
        cutover.follow(env.conn, "ghost", ledger,
                       {"fake": env.runner}, clock=env.clock,
                       once=True)
    assert _events(env, "teamrun.import") == []
    assert _events(env, "shadow.decision") == []


@pytest.mark.unit
def test_ac_l1_unit_interval_must_be_nonnegative(env):
    """AC-L1: a negative --interval is refused before the loop."""
    make_project(env, "p1")
    _set_mode(env, "p1")
    ledger = _ledger(env.tmp_path, {})
    with pytest.raises(Conflict):
        cutover.follow(env.conn, "p1", ledger, {"fake": env.runner},
                       clock=env.clock, interval_s=-0.1)


@pytest.mark.unit
def test_ac_l1_unit_once_cycle_shape_and_ledger_untouched(env):
    """AC-L1 unit: --once yields exactly one cycle carrying the import
    summary (sha + imported/revised/unchanged) and the shadow round's
    decision payloads; the ledger file is byte- and mtime-identical."""
    make_project(env, "p1")
    _set_mode(env, "p1")
    ledger = _ledger(env.tmp_path, {"tw-1": _task(status="pending")})
    before, before_mtime = _ledger_stat(ledger)

    cycles = cutover.follow(env.conn, "p1", ledger,
                            {"fake": env.runner}, clock=env.clock,
                            once=True, policy=_load(env))

    assert len(cycles) == 1
    cyc = cycles[0]
    assert cyc["project_id"] == "p1"
    assert cyc["ledger_sha256"] == hashlib.sha256(before).hexdigest()
    assert cyc["imported"] == ["tw-1"]
    assert cyc["revised"] == [] and cyc["unchanged"] == []
    assert isinstance(cyc["shadow"], list)
    assert _ledger_stat(ledger) == (before, before_mtime)


@pytest.mark.unit
def test_ac_l1_unit_sigterm_exits_after_cycle_and_restores(env,
                                                           monkeypatch):
    """AC-L1: SIGTERM sets a stop flag — the in-flight cycle finishes,
    then the loop exits instead of dying mid-write — and the previous
    signal handlers are restored afterwards."""
    make_project(env, "p1")
    _set_mode(env, "p1")
    ledger = _ledger(env.tmp_path, {"t": _task(status="pending")})
    prior = signal.getsignal(signal.SIGTERM)
    calls = {"n": 0}
    real_import = teamrun_import.import_ledger

    def import_then_signal(conn, path, *, project_id, now=None):
        calls["n"] += 1
        if calls["n"] == 2:
            os.kill(os.getpid(), signal.SIGTERM)
        return real_import(conn, path, project_id=project_id, now=now)

    monkeypatch.setattr(teamrun_import, "import_ledger",
                        import_then_signal)
    cycles = cutover.follow(env.conn, "p1", ledger,
                            {"fake": env.runner}, clock=env.clock,
                            interval_s=0.5, policy=_load(env))
    assert len(cycles) == 2
    assert signal.getsignal(signal.SIGTERM) is prior


@pytest.mark.unit
def test_ac_l1_unit_cli_argparse_and_error_path(env, capsys):
    """AC-L1 CLI wiring: --ledger is required (argparse exits 2); an
    unknown project exits 2 on stderr with no report side effects."""
    with pytest.raises(SystemExit) as exc:
        cli.main(["--data-dir", env.data_dir, "shadow", "follow",
                  "p1"])
    assert exc.value.code == 2
    capsys.readouterr()
    ledger = _ledger(env.tmp_path, {})
    rc = cli.main(["--data-dir", env.data_dir, "shadow", "follow",
                   "ghost", "--ledger", ledger, "--once"])
    assert rc == 2
    assert "error:" in capsys.readouterr().err


@pytest.mark.integration
def test_ac_l1_follow_end_to_end_shadow_round(env):
    """AC-L1 integration (real sqlite + FakeRunner + FakeClock): one
    follow cycle imports the ledger and runs a real shadow tick — the
    imported pending task routes through policy to the enrolled
    account and the shadow.decision dispatch is the ONLY durable
    output; the ledger file is untouched."""
    make_project(env, "p1")
    make_account(env, "acctA", pools=("workers",),
                 grants=(("p1", "worker", "fake"),))
    ledger = _ledger(env.tmp_path, {"tw-1": _task(status="pending")})
    _set_mode(env, "p1")
    before, before_mtime = _ledger_stat(ledger)

    cycles = cutover.follow(env.conn, "p1", ledger,
                            {"fake": env.runner}, clock=env.clock,
                            interval_s=0, once=True, policy=_load(env))

    assert len(cycles) == 1
    dec = _events(env, "shadow.decision")
    assert len(dec) == 1
    assert dec[0]["task_id"] == "tw-1"
    assert dec[0]["outcome"] == "dispatch"
    assert dec[0]["account_id"] == "acctA"
    assert cycles[0]["shadow"][0]["account_id"] == "acctA"
    # shadow observes only — no real dispatch side effects
    assert env.conn.execute(
        "SELECT COUNT(*) FROM attempts").fetchone()[0] == 0
    assert env.conn.execute(
        "SELECT COUNT(*) FROM account_slots"
        " WHERE attempt_id IS NOT NULL").fetchone()[0] == 0
    assert env.conn.execute(
        "SELECT COUNT(*) FROM usage_records").fetchone()[0] == 0
    assert env.runner._load()["handles"] == {}
    assert _mode(env, "p1") == "shadow"
    assert _ledger_stat(ledger) == (before, before_mtime)


@pytest.mark.integration
def test_ac_l1_follow_second_cycle_reimport_idempotent(env):
    """AC-L1: each cycle re-imports then re-ticks — an unchanged
    ledger's second import revises nothing (all tasks 'unchanged', no
    extra task revision) while a manifest event still records that the
    import ran (it is what lets compare-fresh see a later same-bytes
    import), and shadow.decision evidence accrues per cycle."""
    make_project(env, "p1")
    make_account(env, "acctA", pools=("workers",),
                 grants=(("p1", "worker", "fake"),))
    ledger = _ledger(env.tmp_path, {"tw-1": _task(status="pending")})
    _set_mode(env, "p1")

    cycles = cutover.follow(env.conn, "p1", ledger,
                            {"fake": env.runner}, clock=env.clock,
                            interval_s=0, max_cycles=2,
                            policy=_load(env))

    assert len(cycles) == 2
    assert cycles[0]["imported"] == ["tw-1"]
    assert cycles[1]["imported"] == [] and cycles[1]["revised"] == []
    assert cycles[1]["unchanged"] == ["tw-1"]
    # one manifest event per cycle's import — the second binds the
    # same ledger sha but carries its own timestamp
    imports = _events(env, "teamrun.import")
    assert len(imports) == 2
    assert imports[0]["ledger_sha256"] == imports[1]["ledger_sha256"]
    assert len(_events(env, "shadow.decision")) == 2
    assert env.conn.execute(
        "SELECT COUNT(*) FROM tasks WHERE task_id='tw-1'"
    ).fetchone()[0] == 1


# --------------------------------------------------------------- AC-G1


@pytest.mark.unit
def test_ac_g1_unit_approval_required(env):
    """AC-G1: cutover demands non-empty approval evidence BEFORE any
    gate or write — a missing/blank approval is a plain Conflict with
    no event and no touch."""
    make_project(env, "p1")
    _set_mode(env, "p1")
    for bad in (None, "", "   "):
        with pytest.raises(Conflict):
            cutover.cutover(env.conn, "p1", approval=bad,
                            now=env.clock.now())
    assert _events(env, "cutover.approved") == []
    assert _events(env, "cutover.refused") == []
    assert _mode(env, "p1") == "shadow"


@pytest.mark.unit
def test_ac_g1_unit_mode_gate_and_refusal_event(env):
    """AC-G1 gate 'mode': only a shadow project may cut over — a live
    or default-mode project fails the named gate, records
    cutover.refused carrying it, and the project row is untouched; a
    missing project is a plain NotFound with no refusal recorded."""
    make_project(env, "p1")                      # live by default
    with pytest.raises(Conflict) as e:
        cutover.cutover(env.conn, "p1", approval="ok",
                        now=env.clock.now())
    assert e.value.gate == "mode"
    refusals = _events(env, "cutover.refused")
    assert len(refusals) == 1 and refusals[0]["gate"] == "mode"
    assert _mode(env, "p1") == "live"

    with pytest.raises(NotFound):
        cutover.cutover(env.conn, "ghost", approval="ok",
                        now=env.clock.now())
    assert len(_events(env, "cutover.refused")) == 1


@pytest.mark.unit
def test_ac_g1_unit_compare_report_gate(env):
    """AC-G1 gate 'compare-report': the canonical
    <data>/shadow-compare/<project>.json must exist and parse as this
    project's own report — missing, malformed, foreign-project and
    non-report documents all fail the named gate."""
    make_project(env, "p1")
    _set_mode(env, "p1")
    # missing file
    with pytest.raises(Conflict) as e:
        cutover.cutover(env.conn, "p1", approval="ok",
                        now=env.clock.now())
    assert e.value.gate == "compare-report"
    # malformed JSON
    path = _report_path(env)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write("{nope")
    with pytest.raises(Conflict) as e:
        cutover.cutover(env.conn, "p1", approval="ok",
                        now=env.clock.now())
    assert e.value.gate == "compare-report"
    # a report for a different project
    with open(path, "w") as f:
        json.dump({"report": "shadow-compare", "project_id": "other",
                   "tasks": [], "mismatches": []}, f)
    with pytest.raises(Conflict) as e:
        cutover.cutover(env.conn, "p1", approval="ok",
                        now=env.clock.now())
    assert e.value.gate == "compare-report"
    # not a shadow-compare document at all
    with open(path, "w") as f:
        json.dump({"tasks": []}, f)
    with pytest.raises(Conflict) as e:
        cutover.cutover(env.conn, "p1", approval="ok",
                        now=env.clock.now())
    assert e.value.gate == "compare-report"
    assert [p["gate"] for p in _events(env, "cutover.refused")] == \
        ["compare-report"] * 4
    assert _mode(env, "p1") == "shadow"


@pytest.mark.unit
def test_ac_g1_unit_compare_fresh_gate(env):
    """AC-G1 gate 'compare-fresh': the report must examine exactly the
    ledger the last import recorded (sha binding) AND be newer than
    that import event — no import, a different sha, or a report
    written before the last import all fail closed."""
    make_project(env, "p1")
    _set_mode(env, "p1")
    # (a) report exists but the project was never imported
    _write_report(env, sha="0" * 64)
    with pytest.raises(Conflict) as e:
        cutover.cutover(env.conn, "p1", approval="ok",
                        now=env.clock.now())
    assert e.value.gate == "compare-fresh"

    ledger = _ledger(env.tmp_path, {"tw": _task(status="pending")})
    teamrun_import.import_ledger(env.conn, ledger, project_id="p1",
                                 now=env.clock.now())
    # (b) sha mismatch — the report examined a different ledger state
    _write_report(env, sha="1" * 64)
    with pytest.raises(Conflict) as e:
        cutover.cutover(env.conn, "p1", approval="ok",
                        now=env.clock.now())
    assert e.value.gate == "compare-fresh"
    # (c) matching sha but the report predates the last import event
    _write_report(env, ledger=ledger, mtime=1.0)
    with pytest.raises(Conflict) as e:
        cutover.cutover(env.conn, "p1", approval="ok",
                        now=env.clock.now())
    assert e.value.gate == "compare-fresh"
    assert [p["gate"] for p in _events(env, "cutover.refused")] == \
        ["compare-fresh"] * 3
    assert _mode(env, "p1") == "shadow"


@pytest.mark.unit
def test_ac_g1_unit_missing_evidence_is_not_zero_violations(env):
    """AC-G1 regression: a document carrying only report/project_id/
    ledger_sha256 — no tasks, totals or mismatches — used to read as
    'zero violations' and cut over. Absent evidence proves nothing:
    it fails 'compare-report' and the project stays shadow."""
    make_project(env, "p1")
    _set_mode(env, "p1")
    ledger = _ledger(env.tmp_path, {"tw": _task(status="pending")})
    teamrun_import.import_ledger(env.conn, ledger, project_id="p1",
                                 now=env.clock.now())
    sha = hashlib.sha256(open(ledger, "rb").read()).hexdigest()
    _write_report(env, doc={"report": "shadow-compare",
                            "project_id": "p1",
                            "ledger_sha256": sha})
    with pytest.raises(Conflict) as e:
        cutover.cutover(env.conn, "p1", approval="ok",
                        now=env.clock.now())
    assert e.value.gate == "compare-report"
    refused = _events(env, "cutover.refused")
    assert len(refused) == 1 and refused[0]["gate"] == "compare-report"
    assert _events(env, "cutover.approved") == []
    assert _mode(env, "p1") == "shadow"


@pytest.mark.unit
def test_ac_g1_unit_report_shape_and_consistency(env):
    """AC-G1: every malformed or self-contradicting report shape the
    gate reads fails 'compare-report' — bad sha, missing/non-integer
    totals, non-list tasks or mismatches, incomplete task rows, a
    'matched' flag contradicting its codes, duplicate ids, a
    mismatches section disagreeing with the rows, or totals that do
    not add up. A complete consistent document passes."""
    make_project(env, "p1")
    _set_mode(env, "p1")
    ledger = _ledger(env.tmp_path, {"tw": _task(status="pending")})
    teamrun_import.import_ledger(env.conn, ledger, project_id="p1",
                                 now=env.clock.now())
    sha = hashlib.sha256(open(ledger, "rb").read()).hexdigest()
    good = {"report": "shadow-compare", "project_id": "p1",
            "created_at": env.clock.now() + 100.0,
            "ledger_sha256": sha,
            "totals": {"tasks": 1, "matched": 1, "mismatched": 0,
                       "cap_spend_violations": 0, "unmapped": 0},
            "mismatches": [],
            "tasks": [_row("tw", shadow=None)]}
    cases = [
        # sha that cannot bind an import manifest
        {**good, "ledger_sha256": "not-hex"},
        {**good, "ledger_sha256": None},
        # (created_at cases moved to 'compare-fresh' — F1: the compare
        # clock is 'newer than' evidence, not report shape)
        # totals absent / truncated / non-integer
        {k: v for k, v in good.items() if k != "totals"},
        {**good, "totals": {"tasks": 1, "matched": 1}},
        {**good, "totals": {"tasks": "1", "matched": 1,
                            "mismatched": 0,
                            "cap_spend_violations": 0, "unmapped": 0}},
        # declared violation counts absent / wrong type (D-168)
        {**good, "totals": {"tasks": 1, "matched": 1, "mismatched": 0}},
        {**good, "totals": {"tasks": 1, "matched": 1, "mismatched": 0,
                            "cap_spend_violations": "0",
                            "unmapped": 0}},
        {**good, "totals": {"tasks": 1, "matched": 1, "mismatched": 0,
                            "cap_spend_violations": 0,
                            "unmapped": False}},
        # declared counts disagreeing with the rows (D-168)
        {**good, "totals": {"tasks": 1, "matched": 1, "mismatched": 0,
                            "cap_spend_violations": 1, "unmapped": 0}},
        # tasks / mismatches sections absent or not lists
        {k: v for k, v in good.items() if k != "tasks"},
        {**good, "tasks": {"tw": {}}},
        {k: v for k, v in good.items() if k != "mismatches"},
        {**good, "mismatches": {"tw": ["unmapped"]}},
        # task rows missing the fields the gates read
        {**good, "tasks": [{"task_id": "tw", "mismatches": []}]},
        {**good, "tasks": [{"task_id": "tw", "matched": True}]},
        {**good, "tasks": [{"task_id": "tw", "matched": True,
                            "mismatches": "none"}]},
        {**good, "tasks": [{"task_id": "tw", "matched": "yes",
                            "mismatches": []}]},
        {**good, "tasks": [{"task_id": "tw", "matched": True,
                            "mismatches": [], "shadow": "wait"}]},
        {**good, "tasks": ["tw"]},
        {**good, "tasks": [{"matched": True, "mismatches": []}]},
        # 'matched' contradicting its own codes
        {**good, "tasks": [{"task_id": "tw", "matched": True,
                            "mismatches": ["unmapped"]}],
         "totals": {"tasks": 1, "matched": 0, "mismatched": 1,
                    "cap_spend_violations": 0, "unmapped": 0},
         "mismatches": [{"task_id": "tw", "codes": ["unmapped"]}]},
        # duplicate task ids
        {**good, "tasks": [_row("tw"), _row("tw")],
         "totals": {"tasks": 2, "matched": 2, "mismatched": 0,
                    "cap_spend_violations": 0, "unmapped": 0}},
        # a mismatch row with no unmatched task row behind it
        {**good, "mismatches": [{"task_id": "tw",
                                 "codes": ["unmapped"]}]},
        # an unmatched task row absent from the mismatches section
        {**good,
         "tasks": [_row("tw", matched=False, codes=["unmapped"])],
         "totals": {"tasks": 1, "matched": 0, "mismatched": 1,
                    "cap_spend_violations": 0, "unmapped": 0}},
        # mismatch codes disagreeing with the row's own codes
        {**good,
         "tasks": [_row("tw", matched=False, codes=["unmapped"])],
         "totals": {"tasks": 1, "matched": 0, "mismatched": 1,
                    "cap_spend_violations": 0, "unmapped": 0},
         "mismatches": [{"task_id": "tw",
                         "codes": ["agent-mismatch"]}]},
        # totals that do not add up against the rows
        {**good, "totals": {"tasks": 2, "matched": 1, "mismatched": 0,
                            "cap_spend_violations": 0, "unmapped": 0}},
        {**good, "totals": {"tasks": 1, "matched": 0, "mismatched": 0,
                            "cap_spend_violations": 0, "unmapped": 0}},
        # a mismatch row carrying no codes at all
        {**good,
         "tasks": [_row("tw", matched=False, codes=["unmapped"])],
         "totals": {"tasks": 1, "matched": 0, "mismatched": 1,
                    "cap_spend_violations": 0, "unmapped": 0},
         "mismatches": [{"task_id": "tw", "codes": []}]},
    ]
    for i, doc in enumerate(cases):
        _write_report(env, doc=doc)
        with pytest.raises(Conflict) as e:
            cutover.cutover(env.conn, "p1", approval="ok",
                            now=env.clock.now())
        assert e.value.gate == "compare-report", (i, doc)
        assert _mode(env, "p1") == "shadow"
    refused = _events(env, "cutover.refused")
    assert len(refused) == len(cases)
    assert {p["gate"] for p in refused} == {"compare-report"}

    # the complete consistent document passes every gate
    _write_report(env, doc=good)
    out = cutover.cutover(env.conn, "p1", approval="ok",
                          now=env.clock.now())
    assert out["mode"] == "live" and _mode(env, "p1") == "live"


@pytest.mark.unit
def test_ac_g1_unit_import_without_timestamp_fails_fresh(env):
    """AC-G1 'compare-fresh' regression: a last import whose event
    carries no usable timestamp cannot prove the report is newer —
    the sha match alone is not freshness, so the gate fails closed
    for both a missing (now=None -> '') and a corrupt created_at."""
    make_project(env, "p1")
    _set_mode(env, "p1")
    ledger = _ledger(env.tmp_path, {"tw": _task(status="pending")})
    teamrun_import.import_ledger(env.conn, ledger, project_id="p1",
                                 now=None)
    _write_report(env, ledger=ledger)
    with pytest.raises(Conflict) as e:
        cutover.cutover(env.conn, "p1", approval="ok",
                        now=env.clock.now())
    assert e.value.gate == "compare-fresh"

    env.conn.execute(
        "UPDATE events SET created_at='not-a-timestamp'"
        " WHERE event_id=(SELECT MAX(event_id) FROM events"
        " WHERE kind='teamrun.import' AND project_id='p1')")
    with pytest.raises(Conflict) as e:
        cutover.cutover(env.conn, "p1", approval="ok",
                        now=env.clock.now())
    assert e.value.gate == "compare-fresh"
    assert [p["gate"] for p in _events(env, "cutover.refused")] == \
        ["compare-fresh"] * 2
    assert _mode(env, "p1") == "shadow"


@pytest.mark.unit
def test_ac_g1_unit_failed_import_keeps_last_successful(env):
    """AC-G1 'compare-fresh' binds the most recent SUCCESSFUL import:
    a failed re-import rolls back inside its tx and writes no
    manifest, so the report on the last successful import's sha stays
    fresh and the cutover still passes."""
    make_project(env, "p1")
    _set_mode(env, "p1")
    ledger = _ledger(env.tmp_path, {"tw": _task(status="pending")})
    teamrun_import.import_ledger(env.conn, ledger, project_id="p1",
                                 now=env.clock.now())
    _write_report(env, ledger=ledger)
    # a malformed ledger aborts the whole import — no manifest event
    bad = env.tmp_path / "bad-ledger.json"
    bad.write_text("{nope")
    with pytest.raises(Conflict):
        teamrun_import.import_ledger(env.conn, str(bad),
                                     project_id="p1",
                                     now=env.clock.now() + 50)
    assert len(_events(env, "teamrun.import")) == 1
    out = cutover.cutover(env.conn, "p1", approval="ok",
                          now=env.clock.now())
    assert out["mode"] == "live" and _mode(env, "p1") == "live"


@pytest.mark.unit
def test_ac_g1_unit_cap_spend_gate(env):
    """AC-G1 gate 'cap-spend': any task whose latest shadow decision
    waited on a cap-* or spend reason blocks; transient capacity waits
    ('worker-slots-full', 'pool-empty') are not violations."""
    make_project(env, "p1")
    _set_mode(env, "p1")
    ledger = _ledger(env.tmp_path, {"tw": _task(status="pending")})
    teamrun_import.import_ledger(env.conn, ledger, project_id="p1",
                                 now=env.clock.now())

    def row(tid, wait):
        return _row(tid, shadow={"outcome": "wait", "wait_reason": wait})

    for reason in ("cap-workers", "cap-leads", "spend-refused",
                   "project-budget"):
        _write_report(env, ledger=ledger, tasks=[row("tw", reason)])
        with pytest.raises(Conflict) as e:
            cutover.cutover(env.conn, "p1", approval="ok",
                            now=env.clock.now())
        assert e.value.gate == "cap-spend", reason

    _write_report(env, ledger=ledger,
                  tasks=[row("tw", "worker-slots-full"),
                         row("tw2", "pool-empty")])
    out = cutover.cutover(env.conn, "p1", approval="ok",
                          now=env.clock.now())
    assert out["mode"] == "live"


@pytest.mark.unit
def test_ac_g1_unit_unmapped_gate(env):
    """AC-G1 gate 'unmapped': a mismatch row carrying the 'unmapped'
    code blocks — the D-148/F4 account->teamrun_agent mapping must be
    complete before live dispatch binds those agents; other mismatch
    codes do not block."""
    make_project(env, "p1")
    _set_mode(env, "p1")
    ledger = _ledger(env.tmp_path, {"tw": _task(status="pending")})
    teamrun_import.import_ledger(env.conn, ledger, project_id="p1",
                                 now=env.clock.now())

    _write_report(env, ledger=ledger,
                  tasks=[_row("tw", matched=False, codes=["unmapped"],
                              shadow={"outcome": "dispatch",
                                      "account_id": "acctX"})])
    with pytest.raises(Conflict) as e:
        cutover.cutover(env.conn, "p1", approval="ok",
                        now=env.clock.now())
    assert e.value.gate == "unmapped"

    _write_report(env, ledger=ledger,
                  tasks=[_row("tw", matched=False,
                              codes=["agent-mismatch", "model-mismatch"],
                              shadow={"outcome": "dispatch",
                                      "account_id": "acctX"})])
    out = cutover.cutover(env.conn, "p1", approval="ok",
                          now=env.clock.now())
    assert out["mode"] == "live"


@pytest.mark.unit
def test_ac_g1_unit_success_flips_only_mode_and_records_approval(env):
    """AC-G1: a passing cutover rewrites ONLY the stored policy's
    'mode' key inside the transaction — every other operator key
    survives — and records cutover.approved carrying the approval
    text as DATA plus the report it gated on."""
    make_project(env, "p1")
    _set_mode(env, "p1", attempt_seconds_limit=120)
    ledger = _ledger(env.tmp_path, {"tw": _task(status="pending")})
    teamrun_import.import_ledger(env.conn, ledger, project_id="p1",
                                 now=env.clock.now())
    path = _write_report(env, ledger=ledger)

    out = cutover.cutover(
        env.conn, "p1",
        approval="owner: milestone M8B accepted 2026-11-30",
        now=env.clock.now())

    assert out["mode"] == "live" and out["project_id"] == "p1"
    cfg = json.loads(env.conn.execute(
        "SELECT policy FROM projects WHERE project_id='p1'"
    ).fetchone()["policy"])
    assert cfg == {"mode": "live", "attempt_seconds_limit": 120}
    approved = _events(env, "cutover.approved")
    assert len(approved) == 1
    ev = approved[0]
    assert ev["approval"] == "owner: milestone M8B accepted 2026-11-30"
    assert ev["from"] == "shadow" and ev["to"] == "live"
    assert ev["report"]["path"] == path
    assert ev["report"]["ledger_sha256"] == \
        hashlib.sha256(open(ledger, "rb").read()).hexdigest()


@pytest.mark.unit
def test_ac_g1_unit_mode_flip_and_event_commit_atomically(
        env, monkeypatch):
    """AC-G1 (tier A): the policy CAS and the cutover.approved event
    live in ONE db.tx — a failure writing the event rolls the mode
    change back with it; the project never reads 'live' without its
    durable approval evidence."""
    make_project(env, "p1")
    _set_mode(env, "p1")
    ledger = _ledger(env.tmp_path, {"tw": _task(status="pending")})
    teamrun_import.import_ledger(env.conn, ledger, project_id="p1",
                                 now=env.clock.now())
    _write_report(env, ledger=ledger)

    def boom(*a, **kw):
        raise RuntimeError("injected event failure")

    monkeypatch.setattr(cutover, "record_event", boom)
    with pytest.raises(RuntimeError):
        cutover.cutover(env.conn, "p1", approval="ok",
                        now=env.clock.now())
    assert _mode(env, "p1") == "shadow"
    assert _events(env, "cutover.approved") == []


@pytest.mark.unit
def test_ac_g1_unit_revert_and_round_trip(env):
    """AC-G1 --revert: live->shadow needs no evidence — the safe
    direction — and records cutover.reverted with the approval text
    carried as data; a revert on a non-live project fails 'mode'."""
    make_project(env, "p1")
    _set_mode(env, "p1")                            # shadow
    with pytest.raises(Conflict) as e:
        cutover.revert(env.conn, "p1", now=env.clock.now())
    assert e.value.gate == "mode"

    _set_mode(env, "p1", "live")
    out = cutover.revert(env.conn, "p1", approval="rollback requested",
                         now=env.clock.now())
    assert out["mode"] == "shadow" and _mode(env, "p1") == "shadow"
    rev = _events(env, "cutover.reverted")
    assert len(rev) == 1
    assert rev[0]["from"] == "live" and rev[0]["to"] == "shadow"
    assert rev[0]["approval"] == "rollback requested"
    # and a reverted project may cut over again through the same gates
    with pytest.raises(Conflict) as e:
        cutover.cutover(env.conn, "p1", approval="ok",
                        now=env.clock.now())
    assert e.value.gate == "compare-report"


@pytest.mark.integration
def test_ac_g1_follow_compare_cutover_revert_lifecycle(env):
    """AC-G1 integration: a real follow (import + shadow round) plus a
    real compare report -> cutover flips shadow->live with the
    approval bound as event data -> revert returns to shadow. The
    source ledger is byte- and mtime-identical throughout."""
    make_project(env, "p1")
    _enroll_mapped(env)
    ledger = _ledger(env.tmp_path,
                     {"tw-1": _task(agent="devin", status="pending")})
    _set_mode(env, "p1")
    before, before_mtime = _ledger_stat(ledger)

    cutover.follow(env.conn, "p1", ledger, {"fake": env.runner},
                   clock=env.clock, interval_s=0, once=True,
                   policy=_load(env))
    result = shadow_compare.compare_project(env.conn, "p1", ledger)
    row = {r["task_id"]: r
           for r in result["report"]["tasks"]}["tw-1"]
    assert row["matched"] is True and row["mismatches"] == []

    out = cutover.cutover(env.conn, "p1",
                          approval="owner sign-off D-165",
                          now=env.clock.now())
    assert out["mode"] == "live" and _mode(env, "p1") == "live"
    ev = _events(env, "cutover.approved")[0]
    assert ev["approval"] == "owner sign-off D-165"
    assert ev["report"]["ledger_sha256"] == \
        result["report"]["ledger_sha256"]

    back = cutover.revert(env.conn, "p1", approval="drill over",
                          now=env.clock.now())
    assert back["mode"] == "shadow" and _mode(env, "p1") == "shadow"
    assert _events(env, "cutover.reverted")[0]["approval"] == \
        "drill over"
    assert _ledger_stat(ledger) == (before, before_mtime)


@pytest.mark.integration
def test_ac_g1_stale_report_fails_then_fresh_passes(env):
    """AC-G1 integration: a report on a superseded ledger state fails
    'compare-fresh' (the sha binds to the LAST import); re-running the
    compare refreshes it and the same cutover then succeeds."""
    make_project(env, "p1")
    _enroll_mapped(env)
    ledger = _ledger(env.tmp_path, {"tw-1": _task(status="pending")})
    _set_mode(env, "p1")
    teamrun_import.import_ledger(env.conn, ledger, project_id="p1",
                                 now=env.clock.now())
    shadow_compare.compare_project(env.conn, "p1", ledger)

    ledger2 = _ledger(env.tmp_path, {"tw-1": _task(status="pending"),
                                     "tw-2": _task(status="pending")})
    env.clock.advance(10)
    teamrun_import.import_ledger(env.conn, ledger2, project_id="p1",
                                 now=env.clock.now())
    with pytest.raises(Conflict) as e:
        cutover.cutover(env.conn, "p1", approval="ok",
                        now=env.clock.now())
    assert e.value.gate == "compare-fresh"
    assert _mode(env, "p1") == "shadow"

    shadow_compare.compare_project(env.conn, "p1", ledger2)
    out = cutover.cutover(env.conn, "p1", approval="ok",
                          now=env.clock.now())
    assert out["mode"] == "live" and _mode(env, "p1") == "live"


@pytest.mark.integration
def test_ac_g1_real_cap_wait_blocks_cutover(env):
    """AC-G1 integration: a REAL shadow round that hits the project's
    workers cap records 'cap-workers' — the compare carries it and the
    'cap-spend' gate blocks cutover; refusal is named and the project
    stays shadow."""
    make_project(env, "p1")
    _enroll_mapped(env, capacity=2)
    ledger = _ledger(env.tmp_path,
                     {"tw-1": _task(agent="devin", status="pending"),
                      "tw-2": _task(agent="devin", status="pending")})
    _set_mode(env, "p1")
    cutover.follow(env.conn, "p1", ledger, {"fake": env.runner},
                   clock=env.clock, interval_s=0, once=True,
                   policy=_load(env, CAPPED))
    waits = {e["task_id"]: e["wait_reason"]
             for e in _events(env, "shadow.decision")}
    assert waits == {"tw-1": None, "tw-2": "cap-workers"}

    shadow_compare.compare_project(env.conn, "p1", ledger)
    with pytest.raises(Conflict) as e:
        cutover.cutover(env.conn, "p1", approval="ok",
                        now=env.clock.now())
    assert e.value.gate == "cap-spend"
    refused = _events(env, "cutover.refused")
    assert len(refused) == 1 and refused[0]["gate"] == "cap-spend"
    assert _events(env, "cutover.approved") == []
    assert _mode(env, "p1") == "shadow"


@pytest.mark.integration
def test_ac_g1_real_unmapped_dispatch_blocks_cutover(env):
    """AC-G1 integration: a REAL shadow dispatch to an account with no
    enrolled teamrun_agent (D-148/F4) is the 'unmapped' mismatch and
    blocks cutover at the 'unmapped' gate — the mapping must be
    complete before live dispatch binds those agents."""
    make_project(env, "p1")
    make_account(env, "acctA", pools=("workers",),
                 grants=(("p1", "worker", "fake"),))  # no teamrun_agent
    ledger = _ledger(env.tmp_path, {"tw-1": _task(status="pending")})
    _set_mode(env, "p1")
    cutover.follow(env.conn, "p1", ledger, {"fake": env.runner},
                   clock=env.clock, interval_s=0, once=True,
                   policy=_load(env))
    shadow_compare.compare_project(env.conn, "p1", ledger)
    with pytest.raises(Conflict) as e:
        cutover.cutover(env.conn, "p1", approval="ok",
                        now=env.clock.now())
    assert e.value.gate == "unmapped"
    refused = _events(env, "cutover.refused")
    assert len(refused) == 1 and refused[0]["gate"] == "unmapped"
    assert _mode(env, "p1") == "shadow"


@pytest.mark.integration
def test_ac_g1_cli_follow_compare_cutover_revert(env, capsys):
    """AC-L1 + AC-G1 through the real CLI: ``shadow follow --once``
    then ``shadow compare`` then ``cutover --approval`` flips to live,
    ``cutover --revert`` returns to shadow, and ``cutover`` without
    approval exits 2 — all over the real sqlite data dir."""
    make_project(env, "p1")
    _enroll_mapped(env)
    ledger = _ledger(env.tmp_path,
                     {"tw-1": _task(agent="devin", status="pending")})
    _set_mode(env, "p1")

    rc = cli.main(["--data-dir", env.data_dir, "shadow", "follow",
                   "p1", "--ledger", ledger, "--once"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["project_id"] == "p1" and len(out["cycles"]) == 1
    assert out["cycles"][0]["imported"] == ["tw-1"]

    rc = cli.main(["--data-dir", env.data_dir, "shadow", "compare",
                   "p1", "--ledger", ledger])
    assert rc == 0
    capsys.readouterr()

    rc = cli.main(["--data-dir", env.data_dir, "cutover", "p1"])
    assert rc == 2
    assert "error:" in capsys.readouterr().err
    assert _mode(env, "p1") == "shadow"

    rc = cli.main(["--data-dir", env.data_dir, "cutover", "p1",
                   "--approval", "owner sign-off"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["mode"] == "live" and _mode(env, "p1") == "live"

    rc = cli.main(["--data-dir", env.data_dir, "cutover", "p1",
                   "--revert", "--approval", "back to shadow"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["mode"] == "shadow" and _mode(env, "p1") == "shadow"
    assert _events(env, "cutover.reverted")[0]["approval"] == \
        "back to shadow"


@pytest.mark.integration
def test_ac_g1_identical_reimport_stales_report(env):
    """AC-G1 integration: import -> compare -> re-import the IDENTICAL
    ledger -> cutover refuses 'compare-fresh' (AC-G1 requires the
    report to be newer than the LAST import, and a same-bytes re-import
    is still a later import the report cannot postdate)."""
    make_project(env, "p1")
    _enroll_mapped(env)
    ledger = _ledger(env.tmp_path,
                     {"tw-1": _task(agent="devin", status="pending")})
    _set_mode(env, "p1")
    teamrun_import.import_ledger(env.conn, ledger, project_id="p1",
                                 now=env.clock.now())
    result = shadow_compare.compare_project(env.conn, "p1", ledger)
    # The FakeClock sits far behind real file mtimes; move it just past
    # the report's mtime so the re-import's event provably postdates it.
    env.clock.t = os.stat(result["json_path"]).st_mtime + 60.0
    out = teamrun_import.import_ledger(env.conn, ledger, project_id="p1",
                                       now=env.clock.now())
    assert out["unchanged"] == ["tw-1"]
    assert len(_events(env, "teamrun.import")) == 2
    with pytest.raises(Conflict) as e:
        cutover.cutover(env.conn, "p1", approval="ok",
                        now=env.clock.now())
    assert e.value.gate == "compare-fresh"
    assert _mode(env, "p1") == "shadow"


@pytest.mark.integration
def test_ac_g1_compare_clock_freshness_end_to_end(env):
    """AC-G1 integration (D-168, real sqlite + FakeRunner + FakeClock):
    through the REAL compare path the report's created_at is the
    compare clock — a compare stamped at the same FakeClock instant as
    the last import is not 'newer' and fails 'compare-fresh' even with
    a fresh file mtime; advancing the clock and re-comparing clears
    the gate and the cutover lands."""
    make_project(env, "p1")
    _enroll_mapped(env)
    ledger = _ledger(env.tmp_path,
                     {"tw-1": _task(agent="devin", status="pending")})
    _set_mode(env, "p1")
    cutover.follow(env.conn, "p1", ledger, {"fake": env.runner},
                   clock=env.clock, interval_s=0, once=True,
                   policy=_load(env))
    # a compare stamped at the SAME instant the last import recorded:
    # the file's real mtime postdates the import but the compare clock
    # is not strictly greater — 'newer than' fails closed
    shadow_compare.compare_project(env.conn, "p1", ledger,
                                   now=env.clock.now())
    with pytest.raises(Conflict) as e:
        cutover.cutover(env.conn, "p1", approval="ok",
                        now=env.clock.now())
    assert e.value.gate == "compare-fresh"
    assert _events(env, "cutover.refused")[0]["gate"] == "compare-fresh"
    assert _mode(env, "p1") == "shadow"
    # advancing the compare clock past the import clears the gate
    env.clock.advance(5)
    shadow_compare.compare_project(env.conn, "p1", ledger,
                                   now=env.clock.now())
    out = cutover.cutover(env.conn, "p1", approval="ok",
                          now=env.clock.now())
    assert out["mode"] == "live" and _mode(env, "p1") == "live"


@pytest.mark.unit
def test_ac_g1_report_missing_required_counts_and_created_at_fails_closed(env):
    """D-168 regression: a report missing created_at, or the declared
    totals.cap_spend_violations / totals.unmapped counts, is not a
    clean bill — absent evidence is never read as zero violations.
    Each gap refuses and the project stays shadow: the missing
    declared counts fail 'compare-report', while a missing created_at
    is a compare-clock gap — 'newer than' evidence — and so fails
    'compare-fresh' (F1)."""
    make_project(env, "p1")
    _set_mode(env, "p1")
    ledger = _ledger(env.tmp_path, {"tw": _task(status="pending")})
    teamrun_import.import_ledger(env.conn, ledger, project_id="p1",
                                 now=env.clock.now())
    sha = hashlib.sha256(open(ledger, "rb").read()).hexdigest()
    base = {"report": "shadow-compare", "project_id": "p1",
            "created_at": env.clock.now() + 100.0,
            "ledger_sha256": sha,
            "totals": {"tasks": 1, "matched": 1, "mismatched": 0,
                       "cap_spend_violations": 0, "unmapped": 0},
            "mismatches": [],
            "tasks": [_row("tw", shadow=None)]}
    docs = [({k: v for k, v in base.items() if k != "created_at"},
             "compare-fresh")]
    for key in ("cap_spend_violations", "unmapped"):
        docs.append(({**base, "totals": {
            k: v for k, v in base["totals"].items() if k != key}},
            "compare-report"))
    for doc, gate in docs:
        _write_report(env, doc=doc)
        with pytest.raises(Conflict) as e:
            cutover.cutover(env.conn, "p1", approval="test",
                            now=env.clock.now())
        assert e.value.gate == gate, doc
        assert _mode(env, "p1") == "shadow"
    refused = _events(env, "cutover.refused")
    assert [p["gate"] for p in refused] == \
        ["compare-fresh", "compare-report", "compare-report"]
    assert _events(env, "cutover.approved") == []


@pytest.mark.unit
def test_ac_g1_unit_declared_counts_must_match_rows(env):
    """D-168 regression: totals.cap_spend_violations and totals.unmapped
    are DECLARED counts — when they disagree with what the gates derive
    from the same rows (a report under- or over-reporting its own
    violations) the document is self-contradicting evidence and fails
    'compare-report'; only an honest declaration reaches the real
    cap-spend / unmapped gates."""
    make_project(env, "p1")
    _set_mode(env, "p1")
    ledger = _ledger(env.tmp_path, {"tw": _task(status="pending")})
    teamrun_import.import_ledger(env.conn, ledger, project_id="p1",
                                 now=env.clock.now())
    sha = hashlib.sha256(open(ledger, "rb").read()).hexdigest()

    cap_row = _row("tw", shadow={"outcome": "wait",
                                 "wait_reason": "cap-workers"})
    unmapped_row = _row("tw", matched=False, codes=["unmapped"],
                        shadow={"outcome": "dispatch",
                                "account_id": "acctX"})

    def doc(rows, cap, unmapped):
        bad = [r for r in rows if not r["matched"]]
        return {"report": "shadow-compare", "project_id": "p1",
                "created_at": env.clock.now() + 100.0,
                "ledger_sha256": sha,
                "totals": {"tasks": len(rows),
                           "matched": len(rows) - len(bad),
                           "mismatched": len(bad),
                           "cap_spend_violations": cap,
                           "unmapped": unmapped},
                "mismatches": [{"task_id": r["task_id"],
                                "codes": list(r["mismatches"])}
                               for r in bad],
                "tasks": rows}

    # under- and over-reported cap-spend declarations
    for declared in (0, 2):
        _write_report(env, doc=doc([cap_row], declared, 0))
        with pytest.raises(Conflict) as e:
            cutover.cutover(env.conn, "p1", approval="ok",
                            now=env.clock.now())
        assert e.value.gate == "compare-report", declared
    # under- and over-reported unmapped declarations
    for declared in (0, 2):
        _write_report(env, doc=doc([unmapped_row], 0, declared))
        with pytest.raises(Conflict) as e:
            cutover.cutover(env.conn, "p1", approval="ok",
                            now=env.clock.now())
        assert e.value.gate == "compare-report", declared
    assert {p["gate"] for p in _events(env, "cutover.refused")} == \
        {"compare-report"}

    # the honest declaration reaches the REAL gates instead
    _write_report(env, doc=doc([cap_row], 1, 0))
    with pytest.raises(Conflict) as e:
        cutover.cutover(env.conn, "p1", approval="ok",
                        now=env.clock.now())
    assert e.value.gate == "cap-spend"
    _write_report(env, doc=doc([unmapped_row], 0, 1))
    with pytest.raises(Conflict) as e:
        cutover.cutover(env.conn, "p1", approval="ok",
                        now=env.clock.now())
    assert e.value.gate == "unmapped"
    assert _events(env, "cutover.approved") == []
    assert _mode(env, "p1") == "shadow"


@pytest.mark.unit
def test_ac_g1_unit_report_created_at_must_postdate_import(env):
    """AC-G1 'compare-fresh' (D-168): the report's own compare clock —
    created_at — must be STRICTLY greater than the last import's
    timestamp; a same-instant or older report fails 'compare-fresh'
    even when its sha binds and its file mtime postdates the import."""
    make_project(env, "p1")
    _set_mode(env, "p1")
    ledger = _ledger(env.tmp_path, {"tw": _task(status="pending")})
    teamrun_import.import_ledger(env.conn, ledger, project_id="p1",
                                 now=env.clock.now())
    # stamped AT the import instant — 'newer than' requires strictly
    # greater, and a same-instant report proves nothing
    _write_report(env, ledger=ledger, created_at=env.clock.now())
    with pytest.raises(Conflict) as e:
        cutover.cutover(env.conn, "p1", approval="ok",
                        now=env.clock.now())
    assert e.value.gate == "compare-fresh"
    # stamped BEFORE it — fresh file mtime cannot rescue it
    _write_report(env, ledger=ledger,
                  created_at=env.clock.now() - 1.0)
    with pytest.raises(Conflict) as e:
        cutover.cutover(env.conn, "p1", approval="ok",
                        now=env.clock.now())
    assert e.value.gate == "compare-fresh"
    # strictly after — every gate clears
    _write_report(env, ledger=ledger,
                  created_at=env.clock.now() + 1.0)
    out = cutover.cutover(env.conn, "p1", approval="ok",
                          now=env.clock.now())
    assert out["mode"] == "live" and _mode(env, "p1") == "live"
    assert [p["gate"] for p in _events(env, "cutover.refused")] == \
        ["compare-fresh"] * 2


@pytest.mark.unit
def test_ac_g1_nonfinite_last_import_timestamp_fails_closed(env):
    """AC-F1: a malformed import timestamp cannot establish report
    freshness — 'nan'/'inf'/'1e400' parse as floats but are not
    finite, 'True'/'not-a-timestamp'/'' do not parse at all (record_
    event stringifies now on write, so a bool or a missing clock
    reaches the log exactly like this), so each reads as no usable
    timestamp and the freshness gate fails closed. A finite numeric
    string is indistinguishable from a float in the TEXT column —
    see the provenance note in _last_import."""
    make_project(env, "p1")
    _set_mode(env, "p1")
    ledger = _ledger(env.tmp_path, {"tw": _task(status="pending")})
    teamrun_import.import_ledger(env.conn, ledger, project_id="p1",
                                 now=env.clock.now())
    for bad in ("nan", "inf", "-inf", "1e400", "True", "",
                "not-a-timestamp"):
        env.conn.execute(
            "UPDATE events SET created_at=? WHERE kind=?"
            " AND project_id=?",
            (bad, teamrun_import.MANIFEST_EVENT, "p1"))
        _write_report(env, ledger=ledger,
                      created_at=env.clock.now() + 1.0)
        with pytest.raises(Conflict) as exc:
            cutover.cutover(env.conn, "p1", approval="test",
                            now=env.clock.now())
        assert exc.value.gate == "compare-fresh", bad
        assert _mode(env, "p1") == "shadow"


@pytest.mark.unit
@pytest.mark.parametrize("stored_value", [1700000000.0, "1700000000.0"])
def test_ac_f1_numeric_import_timestamp_float_and_string_are_equivalent(env, stored_value):
    """D-173: TEXT storage accepts either form when it parses to a finite time."""
    make_project(env, "p1")
    _set_mode(env, "p1")
    ledger = _ledger(env.tmp_path, {"tw": _task(status="pending")})
    teamrun_import.import_ledger(env.conn, ledger, project_id="p1",
                                 now=env.clock.now())
    env.conn.execute(
        "UPDATE events SET created_at=? WHERE kind=? AND project_id=?",
        (stored_value, teamrun_import.MANIFEST_EVENT, "p1"))
    assert cutover._last_import(env.conn, "p1")["created_at"] == 1700000000.0
    _write_report(env, ledger=ledger, created_at=1700000001.0)
    result = cutover.cutover(env.conn, "p1", approval="test", now=env.clock.now())
    assert result["mode"] == "live"


@pytest.mark.unit
def test_ac_f1_unit_nonfinite_report_created_at_fails_closed(env):
    """AC-F1: the report's own compare clock must be a finite float —
    a missing, bool, str, int or NaN/+inf/-inf created_at can never
    establish 'newer than the last import', so each fails the
    freshness gate 'compare-fresh' (the same gate as the no-clock
    import case) and the project stays shadow."""
    make_project(env, "p1")
    _set_mode(env, "p1")
    ledger = _ledger(env.tmp_path, {"tw": _task(status="pending")})
    teamrun_import.import_ledger(env.conn, ledger, project_id="p1",
                                 now=env.clock.now())
    sha = hashlib.sha256(open(ledger, "rb").read()).hexdigest()
    good = {"report": "shadow-compare", "project_id": "p1",
            "created_at": env.clock.now() + 100.0,
            "ledger_sha256": sha,
            "totals": {"tasks": 1, "matched": 1, "mismatched": 0,
                       "cap_spend_violations": 0, "unmapped": 0},
            "mismatches": [],
            "tasks": [_row("tw", shadow=None)]}
    cases = [{k: v for k, v in good.items() if k != "created_at"}]
    for bad in (float("nan"), float("inf"), float("-inf"), True,
                "2026-11-30T00:00:00Z", 1700000100):
        cases.append({**good, "created_at": bad})
    for doc in cases:
        _write_report(env, doc=doc)
        with pytest.raises(Conflict) as exc:
            cutover.cutover(env.conn, "p1", approval="test",
                            now=env.clock.now())
        assert exc.value.gate == "compare-fresh", doc.get("created_at")
        assert _mode(env, "p1") == "shadow"
    assert [p["gate"] for p in _events(env, "cutover.refused")] == \
        ["compare-fresh"] * len(cases)
    assert _events(env, "cutover.approved") == []


@pytest.mark.unit
def test_ac_f2_unit_tick_require_shadow_skips_live_project(env):
    """AC-F2: tick(require_shadow=True) on a live-mode project is a
    no-op — it returns an empty report marked skipped='not-shadow'
    without reconcile, dispatch or a runner call, and without even
    provisioning the global worker pool: starting from empty slot
    tables, both stay at ZERO rows (a rogue live tick would insert
    the default worker_slots rows first thing)."""
    make_project(env, "p1")                      # live by default
    env.conn.execute("DELETE FROM worker_slots")  # empty slots fixture
    report = autopilot.tick(env.conn, "p1", {"fake": env.runner},
                            now=env.clock.now(), require_shadow=True)
    assert report.skipped == "not-shadow"
    assert not report.did_work
    assert env.runner._load()["handles"] == {}
    assert env.conn.execute(
        "SELECT COUNT(*) FROM account_slots").fetchone()[0] == 0
    assert env.conn.execute(
        "SELECT COUNT(*) FROM worker_slots").fetchone()[0] == 0
    assert _events(env, "shadow.decision") == []


@pytest.mark.integration
def test_ac_f2_follow_stops_when_cutover_flips_live_mid_cycle(
        env, monkeypatch):
    """AC-F2: a cutover by another process landing between a follow
    cycle's import and its tick flips the project live — the
    require_shadow tick reports skipped='not-shadow' instead of taking
    the live path, and follow stops its loop and exits cleanly: no
    runner.start, no shadow.decision, and ZERO total slot rows — with
    the slots fixture initially empty, a rogue live tick's first act
    (provisioning the default worker pool) would already have created
    rows."""
    make_project(env, "p1")
    _set_mode(env, "p1")
    env.conn.execute("DELETE FROM worker_slots")  # empty slots fixture
    ledger = _ledger(env.tmp_path, {"tw-1": _task(status="pending")})
    real_import = teamrun_import.import_ledger

    def import_then_cutover(conn, path, *, project_id, now=None):
        summary = real_import(conn, path, project_id=project_id,
                              now=now)
        _set_mode(env, "p1", "live")   # concurrent cutover lands here
        return summary

    monkeypatch.setattr(teamrun_import, "import_ledger",
                        import_then_cutover)
    cycles = cutover.follow(env.conn, "p1", ledger,
                            {"fake": env.runner}, clock=env.clock,
                            interval_s=0, policy=_load(env))
    assert len(cycles) == 1
    assert cycles[0]["shadow"] == []
    assert env.runner._load()["handles"] == {}
    assert env.conn.execute(
        "SELECT COUNT(*) FROM account_slots").fetchone()[0] == 0
    assert env.conn.execute(
        "SELECT COUNT(*) FROM worker_slots").fetchone()[0] == 0
    assert _events(env, "shadow.decision") == []
    # the concurrent cutover is left alone — follow exits, it does
    # not undo another process's decision
    assert _mode(env, "p1") == "live"
