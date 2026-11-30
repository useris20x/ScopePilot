"""M8B: the shadow follow loop (AC-L1) and the shadow→live cutover gate
(AC-G1, tier A).

AC-L1 — ``scopepilot shadow follow P --ledger L [--once] [--interval S]``
runs one import + shadow-tick cycle per interval: the team-run ledger is
imported strictly as data (teamrun_import opens it read-only exactly
once — its bytes and mtime are never touched) and autopilot.tick runs
the shadow round, recording shadow.decision evidence. The loop refuses
a project that is not in shadow mode: a follow on a live project would
drive real dispatches from a command named 'shadow'. SIGTERM/SIGINT set
a stop flag that exits after the cycle in flight.

AC-G1 — ``scopepilot cutover P --approval TEXT`` flips the project's
dispatch mode shadow→live inside ONE db.tx(): the compare-and-set on
the stored policy document and the cutover.approved event — which
stores the approval text as DATA (never parsed, executed or written
anywhere but the event log) — commit or roll back together. Every
named gate is evaluated inside that same transaction on one
write-locked snapshot:

  mode            the project is currently in shadow mode
  compare-report  a shadow-compare report exists at
                  <data>/shadow-compare/<project>.json, parses as this
                  project's own document, and carries the complete,
                  internally consistent shape the cap-spend/unmapped
                  gates need: a 64-hex ledger_sha256, integer
                  totals.tasks/matched/mismatched
                  plus the DECLARED totals.cap_spend_violations/
                  totals.unmapped counts — which must agree with the
                  counts the gates derive from the rows — a tasks
                  list of {task_id, matched, mismatches, shadow} rows
                  and a mismatches list of {task_id, codes} rows that
                  exactly agrees with the unmatched task rows. Missing
                  or malformed evidence fails this gate — absent lists
                  or counts are never read as zero violations.
  compare-fresh   the report is newer than the last teamrun.import:
                  its ledger_sha256 equals the sha the last import
                  manifest recorded, its created_at — the compare
                  clock, the report's own 'when' — is a finite float
                  STRICTLY greater than that import event's timestamp
                  AND the report file's mtime postdates the event — a
                  compare on any other ledger state, or stamped
                  at/before the last import, fails closed. A last
                  import whose event carries no usable timestamp, or
                  a report whose created_at is missing or not a finite
                  float (NaN, inf, bool, str — none of them can order
                  events), cannot establish 'newer than': fail closed
                  rather than trusting the sha alone.
  cap-spend       no task's latest shadow decision waited on a cap
                  ('cap-<bucket>') or spend ('spend-refused',
                  'project-budget') reason — 'worker-slots-full' is
                  transient shared capacity, not a violation
  unmapped        no mismatched row carries the 'unmapped' code — the
                  D-148/F4 account→teamrun_agent mapping must be
                  complete before live dispatch binds those agents

A refusal raises Conflict naming the failed gate and is recorded as a
cutover.refused event in its own transaction (a refused cutover is not
a cutover — the project row stays untouched). ``--revert`` flips
live→shadow unconditionally — the safe direction needs no evidence —
and records cutover.reverted. Neither command writes the team-run
ledger file, and nothing here performs a real deployment cutover.
"""

import json
import math
import os
import signal
import time

from . import autopilot, policy as policy_mod, shadow_compare
from . import teamrun_import
from .clock import Clock
from .db import record_event, tx
from .errors import Conflict, NotFound

DEFAULT_INTERVAL_S = 2.0

EVENT_APPROVED = "cutover.approved"
EVENT_REVERTED = "cutover.reverted"
EVENT_REFUSED = "cutover.refused"

_CAP_PREFIX = "cap-"
_SPEND_REASONS = frozenset({"spend-refused", "project-budget"})


class GateRefused(Conflict):
    """A named cutover gate failed; ``gate`` names it for the event
    log and for the operator-facing error."""

    def __init__(self, gate, detail):
        super().__init__(f"cutover gate {gate!r} failed: {detail}")
        self.gate = gate


def _is_cap_spend(wait_reason):
    return isinstance(wait_reason, str) and (
        wait_reason.startswith(_CAP_PREFIX)
        or wait_reason in _SPEND_REASONS)


def _project(conn, project_id):
    row = conn.execute(
        "SELECT policy FROM projects WHERE project_id=?",
        (project_id,)).fetchone()
    if row is None:
        raise NotFound(f"project {project_id}")
    return row


def _set_mode(policy_json, mode):
    """The stored projects.policy JSON with only "mode" changed —
    every other operator key (budgets, deadline overrides) survives."""
    cfg = json.loads(policy_json) if policy_json else {}
    if not isinstance(cfg, dict):
        cfg = {}
    cfg["mode"] = mode
    return json.dumps(cfg, sort_keys=True)


def _last_import(conn, project_id):
    """The latest teamrun.import manifest's ledger sha and timestamp
    (None created_at when the event carries no usable timestamp —
    recorded without a clock, unparseable, or not a finite number)."""
    row = conn.execute(
        "SELECT payload, created_at FROM events WHERE kind=?"
        " AND project_id=? ORDER BY event_id DESC LIMIT 1",
        (teamrun_import.MANIFEST_EVENT, project_id)).fetchone()
    if row is None:
        return None
    try:
        payload = json.loads(row["payload"])
    except ValueError:
        payload = {}
    try:
        created_at = float(row["created_at"])
        # 'nan'/'inf' parse as floats but cannot order events —
        # unusable, fail closed like the no-clock case (F1). Bools
        # never survive the write path: record_event does
        # str(now or "") so True -> 'True', None/False/0 -> '' — both
        # unparseable.
        # shortcut: events.created_at is TEXT, so a finite numeric
        # string ('1234.5') reads back byte-identical to a real float
        # timestamp — provenance cannot be enforced at read time
        # without a schema/type column; only finiteness can.
        if not math.isfinite(created_at):
            created_at = None
    except (TypeError, ValueError):
        created_at = None
    return {"ledger_sha256": payload.get("ledger_sha256"),
            "created_at": created_at}


def _report_file(conn, project_id):
    data_dir = shadow_compare._data_dir(conn)
    if not data_dir:
        return None
    return os.path.join(data_dir, shadow_compare.REPORT_DIR,
                        shadow_compare._safe(project_id) + ".json")


def _load_report(conn, project_id):
    """Gate 'compare-report': the latest report exists at the canonical
    path and parses as this project's shadow-compare document."""
    path = _report_file(conn, project_id)
    if path is None or not os.path.isfile(path):
        raise GateRefused(
            "compare-report",
            f"no shadow-compare report for project {project_id}"
            + (f" at {path}" if path else ""))
    try:
        with open(path, "r", encoding="utf-8") as f:
            doc = json.load(f)
    except (OSError, ValueError) as e:
        raise GateRefused(
            "compare-report", f"cannot read report {path}: {e}") from e
    if (not isinstance(doc, dict)
            or doc.get("report") != "shadow-compare"
            or doc.get("project_id") != project_id):
        raise GateRefused(
            "compare-report",
            f"{path} is not a shadow-compare report for {project_id}")
    _validate_report(doc, path)
    return doc, path


def _is_sha256(value):
    return (isinstance(value, str) and len(value) == 64
            and all(c in "0123456789abcdef" for c in value))


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _validate_report(doc, path):
    """Gate 'compare-report' shape proof: the document must carry every
    field the cap-spend and unmapped gates read, in the shape
    shadow_compare._build_report writes, and agree with itself — a
    report that omits its task list, totals or mismatch section has not
    proven 'zero violations'; it has proven nothing. Anything short of
    the complete consistent shape is malformed evidence, not a clean
    bill."""
    def bad(detail):
        return GateRefused(
            "compare-report", f"malformed report {path}: {detail}")

    if not _is_sha256(doc.get("ledger_sha256")):
        raise bad("ledger_sha256 is not a sha256 hex digest")
    totals = doc.get("totals")
    if not isinstance(totals, dict):
        raise bad("totals is missing or not an object")
    if not all(_is_int(totals.get(k))
               for k in ("tasks", "matched", "mismatched",
                         "cap_spend_violations", "unmapped")):
        raise bad("totals tasks/matched/mismatched/"
                  "cap_spend_violations/unmapped are not integers")
    tasks = doc.get("tasks")
    if not isinstance(tasks, list):
        raise bad("tasks is missing or not a list")
    mismatches = doc.get("mismatches")
    if not isinstance(mismatches, list):
        raise bad("mismatches is missing or not a list")

    seen, unmatched = set(), {}
    for row in tasks:
        if not isinstance(row, dict):
            raise bad("a task row is not an object")
        tid = row.get("task_id")
        if not isinstance(tid, str) or not tid:
            raise bad("a task row has no task_id")
        if tid in seen:
            raise bad(f"duplicate task row {tid!r}")
        seen.add(tid)
        matched, codes = row.get("matched"), row.get("mismatches")
        if not isinstance(matched, bool):
            raise bad(f"{tid}: matched is not a boolean")
        if (not isinstance(codes, list)
                or any(not isinstance(c, str) for c in codes)):
            raise bad(f"{tid}: mismatches is not a list of codes")
        if matched != (not codes):
            raise bad(f"{tid}: matched contradicts its mismatch codes")
        shadow = row.get("shadow")
        if shadow is not None and not isinstance(shadow, dict):
            raise bad(f"{tid}: shadow is not an object")
        if not matched:
            unmatched[tid] = sorted(codes)

    declared = {}
    for m in mismatches:
        if not isinstance(m, dict):
            raise bad("a mismatch row is not an object")
        tid, codes = m.get("task_id"), m.get("codes")
        if not isinstance(tid, str) or not tid:
            raise bad("a mismatch row has no task_id")
        if (not isinstance(codes, list) or not codes
                or any(not isinstance(c, str) for c in codes)):
            raise bad(f"{tid}: codes is not a non-empty list")
        declared[tid] = sorted(codes)
    if declared != unmatched:
        raise bad("mismatches do not agree with the task rows' codes")
    if (totals["tasks"] != len(tasks)
            or totals["matched"] != len(tasks) - len(unmatched)
            or totals["mismatched"] != len(unmatched)):
        raise bad("totals do not agree with the task rows")
    # D-168: the DECLARED violation counts must agree with what the
    # gates derive from the same rows — a report that under-reports
    # its own cap/spend or unmapped violations is self-contradicting
    # evidence, not a clean bill.
    if (totals["cap_spend_violations"]
            != len(_cap_spend_violations(doc))
            or totals["unmapped"] != len(_unmapped(doc))):
        raise bad("declared violation counts disagree with the rows")


def _check_fresh(conn, project_id, doc, path):
    """Gate 'compare-fresh': the report examined exactly the ledger the
    last import manifest recorded (sha binding — there is no newer-or-
    older between distinct digests, so any difference is unverifiable
    staleness) AND was produced after that import event — proven by
    BOTH the report's own compare clock (created_at, strictly greater)
    and its file mtime. Both clocks must be usable first: an import
    with no readable timestamp or a report created_at that is not a
    finite float can never establish 'newer than'."""
    last = _last_import(conn, project_id)
    if last is None:
        raise GateRefused(
            "compare-fresh",
            f"project {project_id} has no teamrun.import event")
    if doc.get("ledger_sha256") != last["ledger_sha256"]:
        raise GateRefused(
            "compare-fresh",
            f"report ledger_sha256 {doc.get('ledger_sha256')!r} does not"
            f" match the last import's {last['ledger_sha256']!r}")
    if last["created_at"] is None:
        # A sha match alone cannot prove 'newer than the last import':
        # without a usable import timestamp the report could predate a
        # same-bytes re-import and nothing would show it. Fail closed.
        raise GateRefused(
            "compare-fresh",
            f"the last teamrun.import for {project_id} carries no"
            " usable timestamp — cannot prove the report is newer")
    created = doc.get("created_at")
    if not isinstance(created, float) or not math.isfinite(created):
        # F1: the report's OWN compare clock must be a finite float —
        # missing, bool, str, int or NaN/+inf/-inf cannot order it
        # against the import, so 'newer than' can never be proven
        # (the same failure as the no-clock import case above).
        raise GateRefused(
            "compare-fresh",
            f"report created_at {created!r} is not a finite float —"
            " cannot prove it is newer than the last import")
    if created <= last["created_at"]:
        # D-168: the report's OWN compare clock must strictly postdate
        # the last import — a compare stamped at the same instant (or
        # before it) cannot have seen that import's ledger state.
        raise GateRefused(
            "compare-fresh",
            f"report created_at {created} is not strictly"
            f" newer than the last import at {last['created_at']}")
    mtime = os.stat(path).st_mtime
    if mtime <= last["created_at"]:
        raise GateRefused(
            "compare-fresh",
            f"report {path} (mtime {mtime}) is not newer than the"
            f" last import at {last['created_at']}")


def _cap_spend_violations(doc):
    """Gate 'cap-spend' input: [(task_id, wait_reason)] for every task
    whose LATEST shadow decision waited on a cap or spend reason — a
    live pass would refuse the same dispatches."""
    bad = []
    for row in doc.get("tasks") or []:
        if not isinstance(row, dict):
            continue
        shadow = row.get("shadow")
        reason = (shadow.get("wait_reason")
                  if isinstance(shadow, dict) else None)
        if _is_cap_spend(reason):
            bad.append((row.get("task_id"), reason))
    return bad


def _unmapped(doc):
    """Gate 'unmapped' input: task ids whose mismatch codes include
    'unmapped' (a dispatch selected an account with no enrolled
    teamrun_agent — the D-148/F4 mapping is incomplete)."""
    return sorted(
        tid for tid in (
            m.get("task_id") for m in doc.get("mismatches") or []
            if isinstance(m, dict)
            and "unmapped" in (m.get("codes") or []))
        if isinstance(tid, str))


def _record_refusal(conn, project_id, exc, now):
    with tx(conn):
        record_event(
            conn, EVENT_REFUSED, "coordinator", project_id=project_id,
            payload=json.dumps({"project_id": project_id,
                                "gate": exc.gate,
                                "detail": str(exc)}), now=now)


def cutover(conn, project_id, *, approval, now=None):
    """AC-G1: atomically switch project_id shadow→live under the named
    gates. Returns {"project_id", "mode": "live", "event_id"}."""
    if not approval or not str(approval).strip():
        raise Conflict("cutover requires non-empty approval evidence")
    try:
        with tx(conn):
            row = _project(conn, project_id)
            if policy_mod.project_mode(row["policy"]) != "shadow":
                raise GateRefused(
                    "mode", f"project {project_id} is not in shadow mode")
            doc, path = _load_report(conn, project_id)
            _check_fresh(conn, project_id, doc, path)
            violations = _cap_spend_violations(doc)
            if violations:
                raise GateRefused(
                    "cap-spend", "cap/spend violations: " + ", ".join(
                        f"{tid} ({reason})" for tid, reason in violations))
            unmapped = _unmapped(doc)
            if unmapped:
                raise GateRefused(
                    "unmapped", "unmapped mismatches: " + ", ".join(
                        unmapped))
            new_policy = _set_mode(row["policy"], "live")
            cur = conn.execute(
                "UPDATE projects SET policy=? WHERE project_id=?"
                " AND policy=?",
                (new_policy, project_id, row["policy"]))
            if not cur.rowcount:
                raise GateRefused(
                    "mode", "project policy changed during cutover")
            record_event(
                conn, EVENT_APPROVED, "coordinator", project_id=project_id,
                payload=json.dumps({
                    "project_id": project_id,
                    "from": "shadow", "to": "live",
                    "approval": approval,
                    "report": {
                        "path": path,
                        "ledger_sha256": doc.get("ledger_sha256"),
                        "matched": (doc.get("totals") or {}).get("matched"),
                        "mismatched": (doc.get("totals") or {}).get(
                            "mismatched")}}), now=now)
            event_id = conn.execute(
                "SELECT last_insert_rowid()").fetchone()[0]
    except GateRefused as e:
        _record_refusal(conn, project_id, e, now)
        raise
    return {"project_id": project_id, "mode": "live",
            "approval": approval, "event_id": event_id}


def revert(conn, project_id, *, approval=None, now=None):
    """AC-G1 --revert: atomically return project_id to shadow mode.
    The safe direction needs no compare evidence; approval, when given,
    is stored as data on the event."""
    try:
        with tx(conn):
            row = _project(conn, project_id)
            if policy_mod.project_mode(row["policy"]) != "live":
                raise GateRefused(
                    "mode", f"project {project_id} is not live")
            new_policy = _set_mode(row["policy"], "shadow")
            cur = conn.execute(
                "UPDATE projects SET policy=? WHERE project_id=?"
                " AND policy=?",
                (new_policy, project_id, row["policy"]))
            if not cur.rowcount:
                raise GateRefused(
                    "mode", "project policy changed during revert")
            record_event(
                conn, EVENT_REVERTED, "coordinator", project_id=project_id,
                payload=json.dumps({"project_id": project_id,
                                    "from": "live", "to": "shadow",
                                    "approval": approval}), now=now)
            event_id = conn.execute(
                "SELECT last_insert_rowid()").fetchone()[0]
    except GateRefused as e:
        _record_refusal(conn, project_id, e, now)
        raise
    return {"project_id": project_id, "mode": "shadow",
            "event_id": event_id}


def _require_shadow(conn, project_id):
    row = _project(conn, project_id)
    if policy_mod.project_mode(row["policy"]) != "shadow":
        raise Conflict(
            f"project {project_id} is not in shadow mode —"
            " shadow follow only observes")


def follow(conn, project_id, ledger_path, runners, *, clock=None,
           interval_s=DEFAULT_INTERVAL_S, once=False, max_cycles=None,
           policy=None):
    """AC-L1: import the team-run ledger, then run one shadow tick —
    once per cycle, every interval_s seconds, until --once, max_cycles
    or a signal stops the loop. The ledger file is only ever read. The
    per-cycle import is idempotent, so following an unchanged ledger
    only adds shadow.decision evidence. Returns the cycle summaries."""
    if interval_s < 0:
        raise Conflict("interval must be >= 0 seconds")
    clock = clock or Clock()
    stop = {"flag": False}

    def _handler(signum, frame):
        stop["flag"] = True

    old_handlers = {}
    try:
        for sig in (signal.SIGTERM, signal.SIGINT):
            old_handlers[sig] = signal.signal(sig, _handler)
    except ValueError:
        pass                                    # not on the main thread

    cycles = []
    try:
        while True:
            _require_shadow(conn, project_id)
            now = clock.now()
            summary = teamrun_import.import_ledger(
                conn, ledger_path, project_id=project_id, now=now)
            report = autopilot.tick(conn, project_id, runners, now=now,
                                    policy=policy, require_shadow=True)
            cycles.append({
                "project_id": project_id,
                "ledger_sha256": summary["ledger_sha256"],
                "imported": summary["imported"],
                "revised": summary["revised"],
                "unchanged": summary["unchanged"],
                "shadow": report.get("shadow", []),
            })
            if (report.get("skipped") or once or stop["flag"]
                    or (max_cycles and len(cycles) >= max_cycles)):
                break
            deadline = time.time() + interval_s
            while not stop["flag"]:
                remaining = deadline - time.time()
                if remaining <= 0:
                    break
                time.sleep(min(0.05, remaining))
    finally:
        for sig, handler in old_handlers.items():
            signal.signal(sig, handler)
    return cycles
