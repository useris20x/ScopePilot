"""M8A: AC-C1 shadow-vs-actual comparison report.

``compare_project(conn, project_id, ledger_path)`` reads one team-run
ledger strictly as data — the file is opened read-only exactly once
(via ``teamrun_import._read_ledger``) and prompt-file contents are
never read or stored — and lines its task records up against the
project's recorded ``shadow.decision`` events and contract rows:

- per task: the ledger's actual agent/model, attempt count, the latest
  verification and critic outcome and summed attempt wall time, versus
  the allocator's latest shadow decision (outcome, wait reason, routed
  selector, account, model, critic tier, projected USD);
- agent comparison is by enrollment data only (D-148/F4): the shadow
  decision's selected account resolves through its enrolled
  ``teamrun_agent`` attribute — never through the account_id or a
  selector name — and a dispatch to an account with no mapping is the
  explicit ``unmapped`` mismatch;
- mismatches listed first — codes: ``unmapped`` (listed before every
  other code and every other mismatched row), ``no-ledger-task``,
  ``malformed-ledger-task``, ``no-shadow-decision``,
  ``would-not-dispatch``, ``dispatch-not-executed``,
  ``agent-mismatch``, ``model-mismatch``;
- totals: task and match counts, ledger attempt count and slot-seconds
  (one slot is occupied while an attempt runs), recorded spend USD when
  the ledger carries ``est_usd``/``spend_usd`` fields (stock team-run
  ledgers record none — ``null``), the shadow side's decision counts
  and projected USD, and the project's recorded ScopePilot slot/spend
  rows.

The report document is deterministic for a fixed ledger, event
history and compare clock: no host paths are embedded, keys are
sorted, and mismatched rows sort first. ``created_at`` is the compare
clock as a float — the single wall-clock stamp — and
``totals.cap_spend_violations``/``totals.unmapped`` are the integer
counts cutover's same-named gates read, computed by calling
``cutover._cap_spend_violations``/``cutover._unmapped`` on the
finished document so the report and the gate can never disagree on
what was counted (D-168). It is written atomically as
``<data_dir>/shadow-compare/<project>.json`` plus a short markdown
rendering at ``<project>.md``; repeat compares overwrite the same
paths.

AC-N1: report rows are keyed by the ORIGINAL team-run task id, not
the tasks-row id. When another project already held a ledger task's
id, the import stored it under the deterministic project-suffixed
name recorded in the manifest entry's ``task_id``; shadow.decision
events and tasks rows cite that stored id, so the report resolves it
back through the manifest bindings — the row key is the ledger's own
name and the stored name stays visible as ``scopepilot.task_id``.
"""

import hashlib
import json
import os
import tempfile
import time
from datetime import datetime
from urllib.parse import quote

from . import teamrun_import
from .errors import NotFound

REPORT_DIR = "shadow-compare"

_TERMINAL = {"accepted", "closed", "rejected", "failed", "abandoned",
             "timed_out"}


def _data_dir(conn):
    """The directory holding the DB behind conn ('' for :memory:)."""
    path = conn.execute("PRAGMA database_list").fetchone()["file"]
    return os.path.dirname(os.path.abspath(path)) if path else None


def _safe(value):
    encoded = quote(value, safe="")
    return encoded if encoded not in ("", ".", "..") \
        else "%" + value.encode().hex()


def _parse_ts(value):
    """Epoch seconds for a ledger timestamp ('…+0200', 'Z', naive) or
    None when missing/unparseable."""
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        return datetime.fromisoformat(value.strip()).timestamp()
    except ValueError:
        return None


def _latest(entries, task_id):
    """The last entry naming task_id — ledgers append chronologically,
    so last-wins is the newest record."""
    found = None
    for entry in entries:
        if isinstance(entry, dict) and entry.get("task") == task_id:
            found = entry
    return found


def _attempt_seconds(attempt):
    start = _parse_ts(attempt.get("started"))
    end = _parse_ts(attempt.get("ended"))
    if start is None or end is None or end < start:
        return None
    return end - start


def _spend_usd(task):
    """Sum any numeric spend fields the ledger carries; None when the
    ledger records no spend at all."""
    total, seen = 0.0, False
    sources = [task] + [a for a in task.get("attempts") or []
                        if isinstance(a, dict)]
    for src in sources:
        if not isinstance(src, dict):
            continue
        for key in ("spend_usd", "est_usd"):
            value = src.get(key)
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                total += float(value)
                seen = True
    return total if seen else None


def _verification_summary(entry):
    if entry is None:
        return {"outcome": "none"}
    checks = [c for c in entry.get("checks") or [] if isinstance(c, dict)]
    return {"outcome": "passed" if entry.get("passed") else "failed",
            "attempt": entry.get("attempt"),
            "checks_passed": sum(1 for c in checks if c.get("passed")),
            "checks_total": len(checks),
            "covers_required": bool(entry.get("covers_required"))}


def _critic_summary(entry, open_issues):
    if entry is None:
        return {"outcome": "none", "open_issues": open_issues}
    return {"outcome": "passed" if entry.get("passed") else "failed",
            "attempt": entry.get("attempt"),
            "critic_task": entry.get("critic_task"),
            "reviewer": "/".join(str(p) for p in (
                entry.get("reviewer_agent"), entry.get("reviewer_model"))
                if p) or None,
            "unresolved": sorted(entry.get("unresolved") or []),
            "open_issues": open_issues}


def _ledger_actual(task, verifications, critiques, open_issues):
    """The ledger-side facts for one task: actual agents/models over all
    attempts (the assigned pair is the fallback), attempt count, summed
    attempt wall time, latest verify/critic outcome, latest review
    decision and recorded spend."""
    attempts = [a for a in task.get("attempts") or []
                if isinstance(a, dict)]
    agents = sorted({a["agent"] for a in attempts if a.get("agent")})
    models = sorted({a["model"] for a in attempts if a.get("model")})
    timed = [s for s in (_attempt_seconds(a) for a in attempts)
             if s is not None]
    last = attempts[-1] if attempts else {}
    reviews = [r for r in task.get("reviews") or []
               if isinstance(r, dict)]
    last_review = reviews[-1] if reviews else None
    return {
        "status": task.get("status"),
        "agent": last.get("agent") or task.get("agent"),
        "model": last.get("model") or task.get("model"),
        "agents": agents,
        "models": models,
        "attempts": len(attempts),
        "untimed_attempts": len(attempts) - len(timed),
        "wall_seconds": round(sum(timed), 3),
        "verification": _verification_summary(
            _latest(verifications, task.get("_id"))),
        "critic": _critic_summary(_latest(critiques, task.get("_id")),
                                  open_issues),
        "review": ({"decision": last_review.get("decision"),
                    "by": last_review.get("by")}
                   if last_review else None),
        "spend_usd": _spend_usd(task),
    }


def _shadow_events(conn, project_id):
    """Latest shadow.decision payload per task plus counts. Idle
    records carry task_id=None and total only into the event count."""
    latest, counts = {}, {}
    events = idle = 0
    for row in conn.execute(
            "SELECT payload FROM events WHERE kind='shadow.decision'"
            " AND project_id=? ORDER BY event_id", (project_id,)):
        events += 1
        try:
            payload = json.loads(row["payload"])
        except (ValueError, TypeError):
            continue
        task_id = payload.get("task_id") if isinstance(payload, dict) \
            else None
        if task_id is None:
            idle += 1
            continue
        latest[task_id] = payload
        counts[task_id] = counts.get(task_id, 0) + 1
    return latest, counts, {"events": events, "idle": idle}


def _teamrun_agents(conn):
    """account_id -> teamrun_agent, the mapping declared at enrollment
    (D-148/F4). This attribute is the ONLY link between a ScopePilot
    account and a team-run agent: the account_id itself is never an
    agent name and selectors carry no agent expectation."""
    return {r["account_id"]: r["teamrun_agent"] for r in conn.execute(
        "SELECT account_id, teamrun_agent FROM accounts")}


def _teamrun_task_ids(conn, project_id):
    """stored task_id -> original team-run id, from the project's
    import manifests (AC-N1). A ledger task id another project already
    held is stored under a project-suffixed name; the manifest binds
    it in each entry's ``task_id`` — that binding, never a name
    pattern, is what maps tasks rows and shadow.decision events back
    to the ledger's own ids. Latest manifest wins."""
    orig = {}
    for ev in conn.execute(
            "SELECT payload FROM events WHERE kind=? AND project_id=?"
            " ORDER BY event_id", (teamrun_import.MANIFEST_EVENT,
                                   project_id)):
        try:
            entries = json.loads(ev["payload"]).get("tasks") or {}
        except (ValueError, TypeError):
            continue
        for tid, entry in entries.items():
            if (isinstance(tid, str) and isinstance(entry, dict)
                    and isinstance(entry.get("task_id"), str)
                    and entry["task_id"]):
                orig[entry["task_id"]] = tid
    return orig


def _rekey_original(items, orig):
    """stored-keyed dict -> original-id-keyed (AC-N1). Manifest-bound
    stored ids map to their team-run id; an unbound row whose id
    coincides with a bound original yields to the bound entry — the
    ledger's own task is the import's, and the report stays
    deterministic."""
    out = {}
    for stored, value in sorted(items.items()):
        if stored not in orig:
            out[stored] = value
    for stored, value in sorted(items.items()):
        if stored in orig:
            out[orig[stored]] = value
    return out


def _mismatches(actual, shadow, mapped_agent=None):
    """Divergence between the ledger's actuals and the allocator's
    latest shadow decision, in a fixed code order. ``mapped_agent`` is
    the selected account's enrolled teamrun_agent; a dispatch that
    selected an account with no mapping is the explicit 'unmapped'
    mismatch and is listed before every other code."""
    codes = []
    if shadow is None:
        # Work that ran (or reached a terminal state) with no shadow
        # decision is a coverage gap; not-yet-run tasks simply have
        # nothing to compare and are not mismatches.
        if actual["attempts"] > 0 or actual["status"] in _TERMINAL:
            codes.append("no-shadow-decision")
        return codes
    if shadow.get("account_id") and not mapped_agent:
        codes.append("unmapped")
    if shadow.get("outcome") == "dispatch":
        if (actual["attempts"] == 0
                and actual["status"] in _TERMINAL):
            codes.append("dispatch-not-executed")
    elif actual["attempts"] > 0:
        codes.append("would-not-dispatch")
    if (mapped_agent and actual["agent"]
            and mapped_agent != actual["agent"]):
        codes.append("agent-mismatch")
    model = shadow.get("model")
    if model and actual["models"] and model not in actual["models"]:
        codes.append("model-mismatch")
    return codes


def _scopepilot_totals(conn, project_id):
    """The project's recorded side: attempts, currently held slots and
    usage-ledger slot-seconds/spend (zero for a pure shadow project)."""
    return {
        "attempts": conn.execute(
            "SELECT COUNT(*) FROM attempts WHERE project_id=?",
            (project_id,)).fetchone()[0],
        "slots_held": conn.execute(
            "SELECT (SELECT COUNT(*) FROM account_slots s JOIN attempts a"
            " ON a.attempt_id=s.attempt_id WHERE a.project_id=?) +"
            " (SELECT COUNT(*) FROM worker_slots s JOIN attempts a"
            " ON a.attempt_id=s.attempt_id WHERE a.project_id=?)",
            (project_id, project_id)).fetchone()[0],
        "slot_seconds": conn.execute(
            "SELECT COALESCE(SUM(units),0) FROM usage_records"
            " WHERE project_id=? AND kind='wallclock_seconds'",
            (project_id,)).fetchone()[0],
        "spend_usd": conn.execute(
            "SELECT COALESCE(SUM(units),0) FROM usage_records"
            " WHERE project_id=? AND kind='usd'", (project_id,)).fetchone()[0],
    }


def _build_report(conn, project_id, doc, ledger_sha, *, now=None):
    tasks = doc.get("tasks") or {}
    verifications = doc.get("verifications") or []
    critiques = doc.get("critiques") or []
    review_issues = doc.get("review_issues") or {}
    shadow_latest, shadow_counts, shadow_totals = _shadow_events(
        conn, project_id)
    sp_tasks = {row["task_id"]: row for row in conn.execute(
        "SELECT task_id, task_revision, status, role, milestone_revision"
        " FROM tasks WHERE project_id=? AND task_revision="
        " (SELECT MAX(task_revision) FROM tasks t2"
        " WHERE t2.project_id=tasks.project_id"
        " AND t2.task_id=tasks.task_id)", (project_id,))}
    agent_map = _teamrun_agents(conn)
    # AC-N1: report identity is the ORIGINAL team-run id — tasks rows
    # and shadow decisions cite the stored id, the manifest binds it.
    orig = _teamrun_task_ids(conn, project_id)
    sp_tasks = _rekey_original(sp_tasks, orig)
    shadow_latest = _rekey_original(shadow_latest, orig)

    rows = []
    for tid in sorted(set(tasks) | set(sp_tasks) | set(shadow_latest)):
        task = tasks.get(tid)
        shadow = shadow_latest.get(tid)
        mapped = (agent_map.get(shadow["account_id"])
                  if shadow and shadow.get("account_id") else None)
        if task is not None and not isinstance(task, dict):
            task = None
            actual = None
            mismatches = ["malformed-ledger-task"]
        elif task is not None:
            task = {**task, "_id": tid}
            issues = review_issues.get(tid) or {}
            open_issues = sum(1 for i in issues.values()
                              if isinstance(i, dict)
                              and i.get("status") == "open")
            actual = _ledger_actual(task, verifications, critiques,
                                    open_issues)
            mismatches = _mismatches(actual, shadow, mapped)
        else:
            actual = None
            mismatches = ["no-ledger-task"]
        sp = sp_tasks.get(tid)
        rows.append({
            "task_id": tid,
            "team": (task.get("team") if task else None)
                    or (sp["milestone_revision"] if sp else None),
            "kind": task.get("kind") if task else None,
            "role": ((sp["role"] if sp else None)
                     or (shadow.get("role") if shadow else None)),
            "actual": actual,
            "shadow": shadow,
            "teamrun_agent": mapped,
            "scopepilot": ({"task_id": sp["task_id"],
                            "task_revision": sp["task_revision"],
                            "status": sp["status"],
                            "role": sp["role"],
                            "milestone_revision": sp["milestone_revision"]}
                           if sp else None),
            "mismatches": mismatches,
            "matched": not mismatches,
        })

    # mismatched rows first; an 'unmapped' mismatch lists before every
    # other mismatch (D-148/F4)
    rows.sort(key=lambda r: (r["matched"],
                             "unmapped" not in r["mismatches"],
                             r["task_id"]))
    spend = [a["spend_usd"] for a in
             (r["actual"] for r in rows) if a and a["spend_usd"] is not None]
    outcomes = [r["shadow"].get("outcome") for r in rows if r["shadow"]]
    report = {
        "report": "shadow-compare",
        "project_id": project_id,
        # D-168: the compare clock as a float — the report's own
        # 'when', independent of the file's mtime.
        "created_at": float(now) if now is not None else time.time(),
        "ledger_sha256": ledger_sha,
        "ledger_schema_version": doc.get("schema_version"),
        "totals": {
            "tasks": len(rows),
            "matched": sum(1 for r in rows if r["matched"]),
            "mismatched": sum(1 for r in rows if not r["matched"]),
            "ledger": {
                "attempts": sum(r["actual"]["attempts"] for r in rows
                                if r["actual"]),
                "slot_seconds": round(sum(r["actual"]["wall_seconds"]
                                          for r in rows if r["actual"]), 3),
                "untimed_attempts": sum(r["actual"]["untimed_attempts"]
                                        for r in rows if r["actual"]),
                "spend_usd": round(sum(spend), 6) if spend else None,
                "verified": sum(1 for r in rows if r["actual"]
                                and r["actual"]["verification"]["outcome"]
                                == "passed"),
                "critic_passed": sum(1 for r in rows if r["actual"]
                                     and r["actual"]["critic"]["outcome"]
                                     == "passed"),
                "accepted": sum(1 for r in rows if r["actual"]
                                and r["actual"]["review"]
                                and r["actual"]["review"]["decision"]
                                == "accept"),
            },
            "shadow": {
                "events": shadow_totals["events"],
                "idle": shadow_totals["idle"],
                "decisions": sum(shadow_counts.values()),
                "dispatches": sum(1 for o in outcomes if o == "dispatch"),
                "waits": sum(1 for o in outcomes if o == "wait"),
                "projected_usd": round(
                    sum((r["shadow"].get("projected_usd") or 0.0)
                        for r in rows if r["shadow"]), 6),
            },
            "scopepilot": _scopepilot_totals(conn, project_id),
        },
        "mismatches": [{"task_id": r["task_id"], "codes": r["mismatches"]}
                       for r in rows if not r["matched"]],
        "tasks": rows,
    }
    # D-168: the cutover 'cap-spend'/'unmapped' gates' counts, computed
    # by the gates' own functions on this finished document — deferred
    # import because cutover imports this module at load time.
    from . import cutover
    report["totals"]["cap_spend_violations"] = len(
        cutover._cap_spend_violations(report))
    report["totals"]["unmapped"] = len(cutover._unmapped(report))
    return report


def render_json(report):
    """The deterministic JSON document — sorted keys, fixed indent."""
    return json.dumps(report, indent=2, sort_keys=True) + "\n"


def _fmt_actual(actual):
    if actual is None:
        return "not in ledger"
    verify = actual["verification"]["outcome"]
    critic = actual["critic"]["outcome"]
    review = (actual["review"]["decision"] if actual["review"] else "none")
    return (f"{actual['agent'] or '?'}/{actual['model'] or '?'} · "
            f"{actual['attempts']} attempt(s) · "
            f"verify {verify} · critic {critic} · review {review} · "
            f"{actual['wall_seconds']}s")


def _fmt_shadow(shadow):
    if shadow is None:
        return "no decision"
    outcome = shadow.get("outcome") or "?"
    detail = (f"acct {shadow['account_id']}"
              if shadow.get("account_id") else
              (shadow.get("wait_reason") or "idle"))
    model = f" · {shadow['model']}" if shadow.get("model") else ""
    return f"{outcome} ({detail}){model}"


def render_markdown(report):
    """The short markdown rendering: totals, then mismatched tasks in a
    table, then one line per matched task."""
    totals = report["totals"]
    ledger, shadow, sp = (totals["ledger"], totals["shadow"],
                          totals["scopepilot"])
    lines = [
        f"# Shadow compare: {report['project_id']}",
        "",
        (f"Ledger `{report['ledger_sha256'][:16]}` · "
         f"{totals['tasks']} tasks · {totals['mismatched']} mismatched"),
        "",
        "## Mismatches",
    ]
    bad = [r for r in report["tasks"] if not r["matched"]]
    if bad:
        lines += ["| Task | Actual (ledger) | Shadow decision | Mismatch |",
                  "| --- | --- | --- | --- |"]
        for r in bad:
            lines.append(
                f"| {r['task_id']} | {_fmt_actual(r['actual'])} | "
                f"{_fmt_shadow(r['shadow'])} | "
                f"{', '.join(r['mismatches'])} |")
    else:
        lines.append("- None")
    spend = ("n/a" if ledger["spend_usd"] is None
             else f"${ledger['spend_usd']}")
    lines += [
        "",
        "## Totals",
        (f"- ledger: {ledger['attempts']} attempts · "
         f"{ledger['slot_seconds']} slot-seconds · spend {spend}"),
        (f"- shadow: {shadow['decisions']} decisions "
         f"({shadow['dispatches']} dispatch, {shadow['waits']} wait, "
         f"{shadow['idle']} idle) · projected ${shadow['projected_usd']}"),
        (f"- scopepilot: {sp['attempts']} attempts · "
         f"{sp['slots_held']} slots held · {sp['slot_seconds']} "
         f"slot-seconds · spend ${sp['spend_usd']}"),
        (f"- outcomes: verified {ledger['verified']} · critic passed "
         f"{ledger['critic_passed']} · accepted {ledger['accepted']}"),
        "",
        "## Matched",
    ]
    good = [r for r in report["tasks"] if r["matched"]]
    if good:
        lines += [f"- {r['task_id']}: {_fmt_actual(r['actual'])} → "
                  f"{_fmt_shadow(r['shadow'])}" for r in good]
    else:
        lines.append("- None")
    return "\n".join(lines) + "\n"


def _write(directory, name, text):
    """Atomic write: unique tmp + os.replace, like reports.export."""
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=name + ".",
                               suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, os.path.join(directory, name))
    except BaseException:
        if os.path.lexists(tmp):
            os.unlink(tmp)
        raise
    return os.path.join(directory, name)


def compare_project(conn, project_id, ledger_path, *, out_dir=None,
                    now=None):
    """Compare one project's shadow decisions with a team-run ledger's
    actuals and write the JSON + markdown reports under the data dir.

    The ledger file is opened read-only once; prompt files are never
    opened. ``now`` is the compare clock stamped as the report's
    ``created_at`` (real wall time when not given). Returns
    {"report": <document>, "markdown": <text>, "json_path":
    <path|None>, "markdown_path": <path|None>}. Paths are None when
    the connection has no file (e.g. :memory:) and no out_dir override
    was given. Raises NotFound for a missing project and Conflict for
    a malformed/unsupported ledger."""
    if conn.execute(
            "SELECT 1 FROM projects WHERE project_id=?",
            (project_id,)).fetchone() is None:
        raise NotFound(f"project {project_id}")
    raw, _ = teamrun_import._read_ledger(ledger_path)
    report = _build_report(conn, project_id, json.loads(raw),
                           hashlib.sha256(raw).hexdigest(), now=now)
    markdown = render_markdown(report)

    directory = out_dir or _data_dir(conn)
    json_path = markdown_path = None
    if directory:
        directory = os.path.join(directory, REPORT_DIR)
        os.makedirs(directory, exist_ok=True)
        base = _safe(project_id)
        json_path = _write(directory, base + ".json",
                           render_json(report))
        markdown_path = _write(directory, base + ".md", markdown)
    return {"report": report, "markdown": markdown,
            "json_path": json_path, "markdown_path": markdown_path}
