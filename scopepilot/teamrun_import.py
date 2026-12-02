"""M8A: team-run ledger import (AC-I1/AC-I2).

``scopepilot import team-run LEDGER --project P`` reads a team-run
ledger strictly as data — the file is opened read-only once and never
written or locked — and maps its tasks onto ScopePilot contracts:

- ``team`` becomes the task's milestone revision (each distinct team is
  a milestone; ``kind == 'lead'`` tasks are imported with role ``pm``).
- ``owns`` becomes allowed paths, ``depends`` plus a critic's
  ``review_of`` become the dependency edge (validated by
  ``contracts.validate_dependencies``, which also rejects cycles and
  cross-project ``a:b`` names).
- ``required_checks`` argv arrays become digest-keyed
  ``check_definitions`` pinned as ``check_id@1`` in
  ``mandatory_checks``. The check id hashes the project id together
  with the argv, so two projects importing the same command hold
  separate definitions — the global ``(check_id, version)`` primary
  key can never collide — and a row under the id belonging to a
  foreign project or carrying a different argv aborts the import
  rather than being overwritten by ``define_check``'s
  ``INSERT OR REPLACE``.
- ``tier`` becomes the task's risk tier; the team-run ``status`` maps to
  the closest contract status. Prompt file *contents* are never read or
  stored — only the path lands in the import manifest event.

Every write lands in a single ``db.tx()``: a malformed ledger, an
unknown ``schema_version``, an unmapped field value or a bad
dependency rolls the whole import back with no partial state. Import is
idempotent through a ``teamrun.import`` manifest event holding each
task's mapped-state digest — a changed ledger raises a new task
revision only for the tasks whose mapped state changed, and an
identical ledger writes no task or check rows at all. But EVERY
successful import records its manifest, identical or not: consumers
ordering on "the last import" — the cutover compare-fresh gate —
must see the most recent import, never a stale one. The re-written
manifest carries the same provenance: unchanged entries re-bind the
revision the earlier import provably wrote (F1).

AC-N1: tasks keys globally on ``(task_id, task_revision)`` — there is
no project column in the primary key — so two ledgers sharing a task
id cannot both store it as-is. The first import to claim an id keeps
the bare team-run id; a later import into another project stores the
task under the deterministic ``<tid>--<project>`` name (numbered
suffixes when even that is taken) and records the bound name in the
manifest entry's ``task_id`` field. Manifest entries stay keyed by the
original team-run id — provenance, dependency edges (translated to the
stored names at write time) and re-imports all resolve through the
recorded binding, and ``imported_revisions``/``shadow_compare`` expose
the stored and the original ids respectively.
"""

import hashlib
import json

from . import contracts, verifier
from .db import record_event, tx
from .errors import Conflict, NotFound

SCHEMA_VERSION = 2
CHECK_VERSION = 1
MANIFEST_EVENT = "teamrun.import"

# team-run kind -> ScopePilot role. A milestone lead lands in the
# scheduler's 'leads' cap bucket via 'pm', the policy-routable role.
_ROLE = {"lead": "pm", "worker": "worker", "critic": "critic"}

# team-run task status -> the closest ScopePilot contract status.
_STATUS = {
    "pending": "proposed",
    "running": "in_progress",
    "needs_review": "verified",
    "accepted": "delivered",
    "closed": "closed",
    "rejected": "deferred",
    "failed": "deferred",
    "abandoned": "deferred",
    "timed_out": "deferred",
    "quota": "deferred",
    "interrupted": "deferred",
}
_TIERS = {"A", "B", "C"}


def _sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _check_id(project_id, argv) -> str:
    """Stable, project- and argv-bound check id: identical check argv
    dedupes to one definition across tasks and re-imports within a
    project, while the same command in another project is a distinct
    row — check_definitions keys globally on (check_id, version), so
    project identity must live inside the id itself."""
    return "teamrun-check-" + _sha256(
        json.dumps([project_id, argv]).encode())[:16]


def _read_ledger(path):
    """Open the ledger read-only exactly once; fail closed on malformed
    JSON, a non-object document, an unsupported schema_version or a
    non-mapping tasks section."""
    try:
        with open(path, "rb") as f:
            raw = f.read()
    except OSError as e:
        raise Conflict(f"{path}: cannot read team-run ledger: {e}") from e
    try:
        doc = json.loads(raw)
    except ValueError as e:
        raise Conflict(f"{path}: malformed team-run ledger: {e}") from e
    if not isinstance(doc, dict):
        raise Conflict(f"{path}: malformed team-run ledger: not an object")
    version = doc.get("schema_version")
    if version != SCHEMA_VERSION:
        raise Conflict(
            f"{path}: unsupported ledger schema_version {version!r}")
    tasks = doc.get("tasks")
    if not isinstance(tasks, dict):
        raise Conflict(f"{path}: malformed team-run ledger: tasks")
    return raw, tasks


def _str_list(value, what, tid):
    if not isinstance(value, list) \
            or any(not isinstance(v, str) for v in value):
        raise Conflict(f"{tid}: {what} must be a list of strings")
    return list(value)


def _map_task(tid, task, goal_revision, project_id):
    """Map one ledger task onto contract columns. Every field the
    importer cannot represent within contracts lands in the manifest
    metadata instead — never the prompt file contents (path only)."""
    if not isinstance(task, dict):
        raise Conflict(f"{tid}: malformed task entry")
    role = _ROLE.get(task.get("kind"))
    if role is None:
        raise Conflict(f"{tid}: unknown task kind {task.get('kind')!r}")
    team = task.get("team") or "default"
    if not isinstance(team, str):
        raise Conflict(f"{tid}: team must be a string")
    status = _STATUS.get(task.get("status"))
    if status is None:
        raise Conflict(
            f"{tid}: unknown task status {task.get('status')!r}")
    tier = task.get("tier")
    if tier is not None and tier not in _TIERS:
        raise Conflict(f"{tid}: unknown tier {tier!r}")
    owns = _str_list(task.get("owns") or [], "owns", tid)
    deps = _str_list(task.get("depends") or [], "depends", tid)
    checks = task.get("required_checks") or []
    if not isinstance(checks, list):
        raise Conflict(f"{tid}: required_checks must be a list")
    argvs = []
    for argv in checks:
        argvs.append(_str_list(argv, "required_checks argv", tid))
        if not argv:
            raise Conflict(f"{tid}: empty required_checks argv")
    review_of = task.get("review_of")
    if review_of is not None and not isinstance(review_of, str):
        raise Conflict(f"{tid}: review_of must be a string")
    deps_all = list(dict.fromkeys(
        deps + ([review_of] if review_of else [])))
    agent = task.get("agent")
    if agent is not None and not isinstance(agent, str):
        raise Conflict(f"{tid}: agent must be a string")
    mapped = {
        "task_id": tid,
        "role": role,
        "backend": "fake",
        "goal_revision": goal_revision,
        "milestone_revision": team,
        "outcome_id": f"teamrun:{team}",
        "base_sha": None,
        "allowed_paths": owns,
        # Pin name@version: a bare id resolves "latest", which a later
        # foreign definition could hijack; the pin binds the dispatch
        # contract to exactly the definition this import wrote.
        "mandatory_checks": [f"{_check_id(project_id, a)}@{CHECK_VERSION}"
                             for a in argvs],
        "dependencies": deps_all,
        "criterion_ids": [],
        # The team-run agent is not a ScopePilot account; a namespaced
        # pool selector preserves it while matching no enrolled account.
        "account_selector": {"mode": "pool",
                             "name": f"teamrun:{agent or 'none'}"},
        "risk": tier or "normal",
        "status": status,
    }
    mapped["digest"] = _sha256(
        json.dumps(mapped, sort_keys=True).encode())
    meta = {
        "kind": task.get("kind"), "agent": agent,
        "model": task.get("model"), "team": team,
        "tr_status": task.get("status"), "tier": tier,
        "review_of": review_of,
        "workspace": task.get("workspace"),
        "prompt_file": task.get("prompt_file"),
        "created": task.get("created"),
    }
    return mapped, argvs, meta


def _topo_order(mapped):
    """Kahn order over dependency edges that stay inside the ledger, so
    every task validates against rows already written in this import;
    edges to tasks outside the ledger are checked against existing
    project rows by validate_dependencies. An in-ledger cycle fails
    closed."""
    deps = {tid: (set(m["dependencies"]) & mapped.keys())
            for tid, m in mapped.items()}
    order = []
    ready = sorted(t for t, d in deps.items() if not d)
    while ready:
        tid = ready.pop(0)
        order.append(tid)
        for other in sorted(deps):
            if tid in deps[other]:
                deps[other].discard(tid)
                if not deps[other]:
                    ready.append(other)
        ready.sort()
    if len(order) != len(mapped):
        raise Conflict("dependency cycle among imported tasks")
    return order


def _latest_task(conn, project_id, tid):
    return conn.execute(
        "SELECT * FROM tasks WHERE task_id=? AND project_id=?"
        " ORDER BY task_revision DESC LIMIT 1",
        (tid, project_id)).fetchone()


def _candidates(tid, project_id):
    """AC-N1 storage-name preference order: the bare team-run id, then
    ``<tid>--<project>`` (legal everywhere a task id travels — ':'
    would read as a cross-project dep and '~' is not a git refname
    char), then numbered suffixes."""
    yield tid
    base = f"{tid}--{project_id}"
    yield base
    for n in range(2, 100):
        yield f"{base}--{n}"


def _resolve_task_ids(conn, project_id, tids, prior_tasks):
    """tid -> the tasks-row id this import binds it to (AC-N1).

    A manifest-recorded ``task_id`` binding is reused verbatim — it is
    the provenance that keeps a re-import attached to the rows the
    earlier import wrote. Otherwise the first candidate with no
    FOREIGN tasks row wins: a free name stores as-is, a name this
    project already holds is accepted (the old-row checks below decide
    whether that is a re-import, a revision or a conflict), and a name
    another project holds falls through to the deterministic
    project-suffixed form, so ledgers sharing task ids coexist.
    """
    stored, used = {}, set()
    for tid in tids:
        entry = prior_tasks.get(tid)
        bound = entry.get("task_id") if isinstance(entry, dict) else None
        if isinstance(bound, str) and bound:
            stored[tid] = bound
            used.add(bound)
            continue
        for cand in _candidates(tid, project_id):
            if cand in used:
                continue
            row = conn.execute(
                "SELECT project_id FROM tasks WHERE task_id=? LIMIT 1",
                (cand,)).fetchone()
            if row is None or row["project_id"] == project_id:
                stored[tid] = cand
                used.add(cand)
                break
        else:
            raise Conflict(f"{tid}: no free task id for import")
    return stored


def _write_rev_before(conn, project_id, tid, event_id):
    """The revision the last task write event for (project, tid) before
    event_id named, else None. Inside one import transaction the
    manifest event is written last, so for a digest-CHANGED manifest
    entry this is the import's own revise — no write for the task can
    sit between the import's and the manifest. For anything else it is
    not evidence of import provenance."""
    for row in conn.execute(
            "SELECT payload FROM events WHERE project_id=? AND kind IN"
            " ('task.proposed','task.revised') AND event_id<?"
            " ORDER BY event_id DESC", (project_id, event_id)):
        try:
            payload = json.loads(row["payload"])
        except ValueError:
            continue
        if payload.get("task_id") == tid:
            rev = payload.get("revision")
            return rev if isinstance(rev, int) else None
    return None


def imported_revisions(conn, project_id):
    """stored task_id -> {task_revision: recorded agent}, plus stored
    task_id -> the revision its latest manifest entry resolved to.

    The keys are the tasks-row ids the import bound — AC-N1: a ledger
    task id another project already held is stored under the
    project-suffixed name its manifest entry records in ``task_id``
    (absent in pre-namespacing manifests, where the stored id IS the
    team-run id). Every consumer joins these keys against tasks rows,
    so they must be the stored names, never the ledger-facing ones.

    Each manifest entry binds the EXACT revision the import created or
    carried — digest equality can never stand in for provenance: a
    manual revision cloning a future import's mapped state matches the
    digest without being import-written (F1). An explicit 'revision'
    recorded by the manifest is authoritative. For older digest-only
    entries the bound revision is resolved from durable write evidence:
    a task's first manifest appearance proves revision 1 (importing
    over a task the import did not create is a Conflict, so the first
    imported revision is always the import's own); an entry unchanged
    from its prior manifest carries the prior resolved revision —
    never a later manual one; a changed entry is proven by the last
    task.proposed/task.revised event for the task before the manifest
    event. Anything unproven binds no revision — fail closed."""
    proven, latest, prior = {}, {}, {}
    for ev in conn.execute(
            "SELECT event_id, payload FROM events WHERE kind=?"
            " AND project_id=? ORDER BY event_id",
            (MANIFEST_EVENT, project_id)):
        try:
            entries = json.loads(ev["payload"]).get("tasks") or {}
        except ValueError:
            continue
        for tid, entry in entries.items():
            entry = entry if isinstance(entry, dict) else {}
            key = entry.get("task_id")
            key = key if isinstance(key, str) and key else tid
            prev = prior.get(key)
            if isinstance(entry.get("revision"), int):
                rev = entry["revision"]
            elif prev is None:
                rev = 1
            elif prev["digest"] == entry.get("digest"):
                rev = prev["rev"]
            else:
                rev = _write_rev_before(conn, project_id, key,
                                        ev["event_id"])
            prior[key] = {"digest": entry.get("digest"), "rev": rev}
            latest[key] = rev
            if isinstance(rev, int):
                proven.setdefault(key, {})[rev] = entry.get("agent")
    return proven, latest


def _prior_manifest(conn, project_id):
    row = conn.execute(
        "SELECT payload FROM events WHERE kind=? AND project_id=?"
        " ORDER BY event_id DESC LIMIT 1",
        (MANIFEST_EVENT, project_id)).fetchone()
    return json.loads(row["payload"]) if row else {}


def import_ledger(conn, ledger_path, *, project_id, now=None):
    """Import one team-run ledger into project_id. Returns a summary
    dict. Raises NotFound for a missing project and Conflict for any
    malformed or unmappable content — always with zero partial writes.
    """
    row = conn.execute(
        "SELECT goal_revision FROM projects WHERE project_id=?",
        (project_id,)).fetchone()
    if row is None:
        raise NotFound(f"project {project_id}")
    goal_revision = row["goal_revision"]
    raw, tasks = _read_ledger(ledger_path)
    ledger_sha = _sha256(raw)
    prior = _prior_manifest(conn, project_id)
    prior_tasks = prior.get("tasks") or {}
    # The revision each prior manifest entry provably bound — carried
    # onto unchanged entries below so a later manual revision is never
    # attributed to the import (F1).
    _, resolved_latest = imported_revisions(conn, project_id)

    mapped, argvs, meta = {}, {}, {}
    for tid, task in tasks.items():
        mapped[tid], argvs[tid], meta[tid] = _map_task(
            tid, task, goal_revision, project_id)
    order = _topo_order(mapped)

    imported, revised, unchanged, checks_defined = [], [], [], []
    bound = {}
    with tx(conn):
        # Inside the write transaction: the bare-name/foreign checks and
        # the rows they guard must be decided on the locked snapshot.
        stored = _resolve_task_ids(conn, project_id, order, prior_tasks)
        # original tid -> stored task_id for dependency translation:
        # this import's bindings plus every prior-manifest binding, so a
        # dep naming a team-run id resolves to the row this project
        # holds even when the dep target is absent from this ledger
        # version. Any other dep name is a literal tasks-row id (e.g. a
        # manual task) or an unknown dep validate_dependencies refuses.
        dep_map = dict(stored)
        for otid, entry in prior_tasks.items():
            if isinstance(entry, dict) and isinstance(
                    entry.get("task_id"), str) and entry["task_id"]:
                dep_map.setdefault(otid, entry["task_id"])
        for tid in order:
            m = mapped[tid]
            s = stored[tid]
            sdeps = [dep_map.get(d, d) for d in m["dependencies"]]
            # Definitions are ensured before the unchanged short-circuit:
            # a deleted row is restored and a foreign row fails closed on
            # every import, not only when a task's mapped state changed.
            for argv in argvs[tid]:
                cid = _check_id(project_id, argv)
                existing = conn.execute(
                    "SELECT project_id, argv FROM check_definitions"
                    " WHERE check_id=? AND version=?",
                    (cid, CHECK_VERSION)).fetchone()
                if existing is not None:
                    # cid derives from (project_id, argv): a row under it
                    # owned by another project or carrying different argv
                    # is a foreign definition. define_check would REPLACE
                    # it, so refuse instead of overwriting or binding it.
                    if existing["project_id"] != project_id \
                            or json.loads(existing["argv"]) != argv:
                        raise Conflict(
                            f"{tid}: check {cid} collides with a foreign"
                            " definition")
                else:
                    verifier.define_check(
                        conn, project_id=project_id, check_id=cid,
                        version=CHECK_VERSION, argv=argv, now=now)
                    checks_defined.append(f"{cid}@{CHECK_VERSION}")
            prev = prior_tasks.get(tid)
            old = _latest_task(conn, project_id, s)
            if old is not None and prev is None:
                raise Conflict(
                    f"{tid}: task exists but was not created by an"
                    " import")
            if old is None and conn.execute(
                    "SELECT 1 FROM tasks WHERE task_id=?",
                    (s,)).fetchone() is not None:
                # tasks keys globally on (task_id, revision): _resolve_
                # task_ids already steered around foreign rows, so a
                # stored name that is still taken means a corrupted
                # binding — fail closed, never an IntegrityError.
                raise Conflict(
                    f"{tid}: task_id already exists in another project")
            if prev is not None and prev.get("digest") == m["digest"]:
                # The entry carries the revision the import chain
                # provably bound — not the live latest, which may be a
                # later manual revision (F1); None when unproven.
                bound[tid] = resolved_latest.get(s)
                unchanged.append(tid)
                continue
            if old is None:
                contracts.add_task(
                    conn, task_id=s, task_revision=1,
                    project_id=project_id, goal_revision=goal_revision,
                    milestone_revision=m["milestone_revision"],
                    outcome_id=m["outcome_id"], role=m["role"],
                    backend=m["backend"],
                    account_selector=m["account_selector"],
                    base_sha=m["base_sha"],
                    allowed_paths=m["allowed_paths"],
                    mandatory_checks=m["mandatory_checks"],
                    dependencies=sdeps,
                    criterion_ids=m["criterion_ids"], now=now)
                revision = 1
                bound[tid] = 1
                imported.append(tid)
            else:
                contracts.validate_dependencies(
                    conn, project_id, s, sdeps)
                # revise_task changes are limited to scalar columns: it
                # eagerly json.loads updated cols for the JSON list
                # fields, so those (plus status, which it pins to
                # 'proposed') are patched on the new revision below.
                revision = contracts.revise_task(
                    conn, s, project_id=project_id, now=now,
                    goal_revision=goal_revision,
                    milestone_revision=m["milestone_revision"],
                    outcome_id=m["outcome_id"], role=m["role"],
                    backend=m["backend"],
                    account_selector=json.dumps(m["account_selector"]),
                    risk=m["risk"])
                conn.execute(
                    "UPDATE tasks SET allowed_paths=?,"
                    " mandatory_checks=?, dependencies=?,"
                    " criterion_ids=? WHERE task_id=?"
                    " AND task_revision=?",
                    (json.dumps(m["allowed_paths"]),
                     json.dumps(m["mandatory_checks"]),
                     json.dumps(sdeps),
                     json.dumps(m["criterion_ids"]), s, revision))
                bound[tid] = revision
                revised.append(tid)
            # add_task writes no risk and pins 'proposed'; revise_task
            # pins 'proposed' too — the mapped ledger state is applied
            # to the live revision in both cases.
            conn.execute(
                "UPDATE tasks SET status=?, risk=? WHERE task_id=?"
                " AND task_revision=?",
                (m["status"], m["risk"], s, revision))
        record_event(
            conn, MANIFEST_EVENT, "coordinator", project_id=project_id,
            payload=json.dumps({
                "ledger_sha256": ledger_sha,
                "project_id": project_id,
                # 'task_id' is the tasks-row id the entry is stored
                # under (AC-N1 — differs from the original team-run id
                # when another project already held it); 'revision'
                # records the exact revision this import
                # created/revised (or the carried provenance for an
                # unchanged entry) — it is what binds provenance, not
                # the digest (F1); absent when unprovable.
                "tasks": {tid: {"digest": mapped[tid]["digest"],
                                "task_id": stored[tid],
                                **({"revision": bound[tid]}
                                   if isinstance(bound.get(tid), int)
                                   else {}),
                                **meta[tid]} for tid in order}}),
            now=now)
    return {"project_id": project_id, "ledger_sha256": ledger_sha,
            "imported": imported, "revised": revised,
            "unchanged": sorted(unchanged),
            "checks_defined": checks_defined,
            "milestones": sorted({m["milestone_revision"]
                                  for m in mapped.values()})}
