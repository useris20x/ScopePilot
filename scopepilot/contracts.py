import json

from .db import record_event
from .errors import Conflict, NotFound
from .threats import parse_threat_ids


def validate_dependencies(conn, project_id, task_id, deps: list[str]):
    """Reject cross-project deps, unknown deps, and cycles. Every dep must
    name a task revision row in the same project; a cycle is a dep chain
    that returns to task_id."""
    for dep in deps:
        if ":" in dep:
            raise Conflict(f"{task_id}: cross-project dependency {dep}")
        row = conn.execute(
            "SELECT 1 FROM tasks WHERE task_id=? AND project_id=?",
            (dep, project_id)).fetchone()
        if row is None:
            raise Conflict(f"{task_id}: unknown dependency {dep}")
    # cycle check: walk from task_id's deps; revisiting task_id is a cycle
    seen, stack = set(), list(deps)
    while stack:
        cur = stack.pop()
        if cur == task_id:
            raise Conflict(f"{task_id}: dependency cycle")
        if cur in seen:
            continue
        seen.add(cur)
        row = conn.execute(
            "SELECT dependencies FROM tasks WHERE task_id=? AND project_id=?"
            " ORDER BY task_revision DESC LIMIT 1", (cur, project_id)
        ).fetchone()
        if row:
            stack.extend(json.loads(row["dependencies"]))
    return True


def add_task(conn, *, task_id, task_revision, project_id, goal_revision,
             milestone_revision, outcome_id, role, backend, account_selector,
             base_sha=None, allowed_paths=None, mandatory_checks=None,
             dependencies=None, criterion_ids=None, risk=None, threats=None,
             now=None):
    if not outcome_id:
        raise Conflict(f"{task_id}: no outcome or dependency mapping")
    deps = dependencies or []
    validate_dependencies(conn, project_id, task_id, deps)
    if base_sha is None:
        project = conn.execute(
            "SELECT base_sha FROM projects WHERE project_id=?",
            (project_id,)).fetchone()
        if project is not None:
            base_sha = project["base_sha"]
    threat_ids = [] if threats is None else parse_threat_ids(threats)
    conn.execute(
        "INSERT INTO tasks (task_id, task_revision, project_id, goal_revision,"
        " milestone_revision, outcome_id, role, backend, base_sha,"
        " allowed_paths, mandatory_checks, dependencies, criterion_ids,"
        " account_selector, risk, threats, status, created_at)"
        " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'proposed',?)",
        (task_id, task_revision, project_id, goal_revision,
         milestone_revision, outcome_id, role, backend, base_sha,
         json.dumps(allowed_paths or []), json.dumps(mandatory_checks or []),
         json.dumps(deps), json.dumps(criterion_ids or []),
         json.dumps(account_selector), risk if risk is not None else "normal",
         json.dumps(threat_ids), str(now)))
    record_event(conn, "task.proposed", "architect",
                 project_id=project_id,
                 payload=json.dumps({"task_id": task_id,
                                     "revision": task_revision}), now=now)


def approve_plan(conn, project_id, *, milestone_revision, now=None):
    """Plan gate: every proposed task whose deps are known-in-project becomes
    eligible once a plan verdict exists. (Verdict consumption is in gates;
    this enqueues only fully validated slices.)"""
    tasks = conn.execute(
        "SELECT * FROM tasks WHERE project_id=? AND status='proposed'",
        (project_id,)).fetchall()
    promoted = []
    for t in tasks:
        deps = json.loads(t["dependencies"])
        blocked = False
        for dep in deps:
            row = conn.execute(
                "SELECT status FROM tasks WHERE task_id=? AND project_id=?"
                " ORDER BY task_revision DESC LIMIT 1",
                (dep, project_id)).fetchone()
            if row is None or row["status"] in ("deferred", "closed"):
                blocked = True
        if blocked:
            continue
        conn.execute(
            "UPDATE tasks SET status='eligible' WHERE task_id=?"
            " AND task_revision=?",
            (t["task_id"], t["task_revision"]))
        promoted.append(t["task_id"])
    record_event(conn, "plan.approved", "coordinator", project_id=project_id,
                 payload=json.dumps({"milestone_revision": milestone_revision,
                                     "eligible": promoted}), now=now)
    return promoted


def revise_task(conn, task_id, *, project_id, now=None, **changes):
    """A change to scope/criteria/checks creates a new approved revision.
    The old revision's verdicts and evidence bindings go stale because
    they name subject_revision explicitly."""
    old = conn.execute(
        "SELECT * FROM tasks WHERE task_id=? AND project_id=?"
        " ORDER BY task_revision DESC LIMIT 1",
        (task_id, project_id)).fetchone()
    if old is None:
        raise NotFound(f"task {task_id}")
    new_rev = old["task_revision"] + 1
    cols = dict(old)
    cols.update({k: v for k, v in changes.items() if k in cols})
    threats = (parse_threat_ids(changes["threats"])
               if "threats" in changes else json.loads(old["threats"]))
    conn.execute(
        "INSERT INTO tasks (task_id, task_revision, project_id, goal_revision,"
        " milestone_revision, outcome_id, role, backend, base_sha,"
        " allowed_paths, mandatory_checks, dependencies, criterion_ids,"
        " account_selector, risk, threats, status, created_at)"
        " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'proposed',?)",
        (task_id, new_rev, project_id, cols["goal_revision"],
         cols["milestone_revision"], cols["outcome_id"], cols["role"],
         cols["backend"], changes.get("base_sha", cols["base_sha"]),
         json.dumps(changes.get("allowed_paths",
                                json.loads(cols["allowed_paths"]))),
         json.dumps(changes.get("mandatory_checks",
                                json.loads(cols["mandatory_checks"]))),
         json.dumps(changes.get("dependencies",
                                json.loads(cols["dependencies"]))),
         json.dumps(changes.get("criterion_ids",
                                json.loads(cols["criterion_ids"]))),
         cols["account_selector"], cols["risk"], json.dumps(threats),
         str(now)))
    record_event(conn, "task.revised", "architect", project_id=project_id,
                 payload=json.dumps({"task_id": task_id,
                                     "revision": new_rev}), now=now)
    return new_rev
