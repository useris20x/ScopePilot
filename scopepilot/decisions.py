import json
import uuid

from .db import record_event, tx
from .errors import Conflict, NotFound
from .scheduler import release_slots


def ask(conn, *, project_id, decision_class, owner, options=None,
        recommendation=None, default_action=None, default_authorized=False,
        deadline=None, affected_tasks=(), condition=None, authority_ref=None,
        stop_execution=True, now=None):
    """Record a decision request. Affected tasks' live attempts move to
    waiting_decision; when stop_execution is set the attempt is stopped
    first so the slot is released while the decision is pending (§4)."""
    qid = f"Q-{uuid.uuid4().hex[:8]}"
    with tx(conn):
        conn.execute(
            "INSERT INTO decisions (question_id, project_id, decision_class,"
            " authority_ref, owner, options, recommendation, default_action,"
            " default_authorized, deadline, affected_tasks, condition,"
            " status, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?, 'open', ?)",
            (qid, project_id, decision_class, authority_ref, owner,
             json.dumps(options or []), recommendation, default_action,
             int(default_authorized), deadline,
             json.dumps(list(affected_tasks)), condition, str(now)))
        for task_id in affected_tasks:
            att = conn.execute(
                "SELECT * FROM attempts a JOIN tasks t"
                " ON a.task_id=t.task_id AND a.task_revision=t.task_revision"
                " WHERE t.task_id=? AND a.state IN"
                " ('reserved','running','quarantined')"
                " ORDER BY a.created_at DESC LIMIT 1",
                (task_id,)).fetchone()
            if att is not None:
                if stop_execution:
                    _bump(conn, task_id, att["task_revision"], now)
                    release_slots(conn, att["attempt_id"])
                conn.execute(
                    "UPDATE attempts SET state=?, updated_at=?"
                    " WHERE attempt_id=?",
                    ("stopped" if stop_execution else "waiting_decision",
                     str(now), att["attempt_id"]))
            conn.execute(
                "UPDATE tasks SET status='waiting' WHERE task_id=?"
                " AND status IN ('proposed','eligible','reserved',"
                " 'in_progress','verified')", (task_id,))
        record_event(conn, "decision.asked", "coordinator",
                     project_id=project_id,
                     payload=json.dumps({"question_id": qid,
                                         "class": decision_class}),
                     now=now)
    return qid


def answer(conn, question_id, *, text, answered_by, now=None):
    with tx(conn):
        q = _q(conn, question_id)
        if q["status"] != "open":
            # a late answer is a new decision against the current revision
            raise Conflict(f"{question_id} already {q['status']}")
        conn.execute(
            "UPDATE decisions SET status='answered', answer=?,"
            " answered_by=?, answered_at=? WHERE question_id=?",
            (text, answered_by, now, question_id))
        _resume(conn, q, now)
        record_event(conn, "decision.answered", answered_by,
                     project_id=q["project_id"],
                     payload=json.dumps({"question_id": question_id}),
                     now=now)


def apply_due_defaults(conn, *, now):
    """Deadline-based defaults: apply only when still authorized; verify
    scope/authority still permits before applying (§4)."""
    applied = []
    rows = conn.execute(
        "SELECT * FROM decisions WHERE status='open' AND deadline IS NOT NULL"
        " AND deadline <= ?", (now,)).fetchall()
    for q in rows:
        with tx(conn):
            if not q["default_authorized"] or not q["default_action"]:
                continue                      # stays open, work holds
            conn.execute(
                "UPDATE decisions SET status='defaulted',"
                " answer=?, answered_by='deadline-default', answered_at=?"
                " WHERE question_id=?",
                (q["default_action"], now, q["question_id"]))
            _resume(conn, q, now)
            record_event(conn, "decision.defaulted", "coordinator",
                         project_id=q["project_id"],
                         payload=json.dumps(
                             {"question_id": q["question_id"],
                              "default": q["default_action"]}), now=now)
            applied.append(q["question_id"])
    return applied


def pending(conn, project_id):
    return conn.execute(
        "SELECT * FROM decisions WHERE project_id=? AND status='open'",
        (project_id,)).fetchall()


def _resume(conn, q, now):
    """Resume through successor attempts: task goes back to eligible; the
    contract/base is revalidated on the next reserve (§4)."""
    for task_id in json.loads(q["affected_tasks"]):
        conn.execute(
            "UPDATE tasks SET status='eligible' WHERE task_id=?"
            " AND status='waiting'", (task_id,))


def _bump(conn, task_id, task_revision, now):
    cur = conn.execute(
        "INSERT INTO fences (created_at) VALUES (?)", (str(now),))
    conn.execute(
        "UPDATE tasks SET active_fence=? WHERE task_id=? AND task_revision=?",
        (cur.lastrowid, task_id, task_revision))


def _q(conn, question_id):
    row = conn.execute(
        "SELECT * FROM decisions WHERE question_id=?", (question_id,)
    ).fetchone()
    if row is None:
        raise NotFound(f"decision {question_id}")
    return row
