import json
import math

from . import notify
import uuid

from .db import record_event, tx
from .errors import Conflict, NotFound
from .scheduler import _contract_fields, packet_digest


def ask(conn, *, project_id, decision_class, owner, options=None,
        recommendation=None, default_action=None, default_authorized=False,
        deadline=None, affected_tasks=(), condition=None, authority_ref=None,
        stop_execution=True, now=None, projected_spend_usd=None, reason=None):
    """Record a decision request. Affected tasks' live attempts move to
    waiting_decision; stop_execution fences and quarantines every live
    attempt on every revision of the task, retaining their slots until
    independent termination evidence exists."""
    known = {"implementation", "technical", "product", "owner",
             "design_flaw", "spend_over_limit"}
    if decision_class not in known:
        raise ValueError(f"unknown decision class: {decision_class}")
    affected_tasks = tuple(affected_tasks)
    qid = f"Q-{uuid.uuid4().hex[:8]}"
    with tx(conn):
        project = conn.execute("SELECT spend_limit_usd FROM projects WHERE project_id=?",
                               (project_id,)).fetchone()
        if project is None:
            raise NotFound(f"project {project_id}")
        owner_question = decision_class == "design_flaw"
        if decision_class == "spend_over_limit":
            if (isinstance(projected_spend_usd, bool) or
                    not isinstance(projected_spend_usd, (int, float)) or
                    not math.isfinite(projected_spend_usd) or projected_spend_usd < 0):
                raise ValueError("projected_spend_usd must be a finite nonnegative number")
            owner_question = projected_spend_usd > project[0]
        if not owner_question and default_action not in {"resume", "hold", "cancel"}:
            raise ValueError("automatic default_action must be resume, hold, or cancel")
        decision_reason = reason or recommendation or "Applied the coordinator default"
        conn.execute(
            "INSERT INTO decisions (question_id, project_id, decision_class,"
            " authority_ref, owner, options, recommendation, default_action,"
            " default_authorized, deadline, affected_tasks, condition,"
            " status, answer, answered_by, answered_at, created_at, reason)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (qid, project_id, decision_class, authority_ref, owner,
             json.dumps(options or []), recommendation, default_action,
             int(default_authorized), deadline, json.dumps(list(affected_tasks)),
             condition, "open" if owner_question else "defaulted",
             None if owner_question else default_action,
             None if owner_question else "coordinator",
             None if owner_question else now, str(now),
             None if owner_question else decision_reason))
        if not owner_question:
            _apply_action(conn, project_id, affected_tasks, default_action,
                          stop_execution, now)
            record_event(conn, "decision.defaulted", "coordinator", project_id=project_id,
                         payload=json.dumps({"question_id": qid, "default": default_action,
                                             "reason": decision_reason}), now=now)
            return qid
        nid = notify.send(conn, "owner_question", {
            "question_id": qid, "project_id": project_id, "class": decision_class,
            "owner": owner, "options": options or [], "recommendation": recommendation,
            "default_action": default_action, "affected_tasks": list(affected_tasks),
            "condition": condition, "projected_spend_usd": projected_spend_usd,
        }, now=now)
        held = {}
        for task_id in affected_tasks:
            _hold_task(conn, task_id, project_id, stop_execution, now)
            conn.execute(
                "UPDATE tasks SET status='waiting' WHERE task_id=? AND project_id=?"
                " AND status IN ('proposed','eligible','reserved',"
                " 'in_progress','verified')", (task_id, project_id))
            # The question holds every non-terminal revision of the task:
            # the ones it just parked plus any already 'waiting' (joint
            # custody — a second question asked on a held task co-holds
            # it, so answering only the first never releases it early).
            held[task_id] = [r[0] for r in conn.execute(
                "SELECT task_revision FROM tasks WHERE task_id=?"
                " AND project_id=? AND status='waiting'"
                " ORDER BY task_revision", (task_id, project_id))]
        record_event(conn, "decision.asked", "coordinator",
                     project_id=project_id,
                     payload=json.dumps({"question_id": qid,
                                         "class": decision_class,
                                         "held_revisions": held}),
                     now=now)
    # Deliver only this question now; the whole queue is the tick's job,
    # so an ask nested near a tick never re-runs a failed command (F6).
    notify.retry(conn, now=now, project_id=project_id,
                 notification_ids={nid})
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


def apply_due_defaults(conn, *, now, project_id=None):
    """Deadline-based defaults: apply only when still authorized; verify
    scope/authority still permits before applying (§4). Notification
    delivery is deliberately NOT flushed here: this helper nests inside
    reconcile and the tick, and the tick's single top-level retry keeps
    each failed notification to one attempt per tick (D-70/F6)."""
    applied = []
    decision_scope = " AND project_id=?" if project_id is not None else ""
    decision_params = (now, project_id) if project_id is not None else (now,)
    rows = conn.execute(
        "SELECT * FROM decisions WHERE status='open' AND decision_class NOT IN ('design_flaw','spend_over_limit') AND deadline IS NOT NULL"
        " AND deadline <= ?" + decision_scope, decision_params).fetchall()
    for q in rows:
        with tx(conn):
            if not q["default_authorized"] or not q["default_action"]:
                continue                      # stays open, work holds
            updated = conn.execute(
                "UPDATE decisions SET status='defaulted',"
                " answer=?, answered_by='deadline-default', answered_at=?"
                " WHERE question_id=? AND project_id=? AND status='open'",
                (q["default_action"], now, q["question_id"], q["project_id"]))
            if updated.rowcount != 1:
                continue
            _apply_action(conn, q["project_id"],
                          json.loads(q["affected_tasks"]),
                          q["default_action"], True, now, question=q)
            record_event(conn, "decision.defaulted", "coordinator",
                         project_id=q["project_id"],
                         payload=json.dumps(
                             {"question_id": q["question_id"],
                              "default": q["default_action"]}), now=now)
            applied.append(q["question_id"])

    attempt_scope = " AND t.project_id=?" if project_id is not None else ""
    attempt_params = (now, project_id) if project_id is not None else (now,)
    overdue = conn.execute(
        "SELECT a.attempt_id FROM attempts a JOIN tasks t"
        " ON t.task_id=a.task_id AND t.task_revision=a.task_revision"
        " WHERE a.deadline_at IS NOT NULL AND a.deadline_at <= ?"
        " AND a.state IN ('reserved','running')" + attempt_scope,
        attempt_params).fetchall()
    now_ts = float(now)
    for candidate in overdue:
        with tx(conn):
            task_scope = " AND t.project_id=?" if project_id is not None else ""
            attempt_params = ((candidate["attempt_id"], now, project_id)
                              if project_id is not None else
                              (candidate["attempt_id"], now))
            attempt = conn.execute(
                "SELECT a.*, t.project_id, t.task_revision"
                " FROM attempts a JOIN tasks t"
                " ON t.task_id=a.task_id"
                " AND t.task_revision=a.task_revision"
                " AND t.active_fence=a.fence"
                " WHERE a.attempt_id=? AND a.deadline_at IS NOT NULL"
                " AND a.deadline_at <= ?"
                " AND a.state IN ('reserved','running')" + task_scope,
                attempt_params).fetchone()
            if attempt is None:
                continue

            attempt_id = attempt["attempt_id"]
            task_id = attempt["task_id"]
            first_ref = f"deadline-extend:{task_id}"
            close_ref = f"deadline-close:{task_id}:{attempt_id}"

            first = conn.execute(
                "SELECT question_id FROM decisions"
                " WHERE authority_ref=?", (first_ref,)).fetchone()
            closed = conn.execute(
                "SELECT question_id FROM decisions"
                " WHERE authority_ref=?", (close_ref,)).fetchone()
            if closed is not None:
                continue

            extended = _extended_deadline(attempt, now_ts)
            if first is None and extended > now_ts:
                task = conn.execute(
                    "SELECT * FROM tasks WHERE task_id=? AND task_revision=?"
                    " AND active_fence=?",
                    (task_id, attempt["task_revision"],
                     attempt["fence"])).fetchone()
                if task is None:
                    continue
                packet = _contract_fields(
                    conn, task, attempt_id=attempt_id,
                    account_id=attempt["account_id"], fence=attempt["fence"],
                    deadline_at=extended)
                new_digest = packet_digest(packet)
                qid = _record_deadline_decision(
                    conn, attempt, authority_ref=first_ref,
                    options=["extend", "close"], action="extend",
                    now=now, deadline_at=extended)
                updated = conn.execute(
                    "UPDATE attempts SET deadline_at=?, packet_digest=?,"
                    " updated_at=?"
                    " WHERE attempt_id=? AND task_revision=? AND fence=?"
                    " AND state IN ('reserved','running')",
                    (extended, new_digest, str(now), attempt_id,
                     attempt["task_revision"], attempt["fence"]))
                if updated.rowcount != 1:
                    raise Conflict(f"attempt {attempt_id} changed during "
                                   "deadline extension")
                conn.execute(
                    "UPDATE dispatch_intents SET packet_digest=?"
                    " WHERE attempt_id=?", (new_digest, attempt_id))
                applied.append(qid)
            else:
                qid = _record_deadline_decision(
                    conn, attempt, authority_ref=close_ref,
                    options=["close"], action="close", now=now)
                _bump(conn, task_id, attempt["task_revision"], now)
                conn.execute(
                    "UPDATE attempts SET state='quarantined', updated_at=?"
                    " WHERE attempt_id=? AND task_revision=? AND fence=?"
                    " AND state IN ('reserved','running')",
                    (str(now), attempt_id, attempt["task_revision"],
                     attempt["fence"]))
                conn.execute(
                    "UPDATE tasks SET status='closed' WHERE task_id=?"
                    " AND task_revision=?",
                    (task_id, attempt["task_revision"]))
                applied.append(qid)
    return applied


def _extended_deadline(attempt, now):
    try:
        deadline = float(attempt["deadline_at"])
        created = float(attempt["created_at"])
        duration = deadline - created
    except (TypeError, ValueError):
        duration = 0.0

    return (min(now + duration, created + 2.0 * duration)
            if duration > 0 else now)


def _record_deadline_decision(conn, attempt, *, authority_ref, options,
                              action, now, deadline_at=None):
    qid = f"Q-{uuid.uuid4().hex[:8]}"
    conn.execute(
        "INSERT INTO decisions (question_id, project_id, decision_class,"
        " authority_ref, owner, options, recommendation, default_action,"
        " default_authorized, deadline, affected_tasks, status, answer,"
        " answered_by, answered_at, created_at)"
        " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (qid, attempt["project_id"], "technical", authority_ref,
         "deadline-default", json.dumps(options), action, action, 1, None,
         json.dumps([attempt["task_id"]]), "defaulted", action,
         "deadline-default", now, str(now)))
    payload = {
        "question_id": qid,
        "attempt_id": attempt["attempt_id"],
        "task_revision": attempt["task_revision"],
        "default": action,
    }
    if deadline_at is not None:
        payload["deadline_at"] = deadline_at
    record_event(conn, "decision.defaulted", "deadline-default",
                 project_id=attempt["project_id"],
                 payload=json.dumps(payload), now=now)
    return qid


def pending(conn, project_id):
    return conn.execute(
        "SELECT * FROM decisions WHERE project_id=? AND status='open'",
        (project_id,)).fetchall()


def _apply_action(conn, project_id, affected_tasks, action,
                  stop_execution, now, question=None):
    """Closed-set default effects (D-70/F2): resume puts held tasks back
    to eligible, hold leaves them waiting with every live attempt fenced
    like a pending question does, cancel closes them and quarantines
    every live attempt on every revision."""
    if action == "hold":
        for task_id in affected_tasks:
            _hold_task(conn, task_id, project_id, stop_execution, now)
            conn.execute(
                "UPDATE tasks SET status='waiting' WHERE task_id=?"
                " AND project_id=? AND status IN ('proposed','eligible',"
                " 'reserved','in_progress','verified','waiting')",
                (task_id, project_id))
    elif action == "cancel":
        for task_id in affected_tasks:
            attempts = conn.execute(
                "SELECT a.attempt_id, a.task_revision FROM attempts a JOIN tasks t"
                " ON a.task_id=t.task_id AND a.task_revision=t.task_revision"
                " WHERE a.task_id=? AND a.project_id=? AND t.project_id=?"
                " AND a.state IN ('reserved','running','waiting_decision')",
                (task_id, project_id, project_id)).fetchall()
            for attempt in attempts:
                _bump(conn, task_id, attempt["task_revision"], now)
                conn.execute("UPDATE attempts SET state='quarantined', updated_at=? WHERE attempt_id=?",
                             (str(now), attempt["attempt_id"]))
            conn.execute("UPDATE tasks SET status='closed' WHERE task_id=? AND project_id=?"
                         " AND status IN ('proposed','eligible','reserved','in_progress','verified','waiting')",
                         (task_id, project_id))
    else:
        _resume(conn, question or {"project_id": project_id,
                                   "affected_tasks": json.dumps(
                                       list(affected_tasks)),
                                   "question_id": None}, now)


def _hold_task(conn, task_id, project_id, stop_execution, now):
    """Park every live attempt of the affected task the same way a
    pending owner question does — each fenced on its own revision row,
    so no attempt on any revision keeps submission authority while the
    task is held (M6C-F2): stop_execution fences and quarantines them
    (slots stay held until independent termination evidence), otherwise
    they move to waiting_decision with their fences intact."""
    atts = conn.execute(
        "SELECT a.attempt_id, a.task_revision FROM attempts a JOIN tasks t"
        " ON a.task_id=t.task_id AND a.task_revision=t.task_revision"
        " WHERE t.task_id=? AND t.project_id=? AND a.project_id=? AND a.state IN"
        " ('reserved','running','waiting_decision')",
        (task_id, project_id, project_id)).fetchall()
    for att in atts:
        if stop_execution:
            _bump(conn, task_id, att["task_revision"], now)
        conn.execute(
            "UPDATE attempts SET state=?, updated_at=? WHERE attempt_id=?",
            ("quarantined" if stop_execution else "waiting_decision",
             str(now), att["attempt_id"]))


def _held_binding(conn, q):
    """The task_id -> {task_revision} set this decision durably held,
    recorded in its decision.asked event when it parked the tasks.
    None means no binding exists — legacy or migrated rows,
    scheduler-escalated spend questions, synthetic defaults — never
    that it held nothing."""
    qid = q["question_id"]
    if not qid:
        return None
    row = conn.execute(
        "SELECT payload FROM events WHERE kind='decision.asked'"
        " AND json_extract(payload, '$.question_id')=?"
        " ORDER BY event_id DESC LIMIT 1", (qid,)).fetchone()
    if row is None:
        return None
    try:
        held = json.loads(row["payload"]).get("held_revisions")
    except ValueError:
        return None
    if not isinstance(held, dict):
        return None
    return {tid: set(revs) for tid, revs in held.items()
            if isinstance(revs, list)}


def _still_held(conn, q, task_id, task_revision):
    """Another open question still holds this revision of the task. A
    bound question holds exactly the revisions it recorded; a question
    with no binding (legacy row, scheduler escalation) fails closed
    and counts as holding every revision of the task — the hold is
    never inferred from timestamps (M6C-F2)."""
    for oq in conn.execute(
            "SELECT question_id, affected_tasks FROM decisions"
            " WHERE project_id=? AND status='open'",
            (q["project_id"],)).fetchall():
        if oq["question_id"] == q["question_id"]:
            continue
        if task_id not in json.loads(oq["affected_tasks"]):
            continue
        bound = _held_binding(conn, oq)
        if bound is None or task_revision in bound.get(task_id, ()):
            return True
    return False


def _resume(conn, q, now):
    """Resume only what this decision durably held: the task's current
    revision goes back to eligible when this question's recorded held
    set names it and no still-open question holds it; the contract/base
    is revalidated on the next reserve (§4). A superseded held revision
    stays parked — dispatch has no revision filter, so reviving it
    would create a reservable zombie whose attempts can never submit —
    and a revision the question never held (created or parked after it
    was asked) is never touched, so an owner answer cannot resume or
    disturb an unrelated successor (M6C-F2).

    A decision with no recorded binding — a legacy or migrated row, a
    scheduler-escalated spend question — cannot prove it held anything,
    so answering it releases nothing and its revisions stay held
    fail-closed; a fresh bound question is the recovery path. The
    synthetic no-question resume of an automatic 'resume' default
    (question_id None) is the decision's own authority, not a released
    hold: it frees the current revision unless an open question still
    holds it."""
    bound = _held_binding(conn, q)
    for task_id in json.loads(q["affected_tasks"]):
        current = conn.execute(
            "SELECT max(task_revision) AS r FROM tasks WHERE task_id=?"
            " AND project_id=?",
            (task_id, q["project_id"])).fetchone()["r"]
        if current is None:
            continue
        if bound is not None:
            held = current in bound.get(task_id, ())
        else:
            # bound=None splits two ways: a real question proves no
            # hold and releases nothing (fail closed); the synthetic
            # no-question default carries its own resume authority.
            held = q["question_id"] is None
        if not held or _still_held(conn, q, task_id, current):
            continue
        conn.execute(
            "UPDATE tasks SET status='eligible' WHERE task_id=? AND project_id=?"
            " AND task_revision=? AND status='waiting'",
            (task_id, q["project_id"], current))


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
