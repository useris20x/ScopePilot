import json
import math

from . import notify
import uuid

from .clock import Clock
from .db import record_event, tx
from .errors import Conflict, NotFound
from .scheduler import _contract_fields, packet_digest


def ask(conn, *, project_id, decision_class, owner, options=None,
        recommendation=None, default_action=None, default_authorized=False,
        deadline=None, affected_tasks=(), condition=None, authority_ref=None,
        stop_execution=True, now=None, projected_spend_usd=None, reason=None):
    """Record a decision request. An owner question has exactly one
    subject fixed at creation (D-99/D-104) and is bound at creation to
    exactly one live hold — immutably (D-108): a design_flaw question
    binds the current revision of its one subject task when the
    question can hold it — a live revision it parks under a fresh hold
    generation, or one already waiting under a live hold where it
    takes joint custody of that hold_id. A revision already waiting
    under NO live hold is never adopted (D-113): whatever any legacy
    question looks like, answered or not, no hold is created or
    inferred — migration 9 is the only path that gave pre-existing
    waits a generation-1 hold. Else the subject is the task itself
    — waiting is never a binding, and no authority is inferred from
    legacy rows — or the project when no task is named. Creation is
    refused only when no single subject exists (several tasks named,
    or a named task that does not exist). A spend_over_limit question
    binds only the dispatch it gates — never a hold — and parks
    nothing; a question created without a live hold binds nothing and
    can never release anything. A bound revision's live attempts move
    to waiting_decision, or are fenced and quarantined under
    stop_execution, retaining their slots until independent
    termination evidence exists."""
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
        subject = subject_task = subject_rev = None
        hold_id = None
        if owner_question and decision_class == "design_flaw":
            # D-99/D-104 + D-108: the question's single subject and its
            # hold binding are both fixed at creation — the most
            # specific thing it is about. Naming one task, it is the
            # task's current revision when the question can actually
            # hold it: a live revision it parks under a fresh hold
            # generation, or one already waiting under a live hold,
            # where it takes joint custody of that hold_id. A revision
            # already waiting under no live hold is never adopted
            # (D-113): a hold is never created or inferred at ask time
            # for a waiting revision, whatever any legacy question
            # looks like — answered or not — so the subject is the
            # task itself, which parks nothing and binds no hold; with
            # no task named the subject is the project. Two tasks name
            # two candidate subjects no single subject covers, and a
            # named task that does not exist has no subject at all —
            # both refused rather than recording a null subject id.
            if len(set(affected_tasks)) > 1:
                raise ValueError(
                    "a design_flaw question takes exactly one subject task")
            if affected_tasks:
                (subject_task,) = set(affected_tasks)
                cur = conn.execute(
                    "SELECT task_revision,status FROM tasks"
                    " WHERE task_id=? AND project_id=?"
                    " ORDER BY task_revision DESC LIMIT 1",
                    (subject_task, project_id)).fetchone()
                if cur is None:
                    raise ValueError(
                        "a design_flaw question has no subject: the"
                        " task does not exist")
                if cur["status"] in ('proposed', 'eligible', 'reserved',
                                     'in_progress', 'verified'):
                    subject_rev = cur["task_revision"]
                    subject = {"kind": "revision",
                               "id": _rev_id(subject_task, subject_rev)}
                    # a fresh park: one more than the highest previous
                    # generation, never reusing a released hold — any
                    # stale live hold on the non-waiting revision is
                    # ended as spent
                    hold_id = _new_hold(conn, project_id, subject_task,
                                        subject_rev, now)
                elif cur["status"] == 'waiting':
                    live = _live_hold(conn, project_id, subject_task,
                                      cur["task_revision"])
                    if live is not None:
                        # joint custody of the revision's live hold —
                        # the same immutable hold_id (D-108)
                        subject_rev = cur["task_revision"]
                        subject = {"kind": "revision",
                                   "id": _rev_id(subject_task, subject_rev)}
                        hold_id = live["hold_id"]
                    else:
                        # D-113: a revision already waiting under no
                        # live hold is never adopted — whatever any
                        # legacy question looks like, answered or not.
                        # The question binds nothing and can never
                        # release anything; migration 9 is the only
                        # path that gave pre-existing waits a hold.
                        subject = {"kind": "task", "id": subject_task}
                else:
                    subject = {"kind": "task", "id": subject_task}
            else:
                subject = {"kind": "project", "id": project_id}
        elif owner_question and decision_class == "spend_over_limit":
            # spend_over_limit: the single fixed subject is the gated
            # dispatch — its concrete refused-dispatch identity, or
            # this question's own id for a manual ask naming none
            # (D-104: the subject id is never null). It parks nothing,
            # binds no hold and no revision.
            subject = {"kind": "dispatch", "id": authority_ref or qid}
        decision_reason = reason or recommendation or "Applied the coordinator default"
        conn.execute(
            "INSERT INTO decisions (question_id, project_id, decision_class,"
            " authority_ref, owner, options, recommendation, default_action,"
            " default_authorized, deadline, affected_tasks, condition,"
            " status, answer, answered_by, answered_at, created_at, reason,"
            " hold_id)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (qid, project_id, decision_class, authority_ref, owner,
             json.dumps(options or []), recommendation, default_action,
             int(default_authorized), deadline, json.dumps(list(affected_tasks)),
             condition, "open" if owner_question else "defaulted",
             None if owner_question else default_action,
             None if owner_question else "coordinator",
             None if owner_question else now, str(now),
             None if owner_question else decision_reason, hold_id))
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
        if decision_class == "spend_over_limit":
            # D-99/D-104: a spend refusal parks nothing — the task
            # stays eligible so a raised limit can dispatch it next
            # pass — so the bound set is empty and the answer can
            # never alter revision state (M6C-SPEND/F4).
            for task_id in affected_tasks:
                held[task_id] = []
        else:
            # D-104: the question parks exactly its subject revision.
            # Parking any other revision would strand it — bound to
            # no question, it could never be released — and fencing
            # another revision's attempts would hold work the question
            # does not own (M6D-BIND/F2). A 'task' or 'project'
            # subject binds no revision and parks nothing. Joint
            # custody of an already-waiting revision parks it again
            # nowhere: the hold row the question bound at creation is
            # the only release authority (D-108).
            if subject_rev is not None:
                _hold_task(conn, subject_task, project_id,
                           stop_execution, now,
                           task_revision=subject_rev)
                conn.execute(
                    "UPDATE tasks SET status='waiting' WHERE task_id=?"
                    " AND project_id=? AND task_revision=? AND status IN"
                    " ('proposed','eligible','reserved','in_progress',"
                    " 'verified')",
                    (subject_task, project_id, subject_rev))
                held[subject_task] = [subject_rev]
            elif subject_task is not None:
                held[subject_task] = []
        record_event(conn, "decision.asked", "coordinator",
                     project_id=project_id,
                     payload=json.dumps({"question_id": qid,
                                         "class": decision_class,
                                         "subject": subject,
                                         "hold_id": hold_id,
                                         "held_revisions": held}),
                     now=now)
    # Deliver only this question now; the whole queue is the tick's job,
    # so an ask nested near a tick never re-runs a failed command (F6).
    notify.retry(conn, now=now, project_id=project_id,
                 notification_ids={nid})
    return qid


def answer(conn, question_id, *, text, answered_by, now=None):
    """Record an answer exactly once (D-99): the timestamp is mandatory
    and defaults to the real clock when omitted, and the write is
    compare-and-set on answered_at IS NULL, so a repeated answer is
    refused and the first is preserved — including when the first was
    recorded without an explicit now (M6C-REVISIONS/F3)."""
    if now is None:
        now = Clock().now()
    with tx(conn):
        q = _q(conn, question_id)
        if q["answered_at"] is not None:
            # answered once already; an 'open' row here is retained by
            # an undischarged fail-closed hold
            raise Conflict(f"{question_id} already answered")
        if q["status"] != "open":
            # a late answer is a new decision against the current revision
            raise Conflict(f"{question_id} already {q['status']}")
        subject = _subject(conn, q)
        retained = {}
        if subject is None or (q["hold_id"] is None
                               and subject["kind"] == "revision"):
            # an unbound row — legacy, migrated, or recorded before
            # bindings existed — can never prove what it held, so the
            # answer releases nothing and every still-waiting revision
            # stays held, visibly, until an explicit bound release
            # discharges it (D-108, M6C-REVISIONS/F1)
            retained = _waiting_revisions(
                conn, q["project_id"], json.loads(q["affected_tasks"]))
        cur = conn.execute(
            "UPDATE decisions SET status=?, answer=?,"
            " answered_by=?, answered_at=?"
            " WHERE question_id=? AND status='open'"
            " AND answered_at IS NULL",
            ("open" if retained else "answered",
             text, answered_by, now, question_id))
        if cur.rowcount != 1:
            raise Conflict(f"{question_id} already answered")
        payload = {"question_id": question_id}
        if retained:
            payload["retained_holds"] = retained
        record_event(conn, "decision.answered", answered_by,
                     project_id=q["project_id"],
                     payload=json.dumps(payload), now=now)
        if q["hold_id"] is not None:
            # D-108: an answer re-evaluates only its own hold — the one
            # hold_id the question was immutably bound to at creation.
            # A 'dispatch', 'task' or 'project' subject binds no hold:
            # its answer never alters any revision's state (D-99/D-104,
            # M6C-SPEND/F4), and an unbound row can never release
            # anything.
            _evaluate_hold(conn, q["hold_id"], now)
        _settle_retained(conn, q["project_id"])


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
        "SELECT * FROM decisions WHERE status='open' AND answered_at IS NULL AND decision_class NOT IN ('design_flaw','spend_over_limit') AND deadline IS NOT NULL"
        " AND deadline <= ?" + decision_scope, decision_params).fetchall()
    for q in rows:
        with tx(conn):
            if not q["default_authorized"] or not q["default_action"]:
                continue                      # stays open, work holds
            updated = conn.execute(
                "UPDATE decisions SET answer=?,"
                " answered_by='deadline-default', answered_at=?"
                " WHERE question_id=? AND project_id=?"
                " AND status='open' AND answered_at IS NULL",
                (q["default_action"], now, q["question_id"], q["project_id"]))
            if updated.rowcount != 1:
                continue
            _apply_action(conn, q["project_id"],
                          json.loads(q["affected_tasks"]),
                          q["default_action"], True, now, question=q)
            retained = {}
            if _subject(conn, q) is None:
                # same fail-closed rule as an owner answer: an unbound
                # row whose default could not discharge its holds stays
                # open — answered, visible and still holding — rather
                # than vanishing into 'defaulted' (M6C-REVISIONS/F1)
                retained = _waiting_revisions(
                    conn, q["project_id"],
                    json.loads(q["affected_tasks"]))
            if not retained:
                conn.execute(
                    "UPDATE decisions SET status='defaulted'"
                    " WHERE question_id=?", (q["question_id"],))
            payload = {"question_id": q["question_id"],
                       "default": q["default_action"]}
            if retained:
                payload["retained_holds"] = retained
            record_event(conn, "decision.defaulted", "coordinator",
                         project_id=q["project_id"],
                         payload=json.dumps(payload), now=now)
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
                _close_rev_holds(conn, attempt["project_id"], task_id,
                                 attempt["task_revision"], now)
                conn.execute(
                    "UPDATE tasks SET status='closed' WHERE task_id=?"
                    " AND task_revision=?",
                    (task_id, attempt["task_revision"]))
                _settle_retained(conn, attempt["project_id"])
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
            parked = [r[0] for r in conn.execute(
                "SELECT task_revision FROM tasks WHERE task_id=?"
                " AND project_id=? AND status IN ('proposed','eligible',"
                " 'reserved','in_progress','verified')",
                (task_id, project_id))]
            _hold_task(conn, task_id, project_id, stop_execution, now)
            conn.execute(
                "UPDATE tasks SET status='waiting' WHERE task_id=?"
                " AND project_id=? AND status IN ('proposed','eligible',"
                " 'reserved','in_progress','verified','waiting')",
                (task_id, project_id))
            for rev in parked:
                # each live revision this default just parked ends any
                # stale live hold generation hanging on it — the
                # coordinator's own hold is bound to no question and
                # old answered bindings can never release it
                # (D-105/D-106/D-108)
                _close_rev_holds(conn, project_id, task_id, rev, now)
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
            conn.execute(
                "UPDATE holds SET ended_at=? WHERE project_id=?"
                " AND task_id=? AND released_at IS NULL"
                " AND ended_at IS NULL",
                (now, project_id, task_id))
            conn.execute("UPDATE tasks SET status='closed' WHERE task_id=? AND project_id=?"
                         " AND status IN ('proposed','eligible','reserved','in_progress','verified','waiting')",
                         (task_id, project_id))
    else:
        if question is not None and question["question_id"]:
            # a real question's resume default is its own answer: it
            # re-evaluates only the hold it was bound to (D-108). An
            # unbound row can never release anything.
            if question["hold_id"] is not None:
                _evaluate_hold(conn, question["hold_id"], now)
        else:
            _resume(conn, {"project_id": project_id,
                           "affected_tasks": json.dumps(
                               list(affected_tasks)),
                           "question_id": None}, now)
    _settle_retained(conn, project_id)


def _hold_task(conn, task_id, project_id, stop_execution, now,
               task_revision=None):
    """Park live attempts the same way a pending owner question does —
    each fenced on its own revision row (M6C-F2): stop_execution fences
    and quarantines them (slots stay held until independent termination
    evidence), otherwise they move to waiting_decision with their
    fences intact. task_revision scopes the hold to the one revision a
    question durably binds (D-104); None — the coordinator's
    whole-task default actions — holds every live attempt of the
    task."""
    scope = " AND a.task_revision=?" if task_revision is not None else ""
    params = ((task_id, project_id, project_id, task_revision)
              if task_revision is not None
              else (task_id, project_id, project_id))
    atts = conn.execute(
        "SELECT a.attempt_id, a.task_revision FROM attempts a JOIN tasks t"
        " ON a.task_id=t.task_id AND a.task_revision=t.task_revision"
        " WHERE t.task_id=? AND t.project_id=? AND a.project_id=? AND a.state IN"
        " ('reserved','running','waiting_decision')" + scope,
        params).fetchall()
    for att in atts:
        if stop_execution:
            _bump(conn, task_id, att["task_revision"], now)
        conn.execute(
            "UPDATE attempts SET state=?, updated_at=? WHERE attempt_id=?",
            ("quarantined" if stop_execution else "waiting_decision",
             str(now), att["attempt_id"]))


def _subject(conn, q):
    """The question's single fixed subject — {"kind", "id"} — recorded
    in its decision.asked event at creation (D-99/D-104). A 'revision'
    subject names the one revision id the question binds and may
    release; 'dispatch', 'task' and 'project' subjects bind no
    revision and park nothing. None means no subject exists — legacy
    or migrated rows, synthetic defaults — never that the question
    bound nothing."""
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
        subject = json.loads(row["payload"]).get("subject")
    except ValueError:
        return None
    if not isinstance(subject, dict):
        return None
    kind = subject.get("kind")
    sid = subject.get("id")
    if not isinstance(kind, str) or (
            sid is not None and not isinstance(sid, (str, int))):
        return None
    return {"kind": kind, "id": sid}


def _waiting_revisions(conn, project_id, task_ids):
    """The still-waiting revisions of the given tasks — the provable
    scope of a hold that carries no recorded binding."""
    held = {}
    for task_id in task_ids:
        revs = [r[0] for r in conn.execute(
            "SELECT task_revision FROM tasks WHERE task_id=?"
            " AND project_id=? AND status='waiting'"
            " ORDER BY task_revision", (task_id, project_id))]
        if revs:
            held[task_id] = revs
    return held


def _retained_holds(conn, q):
    """The task_id -> {task_revision} latch of an answered row kept
    open by an undischarged fail-closed hold, recorded in its
    decision.answered/decision.defaulted event when the resolution
    could not prove what it held. None means the latch is missing —
    the row then keeps holding every waiting revision of its affected
    tasks, never less."""
    qid = q["question_id"]
    if not qid:
        return None
    row = conn.execute(
        "SELECT payload FROM events WHERE kind IN"
        " ('decision.answered','decision.defaulted')"
        " AND json_extract(payload, '$.question_id')=?"
        " ORDER BY event_id DESC LIMIT 1", (qid,)).fetchone()
    if row is None:
        return None
    try:
        retained = json.loads(row["payload"]).get("retained_holds")
    except ValueError:
        return None
    if not isinstance(retained, dict):
        return None
    return {tid: set(revs) for tid, revs in retained.items()
            if isinstance(revs, list)}


def _settle_retained(conn, project_id):
    """Discharge answered rows kept open by a retained hold once every
    latched revision has left 'waiting' — released through an explicit
    bound question or closed. Until then the row stays open: visible
    in the owner questions and still holding fail-closed
    (M6C-REVISIONS/F1)."""
    rows = conn.execute(
        "SELECT question_id, affected_tasks FROM decisions"
        " WHERE project_id=? AND status='open'"
        " AND answered_at IS NOT NULL", (project_id,)).fetchall()
    for row in rows:
        retained = _retained_holds(conn, row)
        remaining = False
        for task_id in json.loads(row["affected_tasks"]):
            scope = (None if retained is None
                     else retained.get(task_id, ()))
            waiting = conn.execute(
                "SELECT task_revision FROM tasks WHERE task_id=?"
                " AND project_id=? AND status='waiting'",
                (task_id, project_id)).fetchall()
            if any(scope is None or r[0] in scope for r in waiting):
                remaining = True
                break
        if not remaining:
            conn.execute(
                "UPDATE decisions SET status=CASE"
                " WHEN answered_by='deadline-default' THEN 'defaulted'"
                " ELSE 'answered' END"
                " WHERE question_id=? AND status='open'"
                " AND answered_at IS NOT NULL", (row["question_id"],))


def _rev_id(task_id, task_revision):
    """The single subject id of a task revision (D-99)."""
    return f"{task_id}:{task_revision}"


def _row_holds(conn, row, task_id, task_revision):
    """Whether an OPEN decision row gates this revision of the task.
    Under D-115 the revision's live hold alone decides: an unanswered
    question bound to a live hold on exactly this revision grips it
    until that hold is released or ended — the grip dies with the
    hold (D-108), and the check reads the hold row directly so a
    migration-9 binding (which has no recorded subject) grips exactly
    like an ask-time one. A row bound to nothing — legacy, migrated
    already-answered, spend, or recorded before bindings existed —
    never gates eligibility and never releases anything, and neither
    does an answered row still open on a retained latch: the latch is
    visibility, not authority (M6C-REVISIONS/F1+F4)."""
    if row["answered_at"] is not None or row["hold_id"] is None:
        return False
    return conn.execute(
        "SELECT 1 FROM holds WHERE hold_id=? AND task_id=?"
        " AND task_revision=? AND released_at IS NULL"
        " AND ended_at IS NULL",
        (row["hold_id"], task_id,
         task_revision)).fetchone() is not None


def _live_hold(conn, project_id, task_id, task_revision):
    """The revision's one live hold row — the hold neither released nor
    ended — or None. There is at most one: _new_hold ends every stale
    live hold on the revision before starting a new generation, and the
    tasks trigger ends it the moment the revision leaves 'waiting'
    (D-108)."""
    return conn.execute(
        "SELECT * FROM holds WHERE project_id=? AND task_id=?"
        " AND task_revision=? AND released_at IS NULL"
        " AND ended_at IS NULL"
        " ORDER BY generation DESC LIMIT 1",
        (project_id, task_id, task_revision)).fetchone()


def _hold_live(conn, hold_id):
    """Whether the hold row is still live — neither released nor
    ended."""
    return conn.execute(
        "SELECT 1 FROM holds WHERE hold_id=? AND released_at IS NULL"
        " AND ended_at IS NULL", (hold_id,)).fetchone() is not None


def _new_hold(conn, project_id, task_id, task_revision, now):
    """Open a new hold generation on the revision and return its
    hold_id. Generation is one more than the highest previous
    generation — monotonic, never reusing a released hold — and any
    stale live hold left on the revision is ended first: ended, never
    released, so its bound questions' answered state can never arm a
    later, unrelated wait (D-105/D-106 subsumed by D-108's durable
    rows)."""
    conn.execute(
        "UPDATE holds SET ended_at=? WHERE project_id=? AND task_id=?"
        " AND task_revision=? AND released_at IS NULL"
        " AND ended_at IS NULL",
        (now, project_id, task_id, task_revision))
    prev = conn.execute(
        "SELECT max(generation) AS g FROM holds WHERE project_id=?"
        " AND task_id=? AND task_revision=?",
        (project_id, task_id, task_revision)).fetchone()["g"]
    cur = conn.execute(
        "INSERT INTO holds (project_id, task_id, task_revision,"
        " revision_id, generation, created_at, released_at, ended_at)"
        " VALUES (?,?,?,?,?,?,NULL,NULL)",
        (project_id, task_id, task_revision,
         _rev_id(task_id, task_revision), (prev or 0) + 1, str(now)))
    return cur.lastrowid


def _close_rev_holds(conn, project_id, task_id, task_revision, now):
    """End every live hold on the revision without releasing it — the
    revision is leaving circulation another way (closed, cancelled,
    re-parked under coordinator authority). Ended, never released:
    released_at is only ever set by _evaluate_hold once every bound
    question is answered (D-108)."""
    conn.execute(
        "UPDATE holds SET ended_at=? WHERE project_id=? AND task_id=?"
        " AND task_revision=? AND released_at IS NULL"
        " AND ended_at IS NULL",
        (now, project_id, task_id, task_revision))


def _bound_question_ids(conn, hold_id):
    """The questions immutably bound to this hold at creation (D-108).
    A cancelled question no longer blocks release, matching the rule
    that a cancelled row never held anything."""
    return [r[0] for r in conn.execute(
        "SELECT question_id FROM decisions WHERE hold_id=?"
        " AND status != 'cancelled'", (hold_id,)).fetchall()]


def _unanswered_hold(conn, project_id, task_id, task_revision):
    """An open, still-unanswered question gates the revision only
    through a live hold it is bound to on exactly this revision —
    which the revision's own live-hold check already covers, so the
    scan stays only as a guard should two generations ever be live.
    Unbound rows never gate (D-115), and answered rows — including
    retained latches — never block a bound release: an explicit bound
    release is exactly what discharges them
    (D-99, M6C-REVISIONS/F1+F4)."""
    for oq in conn.execute(
            "SELECT question_id, affected_tasks, answered_at, hold_id"
            " FROM decisions"
            " WHERE project_id=? AND status='open'"
            " AND answered_at IS NULL", (project_id,)).fetchall():
        if task_id not in json.loads(oq["affected_tasks"]):
            continue
        if _row_holds(conn, oq, task_id, task_revision):
            return True
    return False


def _evaluate_hold(conn, hold_id, now):
    """Once-only conditional release of exactly one hold (D-108): when
    every question bound to the hold is answered, the hold is released
    — the compare-and-set on released_at IS NULL makes a second
    evaluation a no-op — and the held revision returns to eligible
    unless an unanswered question still holds it. A hold whose wait
    episode ended another way carries ended_at and can never be
    released: its bound questions' answers arrive too late to arm
    anything, including a later unrelated wait of the same revision.
    A superseded revision's hold ends without being released.
    The bound answer only triggers the check; release authority is the
    hold row itself — historical answers to questions bound to other
    (or no) holds are never in the set."""
    hold = conn.execute(
        "SELECT * FROM holds WHERE hold_id=?", (hold_id,)).fetchone()
    if (hold is None or hold["released_at"] is not None
            or hold["ended_at"] is not None):
        return
    bound = _bound_question_ids(conn, hold_id)
    pending = conn.execute(
        "SELECT 1 FROM live_bound_questions WHERE hold_id=?",
        (hold_id,)).fetchone()
    if not bound or pending is not None:
        return
    # The answer and this current-revision check share the caller's write
    # transaction, so inserting a successor cannot race the disposition.
    current = conn.execute(
        "SELECT max(task_revision) AS r FROM tasks WHERE task_id=?"
        " AND project_id=?", (hold["task_id"], hold["project_id"])
    ).fetchone()["r"]
    if current != hold["task_revision"]:
        conn.execute(
            "UPDATE holds SET ended_at=? WHERE hold_id=?"
            " AND released_at IS NULL AND ended_at IS NULL", (now, hold_id))
        return
    cur = conn.execute(
        "UPDATE holds SET released_at=? WHERE hold_id=?"
        " AND released_at IS NULL AND ended_at IS NULL",
        (now, hold_id))
    if not cur.rowcount:
        return
    task_id = hold["task_id"]
    task_revision = hold["task_revision"]
    project_id = hold["project_id"]
    released = False
    current = conn.execute(
        "SELECT max(task_revision) AS r FROM tasks WHERE task_id=?"
        " AND project_id=?", (task_id, project_id)).fetchone()["r"]
    if (current == task_revision
            and _live_hold(conn, project_id, task_id, task_revision)
            is None
            and not _unanswered_hold(conn, project_id, task_id,
                                     task_revision)):
        cur = conn.execute(
            "UPDATE tasks SET status='eligible' WHERE task_id=?"
            " AND project_id=? AND task_revision=? AND status='waiting'",
            (task_id, project_id, task_revision))
        released = bool(cur.rowcount)
    record_event(conn, "decision.release", "coordinator",
                 project_id=project_id,
                 payload=json.dumps(
                     {"hold_id": hold_id,
                      "task_id": task_id,
                      "task_revision": task_revision,
                      "revision": _rev_id(task_id, task_revision),
                      "questions": bound,
                      "released": released}), now=now)


def _still_held(conn, q, project_id, task_id, task_revision):
    """An open hold claim still grips this revision of the task: a
    live hold row on it, or an open unanswered question bound to a
    live hold on exactly this revision (D-108/D-115). An unbound or
    retained row never gates eligibility — the coordinator's own
    resume authority discharges a hold-less wait. `q` — a question
    row or None — is excluded: the caller's own row never blocks its
    own release path."""
    if _live_hold(conn, project_id, task_id, task_revision) is not None:
        return True
    for oq in conn.execute(
            "SELECT question_id, affected_tasks, answered_at, hold_id"
            " FROM decisions"
            " WHERE project_id=? AND status='open'",
            (project_id,)).fetchall():
        if q is not None and oq["question_id"] == q["question_id"]:
            continue
        if task_id not in json.loads(oq["affected_tasks"]):
            continue
        if _row_holds(conn, oq, task_id, task_revision):
            return True
    return False


def _resume(conn, q, now):
    """The coordinator's own resume authority — the synthetic
    no-question default (question_id None), not a released hold: the
    task's current revision goes back to eligible unless an open hold
    claim — a live hold row or an unanswered question bound to one —
    still grips it; an unbound or retained row never gates
    eligibility (D-108/D-115, M6C-REVISIONS/F1). Releasing ends the
    revision's live hold generations too, so questions bound to them
    can never release a later, unrelated wait. A superseded revision
    stays parked: dispatch has no revision filter, so reviving it
    would create a reservable zombie whose attempts can never submit
    (M6C-F2). The contract/base is revalidated on the next reserve
    (§4)."""
    for task_id in json.loads(q["affected_tasks"]):
        current = conn.execute(
            "SELECT max(task_revision) AS r FROM tasks WHERE task_id=?"
            " AND project_id=?",
            (task_id, q["project_id"])).fetchone()["r"]
        if current is None:
            continue
        if _still_held(conn, q, q["project_id"], task_id, current):
            continue
        # the coordinator's own authority ends the wait episode: close
        # its live hold generation first so questions bound to it can
        # never release a later, unrelated wait (D-108)
        _close_rev_holds(conn, q["project_id"], task_id, current, now)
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
