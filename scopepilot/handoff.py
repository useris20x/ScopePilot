import json

from .db import record_event, tx
from .errors import Conflict, NotFound
from .scheduler import (new_attempt_id, packet_digest, release_slots)


def handoff(conn, *, attempt_id, to_backend, reason, checkpoint_sha=None,
            now=None):
    """§6.3: stop/fence the source attempt, free its slot, and create a
    queued successor under a new fence with an isolated workspace claim.
    The successor becomes 'reserved' on attach (supervised launch is
    operator-driven)."""
    with tx(conn):
        att = conn.execute(
            "SELECT * FROM attempts WHERE attempt_id=?", (attempt_id,)
        ).fetchone()
        if att is None:
            raise NotFound(f"attempt {attempt_id}")
        if att["state"] not in ("reserved", "running", "waiting_decision",
                                "quarantined"):
            raise Conflict(f"cannot hand off attempt in {att['state']}")
        cur = conn.execute(
            "INSERT INTO fences (created_at) VALUES (?)", (str(now),))
        fence = cur.lastrowid
        conn.execute(
            "UPDATE tasks SET active_fence=?, status='eligible'"
            " WHERE task_id=? AND task_revision=?",
            (fence, att["task_id"], att["task_revision"]))
        release_slots(conn, attempt_id)
        conn.execute(
            "UPDATE attempts SET state='stopped', updated_at=?"
            " WHERE attempt_id=?", (str(now), attempt_id))
        successor = new_attempt_id()
        ts = str(now)
        conn.execute(
            "INSERT INTO attempts (attempt_id, project_id, task_id,"
            " task_revision, role, backend, state, base_sha,"
            " checkpoint_sha, fence, created_at, updated_at)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (successor, att["project_id"], att["task_id"],
             att["task_revision"], att["role"], to_backend, "queued",
             att["base_sha"], checkpoint_sha, fence, ts, ts))
        record_event(conn, "attempt.handoff", "coordinator",
                     project_id=att["project_id"], attempt_id=attempt_id,
                     payload=json.dumps({"to": to_backend, "reason": reason,
                                         "successor": successor,
                                         "checkpoint": checkpoint_sha}),
                     now=now)
    return successor


def attach(conn, *, attempt_id, external_session, account_id, now=None):
    """Bind an enrolled account + external session to a queued AO attempt
    and claim its slot. Only then can it submit (fence still applies)."""
    with tx(conn):
        att = conn.execute(
            "SELECT * FROM attempts WHERE attempt_id=?", (attempt_id,)
        ).fetchone()
        if att is None:
            raise NotFound(f"attempt {attempt_id}")
        if att["state"] != "queued":
            raise Conflict(f"attempt is {att['state']}, not queued")
        grant = conn.execute(
            "SELECT 1 FROM account_grants WHERE account_id=? AND project_id=?"
            " AND role=? AND backend=?",
            (account_id, att["project_id"], att["role"], att["backend"])
        ).fetchone()
        if grant is None:
            raise Conflict(
                f"account {account_id} lacks {att['backend']} grant")
        slot = conn.execute(
            "UPDATE account_slots SET attempt_id=?"
            " WHERE account_id=? AND ordinal=(SELECT min(ordinal)"
            " FROM account_slots WHERE account_id=? AND attempt_id IS NULL)",
            (attempt_id, account_id, account_id))
        if slot.rowcount == 0:
            raise Conflict("capacity-full")
        if att["role"] == "worker":
            row = conn.execute(
                "SELECT min(ordinal) AS o FROM worker_slots"
                " WHERE attempt_id IS NULL").fetchone()
            if row["o"] is None:
                raise Conflict("worker-slots-full")
            conn.execute(
                "UPDATE worker_slots SET attempt_id=? WHERE ordinal=?",
                (attempt_id, row["o"]))
        conn.execute(
            "UPDATE attempts SET account_id=?, external_handle=?,"
            " state='running', heartbeat_at=?, updated_at=?"
            " WHERE attempt_id=?",
            (account_id, external_session, now, str(now), attempt_id))
        conn.execute(
            "UPDATE tasks SET status='in_progress' WHERE task_id=?"
            " AND task_revision=?",
            (att["task_id"], att["task_revision"]))
        record_event(conn, "attempt.attached", "operator",
                     project_id=att["project_id"], attempt_id=attempt_id,
                     payload=json.dumps({"session": external_session,
                                         "account_id": account_id}),
                     now=now)
