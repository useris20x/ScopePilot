import hashlib
import json
import uuid

from . import accounts
from .db import record_event, tx
from .errors import Conflict, FenceError, NotFound

LIVE_STATES = ("reserved", "running", "waiting_decision", "cancelling",
               "quarantined")
WORKER_SLOT_DEFAULT = 2


def new_attempt_id() -> str:
    return uuid.uuid4().hex[:12]


def packet_digest(packet: dict) -> str:
    return hashlib.sha256(
        json.dumps(packet, sort_keys=True).encode()).hexdigest()


def ensure_worker_slots(conn, n: int = WORKER_SLOT_DEFAULT):
    for ordinal in range(n):
        conn.execute(
            "INSERT OR IGNORE INTO worker_slots (ordinal) VALUES (?)",
            (ordinal,))


def reserve(conn, task, *, min_assurance="none", now=None):
    """Atomically: select account, claim account + worker slots, allocate
    fence, insert attempt and dispatch intent. Runs inside the caller's
    transaction; a slot-claim failure must abort the whole reserve."""
    selector = json.loads(task["account_selector"])
    account_id, reason = accounts.select_account(
        conn, selector, project_id=task["project_id"], role=task["role"],
        backend=task["backend"], min_assurance=min_assurance, now=now or 0)
    if account_id is None:
        return None, reason
    attempt_id = new_attempt_id()
    ts = str(now)
    conn.execute(
        "INSERT INTO attempts (attempt_id, project_id, task_id, task_revision,"
        " role, backend, account_id, state, base_sha, created_at, updated_at)"
        " VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        (attempt_id, task["project_id"], task["task_id"], task["task_revision"],
         task["role"], task["backend"], account_id, "reserved",
         task["base_sha"], ts, ts))
    slot = conn.execute(
        "UPDATE account_slots SET attempt_id=?"
        " WHERE account_id=? AND ordinal=("
        "   SELECT min(ordinal) FROM account_slots"
        "   WHERE account_id=? AND attempt_id IS NULL)",
        (attempt_id, account_id, account_id),
    )
    if slot.rowcount == 0:
        raise Conflict("capacity-full")
    if task["role"] == "worker":
        row = conn.execute(
            "SELECT min(ordinal) AS o FROM worker_slots"
            " WHERE attempt_id IS NULL").fetchone()
        if row["o"] is None:
            raise Conflict("worker-slots-full")
        conn.execute(
            "UPDATE worker_slots SET attempt_id=? WHERE ordinal=?",
            (attempt_id, row["o"]))
    cur = conn.execute(
        "INSERT INTO fences (attempt_id, created_at) VALUES (?, ?)",
        (attempt_id, ts))
    fence = cur.lastrowid
    packet = {
        "attempt_id": attempt_id,
        "project_id": task["project_id"],
        "task_id": task["task_id"], "task_revision": task["task_revision"],
        "role": task["role"], "backend": task["backend"],
        "base_sha": task["base_sha"],
        "allowed_paths": json.loads(task["allowed_paths"]),
        "mandatory_checks": json.loads(task["mandatory_checks"]),
        "fence": fence, "account_id": account_id,
    }
    digest = packet_digest(packet)
    conn.execute(
        "UPDATE attempts SET packet_digest=?, fence=? WHERE attempt_id=?",
        (digest, fence, attempt_id))
    conn.execute(
        "INSERT INTO dispatch_intents (intent_id, attempt_id, packet_digest,"
        " created_at) VALUES (?, ?, ?, ?)",
        (f"di-{attempt_id}", attempt_id, digest, ts))
    conn.execute(
        "UPDATE tasks SET status='reserved', active_fence=?"
        " WHERE task_id=? AND task_revision=?",
        (fence, task["task_id"], task["task_revision"]))
    record_event(conn, "attempt.reserved", "coordinator",
                 project_id=task["project_id"], attempt_id=attempt_id,
                 payload=json.dumps({"account_id": account_id, "fence": fence}),
                 now=now)
    return conn.execute(
        "SELECT * FROM attempts WHERE attempt_id=?", (attempt_id,)
    ).fetchone(), None


def launch(conn, runner, attempt, *, now=None):
    """Persisted intent → runner.start → mark running. Called outside the
    reserve transaction; a crash between the two is reconciled on restart."""
    packet = {"attempt_id": attempt["attempt_id"],
              "packet_digest": attempt["packet_digest"],
              "base_sha": attempt["base_sha"],
              "task_id": attempt["task_id"],
              "task_revision": attempt["task_revision"]}
    if attempt["account_id"]:
        row = conn.execute(
            "SELECT launcher FROM accounts WHERE account_id=?",
            (attempt["account_id"],)).fetchone()
        packet["launcher"] = row["launcher"] if row else None
    try:
        handle = runner.start(packet)
    except Exception as e:
        with tx(conn):
            conn.execute(
                "UPDATE dispatch_intents SET status='abandoned'"
                " WHERE attempt_id=?", (attempt["attempt_id"],))
            _release_and_finish(conn, attempt["attempt_id"], "failed", now)
            conn.execute(
                "UPDATE tasks SET status='eligible' WHERE task_id=?"
                " AND task_revision=?",
                (attempt["task_id"], attempt["task_revision"]))
            record_event(conn, "attempt.launch_failed", "coordinator",
                         project_id=attempt["project_id"],
                         attempt_id=attempt["attempt_id"],
                         payload=json.dumps({"error": str(e)}), now=now)
        return None
    with tx(conn):
        conn.execute(
            "UPDATE attempts SET state='running', external_handle=?,"
            " heartbeat_at=?, updated_at=? WHERE attempt_id=?",
            (handle, now, str(now), attempt["attempt_id"]))
        conn.execute(
            "UPDATE dispatch_intents SET status='launched'"
            " WHERE attempt_id=?", (attempt["attempt_id"],))
        conn.execute(
            "UPDATE tasks SET status='in_progress' WHERE task_id=?"
            " AND task_revision=?",
            (attempt["task_id"], attempt["task_revision"]))
        record_event(conn, "attempt.running", "coordinator",
                     project_id=attempt["project_id"],
                     attempt_id=attempt["attempt_id"],
                     payload=json.dumps({"handle": handle}), now=now)
    return handle


def project_usage_seconds(conn, project_id, now):
    recorded = conn.execute(
        "SELECT COALESCE(SUM(units),0) FROM usage_records WHERE project_id=?",
        (project_id,)).fetchone()[0]
    accrued = 0.0
    for a in conn.execute(
            "SELECT created_at FROM attempts WHERE project_id=? AND state IN"
            " ('reserved','running','waiting_decision','cancelling',"
            " 'quarantined')", (project_id,)).fetchall():
        try:
            accrued += max(0.0, (now or 0) - float(a["created_at"]))
        except (TypeError, ValueError):
            pass
    return recorded + accrued


def dispatch_pass(conn, project_id, runners: dict, *, now=None):
    launched, waiting = [], []
    policy = json.loads(conn.execute(
        "SELECT policy FROM projects WHERE project_id=?",
        (project_id,)).fetchone()["policy"])
    cap = policy.get("project_seconds_limit")
    tasks = conn.execute(
        "SELECT * FROM tasks WHERE project_id=? AND status='eligible'"
        " ORDER BY task_id", (project_id,)).fetchall()
    for task in tasks:
        if cap and project_usage_seconds(conn, project_id, now or 0) >= cap:
            waiting.append((task["task_id"], "project-budget"))
            continue
        runner = runners.get(task["backend"])
        if runner is None:
            waiting.append((task["task_id"], "no-runner"))
            continue
        unstaged = [d for d in json.loads(task["dependencies"])
                    if not _dep_staged(conn, task["project_id"], d)]
        if unstaged:
            waiting.append((task["task_id"], f"dependency-unstaged:{unstaged}"))
            continue
        try:
            with tx(conn):
                attempt, reason = reserve(conn, task, now=now)
        except Conflict as e:
            attempt, reason = None, str(e)
        if attempt is None:
            waiting.append((task["task_id"], reason))
            continue
        with tx(conn):
            conn.execute("UPDATE attempts SET runner=? WHERE attempt_id=?",
                         (runner.name, attempt["attempt_id"]))
        if launch(conn, runner, attempt, now=now):
            launched.append(attempt["attempt_id"])
    return {"launched": launched, "waiting": waiting}


def submit_candidate(conn, *, attempt_id, candidate_sha, idempotency_key,
                     report_digest="", now=None):
    """Validate live submission authority (fence + state), then commit a
    submission receipt. Identical retries return the original receipt."""
    with tx(conn):
        att = _attempt(conn, attempt_id)
        existing = conn.execute(
            "SELECT * FROM submissions WHERE idempotency_key=?",
            (idempotency_key,)).fetchone()
        if existing is not None:
            if (existing["attempt_id"] == att["attempt_id"]
                    and existing["candidate_sha"] == candidate_sha
                    and existing["report_digest"] == report_digest):
                return existing["submission_id"]
            raise Conflict(
                f"idempotency key {idempotency_key} reused with new contents")
        task = conn.execute(
            "SELECT active_fence FROM tasks WHERE task_id=? AND task_revision=?",
            (att["task_id"], att["task_revision"])).fetchone()
        latest = conn.execute(
            "SELECT max(task_revision) AS r FROM tasks WHERE task_id=?",
            (att["task_id"],)).fetchone()["r"]
        if latest != att["task_revision"]:
            raise FenceError(
                f"attempt {attempt_id} is on superseded revision "
                f"r{att['task_revision']} (current r{latest})")
        if att["state"] not in ("running", "waiting_decision"):
            raise FenceError(f"attempt {attempt_id} is {att['state']}")
        if att["fence"] != task["active_fence"]:
            raise FenceError(
                f"attempt {attempt_id} holds stale fence {att['fence']}")
        submission_id = f"sub-{attempt_id}"
        conn.execute(
            "INSERT INTO submissions (submission_id, idempotency_key,"
            " attempt_id, candidate_sha, report_digest, fence, created_at)"
            " VALUES (?,?,?,?,?,?,?)",
            (submission_id, idempotency_key, attempt_id, candidate_sha,
             report_digest, att["fence"], str(now)))
        conn.execute(
            "UPDATE attempts SET state='submitted', updated_at=?"
            " WHERE attempt_id=?", (str(now), attempt_id))
        release_slots(conn, attempt_id)
        accounts.record_attempt_usage(conn, att, now)
        record_event(conn, "attempt.submitted", "coordinator",
                     project_id=att["project_id"], attempt_id=attempt_id,
                     payload=json.dumps({"candidate_sha": candidate_sha}),
                     now=now)
        return submission_id


def stop_attempt(conn, attempt_id, *, now=None, final_state="stopped"):
    with tx(conn):
        att = _attempt(conn, attempt_id)
        _bump_task_fence(conn, att["task_id"], att["task_revision"], now)
        _release_and_finish(conn, attempt_id, final_state, now)
        conn.execute(
            "UPDATE tasks SET status='eligible' WHERE task_id=?"
            " AND task_revision=?",
            (att["task_id"], att["task_revision"]))


def reconcile(conn, runners: dict, *, now=None):
    """After a restart: resolve reserved/running attempts whose launch or
    heartbeat evidence is ambiguous. Returns a small report."""
    report = {"reattached": [], "released": [], "quarantined": []}
    rows = conn.execute(
        "SELECT * FROM attempts WHERE state='reserved'"
        " OR (state='running' AND external_handle IS NULL)").fetchall()
    for att in rows:
        runner = runners.get(att["runner"] or "fake")
        probe = runner.probe(att["attempt_id"]) if runner else "unknown"
        with tx(conn):
            if probe == "never":
                conn.execute(
                    "UPDATE dispatch_intents SET status='abandoned'"
                    " WHERE attempt_id=?", (att["attempt_id"],))
                _release_and_finish(conn, att["attempt_id"], "abandoned", now)
                conn.execute(
                    "UPDATE tasks SET status='eligible' WHERE task_id=?"
                    " AND task_revision=?",
                    (att["task_id"], att["task_revision"]))
                report["released"].append(att["attempt_id"])
            elif probe == "launched":
                handle = runner.handle_for(att["attempt_id"])
                conn.execute(
                    "UPDATE attempts SET state='running', external_handle=?,"
                    " heartbeat_at=?, updated_at=? WHERE attempt_id=?",
                    (handle, now, str(now), att["attempt_id"]))
                conn.execute(
                    "UPDATE dispatch_intents SET status='launched'"
                    " WHERE attempt_id=?", (att["attempt_id"],))
                report["reattached"].append(att["attempt_id"])
            else:
                conn.execute(
                    "UPDATE attempts SET state='quarantined', updated_at=?"
                    " WHERE attempt_id=?", (str(now), att["attempt_id"]))
                report["quarantined"].append(att["attempt_id"])
            record_event(conn, "attempt.reconciled", "coordinator",
                         project_id=att["project_id"],
                         attempt_id=att["attempt_id"],
                         payload=json.dumps({"probe": probe}), now=now)
    return report


def _dep_staged(conn, project_id, dep_task_id):
    row = conn.execute(
        "SELECT status FROM tasks WHERE task_id=? AND project_id=?"
        " ORDER BY task_revision DESC LIMIT 1",
        (dep_task_id, project_id)).fetchone()
    return row is not None and row["status"] in ("staged", "delivered")


def release_slots(conn, attempt_id):
    conn.execute(
        "UPDATE account_slots SET attempt_id=NULL WHERE attempt_id=?",
        (attempt_id,))
    conn.execute(
        "UPDATE worker_slots SET attempt_id=NULL WHERE attempt_id=?",
        (attempt_id,))


def status(conn, project_id=None):
    q = "SELECT * FROM attempts"
    args = ()
    if project_id:
        q += " WHERE project_id=?"
        args = (project_id,)
    attempts = conn.execute(q + " ORDER BY created_at", args).fetchall()
    tasks = conn.execute(
        "SELECT * FROM tasks WHERE project_id=? ORDER BY task_id",
        (project_id,)).fetchall() if project_id else []
    return {
        "tasks": [dict(t) for t in tasks],
        "attempts": [dict(a) for a in attempts],
        "worker_slots_free": conn.execute(
            "SELECT COUNT(*) FROM worker_slots WHERE attempt_id IS NULL"
        ).fetchone()[0],
    }


def _attempt(conn, attempt_id):
    row = conn.execute(
        "SELECT * FROM attempts WHERE attempt_id=?", (attempt_id,)
    ).fetchone()
    if row is None:
        raise NotFound(f"attempt {attempt_id}")
    return row


def _bump_task_fence(conn, task_id, task_revision, now):
    cur = conn.execute(
        "INSERT INTO fences (created_at) VALUES (?)", (str(now),))
    conn.execute(
        "UPDATE tasks SET active_fence=? WHERE task_id=? AND task_revision=?",
        (cur.lastrowid, task_id, task_revision))


def _release_and_finish(conn, attempt_id, state, now):
    release_slots(conn, attempt_id)
    conn.execute(
        "UPDATE attempts SET state=?, updated_at=? WHERE attempt_id=?",
        (state, str(now), attempt_id))
    if state in ("stopped", "failed", "abandoned"):
        att = _attempt(conn, attempt_id)
        if att["account_id"]:
            accounts.record_attempt_usage(conn, att, now)
