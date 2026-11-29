"""Durable notifications. send() queues inside an existing transaction.

Call retry(conn, now=..., project_id=...) once after commit and once per project tick.
The command receives the stable identity in SCOPEPILOT_NOTIFY_ID as well as JSON. The project
policy may set notification_command to an argv array and notification_timeout_s
(default 10). The command receives the payload JSON on stdin; consumers should
deduplicate durably by question_id, including after a crash during delivery.
Command delivery is at-least-once: a crash after the receiver acts but before
the database commits can invoke it again. Exactly-once requires the receiver
to atomically deduplicate the identity with its own side effect.
"""
import fcntl
import json
import math
import os
import subprocess

from .db import tx


def send(conn, kind, payload, *, now):
    """Queue one notification per (kind, question_id); deliver after commit."""
    identity = payload.get("question_id") or payload.get("notification_id")
    if not isinstance(identity, str) or not identity:
        raise ValueError("notification requires question_id or notification_id")
    notification_id = f"{kind}:{identity}"
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    inside = conn.in_transaction
    conn.execute(
        "INSERT OR IGNORE INTO notifications"
        " (notification_id, kind, payload, created_at) VALUES (?,?,?,?)",
        (notification_id, kind, encoded, str(now)))
    existing = conn.execute("SELECT payload FROM notifications WHERE notification_id=?",
                            (notification_id,)).fetchone()
    if existing[0] != encoded:
        raise ValueError("notification identity reused with different payload")
    if not inside:
        retry(conn, now=now, project_id=payload.get("project_id"))
    return notification_id


def retry(conn, *, now, project_id=None):
    """Attempt pending deliveries, recording errors for the next tick."""
    if conn.in_transaction:
        raise RuntimeError("retry requires a committed transaction")
    ids = list(conn.execute(
        "SELECT notification_id, attempts FROM notifications WHERE status='pending' ORDER BY rowid"))
    for notification_id, attempts in ids:
        with tx(conn):
            row = conn.execute("SELECT * FROM notifications WHERE notification_id=? AND status='pending'",
                               (notification_id,)).fetchone()
            if row is None:
                continue
            if row["attempts"] != attempts:
                continue
            try:
                payload = json.loads(row["payload"])
                if project_id is not None and payload.get("project_id") != project_id:
                    continue
                project = conn.execute("SELECT policy FROM projects WHERE project_id=?",
                                       (payload.get("project_id"),)).fetchone()
                policy = json.loads(project[0]) if project else {}
                argv = policy.get("notification_command")
                if argv is not None:
                    if not isinstance(argv, list) or not argv or any(not isinstance(x, str) or not x for x in argv):
                        raise ValueError("notification_command must be a nonempty argv array")
                    timeout = float(policy.get("notification_timeout_s", 10))
                    if not math.isfinite(timeout) or timeout <= 0:
                        raise ValueError("notification timeout must be finite and positive")
                    identity = payload.get("question_id") or payload["notification_id"]
                    env = {**os.environ, "SCOPEPILOT_NOTIFY_ID": identity}
                    subprocess.run(argv, input=row["payload"], text=True, timeout=timeout, env=env,
                                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                else:
                    db_path = conn.execute("PRAGMA database_list").fetchone()[2]
                    if not db_path:
                        raise ValueError("notification outbox requires a file-backed database")
                    directory = os.path.join(os.path.dirname(db_path), "outbox")
                    os.makedirs(directory, mode=0o700, exist_ok=True)
                    path = os.path.join(directory, "owner.jsonl")
                    with open(path, "a+b") as out:
                        fcntl.flock(out, fcntl.LOCK_EX)
                        out.seek(0)
                        data = out.read()
                        if data and not data.endswith(b"\n"):
                            # An interrupted append cannot be a committed JSONL record.
                            end = data.rfind(b"\n") + 1
                            out.seek(end)
                            out.truncate()
                            out.flush()
                            os.fsync(out.fileno())
                            data = data[:end]
                        found = any(
                            (item.get("question_id") == payload["question_id"]
                             if payload.get("question_id") else item.get("_notification_id") == notification_id)
                            for item in (json.loads(line) for line in data.splitlines() if line.strip()))
                        if not found:
                            out.seek(0, os.SEEK_END)
                            out.write((json.dumps({**payload, "_notification_id": notification_id},
                                                  sort_keys=True) + "\n").encode("utf-8"))
                            out.flush()
                            os.fsync(out.fileno())
                conn.execute("UPDATE notifications SET status='delivered', attempts=attempts+1,"
                             " last_error=NULL, delivered_at=?, last_attempt_at=? WHERE notification_id=?",
                             (str(now), str(now), notification_id))
            except (OSError, ValueError, TypeError, subprocess.SubprocessError) as exc:
                conn.execute("UPDATE notifications SET attempts=attempts+1, last_error=?, last_attempt_at=?"
                             " WHERE notification_id=?", (str(exc), str(now), notification_id))
