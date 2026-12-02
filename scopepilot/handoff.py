import json

from .db import record_event, tx
from .errors import Conflict, FenceError, NotFound
from .scheduler import (_attempt_end_diagnostics, _ensure_quarantined_slots,
                        _fence_current, _has_account_capacity_deficit,
                        _recover_legacy_local_attempts, new_attempt_id,
                        packet_digest, record_attempt_end, release_slots,
                        spawn_in_flight)


def handoff(conn, *, attempt_id, to_backend, reason, checkpoint_sha=None,
            now=None, runner=None, diagnostics=None):
    """§6.3: stop/fence the source attempt, free its slot, and create a
    queued successor under a new fence with an isolated workspace claim.
    The successor becomes 'reserved' on attach (supervised launch is
    operator-driven). While the child fate is unresolved — the source's
    `ao spawn` still in flight (running, no recorded handle) or the
    source already quarantined by a stop that raced that spawn — the
    session may yet be created, so the source stays quarantined keeping
    BOTH slots until evidence resolves it (F1). Idempotent per source
    attempt: a repeated handoff returns the live successor it already
    recorded instead of fencing it out (A1).

    D-58 decision 5 (documented limitation): the CLI is the enforced
    surface — `scopepilot attempt handoff` runs
    ao_agent.ensure_session_dead (kill + `ao session ls` confirm)
    BEFORE this function may release a recorded-session AO attempt's
    slots. A direct call relies on release_slots' D-58 guard, which
    blocks only unresolved spawns (lock held / quarantined-NULL) — a
    recorded-handle release below skips the kill, so callers must not
    bypass the CLI."""
    with tx(conn):
        att = conn.execute(
            "SELECT * FROM attempts WHERE attempt_id=?", (attempt_id,)
        ).fetchone()
        if att is None:
            raise NotFound(f"attempt {attempt_id}")
        # A1/D-38-F1: idempotent keyed on the source attempt — once any
        # handoff event exists for it, the successor chain already owns
        # the task fence, so never mint a new fence or touch
        # tasks.active_fence/status. Follow each successor's own handoff
        # event to the chain tail (an intermediate successor may itself
        # have been handed off): return the tail while it is live; a
        # dead tail means the chain already resolved and there is
        # nothing left to hand off — the repeated call is a Conflict.
        prior = conn.execute(
            "SELECT payload FROM events WHERE kind='attempt.handoff'"
            " AND attempt_id=? ORDER BY event_id DESC LIMIT 1",
            (attempt_id,)).fetchone()
        if prior is not None:
            seen = {attempt_id}
            succ_id = json.loads(prior["payload"])["successor"]
            while succ_id not in seen:
                seen.add(succ_id)
                nxt = conn.execute(
                    "SELECT payload FROM events WHERE kind='attempt.handoff'"
                    " AND attempt_id=? ORDER BY event_id DESC LIMIT 1",
                    (succ_id,)).fetchone()
                if nxt is None:
                    break
                succ_id = json.loads(nxt["payload"])["successor"]
            tail = conn.execute(
                "SELECT * FROM attempts WHERE attempt_id=?",
                (succ_id,)).fetchone()
            if tail is not None and tail["state"] not in (
                    "stopped", "failed", "abandoned"):
                return tail["attempt_id"]
            raise Conflict(
                f"attempt {attempt_id} already handed off; successor "
                f"chain tail {succ_id} is "
                f"{tail['state'] if tail else 'missing'}")
        if att["state"] not in ("reserved", "running", "waiting_decision",
                                "quarantined"):
            raise Conflict(f"cannot hand off attempt in {att['state']}")
        unresolved = (att["state"] == "quarantined"
                      or spawn_in_flight(att))
        cur = conn.execute(
            "INSERT INTO fences (created_at) VALUES (?)", (str(now),))
        fence = cur.lastrowid
        conn.execute(
            "UPDATE tasks SET active_fence=?, status='eligible'"
            " WHERE task_id=? AND task_revision=?",
            (fence, att["task_id"], att["task_revision"]))
        if not unresolved:
            release_slots(conn, attempt_id)
        if not unresolved:
            end_diagnostics = _attempt_end_diagnostics(
                att, runner, diagnostics,
                unavailable_reason=(
                    "runner adapter was not supplied to handoff"
                    if runner is None else
                    "runner did not provide terminal diagnostics"))
            record_attempt_end(conn, attempt_id, now=now,
                               diagnostics=end_diagnostics)
        conn.execute(
            "UPDATE attempts SET state=?, updated_at=?"
            " WHERE attempt_id=?",
            ("quarantined" if unresolved else "stopped", str(now),
             attempt_id))
        if unresolved:
            # quarantine holds the reservation: re-bind any slot a
            # racing revoke stripped while the fate was ambiguous
            _ensure_quarantined_slots(conn, att)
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
                                         "checkpoint": checkpoint_sha,
                                         "unresolved": unresolved}),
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
        if not _fence_current(conn, att):
            # AC-3/F2: this successor's fence is no longer the task's
            # active fence — a second dispatch on the still-'eligible'
            # task (or a revoke) replaced it while the successor waited
            # queued. It can never gain submission authority, so refuse
            # to bind a session or claim slots for it.
            raise FenceError(
                f"attempt {attempt_id} holds stale fence {att['fence']}")
        grant = conn.execute(
            "SELECT 1 FROM account_grants WHERE account_id=? AND project_id=?"
            " AND role=? AND backend=?",
            (account_id, att["project_id"], att["role"], att["backend"])
        ).fetchone()
        if grant is None:
            raise Conflict(
                f"account {account_id} lacks {att['backend']} grant")
        _recover_legacy_local_attempts(conn, now=now)
        if _has_account_capacity_deficit(conn, account_id):
            raise Conflict("capacity-deficit")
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
