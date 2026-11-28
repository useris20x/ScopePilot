import json

from .db import record_event
from .errors import Conflict, NotFound

ASSURANCE_ORDER = {"none": 0, "operator-attested": 1, "provider-verified": 2}


def enroll(conn, *, account_id, provider, harness, alias, owner,
           credential_ref=None, capacity=1, now=None):
    try:
        conn.execute(
            "INSERT INTO accounts (account_id, provider, harness, alias,"
            " authorized_owner, credential_ref, capacity, created_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (account_id, provider, harness, alias, owner, credential_ref,
             capacity, str(now or "")),
        )
    except Exception as e:
        raise Conflict(f"account {account_id}: {e}") from e
    for ordinal in range(capacity):
        conn.execute(
            "INSERT INTO account_slots (account_id, ordinal) VALUES (?, ?)",
            (account_id, ordinal),
        )
    record_event(conn, "account.enrolled", "operator",
                 payload=json.dumps({"account_id": account_id}), now=now)


def grant(conn, account_id, project_id, role, backend):
    _get(conn, account_id)
    conn.execute(
        "INSERT OR IGNORE INTO account_grants"
        " (account_id, project_id, role, backend) VALUES (?, ?, ?, ?)",
        (account_id, project_id, role, backend),
    )


def add_to_pool(conn, pool_name, account_id):
    _get(conn, account_id)
    conn.execute(
        "INSERT OR IGNORE INTO pools (pool_name, account_id) VALUES (?, ?)",
        (pool_name, account_id),
    )


def verify(conn, account_id, *, assurance, verification_type, now):
    row = _get(conn, account_id)
    if row["lifecycle"] == "revoked":
        raise Conflict(f"account {account_id} is revoked")
    conn.execute(
        "UPDATE accounts SET assurance=?, verification_type=?, verified_at=?,"
        " lifecycle='active' WHERE account_id=?",
        (assurance, verification_type, str(now), account_id),
    )
    record_event(conn, "account.verified", "operator",
                 payload=json.dumps({"account_id": account_id,
                                     "assurance": assurance}), now=now)


def drain(conn, account_id, now=None):
    _get(conn, account_id)
    conn.execute(
        "UPDATE accounts SET lifecycle='draining' WHERE account_id=?",
        (account_id,),
    )
    record_event(conn, "account.draining", "operator",
                 payload=json.dumps({"account_id": account_id}), now=now)


def revoke(conn, account_id, now=None):
    _get(conn, account_id)
    conn.execute(
        "UPDATE accounts SET lifecycle='revoked' WHERE account_id=?",
        (account_id,),
    )
    live = conn.execute(
        "SELECT a.attempt_id, a.task_id, a.task_revision FROM attempts a"
        " WHERE a.account_id=? AND a.state IN"
        " ('reserved','running','waiting_decision','cancelling','quarantined')",
        (account_id,),
    ).fetchall()
    for att in live:
        _bump_fence(conn, att["task_id"], att["task_revision"], now)
        _release_slots(conn, att["attempt_id"])
        conn.execute(
            "UPDATE attempts SET state='stopped', updated_at=? WHERE attempt_id=?",
            (str(now), att["attempt_id"]),
        )
        conn.execute(
            "UPDATE tasks SET status='eligible' WHERE task_id=?"
            " AND task_revision=?",
            (att["task_id"], att["task_revision"]),
        )
    record_event(conn, "account.revoked", "operator",
                 payload=json.dumps(
                     {"account_id": account_id,
                      "fenced_attempts": [a["attempt_id"] for a in live]}),
                 now=now)


def set_health(conn, account_id, state, *, cooldown_until=None, now=None):
    _get(conn, account_id)
    conn.execute(
        "UPDATE accounts SET health=?, cooldown_until=? WHERE account_id=?",
        (state, cooldown_until, account_id),
    )
    record_event(conn, "account.health", "operator",
                 payload=json.dumps({"account_id": account_id, "state": state,
                                     "cooldown_until": cooldown_until}),
                 now=now)


def eligibility(conn, account_id, *, project_id, role, backend,
                min_assurance="none", now=0.0):
    """Return None if the account may be dispatched, else a reason string."""
    a = conn.execute(
        "SELECT * FROM accounts WHERE account_id=?", (account_id,)
    ).fetchone()
    if a is None:
        return "not-enrolled"
    if a["lifecycle"] != "active":
        return f"lifecycle-{a['lifecycle']}"
    if a["health"] == "expired":
        return "health-expired"
    if a["health"] == "cooldown" and (a["cooldown_until"] or 0) > now:
        return "health-cooldown"
    if ASSURANCE_ORDER[a["assurance"]] < ASSURANCE_ORDER[min_assurance]:
        return "assurance-insufficient"
    g = conn.execute(
        "SELECT 1 FROM account_grants WHERE account_id=? AND project_id=?"
        " AND role=? AND backend=?",
        (account_id, project_id, role, backend),
    ).fetchone()
    if g is None:
        return "no-grant"
    free = conn.execute(
        "SELECT 1 FROM account_slots WHERE account_id=? AND attempt_id IS NULL",
        (account_id,),
    ).fetchone()
    if free is None:
        return "capacity-full"
    return None


def select_account(conn, selector, *, project_id, role, backend,
                   min_assurance="none", now=0.0):
    """Resolve an exact account or a named pool member.

    Returns (account_id, None) or (None, reason). An exact selector never
    falls back to another account.
    """
    mode = selector.get("mode")
    if mode == "exact":
        account_id = selector["id"]
        reason = eligibility(conn, account_id, project_id=project_id,
                             role=role, backend=backend,
                             min_assurance=min_assurance, now=now)
        return (account_id, None) if reason is None else (None, reason)
    if mode == "pool":
        members = conn.execute(
            "SELECT account_id FROM pools WHERE pool_name=?",
            (selector["name"],),
        ).fetchall()
        eligible = []
        for m in members:
            if eligibility(conn, m["account_id"], project_id=project_id,
                           role=role, backend=backend,
                           min_assurance=min_assurance, now=now) is None:
                eligible.append(m["account_id"])
        if not eligible:
            return None, "pool-empty"
        loads = {
            aid: conn.execute(
                "SELECT COUNT(*) FROM account_slots WHERE account_id=?"
                " AND attempt_id IS NOT NULL", (aid,)).fetchone()[0]
            for aid in eligible
        }
        return min(eligible, key=lambda a: (loads[a], a)), None
    raise ValueError(f"unknown selector mode: {mode}")


def _get(conn, account_id):
    row = conn.execute(
        "SELECT * FROM accounts WHERE account_id=?", (account_id,)
    ).fetchone()
    if row is None:
        raise NotFound(f"account {account_id}")
    return row


def _bump_fence(conn, task_id, task_revision, now=None):
    cur = conn.execute(
        "INSERT INTO fences (created_at) VALUES (?)", (str(now or ""),)
    )
    conn.execute(
        "UPDATE tasks SET active_fence=? WHERE task_id=? AND task_revision=?",
        (cur.lastrowid, task_id, task_revision),
    )


def _release_slots(conn, attempt_id):
    conn.execute(
        "UPDATE account_slots SET attempt_id=NULL WHERE attempt_id=?",
        (attempt_id,),
    )
    conn.execute(
        "UPDATE worker_slots SET attempt_id=NULL WHERE attempt_id=?",
        (attempt_id,),
    )
