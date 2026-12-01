import json

from .db import record_event, tx
from .errors import Conflict, NotFound

ASSURANCE_ORDER = {"none": 0, "operator-attested": 1, "provider-verified": 2}


def enroll(conn, *, account_id, provider, harness, alias, owner,
           credential_ref=None, capacity=1, teamrun_agent=None, now=None):
    try:
        conn.execute(
            "INSERT INTO accounts (account_id, provider, harness, alias,"
            " authorized_owner, credential_ref, capacity, teamrun_agent,"
            " created_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (account_id, provider, harness, alias, owner, credential_ref,
             capacity, teamrun_agent or None, str(now or "")),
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


def revoke(conn, account_id, now=None, *, runners=None, diagnostics=None):
    _get(conn, account_id)
    # D-58/C2: the whole revoke is ONE transaction. The connection is
    # autocommit (isolation_level=None), so without BEGIN IMMEDIATE the
    # per-attempt unresolved-AO-spawn guard SELECT inside
    # _release_slots and the slot-freeing UPDATEs would commit
    # separately — a spawn claim's transaction could interleave
    # between them (guard sees no lock -> claim commits lock+running ->
    # UPDATEs free the slots -> spawn launches holding none). BEGIN
    # IMMEDIATE serializes against the claim tx, and a guarded
    # release_slots Conflict now rolls the WHOLE revoke back — the
    # account stays active and every attempt keeps its slots.
    with tx(conn):
        conn.execute(
            "UPDATE accounts SET lifecycle='revoked' WHERE account_id=?",
            (account_id,),
        )
        live = conn.execute(
            "SELECT a.attempt_id, a.task_id, a.task_revision,"
            " a.external_handle, a.backend, a.runner"
            " FROM attempts a"
            " WHERE a.account_id=? AND a.state IN"
            " ('reserved','running','waiting_decision','cancelling',"
            " 'quarantined')",
            (account_id,),
        ).fetchall()
        from . import scheduler
        for att in live:
            _bump_fence(conn, att["task_id"], att["task_revision"], now)
            runner = (runners or {}).get(att["runner"] or att["backend"])
            attempt_diagnostics = scheduler._attempt_end_diagnostics(
                att, runner,
                (diagnostics or {}).get(att["attempt_id"]),
                unavailable_reason=(
                    "runner adapter was not supplied to account revoke"
                    if runner is None else
                    "runner did not provide terminal diagnostics"))
            scheduler.record_attempt_end(
                conn, att["attempt_id"], now=now,
                diagnostics=attempt_diagnostics)
            _release_slots(conn, att["attempt_id"])
            conn.execute(
                "UPDATE attempts SET state='stopped', updated_at=?"
                " WHERE attempt_id=?",
                (str(now), att["attempt_id"]),
            )
            record_attempt_usage(
                conn, conn.execute(
                    "SELECT * FROM attempts WHERE attempt_id=?",
                    (att["attempt_id"],)).fetchone(), now)
            conn.execute(
                "UPDATE tasks SET status='eligible' WHERE task_id=?"
                " AND task_revision=?",
                (att["task_id"], att["task_revision"]),
            )
        record_event(conn, "account.revoked", "operator",
                     payload=json.dumps(
                         {"account_id": account_id,
                          "fenced_attempts":
                              [a["attempt_id"] for a in live]}),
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


def set_enabled(conn, account_id, enabled, now=None):
    _get(conn, account_id)
    conn.execute("UPDATE accounts SET enabled=? WHERE account_id=?",
                 (int(enabled), account_id))
    record_event(conn, "account.enabled" if enabled else "account.disabled",
                 "operator",
                 payload=json.dumps({"account_id": account_id}), now=now)


def set_limits(conn, account_id, *, limit_5h=None, limit_week=None, now=None):
    _get(conn, account_id)
    conn.execute(
        "UPDATE accounts SET limit_5h_seconds=?, limit_week_seconds=?"
        " WHERE account_id=?",
        (limit_5h, limit_week, account_id))
    record_event(conn, "account.limits", "operator",
                 payload=json.dumps({"account_id": account_id,
                                     "5h": limit_5h, "week": limit_week}),
                 now=now)


def record_attempt_usage(conn, attempt, now):
    """Charge wall-clock seconds when an attempt leaves execution. One row
    per attempt (unique index makes repeats idempotent)."""
    try:
        started = float(attempt["created_at"])
    except (TypeError, ValueError):
        return
    conn.execute(
        "INSERT OR IGNORE INTO usage_records (record_id, account_id,"
        " attempt_id, project_id, kind, units, recorded_at)"
        " VALUES (?,?,?,?,'wallclock_seconds',?,?)",
        (f"u-{attempt['attempt_id']}", attempt["account_id"],
         attempt["attempt_id"], attempt["project_id"],
         max(0.0, (now or started) - started), now or started))


def usage_seconds(conn, account_id, window_s, now):
    """Recorded usage in the window plus accrued time on live attempts
    (which have no usage row yet)."""
    recorded = conn.execute(
        "SELECT COALESCE(SUM(units),0) FROM usage_records"
        " WHERE account_id=? AND kind='wallclock_seconds'"
        " AND recorded_at > ?",
        (account_id, now - window_s)).fetchone()[0]
    accrued = 0.0
    for a in conn.execute(
            "SELECT created_at FROM attempts WHERE account_id=? AND state IN"
            " ('reserved','running','waiting_decision','cancelling',"
            " 'quarantined')", (account_id,)).fetchall():
        try:
            started = float(a["created_at"])
        except (TypeError, ValueError):
            continue
        if started > now - window_s:
            accrued += now - started
    return recorded + accrued


def eligibility(conn, account_id, *, project_id, role, backend,
                min_assurance="none", now=0.0):
    """Return None if the account may be dispatched, else a reason string."""
    a = conn.execute(
        "SELECT * FROM accounts WHERE account_id=?", (account_id,)
    ).fetchone()
    if a is None:
        return "not-enrolled"
    if not a["enabled"]:
        return "disabled"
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
    if (a["limit_5h_seconds"] is not None
            and usage_seconds(conn, account_id, 5 * 3600, now)
            >= a["limit_5h_seconds"]):
        return "limit-5h"
    if (a["limit_week_seconds"] is not None
            and usage_seconds(conn, account_id, 7 * 24 * 3600, now)
            >= a["limit_week_seconds"]):
        return "limit-week"
    free = conn.execute(
        "SELECT 1 FROM account_slots WHERE account_id=? AND attempt_id IS NULL",
        (account_id,),
    ).fetchone()
    if free is None:
        return "capacity-full"
    return None



QUOTA_BLOCK_REASONS = {"health-cooldown", "limit-5h", "limit-week"}


def eligibility_reasons(conn, account_id, *, project_id, role, backend,
                        min_assurance="none", now=0.0):
    """All independent reasons an account is ineligible (empty if eligible)."""
    a = conn.execute(
        "SELECT * FROM accounts WHERE account_id=?", (account_id,)
    ).fetchone()
    if a is None:
        return ["not-enrolled"]
    reasons = []
    if not a["enabled"]:
        reasons.append("disabled")
    if a["lifecycle"] != "active":
        reasons.append(f"lifecycle-{a['lifecycle']}")
    if a["health"] == "expired":
        reasons.append("health-expired")
    if a["health"] == "cooldown" and (a["cooldown_until"] or 0) > now:
        reasons.append("health-cooldown")
    if ASSURANCE_ORDER[a["assurance"]] < ASSURANCE_ORDER[min_assurance]:
        reasons.append("assurance-insufficient")
    g = conn.execute(
        "SELECT 1 FROM account_grants WHERE account_id=? AND project_id=?"
        " AND role=? AND backend=?",
        (account_id, project_id, role, backend),
    ).fetchone()
    if g is None:
        reasons.append("no-grant")
    if (a["limit_5h_seconds"] is not None
            and usage_seconds(conn, account_id, 5 * 3600, now)
            >= a["limit_5h_seconds"]):
        reasons.append("limit-5h")
    if (a["limit_week_seconds"] is not None
            and usage_seconds(conn, account_id, 7 * 24 * 3600, now)
            >= a["limit_week_seconds"]):
        reasons.append("limit-week")
    free = conn.execute(
        "SELECT 1 FROM account_slots WHERE account_id=? AND attempt_id IS NULL",
        (account_id,),
    ).fetchone()
    if free is None:
        reasons.append("capacity-full")
    return reasons


def select_account_detailed(conn, selector, *, project_id, role, backend,
                            min_assurance="none", now=0.0):
    """select_account plus per-member complete ineligibility evidence."""
    mode = selector.get("mode")
    if mode == "exact":
        account_id = selector["id"]
        reasons = eligibility_reasons(
            conn, account_id, project_id=project_id, role=role,
            backend=backend, min_assurance=min_assurance, now=now)
        return {"account_id": account_id if not reasons else None,
                "reason": reasons[0] if reasons else None,
                "evidence": {account_id: reasons}}
    if mode == "pool":
        members = conn.execute(
            "SELECT account_id FROM pools WHERE pool_name=?",
            (selector["name"],),
        ).fetchall()
        evidence = {}
        for m in members:
            acct = m["account_id"]
            reasons = eligibility_reasons(
                conn, acct, project_id=project_id, role=role,
                backend=backend, min_assurance=min_assurance, now=now)
            evidence[acct] = reasons
            if not reasons:
                return {"account_id": acct, "reason": None,
                        "evidence": evidence}
        return {"account_id": None,
                "reason": "pool-empty" if not members else next(
                    (r[0] for r in evidence.values() if r), "pool-empty"),
                "evidence": evidence}
    return {"account_id": None, "reason": "bad-selector", "evidence": {}}


def select_with_fallback(conn, primary_selector, fallback_selectors, *,
                         project_id, role, backend, min_assurance="none",
                         now=0.0):
    """Try policy-authorized fallbacks only for quota-only pool exhaustion."""
    primary = dict(primary_selector)
    first = select_account_detailed(
        conn, primary, project_id=project_id, role=role, backend=backend,
        min_assurance=min_assurance, now=now)
    if first["account_id"] is not None:
        return {"account_id": first["account_id"], "reason": None,
                "selector": primary, "evidence": first["evidence"],
                "fallback": None}
    trigger = False
    if primary.get("mode") == "pool" and first["evidence"]:
        trigger = all(
            reasons and set(reasons) <= QUOTA_BLOCK_REASONS
            for reasons in first["evidence"].values())
    if trigger:
        for fallback_selector in fallback_selectors:
            chosen = dict(fallback_selector)
            picked = select_account_detailed(
                conn, chosen, project_id=project_id, role=role,
                backend=backend, min_assurance=min_assurance, now=now)
            if picked["account_id"] is not None:
                return {
                    "account_id": picked["account_id"], "reason": None,
                    "selector": chosen, "evidence": picked["evidence"],
                    "fallback": {
                        "primary": primary, "chosen": chosen,
                        "quota_evidence": first["evidence"]}}
    return {"account_id": None, "reason": first["reason"],
            "selector": primary, "evidence": first["evidence"],
            "fallback": None}

def usage_report(conn, account_id=None, now=0.0):
    rows = conn.execute(
        "SELECT account_id, alias, provider, harness, enabled, lifecycle,"
        " limit_5h_seconds, limit_week_seconds FROM accounts"
        + (" WHERE account_id=?" if account_id else ""),
        (account_id,) if account_id else ()).fetchall()
    out = []
    for a in rows:
        out.append({
            "account_id": a["account_id"], "alias": a["alias"],
            "provider": a["provider"], "harness": a["harness"],
            "enabled": bool(a["enabled"]), "lifecycle": a["lifecycle"],
            "used_5h_s": round(usage_seconds(conn, a["account_id"],
                                             5 * 3600, now), 1),
            "limit_5h_s": a["limit_5h_seconds"],
            "used_week_s": round(usage_seconds(conn, a["account_id"],
                                               7 * 24 * 3600, now), 1),
            "limit_week_s": a["limit_week_seconds"],
        })
    return out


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


def next_pool_member(conn, selector, failed_account, *, project_id, role,
                     backend, tried_accounts, min_assurance="none", now=0.0):
    """Failover pick: next eligible pool member after failed_account.

    Members are scanned in stable account_id order starting just after
    failed_account and wrapping to the head of the list. Wraparound is
    required because select_account ranks by (load, account_id), so its
    pick can sit anywhere in the member order and position alone cannot
    say what was already tried. The first member passing eligibility()
    and absent from tried_accounts wins; failed_account (when not None)
    always counts as tried. Returns None once every member is tried or
    ineligible.

    tried_accounts is required and must hold every account already
    attempted for this dispatch, or earlier members may be revisited.
    failed_account may be None (scan starts at the head) or a non-member
    (order is plain account_id). An exact selector waits for that
    identity and never substitutes, so it returns None.
    """
    mode = selector.get("mode")
    if mode == "exact":
        return None
    if mode != "pool":
        raise ValueError(f"unknown selector mode: {mode}")
    rows = conn.execute(
        "SELECT account_id FROM pools WHERE pool_name=? ORDER BY account_id",
        (selector["name"],)).fetchall()
    tried = set(tried_accounts)
    if failed_account is not None:
        tried.add(failed_account)
    members = [r["account_id"] for r in rows]
    if failed_account in members:
        start = members.index(failed_account) + 1
        members = members[start:] + members[:start]
    for account_id in members:
        if account_id in tried:
            continue
        if eligibility(conn, account_id, project_id=project_id, role=role,
                       backend=backend, min_assurance=min_assurance,
                       now=now) is None:
            return account_id
    return None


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
    # D-58: delegate so scheduler.release_slots' unresolved-AO-spawn
    # guard (spawn lock held, or quarantined with no recorded session)
    # applies inside revoke's transaction too — accounts.revoke cannot
    # free a slot an in-flight `ao spawn` may still be using. Lazy
    # import: scheduler already imports accounts.
    from . import scheduler
    scheduler.release_slots(conn, attempt_id)
