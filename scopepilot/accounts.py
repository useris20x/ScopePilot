import json
import os
import tomllib
from pathlib import Path

from . import agent_catalog
from .db import record_event, tx
from .errors import Conflict, NotFound

ASSURANCE_ORDER = {"none": 0, "operator-attested": 1, "provider-verified": 2}
_POOL_ROLE_ORDERS = {
    "pool:worker": tuple(agent_catalog._DEFAULT_WORKER_ORDER),
    "pool:critic": ("codex", "go"),
    "pool:lead": ("codex",),
}
_POOL_ALIASES = {
    "pool:critic": ("pool:critic", "critics"),
    "critics": ("critics", "pool:critic"),
    "pool:worker": ("pool:worker", "workers"),
    "workers": ("workers", "pool:worker"),
}
_CANONICAL_POOL_NAMES = {
    "critics": "pool:critic",
    "workers": "pool:worker",
}
_AGENT_RANK_ALIASES = {"opencode": "opencode-free"}
_RISK_TO_TIER = {
    "high": "A", "critical": "A",
    "normal": "B", "medium": "B",
    "low": "C", "cosmetic": "C",
}


def _pool_names(pool_name: str) -> tuple[str, ...]:
    """Return a pool name plus any legacy aliases that map to it (D-229)."""
    return _POOL_ALIASES.get(pool_name, (pool_name,))


def _pool_members(conn, pool_name: str) -> list[str]:
    """Return distinct account_ids belonging to ``pool_name`` or its aliases."""
    names = _pool_names(pool_name)
    marks = ", ".join("?" for _ in names)
    rows = conn.execute(
        f"SELECT DISTINCT account_id FROM pools WHERE pool_name IN ({marks})"
        " ORDER BY account_id",
        names,
    ).fetchall()
    return [r["account_id"] for r in rows]


def _table_exists(conn, name: str) -> bool:
    return conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
        (name,)).fetchone() is not None


def _ensure_catalog_tables(conn) -> None:
    """Create catalog/preflight metadata tables lazily (db.py off-limits)."""
    conn.execute(
        "CREATE TABLE IF NOT EXISTS account_catalog_meta ("
        " account_id TEXT PRIMARY KEY REFERENCES accounts(account_id),"
        " agent_id TEXT NOT NULL,"
        " home_dir TEXT,"
        " env_json TEXT NOT NULL DEFAULT '{}',"
        " sandbox_rw_paths TEXT NOT NULL DEFAULT '[]',"
        " disabled_reason TEXT,"
        " catalog_disabled INTEGER NOT NULL DEFAULT 0,"
        " owner_evidence TEXT,"
        " allowed_tiers TEXT NOT NULL DEFAULT '[]',"
        " signed_out INTEGER NOT NULL DEFAULT 0,"
        " preflight_status TEXT,"
        " live_models_json TEXT,"
        " updated_at TEXT)")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS account_models ("
        " account_id TEXT NOT NULL REFERENCES accounts(account_id),"
        " model_id TEXT NOT NULL,"
        " tier TEXT NOT NULL DEFAULT 'free',"
        " paid INTEGER NOT NULL DEFAULT 0,"
        " roles_json TEXT NOT NULL DEFAULT '[]',"
        " status TEXT NOT NULL DEFAULT 'available',"
        " source TEXT NOT NULL DEFAULT 'catalog',"
        " checked_at TEXT,"
        " PRIMARY KEY (account_id, model_id))")


def upsert_catalog_meta(conn, account_id, *, agent_id, home_dir=None,
                        env=None, sandbox_rw_paths=(), disabled_reason=None,
                        catalog_disabled=False, owner_evidence=None,
                        allowed_tiers=(), now=None):
    _get(conn, account_id)
    _ensure_catalog_tables(conn)
    existing = conn.execute(
        "SELECT owner_evidence FROM account_catalog_meta"
        " WHERE account_id=?", (account_id,)).fetchone()
    kept_evidence = owner_evidence or (
        existing["owner_evidence"] if existing else None)
    conn.execute(
        "INSERT INTO account_catalog_meta"
        " (account_id, agent_id, home_dir, env_json, sandbox_rw_paths,"
        "  disabled_reason, catalog_disabled, owner_evidence, allowed_tiers,"
        "  updated_at)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
        " ON CONFLICT(account_id) DO UPDATE SET"
        "  agent_id=excluded.agent_id,"
        "  home_dir=excluded.home_dir,"
        "  env_json=excluded.env_json,"
        "  sandbox_rw_paths=excluded.sandbox_rw_paths,"
        "  disabled_reason=excluded.disabled_reason,"
        "  catalog_disabled=excluded.catalog_disabled,"
        "  owner_evidence=COALESCE(excluded.owner_evidence,"
        "   account_catalog_meta.owner_evidence),"
        "  allowed_tiers=excluded.allowed_tiers,"
        "  updated_at=excluded.updated_at",
        (account_id, agent_id, home_dir,
         json.dumps(env or {}, sort_keys=True),
         json.dumps(list(sandbox_rw_paths or ())),
         disabled_reason, int(bool(catalog_disabled)), kept_evidence,
         json.dumps(list(allowed_tiers or ())), str(now or "")))


def sync_account_models(conn, account_id, models, *, now=None, prune=False):
    """Persist catalog-allowed models for ``account_id`` while preserving
    existing preflight ``unavailable`` markers until the next preflight."""
    _get(conn, account_id)
    _ensure_catalog_tables(conn)
    ts = str(now or "")
    for mid, spec in models.items():
        if isinstance(spec, dict):
            tier = spec.get("tier", "free")
            paid = bool(spec.get("paid", False))
            roles = list(spec.get("roles", ()))
        else:
            tier = spec.tier
            paid = spec.paid
            roles = list(spec.roles)
        conn.execute(
            "INSERT INTO account_models"
            " (account_id, model_id, tier, paid, roles_json, status,"
            "  source, checked_at)"
            " VALUES (?, ?, ?, ?, ?, 'available', 'catalog', ?)"
            " ON CONFLICT(account_id, model_id) DO UPDATE SET"
            "  tier=excluded.tier,"
            "  paid=excluded.paid,"
            "  roles_json=excluded.roles_json,"
            "  source=CASE WHEN account_models.source='live' THEN 'catalog'"
            "   ELSE account_models.source END,"
            "  checked_at=excluded.checked_at",
            (account_id, mid, tier, int(paid), json.dumps(roles), ts))
    if prune:
        rows = conn.execute(
            "SELECT model_id, source FROM account_models WHERE account_id=?",
            (account_id,)).fetchall()
        for row in rows:
            if row["model_id"] not in models and row["source"] != "live":
                conn.execute(
                    "UPDATE account_models SET tier='unknown', paid=1,"
                    " roles_json='[]', status='unavailable', checked_at=?"
                    " WHERE account_id=? AND model_id=?",
                    (ts, account_id, row["model_id"]))


def record_model_preflight(conn, account_id, *, agent, result, now=None):
    """Persist live model preflight results (AC-C6 / D-229) for one account."""
    if result is None:
        return None
    _get(conn, account_id)
    _ensure_catalog_tables(conn)
    ts = str(now or "")
    conn.execute(
        "INSERT OR IGNORE INTO account_catalog_meta"
        " (account_id, agent_id, allowed_tiers, updated_at)"
        " VALUES (?, ?, ?, ?)",
        (account_id, agent.agent_id,
         json.dumps(list(getattr(agent, "allowed_tiers", ()) or ())), ts))
    status = result.get("status")
    unknown_live = []
    if status == "signed-out":
        conn.execute(
            "UPDATE account_catalog_meta"
            " SET signed_out=1, preflight_status='unusable(signed-out)',"
            "  live_models_json='[]', updated_at=?"
            " WHERE account_id=?", (ts, account_id))
        conn.execute(
            "UPDATE account_models SET status='unavailable',"
            " source='preflight', checked_at=? WHERE account_id=?",
            (ts, account_id))
    elif status == "ok":
        live = list(result.get("live_models") or [])
        live_set = set(live)
        conn.execute(
            "UPDATE account_catalog_meta"
            " SET signed_out=0, preflight_status='ok',"
            "  live_models_json=?, updated_at=?"
            " WHERE account_id=?",
            (json.dumps(live), ts, account_id))
        for mid, mspec in agent.models.items():
            mstatus = "available" if mid in live_set else "unavailable"
            conn.execute(
                "INSERT INTO account_models"
                " (account_id, model_id, tier, paid, roles_json, status,"
                "  source, checked_at)"
                " VALUES (?, ?, ?, ?, ?, ?, 'preflight', ?)"
                " ON CONFLICT(account_id, model_id) DO UPDATE SET"
                "  tier=excluded.tier,"
                "  paid=excluded.paid,"
                "  roles_json=excluded.roles_json,"
                "  status=excluded.status,"
                "  source='preflight',"
                "  checked_at=excluded.checked_at",
                (account_id, mid, mspec.tier, int(mspec.paid),
                 json.dumps(list(mspec.roles)), mstatus, ts))
        for mid in live:
            if mid not in agent.models:
                unknown_live.append(mid)
                # D-229 fail closed: any uncatalogued live model is unknown
                # and marked paid=1 so zero-spend never selects it.
                conn.execute(
                    "INSERT INTO account_models"
                    " (account_id, model_id, tier, paid, roles_json, status,"
                    "  source, checked_at)"
                    " VALUES (?, ?, 'unknown', 1, '[]', 'available', 'live', ?)"
                    " ON CONFLICT(account_id, model_id) DO UPDATE SET"
                    "  tier='unknown',"
                    "  paid=1,"
                    "  roles_json='[]',"
                    "  status='available',"
                    "  source='live',"
                    "  checked_at=excluded.checked_at",
                    (account_id, mid, ts))
        existing_rows = conn.execute(
            "SELECT model_id FROM account_models WHERE account_id=?",
            (account_id,)).fetchall()
        for row in existing_rows:
            smid = row["model_id"]
            if smid not in agent.models and smid not in live_set:
                conn.execute(
                    "UPDATE account_models SET tier='unknown', paid=1,"
                    " roles_json='[]', status='unavailable', checked_at=?"
                    " WHERE account_id=? AND model_id=?",
                    (ts, account_id, smid))
    else:
        err = result.get("error") or "error"
        conn.execute(
            "UPDATE account_catalog_meta"
            " SET preflight_status=?, updated_at=? WHERE account_id=?",
            (f"error:{err}", ts, account_id))
    payload = {
        "account_id": account_id,
        "agent_id": agent.agent_id,
        "status": status,
        "unavailable": list(result.get("unavailable") or []),
        "live_count": (len(result["live_models"])
                       if result.get("live_models") is not None else None),
        "error": result.get("error"),
    }
    if unknown_live:
        payload["unknown_models"] = sorted(set(unknown_live))
    record_event(
        conn, "account.model_preflight", "coordinator",
        payload=json.dumps(payload, sort_keys=True),
        now=now)
    return result


def get_catalog_meta(conn, account_id):
    if not _table_exists(conn, "account_catalog_meta"):
        return None
    row = conn.execute(
        "SELECT * FROM account_catalog_meta WHERE account_id=?",
        (account_id,)).fetchone()
    if row is None:
        return None
    out = dict(row)
    out["env"] = json.loads(out.pop("env_json") or "{}")
    out["sandbox_rw_paths"] = json.loads(out["sandbox_rw_paths"] or "[]")
    out["allowed_tiers"] = json.loads(out["allowed_tiers"] or "[]")
    raw_live = out.pop("live_models_json", None)
    out["live_models"] = json.loads(raw_live) if raw_live is not None else None
    out["catalog_disabled"] = bool(out["catalog_disabled"])
    out["signed_out"] = bool(out["signed_out"])
    return out


def get_account_models(conn, account_id):
    if not _table_exists(conn, "account_models"):
        return {}
    rows = conn.execute(
        "SELECT * FROM account_models WHERE account_id=? ORDER BY model_id",
        (account_id,)).fetchall()
    return {
        r["model_id"]: {
            "model_id": r["model_id"],
            "tier": r["tier"],
            "paid": bool(r["paid"]),
            "roles": json.loads(r["roles_json"] or "[]"),
            "status": r["status"],
            "source": r["source"],
            "checked_at": r["checked_at"],
        }
        for r in rows
    }


def _json_path_list(paths, field):
    if paths is None:
        return "[]"
    if isinstance(paths, (str, bytes)):
        raise ValueError(f"{field} must be a list of path strings")
    try:
        values = list(paths)
    except TypeError as e:
        raise ValueError(f"{field} must be a list of path strings") from e
    if any(not isinstance(path, str) or not os.path.isabs(path)
           for path in values):
        raise ValueError(f"{field} must be a list of absolute path strings")
    return json.dumps(values)


def enroll(conn, *, account_id, provider, harness, alias, owner,
           credential_ref=None, capacity=1, teamrun_agent=None,
           sandbox_ro_paths=None, sandbox_rw_paths=None, now=None):
    sandbox_ro_json = _json_path_list(sandbox_ro_paths, "sandbox_ro_paths")
    sandbox_rw_json = _json_path_list(sandbox_rw_paths, "sandbox_rw_paths")
    try:
        conn.execute(
            "INSERT INTO accounts (account_id, provider, harness, alias,"
            " authorized_owner, credential_ref, capacity, teamrun_agent,"
            " sandbox_ro_paths, sandbox_rw_paths, created_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (account_id, provider, harness, alias, owner, credential_ref,
             capacity, teamrun_agent or None, sandbox_ro_json,
             sandbox_rw_json, str(now or "")),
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


def _infer_data_dir(conn):
    row = conn.execute("PRAGMA database_list").fetchone()
    if row is not None and row["file"]:
        import os
        return os.path.dirname(os.path.abspath(row["file"]))
    return None


def _operator_override_data(data_dir):
    """Read the already-validated operator override TOML for provenance.

    The merged catalog intentionally does not expose whether ``enabled=false``
    came from the packaged catalog or from the current operator override.
    M21-F3 depends on that distinction: an explicit operator disable is a
    hard barrier, while the packaged disabled default may be enabled with
    fresh owner evidence. ``load_catalog`` is always called before this data
    is consumed, so malformed input has already failed closed; parse errors
    here are still treated as catalog errors rather than ignored.
    """
    if data_dir is None:
        return {}
    path = Path(data_dir) / "agents.toml"
    if not path.exists():
        return {}
    try:
        raw = path.read_bytes()
    except OSError as e:
        raise agent_catalog.CatalogError(
            f"{path}: cannot read override catalog: {e}") from e
    try:
        data = tomllib.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as e:
        raise agent_catalog.CatalogError(
            f"{path}: invalid catalog TOML: {e}") from e
    return data if isinstance(data, dict) else {}


def _operator_override_disable_info(data_dir, agent_id, account_id, *,
                                    override_data=None):
    """Return (explicitly_disabled, override_reason) for an agent/account."""
    data = (override_data if override_data is not None
            else _operator_override_data(data_dir))
    agents = data.get("agents", {})
    if not isinstance(agents, dict):
        return False, None
    entry = agents.get(agent_id)
    if not isinstance(entry, dict):
        return False, None
    if entry.get("enabled") is False:
        return True, entry.get("disabled_reason")
    raw_accounts = entry.get("accounts", {})
    if not isinstance(raw_accounts, dict):
        return False, None
    acct = raw_accounts.get(account_id)
    if isinstance(acct, dict) and acct.get("enabled") is False:
        return True, acct.get("disabled_reason")
    return False, None


def catalog_enable_state(conn, account_id, *, data_dir=None, catalog=None):
    """Current catalog/override enable state for one account.

    ``current_owner_evidence`` is evidence supplied by the *current* effective
    catalog/override. ``stored_owner_evidence`` is audit/state evidence recorded
    in the database by an earlier enable or discovery. An explicit current
    operator disable without current evidence is exposed as
    ``operator_hard_disabled`` and must dominate the stored evidence (M21-F3).
    """
    meta = get_catalog_meta(conn, account_id)
    dd = data_dir if data_dir is not None else _infer_data_dir(conn)
    cat = catalog if catalog is not None else agent_catalog.load_catalog(
        data_dir=dd)
    found = cat.find_account(account_id)

    state = {
        "meta": meta,
        "agent": None,
        "account": None,
        "catalog_disabled": bool(meta and meta["catalog_disabled"]),
        "effective_disabled": bool(meta and meta["catalog_disabled"]),
        "disabled_reason": ((meta or {}).get("disabled_reason")
                            if meta else None),
        "stored_owner_evidence": (meta or {}).get("owner_evidence"),
        "current_owner_evidence": None,
        "operator_disabled": False,
        "operator_disabled_reason": None,
        "operator_hard_disabled": False,
    }
    if found is not None:
        agent, acct = found
        current_evidence = acct.owner_evidence or agent.owner_evidence
        op_disabled, op_reason = _operator_override_disable_info(
            dd, agent.agent_id, account_id)
        state.update({
            "agent": agent,
            "account": acct,
            "catalog_disabled": bool(
                state["catalog_disabled"] or acct.catalog_disabled
                or agent.catalog_disabled),
            "effective_disabled": not acct.enabled,
            "disabled_reason": (op_reason or acct.disabled_reason
                                or agent.disabled_reason
                                or state["disabled_reason"]),
            "current_owner_evidence": current_evidence,
            "operator_disabled": op_disabled,
            "operator_disabled_reason": op_reason,
        })
    state["operator_hard_disabled"] = bool(
        state["operator_disabled"] and not state["current_owner_evidence"])
    return state


def set_enabled(conn, account_id, enabled, now=None, *,
                owner_evidence=None, data_dir=None):
    _get(conn, account_id)
    ev_payload = {"account_id": account_id}
    evidence_clean = (
        str(owner_evidence).strip()
        if owner_evidence is not None and str(owner_evidence).strip()
        else None
    )
    if enabled:
        state = catalog_enable_state(
            conn, account_id, data_dir=data_dir)
        reason = state["disabled_reason"] or "catalog-disabled"
        if state["operator_hard_disabled"]:
            raise Conflict(
                f"account {account_id} is disabled by the current operator "
                f"override ({reason}); remove the override or supply "
                "owner_evidence in the current catalog override to enable")
        if state["catalog_disabled"]:
            current_evidence = state["current_owner_evidence"]
            if not evidence_clean and not current_evidence:
                raise Conflict(
                    f"account {account_id} is catalog-disabled ({reason}); "
                    "--owner-evidence TEXT is required to enable")
            if evidence_clean:
                ev_payload["owner_evidence"] = evidence_clean
                ev_payload["catalog_override"] = True
                if _table_exists(conn, "account_catalog_meta"):
                    conn.execute(
                        "UPDATE account_catalog_meta SET owner_evidence=?,"
                        " updated_at=? WHERE account_id=?",
                        (evidence_clean, str(now or ""), account_id))
            elif current_evidence:
                ev_payload["owner_evidence"] = current_evidence
                ev_payload["catalog_override"] = True
        elif evidence_clean:
            ev_payload["owner_evidence"] = evidence_clean
    conn.execute("UPDATE accounts SET enabled=? WHERE account_id=?",
                 (int(enabled), account_id))
    record_event(conn, "account.enabled" if enabled else "account.disabled",
                 "operator",
                 payload=json.dumps(ev_payload), now=now)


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


def _check_eligibility(conn, account_id, *, project_id, role, backend,
                       min_assurance="none", now=0.0, model=None, tier=None,
                       spend_limit_usd=None, stop_on_first=False):
    a = conn.execute(
        "SELECT * FROM accounts WHERE account_id=?", (account_id,)
    ).fetchone()
    if a is None:
        return ["not-enrolled"]
    reasons = []

    def add(reason):
        reasons.append(reason)
        return stop_on_first

    if not a["enabled"] and add("disabled"):
        return reasons
    dd = _infer_data_dir(conn)
    if dd is not None and (Path(dd) / "agents.toml").exists():
        state = catalog_enable_state(conn, account_id, data_dir=dd)
        if state["operator_hard_disabled"] and add("operator-disabled"):
            return reasons
    if a["lifecycle"] != "active" and add(f"lifecycle-{a['lifecycle']}"):
        return reasons
    if a["health"] == "expired" and add("health-expired"):
        return reasons
    meta = get_catalog_meta(conn, account_id)
    if meta is not None and meta["signed_out"] and add("unusable(signed-out)"):
        return reasons
    if (a["health"] == "cooldown" and (a["cooldown_until"] or 0) > now
            and add("health-cooldown")):
        return reasons
    if (ASSURANCE_ORDER[a["assurance"]] < ASSURANCE_ORDER[min_assurance]
            and add("assurance-insufficient")):
        return reasons
    grant_roles = ("lead", "pm") if role == "lead" else (role,)
    marks = ", ".join("?" for _ in grant_roles)
    g = conn.execute(
        f"SELECT 1 FROM account_grants WHERE account_id=? AND project_id=?"
        f" AND role IN ({marks}) AND backend=?",
        (account_id, project_id, *grant_roles, backend),
    ).fetchone()
    if g is None and add("no-grant"):
        return reasons
    if (a["limit_5h_seconds"] is not None
            and usage_seconds(conn, account_id, 5 * 3600, now)
            >= a["limit_5h_seconds"]
            and add("limit-5h")):
        return reasons
    if (a["limit_week_seconds"] is not None
            and usage_seconds(conn, account_id, 7 * 24 * 3600, now)
            >= a["limit_week_seconds"]
            and add("limit-week")):
        return reasons
    free = conn.execute(
        "SELECT 1 FROM account_slots WHERE account_id=? AND attempt_id IS NULL",
        (account_id,),
    ).fetchone()
    if free is None and add("capacity-full"):
        return reasons

    norm_tier = _RISK_TO_TIER.get(tier, tier) if tier is not None else None
    if meta is not None:
        allowed_tiers = meta["allowed_tiers"]
        if (norm_tier is not None and allowed_tiers
                and norm_tier not in allowed_tiers):
            if add("tier-disallowed"):
                return reasons

    if model is not None:
        live_models = meta["live_models"] if meta is not None else None
        acct_models = get_account_models(conn, account_id)
        eff_limit = spend_limit_usd
        if (eff_limit is None and project_id
                and _table_exists(conn, "projects")):
            prow = conn.execute(
                "SELECT spend_limit_usd FROM projects WHERE project_id=?",
                (project_id,)).fetchone()
            if prow is not None:
                eff_limit = float(prow["spend_limit_usd"])
        if eff_limit is None:
            eff_limit = 0.0
        if live_models is not None:
            if model not in live_models:
                reason = ("model-unavailable"
                          if (not acct_models or model in acct_models)
                          else "model-not-offered")
                if add(reason):
                    return reasons
        elif acct_models:
            mrow = acct_models.get(model)
            if mrow is None:
                if add("model-not-offered"):
                    return reasons
            elif mrow["status"] == "unavailable":
                if add("model-unavailable"):
                    return reasons
        if acct_models and model in acct_models:
            mrow = acct_models[model]
            if (mrow["status"] == "unavailable"
                    and "model-unavailable" not in reasons
                    and add("model-unavailable")):
                return reasons
            if (eff_limit <= 0
                    and (mrow["paid"] or mrow["tier"] == "unknown")
                    and add("spend-limit-0")):
                return reasons
            eff_role = "lead" if role == "pm" else role
            m_roles = mrow["roles"]
            if m_roles and eff_role not in m_roles:
                if add("model-disallowed-for-role"):
                    return reasons
        elif live_models is not None and model in live_models:
            # Fail closed if a live model has no catalog/account_models record.
            if eff_limit <= 0 and add("spend-limit-0"):
                return reasons
    return reasons


def eligibility(conn, account_id, *, project_id, role, backend,
                min_assurance="none", now=0.0, model=None, tier=None,
                spend_limit_usd=None):
    """Return None if the account may be dispatched, else a reason string."""
    reasons = _check_eligibility(
        conn, account_id, project_id=project_id, role=role, backend=backend,
        min_assurance=min_assurance, now=now, model=model, tier=tier,
        spend_limit_usd=spend_limit_usd, stop_on_first=True)
    return reasons[0] if reasons else None


QUOTA_BLOCK_REASONS = {"health-cooldown", "limit-5h", "limit-week"}


def eligibility_reasons(conn, account_id, *, project_id, role, backend,
                        min_assurance="none", now=0.0, model=None, tier=None,
                        spend_limit_usd=None):
    """All independent reasons an account is ineligible (empty if eligible)."""
    return _check_eligibility(
        conn, account_id, project_id=project_id, role=role, backend=backend,
        min_assurance=min_assurance, now=now, model=model, tier=tier,
        spend_limit_usd=spend_limit_usd, stop_on_first=False)


def _pool_member_rank(conn, pool_name, account_id):
    canon = _CANONICAL_POOL_NAMES.get(pool_name, pool_name)
    order = _POOL_ROLE_ORDERS.get(canon)
    if order is None:
        return 0
    agent_id = None
    if _table_exists(conn, "account_catalog_meta"):
        row = conn.execute(
            "SELECT agent_id FROM account_catalog_meta WHERE account_id=?",
            (account_id,)).fetchone()
        if row is not None:
            agent_id = row["agent_id"]
    if agent_id is None:
        row = conn.execute(
            "SELECT teamrun_agent FROM accounts WHERE account_id=?",
            (account_id,)).fetchone()
        if row is not None:
            agent_id = row["teamrun_agent"]
    if agent_id is None:
        return len(order) + 10
    key = _AGENT_RANK_ALIASES.get(agent_id, agent_id)
    if key in order:
        return order.index(key)
    if agent_id in order:
        return order.index(agent_id)
    return len(order) + 10


def _pick_pool_member(conn, pool_name, eligible):
    loads = {
        aid: conn.execute(
            "SELECT COUNT(*) FROM account_slots WHERE account_id=?"
            " AND attempt_id IS NOT NULL", (aid,)).fetchone()[0]
        for aid in eligible
    }
    return min(eligible,
               key=lambda a: (_pool_member_rank(conn, pool_name, a),
                              loads[a], a))


def select_account_detailed(conn, selector, *, project_id, role, backend,
                            min_assurance="none", now=0.0,
                            model=None, tier=None, spend_limit_usd=None):
    """select_account plus per-member complete ineligibility evidence."""
    mode = selector.get("mode")
    eff_model = model if model is not None else selector.get("model")
    eff_tier = tier if tier is not None else selector.get("tier")
    if mode == "exact":
        account_id = selector["id"]
        reasons = eligibility_reasons(
            conn, account_id, project_id=project_id, role=role,
            backend=backend, min_assurance=min_assurance, now=now,
            model=eff_model, tier=eff_tier, spend_limit_usd=spend_limit_usd)
        return {"account_id": account_id if not reasons else None,
                "reason": reasons[0] if reasons else None,
                "evidence": {account_id: reasons}}
    if mode == "pool":
        members = _pool_members(conn, selector["name"])
        evidence = {}
        eligible = []
        for acct in members:
            reasons = eligibility_reasons(
                conn, acct, project_id=project_id, role=role,
                backend=backend, min_assurance=min_assurance, now=now,
                model=eff_model, tier=eff_tier, spend_limit_usd=spend_limit_usd)
            evidence[acct] = reasons
            if not reasons:
                eligible.append(acct)
        if eligible:
            picked = _pick_pool_member(conn, selector["name"], eligible)
            return {"account_id": picked, "reason": None,
                    "evidence": evidence}
        return {"account_id": None,
                "reason": "pool-empty" if not members else next(
                    (r[0] for r in evidence.values() if r), "pool-empty"),
                "evidence": evidence}
    return {"account_id": None, "reason": "bad-selector", "evidence": {}}


def select_with_fallback(conn, primary_selector, fallback_selectors, *,
                         project_id, role, backend, min_assurance="none",
                         now=0.0, model=None, tier=None,
                         spend_limit_usd=None):
    """Try policy-authorized fallbacks only for quota-only pool exhaustion."""
    primary = dict(primary_selector)
    first = select_account_detailed(
        conn, primary, project_id=project_id, role=role, backend=backend,
        min_assurance=min_assurance, now=now, model=model, tier=tier,
        spend_limit_usd=spend_limit_usd)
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
            if "model" not in chosen and primary.get("model") is not None:
                chosen["model"] = primary["model"]
            if "tier" not in chosen and primary.get("tier") is not None:
                chosen["tier"] = primary["tier"]
            picked = select_account_detailed(
                conn, chosen, project_id=project_id, role=role,
                backend=backend, min_assurance=min_assurance, now=now,
                model=model, tier=tier, spend_limit_usd=spend_limit_usd)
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
                   min_assurance="none", now=0.0, model=None, tier=None,
                   spend_limit_usd=None):
    """Resolve an exact account or a named pool member.

    Returns (account_id, None) or (None, reason). An exact selector never
    falls back to another account.
    """
    mode = selector.get("mode")
    eff_model = model if model is not None else selector.get("model")
    eff_tier = tier if tier is not None else selector.get("tier")
    if mode == "exact":
        account_id = selector["id"]
        reason = eligibility(conn, account_id, project_id=project_id,
                             role=role, backend=backend,
                             min_assurance=min_assurance, now=now,
                             model=eff_model, tier=eff_tier,
                             spend_limit_usd=spend_limit_usd)
        return (account_id, None) if reason is None else (None, reason)
    if mode == "pool":
        members = _pool_members(conn, selector["name"])
        eligible = []
        for acct in members:
            if eligibility(conn, acct, project_id=project_id,
                           role=role, backend=backend,
                           min_assurance=min_assurance, now=now,
                           model=eff_model, tier=eff_tier,
                           spend_limit_usd=spend_limit_usd) is None:
                eligible.append(acct)
        if not eligible:
            return None, "pool-empty"
        return _pick_pool_member(conn, selector["name"], eligible), None
    raise ValueError(f"unknown selector mode: {mode}")


def next_pool_member(conn, selector, failed_account, *, project_id, role,
                     backend, tried_accounts, min_assurance="none", now=0.0,
                     model=None, tier=None, spend_limit_usd=None):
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
    eff_model = model if model is not None else selector.get("model")
    eff_tier = tier if tier is not None else selector.get("tier")
    members = _pool_members(conn, selector["name"])
    tried = set(tried_accounts)
    if failed_account is not None:
        tried.add(failed_account)
    if failed_account in members:
        start = members.index(failed_account) + 1
        members = members[start:] + members[:start]
    for account_id in members:
        if account_id in tried:
            continue
        if eligibility(conn, account_id, project_id=project_id, role=role,
                       backend=backend, min_assurance=min_assurance,
                       now=now, model=eff_model, tier=eff_tier,
                       spend_limit_usd=spend_limit_usd) is None:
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
