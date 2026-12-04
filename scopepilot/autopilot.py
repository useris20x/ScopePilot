"""M3 autopilot: one coordinator tick plus the daemon loop around it.

tick() runs the kernel steps in order — deadline defaults, restart
reconciliation (attempts + promotions), output collection with failure
classification/failover, submission, objective verification, critic
queueing, verdict consumption, staging integration, dispatch pass.
run_forever() wraps it in a pid-locked, SIGTERM-aware loop.

M5 (AC-4/AC-5): tick_all() runs the same pass over every active project
in one tick, closing with a single weighted-fair-share dispatch round
across all projects (scheduler.dispatch_pass_all), so shared account
and worker slots follow policy.toml per-project priority and caps.
"""

import argparse
import fcntl
import json
import os
import re
import signal
import sys
import time
from dataclasses import asdict, dataclass, field, replace

from . import accounts, contracts, decisions, gates, gitops, outputs
from . import policy as policy_mod
from . import promotion, scheduler, teamrun_import, threats
from .clock import Clock
from .db import connect, migrate, record_event, tx
from .errors import Conflict, ScopePilotError
from .runners import FakeRunner, LocalRunner

try:                                # alerts.py lands in a later milestone
    from . import alerts
except ImportError:
    alerts = None

_CRITIC_TASK = re.compile(r"^critic-(.+)-r(\d+)-([0-9a-f]{12})(?:-\d+)?$")
_QUOTA_COOLDOWN_S = 3600
CANDIDATE_GRACE_S = 120
_RISK_TIERS = {"high": "A", "critical": "A", "low": "C", "cosmetic": "C"}
_EMPTY_PROMO = {"applied": [], "unapplied": [], "held": []}


def _merge_report_ids(*groups):
    """Merge report question ids without duplicates, preserving order."""
    merged = []
    seen = set()
    for group in groups:
        for qid in group or []:
            if qid not in seen:
                seen.add(qid)
                merged.append(qid)
    return merged


@dataclass
class TickReport:
    """Per-step record of what one tick did. Supports attribute access,
    report["step"], .get() and .as_dict()."""

    defaults_applied: list = field(default_factory=list)
    reconciled: dict = field(default_factory=dict)
    promotions_reconciled: dict = field(default_factory=dict)
    collected: list = field(default_factory=list)
    submitted: list = field(default_factory=list)
    verified: list = field(default_factory=list)
    critics_queued: list = field(default_factory=list)
    verdicts_recorded: list = field(default_factory=list)
    integrated: list = field(default_factory=list)
    dispatched: dict = field(default_factory=dict)

    def __getitem__(self, key):
        try:
            return getattr(self, key)
        except AttributeError:
            raise KeyError(key)

    def __contains__(self, key):
        return hasattr(self, key)

    def get(self, key, default=None):
        return getattr(self, key, default)

    def as_dict(self):
        return asdict(self)

    @property
    def did_work(self):
        if (self.defaults_applied or self.collected or self.submitted
                or self.verified or self.critics_queued
                or self.verdicts_recorded or self.integrated):
            return True
        if any(self.reconciled.values()) \
                or any(self.promotions_reconciled.values()):
            return True
        return bool(self.dispatched.get("launched"))

    @property
    def idle(self):
        return not self.did_work


def _tier(risk, policy):
    if risk in policy.tiers:
        return risk
    return _RISK_TIERS.get(risk, "B")


def _data_dir(conn):
    db_path = conn.execute("PRAGMA database_list").fetchone()[2]
    return os.path.dirname(db_path) if db_path else "."


def _canonical_repo(data_dir, project_id, *, legacy=True):
    """The project's canonical repo: per-project repos/<pid>.git. With
    legacy=True the legacy single-project fallback data_dir/../canon.git
    is also tried so an existing sole-project deployment keeps promotion
    reconciliation, submission verification and staging integration
    (AC-4/F5). Callers pass legacy=True only when exactly one project is
    registered — under AC-5's shared dispatch round every project must
    declare its own canonical repo; resolving a sibling's pending
    promotions or submissions against the shared legacy checkout would
    act on the wrong repository (D-43/F9)."""
    cand = os.path.join(data_dir, "repos", f"{project_id}.git")
    if os.path.isdir(cand):
        return cand
    if legacy:
        cand = os.path.join(data_dir, "..", "canon.git")
        if os.path.isdir(cand):
            return cand
    return None


def _project_critic_model(conn, project_id):
    """Return project policy's ``critic_model`` when a non-empty string,
    else None (absent, empty or non-string omits the model key)."""
    row = conn.execute(
        "SELECT policy FROM projects WHERE project_id=?",
        (project_id,)).fetchone()
    if not row or not row["policy"]:
        return None
    try:
        cfg = json.loads(row["policy"])
    except (TypeError, json.JSONDecodeError):
        return None
    if not isinstance(cfg, dict):
        return None
    model = cfg.get("critic_model")
    if isinstance(model, str) and model:
        return model
    return None


def _failover_selector(task, policy):
    """The pool a failed task fails over within: its own selector when it
    is a pool, the tier's critic pool for critic tasks, else the policy
    route for the role."""
    sel = json.loads(task["account_selector"])
    if sel.get("mode") == "pool":
        return sel
    try:
        if task["role"] == "critic":
            name = policy_mod.critic_pool(policy, _tier(task["risk"], policy))
            if name:
                return {"mode": "pool", "name": name}
        routed = policy_mod.route(policy, task["role"])
    except ScopePilotError:
        return None
    return routed if routed.get("mode") == "pool" else None


def _attempt_diagnostics(col, info, output_text, log_text, now):
    """Terminal process evidence exposed by the runner, with only
    coordinator-derived fallbacks for the FakeRunner test double."""
    def first(key):
        return col[key] if key in col else info.get(key)

    unknown_reasons = {}
    for evidence in (col, info):
        reasons = evidence.get("unknown_reasons")
        if not isinstance(reasons, dict):
            continue
        for key in ("exit_code", "exit_signal", "last_output_at", "log_bytes"):
            if reasons.get(key):
                unknown_reasons.setdefault(key, reasons[key])
    log_bytes = first("log_bytes")
    if (log_bytes is None and log_text is not None
            and "log_bytes" not in unknown_reasons):
        log_bytes = len(str(log_text).encode())
    last_output = first("last_output_at")
    if (last_output is None and (output_text or log_text)
            and "last_output_at" not in unknown_reasons):
        last_output = now
    out = {"exit_code": first("exit_code"),
           "exit_signal": first("exit_signal"),
           "last_output_at": last_output,
           "log_bytes": log_bytes}
    if unknown_reasons:
        out["unknown_reasons"] = unknown_reasons
    return out


def _primary_pool_selector(conn, task):
    """Return the task's primary pool selector if it started as a pool
    task (even after intra-pool failover temporarily pinned exact)."""
    sel = json.loads(task["account_selector"])
    if sel.get("mode") == "pool":
        return sel
    first = conn.execute(
        "SELECT account_selector FROM attempts WHERE task_id=?"
        " AND task_revision=? AND account_selector IS NOT NULL"
        " ORDER BY created_at, attempt_id LIMIT 1",
        (task["task_id"], task["task_revision"])).fetchone()
    if first is not None:
        try:
            first_sel = json.loads(first["account_selector"])
        except (TypeError, json.JSONDecodeError):
            first_sel = None
        if isinstance(first_sel, dict) and first_sel.get("mode") == "pool":
            return first_sel
    return None


def _eligible_fallback_primary(conn, task, policy, *, project_id, tried, now):
    """Return the primary pool selector when a quota failure leaves no
    usable primary member and an ordered policy fallback can be
    evaluated in this tick's dispatch pass; None otherwise."""
    if policy is None:
        return None
    primary = _primary_pool_selector(conn, task)
    if primary is None:
        return None
    try:
        fallbacks = policy_mod.route(policy, task["role"]).get("fallback") or []
    except ScopePilotError:
        return None
    if not fallbacks:
        return None
    choice = accounts.select_with_fallback(
        conn, primary, fallbacks, project_id=project_id,
        role=task["role"], backend=task["backend"], now=now)
    if choice.get("fallback") is None or choice.get("account_id") in tried:
        return None
    return primary


def _task_row_dict(task):
    return {k: task[k] for k in task.keys()}


def _retry_selector_spend_permitted(conn, task, policy, selector):
    """Whether the task policy authorizes a concrete retry selector.

    Failover runs before the next dispatch pass, but the spend decision must
    not be deferred until after an incompatible exact selector has been
    pinned. Reuse the scheduler's canonical gate on a row copy; refusals
    fail closed here without escalating or writing usage."""
    if policy is None:
        return False
    probe = _task_row_dict(task)
    probe["account_selector"] = json.dumps(selector)
    try:
        scheduler._check_dispatch_spend(conn, policy, probe)
    except ScopePilotError:
        return False
    return True


def _retry_model_estimates(task, policy, pool_sel):
    """Positive-cost estimates already bound to a model by the task or its
    role route. They are never transferred to a different model."""
    estimates = {}
    sels = []
    try:
        sels.append(json.loads(task["account_selector"]))
    except (TypeError, json.JSONDecodeError):
        pass
    if isinstance(pool_sel, dict):
        sels.append(pool_sel)
    if policy is not None:
        try:
            sels.append(policy_mod.route(policy, task["role"]))
        except ScopePilotError:
            pass
    for sel in sels:
        model = sel.get("model") if isinstance(sel, dict) else None
        est = sel.get("est_usd") if isinstance(sel, dict) else None
        if isinstance(model, str) and model and est is not None:
            estimates.setdefault(model, est)
    return estimates


def _ordered_failover_accounts(conn, pool_sel, failed_account, task, policy,
                               *, project_id, tried, now):
    """Untried pool members in failover order, ignoring model constraints.

    The scan selector deliberately drops model/est_usd: model fit is
    evaluated per candidate below so a cross-provider failover can choose a
    catalog-compatible model instead of silently discarding the constraint."""
    if not isinstance(pool_sel, dict) or pool_sel.get("mode") != "pool":
        return []
    scan_sel = {k: v for k, v in pool_sel.items()
                if k not in ("model", "est_usd")}
    ordered = []
    seen = set(tried)
    while True:
        cand = accounts.next_pool_member(
            conn, scan_sel, failed_account, project_id=project_id,
            role=task["role"], backend=task["backend"], tried_accounts=seen,
            now=now or 0)
        if cand is None or cand in ordered:
            break
        ordered.append(cand)
        seen.add(cand)
    return ordered


def _account_model_candidates(conn, account_id, preferred=()):
    """Deterministic concrete-model candidates for an account: preferred
    first, then free/lower-risk catalog rows before paid or unknown rows."""
    rows = accounts.get_account_models(conn, account_id)
    out = []
    seen = set()

    def add(mid):
        if (isinstance(mid, str) and mid and mid not in seen
                and mid != scheduler.DEFAULT_DISPATCH_MODEL):
            seen.add(mid)
            out.append(mid)

    for mid in preferred:
        add(mid)

    def rank(mid):
        row = rows[mid]
        risky = row["paid"] or row["tier"] == "unknown"
        return (risky, mid)

    for mid in sorted(rows, key=rank):
        add(mid)
    return out


def _retry_selector_for_account(conn, task, policy, account_id, *,
                                preferred_model=None,
                                include_alternatives=True, pool_sel=None,
                                project_id, now):
    """Exact retry selector for one failover account, or None when no
    concrete model is both catalog-eligible there and policy-authorized."""
    tier = threats.task_tier(task["risk"])
    spend_limit = (policy_mod.spend_limit(policy, project_id)
                   if policy is not None else None)
    estimates = _retry_model_estimates(task, policy, pool_sel)
    preferred = [preferred_model] if preferred_model else []
    extra = ()
    if include_alternatives:
        routed_model = None
        if policy is not None:
            try:
                routed_model = policy_mod.route(policy, task["role"]).get("model")
            except ScopePilotError:
                routed_model = None
        extra = (routed_model,) if routed_model else ()
    candidates = _account_model_candidates(
        conn, account_id, preferred=(*preferred, *extra))
    if not include_alternatives:
        candidates = [m for m in candidates if m in preferred]
    offered = accounts.get_account_models(conn, account_id)
    for model in candidates:
        if model not in offered:
            continue
        selector = {"mode": "exact", "id": account_id, "model": model}
        if model in estimates:
            selector["est_usd"] = estimates[model]
        if accounts.eligibility(
                conn, account_id, project_id=project_id, role=task["role"],
                backend=task["backend"], now=now or 0, model=model,
                tier=tier, spend_limit_usd=spend_limit) is not None:
            continue
        if _retry_selector_spend_permitted(conn, task, policy, selector):
            return selector
    return None


def _modelless_retry_permitted(conn, task, policy, account_id):
    """True only when dropping the model really means the authorized,
    policy-declared backend-default classification — never when a routed
    concrete model would silently replace it."""
    if policy is None:
        return False
    selector = {"mode": "exact", "id": account_id}
    probe = _task_row_dict(task)
    probe["account_selector"] = json.dumps(selector)
    try:
        _model, _projected, is_default = scheduler._dispatch_cost(policy, probe)
        if not is_default:
            return False
        scheduler._check_dispatch_spend(conn, policy, probe)
    except ScopePilotError:
        return False
    return True


def _failover_retry(conn, task, policy, pool_sel, failed_account, *,
                    project_id, tried, now):
    """Choose the failover account and exact retry selector.

    A model on an exact-origin selector survives failover; a pool task's
    routed model injection is not an exact-selector constraint. The original
    exact model is preferred; cross-provider retries may use another
    catalog-offered model only when the same task policy/spend gate
    authorizes it. Dropping the model is a last resort and only for a
    policy-permitted backend default."""
    ordered = _ordered_failover_accounts(
        conn, pool_sel, failed_account, task, policy, project_id=project_id,
        tried=tried, now=now)
    if not ordered:
        return None, None
    try:
        task_sel = json.loads(task["account_selector"])
    except (TypeError, json.JSONDecodeError):
        task_sel = {}
    started_as_pool = _primary_pool_selector(conn, task) is not None
    preferred_model = None
    if not started_as_pool:
        preferred_model = (task_sel.get("model")
                           if isinstance(task_sel, dict) else None)
        if preferred_model is None and isinstance(pool_sel, dict):
            preferred_model = pool_sel.get("model")
    if preferred_model is None:
        account_id = ordered[0]
        return account_id, {"mode": "exact", "id": account_id}

    for account_id in ordered:
        selector = _retry_selector_for_account(
            conn, task, policy, account_id, preferred_model=preferred_model,
            include_alternatives=False, pool_sel=pool_sel,
            project_id=project_id, now=now)
        if selector is not None:
            return account_id, selector
    for account_id in ordered:
        selector = _retry_selector_for_account(
            conn, task, policy, account_id, preferred_model=preferred_model,
            include_alternatives=True, pool_sel=pool_sel,
            project_id=project_id, now=now)
        if selector is not None:
            return account_id, selector
    for account_id in ordered:
        if _modelless_retry_permitted(conn, task, policy, account_id):
            return account_id, {"mode": "exact", "id": account_id}
    return None, None


_NO_SIGNATURE_EVIDENCE = "no failure signature found"


def _signatureless_classification(failure, result=None):
    """Whether classification failed to find provider-side evidence.

    Unknown remains signatureless even when output is absent, because the
    classifier never established either a provider cause or the report-channel
    artifact failure. Once classification reaches incorrect_result, structured
    artifact evidence — including binding mismatch or a missing/unparsable
    worker report — outranks the provider diagnostic. Without the structured
    Result context, only the exact terminal evidence emitted by
    outputs.classify_failure for a valid artifact with no signature is treated
    as signatureless; free-form incorrect_result evidence is never enough.
    """
    if failure.error_class == "unknown":
        return True
    if failure.error_class != "incorrect_result":
        return False
    if result is not None:
        return result.error is None
    return failure.evidence == _NO_SIGNATURE_EVIDENCE


def _diagnostic_quota_failure(failure, runner, attempt_id, *, result=None):
    """Use the trusted local-provider diagnostic only as a fallback for an
    unknown/no-signature failure. It never reclassifies structured artifact
    failure evidence such as worker-report failure or BINDING_MISMATCH."""
    if runner is None or not _signatureless_classification(failure, result):
        return failure
    reader = getattr(runner, "read_provider_diagnostic", None)
    if reader is None:
        return failure
    try:
        diag = reader(attempt_id)
    except Exception:
        return failure
    quota_diag = diag.get("quota_classifier") if isinstance(diag, dict) else None
    if isinstance(quota_diag, dict) and quota_diag.get("outcome") == "quota":
        return outputs.Failure(
            "quota", False,
            "provider diagnostic quota_classifier outcome=quota")
    return failure


def _fail_attempt(conn, att, res, log_text, policy, project_id, now,
                  diagnostics=None, runner=None, failure=None):
    """Classify a terminal but unusable attempt, charge or spare the task
    budget, then fail over inside the pool with the tried set."""
    d = diagnostics or {}
    if failure is None:
        failure = outputs.classify_failure(
            res, log_text, exit_code=d.get("exit_code"),
            exit_signal=d.get("exit_signal"))
        failure = _diagnostic_quota_failure(
            failure, runner, att["attempt_id"], result=res)
    if att["account_id"]:
        if failure.error_class == "quota":
            accounts.set_health(conn, att["account_id"], "cooldown",
                                cooldown_until=(now or 0)
                                + _QUOTA_COOLDOWN_S, now=now)
        elif failure.error_class == "auth":
            accounts.set_health(conn, att["account_id"], "expired", now=now)
    task = conn.execute(
        "SELECT * FROM tasks WHERE task_id=? AND task_revision=?",
        (att["task_id"], att["task_revision"])).fetchone()
    scheduler.stop_attempt(conn, att["attempt_id"], now=now,
                           final_state="failed", runner=runner,
                           diagnostics=diagnostics)
    tried = {r[0] for r in conn.execute(
        "SELECT DISTINCT account_id FROM attempts WHERE task_id=?"
        " AND task_revision=? AND account_id IS NOT NULL",
        (att["task_id"], att["task_revision"]))}
    pool_sel = _primary_pool_selector(conn, task) or _failover_selector(
        task, policy)
    next_acc = None
    retry_selector = None
    if pool_sel is not None:
        next_acc, retry_selector = _failover_retry(
            conn, task, policy, pool_sel, att["account_id"],
            project_id=project_id, tried=tried, now=now or 0)
    project_policy = json.loads(conn.execute(
        "SELECT policy FROM projects WHERE project_id=?",
        (project_id,)).fetchone()["policy"] or "{}")
    max_attempts = project_policy.get("max_attempts")
    exhausted_budget = bool(
        failure.counts_against_budget and max_attempts
        and task["repair_count"] + 1 >= max_attempts)
    fallback_sel = None
    if (not exhausted_budget and next_acc is None
            and failure.error_class == "quota"):
        fallback_sel = _eligible_fallback_primary(
            conn, task, policy, project_id=project_id, tried=tried,
            now=now or 0)
    with tx(conn):
        if failure.counts_against_budget:
            conn.execute(
                "UPDATE tasks SET repair_count=repair_count+1"
                " WHERE task_id=? AND task_revision=?",
                (task["task_id"], task["task_revision"]))
        record_event(conn, "attempt.failed", "coordinator",
                     project_id=project_id, attempt_id=att["attempt_id"],
                     payload=json.dumps({
                         "attempt_id": att["attempt_id"],
                         "error_class": failure.error_class,
                         **({"reason": failure.evidence}
                            if failure.evidence in {
                                "worker report missing",
                                "worker report not-regular",
                                "worker report oversize",
                                "worker report secret-shaped",
                                "worker report unreadable",
                                "worker report unparsable: invalid JSON",
                                "worker report unparsable: invalid schema",
                                "worker report unparsable: no output",
                            } or re.fullmatch(r"worker report unparsable: (?:JSONDecodeError|ValueError|RecursionError|Empty|NotObject|UnicodeDecodeError|Unknown) at (?:[0-9]+|unknown)", failure.evidence) else {}),
                         "counts_against_budget":
                             failure.counts_against_budget,
                         "failed_account": att["account_id"],
                         "next_account": next_acc,
                         "tried_accounts": sorted(tried)}), now=now)
        if exhausted_budget:
            conn.execute(
                "UPDATE tasks SET status='deferred' WHERE task_id=?"
                " AND task_revision=?",
                (task["task_id"], task["task_revision"]))
        elif next_acc is not None:
            # dispatch_pass/select_account has no tried-set input, so the
            # failover pick is pinned as an exact selector for the retry
            conn.execute(
                "UPDATE tasks SET account_selector=? WHERE task_id=?"
                " AND task_revision=?",
                (json.dumps(retry_selector or {"mode": "exact", "id": next_acc}),
                 task["task_id"], task["task_revision"]))
        elif fallback_sel is not None:
            if json.loads(task["account_selector"]) != fallback_sel:
                conn.execute(
                    "UPDATE tasks SET account_selector=? WHERE task_id=?"
                    " AND task_revision=?",
                    (json.dumps(fallback_sel),
                     task["task_id"], task["task_revision"]))
        else:
            # pool exhausted (or exact selector): never re-dispatch an
            # already-tried account
            conn.execute(
                "UPDATE tasks SET status='waiting' WHERE task_id=?"
                " AND task_revision=?",
                (task["task_id"], task["task_revision"]))
    return failure


def _latest_candidate_seen(conn, attempt_id):
    """Latest active candidate sighting as (sha, created_at), or None.

    An intervening attempt.candidate_cleared event resets any prior sighting
    when a pushed candidate ref vanishes.
    """
    row = conn.execute(
        "SELECT kind, payload, created_at FROM events WHERE attempt_id=?"
        " AND kind IN ('attempt.candidate_seen', 'attempt.candidate_cleared')"
        " ORDER BY event_id DESC LIMIT 1",
        (attempt_id,)).fetchone()
    if row is None or row["kind"] == "attempt.candidate_cleared":
        return None
    try:
        payload = json.loads(row["payload"])
    except (TypeError, json.JSONDecodeError):
        payload = {}
    try:
        created_at = float(row["created_at"])
    except (TypeError, ValueError):
        created_at = None
    sha = payload.get("sha") if isinstance(payload, dict) else None
    if not isinstance(sha, str) or not sha:
        return None
    return sha, created_at


def _candidate_skip_recorded(conn, attempt_id, sha, reason):
    """True once this candidate and reason have been recorded."""
    for row in conn.execute(
            "SELECT payload FROM events WHERE attempt_id=?"
            " AND kind='attempt.auto_submit_skipped'",
            (attempt_id,)).fetchall():
        try:
            payload = json.loads(row["payload"])
        except (TypeError, json.JSONDecodeError):
            continue
        if (isinstance(payload, dict) and payload.get("sha") == sha
                and payload.get("reason") == reason):
            return True
    return False


def _record_auto_submit_skip(conn, att, project_id, sha, reason, now, base):
    """Record attempt.auto_submit_skipped once per SHA and reason."""
    attempt_id = att["attempt_id"]
    with tx(conn):
        if _candidate_skip_recorded(conn, attempt_id, sha, reason):
            return None
        record_event(
            conn, "attempt.auto_submit_skipped", "coordinator",
            project_id=project_id, attempt_id=attempt_id,
            payload=json.dumps({"sha": sha, "reason": reason}),
            now=now)
    return dict(base, auto_submit_skipped=reason)


def _read_running_worker_report(runner, att, inbox):
    """Read a still-running local worker's report via the M27C channel."""
    handle = att["external_handle"]
    if isinstance(runner, LocalRunner):
        h = None
        if handle:
            try:
                h = runner._load().get("handles", {}).get(handle)
            except Exception:
                h = None
        if not isinstance(h, dict):
            return None, "missing"
        return runner._read_worker_report(h)
    report_inbox = inbox
    loader = getattr(runner, "_load", None)
    if callable(loader) and handle:
        try:
            h = loader().get("handles", {}).get(handle)
            if (isinstance(h, dict) and isinstance(h.get("inbox"), str)
                    and h["inbox"]):
                report_inbox = h["inbox"]
        except Exception:
            pass
    if not report_inbox or not os.path.isdir(report_inbox):
        return None, "missing"
    path = os.path.join(os.path.realpath(report_inbox), "worker-report.json")
    return outputs.read_worker_report(path)


def _validate_running_worker_report(runner, att, project_id, sha, inbox):
    """Read, validate, and bind a running local worker's M27C report.

    Returns (doc, None) on success or (None, safe_reason) on failure.
    """
    report_text, read_err = _read_running_worker_report(runner, att, inbox)
    if read_err is not None or report_text is None:
        return None, f"worker report {read_err or 'missing'}"
    res = outputs.parse_worker_report(report_text)
    if not res.ok:
        if res.error == outputs.NOT_JSON and res.detail == "secret-shaped":
            return None, "worker report secret-shaped"
        if res.error == outputs.SCHEMA_INVALID:
            return None, "worker report unparsable: invalid schema"
        return None, f"worker report {res.error}"
    res = res.expect(
        project_id=project_id,
        task_id=att["task_id"],
        task_revision=f"{att['task_id']}-r{att['task_revision']}",
        attempt_id=att["attempt_id"],
        candidate_sha=sha,
    )
    if not res.ok:
        return None, "output binds a different subject"
    return res.doc, None


def _stop_submitted_local_attempt(conn, attempt_id, runner, now):
    """Run post-submit local stop_attempt and return (state, quarantined, err)."""
    stop_error = None
    try:
        scheduler.stop_attempt(conn, attempt_id, now=now, runner=runner)
    except ScopePilotError as e:
        stop_error = str(e)
    row = conn.execute(
        "SELECT state FROM attempts WHERE attempt_id=?",
        (attempt_id,)).fetchone()
    state = row["state"] if row is not None else "missing"
    return state, state == "quarantined", stop_error


def _observe_running_candidate(conn, att, project_id, data_dir, now, runner):
    """Observe a still-running local worker's pushed candidate ref.

    Reads only the per-attempt inbox ref (gitops no-Git reader) and the
    M27C worker-report file. Submits with the full validated report and
    digest after CANDIDATE_GRACE_S, then runs post-submit stop_attempt.
    """
    if not data_dir:
        return None, None
    attempt_id = att["attempt_id"]
    inbox = os.path.join(data_dir, "inbox", f"{attempt_id}.git")
    sha = (gitops.rev_parse_or_none(inbox, gitops.attempt_ref(attempt_id))
           if os.path.isdir(inbox) else None)
    seen = _latest_candidate_seen(conn, attempt_id)
    if sha is None:
        if seen is not None:
            with tx(conn):
                record_event(
                    conn, "attempt.candidate_cleared", "coordinator",
                    project_id=project_id, attempt_id=attempt_id,
                    payload=json.dumps({"sha": seen[0]}), now=now)
            return {
                "attempt_id": attempt_id,
                "task_id": att["task_id"],
                "role": "worker",
                "candidate_cleared": seen[0],
            }, None
        return None, None
    base = {
        "attempt_id": attempt_id,
        "task_id": att["task_id"],
        "role": "worker",
        "candidate_sha": sha,
    }
    if seen is None or seen[0] != sha:
        with tx(conn):
            record_event(
                conn, "attempt.candidate_seen", "coordinator",
                project_id=project_id, attempt_id=attempt_id,
                payload=json.dumps({"sha": sha}), now=now)
        return dict(base, candidate_seen=sha), None

    seen_at = seen[1]
    if seen_at is None:
        return dict(
            base, candidate_waiting=sha,
            waiting_reason="candidate-seen-time-unreadable"), None
    elapsed = (now or 0) - seen_at
    if elapsed < CANDIDATE_GRACE_S:
        return dict(
            base, candidate_waiting=sha,
            grace_remaining_s=CANDIDATE_GRACE_S - elapsed), None

    doc, report_err = _validate_running_worker_report(
        runner, att, project_id, sha, inbox)
    if report_err is not None:
        entry = _record_auto_submit_skip(
            conn, att, project_id, sha, report_err, now, base)
        return entry, None

    try:
        sid = scheduler.submit_candidate(
            conn,
            attempt_id=attempt_id,
            candidate_sha=sha,
            idempotency_key=f"autopilot-{attempt_id}",
            report_digest=scheduler.packet_digest(doc),
            report=doc,
            now=now,
            runner=runner,
        )
    except threats.InvalidThreatMap as e:
        reason = f"invalid tier-A threat_map: {e}"
        entry = _record_auto_submit_skip(
            conn, att, project_id, sha, reason, now, base)
        return entry or dict(base, auto_submit_skipped=reason), None
    except (ScopePilotError, RuntimeError) as e:
        return dict(base, submit_error=str(e)), None

    state, quarantined, stop_error = _stop_submitted_local_attempt(
        conn, attempt_id, runner, now)
    entry = dict(base, candidate_submitted=sha, submission_id=sid,
                 post_submit_state=state)
    if quarantined:
        entry["post_submit_stop"] = "quarantined"
    if stop_error is not None:
        entry["stop_error"] = stop_error
    return entry, sid


def _just_legacy_live_quarantined(conn, attempt_id):
    """True when Step 1 reconcile marked a live submitted local attempt as
    legacy_quarantined(live-identity) before Step 3 post-submit stop ran."""
    row = conn.execute(
        "SELECT kind, payload FROM events WHERE attempt_id=?"
        " AND kind IN ('attempt.legacy_quarantined', 'attempt.quarantined',"
        " 'attempt.legacy_resolved', 'attempt.stopped')"
        " ORDER BY event_id DESC LIMIT 1",
        (attempt_id,)).fetchone()
    if row is None or row["kind"] != "attempt.legacy_quarantined":
        return False
    try:
        payload = json.loads(row["payload"])
    except (TypeError, json.JSONDecodeError):
        return False
    return (isinstance(payload, dict)
            and payload.get("reason") == "live-identity"
            and payload.get("prior_state") == "submitted")


def _reconcile_submitted_local_attempts(conn, project_id, runners, report,
                                        *, now, skip_attempts=()):
    """T4 crash safety: finish post-submit stop for any submitted local
    attempt still reported live or still holding slots."""
    deferred = set()
    for att in conn.execute(
            "SELECT * FROM attempts WHERE project_id=?"
            " AND state IN ('submitted', 'quarantined')"
            " AND backend='local' ORDER BY created_at, attempt_id",
            (project_id,)).fetchall():
        attempt_id = att["attempt_id"]
        if attempt_id in skip_attempts:
            continue
        if (att["state"] == "quarantined"
                and not _just_legacy_live_quarantined(conn, attempt_id)):
            continue
        runner = ((runners.get(att["runner"]) if att["runner"] else None)
                  or runners.get(att["backend"]))
        if runner is None or att["external_handle"] is None:
            continue
        info = runner.inspect(att["external_handle"])
        status = info.get("status") if isinstance(info, dict) else None
        if att["state"] == "quarantined":
            if status != "running":
                continue
        elif (status in ("cancelled", "exited", "finished")
                and not scheduler._slots_held(conn, attempt_id)):
            continue
        state, quarantined, stop_error = _stop_submitted_local_attempt(
            conn, attempt_id, runner, now)
        if stop_error is not None:
            deferred.add(attempt_id)
        entry = {
            "attempt_id": attempt_id,
            "task_id": att["task_id"],
            "role": att["role"],
            "post_submit_reconciled": True,
            "post_submit_state": state,
        }
        if quarantined:
            entry["post_submit_stop"] = "quarantined"
        if stop_error is not None:
            entry["stop_error"] = stop_error
        report.collected.append(entry)
    return deferred


def _collect_worker(conn, att, res, col, log_text, policy, project_id, now,
                    pending, diagnostics=None, runner=None):
    if col.get("outcome") == "completed" and res.ok:
        res = res.expect(
            project_id=project_id, task_id=att["task_id"],
            task_revision=f"{att['task_id']}-r{att['task_revision']}",
            attempt_id=att["attempt_id"],
            candidate_sha=res.doc["candidate_sha"])
        if res.ok:
            pending.append((att, res))
            return {"attempt_id": att["attempt_id"],
                    "task_id": att["task_id"], "role": "worker",
                    "candidate_sha": res.doc["candidate_sha"]}
    failure = _fail_attempt(conn, att, res, log_text, policy, project_id,
                            now, diagnostics=diagnostics, runner=runner)
    return {"attempt_id": att["attempt_id"], "task_id": att["task_id"],
            "role": "worker", "error_class": failure.error_class}


def _collect_critic(conn, att, res, col, log_text, policy, project_id, now,
                    pending, diagnostics=None, runner=None):
    # convention: critic tasks are named critic-<task>-r<rev>-<attempt>,
    # reviewing the submission made by that worker attempt
    m = _CRITIC_TASK.match(att["task_id"])
    sub_sha = None
    if col.get("outcome") == "completed" and res.ok:
        expected = {"project_id": project_id, "gate": "task"}
        if m:
            expected["subject_revision"] = f"{m.group(1)}-r{m.group(2)}"
            srow = conn.execute(
                "SELECT candidate_sha FROM submissions WHERE attempt_id=?",
                (m.group(3),)).fetchone()
            sub_sha = srow["candidate_sha"] if srow else None
            if res.doc.get("candidate_sha") is not None and sub_sha:
                expected["candidate_sha"] = sub_sha
        res = res.expect(**expected)
        if res.ok and m:
            # criteria_revision may be a bare rev ("1") or a subject
            # revision ("t1-r1"); both bind the same task revision
            crit = str(res.doc["criteria_revision"])
            norm = crit.rpartition("-r")[2] if "-r" in crit else crit
            if norm != m.group(2):
                res = replace(
                    res, error=outputs.BINDING_MISMATCH,
                    detail=f"criteria_revision: expected rev {m.group(2)},"
                           f" got {crit!r}")
        if res.ok:
            pending.append((att, res, sub_sha,
                            m.group(1) if m else None,
                            int(m.group(2)) if m else None))
            return {"attempt_id": att["attempt_id"],
                    "task_id": att["task_id"], "role": "critic",
                    "verdict": res.doc["verdict"]}
    failure = _fail_attempt(conn, att, res, log_text, policy, project_id,
                            now, diagnostics=diagnostics, runner=runner)
    return {"attempt_id": att["attempt_id"], "task_id": att["task_id"],
            "role": "critic", "error_class": failure.error_class}


def _finish_critic_attempt(conn, att, now):
    with tx(conn):
        scheduler.record_attempt_end(conn, att["attempt_id"], now=now)
        conn.execute(
            "UPDATE attempts SET state='completed', updated_at=?"
            " WHERE attempt_id=?", (str(now), att["attempt_id"]))
        conn.execute(
            "UPDATE tasks SET status='delivered' WHERE task_id=?"
            " AND task_revision=?",
            (att["task_id"], att["task_revision"]))
        scheduler.release_slots(conn, att["attempt_id"])
        accounts.record_attempt_usage(conn, att, now)


def _critic_task_id(task, sub_attempt_id):
    """Critic task id for a submission: round 0 is plain, each
    INCONCLUSIVE review retry (reviews_used > 0) gets a -k suffix so a
    new critic task is queued instead of reusing the delivered one."""
    cid = (f"critic-{task['task_id']}-r{task['task_revision']}"
           f"-{sub_attempt_id}")
    if task["reviews_used"]:
        cid += f"-{task['reviews_used']}"
    return cid


def _queue_critics(conn, project_id, policy, now):
    """Step 6: verified worker tasks either auto-approve (tier with no
    critic pool) or get a critic task for their latest submission.
    Idempotent on an existing critic task id; called again from step 7
    after an INCONCLUSIVE verdict so the review retry dispatches in the
    same tick."""
    queued = []
    critic_model = _project_critic_model(conn, project_id)
    for task in conn.execute(
            "SELECT * FROM tasks WHERE project_id=? AND role='worker'"
            " AND status='verified' ORDER BY task_id",
            (project_id,)).fetchall():
        latest = conn.execute(
            "SELECT max(task_revision) AS r FROM tasks"
            " WHERE task_id=? AND project_id=?",
            (task["task_id"], project_id)).fetchone()["r"]
        if task["task_revision"] != latest:
            continue                            # superseded revision
        tier = _tier(task["risk"], policy)
        pool_name = policy_mod.critic_pool(policy, tier)
        if pool_name is None:
            # tier needs no critic: straight to approved for integration
            with tx(conn):
                cur = conn.execute(
                    "UPDATE tasks SET status='approved' WHERE task_id=?"
                    " AND task_revision=? AND status='verified'",
                    (task["task_id"], task["task_revision"]))
                if cur.rowcount:
                    record_event(
                        conn, "task.auto_approved", "coordinator",
                        project_id=project_id,
                        payload=json.dumps({"task_id": task["task_id"],
                                            "tier": tier}), now=now)
            continue
        sub = conn.execute(
            "SELECT s.* FROM submissions s JOIN attempts a"
            " ON s.attempt_id=a.attempt_id WHERE a.task_id=?"
            " AND a.task_revision=? ORDER BY s.created_at DESC LIMIT 1",
            (task["task_id"], task["task_revision"])).fetchone()
        if sub is None:
            continue
        critic_id = _critic_task_id(task, sub["attempt_id"])
        if conn.execute("SELECT 1 FROM tasks WHERE task_id=?",
                        (critic_id,)).fetchone():
            continue                            # already queued (idempotent)
        selector = {"mode": "pool", "name": pool_name}
        if critic_model is not None:
            selector["model"] = critic_model
        if task["reviews_used"]:
            # a review retry prefers a critic that has not yet reviewed
            # this submission; a single-member pool falls back to the
            # pool pick, which selects the same member again
            prefix = (f"critic-{task['task_id']}-r{task['task_revision']}"
                      f"-{sub['attempt_id']}%")
            tried = {r[0] for r in conn.execute(
                "SELECT DISTINCT account_id FROM attempts WHERE task_id"
                " LIKE ? AND account_id IS NOT NULL", (prefix,))}
            nxt = accounts.next_pool_member(
                conn, selector, None, project_id=project_id, role="critic",
                backend=task["backend"], tried_accounts=tried, now=now or 0)
            if nxt:
                selector = {"mode": "exact", "id": nxt}
                if critic_model is not None:
                    selector["model"] = critic_model
        with tx(conn):
            contracts.add_task(
                conn, task_id=critic_id, task_revision=1,
                project_id=project_id, goal_revision=task["goal_revision"],
                milestone_revision=task["milestone_revision"],
                outcome_id=task["outcome_id"], role="critic",
                backend=task["backend"], account_selector=selector,
                base_sha=sub["candidate_sha"],
                criterion_ids=json.loads(task["criterion_ids"]), now=now)
            conn.execute(
                "UPDATE tasks SET status='eligible', risk=?"
                " WHERE task_id=? AND task_revision=?",
                (tier, critic_id, 1))
        queued.append(critic_id)
    return queued


def _project_ids(conn):
    return [r[0] for r in conn.execute(
        "SELECT project_id FROM projects ORDER BY project_id")]


def _project_mode(conn, project_id):
    row = conn.execute(
        "SELECT policy FROM projects WHERE project_id=?",
        (project_id,)).fetchone()
    return policy_mod.project_mode(row["policy"] if row else None)


def _shadow_deadline_actions(conn, project_id, now):
    """AC-S1: the deadline-default actions the tick WOULD apply to this
    project — reported inside shadow.decision, never applied. Mirrors
    decisions.apply_due_defaults' queries and extend/close rules
    read-only: a shadow tick writes no decisions, attempts or task
    state (a demoted project's stale attempts get the same reporting).
    """
    actions = []
    for q in conn.execute(
            "SELECT question_id, default_action, default_authorized"
            " FROM decisions WHERE status='open' AND answered_at IS NULL"
            " AND decision_class NOT IN ('design_flaw','spend_over_limit')"
            " AND deadline IS NOT NULL AND deadline <= ?"
            " AND project_id=?", (now, project_id)).fetchall():
        actions.append({
            "question_id": q["question_id"],
            "action": (q["default_action"]
                       if q["default_authorized"] and q["default_action"]
                       else "hold")})
    for a in conn.execute(
            "SELECT a.* FROM attempts a JOIN tasks t"
            " ON t.task_id=a.task_id AND t.task_revision=a.task_revision"
            " AND t.active_fence=a.fence"
            " WHERE a.project_id=? AND a.deadline_at IS NOT NULL"
            " AND a.deadline_at <= ?"
            " AND a.state IN ('reserved','running')",
            (project_id, now)).fetchall():
        if conn.execute(
                "SELECT 1 FROM decisions WHERE authority_ref=?",
                (f"deadline-close:{a['task_id']}:{a['attempt_id']}",)
                ).fetchone() is not None:
            continue
        first = conn.execute(
            "SELECT 1 FROM decisions WHERE authority_ref=?",
            (f"deadline-extend:{a['task_id']}",)).fetchone()
        extended = decisions._extended_deadline(a, float(now or 0))
        actions.append({
            "attempt_id": a["attempt_id"], "task_id": a["task_id"],
            "action": ("extend" if first is None
                       and extended > float(now or 0) else "close")})
    return actions


def _record_shadow_decision(conn, pid, decision, policy, deadline_actions,
                            *, now=None):
    """The shadow tick's only durable output: a shadow.decision event
    binding what the allocator decided on the isolated snapshot — the
    task, the selector it was evaluated under, the policy route for the
    role, the critic tier, the deadline action and the gates' verdict.
    decision is one scheduler.simulate_pass decision, or None for the
    bare idle record."""
    routed = None
    if decision is not None and policy is not None:
        try:
            routed = policy_mod.route(policy, decision["role"])
        except ScopePilotError:
            routed = None
    payload = {
        "mode": "shadow",
        "round": decision["round"] if decision else 0,
        "task_id": decision["task_id"] if decision else None,
        "task_revision": decision["task_revision"] if decision else None,
        "role": decision["role"] if decision else None,
        # the selector the allocator evaluated — the task's stored
        # selector, never the policy route substituted for it
        "selector": decision["selector"] if decision else None,
        "backend": decision["backend"] if decision else None,
        "routed_selector": routed,
        "critic_tier": (_tier(decision["risk"], policy)
                        if decision is not None and policy is not None
                        else None),
        "outcome": decision["outcome"] if decision else "idle",
        "wait_reason": decision["wait_reason"] if decision else None,
        "account_id": decision["account_id"] if decision else None,
        "model": decision["model"] if decision else None,
        "projected_usd": (decision["projected_usd"] if decision else 0.0),
        "deadline_at": decision["deadline_at"] if decision else None,
        "deadline_actions": deadline_actions,
        "priority": (decision["priority"] if decision else
                     (policy_mod.project_priority(policy, pid)
                      if policy is not None else 1.0)),
    }
    record_event(conn, "shadow.decision", "coordinator", project_id=pid,
                 payload=json.dumps(payload), now=now)
    return payload


def _imported_revision_pools(snap, project_ids):
    """task_id -> {task_revision: the pool name an import wrote for it}.

    Provenance is the teamrun.import manifest, never the 'teamrun:'
    prefix — pool names are unrestricted, so an operator-configured
    teamrun:* pool is an explicit selector that must not be rewritten.
    Each manifest binds the EXACT revision the import created or
    carried (teamrun_import.imported_revisions): a manual later
    revision — even one cloning the imported selector, or one whose
    mapped content happens to match a manifest digest — is not
    attributed (F1)."""
    names = {}
    for pid in project_ids:
        proven, _ = teamrun_import.imported_revisions(snap, pid)
        for tid, revs in proven.items():
            dst = names.setdefault(tid, {})
            for rev, agent in revs.items():
                dst[rev] = f"teamrun:{agent or 'none'}"
    return names


def _routed_backend(snap, routed, *, project_id, role, runners, now):
    """The enrolled backend of the account normal routing selects for
    this task, evaluated on snap's CURRENT state (F2): the importer's
    'fake' placeholder says nothing about a real dispatch — each
    (member, backend) grant the routed selector reaches is a
    candidate, checked through the same eligibility() the allocator's
    select_account applies and ranked runner-backed first, then by the
    allocator's own (load, account_id) pick order. It is derived per
    task inside the simulated pass — after the earlier virtual
    reservations have landed on the snapshot — so a mixed-backend pool
    re-derives the backend the next grant would actually run instead
    of reusing a pick computed before any grant (which selects only
    fake-granted members or reports pool-empty for a pool with none).
    None when no member holds a grant for (project, role) under any
    backend."""
    if routed.get("mode") == "exact":
        members = [routed.get("id") or routed.get("account")]
    elif routed.get("mode") == "pool":
        members = [r[0] for r in snap.execute(
            "SELECT account_id FROM pools WHERE pool_name=?",
            (routed.get("name"),))]
    else:
        return None
    best_key = best = None
    for acct in members:
        if acct is None:
            continue
        for row in snap.execute(
                "SELECT DISTINCT backend FROM account_grants"
                " WHERE account_id=? AND project_id=? AND role=?",
                (acct, project_id, role)):
            b = row["backend"]
            eligible = accounts.eligibility(
                snap, acct, project_id=project_id, role=role,
                backend=b, now=now or 0) is None
            load = snap.execute(
                "SELECT COUNT(*) FROM account_slots WHERE account_id=?"
                " AND attempt_id IS NOT NULL", (acct,)).fetchone()[0]
            key = (b not in (runners or {}), not eligible, load, acct, b)
            if best_key is None or key < best_key:
                best_key, best = key, b
    return best


def _shadow_snapshot(conn, policy, project_ids, *, now=None):
    """AC-S2: the isolated in-memory copy the shadow round evaluates.

    The copy mirrors the things a live dispatch pass would see but the
    durable DB must never gain for shadow — writes land on this
    disposable snapshot only:

    - a live tick provisions the default global worker pool before the
      dispatch round (_ensure_worker_slots), so a source with no
      worker_slots rows gets the same default rows here — otherwise an
      all-shadow deployment would report 'worker-slots-full' for
      dispatches a live pass would grant;
    - imported team-run tasks carry artificial 'teamrun:<agent>' pool
      selectors and 'fake' backends (teamrun_import) — placeholders
      that predict nothing about a real dispatch, which goes through
      policy routing — so a proven import-written revision has its
      selector replaced by the role's routed selector; its backend is
      derived later, inside the simulated pass (_shadow_pass). Which
      (task_id, task_revision) pairs are import-written comes from the
      import manifest (_imported_revision_pools): a manual revision —
      even one whose content or selector matches a manifest digest —
      keeps the stored value, an explicit non-import selector keeps it
      too even when its pool name starts with 'teamrun:', and roles
      the policy cannot route (e.g. 'pm') keep it — no route is ever
      fabricated. The source rows stay byte-identical either way;
    - imported 'proposed' revisions are promoted to 'eligible' exactly
      as contracts.approve_plan would (its dependency gate included),
      so the ledger's pending tasks are decided like a live pass
      after plan approval — but ONLY the proven imported revisions:
      every other row approve_plan moved is restored to 'proposed',
      including manual revisions of imported task ids, which a
      task-id-keyed approval would wrongly decide (F3).

    Returns (snapshot, rewritable) — rewritable is the set of
    (task_id, task_revision) whose selector was rewritten here, the
    revisions the pass may also derive a real backend for. The caller
    closes the snapshot."""
    snap = scheduler._snapshot_db(conn)
    try:
        rewritable = set()
        if snap.execute(
                "SELECT COUNT(*) FROM worker_slots").fetchone()[0] == 0:
            scheduler.ensure_worker_slots(snap)
        if policy is not None and project_ids:
            imported = _imported_revision_pools(snap, project_ids)
            marks = ",".join("?" for _ in project_ids)
            for t in snap.execute(
                    "SELECT task_id, task_revision, role,"
                    " account_selector FROM tasks"
                    f" WHERE project_id IN ({marks})",
                    tuple(project_ids)).fetchall():
                sel = json.loads(t["account_selector"])
                if sel.get("mode") != "pool" or sel.get("name") != \
                        imported.get(t["task_id"], {}).get(
                            t["task_revision"]):
                    continue
                try:
                    routed = policy_mod.route(policy, t["role"])
                except ScopePilotError:
                    continue
                snap.execute(
                    "UPDATE tasks SET account_selector=? WHERE task_id=?"
                    " AND task_revision=?",
                    (json.dumps(routed), t["task_id"],
                     t["task_revision"]))
                rewritable.add((t["task_id"], t["task_revision"]))
            proposed = {(r["task_id"], r["task_revision"]) for r in
                        snap.execute(
                            "SELECT task_id, task_revision FROM tasks"
                            f" WHERE project_id IN ({marks})"
                            " AND status='proposed'",
                            tuple(project_ids))}
            proven = {(tid, rev) for tid, revs in imported.items()
                      for rev in revs}
            for pid in project_ids:
                contracts.approve_plan(snap, pid,
                                       milestone_revision="shadow",
                                       now=now)
            for tid, rev in proposed - proven:
                snap.execute(
                    "UPDATE tasks SET status='proposed' WHERE task_id=?"
                    " AND task_revision=? AND status='eligible'",
                    (tid, rev))
        return snap, rewritable
    except Exception:
        snap.close()
        raise


def _shadow_queues(work, runners, project_ids, *, now, blocked, capped):
    """The candidate queues dispatch_pass_all would build on this
    snapshot state — the same latest-revision eligibility, parked
    cap-bucket and already-tried exclusions and static gates — used to
    compute the contended-pool demand a committed virtual grant is
    charged against."""
    queues = {}
    for pid in project_ids:
        queue = []
        for task in work.execute(
                "SELECT * FROM tasks WHERE project_id=?"
                " AND status='eligible'"
                " AND task_revision = (SELECT max(task_revision)"
                " FROM tasks t2 WHERE t2.task_id = tasks.task_id)"
                " ORDER BY task_id", (pid,)).fetchall():
            if ((pid, scheduler._cap_bucket(task["role"])) in capped
                    or task["task_id"] in blocked):
                continue
            if scheduler._static_gate(work, pid, task, runners,
                                      now) is None:
                queue.append(task)
        queues[pid] = queue
    return queues


def _shadow_commit_grant(work, runners, *, policy, project_ids, pid,
                         task_id, task_revision, now, blocked, capped):
    """Commit one accepted virtual dispatch onto the snapshot — the
    same writes the simulated pass just made on its private copy:
    _reserve_gated (cap + spend gates, reserve()'s account/task/slot/
    fence/attempt claims and the authorized-spend charge) then the
    fair-service charge on the pools the grant drew from among THIS
    pre-grant state's contended pools. Later pass steps observe the
    grant exactly as the pass's own next iteration would, so a
    mixed-backend pool re-derives the next task's backend against the
    remaining capacity (F2)."""
    with tx(work):
        scheduler._ensure_fair_table(work)
        contended = scheduler._contended_pools(
            work, _shadow_queues(work, runners, project_ids, now=now,
                                 blocked=blocked, capped=capped))
        task = work.execute(
            "SELECT * FROM tasks WHERE task_id=? AND task_revision=?",
            (task_id, task_revision)).fetchone()
        attempt, reason, _model, _notify = scheduler._reserve_gated(
            work, policy, task, scheduler._cap_bucket(task["role"]),
            now, runners[task["backend"]].name)
        if attempt is None:
            raise Conflict(f"shadow grant diverged: {reason}")
        scheduler._charge_fair_service(
            work, pid,
            scheduler._drawn_pools(task, attempt) & contended)


_STATIC_WAIT_PREFIXES = ("project-budget", "no-runner",
                       "dependency-unstaged")


def _shadow_pass(work, runners, *, now, policy, project_ids, rewritable):
    """The simulated dispatch round, driven one accepted decision at a
    time so a proven import-written revision's backend is chosen
    INSIDE the pass — after the virtual reservations that precede it
    — never precomputed once for the whole pass (F2).

    Before each step, EVERY still-open rewritable revision's stored
    backend is re-derived through _routed_backend on the CURRENT
    snapshot, so the pass compares real candidates: left at the
    importer's 'fake' placeholder every imported task would static-gate
    'no-runner' in the same round, and the pending pick — and with it
    the derivation order — would degrade to project order instead of
    the weighted-fair-share key (AC-F1). A candidate that loses the
    step is then re-derived next iteration, after the winner's virtual
    reservation landed, so a mixed-backend pool still re-derives the
    next grant's backend against the remaining capacity.

    Each step re-runs scheduler.simulate_pass on the evolving
    snapshot; accepted dispatches are committed back through the same
    _reserve_gated/_charge_fair_service calls the pass itself makes
    (_shadow_commit_grant), so the allocator reads the state its own
    next iteration would see and the account it grants IS the
    allocator's pick for the derived backend. Waits need no commit
    (the pass re-derives them each run; `processed` keeps them
    single-recorded). Returns [(pid, decision)] in pass order with
    sequential round numbers."""
    processed = set()           # (pid, task_id) already accepted
    blocked = set()             # task_ids the grant path consumed
    capped = set()              # (pid, bucket) — a cap was observed
    ordered = []
    while True:
        for key in rewritable:
            row = work.execute(
                "SELECT project_id, role, backend, account_selector"
                " FROM tasks WHERE task_id=? AND task_revision=?",
                key).fetchone()
            if (row["project_id"], key[0]) in processed:
                continue
            backend = _routed_backend(
                work, json.loads(row["account_selector"]),
                project_id=row["project_id"], role=row["role"],
                runners=runners, now=now)
            if backend is not None and backend != row["backend"]:
                work.execute(
                    "UPDATE tasks SET backend=? WHERE task_id=?"
                    " AND task_revision=?", (backend, *key))
        sim = scheduler.simulate_pass(work, runners, now=now,
                                      policy=policy,
                                      project_ids=list(project_ids))
        pending = []
        for pos, pid in enumerate(project_ids):
            for idx, d in enumerate(sim[pid]["decisions"]):
                if (pid, d["task_id"]) not in processed:
                    pending.append((d["round"], pos, idx, pid, d))
        if not pending:
            return ordered
        pending.sort(key=lambda item: item[:3])
        _, _, _, pid, d = pending[0]
        key = (d["task_id"], d["task_revision"])
        processed.add((pid, key[0]))
        d["round"] = len(ordered)
        ordered.append((pid, d))
        if d["outcome"] == "dispatch":
            _shadow_commit_grant(
                work, runners, policy=policy, project_ids=project_ids,
                pid=pid, task_id=key[0], task_revision=key[1], now=now,
                blocked=blocked, capped=capped)
            blocked.add(key[0])
        elif not (d["wait_reason"] or "").startswith(
                _STATIC_WAIT_PREFIXES):
            # a grant-path refusal consumes the task for the rest of
            # the pass exactly like the allocator's blocked set —
            # static waits stay re-evaluable (and re-reported) instead
            blocked.add(key[0])
            if (d["wait_reason"] or "").startswith("cap-"):
                capped.add((pid, d["wait_reason"][len("cap-"):]))


def _shadow_round(conn, runners, *, now, policy, project_ids):
    """AC-S1/S2: the M5 weighted-fair-share dispatch round evaluated
    read-only for shadow-mode projects.

    The round is the allocator's own — scheduler.simulate_pass runs
    the identical candidate selection, static gates, contended-pool
    demand, weighted-fair ordering, cap/spend gates and reserve()
    grant on an isolated in-memory snapshot of the DB, so contending
    shadows observe caps, capacity and spend exactly as the real pass
    would while absolutely nothing reaches slot rows, runners, refs,
    the spend ledger or the source DB. Each returned decision is then
    recorded on the real DB as a shadow.decision event — the only
    durable output a shadow tick produces — in allocator round order.
    Returns {pid: [decision payloads]}."""
    deadline_actions = {pid: _shadow_deadline_actions(conn, pid, now)
                        for pid in project_ids}
    snap, rewritable = _shadow_snapshot(conn, policy, project_ids,
                                        now=now)
    try:
        ordered = _shadow_pass(snap, runners, now=now, policy=policy,
                               project_ids=project_ids,
                               rewritable=rewritable)
    finally:
        snap.close()
    results = {pid: [] for pid in project_ids}
    for pid, decision in ordered:
        results[pid].append(_record_shadow_decision(
            conn, pid, decision, policy, deadline_actions[pid], now=now))
    for pid in project_ids:
        if not results[pid] and deadline_actions[pid]:
            results[pid].append(_record_shadow_decision(
                conn, pid, None, policy, deadline_actions[pid], now=now))
    return results


def _ensure_worker_slots(conn):
    if conn.execute("SELECT COUNT(*) FROM worker_slots").fetchone()[0] == 0:
        scheduler.ensure_worker_slots(conn)


def _resolve_promotion(conn, intent_id, status, project_id, now):
    """Atomically transition one promotion intent pending -> status
    (D-43/F10): a CAS on the expected old state, so a stale resolution
    computed from a pre-resolution snapshot can never overwrite a newer
    terminal result a concurrent pass already wrote. Runs inside the
    caller's transaction; returns False when the intent was already
    resolved."""
    cur = conn.execute(
        "UPDATE promotions SET status=?, resolved_at=?"
        " WHERE intent_id=? AND status='pending'",
        (status, str(now), intent_id))
    if cur.rowcount == 0:
        return False
    if status == "applied":
        conn.execute(
            "UPDATE tasks SET status='delivered' WHERE project_id=?"
            " AND status='staged'", (project_id,))
    record_event(conn, "promotion.reconciled", "coordinator",
                 project_id=project_id,
                 payload=json.dumps({"intent_id": intent_id,
                                     "result": status}), now=now)
    return True


def _reconcile_promotions(conn, canon, project_id, now):
    """promotion.reconcile_promotions scoped to one project's pending
    intents: the shared implementation scans every pending promotion, so
    running it against a single project's canon would falsely resolve
    another project's pending promotion as 'held'. The per-intent
    resolution is identical."""
    report = {"applied": [], "unapplied": [], "held": []}
    for p in conn.execute(
            "SELECT * FROM promotions WHERE status='pending'"
            " AND project_id=?", (project_id,)).fetchall():
        marker = gitops.rev_parse_or_none(canon, p["marker_ref"])
        head = promotion._head(canon, p["target_ref"])
        if marker and head == p["new_sha"]:
            status = "applied"
        elif head == p["expected_old"] and not marker:
            status = "unapplied"
        else:
            status = "held"
        with tx(conn):
            transitioned = _resolve_promotion(
                conn, p["intent_id"], status, p["project_id"], now)
        if transitioned:
            report[status].append(p["intent_id"])
    return report


def tick(conn, project_id, runners, *, now, policy=None, canonical_repo=None,
         workdirs_dir=None, require_shadow=False):
    """One coordinator pass over the project. Idempotent: with no new
    runner output or due deadline a second tick changes nothing.
    require_shadow=True (shadow follow) re-checks the mode at tick
    time: a project that left shadow between the caller's own check and
    here returns an empty report marked skipped='not-shadow' instead of
    taking the live path."""
    mode = _project_mode(conn, project_id)
    if require_shadow and mode != "shadow":
        report = TickReport()
        # plain attribute — the AC-1-pinned as_dict() field list stays
        # unchanged
        report.skipped = "not-shadow"
        return report
    if policy is None:
        policy = policy_mod.load_policy()
    if mode == "shadow":
        # AC-S1: a shadow project is observed, never driven — no
        # reconcile, deadline application, collection, runner calls,
        # slots, refs, spend, notification delivery or report export;
        # the shadow.decision events the simulated round records are
        # the tick's only output for it.
        report = TickReport()
        # plain attribute — the AC-1-pinned as_dict() field list stays
        # unchanged; the shadow.decision events are the durable record
        report.shadow = _shadow_round(
            conn, runners, now=now, policy=policy,
            project_ids=[project_id])[project_id]
        return report
    data_dir = _data_dir(conn)
    if canonical_repo is None:
        canonical_repo = _canonical_repo(
            data_dir, project_id,
            legacy=(len(_project_ids(conn)) == 1))
    canon_ok = bool(canonical_repo) and os.path.isdir(canonical_repo)
    if workdirs_dir is None:
        workdirs_dir = os.path.join(data_dir, "workdirs")
    _ensure_worker_slots(conn)

    report = TickReport()
    from . import notify, reports
    notify.retry(conn, now=now, project_id=project_id)

    # 1. reconcile-on-restart FIRST: resolve launch ambiguity on runner
    # evidence before deadline enforcement runs — an overdue default
    # must never fire on an attempt whose launch evidence has not been
    # read (the reattach path re-issues the authorized deadline).
    report.reconciled = scheduler.reconcile(conn, runners, now=now,
                                            project_id=project_id)
    reconcile_defaults = (report.reconciled.get("defaults_applied")
                          if isinstance(report.reconciled, dict) else None)
    report.promotions_reconciled = (
        _reconcile_promotions(conn, canonical_repo, project_id, now)
        if canon_ok else dict(_EMPTY_PROMO))

    reports.transitions(conn, project_id, now=now)

    # 2. deadline defaults — scoped to this project (D-46/F9): a
    # single-project tick must never decide another project's overdue
    # attempts. An overdue reattach is caught here: reconcile keeps the
    # authorized deadline bound and this check — with its bounded 2x
    # extension cap — runs before the resumed attempt is used (F8).
    tick_defaults = decisions.apply_due_defaults(
        conn, now=now, project_id=project_id)
    report.defaults_applied = _merge_report_ids(
        reconcile_defaults, tick_defaults)

    _project_steps(conn, project_id, runners, report, now=now,
                   policy=policy, canonical_repo=canonical_repo,
                   canon_ok=canon_ok, workdirs_dir=workdirs_dir)

    # 9. dispatch pass
    report.dispatched = scheduler.dispatch_pass(conn, project_id, runners,
                                                now=now, policy=policy)
    reports.transitions(conn, project_id, now=now)
    return report


def _project_steps(conn, project_id, runners, report, *, now, policy,
                   canonical_repo, canon_ok, workdirs_dir):
    """Steps 3-8 of one tick for a single project, mutating report:
    output collection with failure classification/failover, submission,
    objective verification, critic queueing, verdict consumption and
    staging integration."""

    # 3. collect finished attempt output
    pending_workers, pending_critics = [], []
    collected_diagnostics = {}
    pushed_candidate_submissions = set()
    for att in conn.execute(
            "SELECT * FROM attempts WHERE project_id=? AND state='running'"
            " ORDER BY created_at, attempt_id", (project_id,)).fetchall():
        runner = runners.get(att["runner"] or att["backend"])
        if runner is None or att["external_handle"] is None:
            continue
        col = runner.collect(att["external_handle"])
        info = runner.inspect(att["external_handle"])
        if (col.get("outcome") == "unknown"
                and info.get("status") == "running"):
            if att["role"] == "worker" and att["backend"] == "local":
                entry, sid = _observe_running_candidate(
                    conn, att, project_id, _data_dir(conn), now, runner)
                if entry is not None:
                    report.collected.append(entry)
                if sid is not None:
                    report.submitted.append(sid)
                    pushed_candidate_submissions.add(att["attempt_id"])
            continue                                # still running
        output_text = col["output"] if "output" in col else info.get("output")
        log_text = col["log"] if "log" in col else info.get("log")
        if att["role"] not in ("worker", "critic"):
            continue
        diagnostics = _attempt_diagnostics(
            col, info, output_text, log_text, now)
        collected_diagnostics[att["attempt_id"]] = diagnostics
        scheduler.record_attempt_end(conn, att["attempt_id"], now=now,
                                     diagnostics=diagnostics)
        res = outputs.parse_output(att["role"], output_text)
        if att["role"] == "worker":
            entry = _collect_worker(conn, att, res, col, log_text, policy,
                                    project_id, now, pending_workers,
                                    diagnostics=diagnostics, runner=runner)
        else:
            entry = _collect_critic(conn, att, res, col, log_text, policy,
                                    project_id, now, pending_critics,
                                    diagnostics=diagnostics, runner=runner)
        report.collected.append(entry)

    stop_failed_submissions = _reconcile_submitted_local_attempts(
        conn, project_id, runners, report, now=now,
        skip_attempts=pushed_candidate_submissions)

    # 4. submission receipts for valid worker output
    for att, res in pending_workers:
        try:
            sid = scheduler.submit_candidate(
                conn, attempt_id=att["attempt_id"],
                candidate_sha=res.doc["candidate_sha"],
                idempotency_key=f"autopilot-{att['attempt_id']}",
                report_digest=scheduler.packet_digest(res.doc), report=res.doc,
                now=now,
                runner=runners.get(att["runner"] or att["backend"]),
                diagnostics=collected_diagnostics.get(att["attempt_id"]))
        except threats.InvalidThreatMap as e:
            with tx(conn):
                record_event(conn, "submit.failed", "coordinator",
                             project_id=project_id,
                             attempt_id=att["attempt_id"],
                             payload=json.dumps({
                                 "error": str(e),
                                 "error_class": "incorrect_result"}),
                             now=now)
            bad = replace(res, error=outputs.SCHEMA_INVALID, detail=str(e))
            _fail_attempt(
                conn, att, bad, None, policy, project_id, now,
                diagnostics=collected_diagnostics.get(att["attempt_id"]),
                runner=runners.get(att["runner"] or att["backend"]),
                failure=outputs.Failure(
                    "incorrect_result", True,
                    f"invalid tier-A threat_map: {e}"))
            continue
        except ScopePilotError as e:
            # superseded revision or stale fence: the attempt can never
            # submit, so finish it and free its slots instead of
            # re-collecting and re-failing on every tick
            with tx(conn):
                scheduler.release_slots(conn, att["attempt_id"])
                conn.execute(
                    "UPDATE attempts SET state='abandoned', updated_at=?"
                    " WHERE attempt_id=?", (str(now), att["attempt_id"]))
                if att["account_id"]:
                    accounts.record_attempt_usage(conn, att, now)
                trow = conn.execute(
                    "SELECT status FROM tasks WHERE task_id=?"
                    " AND task_revision=?",
                    (att["task_id"], att["task_revision"])).fetchone()
                latest = conn.execute(
                    "SELECT max(task_revision) AS r FROM tasks"
                    " WHERE task_id=?", (att["task_id"],)).fetchone()["r"]
                if (trow is not None and att["task_revision"] == latest
                        and trow["status"] == "in_progress"):
                    # fence went stale on the live revision: re-queue it
                    conn.execute(
                        "UPDATE tasks SET status='eligible' WHERE task_id=?"
                        " AND task_revision=?",
                        (att["task_id"], att["task_revision"]))
                record_event(conn, "submit.failed", "coordinator",
                             project_id=project_id,
                             attempt_id=att["attempt_id"],
                             payload=json.dumps({"error": str(e)}), now=now)
            continue
        report.submitted.append(sid)

    # 5. objective verification of pending submissions
    skip_verify = pushed_candidate_submissions | stop_failed_submissions
    if canon_ok:
        for att in conn.execute(
                "SELECT a.* FROM attempts a JOIN tasks t"
                " ON a.task_id=t.task_id AND a.task_revision=t.task_revision"
                " WHERE a.project_id=? AND a.state='submitted'"
                " AND t.status='in_progress'"
                " ORDER BY a.created_at, a.attempt_id",
                (project_id,)).fetchall():
            if att["attempt_id"] in skip_verify:
                continue
            seen = conn.execute(
                "SELECT 1 FROM events WHERE attempt_id=? AND kind IN"
                " ('submission.verified','submission.rejected')",
                (att["attempt_id"],)).fetchone()
            if seen:
                continue
            out = gates.verify_submission(
                conn, canonical_repo=canonical_repo,
                workdirs_dir=workdirs_dir, attempt_id=att["attempt_id"],
                now=now)
            if not out["problems"]:
                conn.execute(
                    "UPDATE attempts SET state='completed', updated_at=?"
                    " WHERE attempt_id=?", (str(now), att["attempt_id"]))
            report.verified.append({
                "attempt_id": att["attempt_id"], "task_id": att["task_id"],
                "problems": out["problems"],
                "check_results": out["check_results"]})

    # 6. a critic task per verified submission whose tier needs one
    report.critics_queued = _queue_critics(conn, project_id, policy, now)

    # 7. consume critic verdicts collected this tick
    for att, res, sub_sha, target_id, target_rev in pending_critics:
        doc = res.doc
        blocking = res.blocking_findings()
        verdict = doc["verdict"]
        if verdict == "PASS" and blocking:
            verdict = "CHANGES_REQUIRED"
        crit_ev = doc.get("criterion_evidence") or {}
        ttask = conn.execute(
            "SELECT status, criterion_ids, reviews_used FROM tasks"
            " WHERE task_id=? AND task_revision=?",
            (target_id, target_rev)).fetchone() if target_id else None
        if target_id is not None:
            latest_rev = conn.execute(
                "SELECT max(task_revision) AS r FROM tasks"
                " WHERE task_id=? AND project_id=?",
                (target_id, project_id)).fetchone()["r"]
            if latest_rev is not None and target_rev != latest_rev:
                # reviewed revision was superseded mid-review: retire the
                # critic attempt without failing over onto a doomed subject
                _finish_critic_attempt(conn, att, now)
                continue
        if (ttask is not None and doc.get("adjudicates") is None
                and ttask["status"] != "verified"):
            # crash after record_verdict committed (or an external verdict
            # already moved the subject out of 'verified'): finish the
            # critic attempt idempotently instead of failing over
            _finish_critic_attempt(conn, att, now)
            continue
        csha = doc.get("candidate_sha") or sub_sha
        if target_id is not None:
            latest_sub = conn.execute(
                "SELECT s.candidate_sha FROM submissions s JOIN attempts a"
                " ON s.attempt_id=a.attempt_id WHERE a.task_id=?"
                " AND a.task_revision=? ORDER BY s.created_at DESC LIMIT 1",
                (target_id, target_rev)).fetchone()
            if latest_sub is None or (csha and latest_sub["candidate_sha"] != csha):
                # pending submission moved (or none exists): retire the
                # stale critic attempt instead of failing over
                _finish_critic_attempt(conn, att, now)
                continue
        already = conn.execute(
            "SELECT 1 FROM events WHERE kind='verdict.consumed'"
            " AND attempt_id=?",
            (att["attempt_id"],)).fetchone()
        if already is not None:
            _finish_critic_attempt(conn, att, now)
            if verdict == "INCONCLUSIVE":
                report.critics_queued += _queue_critics(
                    conn, project_id, policy, now)
            continue
        cids = json.loads(ttask["criterion_ids"]) if ttask else []
        if (verdict == "INCONCLUSIVE" and ttask
                and ttask["reviews_used"] >= 1):
            # the single review retry is spent: record it as a terminal
            # verdict so the task recycles instead of wedging 'verified'
            verdict = "CHANGES_REQUIRED"
        if verdict == "PASS" and not crit_ev and cids:
            ev_ids = [r[0] for r in conn.execute(
                "SELECT result_id FROM check_results WHERE sha=?",
                (csha,))]
            crit_ev = {c: ev_ids or ["verified"] for c in cids}
        crit = str(doc["criteria_revision"])
        crit_norm = crit.rpartition("-r")[2] if "-r" in crit else crit
        try:
            vid = gates.record_verdict(
                conn, review_job_id=doc["review_job_id"], gate=doc["gate"],
                project_id=project_id,
                subject_revision=doc["subject_revision"],
                criteria_revision=crit_norm, verdict=verdict,
                criterion_evidence=crit_ev, findings=doc.get("findings"),
                base_sha=doc.get("base_sha"),
                candidate_sha=csha,
                evidence_manifest_digest=doc.get("evidence_manifest_digest"),
                adjudicates=doc.get("adjudicates"),
                attempt_id=att["attempt_id"], now=now)
        except (ScopePilotError, ValueError) as e:
            record_event(conn, "verdict.failed", "coordinator",
                         project_id=project_id, attempt_id=att["attempt_id"],
                         payload=json.dumps(
                             {"review_job_id": doc.get("review_job_id"),
                              "error": str(e)}), now=now)
            bad = replace(res, error=outputs.SCHEMA_INVALID, detail=str(e))
            _fail_attempt(
                conn, att, bad, None, policy, project_id, now,
                diagnostics=collected_diagnostics.get(att["attempt_id"]),
                runner=runners.get(att["runner"] or att["backend"]))
            continue
        _finish_critic_attempt(conn, att, now)
        report.verdicts_recorded.append(vid)
        if verdict == "INCONCLUSIVE":
            # reviews_used is now 1 and the task is still 'verified':
            # queue the one allowed review retry so step 9 can dispatch
            # it on this same tick (step 6 covers a crash between the
            # two on the next tick)
            report.critics_queued += _queue_critics(
                conn, project_id, policy, now)

    # 8. serial staging integration of approved tasks
    if canon_ok:
        prow = conn.execute(
            "SELECT staging_ref FROM projects WHERE project_id=?",
            (project_id,)).fetchone()
        staging_ref = prow["staging_ref"] if prow else "refs/heads/staging"
        for task in conn.execute(
                "SELECT * FROM tasks WHERE project_id=? AND role='worker'"
                " AND status='approved' ORDER BY task_id, task_revision",
                (project_id,)).fetchall():
            try:
                merged = promotion.integrate(
                    conn, canon=canonical_repo, workdirs_dir=workdirs_dir,
                    project_id=project_id, task_id=task["task_id"],
                    task_revision=task["task_revision"],
                    staging_ref=staging_ref, now=now)
            except ScopePilotError as e:
                record_event(conn, "integration.failed", "coordinator",
                             project_id=project_id,
                             payload=json.dumps(
                                 {"task_id": task["task_id"],
                                  "error": str(e)}), now=now)
                continue
            report.integrated.append({
                "task_id": task["task_id"],
                "task_revision": task["task_revision"],
                "staging_sha": merged})


def tick_all(conn, runners, *, now, policy=None, workdirs_dir=None):
    """AC-4: one coordinator pass over every active project. Returns
    {project_id: TickReport}.

    Deadline defaults run once (global) and are attributed to the owning
    project; reconcile, promotion reconciliation and steps 3-8 run per
    project; the tick closes with a single weighted-fair-share dispatch
    round across all projects (AC-5), so no project can consume the
    shared slots ahead of the fair-share order.
    """
    if policy is None:
        policy = policy_mod.load_policy()
    data_dir = _data_dir(conn)
    if workdirs_dir is None:
        workdirs_dir = os.path.join(data_dir, "workdirs")
    project_ids = _project_ids(conn)
    # AC-S1: shadow-mode projects are observed, never driven — they are
    # excluded from every mutating step (reconcile, deadline
    # application, collection, integration) and from the real dispatch
    # round; the shared worker slots exist only for live projects.
    shadow_pids = [pid for pid in project_ids
                   if _project_mode(conn, pid) == "shadow"]
    live_pids = [pid for pid in project_ids if pid not in shadow_pids]
    if live_pids:
        _ensure_worker_slots(conn)
    reports = {pid: TickReport() for pid in project_ids}
    from . import notify, reports as owner_reports
    notify.retry(conn, now=now)

    canons = {}
    for pid in live_pids:
        report = reports[pid]
        # 1. reconcile-on-restart FIRST, scoped to this project: resolve
        # launch ambiguity on runner evidence before the deadline
        # defaults below — an overdue default must never fire on an
        # attempt whose launch evidence has not been read.
        report.reconciled = scheduler.reconcile(
            conn, runners, now=now, project_id=pid)
        reconcile_defaults = (report.reconciled.get("defaults_applied")
                              if isinstance(report.reconciled, dict) else None)
        report.defaults_applied = _merge_report_ids(reconcile_defaults)
        # D-43/F9: every project needs its own canonical repo — no
        # fallback to the shared legacy checkout under the shared
        # dispatch round. A project without one is skipped (its
        # canon-dependent steps stay dormant) with an event.
        canonical_repo = _canonical_repo(
            data_dir, pid, legacy=(len(project_ids) == 1))
        canon_ok = canonical_repo is not None
        canons[pid] = (canonical_repo, canon_ok)
        if not canon_ok:
            record_event(
                conn, "canonical.missing", "coordinator",
                project_id=pid,
                payload=json.dumps({"expected": os.path.join(
                    data_dir, "repos", f"{pid}.git")}), now=now)
        report.promotions_reconciled = (
            _reconcile_promotions(conn, canonical_repo, pid, now)
            if canon_ok else dict(_EMPTY_PROMO))

    for pid in live_pids:
        owner_reports.transitions(conn, pid, now=now)

    # 2. deadline defaults (global): attribute each applied decision to
    # its owning project's report. With shadow projects enrolled the
    # same pass is scoped per live project instead — a shadow project's
    # due defaults are only REPORTED (shadow.decision), never applied.
    if shadow_pids:
        for pid in live_pids:
            for qid in decisions.apply_due_defaults(
                    conn, now=now, project_id=pid):
                reports[pid].defaults_applied = _merge_report_ids(
                    reports[pid].defaults_applied, [qid])
    else:
        for qid in decisions.apply_due_defaults(conn, now=now):
            row = conn.execute(
                "SELECT project_id FROM decisions WHERE question_id=?",
                (qid,)).fetchone()
            if row is not None and row["project_id"] in reports:
                project_report = reports[row["project_id"]]
                project_report.defaults_applied = _merge_report_ids(
                    project_report.defaults_applied, [qid])

    for pid in live_pids:
        report = reports[pid]
        canonical_repo, canon_ok = canons[pid]
        # 3-8. collect, submit, verify, critics, verdicts, integration
        _project_steps(conn, pid, runners, report, now=now,
                       policy=policy, canonical_repo=canonical_repo,
                       canon_ok=canon_ok, workdirs_dir=workdirs_dir)

    # 9. one shared weighted-fair-share dispatch round (AC-5) over the
    # live projects, then the same allocator evaluated read-only for
    # the shadow projects (AC-S1/S2): shadow candidates never enter the
    # real round and the shadow round never touches live state
    for pid, res in scheduler.dispatch_pass_all(
            conn, runners, now=now, policy=policy,
            project_ids=live_pids).items():
        reports[pid].dispatched = res
    if shadow_pids:
        for pid, res in _shadow_round(
                conn, runners, now=now, policy=policy,
                project_ids=shadow_pids).items():
            reports[pid].shadow = res   # see tick(): not a dataclass field
    for pid in live_pids:
        owner_reports.transitions(conn, pid, now=now)
    return reports


def _emit_alerts(conn, project_id, now):
    fn = getattr(alerts, "emit_if_changed", None) if alerts else None
    if fn:
        fn(conn, project_id, now=now)


def run_forever(data_dir, project_id=None, *, interval_s=2.0, once=False,
                policy=None, runners=None, clock=None, max_ticks=None,
                conn=None):
    """Daemon loop: tick every interval_s until SIGTERM/SIGINT or
    max_ticks. project_id=None covers every active project each tick
    (AC-4 tick_all; each reports entry is then a {project_id: TickReport}
    dict). An exclusive pid lock in data_dir refuses a second daemon;
    a signal during a tick lets it finish before exiting."""
    own_conn = False
    if conn is None and hasattr(data_dir, "execute"):
        conn, data_dir = data_dir, None
    if conn is None:
        conn = connect(data_dir)
        migrate(conn)
        own_conn = True
    if data_dir is None:
        data_dir = _data_dir(conn)
    if runners is None:
        runners = {"fake": FakeRunner(
                       os.path.join(data_dir, "fake-runner.json")),
                   "local": LocalRunner(
                       os.path.join(data_dir, "local-runner.json"))}
    clock = clock or Clock()

    stop = {"flag": False}

    def _handler(signum, frame):
        stop["flag"] = True

    old_handlers = {}
    try:
        for sig in (signal.SIGTERM, signal.SIGINT):
            old_handlers[sig] = signal.signal(sig, _handler)
    except ValueError:
        pass                                    # not on the main thread

    lock_path = os.path.join(data_dir, "autopilot.pid")
    fd = None
    try:
        fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as e:
            os.close(fd)
            fd = None
            raise Conflict("autopilot already running") from e
        os.ftruncate(fd, 0)
        os.write(fd, f"{os.getpid()}\n".encode())
    except Exception:
        if fd is not None:
            os.close(fd)
        for sig, h in old_handlers.items():
            signal.signal(sig, h)
        raise

    reports = []
    try:
        while True:
            if project_id is None:
                reports.append(tick_all(conn, runners, now=clock.now(),
                                        policy=policy))
                for pid in _project_ids(conn):
                    _emit_alerts(conn, pid, clock.now())
            else:
                reports.append(tick(conn, project_id, runners,
                                    now=clock.now(), policy=policy))
                _emit_alerts(conn, project_id, clock.now())
            if (once or stop["flag"]
                    or (max_ticks and len(reports) >= max_ticks)):
                break
            deadline = time.time() + interval_s
            while not stop["flag"] and time.time() < deadline:
                time.sleep(min(0.05, deadline - time.time()))
    finally:
        for sig, h in old_handlers.items():
            signal.signal(sig, h)
        try:
            os.unlink(lock_path)
        except OSError:
            pass
        os.close(fd)
        if own_conn:
            conn.close()
    return reports


def main(argv=None):
    p = argparse.ArgumentParser(prog="scopepilot.autopilot")
    p.add_argument("--data-dir", default=".scopepilot")
    p.add_argument("--project",
                   help="project to tick; omitted covers all projects")
    p.add_argument("--once", action="store_true")
    p.add_argument("--interval", type=float, default=2.0)
    p.add_argument("--policy")
    args = p.parse_args(argv)
    try:
        run_forever(args.data_dir, args.project, interval_s=args.interval,
                    once=args.once,
                    policy=(policy_mod.load_policy(args.policy)
                            if args.policy else None))
    except ScopePilotError as e:
        print(f"scopepilot-autopilot: {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
