import contextlib
import hashlib
import json
import os
import shutil
import sqlite3
import signal
import stat
import subprocess
import tempfile
import threading
import time
import uuid

from . import accounts, gitops, lessons, notify, threats
from . import policy as policy_mod
from .db import record_event, tx
from .errors import Conflict, FenceError, NotFound, ScopePilotError
from .runners import (FakeRunner, LocalRunner, _SCOPE_PROOFS,
                      _observe_scope_state, _read_proc_table,
                      _write_durable)


LIVE_STATES = ("reserved", "running", "waiting_decision", "cancelling",
               "quarantined")
WORKER_SLOT_DEFAULT = 2

# §6.4/§7.3: every start request must carry an authorized deadline —
# projects without an explicit attempt_seconds_limit get this one.
DEFAULT_ATTEMPT_SECONDS_LIMIT = 3600.0

# M5M/F7: a dispatch whose selector and role route both resolve no
# model runs the account's backend default. The spend gate authorizes
# that reserved classification — which must be declared in
# policy.toml [models]: undeclared fails closed, declared paid is
# refused unconditionally — instead of skipping the check. The name
# is never pinned into account_selector or the dispatch packet: those
# carry only real model names, so nothing invented reaches the runner.
DEFAULT_DISPATCH_MODEL = "backend-default"

# Per-attempt push inbox (§7.2): a workdir clone cannot be trusted to
# police its own pushes — it is fully under worker control — so its
# remote points at a coordinator-owned bare repo whose update hook is
# bound to exactly this attempt's ref namespace at creation time.
_INBOX_UPDATE_HOOK = """#!/bin/sh
# refname $1, oldrev $2, newrev $3 — bound to one attempt at creation.
case "$1" in
  refs/scopepilot/attempts/__ATTEMPT_ID__/*) exit 0 ;;
  *) echo "scopepilot: ref $1 is outside this attempt's namespace" >&2
     exit 1 ;;
esac
"""

# INTEG-F9: the mirror into canonical runs in pre-receive, BEFORE the
# inbox accepts the push, so a failed canonical write on the host
# rejects the push itself (a post-receive failure cannot). Inside the
# D-12 worker sandbox canonical is unmounted ([ ! -d "$canon" ]), so
# the inbox accepts the push into the attempt's own namespace and the
# coordinator mirrors inbox -> canonical in submit_candidate/reconcile
# (_mirror_attempt_inbox). The canonical update hook re-checks the
# namespace; coordinator-owned refs stay unreachable from the worker.
# D-204: the hook never invokes git in, or with GIT_DIR pointing at,
# the worker-writable inbox. Incoming quarantined objects are exposed
# to a host-created temporary bridge through git alternates; the bridge,
# never the inbox, is the pushing repository. That ordering is specific
# to pre-receive (the pushed refs do not exist yet); the later
# coordinator mirror is the canonical fetch mandated by D-204.
_INBOX_PRE_RECEIVE = """#!/bin/sh
canon="__CANON__"
inbox="__INBOX__"
if [ -d "$canon" ]; then
  PATH="${PATH:+$PATH:}/usr/bin:/bin"
  export PATH
  quarantine=$GIT_OBJECT_DIRECTORY
  cd / || exit 1
  unset GIT_DIR GIT_QUARANTINE_PATH GIT_OBJECT_DIRECTORY \
      GIT_ALTERNATE_OBJECT_DIRECTORIES
  while read old new ref; do
    case "$ref" in
      refs/scopepilot/attempts/__ATTEMPT_ID__/*) ;;
      *) exit 1 ;;
    esac
    tmp=$(mktemp -d /tmp/scopepilot-mirror.XXXXXX) || exit 1
    git -c core.hooksPath=/dev/null init --bare -q "$tmp/repo.git" \
      || { rm -rf "$tmp"; exit 1; }
    mkdir -p "$tmp/repo.git/objects/info" || { rm -rf "$tmp"; exit 1; }
    printf '%s\n' "$inbox/objects" \
      > "$tmp/repo.git/objects/info/alternates" || { rm -rf "$tmp"; exit 1; }
    if [ -n "$quarantine" ] && [ -d "$quarantine" ]; then
      printf '%s\n' "$quarantine" \
        >> "$tmp/repo.git/objects/info/alternates" \
        || { rm -rf "$tmp"; exit 1; }
    fi
    if [ "$new" = "0000000000000000000000000000000000000000" ]; then
      git -C "$tmp/repo.git" -c core.hooksPath=/dev/null \
        push "$canon" ":$ref" \
        || { rm -rf "$tmp"; exit 1; }
    else
      git -C "$tmp/repo.git" -c core.hooksPath=/dev/null \
        update-ref "$ref" "$new" || { rm -rf "$tmp"; exit 1; }
      git -C "$tmp/repo.git" -c core.hooksPath=/dev/null \
        push "$canon" "+$new:$ref" \
        || { rm -rf "$tmp"; exit 1; }
    fi
    rm -rf "$tmp"
  done
fi
exit 0
"""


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


# Approved task-instruction sources searched in order (INTEG-F1):
# the per-task packet first, then the project goal/criteria brief.
_TASK_SPEC_CANDIDATES = (
    "docs/tasks/{task_id}.md",
    "tasks/{task_id}.md",
    "docs/01-goal-and-brief.md",
)


def _selector_for_attempt(conn, task, attempt_id):
    """The dispatch selector durable for this attempt, falling back to
    the task selector for pre-M20 rows."""
    row = conn.execute(
        "SELECT account_selector FROM attempts WHERE attempt_id=?",
        (attempt_id,)).fetchone()
    if row is not None and row["account_selector"]:
        try:
            return json.loads(row["account_selector"])
        except (TypeError, json.JSONDecodeError):
            pass
    return json.loads(task["account_selector"])


_ATTEMPT_DIAGNOSTIC_FIELDS = (
    "exit_code", "exit_signal", "last_output_at", "log_bytes",
)
_TERMINAL_ATTEMPT_STATES = (
    "stopped", "failed", "abandoned", "submitted", "completed",
)


def _normalize_exit(exit_code, exit_signal):
    """Normalize negative process return codes into (exit_code, exit_signal)."""
    if isinstance(exit_code, bool):
        exit_code = None
    if isinstance(exit_code, int) and exit_code < 0:
        if exit_signal is None:
            try:
                exit_signal = signal.Signals(-exit_code).name
            except ValueError:
                exit_signal = f"SIG{-exit_code}"
        exit_code = None
    return exit_code, exit_signal


def _diagnostic_null_reasons(
        fields, reasons, *, wall_reason=None,
        last_output_default="runner supplied no last-output timestamp",
        log_bytes_default="runner supplied no log byte count"):
    """Build null_reasons for any None diagnostic fields without guessing."""
    out = dict(reasons or {})
    exit_code = fields.get("exit_code")
    exit_signal = fields.get("exit_signal")
    if exit_code is None and exit_signal is None:
        reason = "runner supplied neither exit code nor signal"
        out.setdefault("exit_code", reason)
        out.setdefault("exit_signal", reason)
    elif exit_code is None:
        out.setdefault("exit_code", "process ended by signal")
    elif exit_signal is None:
        out.setdefault("exit_signal", "process ended with an exit code")
    if "wall_seconds" in fields and fields["wall_seconds"] is None:
        out.setdefault(
            "wall_seconds",
            wall_reason
            or "terminal timestamp or attempt creation time is unavailable")
    if fields.get("last_output_at") is None:
        out.setdefault("last_output_at", last_output_default)
    if fields.get("log_bytes") is None:
        out.setdefault("log_bytes", log_bytes_default)
    return {k: out[k] for k, v in fields.items() if v is None and k in out}


def _collect_runner_diagnostics(handle, runner, *, pre_inspect=None):
    """Gather runner diagnostics and whether terminal status is confirmed.

    Runner-derived values are final only when inspect/collect explicitly
    confirm a terminal status (`exited`, `cancelled`, `finished`) with no
    errors, no provisional flag, and no contradictory status.
    """
    values = {}
    reasons = {}
    errors = []
    statuses = {}
    op_values = {}
    op_reasons = {}
    provisional_flagged = False
    for operation in ("inspect", "collect"):
        if operation == "inspect" and pre_inspect is not None:
            evidence = pre_inspect
        else:
            method = getattr(runner, operation, None)
            if not callable(method):
                continue
            try:
                evidence = method(handle)
            except Exception as exc:
                errors.append(
                    f"runner {operation} failed ({type(exc).__name__})")
                continue
        if isinstance(evidence, dict):
            status = evidence.get("status")
            if status is not None:
                statuses[operation] = status
            if evidence.get("provisional"):
                provisional_flagged = True
            cur_values = op_values.setdefault(operation, {})
            for key in _ATTEMPT_DIAGNOSTIC_FIELDS:
                if evidence.get(key) is None:
                    continue
                if (key in ("exit_code", "exit_signal")
                        and status is not None
                        and status not in _TERMINAL_STATUSES):
                    continue
                cur_values[key] = evidence[key]
                values[key] = evidence[key]
            ev_reasons = evidence.get("unknown_reasons")
            if isinstance(ev_reasons, dict):
                cur_reasons = op_reasons.setdefault(operation, {})
                for key in _ATTEMPT_DIAGNOSTIC_FIELDS:
                    if ev_reasons.get(key):
                        cur_reasons[key] = ev_reasons[key]
                        reasons[key] = ev_reasons[key]
    inspect_status = statuses.get("inspect")
    collect_status = statuses.get("collect")
    observed_status = (
        collect_status if collect_status is not None else inspect_status)
    contradictory = False
    if errors or provisional_flagged:
        confirmed_terminal = False
    elif collect_status is not None:
        if collect_status not in _TERMINAL_STATUSES:
            confirmed_terminal = False
            if inspect_status in _TERMINAL_STATUSES:
                contradictory = True
        elif inspect_status is not None and inspect_status not in (
                _TERMINAL_STATUSES | {"running"}):
            confirmed_terminal = False
            contradictory = True
        else:
            confirmed_terminal = True
    elif inspect_status is not None:
        confirmed_terminal = inspect_status in _TERMINAL_STATUSES
    else:
        confirmed_terminal = False
    # M21-F7: only collect observations can supply final log statistics,
    # including when collect omits a status and inspect confirms termination.
    if confirmed_terminal:
        collect_values = op_values.get("collect", {})
        collect_reasons = op_reasons.get("collect", {})
        for key in ("last_output_at", "log_bytes"):
            if key in collect_values:
                values[key] = collect_values[key]
            else:
                values.pop(key, None)
        for key in _ATTEMPT_DIAGNOSTIC_FIELDS:
            if key in collect_reasons:
                reasons[key] = collect_reasons[key]
            else:
                reasons.pop(key, None)
    if not confirmed_terminal and (
            errors or contradictory or provisional_flagged
            or observed_status is not None):
        values.pop("exit_code", None)
        values.pop("exit_signal", None)
    return (
        values, reasons, errors, observed_status,
        confirmed_terminal, contradictory)


def record_attempt_end(conn, attempt_id, *, now, diagnostics=None):
    """Persist terminal diagnostics and explain any unavailable evidence."""
    att = _attempt(conn, attempt_id)
    try:
        if now is None:
            raise TypeError("terminal timestamp unavailable")
        wall = max(0.0, float(now) - float(att["created_at"]))
    except (TypeError, ValueError):
        wall = None
    d = diagnostics or {}
    exit_code, exit_signal = _normalize_exit(
        d.get("exit_code"), d.get("exit_signal"))
    fields = {
        "exit_code": exit_code,
        "exit_signal": exit_signal,
        "wall_seconds": wall,
        "last_output_at": d.get("last_output_at"),
        "log_bytes": d.get("log_bytes"),
    }
    provisional = d.get("provisional_diagnostics")
    if not isinstance(provisional, dict):
        provisional = {}
    for key in provisional:
        if key in fields:
            fields[key] = None
    evidence_reasons = dict(d.get("unknown_reasons") or {})
    prov_reason = (d.get("provisional_reason")
                   or "running_at_terminal_record")
    for key in provisional:
        if key in fields:
            evidence_reasons.setdefault(key, prov_reason)
    is_acpx = (_task_field(att, "runner") == "acpx"
               or _task_field(att, "backend") == "acpx")
    null_reasons = _diagnostic_null_reasons(
        fields, evidence_reasons,
        last_output_default=("log_unavailable" if is_acpx
                             else "runner supplied no last-output timestamp"),
        log_bytes_default=("log_unavailable" if is_acpx
                           else "runner supplied no log byte count"))
    first_end = att["ended_at"] is None
    exit_known = att["exit_code"] is not None or att["exit_signal"] is not None
    conn.execute(
        "UPDATE attempts SET ended_at=COALESCE(ended_at, ?),"
        " exit_code=CASE WHEN exit_code IS NULL AND exit_signal IS NULL"
        "   THEN ? ELSE exit_code END,"
        " exit_signal=CASE WHEN exit_code IS NULL AND exit_signal IS NULL"
        "   THEN ? ELSE exit_signal END,"
        " wall_seconds=COALESCE(wall_seconds, ?),"
        " last_output_at=COALESCE(last_output_at, ?),"
        " log_bytes=COALESCE(log_bytes, ?)"
        " WHERE attempt_id=?",
        (now, None if exit_known else fields["exit_code"],
         None if exit_known else fields["exit_signal"], wall,
         fields["last_output_at"], fields["log_bytes"], attempt_id))
    if first_end:
        payload = {
            "diagnostics": fields,
            "null_reasons": null_reasons,
        }
        if provisional:
            payload["provisional_diagnostics"] = provisional
        record_event(
            conn, "attempt.ended", "coordinator",
            project_id=att["project_id"], attempt_id=attempt_id,
            payload=json.dumps(payload), now=now)


def _attempt_end_diagnostics(att, runner=None, diagnostics=None, *,
                             unavailable_reason=None,
                             running_reason="running_at_terminal_record",
                             pre_inspect=None):
    """Merge caller- or runner-provided terminal evidence without guessing."""
    result = dict(diagnostics or {})
    reasons = dict(result.get("unknown_reasons") or {})
    handle = att["external_handle"]
    observed_status = None
    confirmed_terminal = False
    contradictory = False
    errors = []
    runner_evidence = {}
    runner_reasons = {}
    if runner is not None and handle is not None:
        (runner_evidence, runner_reasons, errors,
         observed_status, confirmed_terminal, contradictory) = \
            _collect_runner_diagnostics(handle, runner,
                                        pre_inspect=pre_inspect)
        for err in errors:
            for key in _ATTEMPT_DIAGNOSTIC_FIELDS:
                if result.get(key) is None:
                    reasons.setdefault(key, err)
    runner_keys = set()
    for key, value in runner_evidence.items():
        if result.get(key) is None:
            result[key] = value
            runner_keys.add(key)
    for key, rsn in runner_reasons.items():
        if result.get(key) is None:
            reasons.setdefault(key, rsn)
    reason = unavailable_reason
    if runner is not None and handle is None:
        reason = "attempt has no external handle"
    elif (runner is not None and handle is not None
          and _task_field(att, "backend") != "ao"
          and not confirmed_terminal):
        if errors:
            prov_reason = errors[0]
            reason = reason or prov_reason
        elif contradictory:
            prov_reason = "runner reported contradictory status"
            reason = reason or prov_reason
        elif observed_status == "running" and running_reason:
            prov_reason = running_reason
            reason = running_reason
        elif observed_status == "running":
            prov_reason = reason or "running_at_terminal_record"
        elif observed_status is not None:
            prov_reason = f"runner status {observed_status!r} is not terminal"
            reason = reason or prov_reason
        else:
            prov_reason = "runner supplied no terminal status"
            reason = reason or prov_reason
        if unavailable_reason is not None:
            for exit_key in ("exit_code", "exit_signal"):
                if exit_key in runner_keys:
                    result.pop(exit_key, None)
                    runner_keys.discard(exit_key)
        provisional = {
            key: result[key] for key in sorted(runner_keys)
            if result.get(key) is not None
        }
        if provisional:
            result["provisional_diagnostics"] = provisional
            result["provisional_reason"] = prov_reason
    if reason:
        code = result.get("exit_code")
        sig = result.get("exit_signal")
        is_int = isinstance(code, int) and not isinstance(code, bool)
        has_code = (is_int and code >= 0) or (code is not None and not is_int)
        has_signal = sig is not None or (is_int and code < 0)
        for key in _ATTEMPT_DIAGNOSTIC_FIELDS:
            if result.get(key) is not None:
                continue
            if key == "exit_signal" and has_code:
                continue
            if key == "exit_code" and has_signal:
                continue
            reasons.setdefault(key, reason)
    result["unknown_reasons"] = reasons
    return result


def _backfill_terminal_diagnostics(conn, runners, *, now=None,
                                   project_id=None):
    """Fill NULL terminal diagnostic fields for ended non-AO attempts from
    confirmed terminal runner evidence; never overwrite non-NULL values."""
    q = (
        "SELECT attempt_id, project_id, runner, backend, external_handle"
        " FROM attempts"
        " WHERE state IN ('stopped','failed','abandoned','submitted',"
        "'completed')"
        " AND external_handle IS NOT NULL"
        " AND backend != 'ao'"
        " AND (ended_at IS NOT NULL OR EXISTS ("
        "   SELECT 1 FROM events e WHERE e.attempt_id=attempts.attempt_id"
        "   AND e.kind='attempt.ended'))"
        " AND ((exit_code IS NULL AND exit_signal IS NULL)"
        "   OR last_output_at IS NULL OR log_bytes IS NULL)"
    )
    args = ()
    if project_id:
        q += " AND project_id=?"
        args = (project_id,)
    backfilled = []
    for row in conn.execute(
            q + " ORDER BY created_at, attempt_id", args).fetchall():
        runner = (runners or {}).get(row["runner"] or row["backend"])
        if runner is None:
            continue
        (values, runner_reasons, errors, _observed_status,
         confirmed_terminal, _contradictory) = \
            _collect_runner_diagnostics(row["external_handle"], runner)
        if not confirmed_terminal:
            continue
        exit_code, exit_signal = _normalize_exit(
            values.get("exit_code"), values.get("exit_signal"))
        last_output_at = values.get("last_output_at")
        log_bytes = values.get("log_bytes")
        with tx(conn):
            att = _attempt(conn, row["attempt_id"])
            if att["state"] not in _TERMINAL_ATTEMPT_STATES:
                continue
            exit_known = (att["exit_code"] is not None
                          or att["exit_signal"] is not None)
            fill_code = (exit_code if (not exit_known
                                       and exit_code is not None) else None)
            fill_sig = (exit_signal if (not exit_known
                                        and exit_signal is not None) else None)
            fill_last = (last_output_at if (att["last_output_at"] is None
                                            and last_output_at is not None)
                         else None)
            fill_bytes = (log_bytes if (att["log_bytes"] is None
                                        and log_bytes is not None) else None)
            conn.execute(
                "UPDATE attempts SET"
                " exit_code=CASE WHEN exit_code IS NULL"
                "   AND exit_signal IS NULL THEN ? ELSE exit_code END,"
                " exit_signal=CASE WHEN exit_code IS NULL"
                "   AND exit_signal IS NULL THEN ? ELSE exit_signal END,"
                " last_output_at=COALESCE(last_output_at, ?),"
                " log_bytes=COALESCE(log_bytes, ?)"
                " WHERE attempt_id=?",
                (fill_code, fill_sig, fill_last, fill_bytes,
                 att["attempt_id"]))
            after = _attempt(conn, att["attempt_id"])
            filled = {
                k: after[k] for k in _ATTEMPT_DIAGNOSTIC_FIELDS
                if att[k] is None and after[k] is not None
            }
            prev_ev = conn.execute(
                "SELECT payload FROM events WHERE attempt_id=? AND kind IN"
                " ('attempt.ended','attempt.diagnostics_backfilled',"
                " 'attempt.diagnostics_updated')"
                " ORDER BY event_id DESC LIMIT 1",
                (att["attempt_id"],)).fetchone()
            had_provisional_reason = False
            if prev_ev is not None:
                try:
                    prev_payload = json.loads(prev_ev["payload"])
                    prev_reasons = prev_payload.get("null_reasons") or {}
                    had_provisional_reason = (
                        bool(prev_payload.get("provisional_diagnostics"))
                        or any(
                            v == "running_at_terminal_record"
                            or (isinstance(v, str) and (
                                v.startswith("runner status ")
                                or v.startswith("runner inspect failed")
                                or v.startswith("runner collect failed")
                                or v in (
                                    "runner supplied no terminal status",
                                    "runner reported contradictory status",
                                )))
                            for v in prev_reasons.values()))
                except (TypeError, ValueError, AttributeError):
                    pass
            if not filled and not had_provisional_reason:
                continue
            final_fields = {k: after[k] for k in _ATTEMPT_DIAGNOSTIC_FIELDS}
            err_reason = errors[0] if errors else None
            is_acpx = (_task_field(att, "runner") == "acpx"
                       or _task_field(att, "backend") == "acpx")
            base_reasons = {}
            for k in _ATTEMPT_DIAGNOSTIC_FIELDS:
                if after[k] is None:
                    if k in runner_reasons:
                        base_reasons[k] = runner_reasons[k]
                    elif err_reason:
                        base_reasons[k] = err_reason
            if after["exit_code"] is None and after["exit_signal"] is None:
                fallback_exit = (
                    runner_reasons.get("exit_code")
                    or runner_reasons.get("exit_signal")
                    or err_reason
                    or "runner did not provide terminal diagnostics")
                base_reasons.setdefault("exit_code", fallback_exit)
                base_reasons.setdefault("exit_signal", fallback_exit)
            null_reasons = _diagnostic_null_reasons(
                final_fields, base_reasons,
                last_output_default=(
                    "log_unavailable" if is_acpx
                    else "runner did not provide terminal diagnostics"),
                log_bytes_default=(
                    "log_unavailable" if is_acpx
                    else "runner did not provide terminal diagnostics"))
            kind = ("attempt.diagnostics_backfilled"
                    if filled else "attempt.diagnostics_updated")
            record_event(
                conn, kind, "coordinator",
                project_id=att["project_id"],
                attempt_id=att["attempt_id"],
                payload=json.dumps({
                    "filled": filled,
                    "diagnostics": final_fields,
                    "null_reasons": null_reasons,
                }),
                now=now)
            if filled:
                backfilled.append(att["attempt_id"])
    return backfilled


def _contract_fields(conn, task, *, attempt_id, account_id, fence,
                     deadline_at):
    """The immutable contract bound into the dispatch intent digest
    (§6.4): every field comes from the approved task revision, the
    persisted attempt record, or the project's declared sources of
    truth — projects.sot_path, the canonical repo at task.base_sha,
    projects.outcome/journey and check_definitions.

    Schema constraint (INTEG-F1/A3): db.py and contracts.py are outside
    this task's owned files, so task-specific objective/criterion prose
    has no column to live in. It is resolved here from those approved
    sources and digest-bound: whatever the worker sees is exactly what
    was authorized at reserve time, and drift between reserve and
    launch aborts the launch (fail closed)."""
    project = conn.execute(
        "SELECT outcome, journey, sot_path FROM projects"
        " WHERE project_id=?", (task["project_id"],)).fetchone()
    packet = {
        "attempt_id": attempt_id,
        "project_id": task["project_id"],
        "task_id": task["task_id"],
        "task_revision": task["task_revision"],
        "goal_revision": task["goal_revision"],
        "milestone_revision": task["milestone_revision"],
        "outcome_id": task["outcome_id"],
        "outcome": project["outcome"] if project else "",
        "journey": project["journey"] if project else "",
        "task_spec": _task_spec(conn, task, project),
        "check_specs": _check_specs(conn, task),
        "criterion_ids": json.loads(task["criterion_ids"]),
        "role": task["role"], "backend": task["backend"],
        "base_sha": task["base_sha"],
        "allowed_paths": json.loads(task["allowed_paths"]),
        "mandatory_checks": json.loads(task["mandatory_checks"]),
        "dependencies": json.loads(task["dependencies"]),
        "deadline_at": deadline_at,
        "fence": fence, "account_id": account_id,
    }
    required_threats = threats.required_threat_ids(task)
    if required_threats:
        packet["threats"] = required_threats
        packet["threat_checklist"] = threats.checklist_text()
    # the selector's declared model is digest-bound too — the model the
    # spend gate authorized is the model the runner receives. When the
    # selector names none the packet omits "model" BY DESIGN (M5M
    # F7/A4): the runner then runs the account's own backend default,
    # which is exactly the model class the authorized
    # DEFAULT_DISPATCH_MODEL classification names — the dispatched
    # model IS the account default, so authorized == dispatched at
    # classification level. The reserved name is never written into
    # the selector or this packet: both carry only real model names,
    # so nothing invented reaches the runner.
    model = _selector_for_attempt(conn, task, attempt_id).get("model")
    if model is not None:
        packet["model"] = model
    return packet


def _task_spec(conn, task, project):
    """Approved task-specific instruction text (INTEG-F1): the per-task
    packet or goal/criteria brief from the project's declared source of
    truth — sot_path checkout first, then the canonical repo at the
    task's base_sha. Empty when no approved spec exists."""
    sot = project["sot_path"] if project else None
    if sot and "/" not in task["task_id"] and "\\" not in task["task_id"]:
        for rel in _TASK_SPEC_CANDIDATES:
            path = os.path.join(sot, rel.format(task_id=task["task_id"]))
            try:
                with open(path, errors="replace") as f:
                    body = f.read()
            except OSError:
                continue
            if body:
                return body
    data_dir = _data_dir(conn)
    base = task["base_sha"]
    if not data_dir or not base:
        return ""
    canon = os.path.join(data_dir, "repos", f"{task['project_id']}.git")
    if not os.path.isdir(canon):
        return ""
    for rel in _TASK_SPEC_CANDIDATES:
        try:
            body = gitops.git(
                "show", f"{base}:{rel.format(task_id=task['task_id'])}",
                cwd=canon)
        except subprocess.CalledProcessError:
            continue
        if body:
            return body
    return ""


def _check_specs(conn, task):
    """Resolve every mandatory check name to its approved executable
    specification (INTEG-F1): the worker sees the actual argv and
    expected exit the trusted verifier will run, not opaque check ids.
    A 'name@version' pin resolves that version; a bare name takes the
    latest definition. An undefined name binds as a bare id so adding
    or changing a definition later is visible contract drift."""
    specs = []
    for name in json.loads(task["mandatory_checks"]):
        row = None
        if "@" in name:
            check_id, _, ver = name.rpartition("@")
            if ver.isdigit():
                row = conn.execute(
                    "SELECT check_id, version, argv, expected_exit FROM"
                    " check_definitions WHERE check_id=? AND version=?"
                    " AND project_id=?",
                    (check_id, int(ver), task["project_id"])).fetchone()
        else:
            row = conn.execute(
                "SELECT check_id, version, argv, expected_exit FROM"
                " check_definitions WHERE check_id=? AND project_id=?"
                " ORDER BY version DESC LIMIT 1",
                (name, task["project_id"])).fetchone()
        specs.append({"check_id": name} if row is None else {
            "check_id": row["check_id"], "version": row["version"],
            "argv": json.loads(row["argv"]),
            "expected_exit": row["expected_exit"]})
    return specs


def _attempt_deadline(policy, now):
    """Authorized per-attempt wall-clock deadline (§6.4/§7.3: every
    reservation carries one): the project's `attempt_seconds_limit`
    policy offset from reservation time, or the mandatory default."""
    limit = (policy or {}).get("attempt_seconds_limit")
    if limit is None:
        limit = DEFAULT_ATTEMPT_SECONDS_LIMIT
    limit_f = float(limit)
    if limit_f <= 0:
        raise RuntimeError("attempt_seconds_limit must be positive")
    base_now = float(now if now is not None else 0.0)
    return base_now + limit_f


def _fence_current(conn, att):
    row = conn.execute(
        "SELECT active_fence FROM tasks WHERE task_id=? AND task_revision=?",
        (att["task_id"], att["task_revision"])).fetchone()
    return row is not None and row["active_fence"] == att["fence"]


def _orphaned_mark_prior(conn, att):
    """D-173/F3: the pre-mark authority an orphaned reconcile mark
    hides. A pass that crashed after its fence bump committed leaves
    attempts.fence holding a mark while tasks.active_fence still holds
    THIS attempt's own reservation fence. Every active_fence writer
    installs a FRESH fences row — a successor attempt's reservation
    fence or an ownerless stop/handoff/revoke fence — so a live
    active_fence owned by this same attempt under a diverging
    attempts.fence is reachable only through a dead pass's bump.
    Returns that live fence — the value the dead pass would have
    judged staleness against and restored — or None when the attempt
    owns the fence outright or was genuinely superseded."""
    task = conn.execute(
        "SELECT active_fence FROM tasks WHERE task_id=? AND task_revision=?",
        (att["task_id"], att["task_revision"])).fetchone()
    if (task is None or task["active_fence"] is None
            or task["active_fence"] == att["fence"]):
        return None
    own = conn.execute(
        "SELECT attempt_id FROM fences WHERE fence=?",
        (task["active_fence"],)).fetchone()
    if own is not None and own["attempt_id"] == att["attempt_id"]:
        return task["active_fence"]
    return None


# D-139 (AC-S1/AC-S2): the planner's architect/critic rounds run on the
# same bounded provider capacity as implementation work, so a planning
# reservation must hold a global worker slot as well as its account
# slot — claimed atomically in reserve() and kept or re-bound by every
# quarantine/restore path exactly like a worker's holds. A task is a
# planning task when its id carries the planner's reserved 'plan-'
# prefix OR the planner's sentinel milestone/outcome pair ('plan'/
# 'plan'): both markers live on the durable task row, so reserve,
# launch's slot check and the reconcile/restore paths all re-derive the
# requirement from the same source — there is no planner-local slot
# bookkeeping, and the project-namespaced plan ids of AC-P1 keep
# working as long as either marker survives the rename. Ordinary
# architect/critic contracts (autopilot 'critic-<task>-r<rev>-<att>'
# reviewers, leads) match neither marker and keep their
# account-slot-only semantics.
_PLAN_TASK_ID_PREFIX = "plan-"
_PLAN_TASK_SENTINEL = "plan"

# AC-S3/F2: in-process registry of attempts whose runner.start spawn
# call has not yet finished. Corroborating evidence ONLY (D-146): the
# source of truth for "a start may still be in flight" is the durable
# start-intent chain — the scheduler-side launch intent written by
# launch() before its pre-spawn authorization, then the runner's own
# intent from its first fsynced write to the durable handle — plus the
# reconcile-side fence bump ordered before the probe. This registry
# remains because an in-process start parked BEFORE its first durable
# write (e.g. a gated thread that never reaches the intent store) is
# invisible to the durable chain while this process lives; a 'never'
# probe is launch evidence only when no such start is still in flight
# and no durable intent survives anywhere. Process-local BY DESIGN: a
# coordinator restart kills every in-process start thread, so an empty
# registry is the correct post-restart state — evidence then comes
# from the intents and the runner alone.
_start_lock = threading.Lock()
_starts_in_flight = {}          # attempt_id -> live start-call count
_starts_completed = {}          # attempt_id -> finished start-call count


@contextlib.contextmanager
def track_start(attempt_id):
    """Register an in-process runner.start call for `attempt_id` until
    the spawn call returns or raises (D-139 AC-S3/F2). launch() wraps
    its own runner.start; a caller that runs a start in a detached
    thread — the planner's bounded _PlanRunner.start — wraps the inner
    call the same way, so reconcile()/_resolve_start_error refuse to
    trust 'never' while the spawn may still land. Counted, so nested
    wraps of the same attempt cannot clear each other. Completion is
    also counted durably: a start that begins AND ends inside another
    thread's probe window still makes that window's 'never' stale."""
    with _start_lock:
        _starts_in_flight[attempt_id] = \
            _starts_in_flight.get(attempt_id, 0) + 1
    try:
        yield
    finally:
        with _start_lock:
            left = _starts_in_flight.get(attempt_id, 0) - 1
            if left > 0:
                _starts_in_flight[attempt_id] = left
            else:
                _starts_in_flight.pop(attempt_id, None)
            _starts_completed[attempt_id] = \
                _starts_completed.get(attempt_id, 0) + 1


def start_in_flight(attempt_id) -> bool:
    """Whether a runner.start for `attempt_id` is still executing in
    this process — a 'never' probe must not be trusted while True."""
    with _start_lock:
        return _starts_in_flight.get(attempt_id, 0) > 0


def _start_activity(attempt_id):
    """(finished start-call count, live start-call count) for
    `attempt_id`. The probe-staleness signal (AC-S3/F2 + D-156): a
    'never' sampled while a start was live — element [1] nonzero at
    either edge — or while either count changed across the
    sample/decision window, is untrusted evidence — a spawn may have
    landed inside the window even when no marker survives. A bare
    finished count alone does NOT veto: a start that already ended is
    covered by the durable launch-intent chain, and the registry only
    ever vetoes, never authorizes."""
    with _start_lock:
        return (_starts_completed.get(attempt_id, 0),
                _starts_in_flight.get(attempt_id, 0))


# inspect() statuses that prove the child is dead (AC-S3/F11):
# 'cancelled' — the runner's own verified kill; 'exited'/'finished' —
# the process ended. 'gone' is deliberately NOT proof: it means the
# runner holds no record of the handle, which is ambiguous evidence
# (a lost record, not a dead child) — release needs a positive
# terminal report. 'running', 'unknown', a missing handle or an
# inspect that raises all keep the holds.
_TERMINAL_STATUSES = {"exited", "cancelled", "finished"}


def _termination_status(runner, handle):
    if not handle:
        return None
    inspect = getattr(runner, "inspect", None)
    if inspect is None:
        return None
    try:
        return (inspect(handle) or {}).get("status")
    except Exception:
        return None


def _termination_verified(runner, handle) -> bool:
    """Post-cancel proof of death (AC-S3/F2/F11): runner.cancel()
    returning only means the request was sent — LocalRunner.cancel()
    sends SIGTERM and returns without waiting, so the child may still
    be alive. Releasing the reservation therefore requires the
    runner's own inspect() to report a terminal status."""
    return _termination_status(runner, handle) in _TERMINAL_STATUSES


# SIGTERM delivery and the local supervisor's exit-after-child wait are
# prompt, but neither is synchronous. Keep the stop bounded: no proof
# inside this window is ambiguity, so the reservation quarantines instead
# of being reused under a possibly-live worker (D-204/M16-F3).
_LOCAL_STOP_TIMEOUT_S = 5.0
_LOCAL_STOP_POLL_S = 0.02


def _wait_for_termination_info(runner, handle):
    """Bounded post-cancel death evidence returning (terminated, inspect_info).

    'gone' is never proof: it is a missing runner record, so the child
    remains unaccounted for.
    """
    if not handle or getattr(runner, "inspect", None) is None:
        return False, None
    inspect_fn = runner.inspect
    deadline = time.monotonic() + _LOCAL_STOP_TIMEOUT_S
    while True:
        try:
            info = inspect_fn(handle)
        except Exception:
            info = None
        status = info.get("status") if isinstance(info, dict) else None
        if status in _TERMINAL_STATUSES:
            return True, info
        if status == "gone":
            return False, info
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False, info
        time.sleep(min(_LOCAL_STOP_POLL_S, remaining))


def _wait_for_termination(runner, handle) -> bool:
    """Bounded post-cancel death evidence. 'gone' is never proof: it is
    a missing runner record, so the child remains unaccounted for."""
    terminated, _info = _wait_for_termination_info(runner, handle)
    return terminated


def _task_field(task, key):
    """task[key] tolerant of both sqlite3.Row (IndexError) and partial
    dicts (KeyError) — missing markers simply don't match."""
    try:
        return task[key]
    except (KeyError, IndexError):
        return None


def _is_plan_task(task):
    """Durable planner-internal marker (D-139/F3)."""
    task_id = _task_field(task, "task_id") or ""
    return (task_id.startswith(_PLAN_TASK_ID_PREFIX)
            or (_task_field(task, "milestone_revision")
                == _PLAN_TASK_SENTINEL
                and _task_field(task, "outcome_id")
                == _PLAN_TASK_SENTINEL))


def _needs_worker_slot(task):
    """Whether the task's reservation must hold a global worker slot:
    implementation workers always; planning role rounds too (D-139 —
    their provider children occupy the same bounded capacity)."""
    return task["role"] == "worker" or _is_plan_task(task)


def _attempt_needs_worker_slot(conn, att):
    """The attempt-level view of _needs_worker_slot, re-derived from the
    durable task contract so the quarantine/restore paths need no
    planner state."""
    if att["role"] == "worker":
        return True
    task = conn.execute(
        "SELECT task_id, milestone_revision, outcome_id, role FROM tasks"
        " WHERE task_id=? AND task_revision=?",
        (att["task_id"], att["task_revision"])).fetchone()
    return task is not None and _needs_worker_slot(task)

# D-228/AC-L1: pre-cgroup LocalRunner rows are never trusted merely
# because scan-based proof artifacts say the tree was empty. The
# legacy-unproven marker is durable event evidence because the
# attempts.state CHECK constraint predates that label.
_LEGACY_UNPROVEN_EVENT = "attempt.legacy_unproven"
_LEGACY_QUARANTINED_EVENT = "attempt.legacy_quarantined"
_LEGACY_RESOLVED_EVENT = "attempt.legacy_resolved"
_CAPACITY_DEFICIT_EVENT = "account.capacity_deficit"
_CAPACITY_DEFICIT_CLEARED_EVENT = "account.capacity_deficit_cleared"
_LEGACY_UNPROVEN_WARNING = "legacy-unproven"


def _identity_value(value):
    if value is None:
        return None, True
    if (isinstance(value, (list, tuple)) and len(value) == 2
            and all(isinstance(part, str) and part for part in value)):
        return tuple(value), True
    return None, False


def _scope_identity_present(rec, attempt_id):
    """Whether a runner record carries cgroup-scope identity bound to
    this attempt. Unbound labels are not accepted: only the D-228 unit
    name or a cgroup path containing that unit component is modern."""
    if not isinstance(rec, dict):
        return False
    expected = f"sp-att-{attempt_id}"
    unit_values = []
    cgroup_values = []
    unit_keys = ("scope_unit", "systemd_scope_unit", "scope_name",
                 "unit", "unit_name", "systemd_unit", "cgroup_unit")
    cgroup_keys = ("cgroup_path", "scope_cgroup_path",
                   "cgroup_scope_path", "cgroup", "cgroup_dir",
                   "scope_cgroup")

    def collect(mapping):
        for key in unit_keys:
            unit_values.append(mapping.get(key))
        for key in cgroup_keys:
            cgroup_values.append(mapping.get(key))
        for key in ("scope", "scope_proof", "cgroup_scope",
                    "systemd_scope"):
            nested = mapping.get(key)
            if isinstance(nested, dict):
                for nested_key in unit_keys + ("unit", "name"):
                    unit_values.append(nested.get(nested_key))
                for nested_key in cgroup_keys + ("path",):
                    cgroup_values.append(nested.get(nested_key))

    collect(rec)
    bound = False
    for unit in unit_values:
        if unit is None:
            continue
        if (not isinstance(unit, str)
                or unit not in {expected, expected + ".scope"}):
            return False
        bound = True
    for path in cgroup_values:
        if path is None:
            continue
        if not isinstance(path, str) or not path:
            return False
        parts = [part for part in os.path.normpath(path).split(os.sep)
                 if part]
        cgroupfs = parts[:3] == ["sys", "fs", "cgroup"]
        systemd_control_group = bool(parts) and parts[0] in {
            "user.slice", "system.slice"}
        if not (cgroupfs or systemd_control_group):
            return False
        if expected not in parts and expected + ".scope" not in parts:
            return False
        bound = True
    return bound


def _read_json_object(path):
    try:
        with open(path) as f:
            value = json.load(f)
    except FileNotFoundError:
        return None, "missing"
    except OSError as e:
        return None, f"unreadable: {e}"
    except (ValueError, TypeError) as e:
        return None, f"malformed-json: {e}"
    if not isinstance(value, dict):
        return None, "malformed-json: root is not an object"
    return value, None


def _legacy_runner_evidence(runner, att):
    """Strictly read coordinator-owned LocalRunner records. Malformed
    JSON is ambiguity here, not the empty state runner._load uses for
    ordinary first-start probing."""
    errors = []
    handle_records = []
    evidence_records = []
    state_path = getattr(runner, "state_path", None)
    if isinstance(state_path, os.PathLike):
        state_path = os.fspath(state_path)
    if not isinstance(state_path, str) or not state_path:
        return [], [], ["local-runner-state-path-unavailable"]
    state, state_error = _read_json_object(state_path)
    if state_error is not None:
        errors.append(f"local-runner-state-{state_error}")
    else:
        handles = state.get("handles")
        if not isinstance(handles, dict):
            errors.append("local-runner-state-handles-malformed")
        else:
            matched = []
            for handle, row in handles.items():
                if (row if isinstance(row, dict) else {}).get(
                        "attempt_id") == att["attempt_id"] \
                        or handle == att["external_handle"]:
                    matched.append((handle, row))
            for handle, row in matched:
                if not isinstance(row, dict):
                    errors.append(f"handle {handle}: malformed")
                    continue
                if row.get("attempt_id") != att["attempt_id"]:
                    errors.append(
                        f"handle {handle}: attempt binding mismatch")
                item = {"source": f"handle:{handle}", "record": row}
                handle_records.append(item)
                evidence_records.append(item)
            if not handle_records:
                errors.append("local-runner-handle-missing")
            elif len(handle_records) > 1:
                errors.append("local-runner-duplicate-handle-evidence")
    for item in list(handle_records):
        source = item["source"]
        rec = item["record"]
        proof_path = rec.get("exit_proof_path")
        if proof_path is None:
            continue
        if not isinstance(proof_path, str) or not proof_path:
            errors.append(f"{source}: invalid exit proof path")
            continue
        proof, proof_error = _read_json_object(proof_path)
        if proof_error is not None:
            if (proof_error == "missing"
                    and _scope_identity_present(rec, att["attempt_id"])):
                # D-228 scoped cancellation kills the supervisor via
                # cgroup.kill before it can create the legacy exit-proof
                # file; the scope observer validates termination instead.
                continue
            errors.append(f"{source}: exit-proof-{proof_error}")
            continue
        if proof.get("pid") != rec.get("pid"):
            errors.append(f"{source}: exit proof pid mismatch")
        if proof.get("complete") is not True:
            errors.append(f"{source}: exit proof incomplete")
        nonce_hash = rec.get("exit_proof_nonce_sha256")
        nonce = proof.get("nonce")
        if (not isinstance(nonce_hash, str) or not nonce_hash):
            errors.append(f"{source}: exit proof nonce binding missing")
        elif (not isinstance(nonce, str)
                or hashlib.sha256(nonce.encode()).hexdigest()
                != nonce_hash):
            errors.append(f"{source}: exit proof nonce mismatch")
        members = proof.get("members")
        if members is not None:
            evidence_records.append({
                "source": source + ":exit-proof",
                "record": {"tree_members": members}})
    intent_path = os.path.join(
        state_path + ".intents", f"{att['attempt_id']}.json")
    intent, intent_error = _read_json_object(intent_path)
    if intent_error not in (None, "missing"):
        errors.append(f"local-runner-intent-{intent_error}")
    elif intent is not None:
        if intent.get("attempt_id") != att["attempt_id"]:
            errors.append("local-runner-intent-attempt-mismatch")
        evidence_records.append({"source": "start-intent",
                                 "record": intent})
    return handle_records, evidence_records, errors


def _recorded_process(processes, pgids, errors, pid, identity, pgid,
                      source):
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        errors.append(f"{source}: invalid pid {pid!r}")
        return
    ident, valid_identity = _identity_value(identity)
    if not valid_identity:
        errors.append(f"{source}: malformed process identity")
    prior = processes.setdefault(pid, {"identity": None,
                                       "sources": []})
    prior["sources"].append(source)
    if ident is not None:
        if prior["identity"] not in (None, ident):
            errors.append(f"{source}: conflicting identity for pid {pid}")
        prior["identity"] = ident
    if pgid is not None:
        if (not isinstance(pgid, int) or isinstance(pgid, bool)
                or pgid <= 1):
            errors.append(f"{source}: invalid pgid {pgid!r}")
        else:
            pgids.add(pgid)


def _legacy_identity_evidence(evidence_records):
    processes = {}
    pgids = set()
    errors = []
    for item in evidence_records:
        source = item["source"]
        rec = item["record"]
        if "pid" in rec or "proc_identity" in rec or "pgid" in rec:
            _recorded_process(
                processes, pgids, errors, rec.get("pid"),
                rec.get("proc_identity"), rec.get("pgid"), source)
        members = rec.get("tree_members")
        if members is not None:
            if not isinstance(members, dict):
                errors.append(f"{source}: malformed tree members")
                continue
            for key, member in members.items():
                member_source = f"{source}:tree:{key}"
                try:
                    pid = int(key)
                except (TypeError, ValueError):
                    errors.append(f"{member_source}: invalid pid key")
                    continue
                if not isinstance(member, dict):
                    errors.append(f"{member_source}: malformed member")
                    continue
                _recorded_process(
                    processes, pgids, errors, pid,
                    member.get("identity"), member.get("pgid"),
                    member_source)
    return processes, pgids, errors


def _scan_legacy_identity_evidence(evidence_records):
    """Classify pre-cgroup evidence as live, ambiguous or merely
    unproven. Scan emptiness is never a death proof: the unproven
    result is a warning label, not trusted termination evidence."""
    processes, pgids, errors = _legacy_identity_evidence(
        evidence_records)
    live = []
    ambiguous = list(errors)
    try:
        table = _read_proc_table()
    except Exception as e:
        return {"classification": "ambiguous", "live": live,
                "ambiguous": ambiguous + [f"/proc scan unavailable: {e}"]}
    for pid, rec in processes.items():
        current = table.get(pid)
        if current is None or current.get("state") == "Z":
            continue
        ident = rec.get("identity")
        if ident is not None and current.get("identity") == ident:
            live.append(f"pid {pid} matches recorded boot/start identity")
        elif ident is None:
            ambiguous.append(
                f"pid {pid} is live but has no recorded start identity")
    for pgid in sorted(pgids):
        members = [(pid, info) for pid, info in table.items()
                   if info.get("pgid") == pgid
                   and info.get("state") != "Z"]
        if not members:
            continue
        matched = []
        for pid, info in members:
            rec = processes.get(pid)
            if (rec is not None and rec.get("identity") is not None
                    and rec["identity"] == info.get("identity")):
                matched.append(pid)
        if matched:
            live.append(
                f"pgid {pgid} contains identity-matched pid(s) {matched}")
        else:
            ambiguous.append(
                f"recorded pgid {pgid} is occupied by unrecognized "
                f"pid(s) {sorted(pid for pid, _ in members)}")
    if getattr(table, "incomplete", False):
        ambiguous.append("/proc scan incomplete: "
                         + "; ".join(getattr(table, "errors", ())[:3]))
    classification = ("live" if live else
                      "ambiguous" if ambiguous else "unproven")
    return {"classification": classification, "live": live,
            "ambiguous": ambiguous}


def _scope_material_present(rec):
    """Whether a record carries any scope-shaped evidence, even malformed
    or unbound. Such evidence must never be mistaken for a pre-cgroup row
    nor silently accepted as modern merely because a label exists."""
    if not isinstance(rec, dict):
        return False
    direct = ("scope_unit", "systemd_scope_unit", "scope_name", "unit",
              "unit_name", "systemd_unit", "cgroup_unit", "cgroup_path",
              "scope_cgroup_path", "cgroup_scope_path", "cgroup",
              "cgroup_dir", "scope_cgroup", "scope_exit_proof")
    if any(rec.get(key) is not None for key in direct):
        return True
    return any(rec.get(key) is not None
               for key in ("scope", "scope_proof", "cgroup_scope",
                           "systemd_scope"))


def _scope_proof_values(rec):
    values = []
    if not isinstance(rec, dict):
        return values
    for key in ("scope_exit_proof", "tree_exit_proof"):
        value = rec.get(key)
        if value is not None:
            values.append((key, value))
    return values


def _select_scope_evidence(handle_records, evidence_records, attempt_id):
    """Choose the durable scope record to revalidate. Scope material in
    any non-matching shape is evidence corruption/ambiguity, while a
    scope that appears only in start-intent residue is incomplete because
    the launched row's durable handle is the authoritative record."""
    bound = []
    errors = []
    for item in evidence_records:
        rec = item["record"]
        material = _scope_material_present(rec)
        is_bound = _scope_identity_present(rec, attempt_id)
        if material and not is_bound:
            errors.append(
                f"{item['source']}: unbound or malformed scope identity")
        if is_bound:
            bound.append(item)
    primary = None
    if bound:
        handle_bound = [item for item in bound
                        if item["source"].startswith("handle:")]
        if handle_bound:
            primary = handle_bound[0]
        else:
            primary = bound[0]
            errors.append(
                f"{primary['source']}: scope evidence without durable handle")
    return primary, errors


def _runner_launch_intent_sample(runner, attempt_id):
    """Identity sample of the runner's pre-spawn intent residue. Existence
    alone is ambiguity for a terminal launched row; identity comparison
    also catches creation/rewrite/removal during a recovery scan."""
    state_path = getattr(runner, "state_path", None)
    if isinstance(state_path, os.PathLike):
        state_path = os.fspath(state_path)
    if not isinstance(state_path, str) or not state_path:
        return ("unavailable", None, None, None)
    path = os.path.join(state_path + ".intents", f"{attempt_id}.json")
    try:
        st = os.stat(path)
    except FileNotFoundError:
        return None
    except OSError:
        return ("error", None, None, None)
    try:
        with open(path, "rb") as f:
            digest = hashlib.sha256(f.read()).hexdigest()
    except OSError:
        return ("error", st.st_mtime_ns, st.st_ino, None)
    return ("present", st.st_mtime_ns, st.st_ino, digest)


def _launch_evidence_sample(conn, runner, attempt_id):
    scheduler_sample = None
    if conn is not None:
        try:
            scheduler_sample = _launch_intent_sample(conn, attempt_id)
        except Exception:
            scheduler_sample = _LAUNCH_INTENT_ERROR
    try:
        activity = _start_activity(attempt_id)
    except Exception:
        activity = ("error", "error")
    return {"runner": _runner_launch_intent_sample(runner, attempt_id),
            "scheduler": scheduler_sample,
            "activity": activity}


def _launch_completion_ambiguity(conn, evidence_records, attempt_id,
                                 before, after):
    """Evidence that a launcher may still create the recorded scope, or
    that launch evidence changed while the scope was being revalidated.
    A gone/empty scope is authoritative only after launch can no longer
    land; residue and sample instability therefore both fail closed."""
    reasons = []
    if (any(item["source"] == "start-intent" for item in evidence_records)
            or before["runner"] is not None or after["runner"] is not None):
        reasons.append("runner start-intent residue")
    for label, sample in (("before", before["scheduler"]),
                          ("after", after["scheduler"])):
        if sample is None:
            continue
        if sample == _LAUNCH_INTENT_ERROR:
            reasons.append(f"scheduler launch intent malformed ({label})")
        elif not (isinstance(sample, tuple) and len(sample) >= 1
                  and _launch_intent_releasable(sample)):
            reasons.append(
                f"scheduler launch intent is unsettled ({label})")
    for label, sample in (("before", before["activity"]),
                          ("after", after["activity"])):
        if not isinstance(sample, tuple) or len(sample) != 2:
            reasons.append(f"start-activity evidence unavailable ({label})")
        elif sample[1]:
            reasons.append(f"runner start still in flight ({label})")
    if before != after:
        reasons.append("launch evidence changed during legacy recovery scan")
    return reasons


def _scope_observation(scope_item, attempt_id):
    """Revalidate a recorded scope through the runner's D-228 interface.
    Missing proof is recoverable when the kernel/systemd state itself is
    empty or gone; an invalid proof label remains corrupt evidence and is
    never upgraded by that observation."""
    rec = dict(scope_item["record"])
    rec.setdefault("attempt_id", attempt_id)
    live = []
    ambiguous = []
    proofs = _scope_proof_values(rec)
    for key, value in proofs:
        try:
            valid_proof = value in _SCOPE_PROOFS
        except TypeError:
            valid_proof = False
        if not valid_proof:
            ambiguous.append(
                f"{scope_item['source']}: invalid scope proof {key}={value!r}")
    try:
        obs, info = _observe_scope_state(rec)
    except Exception as e:
        obs, info = "ambiguous", {"reason": f"scope observation error: {e}"}
    if obs == "live":
        live.append(f"{scope_item['source']}: scope cgroup is live")
    elif obs == "ambiguous":
        ambiguous.append(
            f"{scope_item['source']}: scope state ambiguous: "
            f"{info.get('reason') or info}")
    elif obs not in ("empty", "gone"):
        ambiguous.append(
            f"{scope_item['source']}: unexpected scope observation {obs!r}")
    return {"death_proven": obs in ("empty", "gone"),
            "proof_present": bool(proofs),
            "live": live, "ambiguous": ambiguous,
            "observation": obs}


def _classify_fake_local_attempt(runner, att, *, conn=None):
    """Classify FakeRunner-backed unit-test local rows without misreading
    FakeRunner handles as corrupt pre-cgroup LocalRunner evidence."""
    attempt_id = att["attempt_id"]
    handle = att["external_handle"]
    scan = {"live": [], "ambiguous": [], "classification": "ambiguous"}
    launch_before = _launch_evidence_sample(conn, runner, attempt_id)
    try:
        data = runner._load()
    except Exception as e:
        scan["ambiguous"].append(f"fake-runner-state-{e}")
        return scan
    handles = data.get("handles") if isinstance(data, dict) else None
    rec = handles.get(handle) if isinstance(handles, dict) else None
    if not isinstance(rec, dict) or rec.get("attempt_id") != attempt_id:
        scan["ambiguous"].append("fake-runner-handle-missing")
        return scan
    status = rec.get("status")
    scope_death_observation = False
    if status == "running":
        scan["live"].append("fake-runner-running")
    elif _scope_material_present(rec):
        if not _scope_identity_present(rec, attempt_id):
            scan["ambiguous"].append("fake-runner-scope-identity-missing")
        else:
            scope = _scope_observation(
                {"source": f"handle:{handle}", "record": rec}, attempt_id)
            scan["live"].extend(scope["live"])
            scan["ambiguous"].extend(scope["ambiguous"])
            scope_death_observation = scope["death_proven"]
    elif status in _TERMINAL_STATUSES:
        scope_death_observation = True
    else:
        scan["ambiguous"].append(f"fake-runner-status-{status!r}")
    launch_after = _launch_evidence_sample(conn, runner, attempt_id)
    launch_ambiguity = _launch_completion_ambiguity(
        conn, [], attempt_id, launch_before, launch_after)
    scan["ambiguous"].extend(launch_ambiguity)
    if scan["live"]:
        scan["classification"] = "live"
    elif scan["ambiguous"]:
        scan["classification"] = "ambiguous"
    elif scope_death_observation:
        scan["classification"] = "modern"
    return scan


def _classify_legacy_local_attempt(runner, att, *, conn=None):
    data_dir = _recovery_data_dir(conn) if conn is not None else None
    local_state_path = (os.path.join(data_dir, "local-runner.json")
                        if data_dir else None)
    runner_state_path = getattr(runner, "state_path", None)
    same_state_file = (
        local_state_path is not None
        and isinstance(runner_state_path, (str, os.PathLike))
        and os.path.realpath(os.fspath(runner_state_path))
        == os.path.realpath(local_state_path))
    if (isinstance(runner, FakeRunner)
            and getattr(runner, "name", None) == "fake"
            and att["external_handle"] == f"fake-{att['attempt_id']}"
            and (conn is None or not _local_runner_state_exists(conn)
                 or same_state_file)):
        return _classify_fake_local_attempt(runner, att, conn=conn)
    launch_before = _launch_evidence_sample(conn, runner, att["attempt_id"])
    handle_records, evidence_records, errors = \
        _legacy_runner_evidence(runner, att)
    scan = _scan_legacy_identity_evidence(evidence_records)
    scan["ambiguous"] = errors + scan["ambiguous"]
    scope_item, scope_errors = _select_scope_evidence(
        handle_records, evidence_records, att["attempt_id"])
    scan["ambiguous"] = scope_errors + scan["ambiguous"]
    if handle_records and not any(
            "pid" in item["record"] or "pgid" in item["record"]
            or item["record"].get("tree_members")
            or _scope_identity_present(item["record"], att["attempt_id"])
            for item in handle_records):
        scan["ambiguous"].append(
            "local-runner-handle-process-evidence-missing")

    scope_death_observation = False
    if scope_item is not None:
        scope = _scope_observation(scope_item, att["attempt_id"])
        scan["live"].extend(scope["live"])
        scan["ambiguous"].extend(scope["ambiguous"])
        scope_death_observation = scope["death_proven"]
    launch_after = _launch_evidence_sample(conn, runner, att["attempt_id"])
    launch_ambiguity = _launch_completion_ambiguity(
        conn, evidence_records, att["attempt_id"], launch_before, launch_after)
    scan["ambiguous"].extend(launch_ambiguity)
    # Empty/gone is a present-tense kernel/systemd proof. It is valid only
    # when no launcher could still create the scope and the launch evidence
    # stayed stable across the whole proc/cgroup revalidation window.
    scope_death_proven = scope_death_observation and not launch_ambiguity

    if scan["live"]:
        scan["classification"] = "live"
    elif scan["ambiguous"]:
        scan["classification"] = "ambiguous"
    elif scope_death_proven:
        scan["classification"] = "modern"
    elif scope_item is not None:
        scan["classification"] = "ambiguous"
        scan["ambiguous"].append("scope termination proof missing")
    else:
        scan["classification"] = "unproven"
    return scan


def _legacy_local_candidates(conn, project_id=None):
    q = ("SELECT DISTINCT a.* FROM attempts a LEFT JOIN dispatch_intents d"
         " ON d.attempt_id=a.attempt_id"
         " WHERE a.backend='local' AND a.state IN"
         " ('stopped','submitted','completed','failed','abandoned')"
         " AND (d.status='launched'"
         "      OR (a.state IN ('submitted','completed','failed')"
         "          AND (EXISTS (SELECT 1 FROM account_slots s"
         "                       WHERE s.attempt_id=a.attempt_id)"
         "               OR EXISTS (SELECT 1 FROM worker_slots w"
         "                          WHERE w.attempt_id=a.attempt_id))))")
    args = ()
    if project_id:
        q += " AND a.project_id=?"
        args = (project_id,)
    return conn.execute(q + " ORDER BY a.created_at", args).fetchall()


def _recovery_data_dir(conn):
    return _data_dir(conn) or getattr(conn, "_sp_data_dir", None)


def _local_runner_for_recovery(conn, runners, att=None):
    runner = runners.get("local") if runners is not None else None
    if isinstance(getattr(runner, "state_path", None), (str, os.PathLike)):
        return runner
    data_dir = _recovery_data_dir(conn)
    if not data_dir:
        return None
    return LocalRunner(os.path.join(data_dir, "local-runner.json"))


def _legacy_event_exists(conn, attempt_id, kind):
    return conn.execute(
        "SELECT 1 FROM events WHERE attempt_id=? AND kind=? LIMIT 1",
        (attempt_id, kind)).fetchone() is not None


def _latest_legacy_warning_kind(conn, attempt_id):
    row = conn.execute(
        "SELECT kind FROM events WHERE attempt_id=? AND kind IN (?, ?, ?)"
        " ORDER BY event_id DESC LIMIT 1",
        (attempt_id, _LEGACY_UNPROVEN_EVENT, _LEGACY_QUARANTINED_EVENT,
         _LEGACY_RESOLVED_EVENT)).fetchone()
    return row["kind"] if row is not None else None


def _record_legacy_unproven(conn, att, *, now=None):
    attempt_id = att["attempt_id"]
    if _latest_legacy_warning_kind(conn, attempt_id) == _LEGACY_UNPROVEN_EVENT:
        return False
    record_event(
        conn, _LEGACY_UNPROVEN_EVENT, "coordinator",
        project_id=att["project_id"],
        attempt_id=attempt_id,
        payload=json.dumps({
            "warning": _LEGACY_UNPROVEN_WARNING,
            "reason": "no-live-recorded-identity",
            "message": "stopped/released pre-cgroup local "
                       "worker termination is unproven"}),
        now=now)
    return True


def _in_tx(conn, fn):
    if conn.in_transaction:
        sp = f"sp_{uuid.uuid4().hex[:8]}"
        conn.execute(f"SAVEPOINT {sp}")
        try:
            res = fn()
        except Exception:
            conn.execute(f"ROLLBACK TO SAVEPOINT {sp}")
            conn.execute(f"RELEASE SAVEPOINT {sp}")
            raise
        conn.execute(f"RELEASE SAVEPOINT {sp}")
        return res
    with tx(conn):
        return fn()


def _deficit_table_exists(conn):
    return conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table'"
        " AND name='account_capacity_deficits' LIMIT 1"
    ).fetchone() is not None


def _ensure_deficit_table(conn):
    """Durable account capacity deficits (D-233/M22-F2): db.py is outside
    this task's owned files, so the table is created lazily inside a
    write transaction. Each active row (cleared_at IS NULL) represents
    one unresolved quarantined legacy attempt that could not regain an
    account slot because a successor occupied capacity."""
    conn.execute(
        "CREATE TABLE IF NOT EXISTS account_capacity_deficits ("
        " account_id TEXT NOT NULL,"
        " attempt_id TEXT NOT NULL PRIMARY KEY,"
        " project_id TEXT,"
        " reason TEXT NOT NULL,"
        " created_at TEXT NOT NULL,"
        " cleared_at TEXT)"
    )


def _slot_holders(conn, account_id):
    if not account_id:
        return []
    return [
        row[0] for row in conn.execute(
            "SELECT attempt_id FROM account_slots"
            " WHERE account_id=? AND attempt_id IS NOT NULL"
            " ORDER BY ordinal",
            (account_id,)).fetchall()
    ]


def _deficit_account_ids(conn):
    if not _deficit_table_exists(conn):
        return set()
    return {
        row[0] for row in conn.execute(
            "SELECT DISTINCT account_id FROM account_capacity_deficits"
            " WHERE cleared_at IS NULL"
        ).fetchall()
    }


def _has_account_capacity_deficit(conn, account_id):
    if not account_id or not _deficit_table_exists(conn):
        return False
    return conn.execute(
        "SELECT 1 FROM account_capacity_deficits"
        " WHERE account_id=? AND cleared_at IS NULL LIMIT 1",
        (account_id,)).fetchone() is not None


def _has_attempt_capacity_deficit(conn, attempt_id):
    if not attempt_id or not _deficit_table_exists(conn):
        return False
    return conn.execute(
        "SELECT 1 FROM account_capacity_deficits"
        " WHERE attempt_id=? AND cleared_at IS NULL LIMIT 1",
        (attempt_id,)).fetchone() is not None


def account_capacity_deficits(conn, account_id=None, *, project_id=None):
    """Return active account capacity deficits without mutating state."""
    if not _deficit_table_exists(conn):
        return []
    q = ("SELECT d.account_id, d.attempt_id, d.project_id, d.reason,"
         " d.created_at, a.state AS attempt_state"
         " FROM account_capacity_deficits d"
         " LEFT JOIN attempts a ON a.attempt_id=d.attempt_id"
         " WHERE d.cleared_at IS NULL")
    args = []
    if account_id is not None:
        q += " AND d.account_id=?"
        args.append(account_id)
    if project_id is not None:
        q += " AND d.project_id=?"
        args.append(project_id)
    rows = conn.execute(
        q + " ORDER BY d.account_id, d.attempt_id", tuple(args)).fetchall()
    holders_cache = {}
    out = []
    for row in rows:
        acct = row["account_id"]
        if acct not in holders_cache:
            holders_cache[acct] = _slot_holders(conn, acct)
        out.append({
            "account_id": acct,
            "attempt_id": row["attempt_id"],
            "project_id": row["project_id"],
            "reason": row["reason"],
            "created_at": row["created_at"],
            "attempt_state": row["attempt_state"],
            "slot_holders": list(holders_cache[acct]),
        })
    return out


def _record_capacity_deficit(conn, att, *, reason, now=None):
    account_id = _task_field(att, "account_id")
    attempt_id = _task_field(att, "attempt_id")
    project_id = _task_field(att, "project_id")
    if not account_id or not attempt_id:
        return False
    _ensure_deficit_table(conn)
    existing = conn.execute(
        "SELECT account_id FROM account_capacity_deficits"
        " WHERE attempt_id=? AND cleared_at IS NULL",
        (attempt_id,)).fetchone()
    if existing is not None and existing["account_id"] == account_id:
        return False
    conn.execute(
        "INSERT INTO account_capacity_deficits"
        " (account_id, attempt_id, project_id, reason, created_at, cleared_at)"
        " VALUES (?, ?, ?, ?, ?, NULL)"
        " ON CONFLICT (attempt_id) DO UPDATE SET"
        " account_id=excluded.account_id,"
        " project_id=excluded.project_id,"
        " reason=excluded.reason,"
        " created_at=excluded.created_at,"
        " cleared_at=NULL",
        (account_id, attempt_id, project_id, reason, str(now)))
    record_event(
        conn, _CAPACITY_DEFICIT_EVENT, "coordinator",
        project_id=project_id, attempt_id=attempt_id,
        payload=json.dumps({
            "account_id": account_id,
            "reason": reason,
            "slot_holders": _slot_holders(conn, account_id)}),
        now=now)
    return True


def _clear_deficit_row(conn, attempt_id, *, now=None):
    if not attempt_id or not _deficit_table_exists(conn):
        return False
    row = conn.execute(
        "SELECT account_id, project_id FROM account_capacity_deficits"
        " WHERE attempt_id=? AND cleared_at IS NULL",
        (attempt_id,)).fetchone()
    if row is None:
        return False
    conn.execute(
        "UPDATE account_capacity_deficits SET cleared_at=?"
        " WHERE attempt_id=? AND cleared_at IS NULL",
        (str(now), attempt_id))
    record_event(
        conn, _CAPACITY_DEFICIT_CLEARED_EVENT, "coordinator",
        project_id=row["project_id"], attempt_id=attempt_id,
        payload=json.dumps({"account_id": row["account_id"]}),
        now=now)
    return True


def _recover_legacy_local_attempts(conn, runners=None, *, now=None,
                                   project_id=None):
    """Re-check terminal pre-cgroup local attempts before capacity is
    reused. Live recorded identity or ambiguous evidence quarantines and
    re-binds only free slots; when a successor holds all account slots,
    an account capacity deficit is recorded without touching the
    successor. Clean absence is explicitly labelled legacy-unproven,
    never treated as termination proof."""

    def inner():
        report = {"legacy_quarantined": [], "legacy_unproven": [],
                  "legacy_modern": [], "legacy_skipped": [],
                  "legacy_capacity_deficits": [],
                  "legacy_modern_released": []}
        rows = _legacy_local_candidates(conn, project_id=project_id)
        if not rows:
            return report
        for att in rows:
            runner = _local_runner_for_recovery(conn, runners or {}, att=att)
            try:
                scan = _classify_legacy_local_attempt(runner, att, conn=conn)
            except Exception as e:
                scan = {"classification": "ambiguous", "live": [],
                        "ambiguous": [f"legacy recovery error: {e}"]}
            current = conn.execute(
                "SELECT a.* FROM attempts a LEFT JOIN dispatch_intents d"
                " ON d.attempt_id=a.attempt_id"
                " WHERE a.attempt_id=? AND a.backend='local'"
                " AND a.state IN ('stopped','submitted','completed',"
                " 'failed','abandoned')"
                " AND (d.status='launched'"
                "      OR (a.state IN ('submitted','completed','failed')"
                "          AND (EXISTS (SELECT 1 FROM account_slots s"
                "                       WHERE s.attempt_id=a.attempt_id)"
                "               OR EXISTS (SELECT 1 FROM worker_slots w"
                "                          WHERE w.attempt_id=a.attempt_id))))",
                (att["attempt_id"],)).fetchone()
            if current is None:
                report["legacy_skipped"].append(att["attempt_id"])
                continue
            classification = scan["classification"]
            if classification == "modern":
                if (current["state"] in ("submitted", "completed", "failed")
                        and _slots_held(conn, current["attempt_id"])
                        and not _has_attempt_capacity_deficit(
                            conn, current["attempt_id"])):
                    with _verified_local_release(
                            conn, current["attempt_id"], runner=runner):
                        release_slots(conn, current["attempt_id"])
                    if current["account_id"]:
                        accounts.record_attempt_usage(conn, current, now)
                    report["legacy_modern_released"].append(
                        current["attempt_id"])
                report["legacy_modern"].append(att["attempt_id"])
                continue
            if classification in ("live", "ambiguous"):
                reason = ("live-identity" if classification == "live"
                          else "ambiguous-evidence")
                evidence = scan["live"] if classification == "live" \
                    else scan["ambiguous"]
                cur = conn.execute(
                    "UPDATE attempts SET state='quarantined', updated_at=?"
                    " WHERE attempt_id=? AND state IN"
                    " ('stopped','submitted','completed','failed',"
                    " 'abandoned')",
                    (str(now), att["attempt_id"]))
                if cur.rowcount == 0:
                    report["legacy_skipped"].append(att["attempt_id"])
                    continue
                payload = {
                    "warning": f"legacy-{reason}-quarantined",
                    "reason": reason,
                    "message": "live or ambiguous pre-cgroup local "
                               "worker evidence; capacity stays held",
                    "evidence": evidence[:5]}
                if current["state"] in ("submitted", "completed", "failed"):
                    payload["prior_state"] = current["state"]
                record_event(
                    conn, _LEGACY_QUARANTINED_EVENT, "coordinator",
                    project_id=current["project_id"],
                    attempt_id=current["attempt_id"],
                    payload=json.dumps(payload),
                    now=now)
                _ensure_quarantined_slots(
                    conn, current, now=now,
                    deficit_reason=f"legacy-{reason}-slot-occupied")
                if _has_attempt_capacity_deficit(conn, current["attempt_id"]):
                    report["legacy_capacity_deficits"].append({
                        "account_id": current["account_id"],
                        "attempt_id": current["attempt_id"],
                        "reason": f"legacy-{reason}-slot-occupied"})
                report["legacy_quarantined"].append(att["attempt_id"])
            else:
                _record_legacy_unproven(conn, current, now=now)
                report["legacy_unproven"].append(att["attempt_id"])
        return report

    return _in_tx(conn, inner)


def _classify_for_resolution(conn, runner, att):
    try:
        return _classify_legacy_local_attempt(runner, att, conn=conn)
    except Exception as e:
        return {"classification": "ambiguous", "live": [],
                "ambiguous": [f"legacy recovery error: {e}"]}


def _assert_legacy_resolvable(conn, runner, att):
    """D-228: live OR ambiguous legacy evidence never releases capacity.
    Resolution is authorized only after current evidence is non-live and
    non-ambiguous ('unproven' pre-cgroup with no live identity, or
    'modern' with verified scope death)."""
    scan = _classify_for_resolution(conn, runner, att)
    classification = scan["classification"]
    attempt_id = att["attempt_id"]
    if classification == "live":
        raise Conflict(
            f"attempt {attempt_id}: legacy process still live "
            f"({'; '.join(scan['live'][:3])})")
    if classification == "ambiguous":
        raise Conflict(
            f"attempt {attempt_id}: legacy evidence ambiguous "
            f"({'; '.join(scan['ambiguous'][:3])}); cannot release while "
            "ambiguity remains")
    return classification


def resolve_legacy_quarantine(conn, attempt_id, runners=None, *, now=None):
    """Explicitly resolve a quarantined legacy local attempt and clear its
    account capacity deficit only once evidence is non-live and
    non-ambiguous ('unproven' or 'modern'). Resolved 'unproven' rows keep
    the AC-L1 legacy-unproven warning."""

    def inner():
        att = _attempt(conn, attempt_id)
        if att["backend"] != "local":
            raise Conflict(
                f"attempt {attempt_id}: only local attempts can be "
                "legacy-resolved")
        if att["state"] not in ("quarantined", "stopped", "submitted",
                                "completed", "failed", "abandoned"):
            raise Conflict(
                f"attempt {attempt_id}: attempt is {att['state']}, "
                "not quarantined")
        runner = _local_runner_for_recovery(conn, runners or {})
        classification = _assert_legacy_resolvable(conn, runner, att)
        final_state = att["state"]
        if att["state"] == "quarantined":
            post_submit = _has_submission(conn, attempt_id)
            target_state = (
                _post_submit_attempt_state(conn, att)
                if post_submit else "stopped")
            target_fence = (
                _post_submit_fence(conn, att)
                if post_submit else att["fence"])
            cur = conn.execute(
                "UPDATE attempts SET state=?, fence=?, updated_at=?"
                " WHERE attempt_id=? AND state='quarantined'",
                (target_state, target_fence, str(now), attempt_id))
            if cur.rowcount == 0:
                raise Conflict(
                    f"attempt {attempt_id}: state changed concurrently")
            final_state = target_state
            if not post_submit:
                _recycle_task_if_unclaimed(
                    conn, att["task_id"], att["task_revision"], attempt_id)
            if att["account_id"]:
                accounts.record_attempt_usage(conn, att, now)
        with _verified_local_release(
                conn, attempt_id, runner=runner, allow_unproven=True):
            release_slots(conn, attempt_id)
        cleared = _clear_deficit_row(conn, attempt_id, now=now)
        record_event(
            conn, _LEGACY_RESOLVED_EVENT, "operator",
            project_id=att["project_id"], attempt_id=attempt_id,
            payload=json.dumps({
                "classification": classification,
                "deficit_cleared": cleared}),
            now=now)
        if classification == "unproven":
            _record_legacy_unproven(conn, att, now=now)
        return {
            "attempt_id": attempt_id,
            "state": final_state,
            "classification": classification,
            "deficit_cleared": cleared,
        }

    return _in_tx(conn, inner)


def clear_account_capacity_deficit(conn, account_id, *, attempt_id=None,
                                   runners=None, now=None):
    """Clear active capacity deficit(s) on `account_id` only after each
    referenced legacy attempt is in a terminal resolved state and has
    non-live, non-ambiguous evidence."""

    def inner():
        if attempt_id is not None:
            _attempt(conn, attempt_id)
        if not _deficit_table_exists(conn):
            return {"account_id": account_id, "cleared": []}
        q = ("SELECT attempt_id FROM account_capacity_deficits"
             " WHERE account_id=? AND cleared_at IS NULL")
        args = [account_id]
        if attempt_id is not None:
            q += " AND attempt_id=?"
            args.append(attempt_id)
        rows = conn.execute(q + " ORDER BY attempt_id", tuple(args)).fetchall()
        if not rows:
            return {"account_id": account_id, "cleared": []}
        runner = _local_runner_for_recovery(conn, runners or {})
        verified = []
        for row in rows:
            att = _attempt(conn, row["attempt_id"])
            if att["state"] not in ("stopped", "submitted", "completed",
                                    "failed", "abandoned"):
                raise Conflict(
                    f"attempt {att['attempt_id']} is still {att['state']}; "
                    "resolve the attempt before clearing capacity deficit")
            classification = None
            if att["backend"] == "local":
                classification = _assert_legacy_resolvable(conn, runner, att)
            verified.append((att, classification))
        cleared = []
        for att, classification in verified:
            aid = att["attempt_id"]
            with _verified_local_release(
                    conn, aid, runner=runner, allow_unproven=True):
                release_slots(conn, aid)
            if _clear_deficit_row(conn, aid, now=now):
                cleared.append(aid)
            if classification == "unproven":
                _record_legacy_unproven(conn, att, now=now)
        return {"account_id": account_id, "cleared": cleared}

    return _in_tx(conn, inner)


def _select_account_respecting_deficits(conn, selector, *, project_id, role,
                                        backend, min_assurance="none",
                                        now=0.0, model=None, tier=None,
                                        spend_limit_usd=None):
    account_id, reason = accounts.select_account(
        conn, selector, project_id=project_id, role=role,
        backend=backend, min_assurance=min_assurance, now=now,
        model=model, tier=tier, spend_limit_usd=spend_limit_usd)
    deficits = _deficit_account_ids(conn)
    if not deficits:
        return account_id, reason
    mode = selector.get("mode")
    if mode == "exact":
        target_id = selector["id"]
        if target_id in deficits and reason in (None, "capacity-full"):
            return None, "capacity-deficit"
        return account_id, reason
    if mode == "pool":
        if account_id is not None and account_id not in deficits:
            return account_id, None
        tried = set(deficits)
        eligible = []
        while True:
            cand = accounts.next_pool_member(
                conn, selector, None, project_id=project_id, role=role,
                backend=backend, tried_accounts=tried,
                min_assurance=min_assurance, now=now,
                model=model, tier=tier, spend_limit_usd=spend_limit_usd)
            if cand is None:
                break
            eligible.append(cand)
            tried.add(cand)
        if eligible:
            return accounts._pick_pool_member(
                conn, selector["name"], eligible), None
        if account_id is not None:
            return None, "capacity-deficit"
        eff_model = model if model is not None else selector.get("model")
        eff_tier = tier if tier is not None else selector.get("tier")
        for mid in accounts._pool_members(conn, selector["name"]):
            if mid in deficits and accounts.eligibility(
                    conn, mid, project_id=project_id, role=role,
                    backend=backend, min_assurance=min_assurance,
                    now=now, model=eff_model, tier=eff_tier,
                    spend_limit_usd=spend_limit_usd) in (
                        None, "capacity-full"):
                return None, "capacity-deficit"
        return None, reason
    return account_id, reason


def _routed_role_config(policy, role):
    """The role's policy route, or {} when the role has no valid route."""
    if policy is None:
        return {}
    try:
        return policy_mod.route(policy, role)
    except ScopePilotError:
        return {}


def _effective_dispatch_selector(task, policy, selector_override=None):
    """The selector whose model authorization must govern account choice."""
    selector = dict(selector_override or json.loads(task["account_selector"]))
    if selector.get("model") is None:
        routed_model = _routed_role_config(policy, task["role"]).get("model")
        if routed_model is not None:
            selector["model"] = routed_model
    return selector


def _selection_constraints(policy, task):
    """Risk-tier and spend inputs account selection must enforce."""
    spend_limit = (policy_mod.spend_limit(policy, task["project_id"])
                   if policy is not None else None)
    return threats.task_tier(task["risk"]), spend_limit


def reserve(conn, task, *, min_assurance="none", now=None,
            runner_name=None, policy=None, selector_override=None,
            local_runner=None):
    """Atomically: select account, claim account + worker slots, allocate
    fence, insert attempt and dispatch intent. Runs inside the caller's
    transaction; a slot-claim failure must abort the whole reserve.
    When policy is given, the model authorized for this dispatch is
    resolved once here and pinned into the durable selector (D-43/F7):
    the packet digest binds it and launch reads the stored value — the
    model is never re-resolved downstream."""
    _restore_pending_quarantines(conn, now=now, local_runner=local_runner)
    selector = _effective_dispatch_selector(task, policy, selector_override)
    tier, spend_limit = _selection_constraints(policy, task)
    account_id, reason = _select_account_respecting_deficits(
        conn, selector, project_id=task["project_id"], role=task["role"],
        backend=task["backend"], min_assurance=min_assurance, now=now or 0,
        model=selector.get("model"), tier=tier,
        spend_limit_usd=spend_limit)
    if account_id is None:
        return None, reason
    if _has_account_capacity_deficit(conn, account_id):
        return None, "capacity-deficit"
    # The eligible-task claim is conditional and runs inside the same
    # transaction as the slot claims (F4/M5): a concurrent dispatch pass
    # that snapshotted this task while it was still eligible loses the
    # race here instead of inserting a duplicate attempt and silently
    # superseding the winner's fence. The claim also requires the
    # task's current revision (D-118/D-131): a revision released before
    # its supersessor arrived keeps 'eligible' status but is never
    # reservable — its submission would be rejected as superseded, so
    # reserving it could only burn capacity and slots.
    cur = conn.execute(
        "UPDATE tasks SET status='reserved'"
        " WHERE task_id=? AND task_revision=? AND status='eligible'"
        " AND task_revision = (SELECT max(task_revision) FROM tasks t2"
        " WHERE t2.task_id = tasks.task_id)",
        (task["task_id"], task["task_revision"]))
    if cur.rowcount == 0:
        raise Conflict("task-not-eligible")
    # D-43/F7: the effective authorized model was resolved before account
    # selection. Pin that same value into the durable selector; the packet
    # digest binds it and launch never re-resolves it downstream.
    if (selector_override is None
            and selector != json.loads(task["account_selector"])):
        conn.execute(
            "UPDATE tasks SET account_selector=? WHERE task_id=?"
            " AND task_revision=?",
            (json.dumps(selector), task["task_id"],
             task["task_revision"]))
        task = {k: task[k] for k in task.keys()}
        task["account_selector"] = json.dumps(selector)
    attempt_id = new_attempt_id()
    ts = str(now)
    conn.execute(
        "INSERT INTO attempts (attempt_id, project_id, task_id, task_revision,"
        " role, backend, account_id, state, base_sha, created_at, updated_at,"
        " account_selector)"
        " VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        (attempt_id, task["project_id"], task["task_id"], task["task_revision"],
         task["role"], task["backend"], account_id, "reserved",
         task["base_sha"], ts, ts, json.dumps(selector)))
    slot = conn.execute(
        "UPDATE account_slots SET attempt_id=?"
        " WHERE account_id=? AND ordinal=("
        "   SELECT min(ordinal) FROM account_slots"
        "   WHERE account_id=? AND attempt_id IS NULL)",
        (attempt_id, account_id, account_id),
    )
    if slot.rowcount == 0:
        raise Conflict("capacity-full")
    # workers AND planning role rounds (D-139/F3) claim a global worker
    # slot here — inside the same transaction, so a full pool aborts
    # the whole reservation including the account hold
    if _needs_worker_slot(task):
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
    project = conn.execute(
        "SELECT policy FROM projects WHERE project_id=?",
        (task["project_id"],)).fetchone()
    deadline_at = _attempt_deadline(
        json.loads(project["policy"]) if project else {}, now)
    packet = _contract_fields(
        conn, task, attempt_id=attempt_id, account_id=account_id,
        fence=fence, deadline_at=deadline_at)
    digest = packet_digest(packet)
    conn.execute(
        "UPDATE attempts SET packet_digest=?, fence=?, deadline_at=?,"
        " runner=? WHERE attempt_id=?",
        (digest, fence, deadline_at, runner_name, attempt_id))
    conn.execute(
        "INSERT INTO dispatch_intents (intent_id, attempt_id, packet_digest,"
        " created_at) VALUES (?, ?, ?, ?)",
        (f"di-{attempt_id}", attempt_id, digest, ts))
    conn.execute(
        "UPDATE tasks SET active_fence=?"
        " WHERE task_id=? AND task_revision=?",
        (fence, task["task_id"], task["task_revision"]))
    record_event(conn, "attempt.reserved", "coordinator",
                 project_id=task["project_id"], attempt_id=attempt_id,
                 payload=json.dumps({"account_id": account_id, "fence": fence,
                                     "deadline_at": deadline_at,
                                     "model": selector.get("model")}),
                 now=now)
    return conn.execute(
        "SELECT * FROM attempts WHERE attempt_id=?", (attempt_id,)
    ).fetchone(), None


def _launch_intent_path(conn, attempt_id):
    """Scheduler-side durable start-intent (D-146): covers the window
    from launch() entry through runner.start — before it the runner's
    own intent does not exist yet, so a reconcile probing 'never' must
    read THIS file as 'unknown' residue, never 'never'."""
    data_dir = _data_dir(conn)
    if data_dir is None:
        return None
    return os.path.join(data_dir, "launch-intents", f"{attempt_id}.json")


def _launch_intent_exists(conn, attempt_id):
    path = _launch_intent_path(conn, attempt_id)
    return path is not None and os.path.exists(path)


def _write_launch_intent(conn, attempt_id):
    path = _launch_intent_path(conn, attempt_id)
    if path is None:
        raise ScopePilotError("launch-intent-undurable")
    _write_durable(path, json.dumps(
        {"attempt_id": attempt_id, "kind": "launch"}))


def _clear_launch_intent(conn, attempt_id):
    # removal is not fsynced and never raises, same contract as the
    # runner's IntentStore.clear: a surviving residue degrades to
    # 'unknown' evidence and the reservation is held — always safe
    clear_launch_intent(_data_dir(conn), attempt_id)


def clear_launch_intent(data_dir, attempt_id):
    """Discharge a scheduler-side launch intent by data dir — called by
    the owner of a detached start (the planner's start reaper) once the
    start's outcome is durable: a verified start or a proven never,
    never an outer timeout (D-146). Same contract as
    _clear_launch_intent: never fsynced, never raises — residue only
    degrades 'never' to 'unknown' (fail closed)."""
    if data_dir is None:
        return
    try:
        os.unlink(os.path.join(data_dir, "launch-intents",
                               f"{attempt_id}.json"))
    except OSError:
        pass


def _settle_launch_intent(conn, attempt_id):
    settle_launch_intent(_data_dir(conn), attempt_id)


def settle_launch_intent(data_dir, attempt_id):
    """Mark a RETAINED launch intent 'settled' (D-151): the launch's
    own start call has completed — returned or raised — so no detached
    spawn for this attempt can still land, and a corroborated 'never'
    probe is trustworthy evidence again (the only open question is
    what the runner's durable state records). Written by the owning
    coordinator only, with the same durability as the intent itself;
    never raises — a missed mark leaves the residue UNSETTLED, which
    corroboration reads as 'unknown' (fail closed). An intent that was
    never settled — a coordinator killed mid-launch, or a detached
    start still in flight — keeps its 'never' untrusted."""
    if data_dir is None:
        return
    path = os.path.join(data_dir, "launch-intents", f"{attempt_id}.json")
    try:
        if os.path.exists(path):
            _write_durable(path, json.dumps(
                {"attempt_id": attempt_id, "kind": "launch",
                 "settled": True}))
    except OSError:
        pass


# D-156 fail-closed launch-intent sample: only actual ENOENT is
# absence — a record that cannot be cleanly read (any other stat
# error, an open/parse failure, non-dict content) maps to this
# sentinel, which vetoes a 'never' even when identical at every
# sample edge.
_LAUNCH_INTENT_ERROR = ("error", None, None)


def _launch_intent_sample(conn, attempt_id):
    """Identity snapshot of the scheduler-side launch intent for
    probe-sample staleness (D-156): None when no intent exists, or
    (settled-state, st_mtime_ns, st_ino) for a present record —
    settled-state True only for a proven 'settled' mark, False for a
    present-but-unsettled residue (the owner's start call has not
    durably finished: a coordinator killed mid-launch or a live
    detached start — a surviving UNSETTLED residue keeps 'never'
    untrusted). A 'never' sample that straddles ANY change to this
    record — the intent appearing, being settled, or merely being
    rewritten — predates the launch decision that change records, so
    the sample is untrusted: the foreign start behind it is
    settled-ambiguous and must quarantine, not release."""
    path = _launch_intent_path(conn, attempt_id)
    if path is None:
        data_dir = _recovery_data_dir(conn)
        if data_dir is not None:
            path = os.path.join(
                data_dir, "launch-intents", f"{attempt_id}.json")
    if path is None:
        return None
    try:
        st = os.stat(path)
    except FileNotFoundError:
        return None                      # only ENOENT is absence
    except OSError:
        return _LAUNCH_INTENT_ERROR
    try:
        with open(path) as f:
            rec = json.load(f)
    except (OSError, ValueError):
        return _LAUNCH_INTENT_ERROR      # unreadable: fail closed
    if not isinstance(rec, dict):
        return _LAUNCH_INTENT_ERROR      # malformed: fail closed
    return (rec.get("settled") is True, st.st_mtime_ns, st.st_ino)


def _launch_intent_releasable(sample):
    """Whether a launch-intent sample lets a corroborated 'never'
    stand (D-151/D-156): no intent at all, or a proven-SETTLED
    record — the owner's durable record that its start call
    completed, after which the runner's own probe evidence stands on
    its own. An UNSETTLED residue means a start for this attempt may
    still be in flight, and an error sample fails closed — both veto
    even when identical at every edge."""
    return sample is None or sample[0] is True


def _probe_start_evidence(conn, runner, attempt_id):
    """Sample the start-activity registry AND the durable launch-intent
    identity around runner.probe() so 'never' corroboration can bind
    the evidence to the sample window (AC-S3/F2 + D-156): a start live
    at either edge, one that began AND finished inside it, or any
    launch-intent write inside the window makes 'never' untrusted."""
    intent_before = _launch_intent_sample(conn, attempt_id)
    before = _start_activity(attempt_id)
    probe = "unknown"
    if runner is not None and hasattr(runner, "probe"):
        try:
            probe = runner.probe(attempt_id)
        except Exception:
            probe = "unknown"
    return (probe, before, _start_activity(attempt_id),
            intent_before, _launch_intent_sample(conn, attempt_id))


def _corroborate_never(conn, runner, attempt_id, probe, before, after,
                       intent_before, intent_after):
    """D-146: 'never' is release evidence ONLY when corroborated —
    a durable handle outranks it ('launched': the spawn landed), and a
    surviving UNSETTLED scheduler-side launch intent or any start
    activity inside the sample/decision window makes it 'unknown'
    (D-151: a SETTLED residue is the owner's durable record that its
    start call completed — the runner's probe then stands on its own).
    D-156: the residue's settledness is trusted only when the intent
    is IDENTICAL at both probe edges AND at a decision-time re-sample
    — an intent that appeared, settled or was rewritten inside that
    whole window (including a foreign settlement landing between the
    post-probe edge and the decision read) makes the 'never' stale
    ('unknown'); an unreadable record vetoes even when stable. The
    runner's own intent is already folded into probe(): a residue
    there returns 'unknown', never 'never'."""
    if probe != "never":
        return probe
    handle_for = getattr(runner, "handle_for", None)
    if handle_for is not None:
        try:
            if handle_for(attempt_id) is not None:
                return "launched"
        except Exception:
            pass
    intent_decision = _launch_intent_sample(conn, attempt_id)
    if (intent_decision != intent_after
            or intent_after != intent_before
            or not _launch_intent_releasable(intent_decision)):
        return "unknown"
    if (before[1] or after != before
            or _start_activity(attempt_id) != after):
        return "unknown"
    return "never"


def _handle_persisted(runner, attempt_id) -> bool:
    """Durable corroboration that the runner recorded a handle for this
    attempt (D-147): a returned handle on its own is not a verified
    start — only the durable record (what probe()/handle_for() read)
    makes it one, so a returned-but-unpersisted handle must keep the
    scheduler-side launch intent as 'unknown' residue."""
    handle_for = getattr(runner, "handle_for", None)
    if handle_for is None:
        return False
    try:
        return handle_for(attempt_id) is not None
    except Exception:
        return False


def _start_settled_never(conn, runner, attempt_id) -> bool:
    """Proven non-spawn for a start call that already returned or
    raised (D-151): durable evidence only — runner.probe() answers
    'never' inside a quiet start-activity AND launch-intent window
    that stays quiet through the decision-time re-sample, so a
    detached spawn cannot still be landing mid-sample. The registry
    and intent samples only ever VETO: a start live at either edge,
    one that began and finished inside the window, a persisted handle
    the 'never' contradicts, or any intent write — including a stable
    error sample — inside the window (D-156) makes the 'never'
    untrusted — the residue stays and the in-flight start's owner
    discharges it after join on durable proof."""
    if getattr(runner, "probe", None) is None:
        return False
    probe, before, after, intent_before, intent_after = \
        _probe_start_evidence(conn, runner, attempt_id)
    return (probe == "never"
            and not _handle_persisted(runner, attempt_id)
            and before[1] == 0 and after == before
            and _start_activity(attempt_id) == after
            and intent_after == intent_before
            and intent_after != _LAUNCH_INTENT_ERROR
            and _launch_intent_sample(conn, attempt_id)
                == intent_after)


def launch(conn, runner, attempt, *, now=None):
    """Durable launch intent → fenced re-check → runner.start → fenced
    claim (D-146 fence-before-probe): the intent is written and fsynced
    BEFORE the pre-spawn authorization transaction, so a reconcile that
    first bumps the attempt's fence and then probes 'never' either sees
    this intent and quarantines, or — when its bump committed first —
    makes this start's authority re-check fail and the intent is
    removed. Either the start sees the bump and aborts, or reconcile
    sees the intent and quarantines. The reservation's fence and state
    are then re-validated at the claim: a stop/handoff racing the
    launch must never end with a resurrected 'running' attempt or an
    unmanaged child (§7.1)."""
    attempt_id = attempt["attempt_id"]
    try:
        _write_launch_intent(conn, attempt_id)
    except Exception as e:
        _fail_launch(conn, attempt, str(e), now)
        return None
    handle = None
    start_error = None
    started = False
    try:
        try:
            packet = _launch_packet(conn, attempt)
            # D-204/M17-CRITIC-F1: key presence is authoritative at the
            # scheduler boundary too. An invalid supplied cwd is a proven
            # pre-spawn launch failure, never a runner-specific decision.
            if "cwd" in packet:
                cwd = packet["cwd"]
                if (not isinstance(cwd, str) or not cwd
                        or not os.path.isdir(cwd)):
                    raise RuntimeError(
                        f"launch packet: cwd is not a directory: {cwd!r}")
        except Exception as e:
            # runner.start was never invoked; the common finally below
            # discharges the durable launch-intent cover after the slots
            # and dispatch intent have been resolved here.
            _fail_launch(conn, attempt, str(e), now)
            return None
        with tx(conn):
            att = _attempt(conn, attempt_id)
            authorized = (att["state"] == "reserved"
                          and _fence_current(conn, att)
                          and _slots_intact(conn, att)
                          and _account_active(conn, att))
            if not authorized and att["state"] == "stopped":
                # handoff/revoke raced between reserve and spawn: no
                # child exists yet, so the pending intent is abandoned
                # outright — otherwise reconcile would hold the slot
                # under ambiguity
                conn.execute(
                    "UPDATE dispatch_intents SET status='abandoned'"
                    " WHERE attempt_id=? AND status='pending'",
                    (attempt_id,))
        if not authorized:
            # fenced, quarantined, slot-stripped or account-revoked
            # before the spawn — the stop path or a later reconcile
            # resolves it; no child exists to clean up
            return None
        # AC-S3/F2: the spawn call is in flight — a concurrent reconcile
        # must not trust a 'never' probe sampled now (the spawn may
        # still land). The flag ends the moment runner.start returns or
        # raises: post-spawn resolution relies on real probe evidence.
        with track_start(attempt_id):
            started = True
            try:
                handle = runner.start(packet)
            except Exception as e:
                start_error = e
    finally:
        # D-147/D-148/D-151: discharge the durable intent only once
        # this launch's spawn outcome is settled on durable evidence —
        #  * the runner was never invoked (no spawn possible), or
        #  * runner.start's spawn is corroborated by durable state: a
        #    persisted handle (handle_for). A returned-but-unpersisted
        #    handle keeps the cover — a successful claim below binds it
        #    into attempts.external_handle as equivalent corroboration,
        #    and a declined claim leaves the residue degrading a later
        #    'never' to 'unknown' (fail closed), or
        #  * the call raised AND the runner's durable probe PROVES
        #    non-spawn ('never' inside a quiet start-activity window):
        #    a synchronous raise with an UNKNOWN outcome — 'unknown',
        #    a raised probe, a missing durable store — retains the
        #    intent; the quarantine below holds both slots (M5P-F1).
        # A retained residue of a COMPLETED start is marked 'settled':
        # the start call is durably finished, so a later corroborated
        # 'never' is trustworthy — the spawn question is then only what
        # the runner's durable state records. While any start for this
        # attempt is still in flight in this process — an outer timeout
        # on a bounded wrapper leaves a detached start that can still
        # spawn — the residue stays UNSETTLED, a 'never' probe is
        # untrusted evidence, and the detached start's owner (the
        # planner's reaper) discharges or settles it after join on
        # durable proof. The process-local registry only ever RETAINS
        # or delays settlement; discharge needs durable proof (D-151).
        if not start_in_flight(attempt_id):
            if (not started
                    or _handle_persisted(runner, attempt_id)
                    or (start_error is not None
                        and _start_settled_never(conn, runner,
                                                 attempt_id))):
                _clear_launch_intent(conn, attempt_id)
            elif start_error is not None:
                _settle_launch_intent(conn, attempt_id)
    if start_error is not None:
        _resolve_start_error(conn, runner, attempt, start_error, now)
        return None
    with tx(conn):
        att = _attempt(conn, attempt_id)
        if (att["state"] == "reserved" and _fence_current(conn, att)
                and _digest_intact(conn, att)
                and _slots_intact(conn, att)
                and _account_active(conn, att)):
            conn.execute(
                "UPDATE attempts SET state='running', external_handle=?,"
                " heartbeat_at=?, updated_at=? WHERE attempt_id=?",
                (handle, now, str(now), attempt_id))
            conn.execute(
                "UPDATE dispatch_intents SET status='launched'"
                " WHERE attempt_id=?", (attempt_id,))
            conn.execute(
                "UPDATE tasks SET status='in_progress' WHERE task_id=?"
                " AND task_revision=?",
                (att["task_id"], att["task_revision"]))
            record_event(conn, "attempt.running", "coordinator",
                         project_id=att["project_id"],
                         attempt_id=attempt_id,
                         payload=json.dumps({"handle": handle}), now=now)
            claimed = True
        else:
            claimed = False
    if claimed:
        # external_handle is now durable corroboration for the
        # spawn — discharge the cover even when the runner itself
        # never persisted a handle record (equivalent corroboration,
        # D-147)
        _clear_launch_intent(conn, attempt_id)
        return handle
    _resolve_orphan(conn, runner, attempt, handle, now)
    return None


def _fail_launch(conn, attempt, error, now, diagnostics=None):
    """Launch never reached a child: abandon the intent, free the
    reservation and recycle the task. Conditional on the attempt still
    being 'reserved' — a concurrent stop/quarantine owns resolution."""
    with tx(conn):
        cur = conn.execute(
            "UPDATE attempts SET state='failed', updated_at=?"
            " WHERE attempt_id=? AND state='reserved'",
            (str(now), attempt["attempt_id"]))
        if cur.rowcount == 0:
            return
        if diagnostics is None:
            diagnostics = {
                "unknown_reasons": {
                    key: "launch created no child; process diagnostics do not apply"
                    for key in _ATTEMPT_DIAGNOSTIC_FIELDS}}
        record_attempt_end(conn, attempt["attempt_id"], now=now,
                           diagnostics=diagnostics)
        conn.execute(
            "UPDATE dispatch_intents SET status='abandoned'"
            " WHERE attempt_id=?", (attempt["attempt_id"],))
        with _verified_local_release(
                conn, attempt["attempt_id"], allow_unproven=True):
            release_slots(conn, attempt["attempt_id"])
        _recycle_task_if_unclaimed(
            conn, attempt["task_id"], attempt["task_revision"],
            attempt["attempt_id"])
        att = _attempt(conn, attempt["attempt_id"])
        if att["account_id"]:
            accounts.record_attempt_usage(conn, att, now)
        record_event(conn, "attempt.launch_failed", "coordinator",
                     project_id=attempt["project_id"],
                     attempt_id=attempt["attempt_id"],
                     payload=json.dumps({"error": error}), now=now)


def _resolve_start_error(conn, runner, attempt, err, now):
    """runner.start raised: launch acknowledgment is ambiguous (§7.1).
    If the runner can prove a child exists, verify its termination
    before releasing the reservation — cancel() returning is only a
    request (AC-S3/F11); fail closed only on 'never' evidence sampled
    while no in-process start is still in flight (AC-S3/F2), and
    quarantine anything else — the slots stay held until the child's
    fate is known."""
    attempt_id = attempt["attempt_id"]
    # AC-S3/F2 + D-146/D-156: bind the start-activity marker AND the
    # launch-intent identity to the probe SAMPLE, then corroborate
    # 'never' at decision time — a spawn that landed leaves a durable
    # handle, a surviving or mid-sample-changed launch intent or any
    # start activity inside the window means the spawn may still land.
    probe, before, after, intent_before, intent_after = \
        _probe_start_evidence(conn, runner, attempt_id)
    probe = _corroborate_never(conn, runner, attempt_id, probe,
                               before, after, intent_before,
                               intent_after)
    if probe == "launched":
        handle_for = getattr(runner, "handle_for", None)
        handle = None
        if handle_for is not None:
            try:
                handle = handle_for(attempt_id)
            except Exception:
                handle = None
        if handle is not None:
            try:
                runner.cancel(handle)
            except Exception:
                pass              # cancel returning is not proof (F11)
            dead = _termination_verified(runner, handle)
            if dead and attempt["backend"] == "local":
                dead, _ = _local_attempt_termination_proven(
                    conn, attempt, runner=runner, handle=handle,
                    pre_inspected=True)
            if dead:
                _fail_launch(
                    conn, attempt, str(err), now,
                    diagnostics=_attempt_end_diagnostics(
                        dict(attempt, external_handle=handle), runner,
                        unavailable_reason=(
                            "runner did not provide terminal diagnostics")))
                return
        # could not prove the child dead — quarantine below
    elif probe == "never":
        _fail_launch(
            conn, attempt, str(err), now,
            diagnostics={
                "unknown_reasons": {
                    key: "runner proved the process was never launched"
                    for key in _ATTEMPT_DIAGNOSTIC_FIELDS}})
        return
    # 'unknown', 'never' while a start was in flight at probe time
    # (the spawn may still land), or a launched child whose death is
    # unverified — hold the reservation under ambiguity
    with tx(conn):
        cur = conn.execute(
            "UPDATE attempts SET state='quarantined', updated_at=?"
            " WHERE attempt_id=? AND state='reserved'",
            (str(now), attempt_id))
        if cur.rowcount:
            # re-bind any slot a concurrent handoff/revoke stripped
            # while the launch fate was ambiguous (§7.1)
            _ensure_quarantined_slots(conn, _attempt(conn, attempt_id),
                                      now=now)
            record_event(
                conn, "attempt.launch_quarantined", "coordinator",
                project_id=attempt["project_id"], attempt_id=attempt_id,
                payload=json.dumps(
                    {"error": str(err), "probe": probe,
                     "start_in_flight": bool(before[1])}),
                now=now)
    # D-147/D-148/D-151: the quarantine holds the reservation — the
    # launch intent is NOT discharged here. launch()'s finally already
    # dropped it when the raise left durable proof of non-spawn
    # (probe 'never'); an 'unknown' raise keeps it marked 'settled' —
    # a missing _intents attribute is not proof of non-spawn — and
    # when a detached start can still spawn the residue stays
    # UNSETTLED until the detached start's owner (the planner's
    # reaper) discharges or settles it after join on durable evidence:
    # persisted handle or 'never' (M5P-F1).


def _resolve_orphan(conn, runner, attempt, handle, now):
    """runner.start returned a handle but the attempt lost its fence or
    state while the child spawned (stop/handoff raced the launch): never
    mark it running. Verify child termination before the reservation is
    reusable — cancel() returning only sent the request (AC-S3/F11:
    LocalRunner.cancel is a bare SIGTERM), so the release requires
    inspect() to report a terminal status; when termination cannot be
    proven the attempt is quarantined and keeps its slots (§7.1)."""
    attempt_id = attempt["attempt_id"]
    # a concurrent reconcile may already have adopted this very child:
    # if the attempt is 'running' bound to this handle, the spawn is
    # owned — cancelling it would kill a legitimately reattached child
    att_now = _attempt(conn, attempt_id)
    if (att_now["state"] == "running"
            and att_now["external_handle"] == handle):
        return
    try:
        runner.cancel(handle)
    except Exception:
        pass                          # cancel returning is not proof
    dead = _termination_verified(runner, handle)
    if dead and attempt["backend"] == "local":
        dead, _ = _local_attempt_termination_proven(
            conn, attempt, runner=runner, handle=handle,
            pre_inspected=True)
    with tx(conn):
        cur = conn.execute(
            "UPDATE attempts SET state=?, updated_at=? WHERE attempt_id=?"
            " AND state IN ('reserved','quarantined','stopped')",
            ("stopped" if dead else "quarantined", str(now), attempt_id))
        if cur.rowcount == 0:
            # resolved concurrently (e.g. reconcile reattached the same
            # child to 'running'): that resolution owns the attempt —
            # never release or re-bind slots under a state we did not
            # transition
            return
        conn.execute(
            "UPDATE dispatch_intents SET status='abandoned'"
            " WHERE attempt_id=? AND status='pending'", (attempt_id,))
        att = _attempt(conn, attempt_id)
        if dead:
            with _verified_local_release(conn, attempt_id, runner=runner):
                release_slots(conn, attempt_id)
            _recycle_task_if_unclaimed(
                conn, attempt["task_id"], attempt["task_revision"],
                attempt_id)
            if att["account_id"]:
                accounts.record_attempt_usage(conn, att, now)
        else:
            # fate still ambiguous: re-bind any slots a concurrent
            # handoff/revoke stripped (§7.1 — quarantine holds the
            # reservation)
            _ensure_quarantined_slots(conn, att, now=now)
        record_event(conn, "attempt.launch_superseded", "coordinator",
                     project_id=attempt["project_id"], attempt_id=attempt_id,
                     payload=json.dumps({"handle": handle,
                                         "child_terminated": dead}),
                     now=now)


def _digest_intact(conn, att):
    """Re-derive the immutable contract from durable state and compare
    against the persisted dispatch-intent digest (§6.4)."""
    task = conn.execute(
        "SELECT * FROM tasks WHERE task_id=? AND task_revision=?",
        (att["task_id"], att["task_revision"])).fetchone()
    if task is None:
        return False
    packet = _contract_fields(
        conn, task, attempt_id=att["attempt_id"],
        account_id=att["account_id"], fence=att["fence"],
        deadline_at=att["deadline_at"])
    return packet_digest(packet) == att["packet_digest"]


def _launch_packet(conn, attempt):
    """Rebuild the immutable dispatch packet from durable state, prove it
    still digests to the persisted intent (§6.4: the start request
    carries the immutable packet, deadline and fence), then attach
    launch-time fields: isolated workspace, prompt and account
    launcher."""
    if (attempt["deadline_at"] is None
            or float(attempt["deadline_at"]) <= 0):
        # §6.4/§7.3: a start request without an authorized deadline must
        # never reach a runner — every reservation carries one (F5)
        raise RuntimeError(
            f"attempt {attempt['attempt_id']}: missing required deadline_at")
    task = conn.execute(
        "SELECT * FROM tasks WHERE task_id=? AND task_revision=?",
        (attempt["task_id"], attempt["task_revision"])).fetchone()
    if task is None:
        raise RuntimeError(
            f"attempt {attempt['attempt_id']}: task revision is gone")
    packet = _contract_fields(
        conn, task, attempt_id=attempt["attempt_id"],
        account_id=attempt["account_id"], fence=attempt["fence"],
        deadline_at=attempt["deadline_at"])
    if packet_digest(packet) != attempt["packet_digest"]:
        raise RuntimeError(
            f"attempt {attempt['attempt_id']}: packet does not match the "
            "digest persisted in the dispatch intent")
    packet["packet_digest"] = attempt["packet_digest"]
    packet["candidate_ref"] = gitops.attempt_ref(attempt["attempt_id"])
    packet["lessons"] = lessons.lessons_for_paths(
        conn, packet.get("allowed_paths") or [], limit=20)
    packet["prompt"] = _prompt(packet)
    cwd = _attempt_workspace(conn, attempt)
    data_dir = _data_dir(conn)
    if cwd:
        packet["cwd"] = cwd
        inbox = (os.path.join(data_dir, "inbox",
                              f"{attempt['attempt_id']}.git")
                 if data_dir else None)
        if inbox and os.path.isdir(inbox):
            packet["inbox"] = os.path.realpath(inbox)
    if attempt["account_id"]:
        row = conn.execute(
            "SELECT launcher FROM accounts WHERE account_id=?",
            (attempt["account_id"],)).fetchone()
        packet["launcher"] = row["launcher"] if row else None

        auth = conn.execute(
            "SELECT payload FROM events"
            " WHERE kind='dispatch.authorized' AND attempt_id=?"
            " ORDER BY event_id DESC LIMIT 1",
            (attempt["attempt_id"],)).fetchone()
        auth_model = None
        projected = 0.0
        if auth is not None:
            try:
                auth_payload = json.loads(auth["payload"])
                auth_model = auth_payload.get("model")
                projected = float(auth_payload.get("projected_usd") or 0.0)
            except (TypeError, ValueError, json.JSONDecodeError):
                auth_model = None
                projected = 0.0

        # M21-F1/F2 launch seam: catalog-enrolled local accounts carry
        # their trusted launch metadata (never credential file contents)
        # to LocalRunner. Env/rw paths come from discovery's durable
        # account metadata; the live catalog supplies only the agent's
        # default model, while account_models carries the freshest
        # paid/availability state. Legacy/manual local accounts without
        # catalog metadata receive a synthesized minimal sandbox profile
        # confined to <inbox>/home with no extra rw paths or catalog
        # defaults. The runner revalidates all of it before spawn.
        meta = accounts.get_catalog_meta(conn, attempt["account_id"])
        if meta is not None:
            launch_meta = {
                "agent_id": meta["agent_id"],
                "provider": None,
                "account_id": attempt["account_id"],
                "home_dir": meta.get("home_dir"),
                "env": dict(meta.get("env") or {}),
                "sandbox_rw_paths": list(meta.get("sandbox_rw_paths") or []),
                "signed_out": bool(meta.get("signed_out")),
                "live_models": meta.get("live_models"),
                "models": {},
                "default_model": None,
                "authorized_projected_usd": projected,
            }
            try:
                from . import agent_catalog
                catalog = agent_catalog.load_catalog(data_dir=data_dir)
                found = catalog.find_account(attempt["account_id"])
            except Exception as e:
                raise RuntimeError(
                    f"attempt {attempt['attempt_id']}: catalog launch "
                    f"metadata unavailable for {attempt['account_id']}: {e}"
                ) from e
            if found is not None:
                agent, _acct = found
                launch_meta["agent_id"] = agent.agent_id
                launch_meta["provider"] = agent.provider
                launch_meta["default_model"] = agent.default_model
                for mid, spec in agent.models.items():
                    launch_meta["models"][mid] = {
                        "paid": bool(spec.paid), "tier": spec.tier,
                        "status": "available", "roles": list(spec.roles),
                    }
            for mid, mrow in accounts.get_account_models(
                    conn, attempt["account_id"]).items():
                # A live-only row is deliberately retained even when it is
                # uncatalogued: discovery marks it unknown/paid, and the
                # runner fails it closed. Stale catalog rows for models the
                # current catalog no longer offers are not revived.
                if mid in launch_meta["models"] or mrow.get("source") == "live":
                    launch_meta["models"][mid] = {
                        "paid": bool(mrow.get("paid")),
                        "tier": mrow.get("tier"),
                        "status": mrow.get("status"),
                        "roles": list(mrow.get("roles") or []),
                    }
            packet["catalog"] = launch_meta
        elif ((attempt["runner"] or attempt["backend"]) == "local"
              and packet.get("inbox")):
            inbox_home = os.path.join(packet["inbox"], "home")
            packet["catalog"] = {
                "agent_id": None,
                "manual": True,
                "account_id": attempt["account_id"],
                "home_dir": inbox_home,
                "env": {"HOME": inbox_home},
                "sandbox_rw_paths": [],
                "signed_out": False,
                "live_models": None,
                "models": {},
                "default_model": None,
                "authorized_model": auth_model,
                "authorized_projected_usd": projected,
            }
    return packet


def _prompt(packet):
    """The approved, digest-bound instruction (INTEG-F1): task identity,
    approved task_spec/outcome/journey, and the exact verification
    contract — assembled only from fields the persisted dispatch-intent
    digest authorizes, never generated text."""
    lines = [
        f"Task {packet['task_id']} r{packet['task_revision']} of project "
        f"{packet['project_id']} (goal {packet['goal_revision']}, "
        f"milestone {packet['milestone_revision']}, role "
        f"{packet['role']}).",
        f"Outcome {packet['outcome_id']}: "
        f"{packet.get('outcome') or 'see the approved brief'}.",
    ]
    if packet.get("task_spec"):
        lines.append("Approved task specification:\n"
                     + packet["task_spec"])
    if packet.get("journey"):
        lines.append(f"Milestone journey: {packet['journey']}.")
    if packet.get("criterion_ids"):
        lines.append("Acceptance criteria: "
                     + ", ".join(packet["criterion_ids"]) + ".")
    lines.append(
        f"Base commit {packet.get('base_sha') or 'repo HEAD'}; change "
        f"only the allowed paths {packet['allowed_paths']}.")
    if packet.get("check_specs"):
        rendered = []
        for spec in packet["check_specs"]:
            if "argv" in spec:
                rendered.append(
                    f"{spec['check_id']} v{spec['version']}: "
                    f"{spec['argv']} (expect exit "
                    f"{spec['expected_exit']})")
            else:
                rendered.append(str(spec["check_id"]))
        lines.append("Mandatory checks (run verbatim by the trusted "
                     "verifier): " + "; ".join(rendered) + ".")
    if packet.get("dependencies"):
        lines.append(f"Dependency tasks: {packet['dependencies']}.")
    if packet.get("threat_checklist"):
        lines.append(
            "Tier-A threat checklist. Return threat_map in the worker "
            "report; every listed ID must be `n/a: <reason>` or "
            "`mitigated: <file:line>; test: <test name>`.\n"
            + packet["threat_checklist"])
    if packet.get("lessons"):
        rendered = []
        for row in packet["lessons"]:
            rendered.append(f"- {row['text']}")
        lines.append("Relevant lessons from prior work:\n"
                     + "\n".join(rendered))
    if packet.get("deadline_at") is not None:
        lines.append(f"Deadline: {packet['deadline_at']}.")
    lines.append(
        f"Push your finished commit to {packet['candidate_ref']} "
        "(git push origin HEAD:<ref>) and reply with the candidate git "
        "SHA and a worker report.")
    return "\n".join(lines)


def _attempt_workspace(conn, attempt):
    """Isolated per-attempt clone of the project's canonical repo (§7.2
    runner clones: never a shared writable checkout). Returns None when
    no canonical repo is enrolled — runners that require a workspace
    then refuse the packet rather than run in an arbitrary directory."""
    data_dir = _data_dir(conn)
    if not data_dir:
        return None
    canon = os.path.join(data_dir, "repos",
                         f"{attempt['project_id']}.git")
    if not os.path.isdir(canon):
        return None
    workdirs = os.path.join(data_dir, "workdirs")
    os.makedirs(workdirs, exist_ok=True)
    inbox = _ensure_attempt_inbox(canon, data_dir, attempt["attempt_id"])
    return gitops.attempt_workdir(canon, workdirs, attempt["attempt_id"],
                                  attempt["base_sha"], origin_url=inbox)


def _ensure_attempt_inbox(canon, data_dir, attempt_id):
    """§7.2/INTEG-F2: the worker may publish only inside its own attempt
    namespace and must never learn the canonical path — the clone's
    origin fetch AND push URLs both point at a per-attempt inbox whose
    update hook is bound to this attempt. Inside the D-12 sandbox the
    canonical repo is not mounted at all.

    INTEG-F9: the inbox's pre-receive hook mirrors accepted refs into
    canonical BEFORE accepting a host-side push (a failed canonical
    write rejects the push); inside the sandbox canonical is unmounted
    so the hook no-ops and the coordinator mirrors inbox -> canonical in
    submit_candidate/reconcile."""
    inbox = os.path.join(data_dir, "inbox", f"{attempt_id}.git")
    if os.path.isdir(inbox):
        return inbox
    parent = os.path.dirname(inbox)
    os.makedirs(parent, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix=f".{attempt_id}.inbox-", dir=parent)
    try:
        gitops.git_no_hooks("init", "--bare", tmp)
        hooks = os.path.join(tmp, "hooks")
        for name, body in (("update", _INBOX_UPDATE_HOOK.replace(
                               "__ATTEMPT_ID__", attempt_id)),
                           ("pre-receive", _INBOX_PRE_RECEIVE.replace(
                               "__CANON__", canon).replace(
                               "__INBOX__", inbox).replace(
                               "__ATTEMPT_ID__", attempt_id))):
            path = os.path.join(hooks, name)
            with open(path, "w") as f:
                f.write(body)
            os.chmod(path, stat.S_IRWXU)
        # a stale post-receive from an older attempt inbox would mirror
        # after acceptance, where a canonical failure could not reject
        stale = os.path.join(hooks, "post-receive")
        if os.path.exists(stale):
            os.remove(stale)
        if os.path.exists(inbox):
            raise FileExistsError(inbox)
        os.rename(tmp, inbox)
    except Exception:
        shutil.rmtree(tmp, ignore_errors=True)
        raise
    return inbox


def _data_dir(conn):
    """Coordinator data dir, recovered from the DB file location
    (db.connect places scopepilot.db directly inside it). Absolute so a
    relative --data-dir still yields an absolute attempt workspace."""
    path = conn.execute("PRAGMA database_list").fetchone()["file"]
    return os.path.dirname(os.path.abspath(path)) if path else None


def project_usage_seconds(conn, project_id, now):
    recorded = conn.execute(
        "SELECT COALESCE(SUM(units),0) FROM usage_records WHERE project_id=?"
        " AND kind='wallclock_seconds'", (project_id,)).fetchone()[0]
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


def dispatch_pass(conn, project_id, runners: dict, *, now=None,
                  policy=None):
    """Dispatch eligible tasks of one project. With a single project the
    weighted fair share degenerates to plain task order, preserving the
    pre-M5 behavior. Returns {"launched": [...], "waiting": [...]}."""
    out = dispatch_pass_all(
        conn, runners, now=now, policy=policy,
        project_ids=[project_id]).get(
            project_id, {"launched": [], "waiting": []})
    legacy_warnings = _legacy_status_warnings(conn, project_id)
    if legacy_warnings:
        out["legacy_warnings"] = legacy_warnings
    deficits = account_capacity_deficits(conn, project_id=project_id)
    if deficits:
        out["capacity_deficits"] = deficits
    return out


# Per-project cap buckets (policy.toml [projects.<id>].caps): task roles
# map onto them — worker -> workers, critic -> critics, every other role
# (pm/architect/lead) -> leads.
_CAP_BUCKETS = {"worker": "workers", "critic": "critics"}
_BUCKET_ROLES = {"workers": ("worker",), "critics": ("critic",),
                 "leads": ("pm", "architect", "lead")}


def _cap_bucket(role):
    return _CAP_BUCKETS.get(role, "leads")


def _live_bucket_count(conn, project_id, bucket):
    """Live attempts of a project in one cap bucket: queued/reserved/
    running/ambiguous attempts all count toward the cap."""
    roles = _BUCKET_ROLES[bucket]
    marks = ", ".join("?" for _ in roles)
    return conn.execute(
        "SELECT COUNT(*) FROM attempts WHERE project_id=? AND role IN"
        f" ({marks}) AND state IN ('queued','reserved','running',"
        " 'waiting_decision','cancelling','quarantined')",
        (project_id, *roles)).fetchone()[0]


def _ensure_fair_table(conn):
    """Durable weighted-fair-share service ledger (D-43/F3+F8): the
    (project_id, pool, seconds) rows count ONLY grants made while the
    pool was contended by >=2 candidate projects, so a project's
    uncontended history on other pools never inflates its key.
    Schema-owned files are off-limits for this milestone, so the table
    is created lazily inside the dispatch transaction — idempotent and
    transactional like every other multi-row write."""
    conn.execute(
        "CREATE TABLE IF NOT EXISTS fair_share_service ("
        " project_id TEXT NOT NULL, pool TEXT NOT NULL,"
        " seconds REAL NOT NULL DEFAULT 0,"
        " PRIMARY KEY (project_id, pool))")


def _task_pools(conn, task):
    """The shared resource pools a task's reservation draws from: the
    global worker-slot pool for worker roles (and planning role rounds,
    D-139) and the ACCOUNT-keyed pools its selector binds to (M5M/F3) —
    an exact selector contends for that account's slots; a named-pool
    selector contends for EVERY member account of the pool, so an exact
    selector on account A and a named pool containing A share the same
    acct:A fairness key and can never starve each other on separate
    keys."""
    pools = set()
    if _needs_worker_slot(task):
        pools.add("worker")
    selector = json.loads(task["account_selector"])
    if selector.get("mode") == "pool":
        for row in conn.execute(
                "SELECT account_id FROM pools WHERE pool_name=?",
                (selector.get("name"),)).fetchall():
            pools.add(f"acct:{row['account_id']}")
    else:
        pools.add(f"acct:{selector.get('id') or selector.get('account')}")
    return pools


def _contended_pools(conn, queues):
    """Pools demanded by candidates of >=2 distinct projects this
    round — only these accrue fair-share service (D-43/F8): grants on
    an uncontended pool (including a project's private account) leave
    no service history, so incumbents are never penalized for work
    that never contended."""
    demand = {}
    for pid, queue in queues.items():
        for task in queue:
            for pool in _task_pools(conn, task):
                demand.setdefault(pool, set()).add(pid)
    return {pool for pool, pids in demand.items() if len(pids) >= 2}


def _drawn_pools(task, attempt):
    """The pools a grant ACTUALLY drew from (M5M/F3): the granted
    account plus the global worker-slot pool for worker roles — never
    every member a named-pool selector demanded. Fair-share service is
    charged only on these, intersected with the contended set."""
    drawn = ({f"acct:{attempt['account_id']}"}
             if attempt["account_id"] else set())
    if _needs_worker_slot(task):
        drawn.add("worker")
    return drawn


def _fair_service(conn, project_id, pool):
    row = conn.execute(
        "SELECT seconds FROM fair_share_service WHERE project_id=?"
        " AND pool=?", (project_id, pool)).fetchone()
    return row["seconds"] if row is not None else 0.0


def _charge_fair_service(conn, project_id, pools):
    """Charge one service quantum on each contended pool the grant
    drew from (D-43/F3): runs inside the same transaction as the
    reservation, so the ordering a concurrent pass re-reads after
    serializing on the write lock already reflects this grant."""
    for pool in pools:
        conn.execute(
            "INSERT INTO fair_share_service (project_id, pool, seconds)"
            " VALUES (?,?,1.0) ON CONFLICT (project_id, pool)"
            " DO UPDATE SET seconds = seconds + 1.0", (project_id, pool))


def _fair_key(conn, policy, project_id, task, contended):
    """Weighted-fair-share ordering key: the highest service already
    consumed on any of this task's contended pools, divided by the
    project's priority weight, then weight and project id for a
    deterministic tiebreak (higher priority wins an untouched pool).
    The smallest key wins the next reservation, so grants converge to
    the weighted share and no project starves while slots remain."""
    weight = policy_mod.project_priority(policy, project_id) \
        if policy is not None else 1.0
    service = max((_fair_service(conn, project_id, pool)
                   for pool in _task_pools(conn, task) & contended),
                  default=0.0)
    return (service / weight, -weight, project_id)


def _dispatch_cost(policy, task):
    """Resolve the (model, projected_usd, is_default) a dispatch is
    authorized with: the task selector's explicit values first, else
    the role's routed policy model/estimate (policy.toml §5), else the
    reserved DEFAULT_DISPATCH_MODEL classification when neither names
    a model (M5M/F7 — the classification stands for the account's
    backend default; it is never written into the selector or packet).
    One resolution path feeds the spend gate, the reservation pin and
    the packet, so the dispatched model is never re-resolved downstream
    (D-43/F7). is_default is True ONLY when nothing resolved a model —
    an explicit selector/routed value literally equal to the reserved
    name is refused outright: the classification is declared in
    [models] so it would otherwise resolve as an ordinary free model
    and get pinned into the selector and packet (M5M/F13/F7)."""
    selector = json.loads(task["account_selector"])
    model = selector.get("model")
    projected = selector.get("est_usd")
    if (model is None or projected is None) and policy is not None:
        try:
            routed = policy_mod.route(policy, task["role"])
        except ScopePilotError:
            routed = {}
        if model is None:
            model = routed.get("model")
        if projected is None:
            projected = routed.get("est_usd")
    # M6C-SPEND/F3 (D-92): the selector stores unchecked JSON — a
    # non-string model or a malformed/negative estimate must refuse
    # here (the same classification check_spend applies), not crash
    # the escalation path's arithmetic and abort the whole pass.
    if model is not None and not isinstance(model, str):
        raise policy_mod.SpendRefused(
            f"dispatch model {model!r}: invalid model (fail closed)")
    if (projected is not None
            and (not policy_mod._num(projected) or projected < 0)):
        raise policy_mod.SpendRefused(
            f"est_usd: invalid spend amount {projected!r}")
    is_default = model is None
    if is_default:
        model = DEFAULT_DISPATCH_MODEL
    elif model == DEFAULT_DISPATCH_MODEL:
        # M5M/F13/F7: the reserved classification names ONLY the
        # unresolved-default dispatch mode — an explicit selector or
        # routed value equal to it would pin the audit label into the
        # durable selector and the real runner packet, so it is
        # refused as a reserved name rather than looked up in
        # [models] (where the declared entry would otherwise admit it).
        raise policy_mod.SpendRefused(
            f"{DEFAULT_DISPATCH_MODEL!r} is a reserved dispatch"
            " classification, not a selectable model")
    return model, (projected or 0.0), is_default


def _check_dispatch_spend(conn, policy, task):
    """AC-5 spend gate, run inside the reservation transaction before
    any slot is claimed or a launch reaches the provider. Returns the
    (model, projected_usd) the dispatch was authorized with.

    The gate runs for EVERY dispatch (M5M/F1 + M6C-SPEND/F1): the
    caller's policy is always resolved (dispatch_pass_all loads the
    packaged default when it is omitted), so there is no model-less
    or policy-less early return. A task that resolves no
    concrete model is authorized under the DEFAULT_DISPATCH_MODEL
    classification, which must be DECLARED in [models]: undeclared
    it fails closed, and declared paid it is refused unconditionally
    — only an explicit operator declaration can classify the account's
    backend default (M5M/F7/A4) — and a paid model without a positive
    est_usd fails closed rather than launching with no USD reservation
    to bound. The gate counts
    recorded 'usd' usage — including the projected charge
    _reserve_gated writes at each successful reservation — so
    serialized dispatches accumulate pending spend instead of each
    evaluating against an empty ledger (D-43/F1); unlisted models and
    totals over EITHER spend limit fail closed — the M5 policy cap
    (check_spend) and the independent owner-facing
    projects.spend_limit_usd (_owner_spend_limit, M6C-F1)."""
    model, projected, is_default = _dispatch_cost(policy, task)
    spent = _recorded_usd(conn, task["project_id"])
    # M5M/F13: default_model is passed ONLY when the classification
    # came from the unresolved-default path — explicit/routed values
    # equal to the reserved name were already refused in
    # _dispatch_cost, so check_spend only ever sees the reserved name
    # as the declared default classification.
    policy_mod.check_spend(
        policy, model, projected_usd=projected,
        spent_usd=spent, project_id=task["project_id"],
        default_model=DEFAULT_DISPATCH_MODEL if is_default else None)
    # M6C-F1: the owner-facing limit is an independent second gate.
    # It can only tighten the policy cap, never loosen it: a policy
    # refusal alone stays coordinator-internal, while spend over this
    # limit is refused AND escalated to the owner (AC-1 — the column
    # defaults to 0, so any paid spend asks).
    limit = _owner_spend_limit(conn, task["project_id"])
    if spent + projected > limit:
        raise policy_mod.SpendRefused(
            f"projected spend {spent + projected} exceeds the project's"
            f" spend_limit_usd {limit}")
    return (model, projected)


def _recorded_usd(conn, project_id):
    """The project's recorded USD spend (ledger kind='usd')."""
    return conn.execute(
        "SELECT COALESCE(SUM(units),0) FROM usage_records"
        " WHERE project_id=? AND kind='usd'", (project_id,)).fetchone()[0]


def _owner_spend_limit(conn, project_id):
    """M6C-F1: the owner-facing USD limit, projects.spend_limit_usd —
    set via `project set-spend-limit`. Enforced literally: the column
    default is 0, so unconfigured projects ask for any paid spend and
    an explicit `--usd 0` is a real zero (AC-1); the gate never treats
    0 as unset. Independent of the policy cap — it cannot authorize
    what the policy limit refuses."""
    row = conn.execute(
        "SELECT spend_limit_usd FROM projects WHERE project_id=?",
        (project_id,)).fetchone()
    return float(row["spend_limit_usd"]) if row else 0.0


def _escalate_spend_refusal(conn, policy, task, now):
    """M6C-F1: a spend refusal whose recorded + projected USD exceeds
    the owner-facing project limit is a genuine spend_over_limit owner
    question — durable, and deduplicated by an authority_ref bound to
    the exceeded evidence, so repeat ticks, passes and serialized
    concurrent passes record it exactly once and an owner answer
    cannot turn it into a recurring storm. A changed total or limit
    is new evidence and raises a new question.

    The escalation threshold is the DB limit, the same comparison
    decisions.ask applies: a refusal caused ONLY by the policy cap
    (total within the owner limit) raises no question, which keeps
    the open question consistent with what an explicit ask would
    record. Refusals with no approvable amount stay
    coordinator-handled with no question: an undeclared model, a
    reserved-name or paid-default classification, or a paid estimate
    that cannot bound the launch.

    Runs inside the reservation transaction — the decision row, the
    notification row and the event commit or roll back together with
    the refusal bookkeeping; the queued notification is delivered by
    the caller after commit, so no external IO runs under the write
    lock. Returns the queued notification ids."""
    try:
        model, projected, is_default = _dispatch_cost(policy, task)
    except policy_mod.SpendRefused:
        return ()
    entry = policy.models.get(model)
    if entry is None or (is_default and entry["paid"]):
        return ()
    spent = _recorded_usd(conn, task["project_id"])
    limit = _owner_spend_limit(conn, task["project_id"])
    total = float(spent + projected)
    if not total > limit:
        return ()
    ref = (f"spend-over-limit:{task['project_id']}:{task['task_id']}:"
           f"{total!r}:{limit!r}")
    if conn.execute(
            "SELECT 1 FROM decisions WHERE authority_ref=?",
            (ref,)).fetchone() is not None:
        return ()
    owner = conn.execute(
        "SELECT owner FROM projects WHERE project_id=?",
        (task["project_id"],)).fetchone()["owner"]
    qid = f"Q-{uuid.uuid4().hex[:8]}"
    recommendation = (
        f"dispatch of task {task['task_id']} refused: projected spend"
        f" {total} exceeds the project's USD limit {limit}"
        f" (model {model}, recorded spend {spent})")
    conn.execute(
        "INSERT INTO decisions (question_id, project_id, decision_class,"
        " authority_ref, owner, options, recommendation, default_action,"
        " default_authorized, deadline, affected_tasks, condition,"
        " status, answer, answered_by, answered_at, created_at, reason)"
        " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (qid, task["project_id"], "spend_over_limit", ref, owner,
         json.dumps(["raise-limit", "hold"]), recommendation, None, 0,
         None, json.dumps([task["task_id"]]), None, "open", None, None,
         None, str(now), None))
    nid = notify.send(conn, "owner_question", {
        "question_id": qid, "project_id": task["project_id"],
        "class": "spend_over_limit", "owner": owner,
        "options": ["raise-limit", "hold"],
        "recommendation": recommendation, "default_action": None,
        "affected_tasks": [task["task_id"]], "condition": None,
        "projected_spend_usd": total, "limit_usd": limit,
        "spent_usd": spent, "projected_usd": projected,
        "model": model}, now=now)
    # D-99: the question's single fixed subject is the refused dispatch
    # itself — a spend refusal parks nothing (the task stays eligible
    # so a raised limit can dispatch it next pass), so the recorded
    # bound set is EMPTY and an answer can never alter revision state.
    # The set must never be left UNBOUND (no event), which would make
    # the fail-closed legacy path read this question as holding every
    # revision, nor populated from waiting status, which would let its
    # answer release revisions it never held (M6C-SPEND/F4).
    held = {task["task_id"]: []}
    record_event(conn, "decision.asked", "coordinator",
                 project_id=task["project_id"],
                 payload=json.dumps({"question_id": qid,
                                     "class": "spend_over_limit",
                                     "authority_ref": ref,
                                     "subject": {"kind": "dispatch",
                                                 "id": ref},
                                     "held_revisions": held}), now=now)
    return (nid,)


def _charge_reserved_spend(conn, task, attempt, model, projected, now):
    """Record the authorized projected spend at reservation (D-43/F1):
    a durable 'usd' usage row makes the pending charge visible to the
    next serialized spend gate, so N launches cannot each pass the
    limit unchecked. Conservative fail-closed accounting — an
    abandoned launch keeps its charge; actual-cost reconciliation is
    out of scope. attempt_id stays NULL so record_attempt_usage's
    wallclock record (unique on attempt_id) is unaffected."""
    if not model or projected <= 0:
        return
    conn.execute(
        "INSERT INTO usage_records (record_id, account_id, attempt_id,"
        " project_id, kind, units, recorded_at)"
        " VALUES (?,?,NULL,?,?,?,?)",
        (f"usd-{attempt['attempt_id']}", attempt["account_id"],
         task["project_id"], "usd", projected, float(now or 0)))


def _reserve_gated(conn, policy, task, bucket, now, runner_name, *,
                   local_runner=None):
    """One atomic dispatch claim (AC-5): the per-project role-cap
    check, the spend gate and reserve() itself — the conditional
    eligible-task claim plus the account/worker slot claims — all run
    inside the caller's BEGIN IMMEDIATE transaction. Two concurrent
    dispatch passes therefore serialize on the write lock: neither a
    cap check nor a task claim can pass twice. Returns (attempt, wait
    reason, authorized model, queued notification ids) — the model
    classification the spend gate authorized, for the dispatch.round
    audit record (M5M/F7). A spend refusal is converted into the
    'spend-refused' wait here so the escalation question commits
    atomically inside this transaction instead of rolling back with
    the grant (M6C-F1); its notification ids are delivered by the
    caller after commit."""
    limit = (policy_mod.project_cap(policy, task["project_id"], bucket)
             if policy is not None else None)
    if (limit is not None
            and _live_bucket_count(conn, task["project_id"], bucket)
            >= limit):
        return None, f"cap-{bucket}", None, ()
    selector_override = None
    fallback = None
    tier, spend_limit = _selection_constraints(policy, task)
    if policy is not None:
        routed = _routed_role_config(policy, task["role"])
        fallbacks = routed.get("fallback") or []
        if fallbacks:
            primary_selector = _effective_dispatch_selector(task, policy)
            choice = accounts.select_with_fallback(
                conn, primary_selector, fallbacks,
                project_id=task["project_id"], role=task["role"],
                backend=task["backend"], now=now or 0,
                tier=tier, spend_limit_usd=spend_limit)
            if choice.get("fallback") is not None:
                selector_override = choice["selector"]
                fallback = dict(choice["fallback"])
                fallback["primary"] = json.loads(task["account_selector"])
    spend_task = task
    if selector_override is not None:
        spend_task = {k: task[k] for k in task.keys()}
        spend_task["account_selector"] = json.dumps(selector_override)
    try:
        model, projected = _check_dispatch_spend(conn, policy, spend_task)
    except policy_mod.SpendRefused:
        return (None, "spend-refused", None,
                _escalate_spend_refusal(conn, policy, spend_task, now))
    attempt, reason = reserve(conn, task, now=now,
                              runner_name=runner_name, policy=policy,
                              selector_override=selector_override,
                              local_runner=local_runner)
    if attempt is not None:
        _charge_reserved_spend(conn, task, attempt, model, projected, now)
        if fallback is not None:
            record_event(
                conn, "role.fallback", "coordinator",
                project_id=task["project_id"],
                attempt_id=attempt["attempt_id"],
                payload=json.dumps({
                    "role": task["role"], "primary": fallback["primary"],
                    "chosen": fallback["chosen"],
                    "quota_evidence": fallback["quota_evidence"]}),
                now=now)
        if model is not None:
            # M5M/F15: the authorized classification commits atomically
            # with the reservation — a crash or a later launch failure
            # cannot lose the audit the way a post-loop dispatch.round
            # write could. For a pinned selector/routed model this is
            # packet["model"]; for a model-less dispatch it is the
            # DEFAULT_DISPATCH_MODEL classification, which names the
            # account's backend default the runner will actually use.
            record_event(
                conn, "dispatch.authorized", "coordinator",
                project_id=task["project_id"],
                attempt_id=attempt["attempt_id"],
                payload=json.dumps({
                    "model": model, "projected_usd": projected,
                    "task_id": task["task_id"],
                    "task_revision": task["task_revision"]}),
                now=now)
    return attempt, reason, model, ()


def _static_gate(conn, pid, task, runners, now):
    """The per-task static dispatch gates (same as the pre-M5
    single-project pass): project seconds budget, a runner for the
    task's backend, and staged dependencies. Returns the wait reason
    or None when the task is a dispatch candidate."""
    prow = conn.execute(
        "SELECT policy FROM projects WHERE project_id=?", (pid,)).fetchone()
    budget_cap = (json.loads(prow["policy"])
                  if prow and prow["policy"] else {}).get(
                      "project_seconds_limit")
    if (budget_cap
            and project_usage_seconds(conn, pid, now or 0) >= budget_cap):
        return "project-budget"
    if runners.get(task["backend"]) is None:
        return "no-runner"
    unstaged = [d for d in json.loads(task["dependencies"])
                if not _dep_staged(conn, pid, d)]
    if unstaged:
        return f"dependency-unstaged:{unstaged}"
    return None


class _SnapshotConnection(sqlite3.Connection):
    _sp_data_dir = None


def _snapshot_db(src):
    """Isolated in-memory copy of the coordinator DB for M8A shadow
    simulation (AC-S2). sqlite's backup API copies committed pages, so
    the source connection is only ever READ — no statement runs on it,
    no write, no write lock, no BEGIN IMMEDIATE — and a live dispatch
    pass is never blocked, while every allocator write lands on this
    disposable copy. The copy gets the same treatment as db.connect
    minus the file-only pragmas: row_factory and foreign_keys/busy_
    timeout match production (journal_mode is always 'memory' here).
    The caller closes it; a failed copy leaks no connection. Note the
    copy's database_list has no file, so _data_dir() resolves None —
    task-spec text that live would read from the canonical repo
    digests as '' on the copy; a sot_path checkout still reads the
    real files. Advisory digests only — gating is unaffected."""
    dst = sqlite3.connect(":memory:", isolation_level=None,
                          factory=_SnapshotConnection)
    dst.row_factory = sqlite3.Row
    try:
        src.backup(dst)
        dst._sp_data_dir = _recovery_data_dir(src)
        dst.execute("PRAGMA foreign_keys=ON")
        dst.execute("PRAGMA busy_timeout=5000")
    except Exception:
        dst.close()
        raise
    return dst


def _sim_decision(pid, task, policy, *, round_no, grant=None,
                  wait_reason=None):
    """One advisory dispatch decision (M8A AC-S2): what the real
    allocator DID on the isolated snapshot — enough for the caller's
    evidence layer to record the outcome without re-deriving any
    gate. Carries the task, the selector it was evaluated under,
    the account/model/projected USD the virtual grant authorized, the
    authorized attempt deadline, and the raw inputs the caller maps
    itself (risk -> critic tier, priority)."""
    attempt = grant["attempt"] if grant else None
    return {
        "project_id": pid,
        "round": round_no,
        "task_id": task["task_id"],
        "task_revision": task["task_revision"],
        "role": task["role"],
        "risk": task["risk"],
        "backend": task["backend"],
        "selector": json.loads(task["account_selector"]),
        "outcome": "dispatch" if attempt is not None else "wait",
        "wait_reason": (grant["reason"] if grant is not None
                        else wait_reason),
        "account_id": attempt["account_id"] if attempt else None,
        "attempt_id": attempt["attempt_id"] if attempt else None,
        "model": grant["model"] if grant else None,
        "projected_usd": (grant.get("projected") or 0.0) if grant else 0.0,
        "deadline_at": attempt["deadline_at"] if attempt else None,
        "priority": (policy_mod.project_priority(policy, pid)
                     if policy is not None else 1.0),
    }


def simulate_pass(conn, runners: dict, *, now=None, policy=None,
                  project_ids=None):
    """M8A AC-S2: dispatch_pass_all evaluated side-effect-free — see
    the simulate parameter. Returns {project_id: {"decisions":
    [_sim_decision...]}} in allocator order. No writes, locks or
    statements of any kind reach the source DB, no runner calls, no
    notification delivery, no event rows."""
    return dispatch_pass_all(conn, runners, now=now, policy=policy,
                             project_ids=project_ids, simulate=True)


def dispatch_pass_all(conn, runners: dict, *, now=None, policy=None,
                      project_ids=None, simulate=False):
    """One weighted-fair-share dispatch round across active projects
    (M5 AC-4/AC-5).

    Each grant iteration runs inside one BEGIN IMMEDIATE transaction
    (D-43/F3): the live candidate queues, the contended-pool demand,
    the weighted-fair key ordering, the cap/spend gates and reserve()
    all observe one write-locked snapshot, and the service charge of
    each grant commits with it — a concurrent pass serializes on the
    lock and re-reads the fresh ordering rather than reserving on a
    stale service snapshot. Static gate waits are re-evaluated per
    iteration but reported once per task. Returns {project_id:
    {"launched": [...], "waiting": [...]}} and records a per-project
    dispatch event for every project that produced launches or waits.

    The authorized-model evidence is durable BEFORE launch (M5M/F15):
    _reserve_gated writes a per-attempt 'dispatch.authorized' event
    inside the reservation transaction, so the classification the
    spend gate authorized commits atomically with the attempt and
    survives a crash or launch failure; dispatch.round's
    authorized_models below is only the per-project summary.

    simulate=True (M8A AC-S2) evaluates the SAME round on an isolated
    in-memory snapshot (_snapshot_db): sqlite's backup API reads the
    source once — no statement, write or write lock ever reaches it,
    so a live pass is never blocked — and the whole allocator then
    runs unmodified on the copy: identical candidate selection, static
    gates, contended-pool demand, weighted-fair keys, cap/spend gates
    and the reserve() grant itself, each iteration committing inside
    its own tx() exactly as live. Virtual state is therefore COMMITTED
    snapshot state: attempts, slot claims, fences, fair-share service
    and projected-spend rows are real to every later gate, and the
    copy is closed on return — nothing reaches the durable DB (no
    attempt/slot/service/spend/event/decision rows), no notification
    is delivered and no runner is started: a granted reservation is
    reported as outcome 'dispatch', gates and capacity refusals as
    'wait' with the live reason. Returns {project_id: {"decisions":
    [...]}} instead — one _sim_decision per evaluated candidate in
    allocator order. Advisory only: unlike a live pass a simulation
    does not serialize with a concurrent live pass — it reflects the
    committed snapshot taken at call time. Like the live pass, it must
    be called with no transaction open on conn."""
    snap = None
    if simulate:
        conn = snap = _snapshot_db(conn)
    try:
        if project_ids is None:
            project_ids = [r[0] for r in conn.execute(
                "SELECT project_id FROM projects ORDER BY project_id")]
        reports = ({pid: {"decisions": []} for pid in project_ids}
                   if simulate else
                   {pid: {"launched": [], "waiting": []}
                    for pid in project_ids})
        if policy is None:
            # M6C-SPEND/F1 (D-92): an omitted policy is NOT a
            # spend-gate bypass — it resolves to the packaged default
            # policy, the same default `run start` loads and
            # autopilot.tick applies, so every supported dispatch
            # entry enforces the M5 model classification/caps and the
            # owner-facing project limit.
            policy = policy_mod.load_policy()
        authorized = {}             # pid -> {attempt_id: authorized model}
        seen_wait = set()           # (project_id, task_id) — static gates
        capped = set()              # (project_id, cap bucket)
        blocked = set()             # task_ids already tried this pass
        round_no = 0
        while True:
            grant = {}
            try:
                with tx(conn):
                    _ensure_fair_table(conn)
                    queues = {}
                    for pid in project_ids:
                        queue = []
                        # Only the task's current revision is a dispatch
                        # candidate (D-118/D-131): a superseded revision
                        # can keep 'eligible' status after a
                        # pre-supersession release but is never queued,
                        # reserved or gated on.
                        for task in conn.execute(
                                "SELECT * FROM tasks WHERE project_id=?"
                                " AND status='eligible'"
                                " AND task_revision = (SELECT"
                                " max(task_revision) FROM tasks t2"
                                " WHERE t2.task_id = tasks.task_id)"
                                " ORDER BY task_id",
                                (pid,)).fetchall():
                            if ((pid, _cap_bucket(task["role"])) in capped
                                    or task["task_id"] in blocked):
                                continue
                            reason = _static_gate(conn, pid, task, runners,
                                                  now)
                            if reason is None:
                                queue.append(task)
                            elif (pid, task["task_id"]) not in seen_wait:
                                seen_wait.add((pid, task["task_id"]))
                                if simulate:
                                    reports[pid]["decisions"].append(
                                        _sim_decision(
                                            pid, task, policy,
                                            round_no=round_no,
                                            wait_reason=reason))
                                else:
                                    reports[pid]["waiting"].append(
                                        (task["task_id"], reason))
                        queues[pid] = queue
                    contended = _contended_pools(conn, queues)
                    choice = None
                    for pid in project_ids:
                        for task in queues[pid]:
                            key = _fair_key(conn, policy, pid, task,
                                            contended)
                            if choice is None or key < choice[0]:
                                choice = (key, pid, task)
                    if choice is not None:
                        _, pid, task = choice
                        runner = runners.get(task["backend"])
                        grant = {"pid": pid, "task": task, "runner": runner,
                                 "queues": queues, "attempt": None,
                                 "reason": None, "model": None,
                                 "projected": 0.0, "notify_ids": ()}
                        (attempt, reason, model,
                         grant["notify_ids"]) = _reserve_gated(
                            conn, policy, task, _cap_bucket(task["role"]),
                            now, runner.name,
                            local_runner=(runners.get("local")
                                          if isinstance(runners, dict)
                                          else None))
                        grant["attempt"], grant["reason"] = attempt, reason
                        grant["model"] = model
                        if simulate and model is not None:
                            # the authorized projected_usd for the
                            # decision record — the same resolution
                            # _check_dispatch_spend applied (read-only;
                            # a model is only non-None when the gate
                            # passed, so this never refuses)
                            grant["projected"] = _dispatch_cost(
                                policy, task)[1]
                        if attempt is not None:
                            # M5M/F3: charge the pools the grant ACTUALLY
                            # drew from — the granted account plus the
                            # worker-slot pool for worker tasks — never
                            # every member a named pool demanded
                            _charge_fair_service(
                                conn, pid,
                                _drawn_pools(task, attempt) & contended)
            except policy_mod.SpendRefused:
                grant["attempt"], grant["reason"] = None, "spend-refused"
            except Conflict as e:
                grant["attempt"], grant["reason"] = None, str(e)
            if not grant:
                break
            pid, task = grant["pid"], grant["task"]
            if grant.get("notify_ids") and not simulate:
                # M6C-F1: deliver the escalation questions the refusal
                # queued inside the just-committed grant transaction —
                # scoped to only these identities, like decisions.ask, so
                # an in-tick refusal notifies now while no external IO
                # ever runs under the write lock.
                notify.retry(conn, now=now, project_id=pid,
                             notification_ids=set(grant["notify_ids"]))
            if grant["attempt"] is None:
                blocked.add(task["task_id"])
                if simulate:
                    reports[pid]["decisions"].append(
                        _sim_decision(pid, task, policy, round_no=round_no,
                                      grant=grant))
                else:
                    reports[pid]["waiting"].append(
                        (task["task_id"], grant["reason"]))
                bucket = _cap_bucket(task["role"])
                if grant["reason"] == f"cap-{bucket}":
                    # cap observed inside the reservation transaction:
                    # park every remaining task in this bucket for the
                    # rest of the pass — the cap can never be overrun
                    capped.add((pid, bucket))
                    for t in grant["queues"][pid]:
                        if (t["task_id"] != task["task_id"]
                                and _cap_bucket(t["role"]) == bucket):
                            blocked.add(t["task_id"])
                            if simulate:
                                reports[pid]["decisions"].append(
                                    _sim_decision(
                                        pid, t, policy, round_no=round_no,
                                        wait_reason=grant["reason"]))
                            else:
                                reports[pid]["waiting"].append(
                                    (t["task_id"], grant["reason"]))
                round_no += 1
                continue
            # At most one reservation/launch attempt per task per pass
            # (D-46): a failed launch recycles the task to 'eligible',
            # and re-selecting it here would spin this tick into a
            # retry loop.
            blocked.add(task["task_id"])
            if simulate:
                reports[pid]["decisions"].append(
                    _sim_decision(pid, task, policy, round_no=round_no,
                                  grant=grant))
                round_no += 1
                continue
            if launch(conn, grant["runner"], grant["attempt"], now=now):
                att_id = grant["attempt"]["attempt_id"]
                reports[pid]["launched"].append(att_id)
                # M5M/F7 audit: the model classification the spend gate
                # authorized is recorded per launch — for a pinned
                # selector/routed model it equals packet["model"]; for a
                # model-less dispatch it is DEFAULT_DISPATCH_MODEL, the
                # account default the runner will actually use
                if grant["model"] is not None:
                    authorized.setdefault(pid, {})[att_id] = grant["model"]
            else:
                reports[pid]["waiting"].append(
                    (task["task_id"], "launch-failed"))
            round_no += 1

        if not simulate:
            for pid in project_ids:
                rep = reports[pid]
                if rep["launched"] or rep["waiting"]:
                    record_event(
                        conn, "dispatch.round", "coordinator",
                        project_id=pid,
                        payload=json.dumps({
                            "launched": rep["launched"],
                            "waiting": rep["waiting"],
                            "authorized_models": authorized.get(pid, {}),
                            "priority": (
                                policy_mod.project_priority(policy, pid)
                                if policy is not None else 1.0)}),
                        now=now)
    finally:
        if snap is not None:
            # discard every virtual grant, charge, task-claim and event
            # with the copy — the live DB is byte-identical to before
            snap.close()
    return reports


_local_release_tls = threading.local()


@contextlib.contextmanager
def _verified_local_release(conn, attempt_id, *, runner=None,
                            allow_unproven=False):
    """Authorize a single release_slots(conn, attempt_id) call after the
    caller verified local termination (or legacy resolution) in the same
    transaction, preserving release_slots' 2-arg signature."""
    stack = getattr(_local_release_tls, "entries", None)
    if stack is None:
        stack = []
        _local_release_tls.entries = stack
    stack.append((id(conn), attempt_id, runner, allow_unproven))
    try:
        yield
    finally:
        stack.pop()


def _local_release_context(conn, attempt_id):
    stack = getattr(_local_release_tls, "entries", ())
    for conn_id, aid, runner, allow_unproven in reversed(stack):
        if conn_id == id(conn) and aid == attempt_id:
            return True, runner, allow_unproven
    return False, None, False


def _has_submission(conn, attempt_id) -> bool:
    return conn.execute(
        "SELECT 1 FROM submissions WHERE attempt_id=? LIMIT 1",
        (attempt_id,)).fetchone() is not None


def _is_post_submission(conn, att) -> bool:
    return (att["state"] == "submitted"
            or (att["state"] in ("completed", "failed", "quarantined")
                and _has_submission(conn, att["attempt_id"])))


def _slots_held(conn, attempt_id) -> bool:
    acct, worker = _held_slot_pair(conn, attempt_id)
    return acct or worker


def _submission_fence(conn, attempt_id):
    row = conn.execute(
        "SELECT fence FROM submissions WHERE attempt_id=?"
        " ORDER BY created_at DESC LIMIT 1",
        (attempt_id,)).fetchone()
    return row["fence"] if row is not None else None


def _post_submit_fence(conn, att):
    """Recover the submission fence when a dead reconcile left an
    orphaned bump on attempts.fence, even if tasks.active_fence advanced."""
    sub_fence = _submission_fence(conn, att["attempt_id"])
    if sub_fence is not None and att["fence"] != sub_fence:
        own = conn.execute(
            "SELECT attempt_id FROM fences WHERE fence=?",
            (att["fence"],)).fetchone()
        if own is not None and own["attempt_id"] == att["attempt_id"]:
            return sub_fence
    return att["fence"]


def _post_submit_attempt_state(conn, att) -> str:
    if att["state"] in ("submitted", "completed", "failed"):
        return att["state"]
    rows = conn.execute(
        "SELECT payload FROM events WHERE attempt_id=?"
        " AND kind IN (?, ?) ORDER BY event_id DESC",
        (att["attempt_id"], "attempt.quarantined",
         _LEGACY_QUARANTINED_EVENT)).fetchall()
    for row in rows:
        try:
            payload = json.loads(row["payload"])
        except (TypeError, ValueError):
            continue
        if isinstance(payload, dict):
            prior = payload.get("prior_state")
            if prior in ("submitted", "completed", "failed"):
                return prior
    if conn.execute(
            "SELECT 1 FROM events WHERE attempt_id=?"
            " AND kind='submission.rejected' LIMIT 1",
            (att["attempt_id"],)).fetchone() is not None:
        return "failed"
    return "submitted"


def _resolve_local_runner(conn, runner=None, *, handle=None):
    if runner is not None:
        return runner, None
    data_dir = _recovery_data_dir(conn)
    if not data_dir:
        return None, "local stop: runner state directory unavailable"
    try:
        return LocalRunner(os.path.join(data_dir, "local-runner.json")), None
    except Exception as e:
        return None, str(e)


def _local_runner_state_exists(conn) -> bool:
    data_dir = _recovery_data_dir(conn)
    if not data_dir:
        return False
    return os.path.exists(os.path.join(data_dir, "local-runner.json"))


def _has_launched_intent(conn, attempt_id) -> bool:
    return conn.execute(
        "SELECT 1 FROM dispatch_intents"
        " WHERE attempt_id=? AND status='launched' LIMIT 1",
        (attempt_id,)).fetchone() is not None


def _local_attempt_termination_proven(conn, att, *, runner=None,
                                      handle=None,
                                      pre_inspected=False):
    """Fail-closed D-228 proof that a local attempt's scope/worker is dead.

    Returns (True, None) only when the attempt has a handle, no start is
    in flight or unsettled, runner inspection reports a terminal status
    (never 'running', 'gone', or 'unknown'), and for LocalRunner durable
    evidence binds a scope whose cgroup/systemd state is 'empty' or 'gone'.
    Pre-cgroup legacy rows without scope identity never satisfy this check."""
    attempt_id = att["attempt_id"]
    if handle is None:
        handle = att["external_handle"]
    if handle is None:
        return False, "local attempt has no external handle"
    if start_in_flight(attempt_id):
        return False, "local launch still in flight"
    intent_before = _launch_intent_sample(conn, attempt_id)
    if not _launch_intent_releasable(intent_before):
        return False, "local launch intent unsettled"
    activity_before = _start_activity(attempt_id)
    if activity_before[1]:
        return False, "local launch still in flight"
    local_runner, err = _resolve_local_runner(
        conn, runner=runner, handle=handle)
    if local_runner is None:
        return False, err or "local runner unavailable"
    if not pre_inspected:
        inspect = getattr(local_runner, "inspect", None)
        if inspect is None:
            return False, "local runner inspection unavailable"
        try:
            info = inspect(handle)
        except Exception as e:
            return False, f"local inspect failed: {e}"
        status = info.get("status") if isinstance(info, dict) else None
        if status not in _TERMINAL_STATUSES:
            return False, f"local worker status is {status!r}"
    if isinstance(local_runner, LocalRunner):
        handle_records, evidence_records, errors = \
            _legacy_runner_evidence(local_runner, att)
        if errors:
            return False, f"local runner evidence error: {errors[0]}"
        if (any(item["source"] == "start-intent"
                for item in evidence_records)
                or _runner_launch_intent_sample(local_runner, attempt_id)
                is not None):
            return False, "local runner start-intent residue present"
        scope_item, scope_errors = _select_scope_evidence(
            handle_records, evidence_records, attempt_id)
        if scope_errors:
            return False, f"local scope identity error: {scope_errors[0]}"
        if scope_item is None:
            return False, "local scope identity missing"
        scope = _scope_observation(scope_item, attempt_id)
        if (scope["live"] or scope["ambiguous"]
                or not scope["death_proven"]):
            reason = (scope["live"][0] if scope["live"]
                      else scope["ambiguous"][0] if scope["ambiguous"]
                      else f"scope observation {scope['observation']!r}")
            return False, reason
    elif hasattr(local_runner, "_load"):
        try:
            data = local_runner._load()
        except Exception as e:
            return False, f"local runner state unreadable: {e}"
        if (not isinstance(data, dict)
                or not isinstance(data.get("handles"), dict)):
            return False, "local runner state malformed"
        rec = data["handles"].get(handle)
        if rec is None:
            return False, "local runner handle missing"
        if not isinstance(rec, dict):
            return False, "local runner handle malformed"
        if rec.get("attempt_id") not in (None, attempt_id):
            return False, "local runner handle attempt mismatch"
        if (getattr(local_runner, "state_path", None)
                and _runner_launch_intent_sample(local_runner, attempt_id)
                is not None):
            return False, "local runner start-intent residue present"
        if _scope_material_present(rec):
            if not _scope_identity_present(rec, attempt_id):
                return False, "unbound or malformed scope identity"
            scope = _scope_observation(
                {"source": f"handle:{handle}", "record": rec}, attempt_id)
            if (scope["live"] or scope["ambiguous"]
                    or not scope["death_proven"]):
                reason = (scope["live"][0] if scope["live"]
                          else scope["ambiguous"][0] if scope["ambiguous"]
                          else f"scope observation {scope['observation']!r}")
                return False, reason
        elif any(rec.get(k) is not None for k in (
                "exit_proof_path", "exit_proof_nonce_sha256",
                "tree_exit_proof")):
            return False, "local scope identity missing"
    intent_after = _launch_intent_sample(conn, attempt_id)
    activity_after = _start_activity(attempt_id)
    if (intent_after != intent_before
            or not _launch_intent_releasable(intent_after)):
        return False, "local launch intent changed during verification"
    if activity_after != activity_before or activity_after[1]:
        return False, "local launch activity changed during verification"
    if start_in_flight(attempt_id):
        return False, "local launch in flight"
    return True, None


def _cancel_and_prove_local_with_inspect(conn, att, *, runner=None):
    """Cancel a local worker and prove D-228 termination before release,
    returning (runner, error, inspect_info)."""
    handle = att["external_handle"]
    if handle is None:
        return None, "local stop: attempt has no external handle", None
    stop_runner, err = _resolve_local_runner(
        conn, runner=runner, handle=handle)
    if err is not None or stop_runner is None:
        return None, err or "local stop: runner cancellation unavailable", None
    cancel = getattr(stop_runner, "cancel", None)
    if cancel is None:
        return stop_runner, "local stop: runner cancellation unavailable", None
    try:
        cancel(handle)
    except Exception as e:
        return stop_runner, str(e), None
    terminated, inspect_info = _wait_for_termination_info(stop_runner, handle)
    if not terminated:
        return stop_runner, "local stop: worker termination unverified", None
    proven, reason = _local_attempt_termination_proven(
        conn, att, runner=stop_runner, pre_inspected=True)
    if not proven:
        return stop_runner, f"local stop: {reason}", None
    return stop_runner, None, inspect_info


def _cancel_and_prove_local(conn, att, *, runner=None):
    """Cancel a local worker and prove D-228 termination before release."""
    stop_runner, err, _info = _cancel_and_prove_local_with_inspect(
        conn, att, runner=runner)
    return stop_runner, err


def _quarantine_local_stop(conn, att, *, error, now, post_submit=False):
    prior_state = (_post_submit_attempt_state(conn, att)
                   if post_submit else att["state"])
    conn.execute(
        "UPDATE attempts SET state='quarantined', updated_at=?"
        " WHERE attempt_id=?", (str(now), att["attempt_id"]))
    _ensure_quarantined_slots(conn, att, now=now)
    payload = {"reason": "local-cancel-failed", "error": str(error)}
    if post_submit:
        payload["prior_state"] = prior_state
    record_event(conn, "attempt.quarantined", "coordinator",
                 project_id=att["project_id"],
                 attempt_id=att["attempt_id"],
                 payload=json.dumps(payload), now=now)


def submit_candidate(conn, *, attempt_id, candidate_sha, idempotency_key,
                     report_digest="", report=None, now=None, runner=None,
                     diagnostics=None):
    """Validate live submission authority (fence + state), then commit a
    submission receipt. Identical retries return the original receipt.
    For local attempts (D-228), slots are released only if scope/worker
    termination is already proven; otherwise slots remain held until
    stop_attempt or reconcile proves termination."""
    with tx(conn):
        att = _attempt(conn, attempt_id)
        report_json = (json.dumps(report, sort_keys=True, separators=(",", ":"))
                       if report is not None else None)
        existing = conn.execute(
            "SELECT * FROM submissions WHERE idempotency_key=?",
            (idempotency_key,)).fetchone()
        if existing is not None:
            if (existing["attempt_id"] == att["attempt_id"]
                    and existing["candidate_sha"] == candidate_sha
                    and existing["report_digest"] == report_digest
                    and existing["report_json"] == report_json):
                return existing["submission_id"]
            raise Conflict(
                f"idempotency key {idempotency_key} reused with new contents")
        task = conn.execute(
            "SELECT * FROM tasks WHERE task_id=? AND task_revision=?",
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
        required_threats = threats.required_threat_ids(task)
        if required_threats:
            threats.validate_threat_map(
                report.get("threat_map") if isinstance(report, dict) else None,
                required_threats)
        # INTEG-F9: inside the D-12 sandbox the candidate was pushed to
        # the attempt's inbox only; mirror it into canonical before
        # recording the submission so verification always finds the
        # candidate there. Fails closed when a canonical repo exists.
        _mirror_attempt_inbox(conn, att, require_sha=candidate_sha)
        submission_id = f"sub-{attempt_id}"
        conn.execute(
            "INSERT INTO submissions (submission_id, idempotency_key,"
            " attempt_id, candidate_sha, report_digest, report_json, fence,"
            " created_at) VALUES (?,?,?,?,?,?,?,?)",
            (submission_id, idempotency_key, attempt_id, candidate_sha,
             report_digest, report_json, att["fence"], str(now)))
        # D-58: release BEFORE marking 'submitted' — the
        # unresolved-AO-spawn guard inside release_slots keys on the
        # pre-submit state; releasing after the state update would
        # hide a claimed NULL-handle attempt behind a terminal state.
        diag_runner = runner
        if att["backend"] == "local" and runner is not None:
            resolved, _err = _resolve_local_runner(
                conn, runner=runner, handle=att["external_handle"])
            if resolved is not None:
                diag_runner = resolved
        end_diagnostics = _attempt_end_diagnostics(
            att, diag_runner, diagnostics,
            unavailable_reason=(
                "runner adapter was not supplied to submission"
                if diag_runner is None else
                "runner did not provide terminal diagnostics"),
            running_reason=None)
        record_attempt_end(conn, attempt_id, now=now,
                           diagnostics=end_diagnostics)
        slots_released = False
        if att["backend"] != "local":
            release_slots(conn, attempt_id)
            slots_released = True
        else:
            proven, _reason = _local_attempt_termination_proven(
                conn, att, runner=diag_runner)
            if proven:
                with _verified_local_release(
                        conn, attempt_id, runner=diag_runner):
                    release_slots(conn, attempt_id)
                slots_released = True
        conn.execute(
            "UPDATE attempts SET state='submitted', updated_at=?"
            " WHERE attempt_id=?", (str(now), attempt_id))
        accounts.record_attempt_usage(conn, att, now)
        record_event(conn, "attempt.submitted", "coordinator",
                     project_id=att["project_id"], attempt_id=attempt_id,
                     payload=json.dumps({
                         "candidate_sha": candidate_sha,
                         "slots_released": slots_released}),
                     now=now)
        return submission_id


def spawn_in_flight(att) -> bool:
    """F1: a 'running' attempt whose external handle was never recorded
    is a launch still in flight — the AO spawn window between the slot
    claim and the session-id CAS. This is the same ambiguity reconcile
    keys on (state='running' AND external_handle IS NULL): the spawned
    session may yet be created, so stop/handoff must quarantine and
    hold both slots rather than release capacity a real child may be
    using."""
    return (att["state"] == "running"
            and att["external_handle"] is None)


def stop_attempt(conn, attempt_id, *, now=None, final_state="stopped",
                 runner=None, diagnostics=None):
    with tx(conn):
        att = _attempt(conn, attempt_id)
        post_submit = _is_post_submission(conn, att)
        if att["backend"] != "local":
            if att["state"] in ("stopped", "failed", "abandoned",
                                "submitted", "completed"):
                return  # already terminal: never clobber state or re-release
        elif post_submit:
            if (att["state"] in ("submitted", "completed", "failed")
                    and not _slots_held(conn, attempt_id)):
                proven, _ = _local_attempt_termination_proven(
                    conn, att, runner=runner)
                if proven:
                    return  # idempotent: already released & proven dead
            stop_runner, cancel_error = _cancel_and_prove_local(
                conn, att, runner=runner)
            if cancel_error is None:
                restored_state = _post_submit_attempt_state(conn, att)
                restored_fence = _post_submit_fence(conn, att)
                with _verified_local_release(
                        conn, attempt_id, runner=stop_runner):
                    release_slots(conn, attempt_id)
                conn.execute(
                    "UPDATE attempts SET state=?, fence=?, updated_at=?"
                    " WHERE attempt_id=?",
                    (restored_state, restored_fence, str(now), attempt_id))
                if att["account_id"]:
                    accounts.record_attempt_usage(conn, att, now)
                if (att["state"] == "quarantined"
                        and _legacy_event_exists(
                            conn, attempt_id, _LEGACY_QUARANTINED_EVENT)):
                    record_event(
                        conn, _LEGACY_RESOLVED_EVENT, "coordinator",
                        project_id=att["project_id"],
                        attempt_id=attempt_id,
                        payload=json.dumps({
                            "classification": "modern",
                            "deficit_cleared": False}),
                        now=now)
                record_event(
                    conn, "attempt.stopped", "coordinator",
                    project_id=att["project_id"], attempt_id=attempt_id,
                    payload=json.dumps({
                        "post_submit": True,
                        "state": restored_state,
                        "scope_proven": True}),
                    now=now)
            else:
                _quarantine_local_stop(
                    conn, att, error=cancel_error, now=now,
                    post_submit=True)
            return
        elif att["state"] in ("stopped", "failed", "abandoned",
                              "submitted", "completed"):
            return  # already terminal: never clobber state or re-release
        if (_fence_current(conn, att)
                or (att["backend"] == "ao"
                    and _orphaned_mark_prior(conn, att) is not None)):
            # revoke submission authority only while this attempt still
            # holds the fence — directly, or for an AO attempt through
            # an orphaned reconcile mark (D-173/F3: reconcile unwraps
            # an AO orphan to the live fence, so a stop that skipped
            # the revocation here would let `ao resolve` resurrect a
            # stopped attempt; non-AO orphans keep their mark — the
            # stale reading IS the D-146 fail-closed handling) — after
            # a handoff the fence belongs to the successor and a late
            # stop must not fence it out (F1)
            _bump_task_fence(
                conn, att["task_id"], att["task_revision"], now)
        if (att["state"] in ("reserved", "quarantined")
                or spawn_in_flight(att)):
            # INTEG-F7/F1: a launch may be in flight or the child fate
            # unknown — revoke authority now but keep state and slots
            # quarantined until reconcile/_resolve_orphan has runner
            # evidence (§7.1). Repeated stops must not re-release.
            conn.execute(
                "UPDATE attempts SET state='quarantined', updated_at=?"
                " WHERE attempt_id=?", (str(now), attempt_id))
            _ensure_quarantined_slots(conn, att, now=now)
            record_event(conn, "attempt.quarantined", "coordinator",
                         project_id=att["project_id"],
                         attempt_id=attempt_id,
                         payload=json.dumps(
                             {"reason": f"stop-{att['state']}"}),
                         now=now)
        else:
            cancel_error = None
            stop_runner = runner
            pre_inspect = None
            if att["backend"] == "local":
                stop_runner, cancel_error, pre_inspect = \
                    _cancel_and_prove_local_with_inspect(
                        conn, att, runner=runner)
            if cancel_error is None:
                with _verified_local_release(
                        conn, attempt_id, runner=stop_runner):
                    _release_and_finish(
                        conn, attempt_id, final_state, now,
                        runner=stop_runner, diagnostics=diagnostics,
                        pre_inspect=pre_inspect)
                # recycle only on the release path, and only when no other
                # live attempt claims the task (F8): a quarantined attempt
                # keeps the task reserved until reconcile resolves it
                _recycle_task_if_unclaimed(
                    conn, att["task_id"], att["task_revision"], attempt_id)
            else:
                _quarantine_local_stop(
                    conn, att, error=cancel_error, now=now,
                    post_submit=False)


def reconcile(conn, runners: dict, *, now=None, project_id=None):
    """After a restart: resolve reserved/running/quarantined attempts
    whose launch or heartbeat evidence is ambiguous. Each row is
    re-read inside its own transaction so a concurrent
    reserve/stop/handoff cannot be undone by a stale snapshot, and a
    stopped attempt with a still-pending dispatch intent is resolved
    under ambiguity (INTEG-F3). With project_id only that project's
    attempts are resolved (M5 multi-project ticks). A reattach keeps
    the authorized deadline bound — never silently re-issued (D-46/F8);
    the overdue check with its bounded extension cap runs inside this
    call, after the per-row loop and before returning (M5M/F12), so a
    reattached already-overdue attempt is extended once or closed
    right here rather than on a later autopilot tick. The report's
    "defaults_applied" lists the applied deadline-default decision
    ids. Returns a small report."""
    report = {"reattached": [], "released": [], "quarantined": [],
              "mirror_errors": [], "defaults_applied": [],
              "backfilled": []}
    legacy = _recover_legacy_local_attempts(
        conn, runners, now=now, project_id=project_id)
    legacy_modern_released = legacy.pop("legacy_modern_released", [])
    report.update(legacy)
    report["released"].extend(legacy_modern_released)
    report["quarantined"].extend(legacy["legacy_quarantined"])
    legacy_first_pass = set(legacy["legacy_quarantined"])
    q = ("SELECT attempt_id, runner, backend FROM attempts WHERE (state IN"
         " ('reserved','quarantined')"
         " OR (state='running' AND external_handle IS NULL)"
         " OR (state='stopped' AND external_handle IS NULL AND attempt_id"
         "     IN (SELECT attempt_id FROM dispatch_intents WHERE"
         "         status='pending')))")
    args = ()
    if project_id:
        q += " AND project_id=?"
        args = (project_id,)
    rows = conn.execute(q, args).fetchall()
    for row in rows:
        if row["attempt_id"] in legacy_first_pass:
            continue
        pre = conn.execute(
            "SELECT backend, state FROM attempts WHERE attempt_id=?",
            (row["attempt_id"],)).fetchone()
        if (pre is not None and pre["backend"] == "local"
                and pre["state"] == "quarantined"
                and _legacy_event_exists(
                    conn, row["attempt_id"], _LEGACY_QUARANTINED_EVENT)):
            if (_has_submission(conn, row["attempt_id"])
                    and not _has_attempt_capacity_deficit(
                        conn, row["attempt_id"])):
                local_runner = _local_runner_for_recovery(conn, runners)
                with tx(conn):
                    cur_att = conn.execute(
                        "SELECT * FROM attempts WHERE attempt_id=?",
                        (row["attempt_id"],)).fetchone()
                    if (cur_att is not None
                            and cur_att["state"] == "quarantined"):
                        scan = _classify_for_resolution(
                            conn, local_runner, cur_att)
                        if scan["classification"] == "modern":
                            restored_state = _post_submit_attempt_state(
                                conn, cur_att)
                            restored_fence = _post_submit_fence(
                                conn, cur_att)
                            with _verified_local_release(
                                    conn, cur_att["attempt_id"],
                                    runner=local_runner):
                                release_slots(conn, cur_att["attempt_id"])
                            conn.execute(
                                "UPDATE attempts SET state=?, fence=?,"
                                " updated_at=? WHERE attempt_id=?",
                                (restored_state, restored_fence, str(now),
                                 cur_att["attempt_id"]))
                            if cur_att["account_id"]:
                                accounts.record_attempt_usage(
                                    conn, cur_att, now)
                            record_event(
                                conn, _LEGACY_RESOLVED_EVENT, "coordinator",
                                project_id=cur_att["project_id"],
                                attempt_id=cur_att["attempt_id"],
                                payload=json.dumps({
                                    "classification": "modern",
                                    "deficit_cleared": False}),
                                now=now)
                            record_event(
                                conn, "attempt.reconciled", "coordinator",
                                project_id=cur_att["project_id"],
                                attempt_id=cur_att["attempt_id"],
                                payload=json.dumps({"probe": "modern-scope"}),
                                now=now)
                            report["released"].append(cur_att["attempt_id"])
                        else:
                            if _required_slot_missing(conn, cur_att):
                                _ensure_quarantined_slots(
                                    conn, cur_att, now=now)
                            report["quarantined"].append(cur_att["attempt_id"])
                continue
            # A pre-cgroup row has no restart-time evidence that can
            # prove whole-tree death. Once legacy recovery quarantines
            # it, the ordinary probe/cancel path must not release the
            # hold on the strength of scan-based proof artifacts — only
            # ensure any freed slot is re-bound or deficit recorded.
            with tx(conn):
                cur_att = conn.execute(
                    "SELECT * FROM attempts WHERE attempt_id=?",
                    (row["attempt_id"],)).fetchone()
                if (cur_att is not None and cur_att["state"] == "quarantined"
                        and _required_slot_missing(conn, cur_att)):
                    _ensure_quarantined_slots(conn, cur_att, now=now)
            continue
        runner = (
            (runners.get(row["runner"]) if row["runner"] else None)
            or runners.get(row["backend"])
            or (runners.get("fake")
                if (row["backend"] != "local"
                    or (not row["runner"]
                        and not _local_runner_state_exists(conn)))
                else None)
        )
        handle_for = getattr(runner, "handle_for", None)
        # D-146 fence-before-probe: FIRST mark the row reconciling by
        # bumping the attempt's own fence inside one tx — BEFORE the
        # probe is even sampled. A racing start then cannot pass its
        # pre-spawn authority re-check (fence no longer current) nor its
        # post-spawn claim: either it sees the bump and aborts, or its
        # launch intent was already durable and the 'never'
        # corroboration below reads it as 'unknown'. The bump also
        # survives a coordinator crash mid-reconcile: the next pass
        # reads the orphaned fence as stale and never reattaches it.
        # `prior` is the pre-bump fence — the bump is OUR mark, not
        # evidence of supersession, so staleness is judged against it.
        marked = False
        prior = bumped = None
        with tx(conn):
            att0 = _attempt(conn, row["attempt_id"])
            if (att0["state"] in ("reserved", "quarantined")
                    or (att0["state"] in ("running", "stopped")
                        and att0["external_handle"] is None)):
                prior = att0["fence"]
                if _has_submission(conn, att0["attempt_id"]):
                    prior = _post_submit_fence(conn, att0)
                elif att0["backend"] == "ao":
                    # D-173/F3: att0.fence may itself be an orphaned
                    # mark a dead earlier pass left — for an AO attempt
                    # that residue is fatal: `ao resolve` authenticates
                    # against the attempt's own live fence. Unwrap to
                    # the task's live fence so this pass restores or
                    # resolves cleanly. Non-AO unsubmitted marks keep
                    # their stale reading (D-146).
                    unwrapped = _orphaned_mark_prior(conn, att0)
                    if unwrapped is not None:
                        prior = unwrapped
                cur = conn.execute(
                    "INSERT INTO fences (attempt_id, created_at)"
                    " VALUES (?, ?)", (row["attempt_id"], str(now)))
                bumped = cur.lastrowid
                conn.execute(
                    "UPDATE attempts SET fence=? WHERE attempt_id=?",
                    (bumped, row["attempt_id"]))
                marked = True
        if not marked:
            continue                          # resolved concurrently
        probe, before, after, intent_before, intent_after = \
            _probe_start_evidence(conn, runner, row["attempt_id"])
        with tx(conn):
            att = _attempt(conn, row["attempt_id"])
            if (att["state"] != att0["state"]
                    or att["fence"] != bumped):
                # D-181: an operator or a second pass committed between
                # this pass's mark and its decision — the row is no
                # longer what the pass marked, so it decides nothing:
                # no writes (the release paths update by attempt_id
                # alone), no attempt.reconciled event, and the pre-mark
                # fence is restored only while our own mark still sits
                # on the row (a foreign bump is left alone).
                conn.execute(
                    "UPDATE attempts SET fence=? WHERE attempt_id=?"
                    " AND fence=?",
                    (prior, att["attempt_id"], bumped))
                continue
            # INTEG-F9: pull any refs a sandboxed worker pushed into its
            # inbox while canonical was unreachable for it
            try:
                _mirror_attempt_inbox(conn, att)
            except RuntimeError as e:
                report["mirror_errors"].append(
                    {"attempt_id": att["attempt_id"], "error": str(e)})
            task = conn.execute(
                "SELECT active_fence, status FROM tasks WHERE task_id=?"
                " AND task_revision=?",
                (att["task_id"], att["task_revision"])).fetchone()
            stale = (task is None or task["active_fence"] != prior
                     or att["state"] in ("quarantined", "stopped"))
            resolvable = (att["state"] in ("reserved", "quarantined")
                          or (att["state"] in ("running", "stopped")
                              and att["external_handle"] is None))
            if not resolvable:
                # resolved concurrently — drop our mark if it is still
                # the value we wrote (a concurrent actor's own bump is
                # left alone)
                conn.execute(
                    "UPDATE attempts SET fence=? WHERE attempt_id=?"
                    " AND fence=?", (prior, att["attempt_id"], bumped))
                continue
            # AC-S3/F2 + D-146/D-156: corroborate 'never' at decision
            # time — a durable handle means the spawn landed
            # ('launched'), a surviving or mid-sample-changed
            # scheduler-side launch intent or any start activity
            # inside the sample/decision window means the spawn may
            # still land ('unknown').
            probe = _corroborate_never(
                conn, runner, att["attempt_id"], probe, before, after,
                intent_before, intent_after)
            if probe == "never" and (
                    att["external_handle"] is not None
                    or _has_submission(conn, att["attempt_id"])
                    or (att["backend"] == "local"
                        and _has_launched_intent(conn, att["attempt_id"]))):
                # An attempt that already bound an external handle,
                # committed a submission, or recorded a launched intent
                # cannot prove non-spawn from an absent/empty runner
                # state (fail closed).
                probe = "unknown"
            if _ao_release_blocked(conn, att):
                # D-58: reconcile must never release an AO attempt whose
                # spawn outcome is unresolved (lock held, or
                # quarantined-NULL) — force the ambiguous-probe branch:
                # quarantine, slots held, waiting on `ao resolve`.
                probe = "unknown"
            # D-180/F1: a CAS that matches zero rows decided nothing —
            # the concurrent actor's resolution owns the row, so no
            # attempt.reconciled event is recorded for this pass.
            rejected = False
            post_submit = _is_post_submission(conn, att)
            if probe == "never":
                # evidence the launch never happened: safe to release
                conn.execute(
                    "UPDATE dispatch_intents SET status='abandoned'"
                    " WHERE attempt_id=? AND status='pending'",
                    (att["attempt_id"],))
                with _verified_local_release(
                        conn, att["attempt_id"], runner=runner,
                        allow_unproven=True):
                    _release_and_finish(
                        conn, att["attempt_id"],
                        "abandoned" if att["state"] == "reserved"
                        else "stopped", now, runner=runner)
                _recycle_task_if_unclaimed(
                    conn, att["task_id"], att["task_revision"],
                    att["attempt_id"])
                report["released"].append(att["attempt_id"])
            elif probe == "launched" and stale:
                # fenced/stopped while ambiguous (handoff/revoke raced
                # the launch): never reattach — verify the child dead
                # before the reservation is reusable. cancel()
                # returning only sent the request (AC-S3/F11: a bare
                # SIGTERM proves nothing), so release requires
                # inspect() to report a terminal status.
                handle = handle_for(att["attempt_id"]) if handle_for else None
                if handle is not None:
                    try:
                        runner.cancel(handle)
                    except Exception:
                        pass          # cancel returning is not proof
                term_ok = (handle is not None
                           and _termination_verified(runner, handle))
                if term_ok and att["backend"] == "local":
                    term_ok, _ = _local_attempt_termination_proven(
                        conn, att, runner=runner, handle=handle,
                        pre_inspected=True)
                if term_ok:
                    conn.execute(
                        "UPDATE dispatch_intents SET status='abandoned'"
                        " WHERE attempt_id=? AND status='pending'",
                        (att["attempt_id"],))
                    if post_submit:
                        restored_state = _post_submit_attempt_state(conn, att)
                        with _verified_local_release(
                                conn, att["attempt_id"], runner=runner):
                            release_slots(conn, att["attempt_id"])
                        conn.execute(
                            "UPDATE attempts SET state=?, fence=?,"
                            " updated_at=? WHERE attempt_id=?",
                            (restored_state, prior, str(now),
                             att["attempt_id"]))
                        if att["account_id"]:
                            accounts.record_attempt_usage(conn, att, now)
                    else:
                        with _verified_local_release(
                                conn, att["attempt_id"], runner=runner):
                            _release_and_finish(
                                conn, att["attempt_id"], "stopped", now,
                                runner=runner)
                        _recycle_task_if_unclaimed(
                            conn, att["task_id"], att["task_revision"],
                            att["attempt_id"])
                    report["released"].append(att["attempt_id"])
                else:
                    # D-180/F2: the same state+fence CAS the ambiguous
                    # branch uses — quarantine lands only while the row
                    # is still what the pass marked. On mismatch drop
                    # only our own mark: the concurrent resolution
                    # stands — no slot re-hold, no quarantine report.
                    cur = conn.execute(
                        "UPDATE attempts SET state='quarantined',"
                        " updated_at=? WHERE attempt_id=? AND state=?"
                        " AND fence=?",
                        (str(now), att["attempt_id"], att0["state"],
                         bumped))
                    if cur.rowcount == 0:
                        conn.execute(
                            "UPDATE attempts SET fence=? WHERE attempt_id=?"
                            " AND fence=?",
                            (prior, att["attempt_id"], bumped))
                        rejected = True
                    else:
                        if post_submit:
                            conn.execute(
                                "UPDATE attempts SET fence=?"
                                " WHERE attempt_id=? AND fence=?",
                                (prior, att["attempt_id"], bumped))
                        _ensure_quarantined_slots(
                            conn, _attempt(conn, att["attempt_id"]), now=now)
                        if att["attempt_id"] not in report["quarantined"]:
                            report["quarantined"].append(
                                att["attempt_id"])
            elif probe == "launched":
                handle = handle_for(att["attempt_id"]) if handle_for else None
                # Reattach is the coordinator's launch acknowledgment.
                # The authorized deadline stays bound — it is never
                # silently re-issued (D-46/F8): an attempt whose
                # deadline lapsed during the outage is reattached with
                # its original deadline_at, and the overdue check with
                # its bounded extension cap runs in the same tick's
                # deadline-defaults step before the attempt is used.
                # D-146: the pre-bump fence is restored with the state —
                # submission authority returns exactly as it was, and
                # only while our mark is still the fence on record.
                cur = conn.execute(
                    "UPDATE attempts SET state='running', external_handle=?,"
                    " heartbeat_at=?, updated_at=?, fence=?"
                    " WHERE attempt_id=? AND state=? AND fence=?",
                    (handle, now, str(now), prior, att["attempt_id"],
                     att0["state"], bumped))
                if cur.rowcount == 0:
                    # D-178/F5: an operator acted between the committed
                    # mark and this write — the row is no longer what
                    # the pass saw at its mark. Drop only our own mark
                    # (a concurrent actor's bump is left alone); never
                    # reattach over their resolution.
                    conn.execute(
                        "UPDATE attempts SET fence=? WHERE attempt_id=?"
                        " AND fence=?",
                        (prior, att["attempt_id"], bumped))
                    rejected = True
                else:
                    conn.execute(
                        "UPDATE dispatch_intents SET status='launched'"
                        " WHERE attempt_id=?", (att["attempt_id"],))
                    conn.execute(
                        "UPDATE tasks SET status='in_progress' WHERE task_id=?"
                        " AND task_revision=? AND active_fence=?",
                        (att["task_id"], att["task_revision"], prior))
                    # D-139/F8: a launched planning attempt re-binds the
                    # worker hold (and any account hold) that was stripped
                    # while its fate was ambiguous — best effort, only
                    # free rows are claimed
                    _ensure_quarantined_slots(conn, att, now=now)
                    report["reattached"].append(att["attempt_id"])
            else:
                # probe "unknown": fate ambiguous — hold the reservation
                cur = conn.execute(
                    "UPDATE attempts SET state='quarantined', updated_at=?"
                    " WHERE attempt_id=? AND state=? AND fence=?",
                    (str(now), att["attempt_id"], att0["state"], bumped))
                if cur.rowcount == 0:
                    # D-178/F5: an operator acted between the committed
                    # mark and this write (e.g. `ao resolve --none`
                    # stopped the attempt) — the row is no longer what
                    # the pass saw at its mark. Drop only our own mark
                    # (a concurrent actor's bump is left alone): never
                    # resurrect their resolution, never re-hold the
                    # slots they released, record no quarantine.
                    conn.execute(
                        "UPDATE attempts SET fence=? WHERE attempt_id=?"
                        " AND fence=?",
                        (prior, att["attempt_id"], bumped))
                    rejected = True
                else:
                    if att["backend"] == "ao" or post_submit:
                        # AC-X1/D-58: a quarantined AO attempt resolves
                        # ONLY through `ao resolve`, which authenticates
                        # the attempt by att.fence == tasks.active_fence
                        # — our D-146 mark persisting would orphan that
                        # check forever. Submitted attempts also preserve
                        # their submission fence. Drop the mark we wrote
                        # (CAS: a concurrent actor's own bump is left
                        # alone); 'quarantined' itself, not the fence,
                        # is the no-authority gate. A superseded task
                        # still fails the check: prior != new active_fence.
                        conn.execute(
                            "UPDATE attempts SET fence=? WHERE attempt_id=?"
                            " AND fence=?",
                            (prior, att["attempt_id"], bumped))
                    _ensure_quarantined_slots(conn, att, now=now)
                    if att["attempt_id"] not in report["quarantined"]:
                        report["quarantined"].append(att["attempt_id"])
            if not rejected:
                record_event(conn, "attempt.reconciled", "coordinator",
                             project_id=att["project_id"],
                             attempt_id=att["attempt_id"],
                             payload=json.dumps({"probe": probe}),
                             now=now)
    report["backfilled"] = _backfill_terminal_diagnostics(
        conn, runners, now=now, project_id=project_id)
    # D-46/M5M-F12: enforce overdue deadlines before returning — each
    # row above committed its own tx(conn) (db.tx does not nest), so
    # this runs OUTSIDE them on the reconciled final state. A
    # reattached attempt keeps its authorized deadline bound; an
    # already-overdue one is extended once (bounded 2x cap) or closed
    # here, not deferred to a later autopilot tick. decisions imports
    # this module, so the import stays function-local.
    if now is not None:
        from . import decisions
        report["defaults_applied"] = decisions.apply_due_defaults(
            conn, now=now, project_id=project_id)
    report["capacity_deficits"] = account_capacity_deficits(
        conn, project_id=project_id)
    return report


def _dep_staged(conn, project_id, dep_task_id):
    row = conn.execute(
        "SELECT status FROM tasks WHERE task_id=? AND project_id=?"
        " ORDER BY task_revision DESC LIMIT 1",
        (dep_task_id, project_id)).fetchone()
    return row is not None and row["status"] in ("staged", "delivered")


def _ao_release_blocked(conn, att):
    """D-58 release guard: an AO attempt whose spawn outcome is
    unresolved must never have its slots freed — a session its
    `ao spawn` may have created could still be live, or still be
    created. Unresolved shapes: the attempt holds the per-AO-project
    spawn lock (the claim->post-spawn-listing window; a coordinator
    crash leaves the row so the hold ends only via operator
    `scopepilot ao resolve`), or it has no recorded session id AND is
    either quarantined or CLAIMED (runner='ao' — the spawn_worker CAS
    marker; _undo_claim/_restore_claim_marker restore the pre-claim
    value so unclaimed and undone attempts never match) in a
    non-terminal, non-'reserved' state. The claimed clause covers a
    parked quarantine escape — decisions.ask --retain-execution
    rewrites quarantined->waiting_decision without releasing (F15):
    the spawn stays unresolved whatever state parked it."""
    if att["backend"] != "ao":
        return False
    if conn.execute(
            "SELECT 1 FROM ao_spawn_lock WHERE attempt_id=?",
            (att["attempt_id"],)).fetchone() is not None:
        return True
    if att["external_handle"] is not None:
        return False
    if att["state"] == "quarantined":
        return True
    return (att["runner"] == "ao"
            and att["state"] in ("running", "waiting_decision",
                                 "cancelling"))


def _rebind_deficit_quarantines(conn, *, exclude_attempt_id, account_ids=(),
                                worker_freed=False, now=None):
    if not _deficit_table_exists(conn):
        return
    rebound = set()
    for acct in sorted(account_ids):
        rows = conn.execute(
            "SELECT a.* FROM attempts a"
            " JOIN account_capacity_deficits d ON d.attempt_id=a.attempt_id"
            " WHERE d.account_id=? AND d.cleared_at IS NULL"
            " AND a.state='quarantined' AND a.attempt_id != ?"
            " ORDER BY a.created_at, a.attempt_id",
            (acct, exclude_attempt_id)).fetchall()
        for att in rows:
            _ensure_quarantined_slots(conn, att, now=now)
            rebound.add(att["attempt_id"])
    if worker_freed:
        rows = conn.execute(
            "SELECT a.* FROM attempts a"
            " JOIN account_capacity_deficits d ON d.attempt_id=a.attempt_id"
            " WHERE d.cleared_at IS NULL AND a.state='quarantined'"
            " AND a.attempt_id != ?"
            " AND NOT EXISTS ("
            "   SELECT 1 FROM worker_slots w WHERE w.attempt_id=a.attempt_id)"
            " ORDER BY a.created_at, a.attempt_id",
            (exclude_attempt_id,)).fetchall()
        for att in rows:
            if (att["attempt_id"] not in rebound
                    and _attempt_needs_worker_slot(conn, att)):
                _ensure_quarantined_slots(conn, att, now=now)


def _local_release_blocked(conn, att):
    """D-228 fail-closed local release guard: direct release_slots calls
    must never free capacity under a still-live or unproven local scope."""
    if att["backend"] != "local":
        return None
    if _is_post_submission(conn, att):
        proven, reason = _local_attempt_termination_proven(conn, att)
        if not proven:
            return reason or "local scope termination unproven"
        return None
    if (att["state"] in ("running", "waiting_decision", "cancelling",
                         "quarantined", "completed", "failed")
            and att["external_handle"] is not None
            and (_local_runner_state_exists(conn)
                 or att["runner"] == "local")):
        proven, reason = _local_attempt_termination_proven(conn, att)
        if not proven:
            return reason or "local scope termination unproven"
    return None


def release_slots(conn, attempt_id):
    att = conn.execute(
        "SELECT attempt_id, account_id, backend, state, external_handle,"
        " runner FROM attempts WHERE attempt_id=?",
        (attempt_id,)).fetchone()
    if att is not None and _ao_release_blocked(conn, att):
        raise Conflict(
            f"attempt {attempt_id}: unresolved AO spawn — slots stay "
            f"held until operator resolution; run "
            f"`scopepilot ao resolve {attempt_id}`")
    authorized_local, _runner, _allow_unproven = _local_release_context(
        conn, attempt_id)
    if att is not None and not authorized_local:
        blocked_reason = _local_release_blocked(conn, att)
        if blocked_reason is not None:
            raise Conflict(
                f"attempt {attempt_id}: {blocked_reason} — slots stay held")
    acct_rows = conn.execute(
        "SELECT account_id FROM account_slots WHERE attempt_id=?",
        (attempt_id,)).fetchall()
    freed_accounts = {row["account_id"] for row in acct_rows}
    if acct_rows and att is not None and att["account_id"]:
        freed_accounts.add(att["account_id"])
    conn.execute(
        "UPDATE account_slots SET attempt_id=NULL WHERE attempt_id=?",
        (attempt_id,))
    worker_cur = conn.execute(
        "UPDATE worker_slots SET attempt_id=NULL WHERE attempt_id=?",
        (attempt_id,))
    _rebind_deficit_quarantines(
        conn, exclude_attempt_id=attempt_id,
        account_ids=freed_accounts if acct_rows else set(),
        worker_freed=worker_cur.rowcount > 0)


def _legacy_status_warnings(conn, project_id=None):
    q = ("SELECT e.event_id, e.attempt_id, e.kind, e.payload, a.state"
         " FROM events e JOIN attempts a ON a.attempt_id=e.attempt_id"
         " WHERE e.kind IN (?, ?)")
    args = [_LEGACY_UNPROVEN_EVENT, _LEGACY_QUARANTINED_EVENT]
    if project_id:
        q += " AND e.project_id=?"
        args.append(project_id)
    latest = {}
    for row in conn.execute(q + " ORDER BY e.event_id", args):
        try:
            payload = json.loads(row["payload"])
        except (TypeError, ValueError):
            payload = {}
        if not isinstance(payload, dict):
            payload = {}
        latest[row["attempt_id"]] = (row, payload)
    warnings = []
    for attempt_id, (row, payload) in latest.items():
        if (row["kind"] == _LEGACY_QUARANTINED_EVENT
                and row["state"] != "quarantined"):
            continue
        if row["kind"] == _LEGACY_UNPROVEN_EVENT:
            resolved = conn.execute(
                "SELECT payload FROM events WHERE attempt_id=? AND kind=?"
                " AND event_id > ? ORDER BY event_id DESC LIMIT 1",
                (attempt_id, _LEGACY_RESOLVED_EVENT,
                 row["event_id"])).fetchone()
            if resolved is not None:
                try:
                    rpayload = json.loads(resolved["payload"])
                except (TypeError, ValueError):
                    rpayload = {}
                if (isinstance(rpayload, dict)
                        and rpayload.get("classification") == "modern"):
                    continue
        warning = payload.get("warning") or (
            _LEGACY_UNPROVEN_WARNING
            if row["kind"] == _LEGACY_UNPROVEN_EVENT
            else "legacy-local-attempt-quarantined")
        warnings.append({
            "attempt_id": attempt_id,
            "warning": warning,
            "message": payload.get("message") or (
                "pre-cgroup local worker termination is unproven"),
            "event": row["kind"]})
    return sorted(warnings, key=lambda item: item["attempt_id"])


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
    legacy_warnings = _legacy_status_warnings(conn, project_id)
    warning_by_attempt = {w["attempt_id"]: w for w in legacy_warnings}
    attempt_rows = []
    for row in attempts:
        item = dict(row)
        warning = warning_by_attempt.get(row["attempt_id"])
        if warning is not None:
            item["legacy_warning"] = warning["warning"]
            item["legacy_unproven"] = (
                warning["warning"] == _LEGACY_UNPROVEN_WARNING)
        attempt_rows.append(item)
    return {
        "tasks": [dict(t) for t in tasks],
        "attempts": attempt_rows,
        "legacy_warnings": legacy_warnings,
        "capacity_deficits": account_capacity_deficits(
            conn, project_id=project_id),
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


def _release_and_finish(conn, attempt_id, state, now, *, runner=None,
                        diagnostics=None, pre_inspect=None):
    att = _attempt(conn, attempt_id)
    reason = ("runner adapter was not supplied to terminal transition"
              if runner is None else
              "runner did not provide terminal diagnostics")
    end_diagnostics = _attempt_end_diagnostics(
        att, runner, diagnostics, unavailable_reason=reason,
        pre_inspect=pre_inspect)
    record_attempt_end(conn, attempt_id, now=now,
                       diagnostics=end_diagnostics)
    release_slots(conn, attempt_id)
    conn.execute(
        "UPDATE attempts SET state=?, updated_at=? WHERE attempt_id=?",
        (state, str(now), attempt_id))
    if state in ("stopped", "failed", "abandoned"):
        att = _attempt(conn, attempt_id)
        if att["account_id"]:
            accounts.record_attempt_usage(conn, att, now)


def _slots_intact(conn, att):
    """The reservation's slot rows still belong to this attempt (F3):
    a handoff/revoke may have released them while the dispatch intent
    was still pending."""
    if att["account_id"]:
        row = conn.execute(
            "SELECT 1 FROM account_slots WHERE attempt_id=?",
            (att["attempt_id"],)).fetchone()
        if row is None:
            return False
    if _attempt_needs_worker_slot(conn, att):
        row = conn.execute(
            "SELECT 1 FROM worker_slots WHERE attempt_id=?",
            (att["attempt_id"],)).fetchone()
        if row is None:
            return False
    return True


def _account_active(conn, att):
    """The bound account still authorizes work: not revoked or
    disabled (F3)."""
    if not att["account_id"]:
        return True
    row = conn.execute(
        "SELECT lifecycle, enabled FROM accounts WHERE account_id=?",
        (att["account_id"],)).fetchone()
    return (row is not None and row["lifecycle"] != "revoked"
            and row["enabled"] != 0)


def _ensure_quarantined_slots(conn, att, *, now=None, deficit_reason=None):
    """Re-bind the account and worker slot rows of an ambiguous attempt
    (§7.1 quarantine holds the reservation): a handoff/revoke may have
    stripped them while the child's fate was unknown. Best effort —
    claims only free slot rows, so a legitimately-taken slot is never
    stolen back. When a legacy quarantined attempt cannot regain an
    account slot because all slots on its account are held by others
    (e.g. a successor), record an account capacity deficit instead of
    clobbering the holder."""
    if att["account_id"]:
        claimed = conn.execute(
            "SELECT 1 FROM account_slots WHERE attempt_id=?",
            (att["attempt_id"],)).fetchone()
        if claimed is None:
            cur = conn.execute(
                "UPDATE account_slots SET attempt_id=?"
                " WHERE account_id=? AND ordinal=("
                "   SELECT min(ordinal) FROM account_slots"
                "   WHERE account_id=? AND attempt_id IS NULL)",
                (att["attempt_id"], att["account_id"], att["account_id"]))
            if cur.rowcount == 0 and (
                    deficit_reason is not None
                    or _legacy_event_exists(
                        conn, att["attempt_id"], _LEGACY_QUARANTINED_EVENT)):
                _record_capacity_deficit(
                    conn, att,
                    reason=deficit_reason or "legacy-quarantine-slot-occupied",
                    now=now)
    if _attempt_needs_worker_slot(conn, att):
        claimed = conn.execute(
            "SELECT 1 FROM worker_slots WHERE attempt_id=?",
            (att["attempt_id"],)).fetchone()
        if claimed is None:
            conn.execute(
                "UPDATE worker_slots SET attempt_id=? WHERE ordinal=("
                "   SELECT min(ordinal) FROM worker_slots"
                "   WHERE attempt_id IS NULL)",
                (att["attempt_id"],))


def _required_slot_missing(conn, att):
    """Whether any slot row the attempt is required to hold (§7.1) is
    currently unbound: its account slot always, and a global worker
    slot when its task draws from that pool — workers and planning
    role rounds (D-139)."""
    if att["account_id"] and conn.execute(
            "SELECT 1 FROM account_slots WHERE attempt_id=?",
            (att["attempt_id"],)).fetchone() is None:
        return True
    return (_attempt_needs_worker_slot(conn, att)
            and conn.execute(
                "SELECT 1 FROM worker_slots WHERE attempt_id=?",
                (att["attempt_id"],)).fetchone() is None)


def _held_slot_pair(conn, attempt_id):
    return (
        conn.execute(
            "SELECT 1 FROM account_slots WHERE attempt_id=?",
            (attempt_id,)).fetchone() is not None,
        conn.execute(
            "SELECT 1 FROM worker_slots WHERE attempt_id=?",
            (attempt_id,)).fetchone() is not None,
    )


def _restore_pending_quarantines(conn, now=None, local_runner=None):
    """INTEG-F3: re-hold reservations whose slots were stripped while
    their launch fate was still ambiguous. Before any account is
    selected, pre-cgroup stopped/launched local rows are re-checked
    under D-228/AC-L1; modern scope-bearing rows remain excluded here
    because their release required cgroup termination evidence. If
    handoff/revoke cleared the slot rows of a 'stopped'/'quarantined'
    attempt whose dispatch intent is still pending — or of a
    'quarantined' attempt whose intent already launched, where the
    unresolved child keeps its holds (D-139/F8) — the next reserve()
    restores the hold before selecting any account: the child may
    exist, so the slots stay held until reconcile proves otherwise.
    D-139: a planning role attempt re-binds BOTH its account and its
    worker hold."""
    _recover_legacy_local_attempts(
        conn,
        runners={"local": local_runner} if local_runner is not None else None,
        now=now)
    rows = conn.execute(
        "SELECT a.* FROM attempts a JOIN dispatch_intents d"
        " ON d.attempt_id=a.attempt_id"
        " WHERE ("
        "   (d.status='pending' AND a.state IN ('quarantined','stopped'))"
        "   OR (d.status='launched' AND a.state='quarantined')"
        " )"
        " AND ((a.account_id IS NOT NULL AND NOT EXISTS"
        "      (SELECT 1 FROM account_slots s WHERE s.attempt_id=a.attempt_id))"
        "  OR NOT EXISTS"
        "      (SELECT 1 FROM worker_slots w WHERE w.attempt_id=a.attempt_id))"
    ).fetchall()
    for att in rows:
        # the widened scan also surfaces attempts missing only a
        # worker slot they never needed — the required-slot check keeps
        # the restore set exact
        if not _required_slot_missing(conn, att):
            continue
        cur = conn.execute(
            "UPDATE attempts SET state='quarantined', updated_at=updated_at"
            " WHERE attempt_id=? AND state IN ('quarantined','stopped')",
            (att["attempt_id"],))
        before_acct, before_worker = _held_slot_pair(conn, att["attempt_id"])
        _ensure_quarantined_slots(conn, att, now=now)
        after_acct, after_worker = _held_slot_pair(conn, att["attempt_id"])
        if ((att["state"] != "quarantined" and cur.rowcount > 0)
                or (after_acct and not before_acct)
                or (after_worker and not before_worker)):
            record_event(conn, "attempt.quarantine_restored", "coordinator",
                         project_id=att["project_id"],
                         attempt_id=att["attempt_id"],
                         payload=json.dumps({"reason": "pending-intent"}))


def _recycle_task_if_unclaimed(conn, task_id, task_revision,
                               old_attempt_id):
    """INTEG-F8: return the task to 'eligible' only when no other live
    attempt claims this revision — cleanup of a superseded attempt must
    never reset a task a successor already queued/reserved/runs."""
    conn.execute(
        "UPDATE tasks SET status='eligible' WHERE task_id=?"
        " AND task_revision=? AND status IN ('reserved','in_progress')"
        " AND NOT EXISTS ("
        "   SELECT 1 FROM attempts WHERE task_id=? AND task_revision=?"
        "   AND attempt_id != ? AND state IN"
        "   ('queued','reserved','running','waiting_decision',"
        "    'cancelling','quarantined'))",
        (task_id, task_revision, task_id, task_revision, old_attempt_id))


def _mirror_attempt_inbox(conn, att, *, require_sha=None):
    """INTEG-F9: coordinator-side mirror of attempt refs from the
    per-attempt inbox into canonical. Inside the D-12 sandbox canonical
    is unmounted, so worker pushes land only in the inbox; the
    coordinator publishes them here; the fixed refspec confines the pull
    to this attempt's namespace. Fails closed: a failed fetch or a
    required SHA absent from canonical raises."""
    data_dir = _data_dir(conn)
    if not data_dir:
        return
    inbox = os.path.join(data_dir, "inbox", f"{att['attempt_id']}.git")
    canon = os.path.join(data_dir, "repos", f"{att['project_id']}.git")
    if os.path.isdir(inbox) and os.path.isdir(canon):
        # D-204: canonical is the repository git runs in; the untrusted
        # inbox is only a remote object source, never cwd or GIT_DIR.
        # hooksPath is disabled explicitly and inherited by git's child
        # transport processes. An empty namespace is a successful no-op.
        refspec = (f"+refs/scopepilot/attempts/{att['attempt_id']}/*:"
                   f"refs/scopepilot/attempts/{att['attempt_id']}/*")
        try:
            gitops.git(
                "-C", canon, "-c", "core.hooksPath=/dev/null",
                "fetch", "--no-tags", inbox, refspec)
        except subprocess.CalledProcessError:
            raise RuntimeError(
                "inbox mirror to canonical failed for "
                f"{att['attempt_id']}")
    if require_sha is not None and os.path.isdir(canon):
        if not gitops.has_commit(canon, require_sha):
            raise RuntimeError(
                f"candidate {require_sha} not present in canonical "
                "repository after inbox mirror")
