"""Orchestrator.inc (AO) integration: AO 0.15.6 is the WORKER RUNTIME
ONLY (M9D re-plan, owner decision D-41). ScopePilot launches supervised
worker sessions through the documented ``ao spawn``, audits live
sessions through the read-only ``ao session ls``, and terminates a
recorded session through ``ao session kill`` — the complete allowed
runtime command set. The orchestrator-mode machinery
(``ao enable|disable``, the config snapshot/restore and the packaged
rules template) was removed: no code path here builds a
``project set-config``, ``--config-json`` or ``--clear`` argv and no AO
project config is ever written. No OTHER AO command is invoked at
runtime either — ``ao project get``, ``ao agent ls`` and
``ao account ls`` are gone: there is no documented runtime need for
them, so every AO call ScopePilot makes is one of the three allowed
verbs.

Spawn evidence is a SET DIFF (D-44): the live session ids are
snapshotted with ``ao session ls`` immediately before ``ao spawn`` runs
and listed again after; exactly ONE NEW live session on the attempt's
dedicated ``--branch`` running the bound harness binds as the session
id. A preexisting session on that branch is never evidence (it was
seen before our spawn ran); zero or multiple new matches are an
ambiguous outcome — the attempt quarantines holding its slots and an
``ao.spawn_ambiguous`` event is recorded. Spawn stdout is never parsed.

Stopping a recorded-session attempt is kill-then-confirm (D-44):
``ao session kill <id>`` is invoked, then ``ao session ls`` must show
the session absent or terminated before slots are released. A kill
that cannot be confirmed dead — the listing still shows the session
live, or the confirmation itself fails — quarantines the attempt,
retaining its slots. The CLI stop/handoff/revoke/decision paths route
through ``ensure_session_dead`` so no release can bypass it;
scheduler.reconcile is already fail-closed for AO (no 'ao' runner is
ever registered, so an AO attempt's probe is always "unknown" →
quarantine, never release).

D-58 spawn serialization: at most ONE ``ao spawn`` per AO project is
ever in flight. The reserved->running claim inserts a row into the
``ao_spawn_lock`` table in the same transaction; a second claimant
rolls back and WAITS (bounded) until the lock frees. The row is
deleted only inside the transaction that resolves the post-spawn
listing (bind CAS or ``_quarantine``) or inside ``_undo_claim`` — a
coordinator crash leaves it, and the attempt stays unresolvable until
operator ``scopepilot ao resolve``. Resolution is evidence-gated
(D-71/D-89/D-97/D-98): a recorded coordinator or child identity proven
ALIVE keeps the lock before anything else is consulted; then every
recorded process identity must be confirmed dead through a procfs
view proven to cover its recorded pid namespace, or a host reboot
must be established — the ONLY reboot evidence is a
ScopePilot-recorded kernel ``boot_id`` (written at lock creation, or
``observed_boot_id`` written the first time ScopePilot observes a
lock without one) compared with a readable, different current
``/proc/sys/kernel/random/boot_id``. No wall clock or /proc/stat
btime ever participates: an unreadable current id, an equal recorded
id and a missing record all hold the lock. Age, wall clock,
missing sessions and operator assertions never release a
lock; a retained unknown-identity lock is reported by ``ao status``
as ``legacy_unknown`` with its only remedy. While an attempt holds the lock
OR is quarantined with a NULL external_handle, every slot-release
path refuses with Conflict naming that remedy (scheduler.release_slots
and accounts._release_slots enforce it inside the releasing
transaction). For NULL-handle attempts ``ensure_no_live_session``
no longer guesses (the old kill-novel-sessions scan is gone): it
quarantines the attempt holding its slots and refuses — operator
resolution replaces guessing.

Status scans warn once per distinct UNKNOWN live session id —
``ao.owner_alert`` — including orchestrator-role rows and sessions on
``scopepilot/`` branches (a branch-name match alone never suppresses
the warning; the detection tick NEVER binds — binding happens only in
``spawn_worker``'s post-spawn listing or via operator
``scopepilot ao resolve``, D-58 decision 3). The single suppression is
pending evidence of a still-in-flight spawn (fresh snapshot, lock held,
inside the resolve window). Only a session id recorded
on a LIVE attempt is quiet; a recorded id on a terminal attempt whose
session still lists live warns (leaked session).

All AO CLI calls go through run_ao(); no ao internals are touched. Fencing,
slot and packet machinery is reused from scopepilot.scheduler, never
duplicated.

Verified AO 0.15.6 CLI surface (binary: ~/.local/bin/ao, version 0.15.6
commit 65dfabd449b9, ``--help`` evidence captured 2026-11-28):

- ``ao spawn --project <p> --kind worker --harness <h> --branch <b>
  --base <branch> --name <n> --prompt <text> --account <id>`` — the
  documented spawn contract is the ``ao spawn --help`` flag list:
  ``--project`` selects the registered project, ``--kind`` the session
  role (worker|orchestrator), ``--harness`` the agent, ``--branch``
  must be a new branch, ``--base`` starts that branch from the named
  branch, ``--name`` is required (max 100 chars), ``--prompt`` is the
  initial prompt, ``--account`` selects a Claude Code/Codex
  subscription account. There is NO ``--json`` flag on spawn and NO
  documented stdout schema, so stdout is NEVER parsed as evidence
  (AC-2): the session id is bound only from the documented
  ``ao session ls`` row carrying this attempt's dedicated ``--branch``
  — a field set confirmed live (id/branch/harness/projectId/role/
  isTerminated). A ``spawned session %s %q (%s)%s%s`` format string
  exists in the pinned binary, but an inferred line is not a
  documented contract; when the session-ls row is absent or ambiguous
  the outcome is treated as unknown and the attempt quarantines
  holding its slots (fail closed).
- ``ao session ls --project <id> --json`` — CONFIRMED live
  (2026-11-28): ``{"data": [{"id", "projectId", "role", "status",
  "harness", "branch", "isTerminated", "lastActivityAt", "createdAt",
  ...}], "meta": {"hiddenTerminatedCount": N,
  "hiddenOrchestratorCount": N}}``. ``--project`` filters by project
  id (``--help``); without ``-a`` orchestrator sessions are hidden,
  so the default listing is exactly the live WORKER sessions status
  scans for.
- ``ao session kill <id> [-p <project>]`` — documented session
  termination (``--help``). ScopePilot does not kill sessions on its
  own initiative; the verb is part of the allowed set for operator
  tooling.
- ``ao spawn --account <id>`` — CONFIRMED via --help: "Claude Code or
  Codex account id to start on (from `ao account ls`)". Per-session
  credential binding is DOCUMENTED FOR claude-code AND codex ONLY —
  the binary carries AGENT_ACCOUNT_UNSUPPORTED for other agents.
  Every other harness is therefore refused before spawn: a
  self-declared ``ao:<harness>`` claim cannot demonstrably bind the
  credential the daemon charges (F1).
- The AO project's repository path is declared ScopePilot-side in
  ``projects.policy["ao_repo_path"]``: the allowed runtime command
  set exposes no project lookup, and ``--base`` requires the verified
  ref materialized in the repository AO actually uses. Undeclared
  fails closed before any launch.
"""

import json
import math
import os
import re
import shutil
import subprocess
import sys
import time

from . import accounts, gitops
from .db import _kernel_boot_id, record_event, tx
from .errors import Conflict, FenceError, NotFound, ScopePilotError
from .scheduler import (_account_active, _bump_task_fence,
                        _ensure_quarantined_slots, _release_and_finish,
                        _recycle_task_if_unclaimed, packet_digest,
                        release_slots, stop_attempt)

# Harness -> AO subscription provider for `ao spawn --account`
# (AO 0.15.6 --help: "Claude Code or Codex account id to start on").
# These are the ONLY harnesses with a documented per-session credential
# binding; anything else is refused before spawn (F1).
_AO_ACCOUNT_PROVIDERS = {"claude-code": "claude", "codex": "codex"}

# attempts.runner value for AO-bound attempts. No 'ao' entry exists in
# runners.RUNNERS, so scheduler.reconcile probes 'unknown' and quarantines
# a crashed mid-spawn attempt instead of releasing its slots on a probe
# from the wrong backend.
_AO_RUNNER = "ao"

# Attempt states that may still consume a credential: the session is
# live or the reservation/quarantine still holds slots. 'stopped',
# 'completed', 'failed' and 'abandoned' prove nothing is running;
# 'queued' holds no slots and has launched nothing.
_LIVE_ATTEMPT_STATES = ("reserved", "running", "waiting_decision",
                        "cancelling", "quarantined", "submitted")

# Terminal states (the same set scheduler.stop_attempt treats as
# finished). A session id recorded on a terminal attempt does NOT
# quiet the status scan — the attempt provably ended, so a session
# still listing live is a leak the operator must see (D-44).
_TERMINAL_ATTEMPT_STATES = ("stopped", "failed", "abandoned",
                            "submitted", "completed")

# States a recorded session id quiets the status scan for — the live
# states minus 'submitted' (a submitted attempt's session should have
# ended; one still listing live warns). 'queued' attempts can never
# carry a recorded handle.
_QUIET_ATTEMPT_STATES = ("reserved", "running", "waiting_decision",
                         "cancelling", "quarantined")


def run_ao(args, *, timeout=30, ao_bin=None, parse_json=False, on_spawn=None):
    """Single entry point for every `ao` CLI invocation. argv list only —
    never a shell. Raises ScopePilotError on a missing binary, timeout,
    non-zero exit, OS-level spawn failure or unparseable JSON.

    Error classification for callers that must decide whether the command
    could have taken effect:

    - ``pre_exec``: the process was never started (missing/non-executable
      binary, OSError from exec) — provably no AO side effects.
    - ``ambiguous``: the command may have run (timeout, other subprocess
      error) — effects unknown.
    - ``post_exec``: the process ran and exited non-zero — the daemon may
      still have performed the action before the CLI reported failure.
    """
    bin_path = _ao_bin(ao_bin)
    if bin_path is None:
        err = ScopePilotError(
            "ao binary not found: pass ao_bin, set AO_BIN, or install ao "
            "on PATH (checked ~/.local/bin/ao)")
        err.pre_exec = True
        raise err
    cmd = [bin_path, *[str(a) for a in args]]
    gated_child_started = False
    try:
        if on_spawn is None:
            proc = subprocess.run(cmd, capture_output=True, text=True,
                                  timeout=timeout, check=False)
        else:
            # The gate prevents exec until the child identity is durable. If
            # the coordinator dies before recording it, EOF prevents launch.
            read_fd, write_fd = os.pipe()
            gate = ("import os,sys; f=int(sys.argv[1]); "
                    "b=os.read(f,1); os.close(f); "
                    "os.execv(sys.argv[2],sys.argv[2:]) if b == b'1' else sys.exit(1)")
            try:
                child = subprocess.Popen([sys.executable, "-c", gate, str(read_fd), *cmd],
                                         pass_fds=(read_fd,), stdout=subprocess.PIPE,
                                         stderr=subprocess.PIPE, text=True)
            except BaseException:
                os.close(read_fd)
                os.close(write_fd)
                raise
            gated_child_started = True
            os.close(read_fd)
            try:
                try:
                    on_spawn(child.pid)
                except Exception as e:
                    # No gate byte was attempted. Only a successfully reaped
                    # child makes this a proven pre-execution failure.
                    try:
                        child.kill()
                        child.wait()
                    except (OSError, subprocess.SubprocessError) as cleanup_error:
                        err = ScopePilotError(f"AO child cleanup failed: {cleanup_error}")
                        err.ambiguous = True
                        err.retain_spawn_lock = True
                        raise err from e
                    err = ScopePilotError(f"AO child registration failed: {e}")
                    err.pre_exec = True
                    raise err from e
                # Even a failed write may have released the gate; classify all
                # subsequent failures as ambiguous.
                os.write(write_fd, b"1")
            finally:
                os.close(write_fd)
            try:
                stdout, stderr = child.communicate(timeout=timeout)
            except subprocess.TimeoutExpired:
                try:
                    child.kill()
                    child.communicate()
                except (OSError, subprocess.SubprocessError) as e:
                    err = ScopePilotError(f"AO timeout cleanup failed: {e}")
                    err.ambiguous = True
                    err.retain_spawn_lock = True
                    raise err from e
                raise
            except OSError as e:
                # The gate is OPEN — the child may already be running
                # `ao`: an I/O error here is never pre-exec. Kill and
                # reap what we can, but the outcome stays ambiguous —
                # the daemon may already have created a session.
                child_reaped = False
                try:
                    child.kill()
                    child.wait()
                    child_reaped = True
                except (OSError, subprocess.SubprocessError):
                    pass
                err = ScopePilotError(
                    f"ao command failed after the gated spawn process "
                    f"was released: {' '.join(cmd)}: {e}")
                err.ambiguous = True
                err.retain_spawn_lock = not child_reaped
                raise err
            proc = subprocess.CompletedProcess(cmd, child.returncode, stdout, stderr)
    except subprocess.TimeoutExpired:
        err = ScopePilotError(
            f"ao command timed out after {timeout}s: {' '.join(cmd)}")
        err.ambiguous = True
        raise err
    except OSError as e:
        err = ScopePilotError(
            f"ao command failed to start: {' '.join(cmd)}: {e}")
        if gated_child_started:
            err.ambiguous = True
            err.retain_spawn_lock = True
        else:
            err.pre_exec = True
        raise err
    except subprocess.SubprocessError as e:
        err = ScopePilotError(
            f"ao command failed: {' '.join(cmd)}: {e}")
        err.ambiguous = True
        err.retain_spawn_lock = gated_child_started
        raise err
    if proc.returncode != 0:
        err = ScopePilotError(
            f"ao command failed (rc={proc.returncode}): {' '.join(cmd)}\n"
            f"{(proc.stderr or '').strip()}")
        err.post_exec = True
        raise err
    if parse_json:
        try:
            return json.loads(proc.stdout)
        except ValueError as e:
            raise ScopePilotError(
                f"ao command returned invalid JSON: {' '.join(cmd)}: {e}")
    return proc.stdout


def _ao_bin(ao_bin=None):
    explicit = ao_bin or os.environ.get("AO_BIN")
    if explicit:
        return explicit
    found = shutil.which("ao")
    if found:
        return found
    fallback = os.path.expanduser("~/.local/bin/ao")
    if os.path.isfile(fallback) and os.access(fallback, os.X_OK):
        return fallback
    return None


def _session_ls(project_id):
    """Live AO sessions for a project via the documented read-only
    ``ao session ls --project <id> --json`` (AO 0.15.6 --help: the
    --json output is a {data, meta} envelope; without -a orchestrator
    sessions are hidden). Reject malformed envelopes, never infer absence."""
    data = run_ao(["session", "ls", "--project", project_id, "--json"],
                  parse_json=True)
    if (not isinstance(data, dict) or not isinstance(data.get("data"), list)
            or any(not isinstance(row, dict) for row in data["data"])):
        raise ScopePilotError("ao session ls returned a malformed data envelope")
    # AO 0.15.6 sessionListEntry always serializes these fields, but
    # omits empty branch and harness values.  Identity and liveness must
    # be trustworthy even when a caller is looking for a different ID.
    for row in data["data"]:
        if (any(not isinstance(row.get(key), str) or not row[key].strip()
                for key in ("id", "projectId", "role"))
                or not isinstance(row.get("isTerminated"), bool)
                or any(key in row and not isinstance(row[key], str)
                       for key in ("branch", "harness"))):
            raise ScopePilotError("ao session ls returned an incomplete session row")
    return data["data"]


def _session_ids(project_id):
    """Every session id ``ao session ls`` currently reports for the
    project (live or terminated) — the pre-spawn baseline the evidence
    diff subtracts, so a session row that predates our ``ao spawn`` can
    never be mistaken for its result (D-44)."""
    return {s["id"] for s in _session_ls(project_id) if s.get("id")}


def status(conn, project_id, *, now=None):
    """AC-4: list the AO sessions recorded for this project's ScopePilot
    attempts, cross-checked against the documented read-only
    ``ao session ls --project <id> --json``. A live session ScopePilot
    did not launch is a WARNING only — one ``ao.owner_alert`` event per
    distinct session id, no shadow attempt and no slot hold; the tick
    never binds — the operator's ``ao resolve`` does (see
    detect_unaccounted_sessions)."""
    scan = detect_unaccounted_sessions(conn, project_id, now=now)
    live = {s.get("id"): s for s in scan["sessions"]}
    sessions = []
    for r in conn.execute(
            "SELECT attempt_id, external_handle, state, account_id"
            " FROM attempts WHERE project_id=? AND backend='ao'"
            " AND external_handle IS NOT NULL"
            " ORDER BY created_at, attempt_id", (project_id,)):
        sess = live.get(r["external_handle"]) or {}
        sessions.append({
            "attempt_id": r["attempt_id"],
            "session_id": r["external_handle"],
            "state": r["state"],
            "account_id": r["account_id"],
            "live": bool(sess) and not sess.get("isTerminated"),
            "harness": sess.get("harness"),
            "branch": sess.get("branch")})
    return {"project_id": project_id,
            "sessions": sessions,
            "scanned_sessions": scan["scanned"],
            "unaccounted_sessions": scan["unaccounted"],
            "bound_sessions": scan["bound"],
            "legacy_locks": _legacy_locks(conn, project_id)}


def _branch_attempt_id(branch):
    """The attempt id a ``scopepilot/<attempt_id>/<sha12>`` worker branch
    or a ``scopepilot/<attempt_id>-base`` provenance ref names, else
    None. Used to attribute a listed session's branch."""
    if not branch.startswith("scopepilot/"):
        return None
    head = branch[len("scopepilot/"):].split("/", 1)[0]
    if head.endswith("-base"):
        head = head[:-len("-base")]
    return head or None


def _worker_branch(attempt_id, sha):
    """The exact ``--branch`` spawn_worker passes for an attempt."""
    return f"scopepilot/{attempt_id}/{sha[:12]}"


def _in_flight(att):
    """A spawn outcome is still unrecorded: the attempt was claimed for
    AO launch ('running', handle not yet bound) or quarantined on an
    ambiguous outcome, and no session id was ever recorded."""
    return (att["backend"] == "ao"
            and att["external_handle"] is None
            and att["state"] in ("running", "quarantined"))


# Bound on the spawn evidence window: run_ao's documented spawn timeout
# (120 s) plus slack for the pre/post session listings and the bind.
# Within it a session matching a 'running' attempt's snapshot is the
# spawn's own pending evidence — spawn_worker alone owns the exactly-one
# decision, so the tick neither binds it nor alerts on it (F11/F12/F14).
# Past it the spawn may still be active; matching sessions warn.
_SPAWN_RESOLVE_WINDOW_S = 180.0

# D-58: bound on how long a second `ao spawn` claimant polls for the
# per-project spawn lock — the 120 s documented spawn timeout plus
# margin for the pre/post session listings and the bind. Within it a
# held lock is a normal wait, never an error; past it the caller gets a
# clear Conflict naming the holder.
_SPAWN_LOCK_WAIT_S = 180.0
_SPAWN_LOCK_POLL_S = 0.25


class _SpawnLockHeld(Conflict):
    """Another attempt holds this AO project's spawn lock (D-58): the
    claim transaction rolled back with the attempt still 'reserved' —
    spawn_worker waits for the lock instead of failing."""

    def __init__(self, project_id, holder_attempt_id):
        super().__init__(
            f"project {project_id} already has an `ao spawn` in flight "
            f"(spawn lock held by attempt {holder_attempt_id})")
        self.project_id = project_id
        self.holder_attempt_id = holder_attempt_id


def _clear_spawn_lock(conn, attempt_id):
    """Delete this attempt's ao_spawn_lock row (D-58). Called ONLY
    inside the transaction that resolves the post-spawn listing (the
    bind CAS or ``_quarantine``), inside ``_undo_claim`` (pre-exec and
    snapshot failures provably launched nothing), or by the operator
    ``scopepilot ao resolve`` seam — nowhere else may free the lock."""
    conn.execute(
        "DELETE FROM ao_spawn_lock WHERE attempt_id=?", (attempt_id,))


def _spawn_snapshot(conn, attempt_id):
    """The persisted pre-spawn session baseline — recorded immediately
    before ``ao spawn`` ran (D-44). The detection tick replays the same
    novelty rule: only session ids absent from ``before_ids`` can be
    launch evidence for this attempt. ``None`` means the spawn never
    reached its snapshot — for a CLAIMED attempt (runner == 'ao') that
    is the claim->snapshot window or a crash before it, i.e. still an
    unresolved spawn, never proof that nothing launched (F13).
    ``t0`` is the event's recorded time, bounding the spawn-resolve
    window the tick suppresses pending evidence for."""
    row = conn.execute(
        "SELECT payload, created_at FROM events"
        " WHERE kind='ao.spawn_snapshot'"
        " AND attempt_id=? ORDER BY event_id DESC LIMIT 1",
        (attempt_id,)).fetchone()
    if row is None:
        return None
    try:
        data = json.loads(row["payload"])
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None
    try:
        t0 = float(row["created_at"])
    except (TypeError, ValueError):
        t0 = None
    return {"branch": data.get("branch"),
            "harness": data.get("harness"),
            "ao_project": data.get("ao_project"),
            "before_ids": set(data.get("before_ids") or []),
            "t0": t0}


def _warned_session_ids(conn, project_id):
    """Session ids already alerted for this project — durable dedup
    across ticks and coordinator restarts (AC-4: exactly one alert
    event per distinct unrecorded session id)."""
    warned = set()
    for r in conn.execute(
            "SELECT payload FROM events WHERE kind='ao.owner_alert'"
            " AND project_id=?", (project_id,)):
        try:
            sid = json.loads(r["payload"]).get("session_id")
        except ValueError:
            continue
        if sid:
            warned.add(sid)
    return warned


def _mark_stale_spawn_locks(conn, project_id, now):
    try:
        current = float(time.time() if now is None else now)
    except (TypeError, ValueError, OverflowError):
        return
    if not math.isfinite(current):
        return
    rows = conn.execute(
        "SELECT l.*, a.project_id AS owner_project FROM ao_spawn_lock l "
        "JOIN attempts a ON a.attempt_id=l.attempt_id "
        "WHERE a.project_id=? AND l.spawn_stale=0", (project_id,)).fetchall()
    for row in rows:
        try:
            claimed = float(row["claimed_at"])
        except (TypeError, ValueError, OverflowError):
            continue
        if not math.isfinite(claimed) or current - claimed <= _SPAWN_RESOLVE_WINDOW_S:
            continue
        with tx(conn):
            changed = conn.execute(
                "UPDATE ao_spawn_lock SET spawn_stale=1 WHERE attempt_id=? AND spawn_stale=0",
                (row["attempt_id"],))
            if changed.rowcount:
                record_event(conn, "ao.owner_alert", "coordinator",
                             project_id=row["owner_project"], attempt_id=row["attempt_id"],
                             payload=json.dumps({"alert": "spawn_stale"}), now=now)


def detect_unaccounted_sessions(conn, project_id, *, now=None):
    """AC-4 detection tick: list the project's live AO sessions through
    the documented read-only ``ao session ls --project <id> --json``
    and compare them with recorded attempt handles.

    D-58 decision 3: the tick NEVER binds — a session id is recorded
    only by ``spawn_worker``'s own post-spawn listing (the
    exactly-one-new-session rule) or by the operator's
    ``scopepilot ao resolve``. Every live session ScopePilot did not
    record is a WARNING ONLY: one ``ao.owner_alert`` event per
    distinct session id — no shadow attempts, no slot holds, no
    capacity accounting. A ``scopepilot/`` branch name alone never
    suppresses the warning (F4): a novel session on a quarantined
    attempt's dedicated branch alerts exactly once like any other —
    it is evidence for the operator's ``ao resolve``, never an
    automatic bind.

    The ONE suppression: a session matching a still-in-flight spawn
    stays PENDING — novel relative to the attempt's persisted
    ``ao.spawn_snapshot``, on its dedicated branch with the spawned
    harness, inside the spawn-resolve window, while the attempt
    holds the spawn lock (F11/F12/F14:
    the spawn's own post-listing owns the exactly-one decision, so a
    healthy spawn's own session must not alert mid-bind). Once the
    window lapses the spawn may still be active, and the session warns
    like any other unaccounted one. An orchestrator-role row is never
    evidence and warns too. Only a session id recorded on a LIVE
    attempt is quiet: a recorded id on a terminal attempt whose
    session still lists live is a leaked session and warns (D-44).
    """
    _mark_stale_spawn_locks(conn, project_id, now)
    sessions = _session_ls(project_id)
    rows = conn.execute(
        "SELECT attempt_id, external_handle, state, fence, task_id,"
        " task_revision, backend, account_id, role, project_id,"
        " checkpoint_sha, base_sha FROM attempts WHERE project_id=?",
        (project_id,)).fetchall()
    known = {r["external_handle"] for r in rows
             if r["external_handle"] is not None
             and r["state"] in _QUIET_ATTEMPT_STATES}
    by_id = {r["attempt_id"]: r for r in rows}
    warned = _warned_session_ids(conn, project_id)
    out = {"scanned": len(sessions), "sessions": sessions,
           "unaccounted": [], "bound": []}
    locked = {r[0] for r in conn.execute(
        "SELECT attempt_id FROM ao_spawn_lock")}
    # Pending spawn evidence: a NOVEL session on an in-flight attempt's
    # dedicated branch+harness whose spawn may still be resolving —
    # never bound by the tick, never alerted while in the window
    # (F11/F12/F14). The lock-held clause covers a spawn still running
    # in another process (or crashed holding the row).
    pending = set()
    for sess in sessions:
        sid = sess.get("id")
        if not sid or sess.get("isTerminated") or sid in known:
            continue
        att = by_id.get(
            _branch_attempt_id(str(sess.get("branch") or "")))
        if (att is None or not _in_flight(att)
                or sess.get("role") == "orchestrator"):
            continue
        snap = _spawn_snapshot(conn, att["attempt_id"])
        if (snap is None or sid in snap["before_ids"]
                or str(sess.get("branch") or "") != snap["branch"]
                or sess.get("harness") != snap["harness"]):
            continue
        in_window = (snap["t0"] is None or now is None
                     or float(now) - snap["t0"]
                     <= _SPAWN_RESOLVE_WINDOW_S)
        if in_window and att["attempt_id"] in locked:
            pending.add(sid)
    for sess in sessions:
        sid = sess.get("id")
        if (not sid or sess.get("isTerminated")
                or sid in known or sid in pending):
            continue
        out["unaccounted"].append(sid)
        if sid not in warned:
            warned.add(sid)
            record_event(conn, "ao.owner_alert", "coordinator",
                         project_id=project_id,
                         payload=json.dumps(
                             {"alert": "unaccounted AO session detected",
                              "session_id": sid,
                              "harness": sess.get("harness"),
                              "branch": sess.get("branch")}),
                         now=now)
    return out


def _fence_current(conn, att):
    row = conn.execute(
        "SELECT active_fence FROM tasks WHERE task_id=? AND"
        " task_revision=?",
        (att["task_id"], att["task_revision"])).fetchone()
    return row is not None and row["active_fence"] == att["fence"]


def _normalize_credential_ref(ref):
    """Canonical form for credential_ref comparisons (C2-2): enrolled
    references are stored verbatim, so two operators can declare the
    same AO credential with different surrounding whitespace and evade
    the exclusivity check. AO account ids never carry significant edge
    whitespace, so stripping is the full canonicalization — interior
    characters (including case) stay significant because AO itself
    compares ids verbatim."""
    return (ref or "").strip()


def spawn_worker(conn, attempt_id, *, project_id=None, harness=None,
                 account_id=None, ao_account=None, now=None):
    """Launch `ao spawn` for a RESERVED ScopePilot attempt whose fence is
    current (M9D AC-1) and record the AO session id. A queued attempt is
    refused — the reservation is what binds the account, claims the
    slots and mints the fence; a reserved attempt on another backend is
    handed off by the operator first (``attempt handoff --backend ao``)
    and its successor reserved before it can be spawned.

    Ordering is deliberate (Tier A):

    1. State and authority: the attempt must be 'reserved', backend
       'ao', and its fence must equal the task's active_fence — all
       rechecked inside the claim transaction so a stop/handoff racing
       the spawn cannot be resurrected.
    2. The RESERVED account is the only account that may be charged —
       an explicit --account may confirm it, never rebind. The harness
       must equal the enrolled harness AND be one of the two harnesses
       with a documented per-session credential binding
       (claude-code/codex); every other harness is refused BEFORE any
       spawn (F1). The AO account passed as ``--account`` is exactly
       the reserved account's declared AO reference (credential_ref) —
       a missing or mismatched reference refuses the spawn with no
       silent default.
    3. The dedicated starting ref is published in the declared AO
       project repository (policy.ao_repo_path) BEFORE the claim
       (F4/F11 fail-closed).
    4. A compare-and-set write (runner marker) serializes concurrent
       callers; the atomic reserved->running claim follows, keeping
       the slots the reservation already holds. A post-claim
       eligibility + fence recheck runs in its own transaction — an
       account disabled or a fence bumped before or during the claim
       rolls the claim back instead of launching (F10).
    5. Immediately before `ao spawn` runs, the live session ids are
       snapshotted with the documented read-only ``ao session ls``
       (D-44). A snapshot failure launches nothing — the claim is
       undone like a pre-exec failure. `ao spawn` then runs: a
       pre-exec failure provably launched nothing → the claim is
       undone and the reservation restored. Every post-exec failure
       (non-zero exit, timeout) is AMBIGUOUS — a session may exist —
       so the attempt is quarantined, keeping its slots until
       evidence resolves it (AC-2).
    6. AO 0.15.6 documents NO spawn stdout schema — stdout is never
       parsed. The session id is bound only from the documented
       ``ao session ls`` row on this attempt's dedicated --branch
       that is NEW relative to the pre-spawn snapshot
       (``_spawn_evidence``); zero or multiple new matches — or an
       unreachable listing — is an ambiguous outcome → quarantine,
       holding the slots, with ``ao.spawn_ambiguous`` recorded (the
       tick warns; the operator binds it with ``ao resolve``).
    7. The session id replaces the NULL handle under a state CAS — if
       the attempt was stopped/revoked mid-flight, the live session id
       is recorded in an event instead of resurrecting the attempt.
    """
    att = conn.execute(
        "SELECT * FROM attempts WHERE attempt_id=?", (attempt_id,)
    ).fetchone()
    if att is None:
        raise NotFound(f"attempt {attempt_id}")
    if att["state"] != "reserved":
        raise Conflict(
            f"attempt {attempt_id} must be reserved, got "
            f"{att['state']} (AC-1: spawn-worker launches only "
            "reserved current-fence attempts)")
    if att["backend"] != "ao":
        raise Conflict(
            f"attempt {attempt_id} is reserved for backend "
            f"{att['backend']}, not ao; hand it off and reserve the "
            "successor first")
    target_id = attempt_id

    task = conn.execute(
        "SELECT * FROM tasks WHERE task_id=? AND task_revision=?",
        (att["task_id"], att["task_revision"])).fetchone()
    if task is None:
        raise NotFound(f"task {att['task_id']} r{att['task_revision']}")
    if att["fence"] is None or task["active_fence"] != att["fence"]:
        raise FenceError(
            f"attempt {target_id} holds stale fence {att['fence']} "
            f"(active fence is {task['active_fence']}); refusing to "
            "spawn a superseded attempt")

    # The RESERVED account is bound — an explicit --account may only
    # confirm it (F10: the bound account then passes eligibility).
    if account_id and account_id != att["account_id"]:
        raise Conflict(
            f"attempt {target_id} is reserved on account "
            f"{att['account_id']}; hand it off to rebind")
    acct = att["account_id"]
    if acct is None:
        raise Conflict(
            f"reserved attempt {target_id} has no bound account")
    acct_row = conn.execute(
        "SELECT * FROM accounts WHERE account_id=?", (acct,)).fetchone()
    if acct_row is None:
        raise Conflict(f"account {acct} is not enrolled")

    chosen_harness = harness or acct_row["harness"]
    if acct_row["harness"] != chosen_harness:
        raise Conflict(
            f"account {acct} is enrolled for harness "
            f"{acct_row['harness']}, not {chosen_harness}")

    # AC-1/F1: bind the enrolled account to the credential AO will
    # actually charge — the declared AO account id from the reserved
    # account's credential_ref, passed as the documented --account
    # flag. Unsupported harnesses and absent/mismatched references are
    # refused here, before any AO call or claim.
    ao_acct = _ao_account(conn, chosen_harness, acct_row, ao_account)

    # Eligibility pre-check (the authoritative recheck runs inside the
    # post-claim transaction, F10).
    _launch_eligibility(conn, att, acct, target_id, now)

    ao_project = project_id or att["project_id"]

    # Provenance (F4): the worker must start from the attempt's recorded
    # checkpoint or the task contract's approved base — never from the
    # project's default branch. A recorded base that disagrees with the
    # contract is not ours to trust.
    starting_sha = att["checkpoint_sha"] or att["base_sha"]
    if not starting_sha:
        raise Conflict(
            f"attempt {target_id} carries no approved base or checkpoint "
            "SHA; refusing to spawn on the project default branch")
    if (att["base_sha"] and task["base_sha"]
            and att["base_sha"] != task["base_sha"]):
        raise Conflict(
            f"attempt {target_id} base {att['base_sha']} does not match "
            f"the approved task base {task['base_sha']}")

    branch = _worker_branch(target_id, starting_sha)
    name = f"scopepilot-{att['task_id']}-{target_id}"[:100]

    packet = {
        "attempt_id": target_id,
        "project_id": att["project_id"],
        "task_id": att["task_id"],
        "task_revision": att["task_revision"],
        "base_sha": starting_sha,
        "fence": att["fence"],
        "account_id": acct,
        "harness": chosen_harness,
        "ao_account": ao_acct,
        "credential_binding": ao_acct,
        "allowed_paths": json.loads(task["allowed_paths"]),
        "mandatory_checks": json.loads(task["mandatory_checks"]),
        "packet_digest": att["packet_digest"],
    }
    prompt = (
        "You are a ScopePilot worker attempt. Work only within the "
        "allowed paths and submit your candidate with "
        "`scopepilot attempt submit`.")
    if starting_sha:
        prompt += (
            f" Verify `git rev-parse HEAD` equals base_sha before editing"
            f" ({starting_sha}).")
    prompt += "\n" + json.dumps(packet, sort_keys=True)

    # Publish the dedicated starting ref inside the declared AO project
    # repository BEFORE claiming slots (F4/F11): a failure here leaves
    # the attempt untouched — no slot or handle cleanup needed.
    base_branch = _materialize_base(
        _ao_repo_path(conn, att["project_id"]), target_id, starting_sha)

    # Serialize concurrent callers on THIS attempt with an atomic
    # compare-and-set (F1): the first writer to set runner='ao' while
    # the attempt is still 'reserved' owns the launch. If the attempt
    # moved on (another caller claimed it, or it was stopped/handed
    # off) the CAS matches zero rows and we never touch the dispatch
    # intent or runner of a running attempt.
    with tx(conn):
        cur = conn.execute(
            "UPDATE attempts SET runner=? WHERE attempt_id=?"
            " AND state='reserved'", (_AO_RUNNER, target_id))
        if cur.rowcount == 0:
            raise Conflict(
                f"attempt {target_id} is no longer available for AO "
                "spawn (concurrent claim or state change)")
        conn.execute(
            "INSERT OR IGNORE INTO dispatch_intents"
            " (intent_id, attempt_id, packet_digest, status, created_at)"
            " VALUES (?,?,?,'pending',?)",
            (f"di-{target_id}", target_id,
             att["packet_digest"] or packet_digest(packet), str(now)))
        conn.execute(
            "UPDATE dispatch_intents SET status='pending'"
            " WHERE attempt_id=?", (target_id,))

    # Move reserved -> running BEFORE `ao spawn` ever runs (F1). The
    # handle stays NULL until the session id is known, so reconcile
    # covers the crash window. _claim_reserved keeps the slots the
    # reservation already holds and revalidates state, slots and fence
    # inside the same transaction — and takes the per-project spawn
    # lock there too (D-58), so at most one `ao spawn` per AO project
    # is ever in flight. A claim refused because another attempt holds
    # the project's lock is NOT an error: poll (bounded — the spawn
    # timeout plus margin) until the lock frees, then claim; the
    # attempt stays 'reserved' with its slots while waiting. Past the
    # bound the wait is a clear Conflict and the CAS marker is
    # restored so a later spawn-worker can retry.
    lock_deadline = time.monotonic() + _SPAWN_LOCK_WAIT_S
    while True:
        try:
            _claim_reserved(conn, target_id, acct, now,
                            ao_project=ao_project)
            break
        except _SpawnLockHeld as e:
            if time.monotonic() >= lock_deadline:
                _restore_claim_marker(conn, att, target_id, now)
                raise Conflict(
                    f"attempt {target_id}: timed out after "
                    f"{_SPAWN_LOCK_WAIT_S:.0f}s waiting for AO project "
                    f"{ao_project}'s spawn lock (held by "
                    f"attempt {e.holder_attempt_id}); wait for that "
                    "spawn or resolve the holder with "
                    f"`scopepilot ao resolve {e.holder_attempt_id}`")
            time.sleep(_SPAWN_LOCK_POLL_S)
        except ScopePilotError:
            _restore_claim_marker(conn, att, target_id, now)
            raise

    # Post-claim eligibility recheck (F10): an account disabled or made
    # ineligible between the pre-check and the claim is caught here, and
    # the claim is rolled back — the attempt can never launch on an
    # account that was ineligible at claim time.
    try:
        _post_claim_eligibility(conn, att, target_id, acct, now)
    except ScopePilotError:
        _undo_claim(conn, att, target_id,
                    "post-claim eligibility failed", now)
        raise

    spawn_argv = ["spawn", "--project", ao_project, "--kind", "worker",
                  "--harness", chosen_harness, "--branch", branch,
                  "--name", name, "--prompt", prompt,
                  "--base", base_branch,
                  "--account", ao_acct]

    # D-44: snapshot the session ids BEFORE `ao spawn` so the evidence
    # diff afterwards binds only a session this spawn created — a
    # preexisting session on the dedicated branch (foreign squatter,
    # stale residue) is never launch evidence. A snapshot failure means
    # no baseline and no spawn: provably nothing launched by us, so
    # the claim is undone like a pre-exec failure.
    try:
        before_ids = _session_ids(ao_project)
    except ScopePilotError as e:
        _undo_claim(conn, att, target_id,
                    f"pre-spawn session snapshot failed: {e}", now)
        raise

    # Persist the baseline BEFORE the spawn runs so the detection tick
    # can replay the same novelty rule after a coordinator restart:
    # only ids absent from this snapshot are launch evidence, and a
    # NULL-handle attempt with no snapshot provably launched nothing.
    with tx(conn):
        record_event(conn, "ao.spawn_snapshot", "coordinator",
                     project_id=att["project_id"], attempt_id=target_id,
                     payload=json.dumps(
                         {"branch": branch, "harness": chosen_harness,
                          "ao_project": ao_project,
                          "before_ids": sorted(before_ids)}), now=now)

    def register_child(pid):
        start = _proc_start(pid)
        pid_ns = _pid_ns_link(pid)
        if start is None or pid_ns is None:
            raise ScopePilotError("cannot establish AO spawn process identity")
        with tx(conn):
            cur = conn.execute(
                "UPDATE ao_spawn_lock SET spawn_pid=?, spawn_start=?,"
                " spawn_pid_ns=? WHERE attempt_id=?",
                (pid, start, pid_ns, target_id))
            if cur.rowcount != 1:
                raise ScopePilotError("AO spawn lock disappeared before launch")

    try:
        run_ao(spawn_argv, timeout=120, on_spawn=register_child)
    except ScopePilotError as e:
        if getattr(e, "pre_exec", False):
            # The ao process was never started: provably no session.
            _undo_claim(conn, att, target_id, str(e), now)
        else:
            # Post-exec ambiguous (non-zero exit, timeout, other
            # subprocess error): the daemon may have created a session.
            # Quarantine retains slots until evidence resolves it.
            _quarantine(conn, att, target_id, str(e), now,
                        retain_lock=getattr(e, "retain_spawn_lock", False))
        raise

    # AC-2: rc==0 but AO 0.15.6 has NO documented spawn stdout schema —
    # stdout is never parsed. The session id comes only from the
    # documented `ao session ls` row on this attempt's dedicated
    # branch that is NEW relative to the pre-spawn snapshot; zero or
    # multiple new matches is an ambiguous response → quarantine,
    # holding the slots (the tick warns; the operator binds it with
    # `ao resolve`).
    try:
        session_id = _spawn_evidence(ao_project, branch, chosen_harness,
                                     before_ids)
    except ScopePilotError as e:
        _quarantine(conn, att, target_id, str(e), now)
        raise

    with tx(conn):
        # The detection tick never binds — a CAS miss here means the
        # attempt genuinely left 'running' (stop/revoke/handoff raced
        # the spawn) OR the operator's `ao resolve` already bound this
        # same session: the first is unowned evidence, the second is
        # a recorded resolution — distinguishable by the handle now
        # on the row (F11/F12/F14). Either way the listing is
        # resolved, so the project's spawn lock frees in this same
        # transaction (D-58).
        _clear_spawn_lock(conn, target_id)
        cur = conn.execute(
            "UPDATE attempts SET external_handle=?, heartbeat_at=?,"
            " updated_at=? WHERE attempt_id=? AND state='running'"
            " AND external_handle IS NULL",
            (session_id, now, str(now), target_id))
        recorded = cur.rowcount == 1
        if not recorded:
            already = conn.execute(
                "SELECT state, external_handle FROM attempts"
                " WHERE attempt_id=?", (target_id,)).fetchone()
            if (already is not None
                    and already["external_handle"] == session_id):
                # `ao resolve` bound the very session this listing
                # selected while the spawn was in flight — the outcome
                # is recorded; no orphan to report. Keep whatever
                # state the operator resolution left (running or
                # quarantined-with-handle).
                conn.execute(
                    "UPDATE dispatch_intents SET status='launched'"
                    " WHERE attempt_id=? AND status='pending'",
                    (target_id,))
                return {"attempt_id": target_id,
                        "source_attempt_id": attempt_id,
                        "session_id": session_id,
                        "state": already["state"],
                        "project_id": ao_project,
                        "harness": chosen_harness, "branch": branch,
                        "base_branch": base_branch, "account_id": acct,
                        "ao_account": ao_acct}
        if recorded:
            conn.execute(
                "UPDATE dispatch_intents SET status='launched'"
                " WHERE attempt_id=?", (target_id,))
            record_event(conn, "attempt.running", "coordinator",
                         project_id=att["project_id"],
                         attempt_id=target_id,
                         payload=json.dumps(
                             {"handle": session_id, "account_id": acct,
                              "ao_account": ao_acct}),
                         now=now)
        else:
            # Recorded in its own committed tx — the orphan event must
            # survive the Conflict we raise next. A non-terminal attempt
            # (e.g. decision-parked mid-spawn) quarantines holding its
            # slots: an unrecorded live session exists, so only the
            # operator's `ao resolve` may end the hold.
            record_event(
                conn, "ao.session_orphaned", "coordinator",
                project_id=att["project_id"], attempt_id=target_id,
                payload=json.dumps(
                    {"session_id": session_id, "account_id": acct,
                     "ao_account": ao_acct}),
                now=now)
            conn.execute(
                "UPDATE attempts SET state='quarantined', updated_at=?"
                " WHERE attempt_id=? AND state IN"
                " ('reserved','running','waiting_decision','cancelling')",
                (str(now), target_id))
    if not recorded:
        raise Conflict(
            f"attempt {target_id} left 'running' before AO session "
            f"{session_id} could be recorded; the live session id "
            "is in the ao.session_orphaned event")

    return {"attempt_id": target_id, "source_attempt_id": attempt_id,
            "session_id": session_id, "state": "running",
            "project_id": ao_project, "harness": chosen_harness,
            "branch": branch, "base_branch": base_branch,
            "account_id": acct, "ao_account": ao_acct}


def _spawn_evidence(ao_project, branch, harness, before_ids):
    """The documented success evidence for `ao spawn` (D-44): exactly
    one NEW live session ``ao session ls`` reports on this attempt's
    dedicated ``--branch`` running the bound harness — new meaning its
    id was absent from the pre-spawn snapshot ``before_ids``, so a
    session that predates the spawn is never evidence. Returns the
    session id, or raises ScopePilotError when zero or multiple new
    rows match — the caller quarantines, holding the slots."""
    try:
        matches = {s["id"] for s in _session_ls(ao_project)
                   if s.get("branch") == branch
                   and s.get("harness") == harness
                   and not s.get("isTerminated")
                   and s.get("role") != "orchestrator"
                   and s.get("id")
                   and s["id"] not in before_ids}
    except ScopePilotError as e:
        raise ScopePilotError(
            "ao spawn exited 0 but the session evidence check "
            f"(ao session ls) failed: {e}")
    if len(matches) == 1:
        return matches.pop()
    raise ScopePilotError(
        "ao spawn returned but ao session ls shows "
        f"{len(matches)} NEW live session(s) on branch {branch} with "
        f"harness {harness}; outcome ambiguous")


def _launch_eligibility(conn, att, account_id, attempt_id, now):
    """accounts.eligibility for the launch, tolerating the slot an
    already-reserved or already-claimed attempt holds on its own
    account."""
    reason = accounts.eligibility(
        conn, account_id, project_id=att["project_id"], role=att["role"],
        backend=att["backend"], now=now or 0)
    if reason is None:
        return
    if reason == "capacity-full":
        held = conn.execute(
            "SELECT 1 FROM account_slots WHERE account_id=?"
            " AND attempt_id=?", (account_id, attempt_id)).fetchone()
        if held:
            return  # its own claim already holds the slot
    raise Conflict(f"account {account_id} not eligible: {reason}")


def _claim_reserved(conn, attempt_id, account_id, now, *, ao_project=None):
    """Atomically move a reserved attempt to running, keeping the
    account and worker slots the reservation already holds and
    re-validating state, fence, grant and eligibility inside the SAME
    transaction so a concurrent caller cannot act on stale state (F1).

    ``ao_project`` is the AO project ``ao spawn --project`` will target
    (the --project override, defaulting to the attempt's ScopePilot
    project) — the spawn lock keys on it, NOT on att['project_id']:
    two attempts in different ScopePilot projects spawning into the
    SAME AO project must serialize (D-58/C1)."""
    with tx(conn):
        att = conn.execute(
            "SELECT * FROM attempts WHERE attempt_id=?", (attempt_id,)
        ).fetchone()
        if att is None:
            raise NotFound(f"attempt {attempt_id}")
        if att["state"] != "reserved":
            raise Conflict(
                f"attempt {attempt_id} is {att['state']}, not reserved")
        _assert_current_fence(conn, att)
        _launch_eligibility(conn, att, account_id, attempt_id, now)
        held = conn.execute(
            "SELECT COUNT(*) FROM account_slots WHERE attempt_id=?",
            (attempt_id,)).fetchone()[0]
        if not held:
            raise Conflict(
                f"reserved attempt {attempt_id} holds no account slot")
        if att["role"] == "worker":
            wheld = conn.execute(
                "SELECT COUNT(*) FROM worker_slots WHERE attempt_id=?",
                (attempt_id,)).fetchone()[0]
            if not wheld:
                raise Conflict(
                    f"reserved worker attempt {attempt_id} holds no "
                    "worker slot")
        # D-58/C1: take the per-AO-project spawn lock in the SAME
        # transaction as the reserved->running claim — at most one
        # `ao spawn` per AO project is ever in flight. The lock keys
        # on the AO project actually passed to `ao spawn --project`
        # (the override, not the attempt's ScopePilot project): two
        # ScopePilot projects pointing at the same AO project
        # serialize, different AO projects run concurrently. A lock
        # row held by ANOTHER attempt rolls this tx back and the
        # caller waits for it to free.
        lock_project = ao_project or att["project_id"]
        held = conn.execute(
            "SELECT attempt_id FROM ao_spawn_lock WHERE project_id=?",
            (lock_project,)).fetchone()
        if held is not None and held["attempt_id"] != attempt_id:
            raise _SpawnLockHeld(lock_project, held["attempt_id"])
        owner_pid = os.getpid()
        owner_start = _proc_start(owner_pid)
        owner_pid_ns = _pid_ns_link("self")
        if owner_start is None or owner_pid_ns is None:
            raise Conflict("cannot establish spawn coordinator identity")
        # boot_id is the kernel boot the lock is created under (D-98),
        # recorded BEFORE the spawn runs — a later different boot_id is
        # the only reboot evidence that can ever release the row.
        conn.execute(
            "INSERT OR IGNORE INTO ao_spawn_lock"
            " (project_id, attempt_id, claimed_at, owner_pid, owner_start,"
            " owner_pid_ns, boot_id)"
            " VALUES (?,?,?,?,?,?,?)",
            (lock_project, attempt_id, str(now), owner_pid, owner_start,
             owner_pid_ns, _kernel_boot_id()))
        conn.execute(
            "UPDATE attempts SET account_id=?, external_handle=NULL,"
            " state='running', heartbeat_at=?, updated_at=?"
            " WHERE attempt_id=? AND state='reserved'",
            (account_id, now, str(now), attempt_id))
        conn.execute(
            "UPDATE tasks SET status='in_progress' WHERE task_id=?"
            " AND task_revision=?",
            (att["task_id"], att["task_revision"]))
        record_event(conn, "attempt.attached", "coordinator",
                     project_id=att["project_id"], attempt_id=attempt_id,
                     payload=json.dumps({"session": None,
                                         "account_id": account_id,
                                         "via": "reserved-claim"}),
                     now=now)


def _restore_claim_marker(conn, att, target_id, now):
    """A failed claim left the attempt in its pre-claim state: clear the
    CAS runner marker so a later spawn-worker can retry. Guarded by the
    pre-claim state so a concurrent attach is never clobbered."""
    pre_state = att["state"]
    with tx(conn):
        conn.execute(
            "UPDATE attempts SET runner=? WHERE attempt_id=?"
            " AND state=? AND runner=?",
            (att["runner"], target_id, pre_state, _AO_RUNNER))


def _post_claim_eligibility(conn, att, target_id, account_id, now):
    """Re-verify eligibility inside a transaction AFTER the slot claim
    and BEFORE launch (F10). The attempt must still be running; the
    eligibility check reads the same snapshot the claim committed."""
    with tx(conn):
        cur = conn.execute(
            "SELECT state FROM attempts WHERE attempt_id=?",
            (target_id,)).fetchone()
        if cur is None or cur["state"] != "running":
            raise Conflict(
                f"attempt {target_id} is no longer running")
        _assert_current_fence(conn, att)
        _launch_eligibility(conn, att, account_id, target_id, now)


def _assert_current_fence(conn, att):
    """AC-1: the attempt's fence must still be the task's active_fence —
    a stop/handoff/revoke between the pre-check and the claim bumped it,
    and spawning a superseded attempt would hand a worker authority it
    no longer holds."""
    row = conn.execute(
        "SELECT active_fence FROM tasks WHERE task_id=? AND"
        " task_revision=?",
        (att["task_id"], att["task_revision"])).fetchone()
    if att["fence"] is None or row is None \
            or row["active_fence"] != att["fence"]:
        raise FenceError(
            f"attempt {att['attempt_id']} holds stale fence "
            f"{att['fence']} (active fence is "
            f"{None if row is None else row['active_fence']})")


def _undo_claim(conn, att, target_id, reason, now):
    """Roll back a claim when nothing was (or will be) launched: the
    attempt keeps its reservation slots and returns to 'reserved'.
    Guarded on the attempt still being 'running' — an externally stopped
    attempt is left alone (nothing launched). The project's spawn lock
    is freed in the same transaction (D-58): pre-exec and pre-spawn
    snapshot failures provably launched no session, so the lock's
    protection is done."""
    with tx(conn):
        _clear_spawn_lock(conn, target_id)
        cur = conn.execute(
            "SELECT state FROM attempts WHERE attempt_id=?",
            (target_id,)).fetchone()
        if cur is None:
            return
        if cur["state"] != "running":
            record_event(
                conn, "ao.claim_undo_skipped", "coordinator",
                project_id=att["project_id"], attempt_id=target_id,
                payload=json.dumps(
                    {"state": cur["state"], "reason": reason}), now=now)
            return
        conn.execute(
            "UPDATE dispatch_intents SET status='abandoned'"
            " WHERE attempt_id=?", (target_id,))
        conn.execute(
            "UPDATE attempts SET state='reserved',"
            " external_handle=NULL, runner=?, updated_at=?"
            " WHERE attempt_id=?",
            (att["runner"], str(now), target_id))
        conn.execute(
            "UPDATE tasks SET status='reserved' WHERE task_id=?"
            " AND task_revision=?",
            (att["task_id"], att["task_revision"]))
        record_event(conn, "attempt.launch_failed", "coordinator",
                     project_id=att["project_id"], attempt_id=target_id,
                     payload=json.dumps({"error": reason}), now=now)


def _quarantine(conn, att, target_id, error, now, *, retain_lock=False):
    """Ambiguous spawn outcome: keep slots until evidence resolves the
    attempt (quarantine invariant) and record ``ao.spawn_ambiguous``
    (D-44) — post-exec failure, unreachable or inconclusive session
    evidence are all the same unknown outcome. Guarded on non-terminal
    states — an attempt stopped concurrently is left as the operator
    set it, while a decision-parked one still quarantines (a session
    may exist, so a parked NULL-handle attempt must never be
    releasable). Retain the lock when the child may still be alive;
    otherwise the quarantined-NULL release guard owns the slot hold."""
    with tx(conn):
        if not retain_lock:
            _clear_spawn_lock(conn, target_id)
        cur = conn.execute(
            "UPDATE attempts SET state='quarantined', updated_at=?"
            " WHERE attempt_id=? AND state IN"
            " ('reserved','running','waiting_decision','cancelling')",
            (str(now), target_id))
        if cur.rowcount:
            record_event(conn, "attempt.quarantined", "coordinator",
                         project_id=att["project_id"],
                         attempt_id=target_id,
                         payload=json.dumps({"error": error}), now=now)
        record_event(conn, "ao.spawn_ambiguous", "coordinator",
                     project_id=att["project_id"], attempt_id=target_id,
                     payload=json.dumps({"error": error}), now=now)


def _kill_unresolved(conn, att, error, now):
    """A recorded AO session could not be confirmed dead (D-44): a live
    attempt quarantines retaining its slots; an already-terminal
    attempt has no slots left to hold, so the failure is event-only."""
    live = ",".join("?" * len(_QUIET_ATTEMPT_STATES))
    with tx(conn):
        cur = conn.execute(
            f"UPDATE attempts SET state='quarantined', updated_at=?"
            f" WHERE attempt_id=? AND state IN ({live})",
            (str(now), att["attempt_id"], *_QUIET_ATTEMPT_STATES))
        if cur.rowcount:
            _ensure_quarantined_slots(conn, att)
            record_event(
                conn, "attempt.quarantined", "coordinator",
                project_id=att["project_id"],
                attempt_id=att["attempt_id"],
                payload=json.dumps({"error": error}), now=now)
        record_event(
            conn, "ao.session_kill_unresolved", "coordinator",
            project_id=att["project_id"], attempt_id=att["attempt_id"],
            payload=json.dumps(
                {"session_id": att["external_handle"],
                 "error": error}), now=now)


def ensure_session_dead(conn, attempt_id, *, now=None):
    """D-44 kill-then-confirm for a recorded AO session: invoke
    ``ao session kill <id>`` and then REQUIRE ``ao session ls`` to
    show the session absent or terminated before returning True.

    On ANY kill failure (D-44 literal — even when a later listing
    happens to show the session gone), a still-listed live session, or
    a failed confirmation listing, the attempt is quarantined
    (retaining its slots) and Conflict is raised — the caller must NOT
    release capacity a live session may still use. Attempts without a
    recorded AO handle return True immediately."""
    att = conn.execute(
        "SELECT * FROM attempts WHERE attempt_id=?", (attempt_id,)
    ).fetchone()
    if att is None:
        raise NotFound(f"attempt {attempt_id}")
    session_id = att["external_handle"]
    if att["backend"] != "ao":
        return True
    if session_id is None:
        # F15/D-58: EVERY NULL-handle AO attempt routes through the
        # unresolved-spawn contract — a recorded session is ensured
        # dead, an unclaimed attempt provably launched nothing, and a
        # claimed one is refused to operator `ao resolve` (a parked
        # decision/cancel attempt carries an unresolved spawn too).
        # Unclaimed, reserved and terminal attempts return early
        # inside.
        return ensure_no_live_session(conn, attempt_id, now=now)
    snap = _spawn_snapshot(conn, attempt_id)
    project_id = (snap or {}).get("ao_project") or att["project_id"]
    try:
        run_ao(["session", "kill", session_id, "--project",
                project_id])
    except ScopePilotError as e:
        # D-44 literal: a kill that FAILED is unresolved — the listing
        # is not consulted as a substitute for a successful kill.
        _kill_unresolved(
            conn, att, f"ao session kill failed: {e}", now)
        raise Conflict(
            f"attempt {attempt_id}: ao session kill {session_id} "
            f"failed ({e}); the attempt is quarantined retaining "
            "its slots")
    try:
        rows = _session_ls(project_id)
    except ScopePilotError as e:
        _kill_unresolved(conn, att, str(e), now)
        raise Conflict(
            f"attempt {attempt_id}: ao session ls could not confirm "
            f"session {session_id} dead after ao session kill "
            f"(ls: {e}); the attempt is "
            "quarantined retaining its slots")
    live = [s for s in rows
            if s.get("id") == session_id
            and not s.get("isTerminated")]
    if live:
        _kill_unresolved(
            conn, att, f"session {session_id} still listed live "
            "after ao session kill", now)
        raise Conflict(
            f"attempt {attempt_id}: AO session {session_id} is still "
            "live after ao session kill; the attempt is quarantined "
            "retaining its slots")
    record_event(
        conn, "ao.session_dead", "coordinator",
        project_id=project_id, attempt_id=attempt_id,
        payload=json.dumps(
            {"session_id": session_id,
             "confirmed_via": "ao session ls"}), now=now)
    return True


def ensure_no_live_session(conn, attempt_id, *, now=None):
    """F7/D-44/D-58: a release path (account revoke, decision ask, or an
    attempt stop on a decision-parked attempt) must not free an AO
    attempt's slots while a session its spawn may have created can
    still be live — or still be CREATED. A recorded handle is ensured
    dead via ``ensure_session_dead``; a claimed attempt (``runner ==
    'ao'``) with a NULL handle is an UNRESOLVED SPAWN: this function
    quarantines it in one transaction (revoking the fence while it is
    still ours and re-binding any stripped slots) and REFUSES with
    Conflict — operator resolution via ``scopepilot ao resolve``
    replaces the old kill-novel-sessions guessing (D-58). A claimed
    attempt with NO persisted ``ao.spawn_snapshot`` is quarantined the
    same way wherever it is encountered — that is the claim->snapshot
    crash window, not proof that nothing launched (F16).

    An attempt spawn_worker never claimed (``runner != 'ao'`` — no
    snapshot can exist either, since the snapshot is persisted between
    claim and spawn) provably launched nothing — unknown sessions stay
    warning-only (AC-4). A 'reserved' or terminal attempt likewise
    launched nothing or is already resolved."""
    att = conn.execute(
        "SELECT * FROM attempts WHERE attempt_id=?", (attempt_id,)
    ).fetchone()
    if att is None:
        raise NotFound(f"attempt {attempt_id}")
    if att["backend"] != "ao" or att["state"] == "reserved":
        return True
    if att["external_handle"] is not None:
        return ensure_session_dead(conn, attempt_id, now=now)
    if att["state"] in _TERMINAL_ATTEMPT_STATES:
        return True
    if att["runner"] != _AO_RUNNER:
        return True
    bound = None
    with tx(conn):
        cur = conn.execute(
            "SELECT state, external_handle FROM attempts"
            " WHERE attempt_id=?", (attempt_id,)).fetchone()
        if cur is None or cur["state"] in _TERMINAL_ATTEMPT_STATES:
            return True  # resolved concurrently — nothing left to hold
        bound = cur["external_handle"]
        if bound is None:
            if _fence_current(conn, att):
                # revoke submission authority while it is still ours —
                # mirrors scheduler.stop_attempt's in-flight quarantine
                _bump_task_fence(
                    conn, att["task_id"], att["task_revision"], now)
            chg = conn.execute(
                "UPDATE attempts SET state='quarantined', updated_at=?"
                " WHERE attempt_id=? AND state<>'quarantined'",
                (str(now), attempt_id))
            _ensure_quarantined_slots(conn, att)
            if chg.rowcount:
                record_event(
                    conn, "attempt.quarantined", "coordinator",
                    project_id=att["project_id"], attempt_id=attempt_id,
                    payload=json.dumps(
                        {"reason": "release requested while the AO "
                                   "spawn outcome is unresolved",
                         "spawn_snapshot": _spawn_snapshot(
                             conn, attempt_id) is not None}), now=now)
    if bound is not None:
        # An `ao resolve` bind interleaved between the read and the
        # transaction — the now-recorded session is still live; route
        # the recorded-session contract (kill + confirm) instead.
        return ensure_session_dead(conn, attempt_id, now=now)
    raise Conflict(
        f"attempt {attempt_id}: AO spawn outcome is unresolved — the "
        "attempt is quarantined retaining its slots and the release is "
        f"refused; resolve it with `scopepilot ao resolve {attempt_id}`")


def stop_session(conn, attempt_id, *, now=None, final_state="stopped"):
    """The recorded-session stop contract (D-44): for an AO attempt
    with a recorded session id, ``ao session kill`` must run and
    ``ao session ls`` must confirm the session gone BEFORE the
    reservation is released — see ensure_session_dead. Kill failure
    or a still-listed session quarantines, retaining slots, and
    raises (no release).

    Every other attempt delegates to scheduler.stop_attempt — an AO
    spawn still in flight (running, no recorded handle) is ambiguous
    and quarantines there (F1), and non-AO backends keep their own
    runner-based stop semantics."""
    att = conn.execute(
        "SELECT * FROM attempts WHERE attempt_id=?", (attempt_id,)
    ).fetchone()
    if att is None:
        raise NotFound(f"attempt {attempt_id}")
    if att["backend"] != "ao":
        return stop_attempt(conn, attempt_id, now=now,
                            final_state=final_state)
    if att["external_handle"] is None:
        # F7/F15/D-58: any NULL-handle AO attempt routes through the
        # unresolved-spawn contract first — a claimed attempt is
        # quarantined holding its slots and the stop REFUSES to
        # operator `ao resolve` (scheduler.stop_attempt would release
        # or quarantine a state it cannot prove launched nothing);
        # unclaimed, reserved and terminal attempts return early
        # inside and keep their normal stop semantics.
        ensure_no_live_session(conn, attempt_id, now=now)
        return stop_attempt(conn, attempt_id, now=now,
                            final_state=final_state)
    ensure_session_dead(conn, attempt_id, now=now)
    if att["state"] in _TERMINAL_ATTEMPT_STATES:
        return  # already terminal; the leaked session was killed above
    with tx(conn):
        cur = conn.execute(
            "SELECT state FROM attempts WHERE attempt_id=?",
            (attempt_id,)).fetchone()
        if (cur is None
                or cur["state"] in _TERMINAL_ATTEMPT_STATES):
            return  # resolved concurrently; never re-release
        if _fence_current(conn, att):
            # revoke submission authority only while this attempt still
            # holds the fence (mirrors scheduler.stop_attempt)
            _bump_task_fence(
                conn, att["task_id"], att["task_revision"], now)
        _release_and_finish(conn, attempt_id, final_state, now)
        _recycle_task_if_unclaimed(
            conn, att["task_id"], att["task_revision"], attempt_id)
        record_event(
            conn, "ao.session_stopped", "coordinator",
            project_id=att["project_id"], attempt_id=attempt_id,
            payload=json.dumps(
                {"session_id": att["external_handle"],
                 "final_state": final_state}), now=now)


def _proc_start(pid):
    """Linux start ticks, robust to spaces and parentheses in comm."""
    try:
        with open(f"/proc/{pid}/stat", encoding="ascii") as f:
            stat = f.read()
        return str(int(stat[stat.rindex(")") + 2:].split()[19]))
    except (OSError, ValueError, IndexError):
        return None


def _pid_ns_link(pid):
    """The pid namespace a process lives in, as the kernel reports it
    through ``/proc/<pid>/ns/pid`` ('pid:[inode]' form; ``pid`` may be
    ``"self"``). None when procfs cannot identify it."""
    try:
        return os.readlink(f"/proc/{pid}/ns/pid")
    except OSError:
        return None


def _resolver_pid_ns():
    """The resolver's own pid namespace — kept a separate seam from the
    claim-side reads so a different or missing view is distinguishable
    in tests (F6)."""
    return _pid_ns_link("self")


def _self_mountinfo():
    """The resolver's ``/proc/self/mountinfo`` lines — read ONCE so a
    mount appearing between two reads can never split the evidence a
    view proof is computed from. None when the table is unreadable —
    an unproven view."""
    try:
        with open("/proc/self/mountinfo", encoding="ascii") as f:
            return f.readlines()
    except OSError:
        return None


def _proc_mount_options(lines):
    """Super options of the procfs mounted at exactly ``/proc`` — the
    mountpoint every procfs read in this module goes through. The last
    matching mountinfo entry wins (overmounts). The mount root must be
    the filesystem root (``/``): a procfs subtree bind-mounted over
    ``/proc`` (a single task dir, ``/proc/sys``, ...) is a restricted
    view, not the real mount. None when the /proc mount cannot be
    identified as a root procfs at all — an unproven view."""
    if lines is None:
        return None
    opts = None
    for line in lines:
        fields = line.split()
        if len(fields) < 6 or fields[4] != "/proc":
            continue
        # the newest mountpoint over /proc must itself qualify — a
        # later non-procfs overmount or subtree bind makes the whole
        # view unproven rather than inheriting the covered mount's
        # options
        opts = None
        if fields[3] != "/":
            continue
        try:
            sep = fields.index("-")
        except ValueError:
            continue
        if sep + 3 >= len(fields) or fields[sep + 1] != "proc":
            continue
        opts = fields[sep + 3].split(",")
    return opts


# kernel seq_escape() writes ' ', '\\t', '\\n' and '\\\\' as octal
_MOUNTINFO_ESCAPES = re.compile(r"\\([0-7]{3})")


def _proc_view_obstructed(lines):
    """True when the ``/proc`` view cannot be trusted to expose every
    task dir of its pid namespace — a missing ``/proc/<pid>`` must be
    authoritative death evidence, so anything that can conceal or
    forge a task dir fails closed (F6):

    - a mount whose mountpoint is ``/proc/<pid>`` or below it — a
      descendant overlay shadows that task's entries (stat, ns links)
      while the whole-procfs root mount, the NSpid proof and the
      namespace inode check all still pass;
    - a SECOND mount over ``/`` — a covered mount still appears in
      the table while lookups traverse the covering tree;
    - a ``/proc`` or descendant mountpoint carrying kernel octal
      escapes — its path cannot be compared safely;
    - an unreadable table or a malformed row — an unproven view.

    Mounts under ``/proc`` that cannot alias a task dir — non-numeric,
    unescaped paths like ``/proc/sys/fs/binfmt_misc`` — do not
    obstruct: no lookup for ``/proc/<pid>`` traverses them."""
    if lines is None:
        return True
    root_mounts = 0
    for line in lines:
        fields = line.split()
        try:
            sep = fields.index("-")
        except ValueError:
            return True
        if sep < 6 or sep + 3 >= len(fields):
            return True
        root, raw_mp = fields[3], fields[4]
        mp = _MOUNTINFO_ESCAPES.sub(
            lambda m: chr(int(m.group(1), 8)), raw_mp)
        if mp == "/proc" or mp.startswith("/proc/"):
            if "\\" in raw_mp or "\\" in root:
                return True
            if mp != "/proc" and mp[6:].split("/", 1)[0].isdigit():
                return True
        elif mp == "/":
            root_mounts += 1
    return root_mounts != 1


def _self_nspid():
    """The ``NSpid`` list of ``/proc/self/status``, read THROUGH the
    ``/proc`` mount being trusted: this task's pid in each pid
    namespace from that mount's namespace down to the task's own —
    exactly one entry only when the mount serves the task's own
    namespace. An ancestor procfs lists one number per ancestor level
    (multiple entries) even when this task coincidentally keeps the
    same numeric pid there; a mount this task is not a member of
    cannot serve the read at all. None when the mount cannot return a
    readable, parseable status for this task."""
    try:
        with open("/proc/self/status", encoding="ascii") as f:
            for line in f:
                if line.startswith("NSpid:"):
                    return [int(v) for v in line.split()[1:]]
    except (OSError, ValueError):
        pass
    return None


def _procfs_view_covers(recorded_ns):
    """D-98/F6: prove the resolver's ``/proc`` mount is a whole-procfs
    view of the pid namespace the lock recorded — only then is a
    missing ``/proc/<pid>`` authoritative death evidence. Coverage
    needs ALL of:

    - ``/proc/self/status`` ``NSpid`` has exactly ONE entry and it
      equals ``os.getpid()`` — the mount's namespace is this task's
      own (an ancestor or foreign procfs gives multiple, foreign or
      no numbers, including under a coincident numeric pid);
    - ``/proc/self/ns/pid``'s inode equals the lock writer's recorded
      inode — this task's own namespace IS the recorded one;
    - the mount at ``/proc`` is a whole-procfs root mount without a
      restrictive hidepid — a subtree bind or restricted mount can
      hide a live pid;
    - NOTHING obstructs the task dirs: no descendant overlay at
      ``/proc/<pid>`` or below it (a bind over a task dir conceals a
      LIVE task's stat/ns files while every check above still
      passes), no overmount of ``/`` (covered mounts stay listed
      while lookups traverse the covering tree), no escaped or
      malformed mountinfo paths — an uncertain view is never
      evidence.

    A different pid namespace, a foreign/ancestor procfs (coincident
    numeric pids included), a subtree bind, a restricted mount, a
    task-dir or ancestor overlay, an unreadable/malformed mountinfo,
    an unidentifiable view and a missing recorded namespace are all
    unproven → not covered."""
    if not recorded_ns:
        return False
    nspid = _self_nspid()
    if nspid is None or len(nspid) != 1 or nspid[0] != os.getpid():
        return False
    if _resolver_pid_ns() != recorded_ns:
        return False
    lines = _self_mountinfo()
    opts = _proc_mount_options(lines)
    if opts is None or _proc_view_obstructed(lines):
        return False
    for opt in opts:
        if opt.startswith("hidepid") and opt != "hidepid=0":
            return False
    return True


# The only operator remedy for a retained unknown-identity lock (D-89).
_LEGACY_OPERATOR_ACTION = (
    "reboot the host, or wait for the session to finish")


def _reboot_since_lock(lock):
    """D-98: the ONLY reboot evidence is a ScopePilot-recorded kernel
    boot identity compared with the CURRENT
    ``/proc/sys/kernel/random/boot_id`` — ``boot_id`` (recorded at lock
    creation, before spawn) takes precedence over ``observed_boot_id``
    (recorded the first time ScopePilot observed a lock without one).
    A different current id proves the recorded boot ended and every
    process from it is dead; an EQUAL id means no reboot since the
    record. An unreadable current id or no recorded id at all fails
    closed — no wall clock and no /proc/stat btime is ever consulted."""
    recorded = (dict(lock).get("boot_id")
                or dict(lock).get("observed_boot_id"))
    current = _kernel_boot_id()
    return bool(recorded and current and recorded != current)


def _process_alive(pid, start, pid_ns=None):
    """True ONLY when the recorded process is PROVEN alive: inside a
    procfs view proven to cover its recorded pid namespace, ``pid``
    resolves to a task whose own namespace inode is the recorded one
    and whose start ticks still match — the full recorded
    pid/start/namespace identity is still running. A reused or
    foreign task, an absent or unreadable entry, an unproven view and
    a malformed identity all return False — this function never
    proves death (that is _process_gone's job)."""
    try:
        pid = int(pid)
        expected = int(start)
        if pid <= 0 or expected < 0:
            return False
    except (TypeError, ValueError, OverflowError):
        return False
    if not _procfs_view_covers(pid_ns):
        return False
    # the task's OWN namespace inode must equal the recorded one —
    # a foreign task coincidentally sharing pid+start is not the
    # recorded process (and cannot prove it alive either)
    if _pid_ns_link(pid) != pid_ns:
        return False
    actual = _proc_start(pid)
    return actual is not None and int(actual) == expected


def _process_gone(pid, start, pid_ns=None):
    try:
        pid = int(pid)
        expected = int(start)
        if pid <= 0 or expected < 0:
            return False
    except (TypeError, ValueError, OverflowError):
        return False
    # Absence is death evidence ONLY inside a procfs view proven to
    # cover the pid namespace the identity was recorded in (F6): a
    # different or restricted view can hide a live process.
    if not _procfs_view_covers(pid_ns):
        return False
    try:
        with open(f"/proc/{pid}/stat", encoding="ascii") as f:
            stat = f.read()
        actual = int(stat[stat.rindex(")") + 2:].split()[19])
    except FileNotFoundError:
        return True  # absent inside a covering view — provably dead
    except (OSError, ValueError, IndexError):
        return False
    if actual != expected:
        return True   # pid reused — the recorded process exited
    # same pid+start ticks: the recorded identity is still running
    # UNLESS the task's own namespace differs — then a foreign task
    # shares the numbers and the recorded process is dead. An
    # unreadable namespace link leaves it unproven.
    ns = _pid_ns_link(pid)
    return ns is not None and ns != pid_ns


def _observe_lock_boot(conn, lock):
    """D-98: a lock carrying no ScopePilot-recorded boot identity gets
    the CURRENT kernel ``boot_id`` written as ``observed_boot_id`` the
    first time ScopePilot observes it — it may release only after a
    LATER boot change. An unreadable current boot_id records nothing
    and the lock stays held. Returns the row as now recorded (the row
    may be gone if it resolved concurrently)."""
    if lock is None or lock["boot_id"] or lock["observed_boot_id"]:
        return lock
    boot = _kernel_boot_id()
    if not boot:
        return lock
    conn.execute(
        "UPDATE ao_spawn_lock SET observed_boot_id=? WHERE attempt_id=?"
        " AND boot_id IS NULL AND observed_boot_id IS NULL",
        (boot, lock["attempt_id"]))
    return conn.execute(
        "SELECT * FROM ao_spawn_lock WHERE attempt_id=?",
        (lock["attempt_id"],)).fetchone()


def _check_resolve_lock(lock, attempt_id, now):
    """D-71/D-89/D-97/D-98 evidence gate for ``ao resolve``: refuse
    unless it is proven that no ``ao spawn`` for this lock can still
    be running. Lock AGE alone is never evidence.

    - KNOWN-LIVE identity comes FIRST (D-97/F7): a recorded
      coordinator or spawn child whose pid+start+namespace identity
      is proven alive inside a covering procfs view retains the lock
      before any reboot inference is consulted — reboot evidence can
      never override a process demonstrably running.
    - a host reboot established by a changed ScopePilot-recorded boot
      identity (D-98: ``boot_id`` at creation or ``observed_boot_id``
      at first sight, vs a readable different current kernel boot_id —
      never a wall clock, btime, or the caller-supplied claimed_at)
      proves every recorded process dead.
    - owner identity recorded: the coordinator process must be
      confirmed gone via /proc pid+start-time inside a procfs view
      proven to cover the recorded pid namespace; a recorded spawn
      child must be confirmed gone the same way (pid reuse is
      detected — a different start time proves the recorded process
      exited).
    - owner recorded, spawn identity NULL (the claim->register_child
      crash window): a confirmed-dead owner PROVES no ``ao`` process
      exists. The gated child only execs after the owner writes the
      gate byte, and that write happens only after the lock row
      records the child identity — a NULL spawn_pid means the byte
      was never written, so the child exited on pipe EOF without
      exec'ing.
    - owner identity NULL (a lock migrated from before process
      tracking): neither a gate nor a process identity is established;
      resolution needs the reboot evidence above — never an operator
      assertion, a timestamp, or a missing process. Such a lock stays
      held as ``legacy_unknown`` until a ScopePilot-recorded boot
      identity differs from the current one."""
    if lock is None:
        return
    owner_alive = (lock["owner_pid"] is not None
                   and _process_alive(lock["owner_pid"],
                                      lock["owner_start"],
                                      lock["owner_pid_ns"]))
    spawn_alive = (lock["spawn_pid"] is not None
                   and _process_alive(lock["spawn_pid"],
                                      lock["spawn_start"],
                                      lock["spawn_pid_ns"]))
    if owner_alive or spawn_alive:
        raise Conflict(
            f"attempt {attempt_id}: the recorded "
            f"{'coordinator' if owner_alive else 'spawn child'} "
            "process is still alive — the spawn may still be in "
            "flight; confirm it has exited before resolving")
    if _reboot_since_lock(lock):
        # The recorded boot ended — no process from it can still run.
        return
    if lock["owner_pid"] is not None:
        owner_gone = _process_gone(lock["owner_pid"], lock["owner_start"],
                                   lock["owner_pid_ns"])
    else:
        owner_gone = False
    if lock["spawn_pid"] is not None:
        spawn_gone = _process_gone(lock["spawn_pid"], lock["spawn_start"],
                                   lock["spawn_pid_ns"])
    else:
        # NULL spawn_pid means register_child never committed, so the
        # gate byte was never written — the gated child died with the
        # owner. For a migrated lock there is no evidence of a gate.
        spawn_gone = owner_gone
    if not (owner_gone and spawn_gone):
        if lock["owner_pid"] is None:
            raise Conflict(
                f"attempt {attempt_id}: spawn lock carries no process "
                "identity (claimed before process tracking landed) and "
                "no host reboot after its creation is established — "
                "legacy_unknown; operator action: "
                f"{_LEGACY_OPERATOR_ACTION}")
        raise Conflict(
            f"attempt {attempt_id}: spawn may still be in flight or "
            "process identity is unproven from this procfs view; "
            "confirm both processes have exited")


def _legacy_locks(conn, project_id):
    """D-89/D-98: unknown-identity spawn locks retained because no
    reboot since their record is established — surfaced in ``ao
    status`` so the operator sees the only recovery action. Reading
    them IS the first observation D-98 defines, so each row without a
    recorded boot identity gets observed_boot_id stamped here."""
    out = []
    for lock in conn.execute(
            "SELECT l.* FROM ao_spawn_lock l JOIN attempts a"
            " ON a.attempt_id=l.attempt_id WHERE a.project_id=?",
            (project_id,)):
        lock = _observe_lock_boot(conn, lock)
        if (lock is None or lock["owner_pid"] is not None
                or _reboot_since_lock(lock)):
            continue
        out.append({"attempt_id": lock["attempt_id"],
                    "project_id": lock["project_id"],
                    "claimed_at": lock["claimed_at"],
                    "status": "legacy_unknown",
                    "operator_action": _LEGACY_OPERATOR_ACTION})
    return out


def resolve_attempt(conn, attempt_id, *, session_id=None, none=False,
                    now=None):
    """D-58 decision 4: the operator ``scopepilot ao resolve`` seam —
    the ONLY way a lock-held or quarantined-NULL-handle AO attempt
    resolves (F18/A5). Eligibility: backend 'ao', no recorded session
    handle, and either 'quarantined' or holding the per-AO-project
    spawn lock — anything else is a Conflict.

    ``--session ID``: verify in a FRESH
    ``ao session ls --project P --json`` that ID is present, live,
    non-orchestrator, on the attempt's dedicated branch running the
    spawned harness, and ABSENT from the persisted
    ``ao.spawn_snapshot`` before_ids — then bind under CAS: resolve to
    'running' only while fence and account stay current, else keep
    'quarantined' with the handle recorded; the lock row is deleted in
    the same transaction. Any verification failure is a Conflict —
    nothing is written.

    ``--none``: the fresh listing must show ZERO sessions on the
    attempt's branch that are not proven to be its own — every role,
    every harness, baseline ids and terminated rows included (M9F
    AC-1).
    With a persisted snapshot the attempt's branch comes from it;
    a missing snapshot fails closed by deriving the branch from the
    attempt's recorded base/checkpoint — and refusing when neither
    exists. Then in ONE transaction the lock row is
    deleted, the attempt moves to 'stopped' and its slots release —
    the only path that frees a quarantined-NULL attempt's slots. An
    unproven live match is a Conflict naming the ids."""
    att = conn.execute(
        "SELECT * FROM attempts WHERE attempt_id=?", (attempt_id,)
    ).fetchone()
    if att is None:
        raise NotFound(f"attempt {attempt_id}")
    if att["backend"] != "ao":
        raise Conflict(
            f"attempt {attempt_id} is backend {att['backend']}, not ao")
    if att["external_handle"] is not None:
        raise Conflict(
            f"attempt {attempt_id} already has recorded session "
            f"{att['external_handle']} — nothing to resolve")
    if now is None:
        now = time.time()
    lock = conn.execute(
        "SELECT * FROM ao_spawn_lock WHERE attempt_id=?",
        (attempt_id,)).fetchone()
    if att["state"] != "quarantined" and lock is None:
        raise Conflict(
            f"attempt {attempt_id} is {att['state']} and holds no "
            "spawn lock — `ao resolve` applies only to a quarantined "
            "AO attempt or one holding the per-AO-project spawn lock")
    _mark_stale_spawn_locks(conn, att["project_id"], now)
    lock = _observe_lock_boot(conn, lock)
    _check_resolve_lock(lock, attempt_id, now)
    snap = _spawn_snapshot(conn, attempt_id)
    ao_project = ((snap or {}).get("ao_project")
                  or (lock["project_id"] if lock else None)
                  or att["project_id"])
    try:
        sessions = _session_ls(ao_project)
    except ScopePilotError as e:
        raise Conflict(
            f"attempt {attempt_id}: the verification listing "
            f"(ao session ls --project {ao_project}) failed: {e}")
    if none:
        return _resolve_none(conn, att, attempt_id, sessions, now)
    if not session_id:
        raise Conflict("resolve requires --session ID or --none")
    return _resolve_session(conn, att, attempt_id, session_id,
                            sessions, now)


def _resolve_session(conn, att, attempt_id, session_id, sessions, now):
    """`ao resolve --session`: verify the named session against a fresh
    listing and the persisted spawn snapshot, then bind it under CAS."""
    snap = _spawn_snapshot(conn, attempt_id)
    if snap is None or not snap["branch"]:
        raise Conflict(
            f"attempt {attempt_id}: no persisted ao.spawn_snapshot — "
            "the session's novelty cannot be verified; refusing "
            "--session (fail closed)")
    sess = next((s for s in sessions if s.get("id") == session_id), None)
    if sess is None:
        raise Conflict(
            f"session {session_id} is absent from the fresh "
            "`ao session ls`")
    if sess.get("isTerminated"):
        raise Conflict(f"session {session_id} is terminated")
    if sess.get("role") == "orchestrator":
        raise Conflict(
            f"session {session_id} is an orchestrator session — our "
            "spawn is --kind worker")
    if str(sess.get("branch") or "") != snap["branch"]:
        raise Conflict(
            f"session {session_id} is on branch {sess.get('branch')!r},"
            f" not the attempt's {snap['branch']!r}")
    if sess.get("harness") != snap["harness"]:
        raise Conflict(
            f"session {session_id} runs harness {sess.get('harness')},"
            f" not the spawned {snap['harness']}")
    if session_id in snap["before_ids"]:
        raise Conflict(
            f"session {session_id} is in the persisted pre-spawn "
            "snapshot — it predates this spawn and is not evidence")
    with tx(conn):
        cur = conn.execute(
            "SELECT state, external_handle FROM attempts"
            " WHERE attempt_id=?", (attempt_id,)).fetchone()
        lock = conn.execute(
            "SELECT * FROM ao_spawn_lock WHERE attempt_id=?",
            (attempt_id,)).fetchone()
        _check_resolve_lock(lock, attempt_id, now)
        locked = lock is not None
        if (cur is None or cur["external_handle"] is not None
                or (cur["state"] != "quarantined" and not locked)):
            raise Conflict(
                f"attempt {attempt_id} resolved concurrently "
                f"(state={None if cur is None else cur['state']})")
        other = conn.execute(
            "SELECT attempt_id FROM attempts WHERE external_handle=?"
            " AND attempt_id<>?", (session_id, attempt_id)).fetchone()
        if other is not None:
            raise Conflict(
                f"session {session_id} is already recorded on attempt "
                f"{other['attempt_id']} — refusing to bind it twice")
        resolve = (_fence_current(conn, att)
                   and _account_active(conn, att))
        conn.execute(
            "UPDATE attempts SET external_handle=?, heartbeat_at=?,"
            " state=?, updated_at=? WHERE attempt_id=?"
            " AND external_handle IS NULL",
            (session_id, now,
             "running" if resolve else "quarantined",
             str(now), attempt_id))
        # The listing is resolved — the bound session IS the spawn's
        # outcome — so the spawn lock frees in the same transaction.
        _clear_spawn_lock(conn, attempt_id)
        conn.execute(
            "UPDATE dispatch_intents SET status='launched'"
            " WHERE attempt_id=? AND status='pending'", (attempt_id,))
        if resolve:
            conn.execute(
                "UPDATE tasks SET status='in_progress' WHERE task_id=?"
                " AND task_revision=? AND active_fence=?",
                (att["task_id"], att["task_revision"], att["fence"]))
        record_event(conn, "ao.session_bound", "operator",
                     project_id=att["project_id"],
                     attempt_id=attempt_id,
                     payload=json.dumps(
                         {"session_id": session_id,
                          "via": "ao resolve",
                          "resolved": resolve}), now=now)
    return {"attempt_id": attempt_id, "resolution": "bound",
            "session_id": session_id,
            "state": "running" if resolve else "quarantined"}


def _resolve_none(conn, att, attempt_id, sessions, now):
    """`ao resolve --none`: the operator asserts the spawn produced no
    session — verified against a FRESH listing, then the attempt stops
    and its slots release in one transaction (the only release path a
    quarantined-NULL attempt has).

    M9F AC-1: --none refuses while ANY session on the attempt's branch
    is not proven to be the attempt's own — whatever its harness or
    its role, and whether or not its id is in the pre-spawn snapshot.
    Snapshot membership proves only that the row predates this spawn,
    never that it belongs to this attempt; an orchestrator-role row
    proves nothing either (a NULL-handle attempt has no own session, so
    EVERY same-branch row is unproven), including terminated rows."""
    unknown = [row["id"] for row in sessions
               if not row.get("branch", "").strip()
               or not row.get("harness", "").strip()]
    if unknown:
        raise Conflict(f"attempt {attempt_id}: unknown session rows {unknown}; refusing --none")
    snap = _spawn_snapshot(conn, attempt_id)
    if snap is not None and snap["branch"]:
        branch = snap["branch"]
    else:
        # Missing snapshot (the claim->snapshot crash window, F16):
        # derive the branch from the attempt's recorded provenance —
        # with no baseline every live same-branch row already counts
        # as unproven, so the check below stays identical.
        starting = att["checkpoint_sha"] or att["base_sha"]
        if not starting:
            raise Conflict(
                f"attempt {attempt_id}: no persisted ao.spawn_snapshot "
                "and no base/checkpoint SHA — the attempt's branch "
                "cannot be derived; refusing --none (fail closed)")
        branch = _worker_branch(attempt_id, starting)
    unproven = sorted(
        s["id"] for s in sessions
        if s.get("id")
        and str(s.get("branch") or "") == branch)
    if unproven:
        raise Conflict(
            f"attempt {attempt_id}: `ao session ls` lists "
            f"session(s) {unproven} on branch {branch} that are not "
            "proven to be this attempt's own — bind one with --session "
            "or kill it first; refusing --none")
    with tx(conn):
        cur = conn.execute(
            "SELECT state, external_handle FROM attempts"
            " WHERE attempt_id=?", (attempt_id,)).fetchone()
        lock = conn.execute(
            "SELECT * FROM ao_spawn_lock WHERE attempt_id=?",
            (attempt_id,)).fetchone()
        _check_resolve_lock(lock, attempt_id, now)
        locked = lock is not None
        if (cur is None or cur["external_handle"] is not None
                or (cur["state"] != "quarantined" and not locked)):
            raise Conflict(
                f"attempt {attempt_id} resolved concurrently "
                f"(state={None if cur is None else cur['state']})")
        _clear_spawn_lock(conn, attempt_id)
        # the spawn is resolved as 'nothing launched' — the pending
        # intent must die with it or _restore_pending_quarantines
        # would re-hold the freed slots
        conn.execute(
            "UPDATE dispatch_intents SET status='abandoned'"
            " WHERE attempt_id=? AND status='pending'", (attempt_id,))
        if _fence_current(conn, att):
            # revoke submission authority while it is still ours —
            # mirrors stop_attempt
            _bump_task_fence(
                conn, att["task_id"], att["task_revision"], now)
        conn.execute(
            "UPDATE attempts SET state='stopped', updated_at=?"
            " WHERE attempt_id=?", (str(now), attempt_id))
        # 'stopped' + NULL handle + no lock row: the D-58 release guard
        # no longer blocks this attempt — the operator's verified
        # listing IS the resolution
        release_slots(conn, attempt_id)
        if att["account_id"]:
            accounts.record_attempt_usage(conn, att, now)
        _recycle_task_if_unclaimed(
            conn, att["task_id"], att["task_revision"], attempt_id)
        record_event(conn, "ao.resolved", "operator",
                     project_id=att["project_id"], attempt_id=attempt_id,
                     payload=json.dumps({"resolution": "none"}), now=now)
    return {"attempt_id": attempt_id, "resolution": "none",
            "state": "stopped"}


def _ao_account(conn, chosen_harness, acct_row, ao_account):
    """Bind the recorded ScopePilot account to the account AO will run,
    or refuse BEFORE spawn (AC-1/F1). An AO launch may only charge a
    credential the enrolled ScopePilot account demonstrably claims.

    AO 0.15.6 documents ``ao spawn --account`` for Claude Code and Codex
    subscription accounts ONLY ("Claude Code or Codex account id to
    start on"); every other harness is refused outright — a
    self-declared ``ao:<harness>`` claim never demonstrates what the
    daemon charges.

    For the supported harnesses the ScopePilot account MUST declare its
    AO account id in credential_ref — the declared AO reference. An
    explicit --ao-account may only CONFIRM the enrolled id, never
    substitute for it. The claim must also be EXCLUSIVE (C2-2/C2-3):
    compared in canonical form, and competing while another account
    could launch on the credential (enabled, non-revoked, ``ao`` grant)
    OR still has a live AO attempt — disabling an account does not
    prove its running session ended. Otherwise two independently
    limited accounts would charge separate slots while launching on
    the same actual credential."""
    provider = _AO_ACCOUNT_PROVIDERS.get(chosen_harness)
    if provider is None:
        raise Conflict(
            f"ao spawn --account is documented for Claude Code and "
            f"Codex subscription accounts only; harness "
            f"{chosen_harness!r} has no documented per-session "
            "credential binding — refusing to launch on an "
            "unverifiable credential")
    enrolled = _normalize_credential_ref(acct_row["credential_ref"])
    if not enrolled or enrolled.startswith(("/", ".", "~")):
        raise Conflict(
            f"cannot bind an AO account for harness {chosen_harness}: "
            f"account {acct_row['account_id']} must declare its AO "
            "account id in credential_ref")
    if ao_account and _normalize_credential_ref(ao_account) != enrolled:
        raise Conflict(
            f"--ao-account {ao_account} does not match the enrolled AO "
            f"account of {acct_row['account_id']} ({enrolled})")
    _assert_exclusive_binding(conn, acct_row, enrolled)
    return enrolled


def _assert_exclusive_binding(conn, acct_row, credential_ref):
    """Refuse when another ScopePilot account's claim on the same AO
    credential could still be charged — two accounts must never charge
    separate slots to one actual credential (F3).

    References are compared in canonical form (C2-2): enrolled
    credential_refs are stored verbatim, so whitespace-equivalent
    declarations must match or the exclusivity check is trivially
    bypassed.

    A competing claim survives while the other account (C2-3):

    - is enabled, non-revoked and holds an ``ao`` grant — it could newly
      launch on the credential; OR
    - still has a live AO attempt — disabling or revoking the account
      does not establish that its already-running AO session ended, so
      the claim is retained until the attempt resolves.
    """
    ref = _normalize_credential_ref(credential_ref)
    others = conn.execute(
        "SELECT account_id, credential_ref, enabled, lifecycle"
        " FROM accounts WHERE account_id<>?",
        (acct_row["account_id"],)).fetchall()
    live_states = ",".join("?" * len(_LIVE_ATTEMPT_STATES))
    for other in others:
        if _normalize_credential_ref(other["credential_ref"]) != ref:
            continue
        competing = (
            other["enabled"] != 0 and other["lifecycle"] != "revoked"
            and conn.execute(
                "SELECT 1 FROM account_grants WHERE account_id=?"
                " AND backend='ao' LIMIT 1",
                (other["account_id"],)).fetchone() is not None)
        if not competing:
            competing = conn.execute(
                f"SELECT 1 FROM attempts WHERE account_id=?"
                f" AND backend='ao' AND state IN ({live_states})"
                " LIMIT 1",
                (other["account_id"], *_LIVE_ATTEMPT_STATES)
            ).fetchone() is not None
        if competing:
            raise Conflict(
                f"the AO credential {ref!r} is already bound to "
                f"ScopePilot account {other['account_id']}; refusing "
                "to charge a shared credential to two accounts")


def _ao_repo_path(conn, project_id):
    """The AO project's repository path — declared ScopePilot-side in
    ``projects.policy["ao_repo_path"]`` because the allowed AO runtime
    command set (spawn / session ls / session kill) exposes no project
    lookup. ``--base`` requires the attempt's verified ref materialized
    in the repository AO actually uses, so an undeclared path fails
    closed before any launch."""
    row = conn.execute(
        "SELECT policy FROM projects WHERE project_id=?",
        (project_id,)).fetchone()
    policy = json.loads(row["policy"]) if row and row["policy"] else {}
    path = policy.get("ao_repo_path")
    if not path:
        raise Conflict(
            f"project {project_id} does not declare policy "
            "'ao_repo_path' — the AO project's repository path is "
            "required to publish the attempt's verified base ref")
    return path


def _materialize_base(ao_repo_path, target_id, starting_sha):
    """Publish `refs/heads/scopepilot/<target_id>-base` at starting_sha in
    the AO project's repository so `ao spawn --base` starts the worker's
    branch at the verified SHA (F4). Fails closed when the repository or
    the SHA is unavailable — the worker is never started from the wrong
    commit. Returns the branch name."""
    repo = os.path.realpath(ao_repo_path) if ao_repo_path else None
    if not repo or not os.path.isdir(repo):
        raise ScopePilotError(
            f"AO project repository {ao_repo_path!r} is not an existing "
            "directory; cannot verify the attempt base")
    if not gitops.has_commit(repo, starting_sha):
        raise ScopePilotError(
            f"AO project repository {repo} does not contain attempt base "
            f"{starting_sha}; sync the repository or supply a checkpoint "
            "before spawning")
    base_branch = f"scopepilot/{target_id}-base"
    try:
        gitops.git("branch", "-f", base_branch, starting_sha, cwd=repo)
    except subprocess.CalledProcessError as e:
        raise ScopePilotError(
            f"could not publish base ref {base_branch} in {repo}: {e}")
    full = gitops.rev_parse_or_none(repo, starting_sha)
    if gitops.rev_parse_or_none(repo, base_branch) != full:
        raise ScopePilotError(
            f"base ref {base_branch} does not resolve to {starting_sha} "
            f"in {repo}")
    return base_branch
