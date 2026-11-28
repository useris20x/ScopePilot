"""Orchestrator.inc (AO) integration: make ScopePilot the orchestrating
agent of an AO project and spawn supervised worker sessions.

All AO CLI calls go through run_ao(); no ao internals are touched. Fencing,
slot and attach logic is reused from scopepilot.handoff/scheduler, never
duplicated.

Verified AO 0.15.6 CLI surface (binary: ~/.local/bin/ao, version 0.15.6
commit 65dfabd449b9, evidence captured 2026-11-28):

- ``ao project get <id> --json`` — CONFIRMED against the live daemon:
  ``{"status": "ok", "project": {"id": "...", "name": "...", "kind":
  "single_repo", "path": "/abs/repo/path", "repo": "<url>",
  "defaultBranch": "main", "agent": "claude-code", "config":
  {"containerReap": {}, "agentConfig": {}, "worker": {"agent": "devin",
  "agentConfig": {}}, "orchestrator": {"agent": "devin", "agentConfig":
  {}}, "trackerIntake": {}}}}``.
- ``ao agent ls --json`` — CONFIRMED live: ``{"supported": [{"id":
  "claude-code", "label": "Claude Code", "authStatus": "authorized"},
  ...]}``; authStatus values observed: "authorized", "unknown".
- ``ao account ls --json`` — CONFIRMED live: ``{"accounts": [{"id":
  "device-claude", "provider": "claude", "device": true, "kind":
  "subscription", "default": true, "signedIn": false, "loggedIn": true},
  {"id": "device-codex", "provider": "codex", ...}]}``. Only Claude Code
  and Codex subscription accounts exist (command help: "List Claude Code
  and Codex subscription accounts").
- ``ao project set-config <id> --orchestrator-agent <h>
  --orchestrator-rules-file <relpath> --json`` — CONFIRMED via --help:
  "Field flags change only the fields they name and keep the rest of the
  saved config". Field placement CONFIRMED from the installed binary and
  the Electron renderer source (resources/app.asar):
  ``--orchestrator-agent`` writes ``config.orchestrator.agent``
  (renderer maps the draft field ``orchestratorAgent`` into
  ``orchestrator: {agent, agentConfig}``); ``--orchestrator-rules-file``
  writes the TOP-LEVEL config key ``config.orchestratorRulesFile``
  (Go tag ``json:"orchestratorRulesFile,omitempty"``; the renderer reads
  the sibling key ``config.orchestratorRules`` at top level; NO
  ``json:"rulesFile"`` nested variant exists in the binary).
  ``--config-json <json>`` replaces the whole saved ``config`` object
  (used by disable to restore an exact snapshot).
- ``ao spawn --project <p> --kind worker --harness <h> --branch <b>
  --base <branch> --name <n> --prompt <text>`` — flags CONFIRMED via
  ``ao spawn --help`` (``--base`` starts the session branch from that
  branch in the project repository; ``--branch`` must be new). There is
  NO ``--json`` flag on spawn; output is the human line ``spawned
  session %s %q (%s)%s%s`` — format string CONFIRMED in the binary:
  ``spawned session <sessionId> "<name>" (<harness>)``.
- ``ao spawn --account <id>`` — CONFIRMED via --help: "Claude Code or
  Codex account id to start on, from ao account ls; empty uses the
  agent's default account". The binary carries
  ``AGENT_ACCOUNT_UNSUPPORTED``; other harnesses have no per-session
  account selection. Harnesses such as ``devin`` authenticate through
  the daemon's single per-agent credential store ("Devin API key",
  ``/agents/{agent}/auth/...`` API paths), so a devin spawn provably
  uses the one devin credential the daemon holds; we verify via
  ``ao agent ls`` that the harness's authStatus is "authorized" before
  launch (§6.3 "recheck the exact installed harness, daemon and auth
  state before launch").
- ``AO_DATA_DIR`` is honored for daemon data, but the CLI always
  discovers the daemon through ``~/.ao/running.json`` — a second daemon
  cannot run without mutating ~/.ao, so no isolated-daemon set-config
  roundtrip was performed. Field placement is evidenced by the binary's
  struct tags and the renderer source only (residual uncertainty noted).
"""

import copy
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

from . import accounts, gitops, handoff
from .db import record_event, tx
from .errors import Conflict, NotFound, ScopePilotError
from .scheduler import packet_digest, release_slots

RULES_TEMPLATE_PATH = (
    Path(__file__).parent / "templates" / "ao" / "SCOPEPILOT_ORCHESTRATOR.md")
DEFAULT_REPO_RULES_RELPATH = ".scopepilot/SCOPEPILOT_ORCHESTRATOR.md"

# Fallback rules content, identical to the packaged template at
# RULES_TEMPLATE_PATH. Wheels built without package-data still install a
# working orchestrator rules file (F7 is owned by the package task; this
# is belt-and-braces only).
DEFAULT_RULES_CONTENT = """\
# ScopePilot Orchestrator Rules

You are the orchestrator session for this project and you act as
**ScopePilot**, the coordinator that turns approved milestone plans into
verified, published work. Drive everything through the `scopepilot` CLI —
it is the system of record for contracts, dispatch, verification, gates
and publication. Orchestrator.inc (AO) supplies supervised sessions; it
does not replace ScopePilot authority.

## Task contracts and dispatch

- Define task contracts with `scopepilot task add`, approve milestone
  plans with `scopepilot plan approve`, and register mandatory checks
  with `scopepilot check define`.
- Dispatch eligible work with `scopepilot run start` and inspect it with
  `scopepilot run status`.

## Spawning worker sessions

Spawn worker sessions ONLY through one of:

- `scopepilot ao spawn-worker <ATTEMPT_ID>` — preferred; it binds the AO
  session to the fenced ScopePilot attempt.
- `ao spawn --kind worker --harness devin` — only for the registered
  project and starting branch the attempt specifies. Always use harness
  `devin` for workers.

Never spawn orchestrator-role sessions yourself, and never start workers
outside a ScopePilot attempt.

## Verification, gates and publication

- Collect worker candidates through `scopepilot attempt submit`.
- Run mandatory checks with `scopepilot check run` and validate ancestry
  and scope with `scopepilot submission verify`.
- Record review outcomes with `scopepilot gate verdict`.
- Integrate approved work with `scopepilot integrate`; accept and publish
  milestones with `scopepilot milestone accept` and `scopepilot publish`.
- Audit what happened with `scopepilot receipt`.

## Git ref discipline

- Never push outside `refs/scopepilot/*`
  (`refs/scopepilot/attempts/*`, `refs/scopepilot/checkpoints/*`).
- Coordinator-owned refs — `refs/heads/staging` and
  `refs/heads/accepted` — move ONLY through `scopepilot integrate` and
  `scopepilot milestone accept` / `scopepilot publish`. Do not update,
  force-push or delete them yourself.

## Asking the owner

Ask the owner ONLY for:

- a real design flaw in the approved plan, or
- spend above the project's spend limit (USD 0 by default).

Resolve routine implementation and technical questions autonomously, or
file them through `scopepilot decision ask` and apply the recorded
answer or default.
"""

# Harness -> AO subscription provider for `ao spawn --account`
# (AO 0.15.6: subscription accounts exist only for Claude Code and Codex;
# `ao account ls` reports provider "claude" for harness claude-code).
_AO_ACCOUNT_PROVIDERS = {"claude-code": "claude", "codex": "codex"}

# attempts.runner value for AO-bound attempts. No 'ao' entry exists in
# runners.RUNNERS, so scheduler.reconcile probes 'unknown' and quarantines
# a crashed mid-spawn attempt instead of releasing its slots on a probe
# from the wrong backend.
_AO_RUNNER = "ao"

# Config keys our enable touches / snapshots (AO 0.15.6 schema).
_ORCH_CONFIG_KEYS = ("orchestrator", "orchestratorRules",
                     "orchestratorRulesFile")


def run_ao(args, *, timeout=30, ao_bin=None, parse_json=False):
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
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        err = ScopePilotError(
            f"ao command timed out after {timeout}s: {' '.join(cmd)}")
        err.ambiguous = True
        raise err
    except OSError as e:
        err = ScopePilotError(
            f"ao command failed to start: {' '.join(cmd)}: {e}")
        err.pre_exec = True
        raise err
    except subprocess.SubprocessError as e:
        err = ScopePilotError(
            f"ao command failed: {' '.join(cmd)}: {e}")
        err.ambiguous = True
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


def _project(project_id):
    data = run_ao(["project", "get", project_id, "--json"], parse_json=True)
    proj = data.get("project", data) if isinstance(data, dict) else {}
    if not isinstance(proj, dict) or not (proj.get("id") or proj.get("path")):
        raise ScopePilotError(
            f"ao project get {project_id} returned unexpected data: "
            f"{str(data)[:200]}")
    return proj


def _supported_agents():
    data = run_ao(["agent", "ls", "--json"], parse_json=True)
    return {a.get("id"): a for a in data.get("supported", [])
            if isinstance(a, dict)}


def _ao_accounts():
    """`ao account ls --json` -> list of subscription account entries.
    AO 0.15.6 shape CONFIRMED live: {"accounts": [{"id", "provider",
    "kind", "signedIn", "loggedIn", ...}]} — claude/codex only."""
    data = run_ao(["account", "ls", "--json"], parse_json=True)
    entries = data.get("accounts", []) if isinstance(data, dict) else []
    return [a for a in entries if isinstance(a, dict)]


def _rules_file_value(config):
    """Read the orchestrator rules-file pointer from a project config.
    AO 0.15.6 stores it as the TOP-LEVEL key ``orchestratorRulesFile``
    (binary struct tag + renderer evidence); a nested
    ``orchestrator.rulesFile`` variant is tolerated so status/disable
    never misread a schema variant."""
    if not isinstance(config, dict):
        return None
    if config.get("orchestratorRulesFile"):
        return str(config["orchestratorRulesFile"])
    orch = config.get("orchestrator")
    if isinstance(orch, dict) and orch.get("rulesFile"):
        return str(orch["rulesFile"])
    return None


def _active_enable_event(conn, project_id):
    """Latest ao.enabled payload for project_id, or None when the most
    recent enable/disable marker is a disable (or none exists). This is
    how enable/disable/status agree on whether ScopePilot is *currently*
    installed by us."""
    row = conn.execute(
        "SELECT kind, payload FROM events WHERE project_id=?"
        " AND kind IN ('ao.enabled','ao.disabled')"
        " ORDER BY event_id DESC LIMIT 1", (project_id,)).fetchone()
    if row is None or row["kind"] != "ao.enabled":
        return None
    return _event_payload(row)


def _latest_orch_snapshot(conn, project_id):
    """Latest enable-attempt snapshot — a confirmed ``ao.enabled`` OR an
    ``ao.enable_pending`` left by a failed/ambiguous enable — provided no
    ``ao.disabled`` marker is newer. This is what lets a retry enable (or
    a disable) recover the ORIGINAL pre-ScopePilot config after a crash
    or failed set-config (F5)."""
    row = conn.execute(
        "SELECT kind, payload FROM events WHERE project_id=?"
        " AND kind IN ('ao.enabled','ao.enable_pending','ao.disabled')"
        " ORDER BY event_id DESC LIMIT 1", (project_id,)).fetchone()
    if row is None or row["kind"] == "ao.disabled":
        return None
    return _event_payload(row)


def _event_payload(row):
    try:
        saved = json.loads(row["payload"] or "{}")
    except ValueError:
        return None
    return saved if isinstance(saved, dict) else None


def _orch_keys(config):
    """The orchestrator-related keys present in a config snapshot."""
    return {k: copy.deepcopy(config[k]) for k in _ORCH_CONFIG_KEYS
            if k in (config or {})}


def _install_matches(config, saved):
    """True when the live AO config still matches what our recorded
    enable installed (same rules file AND same harness)."""
    orch = (config or {}).get("orchestrator") or {}
    return (bool(saved)
            and saved.get("rules_relpath") is not None
            and _rules_file_value(config) == saved["rules_relpath"]
            and orch.get("agent") == saved.get("harness"))


def _prev_matches(config, saved):
    """True when the live config's orchestrator keys already equal the
    recorded pre-ScopePilot snapshot (a previous enable's set-config
    never landed, or an operator restored it manually)."""
    prev = (saved or {}).get("prev_orch_keys")
    if prev is None:
        return False
    return all((config or {}).get(k) == prev.get(k)
               for k in _ORCH_CONFIG_KEYS)


def _write_rules_file(project_path, rules_relpath, content):
    """Write the rules file inside the project repo without following
    symlinks (F9). Every path component is opened with O_NOFOLLOW
    relative to its pinned parent directory fd, so neither a leaf
    symlink nor a mid-traversal ancestor-directory swap can redirect the
    write outside the repository — check and use are the same syscall,
    closing the realpath-check/open TOCTOU race."""
    components = [c for c in rules_relpath.split("/")
                  if c not in ("", ".")]
    if not components or any(c == ".." for c in components):
        raise ScopePilotError(
            f"--rules-file must be a repo-relative path: {rules_relpath}")
    if not (os.open in os.supports_dir_fd
            and os.mkdir in os.supports_dir_fd):
        _write_rules_file_checked(project_path, rules_relpath, content)
        return
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    try:
        dirfd = os.open(project_path, dir_flags)
    except OSError as e:
        raise ScopePilotError(
            f"AO project path {project_path} is not a directory: {e}")
    try:
        for comp in components[:-1]:
            try:
                os.mkdir(comp, 0o755, dir_fd=dirfd)
            except FileExistsError:
                pass
            except OSError as e:
                raise ScopePilotError(
                    f"cannot create rules directory {comp!r}: {e}")
            try:
                newfd = os.open(comp, dir_flags | nofollow, dir_fd=dirfd)
            except OSError as e:
                raise ScopePilotError(
                    f"rules path component {comp!r} is not a real "
                    f"directory: {e}")
            os.close(dirfd)
            dirfd = newfd
        try:
            fd = os.open(components[-1],
                         os.O_WRONLY | os.O_CREAT | os.O_TRUNC | nofollow,
                         dir_fd=dirfd, mode=0o644)
        except OSError as e:
            raise ScopePilotError(
                f"refusing to write rules file through non-regular path "
                f"{components[-1]!r}: {e}")
        with os.fdopen(fd, "w") as f:
            f.write(content)
    finally:
        os.close(dirfd)


def _write_rules_file_checked(project_path, rules_relpath, content):
    """Fallback for platforms without dir_fd support: realpath the
    destination and refuse escapes, then open the leaf with O_NOFOLLOW.
    Weaker than the dir-fd walk (the realpath check and the open are
    separate syscalls) — documented residual risk."""
    real_root = os.path.realpath(project_path)
    real_dest = os.path.realpath(os.path.join(real_root, rules_relpath))
    if not real_dest.startswith(real_root + os.sep):
        raise ScopePilotError(
            f"--rules-file resolves outside the project repository "
            f"through a symlink: {rules_relpath}")
    os.makedirs(os.path.dirname(real_dest), exist_ok=True)
    fd = os.open(real_dest,
                 os.O_WRONLY | os.O_CREAT | os.O_TRUNC
                 | getattr(os, "O_NOFOLLOW", 0), 0o644)
    with os.fdopen(fd, "w") as f:
        f.write(content)


def enable(conn, project_id, *, harness=None,
           rules_relpath=DEFAULT_REPO_RULES_RELPATH, now=None):
    """Install the ScopePilot orchestrator rules file into the project
    repo and point AO's orchestrator config at it.

    Snapshot lifecycle (F5, crash-safe in both directions):

    1. The pre-ScopePilot orchestrator config is snapshotted into an
       ``ao.enable_pending`` event BEFORE AO is mutated — so a crash or
       failed/ambiguous ``set-config`` never loses the original.
    2. ``set-config`` then applies only the two orchestrator fields,
       preserving every other saved config key.
    3. A confirmed ``ao.enabled`` marker is written only after the
       set-config succeeded.

    A retry while a pending snapshot exists reuses the ORIGINAL
    snapshot: if the earlier attempt's config actually landed
    (install matches live) or never landed (live still equals the
    snapshot's prev), ``prev`` is preserved instead of being overwritten
    by a re-read of the live config. A repeated enable while our install
    is live likewise reuses the recorded pre-ScopePilot snapshot.
    """
    rules_relpath = os.path.normpath(rules_relpath)
    if (os.path.isabs(rules_relpath)
            or rules_relpath.startswith("..")
            or rules_relpath in ("", ".")):
        raise ScopePilotError(
            f"--rules-file must be a repo-relative path: {rules_relpath}")

    proj = _project(project_id)
    project_path = proj.get("path")
    config = copy.deepcopy(proj.get("config") or {})
    saved = _active_enable_event(conn, project_id)
    snapshot = _latest_orch_snapshot(conn, project_id)

    supported = _supported_agents()
    if harness is None:
        agent = supported.get("claude-code")
        if not agent or agent.get("authStatus") != "authorized":
            raise ScopePilotError(
                "claude-code is not authorized in ao agent ls; "
                "pass --harness explicitly")
        chosen_harness = "claude-code"
    else:
        agent = supported.get(harness)
        if agent is None:
            raise ScopePilotError(
                f"harness {harness} is not supported by ao agent ls")
        if agent.get("authStatus") not in ("authorized", "unknown"):
            raise ScopePilotError(
                f"harness {harness} authStatus is "
                f"{agent.get('authStatus')}")
        chosen_harness = harness

    if not project_path or not os.path.isdir(project_path):
        raise ScopePilotError(
            f"ao project {project_id} path {project_path!r} is not an "
            "existing directory")
    if RULES_TEMPLATE_PATH.is_file():
        rules_src = RULES_TEMPLATE_PATH.read_text()
    else:
        rules_src = DEFAULT_RULES_CONTENT
    _write_rules_file(project_path, rules_relpath, rules_src)

    if saved is not None and _install_matches(config, saved):
        # Already enabled: keep the true pre-ScopePilot snapshot so a
        # repeated enable does not overwrite the real backup.
        prev_keys = copy.deepcopy(saved.get("prev_orch_keys") or {})
    elif snapshot is not None and (_install_matches(config, snapshot)
                                   or _prev_matches(config, snapshot)):
        # A previous attempt's pending/enabled snapshot is still
        # authoritative: its config either landed (live == install) or
        # never landed (live == recorded prev). Reuse it so a failed or
        # ambiguous enable cannot replace the original (F5).
        prev_keys = copy.deepcopy(snapshot.get("prev_orch_keys") or {})
    else:
        prev_keys = _orch_keys(config)

    payload = json.dumps({
        "harness": chosen_harness,
        "rules_relpath": rules_relpath,
        "prev_orch_keys": prev_keys,
    })
    with tx(conn):
        record_event(conn, "ao.enable_pending", "coordinator",
                     project_id=project_id, payload=payload, now=now)

    # Field flags change only the named fields and keep the rest of the
    # saved config (AO 0.15.6 --help). Exit 0 means applied; the exact
    # stdout shape is not part of the contract, so it is not parsed.
    run_ao(["project", "set-config", project_id,
            "--orchestrator-agent", chosen_harness,
            "--orchestrator-rules-file", rules_relpath,
            "--json"])

    with tx(conn):
        record_event(conn, "ao.enabled", "coordinator",
                     project_id=project_id, payload=payload, now=now)
    return {"project_id": project_id, "enabled": True,
            "harness": chosen_harness, "rules_file": rules_relpath,
            "previous_orchestrator": prev_keys.get("orchestrator")}


def disable(conn, project_id, *, now=None):
    """Restore the pre-ScopePilot orchestrator config recorded by
    `enable` while preserving every other saved config field. Refuses
    when there is no enable record (nothing we may restore) or when the
    live orchestrator config no longer matches the recorded install — an
    external change must never be overwritten by our snapshot.

    An ``ao.enable_pending`` whose install matches the live config also
    authorizes the restore: it is the residue of an enable whose
    set-config landed but whose confirmation event was never written
    (crash/ambiguous failure), so the operator can still get the original
    config back."""
    proj = _project(project_id)
    config = copy.deepcopy(proj.get("config") or {})

    saved = _active_enable_event(conn, project_id)
    pending = False
    if saved is None:
        snap = _latest_orch_snapshot(conn, project_id)
        if snap is not None and _install_matches(config, snap):
            saved, pending = snap, True
    if saved is None:
        raise Conflict(
            f"ScopePilot has no enable record on AO project {project_id}; "
            "refusing to modify externally-managed orchestrator config")
    prev_keys = saved.get("prev_orch_keys") or {}
    if _install_matches(config, saved):
        for k in _ORCH_CONFIG_KEYS:
            if k in prev_keys:
                config[k] = copy.deepcopy(prev_keys[k])
            else:
                config.pop(k, None)
        run_ao(["project", "set-config", project_id,
                "--config-json", json.dumps(config), "--json"])
        restored = prev_keys.get("orchestrator")
    elif _prev_matches(config, saved):
        # Restore already happened (crash between set-config and the
        # event write, or a manual restore): just close the marker.
        restored = prev_keys.get("orchestrator")
    else:
        raise Conflict(
            f"orchestrator config on AO project {project_id} no longer "
            "matches the recorded ScopePilot enable; refusing to "
            "overwrite externally-managed configuration")

    with tx(conn):
        record_event(conn, "ao.disabled", "coordinator",
                     project_id=project_id,
                     payload=json.dumps(
                         {"restored_orchestrator": restored,
                          "from_pending": pending}),
                     now=now)
    return {"project_id": project_id, "enabled": False,
            "restored_orchestrator": restored}


def status(conn, project_id):
    """Report whether ScopePilot is the project's orchestrator. Enabled
    only when an active enable event exists AND the live orchestrator
    config still matches it — an unrelated file that merely shares the
    rules filename is never reported as ScopePilot (F6). A pending
    enable whose config landed but was never confirmed is reported
    separately as ``pending_install``."""
    proj = _project(project_id)
    config = proj.get("config") or {}
    saved = _active_enable_event(conn, project_id)
    orch = config.get("orchestrator") or {}
    out = {"project_id": project_id,
           "enabled": _install_matches(config, saved),
           "orchestrator_agent": orch.get("agent"),
           "rules_file": _rules_file_value(config),
           "repo_path": proj.get("path")}
    snap = _latest_orch_snapshot(conn, project_id)
    out["pending_install"] = bool(
        saved is None and snap is not None
        and _install_matches(config, snap))
    if saved is not None or snap is not None:
        rec = saved or snap
        out["expected_rules_file"] = rec.get("rules_relpath")
        out["expected_harness"] = rec.get("harness")
    return out


def spawn_worker(conn, attempt_id, *, project_id=None, harness=None,
                 account_id=None, ao_account=None, now=None):
    """Map a queued or reserved ScopePilot attempt to `ao spawn` and record
    the AO session id via the handoff/attach path (the single
    attach/fence path — fencing itself is never duplicated here).

    Ordering is deliberate (Tier A):

    1. A reserved attempt on another backend is handed off FIRST so the
       AO-bound successor attempt_id and its fresh fence are what go into
       --branch/--name/--prompt (the packet).
    2. The account is resolved; the harness must equal the enrolled
       harness; the harness's AO auth is verified via ``ao agent ls``
       and, for --account-capable harnesses, the AO subscription account
       is verified via ``ao account ls`` (F3). Eligibility and the
       attempt's provenance-verified base are checked — all BEFORE any
       slot claim, so a validation failure leaves the attempt untouched.
    3. The dedicated starting ref is published in the AO project's own
       repository BEFORE claiming slots (F4/F11 fail-closed).
    4. A compare-and-set write (state + runner) serializes concurrent
       callers; the slot claim follows (handoff.attach for queued
       attempts, an atomic reserved->running claim for reserved ones).
       A post-claim eligibility recheck runs in its own transaction —
       an account disabled before or during the claim rolls the claim
       back instead of launching (F10).
    5. `ao spawn` runs. A pre-exec failure provably launched nothing →
       the claim is undone. Every post-exec failure (non-zero exit,
       timeout, unparseable success output) is AMBIGUOUS — a session may
       exist — so the attempt is quarantined, keeping its slots until
       evidence resolves it (F1).
    6. The real session id replaces the NULL handle under a state CAS —
       if the attempt was stopped/revoked mid-flight, the live session id
       is recorded in an event instead of resurrecting the attempt.
    """
    att = conn.execute(
        "SELECT * FROM attempts WHERE attempt_id=?", (attempt_id,)
    ).fetchone()
    if att is None:
        raise NotFound(f"attempt {attempt_id}")
    if att["state"] not in ("queued", "reserved"):
        raise Conflict(
            f"attempt {attempt_id} must be queued or reserved, "
            f"got {att['state']}")
    if att["state"] == "queued" and att["backend"] != "ao":
        raise Conflict(
            f"attempt {attempt_id} is queued for backend "
            f"{att['backend']}, not ao")

    # Hand off BEFORE building the packet so the spawned worker carries
    # the active successor attempt_id and fence (F2).
    if att["state"] == "reserved" and att["backend"] != "ao":
        target_id = handoff.handoff(
            conn, attempt_id=attempt_id, to_backend="ao",
            reason="ao spawn-worker",
            checkpoint_sha=att["checkpoint_sha"], now=now)
        att = conn.execute(
            "SELECT * FROM attempts WHERE attempt_id=?", (target_id,)
        ).fetchone()
    else:
        target_id = attempt_id

    task = conn.execute(
        "SELECT * FROM tasks WHERE task_id=? AND task_revision=?",
        (att["task_id"], att["task_revision"])).fetchone()
    if task is None:
        raise NotFound(f"task {att['task_id']} r{att['task_revision']}")

    # Account resolution (F10: every source then passes eligibility).
    if att["state"] == "reserved":
        if account_id and account_id != att["account_id"]:
            raise Conflict(
                f"attempt {target_id} is reserved on account "
                f"{att['account_id']}; hand it off to rebind")
        acct = att["account_id"]
        if acct is None:
            raise Conflict(
                f"reserved attempt {target_id} has no bound account")
    else:
        acct = account_id or att["account_id"]
        if acct is None:
            acct, reason = accounts.select_account(
                conn, json.loads(task["account_selector"]),
                project_id=att["project_id"], role=att["role"],
                backend=att["backend"], now=now or 0)
            if acct is None:
                raise Conflict(
                    f"account required to attach AO attempt ({reason})")
    acct_row = conn.execute(
        "SELECT * FROM accounts WHERE account_id=?", (acct,)).fetchone()
    if acct_row is None:
        raise Conflict(f"account {acct} is not enrolled")

    chosen_harness = harness or acct_row["harness"] or "devin"
    if acct_row["harness"] and acct_row["harness"] != chosen_harness:
        raise Conflict(
            f"account {acct} is enrolled for harness "
            f"{acct_row['harness']}, not {chosen_harness}")

    # §6.3: recheck the exact installed harness and auth state before
    # launch. For harnesses without per-session accounts (devin et al.)
    # an "authorized" authStatus is the demonstrable binding to the
    # daemon's single per-agent credential; for claude-code/codex the
    # subscription account is verified separately (F3).
    _verify_harness_authorized(chosen_harness)
    ao_acct = _ao_account(chosen_harness, acct_row, ao_account)

    # Eligibility pre-check (the authoritative recheck runs inside the
    # post-claim transaction, F10).
    _launch_eligibility(conn, att, acct, target_id, now)

    ao_project = project_id or att["project_id"]
    proj = _project(ao_project)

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

    branch = (f"scopepilot/{target_id}/{starting_sha[:12]}"
              if starting_sha else f"scopepilot/{target_id}")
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

    # Publish the dedicated starting ref inside the AO project's own
    # repository BEFORE claiming slots (F4/F11): a failure here leaves
    # the attempt untouched — no slot or handle cleanup needed.
    base_branch = _materialize_base(proj.get("path"), target_id,
                                    starting_sha)

    # Serialize concurrent callers on THIS attempt with an atomic
    # compare-and-set (F1): a queued attempt is claimed by the first
    # writer to set runner='ao'; a reserved attempt must still be
    # reserved. If the attempt moved on (another caller attached, or it
    # was stopped) the CAS matches zero rows and we never touch the
    # dispatch intent or runner of a running attempt.
    with tx(conn):
        if att["state"] == "reserved":
            cur = conn.execute(
                "UPDATE attempts SET runner=? WHERE attempt_id=?"
                " AND state='reserved'", (_AO_RUNNER, target_id))
        else:
            cur = conn.execute(
                "UPDATE attempts SET runner=? WHERE attempt_id=?"
                " AND state='queued' AND runner IS NULL",
                (_AO_RUNNER, target_id))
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

    # Lock capacity + grants BEFORE `ao spawn` ever runs (F1). The handle
    # stays NULL until the session id is known, so reconcile covers the
    # crash window. handoff.attach claims a free slot for 'queued'
    # attempts; _claim_reserved keeps the slots the reservation already
    # holds and revalidates inside the same transaction.
    try:
        if att["state"] == "reserved":
            _claim_reserved(conn, target_id, acct, now)
        else:
            handoff.attach(conn, attempt_id=target_id,
                           external_session=None,
                           account_id=acct, now=now)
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
                  "--base", base_branch]
    if ao_acct:
        spawn_argv += ["--account", ao_acct]

    try:
        out = run_ao(spawn_argv, timeout=120)
    except ScopePilotError as e:
        if getattr(e, "pre_exec", False):
            # The ao process was never started: provably no session.
            _undo_claim(conn, att, target_id, str(e), now)
        else:
            # Post-exec ambiguous (non-zero exit, timeout, other
            # subprocess error): the daemon may have created a session.
            # Quarantine retains slots until evidence resolves it (F1).
            _quarantine(conn, att, target_id, str(e), now)
        raise
    try:
        session_id = _parse_session_id(out)
    except ScopePilotError as e:
        # rc==0 but no session id: a session may exist — quarantine,
        # never release the slots back onto an unknown session (F1).
        _quarantine(conn, att, target_id, str(e), now)
        raise

    with tx(conn):
        cur = conn.execute(
            "UPDATE attempts SET external_handle=?, heartbeat_at=?,"
            " updated_at=? WHERE attempt_id=? AND state='running'",
            (session_id, now, str(now), target_id))
        recorded = cur.rowcount == 1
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
            # survive the Conflict we raise next.
            record_event(
                conn, "ao.session_orphaned", "coordinator",
                project_id=att["project_id"], attempt_id=target_id,
                payload=json.dumps(
                    {"session_id": session_id, "account_id": acct,
                     "ao_account": ao_acct}),
                now=now)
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


def _verify_harness_authorized(harness):
    """`ao agent ls` must report the harness present and authorized —
    §6.3 recheck of installed harness/auth state before launch."""
    agents = _supported_agents()
    agent = agents.get(harness)
    if agent is None:
        raise Conflict(
            f"harness {harness} is not in ao agent ls")
    if agent.get("authStatus") != "authorized":
        raise Conflict(
            f"ao agent ls authStatus for {harness} is "
            f"{agent.get('authStatus')}; refusing to launch on an "
            "unverified credential")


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


def _claim_reserved(conn, attempt_id, account_id, now):
    """Atomically move a reserved attempt to running. Unlike
    handoff.attach — which claims a free slot for a 'queued' attempt —
    this keeps the account and worker slots the reservation already
    holds, re-validating state, grant and eligibility inside the SAME
    transaction so a concurrent caller cannot act on stale state (F1)."""
    with tx(conn):
        att = conn.execute(
            "SELECT * FROM attempts WHERE attempt_id=?", (attempt_id,)
        ).fetchone()
        if att is None:
            raise NotFound(f"attempt {attempt_id}")
        if att["state"] != "reserved":
            raise Conflict(
                f"attempt {attempt_id} is {att['state']}, not reserved")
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
        conn.execute(
            "UPDATE attempts SET account_id=?, external_handle=NULL,"
            " state='running', heartbeat_at=?, updated_at=?"
            " WHERE attempt_id=? AND state='reserved'",
            (account_id, now, str(now), attempt_id))
        conn.execute(
            "UPDATE tasks SET status='in_progress' WHERE task_id=?"
            " AND task_revision=?",
            (att["task_id"], att["task_revision"]))
        record_event(conn, "attempt.attached", "operator",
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
        _launch_eligibility(conn, att, account_id, target_id, now)


def _undo_claim(conn, att, target_id, reason, now):
    """Roll back a slot claim when nothing was (or will be) launched:
    a queued attempt releases its slots and returns to 'queued'; a
    reserved attempt keeps its reservation slots and returns to
    'reserved'. Guarded on the attempt still being 'running' — an
    externally stopped attempt is left alone (nothing launched)."""
    with tx(conn):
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
        if att["state"] == "reserved":
            conn.execute(
                "UPDATE attempts SET state='reserved',"
                " external_handle=NULL, runner=?, updated_at=?"
                " WHERE attempt_id=?",
                (att["runner"], str(now), target_id))
            conn.execute(
                "UPDATE tasks SET status='reserved' WHERE task_id=?"
                " AND task_revision=?",
                (att["task_id"], att["task_revision"]))
        else:
            release_slots(conn, target_id)
            conn.execute(
                "UPDATE attempts SET state='queued', account_id=?,"
                " external_handle=NULL, runner=NULL, updated_at=?"
                " WHERE attempt_id=?",
                (att["account_id"], str(now), target_id))
            conn.execute(
                "UPDATE tasks SET status='eligible' WHERE task_id=?"
                " AND task_revision=?",
                (att["task_id"], att["task_revision"]))
        record_event(conn, "attempt.launch_failed", "coordinator",
                     project_id=att["project_id"], attempt_id=target_id,
                     payload=json.dumps({"error": reason}), now=now)


def _quarantine(conn, att, target_id, error, now):
    """Ambiguous spawn outcome: keep slots until evidence resolves the
    attempt (quarantine invariant). Guarded on 'running' — an attempt
    that was stopped concurrently is left as the operator set it, with
    the ambiguous outcome still recorded."""
    with tx(conn):
        cur = conn.execute(
            "UPDATE attempts SET state='quarantined', updated_at=?"
            " WHERE attempt_id=? AND state='running'",
            (str(now), target_id))
        if cur.rowcount == 0:
            record_event(
                conn, "ao.spawn_ambiguous", "coordinator",
                project_id=att["project_id"], attempt_id=target_id,
                payload=json.dumps({"error": error}), now=now)
            return
        record_event(conn, "attempt.quarantined", "coordinator",
                     project_id=att["project_id"], attempt_id=target_id,
                     payload=json.dumps({"error": error}), now=now)


def _ao_account(chosen_harness, acct_row, ao_account):
    """Bind the recorded ScopePilot account to the account AO will run
    (F3).

    Only claude-code/codex accept `ao spawn --account`; for them the AO
    account id resolves from the enrolled credential_ref or an explicit
    --ao-account, and is then VERIFIED against `ao account ls` — it must
    exist on this host, belong to the harness's provider, and be logged
    in. An explicit --ao-account when credential_ref is set must equal
    it; when credential_ref is absent the explicit value is still only
    accepted if `ao account ls` confirms it — never arbitrary. For other
    harnesses AO launches on the daemon's single per-agent credential
    (--account would be rejected with AGENT_ACCOUNT_UNSUPPORTED), so the
    binding is the harness-equality check plus the authorized authStatus
    already verified — a devin spawn provably uses the one devin
    credential the daemon holds."""
    provider = _AO_ACCOUNT_PROVIDERS.get(chosen_harness)
    if provider is None:
        if ao_account:
            raise Conflict(
                f"ao spawn --account is unsupported for harness "
                f"{chosen_harness}")
        return None
    cred = (acct_row["credential_ref"] or "").strip()
    enrolled = cred if cred and not cred.startswith(("/", ".", "~")) \
        else None
    if ao_account and enrolled and ao_account != enrolled:
        raise Conflict(
            f"--ao-account {ao_account} does not match the enrolled AO "
            f"account of {acct_row['account_id']} ({enrolled})")
    candidate = enrolled or ao_account
    if not candidate:
        raise Conflict(
            f"cannot bind an AO account for harness {chosen_harness}: "
            "pass --ao-account or enroll the account's AO account id in "
            "credential_ref")
    entry = next((a for a in _ao_accounts() if a.get("id") == candidate),
                 None)
    if entry is None:
        raise Conflict(
            f"AO account {candidate} is not enrolled on this host "
            "(ao account ls)")
    if entry.get("provider") != provider:
        raise Conflict(
            f"AO account {candidate} is a {entry.get('provider')} "
            f"account, not {provider} for harness {chosen_harness}")
    if entry.get("loggedIn") is False:
        raise Conflict(
            f"AO account {candidate} is not logged in on this host")
    return candidate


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


def _parse_session_id(stdout):
    """Extract the AO session id from `ao spawn` output.

    AO 0.15.6 has no spawn --json flag; it prints ``spawned session
    <sessionId> "<name>" (<harness>)`` (format string confirmed in the
    binary). JSON output shapes are tolerated for forward
    compatibility."""
    text = (stdout or "").strip()
    if not text:
        raise ScopePilotError(
            "ao spawn produced no output; cannot determine session id")
    try:
        data = json.loads(text)
    except ValueError:
        data = None
    if isinstance(data, dict):
        for src in (data, data.get("session")):
            if isinstance(src, dict):
                for key in ("sessionId", "session_id", "id"):
                    if src.get(key):
                        return str(src[key])
    # AO 0.15.6 human output: `spawned session <id> "<name>" (<harness>)`
    m = re.search(
        r"spawned\s+session\s+([A-Za-z0-9][A-Za-z0-9_.:-]*)", text)
    if m:
        return m.group(1)
    # Conservative fallback: a trailing token that actually looks like an
    # AO session id (hex string, or a sess-* handle). Anything else is an
    # ambiguous response — better to fail (the caller quarantines) than
    # to record an arbitrary word as the session handle.
    for line in reversed([l.strip() for l in text.splitlines()
                          if l.strip()]):
        for tok in reversed(line.split()):
            if re.fullmatch(r"[0-9a-f]{12,64}", tok) or re.fullmatch(
                    r"sess[-_][A-Za-z0-9_.:-]+", tok):
                return tok
    raise ScopePilotError(
        f"could not parse ao session id from spawn output: {text[:200]}")
