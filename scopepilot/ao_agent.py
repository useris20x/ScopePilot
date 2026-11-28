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
  ``--config-json <json>`` replaces the whole saved ``config`` object —
  ScopePilot never sends it (see the CAS note below).
- ``ao spawn --project <p> --kind worker --harness <h> --branch <b>
  --base <branch> --name <n> --prompt <text>`` — the documented spawn
  contract is the ``ao spawn --help`` flag list (captured 2026-11-28):
  ``--project`` selects the registered project, ``--kind`` the session
  role (worker|orchestrator), ``--harness`` the agent, ``--branch``
  must be a new branch, ``--base`` starts that branch from the named
  branch, ``--name`` is required (max 100 chars), ``--prompt`` is the
  initial prompt, ``--account`` selects a Claude Code/Codex
  subscription account. There is NO ``--json`` flag on spawn and no
  documented stdout schema; the CLI fetches the session over the
  daemon JSON API (``doJSON``, client.go:111) and prints ONE human
  line. The single output field ScopePilot consumes — the session id —
  was recovered from the version-pinned binary itself
  (``go tool objdump`` of ``cli.newSpawnCommand.func1``; the
  ``fmt.Fprintf`` at spawn.go:253 loads the format at vaddr 0x19e8458,
  31 bytes, 5 interface args):
  ``spawned session <sessionId> "<name>" (<harness>)<s1><s2>\n`` where
  arg1 is the session id (first whitespace-delimited token after
  ``spawned session ``), arg2 the ``%q``-quoted display name, arg3 the
  harness, ``<s1>`` is ``" (claimed %s)"`` emitted ONLY when the spawn
  response's claimed-PR ref field is non-nil (we never pass
  ``--claim-pr``, so it is always empty for us), and ``<s2>`` is
  ``" [prompt %d B, system %d B]"`` emitted whenever prompt or system
  prompt byte counts are nonzero (we always pass ``--prompt``, so it
  is always present). The CLI itself fails with "daemon returned
  empty session id for spawn" instead of printing when the id is
  empty, so a parseable line always yields a non-empty id. The parser
  extracts ONLY the session id — every other field is undocumented
  and ignored, and output that contains no anchored contract line is
  refused (the caller quarantines; C2-4).
- ``ao session ls --project <id> --json`` — CONFIRMED live
  (2026-11-28): ``{"data": [{"id", "projectId", "role", "status",
  "harness", "branch", "isTerminated", "lastActivityAt", "createdAt",
  ...}], "meta": {"hiddenTerminatedCount": N,
  "hiddenOrchestratorCount": N}}``. ``--project`` filters by project
  id (``--help``); without ``-a`` orchestrator sessions are hidden,
  so the default listing is exactly the live WORKER sessions F13
  scans for.
- ``ao spawn --account <id>`` — CONFIRMED via --help and the embedded
  docs table inside the binary: "Claude Code or Codex account id to
  start on (from `ao account ls`); the account must be signed in". The
  binary carries ``AGENT_ACCOUNT_UNSUPPORTED``; other harnesses have no
  per-session account selection. Harnesses such as ``devin``
  authenticate through the daemon's single per-agent credential store
  ("Devin API key", ``/agents/{agent}/auth/...`` API paths), so a devin
  spawn provably uses the one devin credential the daemon holds; we
  verify via ``ao agent ls`` that the harness's authStatus is
  "authorized" before launch (§6.3 "recheck the exact installed
  harness, daemon and auth state before launch"). ``ao agent ls``
  exposes ONLY ``id``/``label``/``authStatus`` — no credential identity
  — so for account-less harnesses the demonstrable binding is a
  declared exclusive ``ao:<harness>`` credential_ref claim plus the
  authorized authStatus (F3). The credential the daemon actually
  charges for a spawn is asserted end-to-end in tests (D-38): the
  fake daemon resolves the billed identity from argv (``--account``)
  or its own per-agent credential store and refuses a spawn whose
  embedded ScopePilot packet declares any other binding.
- ``ao project set-config --help`` (captured 2026-11-28, full flag
  list): field flags "change only the fields they name and keep the
  rest of the saved config; a repeatable flag replaces that whole list
  or map"; ``--config-json`` "replaces the whole config with the given
  object, and --clear removes all config"; field flags "refuse a
  degraded project". The embedded docs add: "--config-json ... The CLI
  silently ignores unknown keys in it". There is NO compare-and-set /
  expected-revision flag, ``project get`` returns NO config
  revision/etag, and no ``configRevision``/``expectedConfig`` field
  exists in the binary — a truly atomic CAS cannot be expressed
  through the CLI, so ``--config-json`` (which would erase an
  external write landing after our last read) is never sent.
  ``disable`` instead applies the strongest compare-and-set the CLI
  offers on the two leaves it restores: it re-reads the config
  IMMEDIATELY before the single daemon-side merge and refuses when
  the orchestrator keys moved (refuse-or-merge); a live config that
  already equals the recorded pre-ScopePilot snapshot is recognized
  and closed without a write. The restore is expressed only through
  the field flags enable touched; the daemon merges them into the
  saved config in ONE atomic update, so an external write racing the
  restore is preserved for every field we do not name (F5).
  Empty field-flag values (C2-A2): the pinned binary carries
  ``,omitempty`` struct tags on ``OrchestratorAgent`` (inside
  RoleOverride), ``orchestratorRules`` and ``orchestratorRulesFile``,
  and a non-mutating live probe (2026-11-28) — ``ao project
  set-config <nonexistent-id> --orchestrator-agent ""
  --orchestrator-rules-file "" --json`` — showed the CLI transmits
  ``""`` unchanged (the daemon answered PROJECT_NOT_FOUND; there is
  no client-side empty-value rejection). An ``""`` field-flag write
  therefore serializes back as ABSENT on the next ``ao project get``
  readback, so removing a previously-unset field is expressible
  non-destructively. The restored leaf fields are then verified
  against the recorded snapshot by a post-write read; any observable
  mismatch fails closed (ao.restore_unverified, enable record
  retained). Residual (documented, C2-1): a racing external
  write to one of the two restored leaf fields landing inside the
  single set-config call is last-writer-wins and undetectable
  through the CLI — no revision token exists to eliminate it.
- ``AO_DATA_DIR`` is honored for daemon data, but the CLI always
  discovers the daemon through ``~/.ao/running.json`` — a second daemon
  cannot run without mutating ~/.ao, so no isolated-daemon set-config
  roundtrip was performed and no live spawn was run (both are live AO
  mutations, out of scope). Version-pinned SOURCE for the spawn output
  is unavailable: the module repo moved (aoagents/agent-orchestrator →
  aoagents/ReverbCode) and its public history does not contain commit
  65dfabd449b9 — the pinned binary's disassembled code path is the
  inspectable version-pinned evidence above. Residuals: the
  daemon-side STORED form of an ``""`` field-flag value (empty
  string vs deleted key) is unobservable through ``project get`` —
  both serialize identically (C2-A2) — and a real spawn's stdout
  remains unobserved; both are bounded by post-write verification
  failing closed.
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

Spawn worker sessions ONLY through
`scopepilot ao spawn-worker <ATTEMPT_ID>` — it binds the AO session to
the fenced ScopePilot attempt. NEVER run `ao spawn` yourself: a session
not launched through ScopePilot is detected, quarantined and charged
against capacity until it ends.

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

# Canonical credential_ref declaring the binding to the AO daemon's
# single per-agent credential for harnesses without `ao spawn
# --account` support (F3). AO never identifies that credential, so the
# only demonstrable binding is a declared, exclusively-held claim.
def _daemon_binding_ref(harness):
    return f"ao:{harness}"


def _normalize_credential_ref(ref):
    """Canonical form for credential_ref comparisons (C2-2): enrolled
    references are stored verbatim, so two operators can declare the
    same AO credential with different surrounding whitespace and evade
    the exclusivity check. AO account ids and the ``ao:<harness>``
    binding token never carry significant edge whitespace, so
    stripping is the full canonicalization — interior characters
    (including case) stay significant because AO itself compares ids
    verbatim."""
    return (ref or "").strip()


# Attempt states that may still consume a credential: the session is
# live or the reservation/quarantine still holds slots. 'stopped',
# 'completed', 'failed' and 'abandoned' prove nothing is running;
# 'queued' holds no slots and has launched nothing.
_LIVE_ATTEMPT_STATES = ("reserved", "running", "waiting_decision",
                        "cancelling", "quarantined", "submitted")

# attempts.attempt_id prefix for the synthetic quarantine records F13
# creates for AO sessions ScopePilot did not launch.
_FOREIGN_ATTEMPT_PREFIX = "ao-foreign-"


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


def _latest_snapshot_record(conn, project_id):
    """Latest enable-attempt record — (kind, payload) of a confirmed
    ``ao.enabled`` OR an ``ao.enable_pending`` left by a failed/ambiguous
    enable — provided no ``ao.disabled`` marker is newer."""
    row = conn.execute(
        "SELECT kind, payload FROM events WHERE project_id=?"
        " AND kind IN ('ao.enabled','ao.enable_pending','ao.disabled')"
        " ORDER BY event_id DESC LIMIT 1", (project_id,)).fetchone()
    if row is None or row["kind"] == "ao.disabled":
        return None, None
    return row["kind"], _event_payload(row)


def _latest_orch_snapshot(conn, project_id):
    """Latest enable-attempt snapshot — a confirmed ``ao.enabled`` OR an
    ``ao.enable_pending`` left by a failed/ambiguous enable — provided no
    ``ao.disabled`` marker is newer. This is what lets a retry enable (or
    a disable) recover the ORIGINAL pre-ScopePilot config after a crash
    or failed set-config (F5)."""
    return _latest_snapshot_record(conn, project_id)[1]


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


def _orch_keys_match(config, expected):
    """Deep-equality over ALL orchestrator config keys (F5): an external
    change to any of them — including orchestrator.agentConfig and
    top-level orchestratorRules — is a mismatch, not silent noise."""
    return all((config or {}).get(k) == (expected or {}).get(k)
               for k in _ORCH_CONFIG_KEYS)


def _install_matches(config, saved):
    """True when the live AO config still matches what our recorded
    enable installed. Records carrying ``install_orch_keys`` (every
    enable written by this version) compare the full orchestrator key
    set; older records fall back to rules-file + harness equality."""
    if not saved or saved.get("rules_relpath") is None:
        return False
    expected = saved.get("install_orch_keys")
    if expected is not None:
        return _orch_keys_match(config, expected)
    orch = (config or {}).get("orchestrator") or {}
    return (_rules_file_value(config) == saved["rules_relpath"]
            and orch.get("agent") == saved.get("harness"))


def _prev_matches(config, saved):
    """True when the live config's orchestrator keys already equal the
    recorded pre-ScopePilot snapshot (a previous enable's set-config
    never landed, or an operator restored it manually)."""
    prev = (saved or {}).get("prev_orch_keys")
    if prev is None:
        return False
    return _orch_keys_match(config, prev)


def _restore_argv(project_id, prev_keys):
    """Field-flag argv restoring exactly the two config leaves our
    enable touched — ``orchestrator.agent`` and the top-level
    ``orchestratorRulesFile``. Both go in ONE set-config call, a single
    atomic daemon-side merge that cannot erase external writes to any
    field it does not name (F5; no CAS exists in AO 0.15.6, so this is
    the only non-destructive restore). An absent prev value is sent as
    ``""`` — the ``,omitempty`` schema serializes it back as absent on
    the next read, so a previously-unset field is genuinely removed
    rather than left as an empty string."""
    prev_orch = prev_keys.get("orchestrator")
    prev_agent = (prev_orch.get("agent")
                  if isinstance(prev_orch, dict) else None)
    prev_rules = prev_keys.get("orchestratorRulesFile")
    return ["project", "set-config", project_id,
            "--orchestrator-agent", str(prev_agent or ""),
            "--orchestrator-rules-file", str(prev_rules or ""),
            "--json"]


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

    # The exact orchestrator state our field flags should leave behind
    # (they merge into the saved config): the recorded install, used by
    # _install_matches, post-write verification, disable and status.
    install_keys = _orch_keys(config)
    orch = install_keys.get("orchestrator")
    if not isinstance(orch, dict):
        orch = {}
    else:
        orch = copy.deepcopy(orch)
    orch["agent"] = chosen_harness
    install_keys["orchestrator"] = orch
    install_keys["orchestratorRulesFile"] = rules_relpath

    payload = json.dumps({
        "harness": chosen_harness,
        "rules_relpath": rules_relpath,
        "prev_orch_keys": prev_keys,
        "install_orch_keys": install_keys,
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

    # Verify before confirming: a reported success that did not leave
    # exactly the recorded install is NOT an enable — the pending
    # snapshot stays the authoritative recovery record (F5/F12).
    live = copy.deepcopy(_project(project_id).get("config") or {})
    if not _orch_keys_match(live, install_keys):
        raise ScopePilotError(
            f"ao set-config on {project_id} reported success but the "
            "live orchestrator config does not match the ScopePilot "
            "install; the pending enable record is retained for "
            "recovery")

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
    live orchestrator config no longer matches any recorded install —
    an external change must never be overwritten by our snapshot.

    Recovery record selection (F12): BOTH the newest snapshot (an
    ``ao.enable_pending`` whose set-config landed but whose confirmation
    was never written) AND the newest confirmed ``ao.enabled`` authorize
    the restore — the pending record is consulted first because it is
    the newer install attempt.

    Config restore is NEVER a whole-config replace (F5): AO 0.15.6
    exposes no config revision token, etag or expected-revision flag
    (verified against the installed binary — no ``configRevision``/
    ``expectedConfig`` exists), so an atomic compare-and-set cannot be
    guaranteed and ``--config-json`` — which would erase an external
    write landing after our last read — is never sent. The restore is
    expressed only through the two field flags enable touched; the
    daemon merges them into the saved config in ONE atomic update, so
    external changes to every other field survive at every instant,
    racing or not.

    Compare-and-set on the touched leaves (C2-1): because the CLI
    exposes no revision/etag, the restore re-reads the config
    IMMEDIATELY before the single merge call and refuses when the
    orchestrator keys moved since the record check — the
    refuse-or-merge is the strongest CAS the CLI offers. A live config
    that already equals the recorded pre-ScopePilot snapshot is closed
    without any write. The post-write read must then show ALL
    orchestrator keys equal to the recorded pre-ScopePilot snapshot —
    a concurrent write that touched our key-space fails closed: an
    ``ao.restore_unverified`` event is recorded, no ``ao.disabled``
    marker is written and the enable record survives for a retry.
    Residual (documented): a racing external write to one of the two
    restored leaf fields inside the single set-config call is
    last-writer-wins and undetectable through the CLI."""
    proj = _project(project_id)
    config = copy.deepcopy(proj.get("config") or {})

    snap_kind, snap = _latest_snapshot_record(conn, project_id)
    saved = _active_enable_event(conn, project_id)
    record = pending = already_restored = None
    for cand, is_pending in ((snap, snap_kind == "ao.enable_pending"),
                             (saved, False)):
        if cand is not None and _install_matches(config, cand):
            record, pending = cand, is_pending
            break
    if record is None:
        for cand, is_pending in ((snap, snap_kind == "ao.enable_pending"),
                                 (saved, False)):
            if cand is not None and _prev_matches(config, cand):
                record, pending = cand, is_pending
                already_restored = True
                break
    if record is None:
        if snap is None and saved is None:
            raise Conflict(
                f"ScopePilot has no enable record on AO project "
                f"{project_id}; refusing to modify externally-managed "
                "orchestrator config")
        raise Conflict(
            f"orchestrator config on AO project {project_id} no longer "
            "matches the recorded ScopePilot enable; refusing to "
            "overwrite externally-managed configuration")

    prev_keys = record.get("prev_orch_keys") or {}
    restored = prev_keys.get("orchestrator")
    if not already_restored:
        # Compare-and-set on the touched leaves (C2-1): re-read the
        # config immediately before the single atomic daemon-side merge
        # and refuse-or-merge — the strongest CAS the AO 0.15.6 CLI can
        # express (no revision/etag exists; this is a bounded
        # read-check-write, not a claim of atomicity).
        live = copy.deepcopy(_project(project_id).get("config") or {})
        if _prev_matches(live, record):
            # An operator (or a retried restore) already put the
            # pre-ScopePilot config back — close the marker, no write.
            already_restored = True
        elif not _install_matches(live, record):
            raise Conflict(
                f"orchestrator config on AO project {project_id} "
                "changed between verification and restore; refusing "
                "to overwrite the concurrent modification")
    if not already_restored:
        # Restore through the two field flags enable touched — one
        # atomic daemon-side merge (F5). "" removes a previously-unset
        # field (,omitempty serializes it back as absent); the merge
        # cannot erase external writes to any other field.
        run_ao(_restore_argv(project_id, prev_keys))
        # Set: the live orchestrator keys must now equal the recorded
        # pre-ScopePilot snapshot. A mismatch means the restore is
        # unverified — fail closed: leave the enable record in place
        # and report, never mark disabled.
        live = copy.deepcopy(_project(project_id).get("config") or {})
        if not _orch_keys_match(live, prev_keys):
            with tx(conn):
                record_event(
                    conn, "ao.restore_unverified", "coordinator",
                    project_id=project_id,
                    payload=json.dumps(
                        {"expected_orch_keys": prev_keys,
                         "observed_orch_keys": _orch_keys(live)}),
                    now=now)
            raise ScopePilotError(
                f"config restore on AO project {project_id} could not "
                "be verified after set-config; the enable record is "
                "retained for a retry")

    with tx(conn):
        record_event(conn, "ao.disabled", "coordinator",
                     project_id=project_id,
                     payload=json.dumps(
                         {"restored_orchestrator": restored,
                          "from_pending": bool(pending)}),
                     now=now)
    return {"project_id": project_id, "enabled": False,
            "restored_orchestrator": restored}


def status(conn, project_id, *, now=None):
    """Report whether ScopePilot is the project's orchestrator. Enabled
    only when an active enable event exists AND the live orchestrator
    config still matches it — an unrelated file that merely shares the
    rules filename is never reported as ScopePilot (F6). A pending
    enable whose config landed but was never confirmed is reported
    separately as ``pending_install`` — including when it supersedes an
    older confirmed enable whose install no longer matches (F12).

    Every call also runs the F13 detection tick: live AO sessions for
    the project are listed through the documented read-only
    ``ao session ls`` and compared with our attempts; an unaccounted
    session is recorded, quarantined and charged a slot (see
    detect_unaccounted_sessions)."""
    proj = _project(project_id)
    config = proj.get("config") or {}
    scan = detect_unaccounted_sessions(conn, project_id, now=now)
    saved = _active_enable_event(conn, project_id)
    snap_kind, snap = _latest_snapshot_record(conn, project_id)
    orch = config.get("orchestrator") or {}
    out = {"project_id": project_id,
           "enabled": _install_matches(config, saved),
           "orchestrator_agent": orch.get("agent"),
           "rules_file": _rules_file_value(config),
           "repo_path": proj.get("path"),
           "unaccounted_sessions": scan["unaccounted"],
           "resolved_sessions": scan["resolved"],
           "over_capacity_sessions": scan["over_capacity"]}
    out["pending_install"] = bool(
        not out["enabled"]
        and snap_kind == "ao.enable_pending"
        and _install_matches(config, snap))
    if saved is not None or snap is not None:
        rec = saved or snap
        out["expected_rules_file"] = rec.get("rules_relpath")
        out["expected_harness"] = rec.get("harness")
    return out


def _session_ls(project_id):
    """Live AO sessions for a project via the documented read-only
    ``ao session ls --project <id> --json`` (AO 0.15.6 --help: the
    --json output is a {data, meta} envelope; without -a orchestrator
    sessions are hidden). Returns the data rows that are dicts."""
    data = run_ao(["session", "ls", "--project", project_id, "--json"],
                  parse_json=True)
    rows = data.get("data", []) if isinstance(data, dict) else []
    return [s for s in rows if isinstance(s, dict)]


def _shadow_attempt_id(session_id):
    """Deterministic attempts key for an unaccounted session's
    quarantine record — repeat ticks and coordinator restarts dedupe on
    it instead of alerting again (F13)."""
    safe = re.sub(r"[^A-Za-z0-9_.:-]", "-", str(session_id))
    return (_FOREIGN_ATTEMPT_PREFIX + safe)[:64]


def _is_scopepilot_branch(branch, attempt_ids):
    """True when the session branch is one our spawn_worker publishes:
    ``scopepilot/<attempt_id>/<sha12>`` (or its ``-base`` ref). An
    in-flight spawn — session live before its handle is recorded — is
    ours, never an unaccounted bypass."""
    if not branch.startswith("scopepilot/"):
        return False
    head = branch[len("scopepilot/"):].split("/", 1)[0]
    if head.endswith("-base"):
        head = head[:-len("-base")]
    return head in attempt_ids


def _match_foreign_account(conn, harness):
    """The single enabled account declaring the ``ao:<harness>`` daemon
    credential the foreign session consumes (F13), or None when zero or
    several claim it — ambiguous attribution falls back to a global
    worker slot."""
    binding = _daemon_binding_ref(harness)
    matches = [r["account_id"] for r in conn.execute(
        "SELECT account_id, credential_ref, enabled, lifecycle"
        " FROM accounts")
        if _normalize_credential_ref(r["credential_ref"]) == binding
        and r["enabled"] != 0 and r["lifecycle"] != "revoked"]
    return matches[0] if len(matches) == 1 else None


def detect_unaccounted_sessions(conn, project_id, *, now=None):
    """F13 detection tick (owner ruling D-33 "Rules + detect"): list the
    project's live AO sessions through the documented read-only
    ``ao session ls --project <id> --json`` and compare them with our
    attempts.

    - A session ScopePilot did not launch is recorded once as an
      ``ao.unaccounted_session`` event and quarantined through a
      synthetic ``ao-foreign-<session>`` attempt — the same
      hold-slots-until-evidence-resolves invariant a real quarantined
      attempt keeps.
    - It holds ONE slot: the matched account's slot when a single
      enabled account claims the session's ``ao:<harness>`` credential,
      else a global worker slot — until the session ends. At FULL
      capacity no slot can be bound immediately: the shadow still
      carries a pending dispatch intent, so every ``reserve`` re-binds
      the next freed slot to the shadow before a new reservation can
      claim it — new reservations stay blocked until the session ends
      — and an ``ao.over_capacity`` event records the unbound hold.
    - An ``ao.owner_alert`` event is raised ONCE per session; repeated
      ticks (and coordinator restarts) find the deterministic shadow
      attempt and never re-alert.
    - A shadow whose session disappeared (or became accounted for)
      releases its slot, closes its pending intent and closes
      'stopped'.

    The orchestrator session itself is skipped (hidden by the default
    listing, and skipped again defensively): it is AO-managed, not
    worker capacity.
    """
    sessions = _session_ls(project_id)
    known = {r["external_handle"] for r in conn.execute(
        "SELECT external_handle FROM attempts WHERE project_id=?"
        " AND external_handle IS NOT NULL AND attempt_id NOT LIKE ?",
        (project_id, _FOREIGN_ATTEMPT_PREFIX + "%"))}
    att_ids = {r["attempt_id"] for r in conn.execute(
        "SELECT attempt_id FROM attempts WHERE project_id=?",
        (project_id,))}
    out = {"scanned": len(sessions), "unaccounted": [], "resolved": [],
           "over_capacity": []}
    live = set()
    for sess in sessions:
        sid = sess.get("id")
        if (not sid or sess.get("isTerminated")
                or sess.get("role") == "orchestrator"):
            continue
        if sid in known or _is_scopepilot_branch(
                str(sess.get("branch") or ""), att_ids):
            continue
        live.add(sid)
        shadow = conn.execute(
            "SELECT state FROM attempts WHERE attempt_id=?",
            (_shadow_attempt_id(sid),)).fetchone()
        if shadow is not None:
            if shadow["state"] == "quarantined":
                out["unaccounted"].append(sid)
                with tx(conn):
                    # Backfill the durable hold for shadows recorded
                    # before it existed (F13).
                    _ensure_shadow_intent(
                        conn, _shadow_attempt_id(sid), sid, now)
                if not _shadow_slot_held(conn, _shadow_attempt_id(sid)):
                    out["over_capacity"].append(sid)
            continue
        with tx(conn):
            held = _quarantine_foreign_session(conn, project_id, sid,
                                               sess, now)
        out["unaccounted"].append(sid)
        if not held:
            out["over_capacity"].append(sid)
    shadows = conn.execute(
        "SELECT attempt_id, external_handle FROM attempts"
        " WHERE attempt_id LIKE ? AND project_id=?"
        " AND state='quarantined'",
        (_FOREIGN_ATTEMPT_PREFIX + "%", project_id)).fetchall()
    for sh in shadows:
        sid = sh["external_handle"]
        if sid in live:
            continue
        with tx(conn):
            release_slots(conn, sh["attempt_id"])
            conn.execute(
                "UPDATE dispatch_intents SET status='abandoned'"
                " WHERE attempt_id=? AND status='pending'",
                (sh["attempt_id"],))
            conn.execute(
                "UPDATE attempts SET state='stopped', updated_at=?"
                " WHERE attempt_id=? AND state='quarantined'",
                (str(now), sh["attempt_id"]))
            record_event(conn, "ao.unaccounted_session_end",
                         "coordinator", project_id=project_id,
                         attempt_id=sh["attempt_id"],
                         payload=json.dumps({"session_id": sid}),
                         now=now)
        out["resolved"].append(sid)
    return out


def _ensure_shadow_intent(conn, attempt_id, session_id, now):
    """The durable over-capacity hold for a foreign-session shadow
    (F13): while its dispatch intent is pending,
    ``scheduler._restore_pending_quarantines`` — which runs inside every
    ``reserve`` before account selection — re-binds the next freed slot
    to the shadow before any new reservation can claim it. The rogue
    session's charge therefore materializes ahead of new work even when
    the charged account (or the global worker pool) is at full
    capacity. The intent is closed when the session ends."""
    conn.execute(
        "INSERT OR IGNORE INTO dispatch_intents (intent_id, attempt_id,"
        " packet_digest, status, created_at) VALUES (?,?,?,'pending',?)",
        (f"di-{attempt_id}", attempt_id, f"ao-foreign:{session_id}",
         str(now)))


def _shadow_slot_held(conn, attempt_id):
    """True while the shadow attempt still occupies a slot row."""
    row = conn.execute(
        "SELECT (SELECT COUNT(*) FROM account_slots WHERE attempt_id=?)"
        " + (SELECT COUNT(*) FROM worker_slots WHERE attempt_id=?)",
        (attempt_id, attempt_id)).fetchone()
    return row[0] > 0


def _quarantine_foreign_session(conn, project_id, session_id, sess,
                                now):
    """Record one unaccounted AO session: a quarantined shadow attempt
    holding exactly one slot (the matched account's, else a global
    worker slot) plus the single owner alert (F13). Runs inside the
    caller's transaction. Returns True when a slot was bound now —
    at full capacity the hold stays unbound but DURABLE: the pending
    dispatch intent makes the next freed slot go to the shadow before
    any new reservation, and an ``ao.over_capacity`` event records the
    state."""
    harness = str(sess.get("harness") or "")
    account_id = _match_foreign_account(conn, harness)
    attempt_id = _shadow_attempt_id(session_id)
    ts = str(now)
    # role mirrors which slot class the hold occupies: 'worker' charges
    # the global worker pool; a non-worker role keeps the hold on the
    # identified account slot only (the ruling: exactly one slot).
    role = "worker" if account_id is None else "orchestrator"
    conn.execute(
        "INSERT INTO attempts (attempt_id, project_id, task_id,"
        " task_revision, role, backend, account_id, state,"
        " external_handle, runner, created_at, updated_at)"
        " VALUES (?,?,?,0,?, 'ao', ?, 'quarantined', ?, 'ao', ?, ?)",
        (attempt_id, project_id, "__ao_unaccounted__", role, account_id,
         session_id, ts, ts))
    if account_id:
        cur = conn.execute(
            "UPDATE account_slots SET attempt_id=? WHERE account_id=?"
            " AND ordinal=(SELECT min(ordinal) FROM account_slots"
            " WHERE account_id=? AND attempt_id IS NULL)",
            (attempt_id, account_id, account_id))
        slot_held = "account" if cur.rowcount else None
    else:
        cur = conn.execute(
            "UPDATE worker_slots SET attempt_id=? WHERE ordinal=("
            " SELECT min(ordinal) FROM worker_slots"
            " WHERE attempt_id IS NULL)", (attempt_id,))
        slot_held = "worker" if cur.rowcount else None
    _ensure_shadow_intent(conn, attempt_id, session_id, now)
    if slot_held is None:
        record_event(conn, "ao.over_capacity", "coordinator",
                     project_id=project_id, attempt_id=attempt_id,
                     payload=json.dumps(
                         {"session_id": session_id, "harness": harness,
                          "account_id": account_id,
                          "slot_class": "account" if account_id
                          else "worker"}), now=now)
    record_event(conn, "ao.unaccounted_session", "coordinator",
                 project_id=project_id, attempt_id=attempt_id,
                 payload=json.dumps(
                     {"session_id": session_id, "harness": harness,
                      "account_id": account_id,
                      "slot_held": slot_held,
                      "over_capacity": slot_held is None}), now=now)
    record_event(conn, "ao.owner_alert", "coordinator",
                 project_id=project_id, attempt_id=attempt_id,
                 payload=json.dumps(
                     {"alert": "unaccounted AO session detected",
                      "session_id": session_id}), now=now)
    return slot_held is not None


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
    # launch, then bind the enrolled account to the credential AO will
    # actually use — a declared AO account id verified via `ao account
    # ls` for account-capable harnesses, an exclusive ao:<harness>
    # daemon-credential claim for the rest (F3).
    _verify_harness_authorized(chosen_harness)
    ao_acct = _ao_account(conn, chosen_harness, acct_row, ao_account)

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
        "credential_binding": _normalize_credential_ref(
            acct_row["credential_ref"]),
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


def _ao_account(conn, chosen_harness, acct_row, ao_account):
    """Bind the recorded ScopePilot account to the account AO will run,
    or refuse (F3). An AO launch may only charge a credential the
    enrolled ScopePilot account demonstrably claims.

    Harnesses claude-code/codex accept `ao spawn --account`: the ScopePilot
    account MUST declare its AO account id in credential_ref — the
    declaration is then VERIFIED against `ao account ls` (exists on this
    host, belongs to the harness's provider, logged in). An explicit
    --ao-account may only confirm the enrolled id, never substitute for
    it: AO membership alone does not prove association with this
    ScopePilot account.

    Every other harness launches on the daemon's single per-agent
    credential (--account would be rejected with
    AGENT_ACCOUNT_UNSUPPORTED) and AO never identifies that credential,
    so the demonstrable binding is a declared claim: credential_ref must
    be the canonical ``ao:<harness>`` token.

    In both cases the claim must be EXCLUSIVE (C2-2/C2-3): compared in
    canonical form, and competing while another account could launch on
    the credential (enabled, non-revoked, ``ao`` grant) OR still has a
    live AO attempt — disabling an account does not prove its running
    session ended. Otherwise two independently limited accounts would
    charge separate slots while launching on the same actual
    credential."""
    provider = _AO_ACCOUNT_PROVIDERS.get(chosen_harness)
    cred = _normalize_credential_ref(acct_row["credential_ref"])
    ao_account = _normalize_credential_ref(ao_account)
    if provider is None:
        if ao_account:
            raise Conflict(
                f"ao spawn --account is unsupported for harness "
                f"{chosen_harness}")
        binding = _daemon_binding_ref(chosen_harness)
        if cred != binding:
            raise Conflict(
                f"account {acct_row['account_id']} cannot be bound to the "
                f"AO daemon's single {chosen_harness} credential: enroll "
                f"credential_ref={binding!r} (AO does not identify that "
                "credential; only a declared exclusive claim is safe)")
        _assert_exclusive_binding(conn, acct_row, cred)
        return None
    enrolled = cred if cred and not cred.startswith(("/", ".", "~")) \
        else None
    if enrolled is None:
        raise Conflict(
            f"cannot bind an AO account for harness {chosen_harness}: "
            f"account {acct_row['account_id']} must declare its AO "
            "account id in credential_ref")
    if ao_account and ao_account != enrolled:
        raise Conflict(
            f"--ao-account {ao_account} does not match the enrolled AO "
            f"account of {acct_row['account_id']} ({enrolled})")
    entry = next((a for a in _ao_accounts() if a.get("id") == enrolled),
                 None)
    if entry is None:
        raise Conflict(
            f"AO account {enrolled} is not enrolled on this host "
            "(ao account ls)")
    if entry.get("provider") != provider:
        raise Conflict(
            f"AO account {enrolled} is a {entry.get('provider')} "
            f"account, not {provider} for harness {chosen_harness}")
    if entry.get("loggedIn") is False:
        raise Conflict(
            f"AO account {enrolled} is not logged in on this host")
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
    """Extract the AO session id from `ao spawn` output — and ONLY the
    session id (C2-4): the documented spawn contract is the
    ``ao spawn --help`` flag list; stdout has no documented schema, so
    every other field is ignored and output with no anchored contract
    line is refused rather than guessed.

    AO 0.15.6 has no spawn --json flag. The pinned binary prints
    (``fmt.Fprintf`` at spawn.go:253, verified in the installed 0.15.6
    binary) ``spawned session <id> "<name>" (<harness>)`` followed by
    two optional suffixes — `` (claimed <ref>)`` only when a claimed-PR
    ref exists (never for us) and `` [prompt <n> B, system <m> B]``
    whenever prompt/system byte counts are nonzero (always for us) —
    and the CLI errors before printing when the id is empty. The id is
    the anchored first token after ``spawned session ``; suffixes are
    ignored. JSON output shapes naming a session id are tolerated for
    forward compatibility."""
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
    # AO 0.15.6 line contract: `spawned session <id> "<name>" (<harness>)`
    # at the start of a line — anchored so a `spawned session` mention
    # inside the %q-quoted name or a warning line cannot shadow it.
    m = re.search(
        r"(?m)^spawned\s+session\s+([A-Za-z0-9][A-Za-z0-9_.:-]*)", text)
    if m:
        return m.group(1)
    # Anything else is undocumented: refuse (the caller quarantines)
    # rather than record an arbitrary token as the session handle.
    raise ScopePilotError(
        f"could not parse ao session id from spawn output: {text[:200]}")
