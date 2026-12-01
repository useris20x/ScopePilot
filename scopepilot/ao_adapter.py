"""ScopePilot-as-orchestrator rules adapter for AO projects (M11, D-161;
real-schema correction D-171).

The owner picks "ScopePilot" as the orchestrator of an Orchestrator.inc
project. AO's orchestrator agent list is compiled in, so the approved
route is a RULES ADAPTER: AO keeps a real harness (claude-code or codex)
for the orchestrator session and ScopePilot installs standing
orchestrator rules telling that session to plan and dispatch through the
``scopepilot`` CLI.

Real AO 0.15.6 config shape (CONFIRMED 2026-11-30 against a throwaway
registered project via ``ao project get <id> --json`` and
``ao project set-config --help`` — critic F1/F2 refuted the earlier
nested-field assumption):

- ``config.orchestrator`` is ``{"agent": <harness>, "agentConfig": {}}``
  — there is NO nested ``rules`` field;
- ``--orchestrator-agent <h>`` writes ``config.orchestrator.agent``;
- ``--orchestrator-rules <text>`` writes the TOP-LEVEL sibling
  ``config.orchestratorRules``; an empty value removes the key
  (``json:",omitempty"``);
- ``--orchestrator-rules-file <path>`` writes the independent sibling
  ``config.orchestratorRulesFile`` — a field ``--orchestrator-rules``
  does not clear and the adapter can never restore, so ``enable``
  REFUSES a project that has it set (no saved state, no AO change).

All AO CLI calls go through the existing ``ao_agent.run_ao`` seam. The
documented surface used here is exactly:

- ``ao project get <id> --json`` — read the project config;
- ``ao project set-config <id> --orchestrator-agent <h>
  --orchestrator-rules <text>`` — field flags change only the named
  fields; the daemon merges them into the saved config in one update.

State is a per-project file ``<data-dir>/ao-adapter/<project>.json``
holding the prior-config SNAPSHOT::

    {"orchestrator": <exact config.orchestrator object, or null>,
     "orchestratorRules": <string — key present only when the live
                          config carried it>,
     "orchestratorRulesFile": <string — same>}

Sibling keys are recorded only when present in the live config, so an
ABSENT prior field and an explicitly EMPTY one stay distinct. The file
is created atomically at 0600 with an exclusive link BEFORE any AO
mutation — a concurrent or repeated enable can never overwrite the
original backup.

``disable`` restores the recorded agent and rules verbatim in one
``set-config`` (an absent/empty prior rules value is sent as ``""``,
which omitempty serializes back as absent), then READS BACK the live
config and requires it to match the snapshot — the exact orchestrator
object (empty agent/agentConfig values normalized), byte-exact rules
for a nonempty prior (absent/empty accepted for an absent one), and an
untouched rulesFile field. Any mismatch or read failure KEEPS the
backup; the state file is deleted only after a verified restore.

Both the enable read and the disable read-back fail closed on a
missing, null or non-object ``config``: an absent/malformed config is
NOT the empty configuration, so the adapter never snapshots a
fabricated ``{}`` prior (which a later disable would "restore",
destroying the real config) and never releases the backup on a
read-back it could not actually verify (critic F5).

``status`` is read-only: ``enabled`` when saved state exists and the
live ``config.orchestratorRules`` carries the packaged rules' exact
version-marker line (e.g. ``scopepilot-rules-version: 1``) — a
different version or a bare prefix does not count — ``disabled`` when
neither holds, ``drifted`` otherwise (including REVERSE drift: the
live rules reverted to the prior value, or a marker appeared, while
the saved state disagrees).

Residual (documented): AO 0.15.6 exposes no config revision/etag, so a
racing external write to the orchestrator fields inside the single
set-config call is last-writer-wins and undetectable through the CLI —
the disable read-back bounds that window to before the state file is
released.
"""

import copy
import importlib.resources
import json
import os
import re
import tempfile

from .ao_agent import run_ao
from .errors import Conflict, ScopePilotError

# The only harnesses the adapter may install as the AO orchestrator —
# the subscription-backed agents with a documented credential binding.
_HARNESSES = ("claude-code", "codex")

# Packaged rules text (owned by the rules task; shipped as package
# data). Loaded through importlib.resources so an installed wheel
# resolves it identically to a source checkout.
_RULES_RESOURCE = "ao_rules.md"

# The prefix identifying the packaged rules' version line. The exact
# line it marks — read from the packaged rules themselves, e.g.
# "scopepilot-rules-version: 1" — is the install fingerprint status
# checks for: a different version, a bare prefix, or the marker text
# embedded in a longer line is never a match.
_RULES_MARKER_PREFIX = "scopepilot-rules-version:"

# The top-level config siblings of config.orchestrator that carry the
# orchestrator rules (real AO 0.15.6 layout — NOT nested under
# orchestrator).
_RULES_KEY = "orchestratorRules"
_RULES_FILE_KEY = "orchestratorRulesFile"
_SIBLING_KEYS = (_RULES_KEY, _RULES_FILE_KEY)

# State directory under --data-dir; <project>.json holds the snapshot.
_STATE_DIR = "ao-adapter"

# AO project ids usable as a state filename: alphanumerics plus
# dot/dash/underscore, never a leading dot, never a path separator —
# so a project id can never traverse out of the state directory.
_PROJECT_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")


def _load_rules():
    """The packaged orchestrator rules text (AC-E2)."""
    try:
        return (importlib.resources.files("scopepilot")
                .joinpath(_RULES_RESOURCE).read_text(encoding="utf-8"))
    except (FileNotFoundError, ModuleNotFoundError) as e:
        raise ScopePilotError(
            f"packaged rules {_RULES_RESOURCE} not found: {e}")


def _rules_marker():
    """The exact version-marker line carried by the packaged rules —
    the install fingerprint ``status`` matches verbatim. A packaged
    file with no marker line fails closed rather than fingerprinting
    nothing."""
    for line in _load_rules().splitlines():
        if line.strip().startswith(_RULES_MARKER_PREFIX):
            return line.strip()
    raise ScopePilotError(
        f"packaged rules {_RULES_RESOURCE} carry no "
        f"{_RULES_MARKER_PREFIX} version line")


def _state_path(data_dir, project_id):
    """``(<state dir>, <state file>)`` for project_id; the id is
    validated so it can never traverse out of the state directory."""
    if not _PROJECT_ID_RE.match(project_id or ""):
        raise ScopePilotError(
            f"invalid AO project id {project_id!r}: must match "
            "[A-Za-z0-9][A-Za-z0-9._-]*")
    state_dir = os.path.join(data_dir, _STATE_DIR)
    return state_dir, os.path.join(state_dir, project_id + ".json")


def _project(project_id):
    """The AO project record via the documented read-only
    ``ao project get <id> --json``. The envelope is unwrapped
    (``{"project": {...}}`` or a bare object) and the returned id must
    equal the requested id — a mismatched record fails closed before
    its config can be snapshotted or mutated."""
    data = run_ao(["project", "get", project_id, "--json"],
                  parse_json=True)
    proj = data.get("project") if isinstance(data, dict) else None
    if not isinstance(proj, dict):
        proj = data if isinstance(data, dict) else None
    if not isinstance(proj, dict) or proj.get("id") != project_id:
        raise ScopePilotError(
            f"ao project get {project_id} returned unexpected data: "
            f"{str(data)[:200]}")
    return proj


def _config(project):
    """The live ``config`` object of a project record ({} when the
    record carries none). Lenient — for the read-only status word
    only; mutation paths use ``_require_config``."""
    cfg = project.get("config") if isinstance(project, dict) else None
    return cfg if isinstance(cfg, dict) else {}


def _require_config(project, project_id):
    """The live ``config`` object of a project record, failing closed
    on a missing, null or non-object value: an absent/malformed config
    is NOT the empty configuration — it means the record is a foreign
    or corrupt shape — so the adapter refuses rather than snapshotting
    a fabricated ``{}`` prior or verifying a restore against a config
    it invented (critic F5)."""
    cfg = project.get("config") if isinstance(project, dict) else None
    if not isinstance(cfg, dict):
        kind = "missing/null" if cfg is None else "non-object"
        raise ScopePilotError(
            f"AO project {project_id} returned a {kind} config "
            f"({cfg!r}); the adapter cannot distinguish that from the "
            "empty configuration — refusing to snapshot or "
            "restore-verify against it")
    return cfg


def _snapshot(config):
    """The prior-config snapshot written to the state file: the
    verbatim ``config.orchestrator`` (null when absent) plus each
    orchestrator-rules sibling ONLY when the live config carries the
    key — absent and empty priors must round-trip differently."""
    snap = {"orchestrator": copy.deepcopy(config.get("orchestrator"))}
    for key in _SIBLING_KEYS:
        if key in config:
            snap[key] = config[key]
    return snap


def _save_state(state_dir, path, snap):
    """Atomically create the state file at 0600 containing the
    prior-config snapshot JSON, refusing an existing path. The content
    is written to a sibling tempfile and fsynced, then claimed with
    ``os.link`` — a single atomic operation that fails EEXIST instead
    of overwriting, so a concurrent enable preserves the prior file
    and can never interleave a partial write."""
    os.makedirs(state_dir, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".state-", dir=state_dir)
    try:
        try:
            with os.fdopen(fd, "w") as f:
                f.write(json.dumps(snap, indent=2, sort_keys=True)
                        + "\n")
                f.flush()
                os.fsync(f.fileno())
            os.chmod(tmp, 0o600)
        except OSError as e:
            raise ScopePilotError(
                f"cannot write orchestrator state {path}: {e}") from e
        try:
            os.link(tmp, path)
        except FileExistsError:
            raise Conflict(
                f"saved prior orchestrator state already exists at "
                f"{path}; refusing to overwrite (restore it with "
                "`scopepilot ao disable` or remove it manually)")
        except OSError as e:
            raise ScopePilotError(
                f"cannot create orchestrator state {path}: {e}") from e
    finally:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass


def _read_state(path):
    """The validated prior-config snapshot, or a refusal — an
    unreadable/corrupt/foreign state file stops the restore BEFORE any
    AO call so the only copy of the original config is never destroyed
    or misread (a flat ``{"agent": ..., "rules": ...}`` file from a
    foreign tool is NOT a snapshot and is refused)."""
    try:
        with open(path, encoding="utf-8") as f:
            snap = json.load(f)
    except (OSError, ValueError) as e:
        raise ScopePilotError(
            f"cannot read saved orchestrator state {path}: {e}") from e
    if not isinstance(snap, dict) or "orchestrator" not in snap:
        raise ScopePilotError(
            f"saved orchestrator state at {path} is not the recorded "
            "snapshot object (no \"orchestrator\" key); refusing to "
            "guess the restore — fix or remove the state file "
            "manually")
    orch = snap["orchestrator"]
    if orch is not None and not isinstance(orch, dict):
        raise ScopePilotError(
            f"saved orchestrator state at {path} records a "
            f"{type(orch).__name__} config.orchestrator, not the "
            "orchestrator object; refusing to guess the restore — "
            "fix or remove the state file manually")
    if isinstance(orch, dict):
        v = orch.get("agent")
        if v is not None and not isinstance(v, str):
            raise ScopePilotError(
                f"saved orchestrator state at {path} has a non-string "
                f"agent value ({v!r}); refusing to replace it with the "
                "empty string — fix or remove the state file manually")
    for key in _SIBLING_KEYS:
        if key in snap and snap[key] is not None \
                and not isinstance(snap[key], str):
            raise ScopePilotError(
                f"saved orchestrator state at {path} has a non-string "
                f"{key!r} value ({snap[key]!r}); refusing to replace "
                "it with the empty string — fix or remove the state "
                "file manually")
    return snap


def _set_config_argv(project_id, agent, rules):
    """The single documented write: field flags only, one daemon-side
    merge (never --config-json/--clear, which would erase fields the
    adapter does not own)."""
    return ["project", "set-config", project_id,
            "--orchestrator-agent", agent,
            "--orchestrator-rules", rules]


def _norm_orch(o):
    """An orchestrator object with every empty-valued field dropped —
    under AO's ``omitempty`` serialization an absent field and an
    empty one (``""``/``{}``/``[]``/null) are the same configuration."""
    if not isinstance(o, dict):
        return o
    return {k: v for k, v in o.items()
            if v not in (None, "", {}, [])}


def _orch_equal(snap_orch, live_orch):
    """Post-restore ``config.orchestrator`` comparison. A dict
    snapshot requires the live object to carry the same configuration
    modulo empty-valued fields (an absent prior agent is restored as
    ``""`` and may read back as either). An absent/null snapshot
    accepts any effectively-empty live orchestrator — the
    always-serialized AO struct cannot be removed via field flags."""
    s = _norm_orch(snap_orch) if isinstance(snap_orch, dict) \
        else ({} if snap_orch is None else snap_orch)
    l = _norm_orch(live_orch) if isinstance(live_orch, dict) \
        else ({} if live_orch is None else live_orch)
    return s == l


def _restore_mismatch(snap, config):
    """None when the post-restore live config matches the snapshot;
    else a short description of the first differing field. Sibling
    rules fields: a nonempty snapshot value must read back byte-exact;
    an absent/empty one accepts absent or empty. The rulesFile field
    is never written by the adapter, so it must read back exactly as
    snapshotted — any change is external drift."""
    live_orch = config.get("orchestrator")
    if not _orch_equal(snap["orchestrator"], live_orch):
        return ("config.orchestrator differs from the snapshot "
                f"(expected {snap['orchestrator']!r}, live "
                f"{live_orch!r})")
    for key in _SIBLING_KEYS:
        expected = snap.get(key)
        live = config.get(key)
        if expected not in (None, ""):
            if live != expected:
                return (f"config.{key} differs from the snapshot")
        elif live not in (None, ""):
            return (f"config.{key} is set after restore but the "
                    "snapshot recorded none")
    return None


def enable(data_dir, project_id, *, harness):
    """Install ScopePilot's orchestrator rules on an AO project (AC-E1).

    Validates the harness, refuses an existing state file, reads the
    live config and refuses a missing/null/non-object ``config`` as
    well as a project whose ``config.orchestratorRulesFile`` is set or
    whose round-trip fields are non-string (the adapter could never
    restore them), snapshots
    the prior config to ``<data-dir>/ao-adapter/<project>.json``
    atomically at 0600 BEFORE any change, then applies one
    ``set-config`` with the packaged rules. Any failure after the save
    leaves the file in place and reports its location."""
    if harness not in _HARNESSES:
        raise ScopePilotError(
            f"unknown AO orchestrator harness {harness!r}: expected "
            "claude-code|codex")
    state_dir, path = _state_path(data_dir, project_id)
    if os.path.lexists(path):
        raise Conflict(
            f"saved prior orchestrator state already exists at {path}; "
            "refusing to overwrite (restore it with `scopepilot ao "
            "disable` or remove it manually)")
    rules_text = _load_rules()
    config = _require_config(_project(project_id), project_id)
    orch = config.get("orchestrator")
    if orch is not None:
        if not isinstance(orch, dict):
            raise ScopePilotError(
                f"AO project {project_id} has a non-object "
                f"config.orchestrator ({orch!r}); the adapter cannot "
                "round-trip it — refusing before any change")
        a = orch.get("agent")
        if a is not None and not isinstance(a, str):
            raise ScopePilotError(
                f"AO project {project_id} has a non-string "
                f"config.orchestrator.agent ({a!r}); the adapter "
                "cannot restore it — refusing before any change")
    for key in _SIBLING_KEYS:
        if key in config and config[key] is not None \
                and not isinstance(config[key], str):
            raise ScopePilotError(
                f"AO project {project_id} has a non-string "
                f"config.{key} ({config[key]!r}); the adapter cannot "
                "round-trip it — refusing before any change")
    if config.get(_RULES_FILE_KEY):
        raise Conflict(
            f"AO project {project_id} has config.{_RULES_FILE_KEY} "
            f"set ({config[_RULES_FILE_KEY]!r}); a rules file lives in "
            "an independent field the documented adapter surface can "
            "neither replace nor restore — refusing WITHOUT saving "
            "state or changing AO. Unset the rules file first "
            "(`ao project set-config --orchestrator-rules-file ''`) or "
            "enable manually")
    snap = _snapshot(config)
    _save_state(state_dir, path, snap)
    try:
        run_ao(_set_config_argv(project_id, harness, rules_text))
    except Exception as e:
        # run_ao classifies everything it can as ScopePilotError, but
        # any failure after the save — classified or not — must leave
        # the file in place AND report where the backup lives.
        detail = (str(e) if isinstance(e, ScopePilotError)
                  else f"{type(e).__name__}: {e}")
        raise ScopePilotError(
            f"{detail}\nprior orchestrator state preserved at {path}; "
            "restore it with `scopepilot ao disable`") from e
    return {"project_id": project_id, "enabled": True,
            "harness": harness, "state_file": path,
            "previous": snap}


def disable(data_dir, project_id):
    """Restore the saved pre-ScopePilot orchestrator config (AC-D1).

    No saved state → refusal with NO AO call. The recorded agent and
    rules are restored verbatim — an absent or empty prior rules value
    is sent as ``""``, which omitempty serializes back as absent — in
    ONE set-config merge that preserves every field the adapter does
    not own. The live config is then READ BACK and must match the
    snapshot (exact orchestrator modulo empty fields, byte-exact
    nonempty rules, absent/empty rules reading back absent or empty,
    the rulesFile field untouched). A read-back whose ``config`` is
    missing, null or non-object can never verify the restore — even
    against an effectively empty snapshot — so it fails the same way.
    A saved file that is not the recorded snapshot object or carries
    non-string fields fails closed before any AO call rather than
    substituting invented values. The state file is deleted ONLY after
    a verified restore — any failure or mismatch keeps it for retry or
    manual repair."""
    _, path = _state_path(data_dir, project_id)
    if not os.path.lexists(path):
        raise Conflict(
            f"no saved orchestrator state at {path}; nothing to "
            "restore — no AO call made")
    snap = _read_state(path)
    orch = snap["orchestrator"]
    agent = (orch.get("agent") or "") if isinstance(orch, dict) else ""
    rules = snap.get(_RULES_KEY) or ""
    try:
        run_ao(_set_config_argv(project_id, agent, rules))
        live_config = _require_config(_project(project_id), project_id)
    except Exception as e:
        detail = (str(e) if isinstance(e, ScopePilotError)
                  else f"{type(e).__name__}: {e}")
        raise ScopePilotError(
            f"{detail}\nsaved orchestrator state preserved at {path}; "
            "retry `scopepilot ao disable` or restore manually") from e
    mismatch = _restore_mismatch(snap, live_config)
    if mismatch:
        raise ScopePilotError(
            f"orchestrator restore verification failed: {mismatch}. "
            f"Saved prior state kept at {path}; inspect the live "
            "config, then retry `scopepilot ao disable` or repair "
            "manually")
    try:
        os.remove(path)
    except FileNotFoundError:
        pass
    return {"project_id": project_id, "enabled": False,
            "restored": {"agent": agent,
                         "rules": rules or None},
            "snapshot": snap}


def status(data_dir, project_id):
    """AC-S1: ``enabled``/``disabled``/``drifted`` from the live
    ``ao project get --json`` (read-only).

    ``enabled`` — saved state exists and the live sibling
    ``config.orchestratorRules`` carries the packaged rules' exact
    version-marker line; ``disabled`` — neither; any other combination
    is ``drifted`` — including REVERSE drift (saved state while the
    live rules reverted to the prior value) and a marker appearing
    with no saved state."""
    _, path = _state_path(data_dir, project_id)
    saved = os.path.lexists(path)
    rules = _config(_project(project_id)).get(_RULES_KEY)
    marker_line = _rules_marker()
    marker = isinstance(rules, str) and marker_line in {
        line.strip() for line in rules.splitlines()}
    if saved and marker:
        return "enabled"
    if not saved and not marker:
        return "disabled"
    return "drifted"
