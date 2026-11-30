"""ScopePilot-as-orchestrator rules adapter for AO projects (M11, D-161).

The owner picks "ScopePilot" as the orchestrator of an Orchestrator.inc
project. AO's orchestrator agent list is compiled in, so the approved
route is a RULES ADAPTER: AO keeps a real harness (claude-code or codex)
for the orchestrator session and ScopePilot installs standing
orchestrator rules telling that session to plan and dispatch through the
``scopepilot`` CLI.

All AO CLI calls go through the existing ``ao_agent.run_ao`` seam. The
documented surface used here is exactly:

- ``ao project get <id> --json`` — read the project config;
  ``config.orchestrator`` carries ``agent`` and ``rules``.
- ``ao project set-config <id> --orchestrator-agent <h>
  --orchestrator-rules <text>`` — field flags change only the named
  fields; the daemon merges them into the saved config in one update.

State is a per-project file ``<data-dir>/ao-adapter/<project>.json``
containing the prior ``config.orchestrator`` value verbatim (exact JSON,
``null`` when the project had none), created atomically at 0600 with an
exclusive link BEFORE any AO mutation — a concurrent or repeated enable
can never overwrite the original backup. ``disable`` restores the saved
agent/rules exactly (an absent prior value is restored as the empty
string, which AO serializes back as absent) and deletes the file only
after ``set-config`` succeeds. ``status`` is read-only: ``enabled`` when
saved state exists and the live rules carry the packaged rules' exact
version-marker line (e.g. ``scopepilot-rules-version: 1``) — a
different version or a bare prefix does not count — ``disabled`` when
neither holds, ``drifted`` otherwise.

Residual (documented): AO 0.15.6 exposes no config revision/etag, so a
racing external write to the orchestrator leaves inside the single
set-config call is last-writer-wins and undetectable through the CLI.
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

# State directory under --data-dir; <project>.json holds the verbatim
# prior config.orchestrator JSON.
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


def _orchestrator(config):
    """``config.orchestrator`` exactly as AO reported it (any JSON
    value; None when absent)."""
    if not isinstance(config, dict):
        return None
    return copy.deepcopy(config.get("orchestrator"))


def _save_state(state_dir, path, prev_orch):
    """Atomically create the state file at 0600 containing the prior
    ``config.orchestrator`` JSON verbatim, refusing an existing path.
    The content is written to a sibling tempfile and fsynced, then
    claimed with ``os.link`` — a single atomic operation that fails
    EEXIST instead of overwriting, so a concurrent enable preserves the
    prior file and can never interleave a partial write."""
    os.makedirs(state_dir, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".state-", dir=state_dir)
    try:
        try:
            with os.fdopen(fd, "w") as f:
                f.write(json.dumps(prev_orch, indent=2, sort_keys=True)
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
    """The verbatim prior ``config.orchestrator`` JSON, or a refusal —
    an unreadable/corrupt state file stops the restore before any AO
    call so the evidence is never destroyed."""
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError) as e:
        raise ScopePilotError(
            f"cannot read saved orchestrator state {path}: {e}") from e


def _set_config_argv(project_id, agent, rules):
    """The single documented write: field flags only, one daemon-side
    merge (never --config-json/--clear, which would erase fields the
    adapter does not own)."""
    return ["project", "set-config", project_id,
            "--orchestrator-agent", agent,
            "--orchestrator-rules", rules]


def enable(data_dir, project_id, *, harness):
    """Install ScopePilot's orchestrator rules on an AO project (AC-E1).

    Validates the harness, snapshots the prior ``config.orchestrator``
    to ``<data-dir>/ao-adapter/<project>.json`` atomically at 0600
    BEFORE any change, then applies one ``set-config`` with the
    packaged rules. Refuses an existing state file, a failed
    ``project get``, or an unknown harness; any failure after the save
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
    prev_orch = _orchestrator(_project(project_id).get("config"))
    _save_state(state_dir, path, prev_orch)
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
            "previous_orchestrator": prev_orch}


def disable(data_dir, project_id):
    """Restore the saved pre-ScopePilot orchestrator config (AC-D1).

    No saved state → refusal with NO AO call. The recorded agent and
    rules are restored verbatim — an absent prior value is sent as the
    empty string, which serializes back as absent on the next read —
    in ONE set-config merge that preserves every field the adapter does
    not own. A saved value that is not the recorded orchestrator object
    or carries non-string agent/rules fails closed rather than
    substituting invented values. The state file is deleted only after
    set-config succeeds; a failed restore keeps it for retry."""
    _, path = _state_path(data_dir, project_id)
    if not os.path.lexists(path):
        raise Conflict(
            f"no saved orchestrator state at {path}; nothing to "
            "restore — no AO call made")
    prev = _read_state(path)
    agent = rules = ""
    if prev is not None:
        if not isinstance(prev, dict):
            raise ScopePilotError(
                f"saved orchestrator state at {path} is "
                f"{type(prev).__name__}, not the recorded "
                "config.orchestrator object; refusing to guess the "
                "restore — fix or remove the state file manually")
        for key in ("agent", "rules"):
            v = prev.get(key)
            if v is not None and not isinstance(v, str):
                raise ScopePilotError(
                    f"saved orchestrator state at {path} has a "
                    f"non-string {key!r} value ({v!r}); refusing to "
                    "replace it with the empty string — fix or remove "
                    "the state file manually")
        agent = prev.get("agent") or ""
        rules = prev.get("rules") or ""
    run_ao(_set_config_argv(project_id, agent, rules))
    try:
        os.remove(path)
    except FileNotFoundError:
        pass
    return {"project_id": project_id, "enabled": False,
            "restored": {"agent": agent, "rules": rules}}


def status(data_dir, project_id):
    """AC-S1: ``enabled``/``disabled``/``drifted`` from the live
    ``ao project get --json`` (read-only).

    ``enabled`` — saved state exists and the live orchestrator rules
    carry the packaged rules' exact version-marker line;
    ``disabled`` — neither; any other combination (saved without the
    marker, or the marker without saved state) is ``drifted``."""
    _, path = _state_path(data_dir, project_id)
    saved = os.path.lexists(path)
    config = _project(project_id).get("config")
    orch = config.get("orchestrator") if isinstance(config, dict) \
        else None
    rules = orch.get("rules") if isinstance(orch, dict) else ""
    marker_line = _rules_marker()
    marker = isinstance(rules, str) and marker_line in {
        line.strip() for line in rules.splitlines()}
    if saved and marker:
        return "enabled"
    if not saved and not marker:
        return "disabled"
    return "drifted"
