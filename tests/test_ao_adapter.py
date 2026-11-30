"""Unit + CLI integration tests for the D-161 orchestrator rules
adapter (M11) — ``scopepilot ao enable|disable|status``.

Every test names the AC it covers:

- AC-E1 enable: snapshots the prior ``config.orchestrator`` verbatim to
  ``<data>/ao-adapter/<project>.json`` (atomic, 0600) BEFORE mutating
  AO, then runs ONE documented ``project set-config`` with
  ``--orchestrator-agent``/``--orchestrator-rules``. Refuses an existing
  state file, a failed ``project get`` and an unknown harness; a
  set-config failure leaves the saved file and reports its location.
- AC-D1 disable: restores the saved agent/rules exactly (an absent
  prior rules value is restored as ``""``), deleting the state file
  only after set-config succeeds. No saved state → refusal with NO AO
  call.
- AC-S1 status: ``enabled`` (saved state + live rules carry the
  packaged rules' exact version-marker line, e.g.
  ``scopepilot-rules-version: 1`` — a different version or a bare
  prefix does not count), ``disabled`` (neither), ``drifted``
  (exactly one) — read-only ``project get --json`` and no
  connect/migrate, so the data dir and scopepilot.db are never
  created or changed.

All ``ao`` calls go to a fake executable on AO_BIN that records argv and
serves canned project state — no live AO daemon, no real config writes.
The packaged ``scopepilot/ao_rules.md`` is owned by the parallel rules
task; these tests monkeypatch ``ao_adapter._load_rules`` so they do not
depend on it landing.
"""
import json
import os
import stat
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).parent.parent))

from scopepilot import ao_adapter, cli
from scopepilot.errors import Conflict, ScopePilotError


# Canned packaged-rules text standing in for scopepilot/ao_rules.md;
# carries the AC-E2 version marker line.
FAKE_RULES = ("# ScopePilot orchestrator rules\n"
              "scopepilot-rules-version: 1\n"
              "Plan and dispatch through the scopepilot CLI only.\n")

# A minimal fake `ao` daemon: records every argv, answers
# `project get <id> --json` from the projects registry and applies
# `project set-config` orchestrator field flags. "fail_get"/"fail_set"
# state keys inject failures.
FAKE_AO_SCRIPT = """#!/usr/bin/env python3
import json, os, sys

st_path = os.environ["AO_FAKE_STATE"]
with open(st_path) as f:
    st = json.load(f)
with open(st["log"], "a") as f:
    f.write(json.dumps(sys.argv[1:]) + "\\n")
args = sys.argv[1:]

def emit(obj):
    print(json.dumps(obj)); sys.exit(0)

def fail(msg, rc=3):
    print(msg, file=sys.stderr); sys.exit(rc)

def save():
    with open(st_path, "w") as f:
        json.dump(st, f)

def opt(name):
    return args[args.index(name) + 1] if name in args else None

if args[:2] == ["project", "get"]:
    if st.get("fail_get"):
        fail("injected get failure", 7)
    p = st["projects"].get(args[2])
    if p is None:
        fail("project %s not found" % args[2], 3)
    emit({"status": "ok", "project": p})

if args[:2] == ["project", "set-config"]:
    p = st["projects"].get(args[2])
    if p is None:
        fail("project %s not found" % args[2], 3)
    if st.get("fail_set"):
        fail("injected set-config failure", 7)
    orch = p.setdefault("config", {}).setdefault("orchestrator", {})
    a, r = opt("--orchestrator-agent"), opt("--orchestrator-rules")
    if a is not None:
        orch["agent"] = a
    if r is not None:
        orch["rules"] = r
    save()
    emit({"status": "ok"})

fail("unsupported args: %s" % args, 2)
"""


class FakeAo:
    def __init__(self, state_path, log):
        self.state_path = state_path
        self.log = log

    def state(self):
        return json.loads(self.state_path.read_text())

    def save(self, st):
        self.state_path.write_text(json.dumps(st))

    def calls(self):
        if not self.log.exists():
            return []
        return [json.loads(l) for l in
                self.log.read_text().splitlines()]


@pytest.fixture
def fake_ao(tmp_path, monkeypatch):
    script = tmp_path / "fake-ao"
    script.write_text(FAKE_AO_SCRIPT)
    script.chmod(0o755)
    state_path = tmp_path / "ao_state.json"
    log = tmp_path / "ao_calls.log"
    state_path.write_text(json.dumps(
        {"log": str(log), "projects": {}}))
    monkeypatch.setenv("AO_BIN", str(script))
    monkeypatch.setenv("AO_FAKE_STATE", str(state_path))
    return FakeAo(state_path, log)


@pytest.fixture
def rules(monkeypatch):
    """Stand in for the packaged scopepilot/ao_rules.md (parallel task)."""
    monkeypatch.setattr(ao_adapter, "_load_rules", lambda: FAKE_RULES)
    return FAKE_RULES


@pytest.fixture
def data_dir(tmp_path):
    d = tmp_path / "data"
    d.mkdir()
    return str(d)


def add_project(fake, pid, config):
    st = fake.state()
    st["projects"][pid] = {"id": pid, "name": pid,
                           "config": config}
    fake.save(st)


def set_flag(fake, key):
    st = fake.state()
    st[key] = True
    fake.save(st)


def state_path(data_dir, pid):
    return os.path.join(data_dir, "ao-adapter", pid + ".json")


def read_state(data_dir, pid):
    with open(state_path(data_dir, pid)) as f:
        return json.load(f)


def write_state(data_dir, pid, payload):
    p = state_path(data_dir, pid)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as f:
        if isinstance(payload, str):
            f.write(payload)
        else:
            json.dump(payload, f)


PRIOR_ORCH = {"agent": "devin", "rules": "prior rules body",
              "agentConfig": {"x": 1}}
OTHER_CONFIG = {"worker": {"agent": "devin"}, "customKey": {"keep": 1}}


def install_state(fake, pid, prior=None):
    """Pre-condition for disable/status: state file + live config
    showing our install."""
    add_project(fake, pid, dict(OTHER_CONFIG, orchestrator={
        "agent": "claude-code", "rules": FAKE_RULES}))
    return prior


# ------------------------------------------------------------- AC-E1


@pytest.mark.unit
def test_e1_enable_snapshots_prior_then_one_set_config(
        fake_ao, rules, data_dir):
    """AC-E1: enable saves the prior config.orchestrator verbatim at
    0600 BEFORE the change, then applies exactly one documented
    set-config (agent + packaged rules text)."""
    add_project(fake_ao, "p1", dict(OTHER_CONFIG,
                                    orchestrator=PRIOR_ORCH))
    out = ao_adapter.enable(data_dir, "p1", harness="claude-code")
    assert out["enabled"] is True and out["harness"] == "claude-code"
    assert out["state_file"] == state_path(data_dir, "p1")
    assert fake_ao.calls() == [
        ["project", "get", "p1", "--json"],
        ["project", "set-config", "p1",
         "--orchestrator-agent", "claude-code",
         "--orchestrator-rules", FAKE_RULES]]
    # prior orchestrator saved verbatim (exact JSON), mode 0600
    assert read_state(data_dir, "p1") == PRIOR_ORCH
    mode = stat.S_IMODE(os.stat(state_path(data_dir, "p1")).st_mode)
    assert mode == 0o600
    live = fake_ao.state()["projects"]["p1"]["config"]["orchestrator"]
    assert live["agent"] == "claude-code"
    assert live["rules"] == FAKE_RULES


@pytest.mark.unit
def test_e1_enable_absent_orchestrator_saves_null(fake_ao, rules,
                                                  data_dir):
    """AC-E1: a project with no config.orchestrator snapshots null —
    disable then restores empty agent/rules."""
    add_project(fake_ao, "p1", dict(OTHER_CONFIG))
    ao_adapter.enable(data_dir, "p1", harness="codex")
    assert read_state(data_dir, "p1") is None
    assert fake_ao.calls()[1] == [
        "project", "set-config", "p1",
        "--orchestrator-agent", "codex",
        "--orchestrator-rules", FAKE_RULES]


@pytest.mark.unit
def test_e1_enable_refuses_unknown_harness_no_ao_call(
        fake_ao, rules, data_dir):
    """AC-E1: a harness outside claude-code|codex is refused before any
    AO call."""
    add_project(fake_ao, "p1", dict(OTHER_CONFIG,
                                    orchestrator=PRIOR_ORCH))
    with pytest.raises(ScopePilotError, match="unknown AO orchestrator"):
        ao_adapter.enable(data_dir, "p1", harness="devin")
    assert fake_ao.calls() == []
    assert not os.path.exists(state_path(data_dir, "p1"))


@pytest.mark.unit
def test_e1_enable_refuses_existing_state_and_preserves_it(
        fake_ao, rules, data_dir):
    """AC-E1: a saved prior state refuses the enable — the original
    backup is never overwritten, and no AO call is made."""
    add_project(fake_ao, "p1", dict(OTHER_CONFIG,
                                    orchestrator=PRIOR_ORCH))
    write_state(data_dir, "p1", {"agent": "orig", "rules": "orig"})
    with pytest.raises(Conflict, match="already exists"):
        ao_adapter.enable(data_dir, "p1", harness="claude-code")
    assert fake_ao.calls() == []
    assert read_state(data_dir, "p1") == {"agent": "orig",
                                        "rules": "orig"}


@pytest.mark.unit
def test_e1_save_state_claim_is_atomic_and_keeps_prior(
        fake_ao, rules, data_dir, monkeypatch):
    """AC-E1 safeguard: the exclusive link claim fails EEXIST instead of
    overwriting — a state file landing between the early check and the
    save still wins, and its prior content is preserved."""
    add_project(fake_ao, "p1", dict(OTHER_CONFIG,
                                    orchestrator=PRIOR_ORCH))
    real_save = ao_adapter._save_state

    def racing_save(state_dir, path, prev):
        write_state(data_dir, "p1", {"agent": "raced"})
        return real_save(state_dir, path, prev)

    monkeypatch.setattr(ao_adapter, "_save_state", racing_save)
    with pytest.raises(Conflict):
        ao_adapter.enable(data_dir, "p1", harness="claude-code")
    assert read_state(data_dir, "p1") == {"agent": "raced"}


@pytest.mark.unit
def test_e1_enable_failed_get_saves_nothing(fake_ao, rules, data_dir):
    """AC-E1: a failed `project get` refuses — no state file, no
    set-config."""
    add_project(fake_ao, "p1", dict(OTHER_CONFIG))
    set_flag(fake_ao, "fail_get")
    with pytest.raises(ScopePilotError):
        ao_adapter.enable(data_dir, "p1", harness="claude-code")
    assert fake_ao.calls() == [["project", "get", "p1", "--json"]]
    assert not os.path.exists(state_path(data_dir, "p1"))
    # an unknown project fails the same way
    with pytest.raises(ScopePilotError):
        ao_adapter.enable(data_dir, "missing", harness="claude-code")
    assert not os.path.exists(state_path(data_dir, "missing"))


@pytest.mark.unit
def test_e1_enable_set_config_failure_keeps_state_and_reports_path(
        fake_ao, rules, data_dir):
    """AC-E1: a failure after the save leaves the prior-state file in
    place and the error reports its location."""
    add_project(fake_ao, "p1", dict(OTHER_CONFIG,
                                    orchestrator=PRIOR_ORCH))
    set_flag(fake_ao, "fail_set")
    with pytest.raises(ScopePilotError) as ei:
        ao_adapter.enable(data_dir, "p1", harness="claude-code")
    path = state_path(data_dir, "p1")
    assert path in str(ei.value)
    assert read_state(data_dir, "p1") == PRIOR_ORCH


@pytest.mark.unit
def test_e1_enable_unclassified_set_config_error_reports_path(
        fake_ao, rules, data_dir, monkeypatch):
    """AC-E1: even a failure run_ao did not classify (a non-
    ScopePilotError escaping the seam) after the save leaves the
    prior-state file in place and reports its location."""
    add_project(fake_ao, "p1", dict(OTHER_CONFIG,
                                    orchestrator=PRIOR_ORCH))
    real_run_ao = ao_adapter.run_ao

    def flaky(argv, **kw):
        if argv[1] == "set-config":
            raise ValueError("boom")
        return real_run_ao(argv, **kw)

    monkeypatch.setattr(ao_adapter, "run_ao", flaky)
    with pytest.raises(ScopePilotError) as ei:
        ao_adapter.enable(data_dir, "p1", harness="claude-code")
    path = state_path(data_dir, "p1")
    assert path in str(ei.value)
    assert "boom" in str(ei.value)
    assert read_state(data_dir, "p1") == PRIOR_ORCH


@pytest.mark.unit
@pytest.mark.parametrize("pid", ["../escape", "a/b", "..", "a\\b", ""])
def test_e1_enable_rejects_traversal_project_id(fake_ao, rules,
                                                data_dir, pid):
    """AC-E1 safeguard: a project id that could escape the state dir is
    refused before any AO call or file write."""
    with pytest.raises(ScopePilotError, match="invalid AO project id"):
        ao_adapter.enable(data_dir, pid, harness="claude-code")
    assert fake_ao.calls() == []
    assert not os.path.exists(
        os.path.join(data_dir, "escape.json"))


@pytest.mark.unit
def test_e1_enable_missing_packaged_rules_fails_before_save(
        fake_ao, data_dir, monkeypatch):
    """AC-E1/E2 seam: without the packaged ao_rules.md the enable fails
    on the local precondition — no AO call, no save, no mutation."""
    add_project(fake_ao, "p1", dict(OTHER_CONFIG,
                                    orchestrator=PRIOR_ORCH))
    monkeypatch.setattr(
        ao_adapter, "_load_rules",
        lambda: (_ for _ in ()).throw(
            ScopePilotError("packaged rules ao_rules.md not found")))
    with pytest.raises(ScopePilotError, match="ao_rules.md"):
        ao_adapter.enable(data_dir, "p1", harness="claude-code")
    assert fake_ao.calls() == []
    assert not os.path.exists(state_path(data_dir, "p1"))


# ------------------------------------------------------------- AC-D1


@pytest.mark.unit
def test_d1_disable_restores_exact_prior_then_deletes_state(
        fake_ao, data_dir):
    """AC-D1: disable restores the recorded agent/rules verbatim in one
    set-config, then deletes the state file."""
    install_state(fake_ao, "p1")
    write_state(data_dir, "p1", PRIOR_ORCH)
    out = ao_adapter.disable(data_dir, "p1")
    assert out["enabled"] is False
    assert out["restored"] == {"agent": "devin",
                             "rules": "prior rules body"}
    assert fake_ao.calls() == [
        ["project", "set-config", "p1",
         "--orchestrator-agent", "devin",
         "--orchestrator-rules", "prior rules body"]]
    assert not os.path.exists(state_path(data_dir, "p1"))
    live = fake_ao.state()["projects"]["p1"]["config"]["orchestrator"]
    assert live == {"agent": "devin", "rules": "prior rules body"}


@pytest.mark.unit
@pytest.mark.parametrize("prior,agent,rules", [
    ({"agent": "devin"}, "devin", ""),
    ({"agent": "devin", "rules": None}, "devin", ""),
    (None, "", ""),
    ({}, "", ""),
])
def test_d1_disable_missing_prior_values_restore_empty(
        fake_ao, data_dir, prior, agent, rules):
    """AC-D1: an absent prior rules value is restored as the empty
    string (AO serializes it back as absent); a null/empty prior
    orchestrator restores empty agent and rules."""
    install_state(fake_ao, "p1")
    write_state(data_dir, "p1", prior)
    ao_adapter.disable(data_dir, "p1")
    assert fake_ao.calls() == [
        ["project", "set-config", "p1",
         "--orchestrator-agent", agent,
         "--orchestrator-rules", rules]]


@pytest.mark.unit
def test_d1_disable_without_saved_state_makes_no_ao_call(
        fake_ao, data_dir):
    """AC-D1: no saved state → refusal, and NO AO call at all."""
    add_project(fake_ao, "p1", dict(OTHER_CONFIG,
                                    orchestrator=PRIOR_ORCH))
    with pytest.raises(Conflict, match="nothing to restore"):
        ao_adapter.disable(data_dir, "p1")
    assert fake_ao.calls() == []


@pytest.mark.unit
def test_d1_disable_set_config_failure_keeps_state(
        fake_ao, data_dir):
    """AC-D1: the state file is deleted only after set-config succeeds;
    a failed restore keeps it for retry."""
    install_state(fake_ao, "p1")
    write_state(data_dir, "p1", PRIOR_ORCH)
    set_flag(fake_ao, "fail_set")
    with pytest.raises(ScopePilotError):
        ao_adapter.disable(data_dir, "p1")
    assert read_state(data_dir, "p1") == PRIOR_ORCH


@pytest.mark.unit
def test_d1_disable_corrupt_state_refuses_before_ao_call(
        fake_ao, data_dir):
    """AC-D1 safeguard: an unreadable state file fails before any AO
    call so the only copy of the original config is never destroyed."""
    install_state(fake_ao, "p1")
    write_state(data_dir, "p1", "{not json")
    with pytest.raises(ScopePilotError, match="cannot read"):
        ao_adapter.disable(data_dir, "p1")
    assert fake_ao.calls() == []


@pytest.mark.unit
@pytest.mark.parametrize("payload", [
    {"agent": 7, "rules": "ok"},
    {"agent": "ok", "rules": ["x"]},
    {"agent": "ok", "rules": {"x": 1}},
    ["agent", "rules"],
    42,
    True,
])
def test_d1_disable_invalid_saved_state_fails_closed(
        fake_ao, data_dir, payload):
    """AC-D1 safeguard: a saved state that is not the recorded
    orchestrator object, or carries non-string agent/rules, refuses
    the restore BEFORE any AO call instead of substituting the empty
    string — the file is kept unchanged for manual repair."""
    install_state(fake_ao, "p1")
    write_state(data_dir, "p1", payload)
    with pytest.raises(ScopePilotError,
                       match="saved orchestrator state"):
        ao_adapter.disable(data_dir, "p1")
    assert fake_ao.calls() == []
    assert read_state(data_dir, "p1") == payload


@pytest.mark.unit
@pytest.mark.parametrize("pid", ["../escape", "a/b", ".."])
def test_d1_disable_rejects_traversal_project_id(fake_ao, data_dir,
                                                 pid):
    with pytest.raises(ScopePilotError, match="invalid AO project id"):
        ao_adapter.disable(data_dir, pid)
    assert fake_ao.calls() == []


# ------------------------------------------------------------- AC-S1


@pytest.mark.unit
def test_s1_status_enabled(fake_ao, rules, data_dir):
    """AC-S1: saved state + live rules carrying the version marker →
    'enabled'; read-only (a single project get)."""
    install_state(fake_ao, "p1")
    write_state(data_dir, "p1", PRIOR_ORCH)
    assert ao_adapter.status(data_dir, "p1") == "enabled"
    assert fake_ao.calls() == [["project", "get", "p1", "--json"]]


@pytest.mark.unit
def test_s1_status_disabled(fake_ao, rules, data_dir):
    """AC-S1: no saved state and no rules marker → 'disabled'."""
    add_project(fake_ao, "p1", dict(OTHER_CONFIG,
                                    orchestrator=PRIOR_ORCH))
    assert ao_adapter.status(data_dir, "p1") == "disabled"


@pytest.mark.unit
def test_s1_status_drifted_saved_without_marker(fake_ao, rules,
                                                data_dir):
    """AC-S1: saved state but the live rules lost the marker (external
    change) → 'drifted'."""
    add_project(fake_ao, "p1", dict(OTHER_CONFIG, orchestrator={
        "agent": "claude-code", "rules": "someone else's rules"}))
    write_state(data_dir, "p1", PRIOR_ORCH)
    assert ao_adapter.status(data_dir, "p1") == "drifted"


@pytest.mark.unit
def test_s1_status_drifted_marker_without_saved(fake_ao, rules,
                                                data_dir):
    """AC-S1: the marker present in live rules without any saved state
    (enabled outside the adapter) → 'drifted'."""
    install_state(fake_ao, "p1")  # live rules carry the marker
    assert ao_adapter.status(data_dir, "p1") == "drifted"


@pytest.mark.unit
def test_s1_status_drifted_when_orchestrator_removed(
        fake_ao, rules, data_dir):
    """AC-S1: saved state with no live orchestrator block → 'drifted'."""
    add_project(fake_ao, "p1", dict(OTHER_CONFIG))
    write_state(data_dir, "p1", PRIOR_ORCH)
    assert ao_adapter.status(data_dir, "p1") == "drifted"


@pytest.mark.unit
@pytest.mark.parametrize("live_rules", [
    "scopepilot-rules-version: 2\n",   # a different version
    "scopepilot-rules-version:\n",     # the bare prefix
    "scopepilot-rules-version: 10\n",  # a longer version number
    "scopepilot-rules-version:1\n",    # missing space
    "note: scopepilot-rules-version: 1\n",  # marker in a longer line
])
def test_s1_status_marker_requires_exact_version_line(
        fake_ao, rules, data_dir, live_rules):
    """AC-S1: only the packaged rules' exact marker line counts —
    anything merely carrying the ``scopepilot-rules-version:`` prefix
    is not 'enabled': drifted with saved state, disabled without."""
    add_project(fake_ao, "p1", dict(OTHER_CONFIG, orchestrator={
        "agent": "claude-code", "rules": live_rules}))
    write_state(data_dir, "p1", PRIOR_ORCH)
    assert ao_adapter.status(data_dir, "p1") == "drifted"
    os.remove(state_path(data_dir, "p1"))
    assert ao_adapter.status(data_dir, "p1") == "disabled"


# ------------------------------------------- CLI integration (fake ao)


@pytest.mark.integration
def test_e1_cli_enable_writes_state_and_report(
        fake_ao, rules, data_dir, capsys):
    """AC-E1 through the real CLI: `scopepilot --data-dir D ao enable
    p1 --harness claude-code` exits 0, prints the report JSON and
    records the documented argv."""
    add_project(fake_ao, "p1", dict(OTHER_CONFIG,
                                    orchestrator=PRIOR_ORCH))
    rc = cli.main(["--data-dir", data_dir,
                   "ao", "enable", "p1", "--harness", "claude-code"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["enabled"] is True
    assert out["state_file"] == state_path(data_dir, "p1")
    assert read_state(data_dir, "p1") == PRIOR_ORCH
    assert fake_ao.calls()[-1] == [
        "project", "set-config", "p1",
        "--orchestrator-agent", "claude-code",
        "--orchestrator-rules", FAKE_RULES]


@pytest.mark.integration
def test_cli_enable_disable_status_cycle(
        fake_ao, rules, data_dir, capsys):
    """AC-E1/D1/S1 end-to-end: enable → status 'enabled' → disable →
    status 'disabled', all through the CLI."""
    add_project(fake_ao, "p1", dict(OTHER_CONFIG,
                                    orchestrator=PRIOR_ORCH))
    assert cli.main(["--data-dir", data_dir,
                     "ao", "enable", "p1",
                     "--harness", "claude-code"]) == 0
    capsys.readouterr()
    assert cli.main(["--data-dir", data_dir,
                     "ao", "status", "p1"]) == 0
    assert capsys.readouterr().out.strip() == "enabled"
    assert cli.main(["--data-dir", data_dir,
                     "ao", "disable", "p1"]) == 0
    capsys.readouterr()
    assert not os.path.exists(state_path(data_dir, "p1"))
    assert cli.main(["--data-dir", data_dir,
                     "ao", "status", "p1"]) == 0
    assert capsys.readouterr().out.strip() == "disabled"
    live = fake_ao.state()["projects"]["p1"]["config"]["orchestrator"]
    assert live["agent"] == "devin"
    assert live["rules"] == "prior rules body"


@pytest.mark.integration
def test_cli_data_dir_after_subcommand(fake_ao, rules, data_dir,
                                       capsys):
    """--data-dir is accepted after the subcommand as well as in the
    global position."""
    add_project(fake_ao, "p1", dict(OTHER_CONFIG,
                                    orchestrator=PRIOR_ORCH))
    assert cli.main(["ao", "enable", "p1",
                     "--harness", "claude-code",
                     "--data-dir", data_dir]) == 0
    capsys.readouterr()
    assert os.path.exists(state_path(data_dir, "p1"))
    # global position still works
    assert cli.main(["--data-dir", data_dir,
                     "ao", "status", "p1"]) == 0
    assert capsys.readouterr().out.strip() == "enabled"
    # and after the subcommand for disable
    assert cli.main(["ao", "disable", "p1",
                     "--data-dir", data_dir]) == 0
    assert not os.path.exists(state_path(data_dir, "p1"))


@pytest.mark.integration
def test_cli_enable_unknown_harness_argparse_rejects(
        fake_ao, rules, data_dir):
    """AC-E1: an unknown harness is rejected by the CLI (argparse exit
    2) before the adapter or AO run."""
    add_project(fake_ao, "p1", dict(OTHER_CONFIG))
    with pytest.raises(SystemExit) as ei:
        cli.main(["--data-dir", data_dir,
                  "ao", "enable", "p1", "--harness", "devin"])
    assert ei.value.code == 2
    assert fake_ao.calls() == []


@pytest.mark.integration
def test_d1_cli_disable_without_state_exits_2_no_ao_call(
        fake_ao, data_dir, capsys):
    """AC-D1 through the CLI: no saved state → error exit 2, no AO
    call."""
    add_project(fake_ao, "p1", dict(OTHER_CONFIG,
                                    orchestrator=PRIOR_ORCH))
    assert cli.main(["--data-dir", data_dir,
                     "ao", "disable", "p1"]) == 2
    assert "nothing to restore" in capsys.readouterr().err
    assert fake_ao.calls() == []


@pytest.mark.integration
def test_s1_cli_status_prints_state_word(fake_ao, rules, data_dir,
                                         capsys):
    """AC-S1 through the CLI: `ao status` prints the bare state word
    and stays read-only."""
    add_project(fake_ao, "p1", dict(OTHER_CONFIG, orchestrator={
        "agent": "claude-code", "rules": FAKE_RULES}))
    write_state(data_dir, "p1", PRIOR_ORCH)
    assert cli.main(["--data-dir", data_dir,
                     "ao", "status", "p1"]) == 0
    assert capsys.readouterr().out.strip() == "enabled"
    assert fake_ao.calls() == [["project", "get", "p1", "--json"]]


@pytest.mark.integration
def test_s1_cli_status_version_2_rules_print_drifted(
        fake_ao, rules, data_dir, capsys):
    """AC-S1 through the CLI: live rules carrying only a different
    marker version are not 'enabled' — status prints 'drifted'."""
    add_project(fake_ao, "p1", dict(OTHER_CONFIG, orchestrator={
        "agent": "claude-code",
        "rules": "scopepilot-rules-version: 2\n"}))
    write_state(data_dir, "p1", PRIOR_ORCH)
    assert cli.main(["--data-dir", data_dir,
                     "ao", "status", "p1"]) == 0
    assert capsys.readouterr().out.strip() == "drifted"


@pytest.mark.integration
def test_s1_cli_adapter_commands_never_create_data_dir_or_db(
        fake_ao, rules, data_dir, capsys):
    """AC-S1 read-only through the CLI: adapter commands are dispatched
    before connect/migrate, so a missing --data-dir stays missing and
    no scopepilot.db is ever created."""
    missing = os.path.join(data_dir, "missing-dir")
    add_project(fake_ao, "p1", dict(OTHER_CONFIG, orchestrator={
        "agent": "claude-code", "rules": "unrelated rules"}))
    assert cli.main(["--data-dir", missing,
                     "ao", "status", "p1"]) == 0
    assert capsys.readouterr().out.strip() == "disabled"
    assert not os.path.exists(missing)
    # a refused disable creates nothing either
    assert cli.main(["--data-dir", missing,
                     "ao", "disable", "p1"]) == 2
    capsys.readouterr()
    assert not os.path.exists(missing)


@pytest.mark.integration
def test_s1_cli_adapter_commands_leave_existing_state_and_db_untouched(
        fake_ao, rules, data_dir, capsys):
    """AC-S1 read-only: with an existing data dir, `ao status` changes
    nothing on disk (no scopepilot.db appears), and `ao enable` only
    writes its own ao-adapter state file — never the DB."""
    add_project(fake_ao, "p1", dict(OTHER_CONFIG, orchestrator={
        "agent": "claude-code", "rules": FAKE_RULES}))
    write_state(data_dir, "p1", PRIOR_ORCH)

    def snapshot():
        out = {}
        for root, _, files in os.walk(data_dir):
            for f in files:
                p = os.path.join(root, f)
                out[os.path.relpath(p, data_dir)] = Path(p).read_bytes()
        return out

    before = snapshot()
    assert cli.main(["--data-dir", data_dir,
                     "ao", "status", "p1"]) == 0
    assert capsys.readouterr().out.strip() == "enabled"
    assert snapshot() == before
    assert not any("scopepilot.db" in n for n in before)
    # enable writes only its own state file — still no DB
    add_project(fake_ao, "p2", dict(OTHER_CONFIG))
    assert cli.main(["--data-dir", data_dir, "ao", "enable", "p2",
                     "--harness", "codex"]) == 0
    capsys.readouterr()
    assert not os.path.exists(
        os.path.join(data_dir, "scopepilot.db"))
