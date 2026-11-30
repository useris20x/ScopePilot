"""Tests for the packaged orchestrator rules (AC-E2) and the AC-L1
live AO check (M11, D-161; real-shape correction D-171 / critic F4).

Real AO 0.15.6 config shape (CONFIRMED live 2026-11-30 against a
throwaway registered project, ``ao project get <id> --json`` and
``ao project set-config --help``):

- ``config.orchestrator`` is ``{"agent": <harness>, "agentConfig": {}}
  — there is NO nested ``rules`` field;
- ``--orchestrator-agent <h>`` writes ``config.orchestrator.agent``;
- ``--orchestrator-rules <text>`` writes the TOP-LEVEL sibling
  ``config.orchestratorRules``; an empty value removes the key
  (``json:",omitempty"``);
- ``--orchestrator-rules-file <path>`` writes the sibling
  ``config.orchestratorRulesFile`` — an independent field that
  ``--orchestrator-rules`` does not clear.

- AC-E2: ``scopepilot/ao_rules.md`` is packaged data (read through
  importlib.resources), under 60 lines, carries the
  ``scopepilot-rules-version: 1`` marker line, and tells the
  orchestrator session to use ``scopepilot`` commands for status,
  planning, dispatch and acceptance, never to spawn workers directly,
  and to report command output. Unit tests pin the content; CLI
  integration tests prove the real packaged text reaches
  ``--orchestrator-rules`` through ``scopepilot ao enable`` against a
  fake ``ao`` executable modeling the real sibling-field shape.
- AC-L1 (marker ``live``, gated on ``SCOPEPILOT_LIVE_AO=1``): performs
  TWO throwaway-project round trips — one seeded with nonempty exact
  prior rules, one with absent rules — each enabling the adapter via
  the real CLI, reading the live config back, disabling, and
  comparing the restored config against the prior one (absent prior
  rules allow an absent or empty value after restore). Every
  registered project is removed in ``finally`` and cleanup failure is
  asserted even when an earlier assertion raised. It never spawns a
  session and touches no other AO project.
"""
import glob
import importlib.resources
import json
import os
import shutil
import subprocess
import sys
import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).parent.parent))

from scopepilot import ao_adapter, cli
from scopepilot.ao_agent import run_ao
from scopepilot.errors import ScopePilotError

_REPO_ROOT = Path(__file__).resolve().parent.parent
_RULES_NAME = "ao_rules.md"
_MARKER_LINE = "scopepilot-rules-version: 1"


def _resource_text():
    return (importlib.resources.files("scopepilot")
            .joinpath(_RULES_NAME).read_text(encoding="utf-8"))


# ------------------------------------------------------------------
# AC-E2: packaged rules content and packaging (unit)
# ------------------------------------------------------------------


@pytest.mark.unit
def test_e2_rules_resource_resolves_through_package():
    """AC-E2: ao_rules.md is reachable as scopepilot package data and
    matches the checkout file; the adapter's _load_rules seam returns
    the same text."""
    res = importlib.resources.files("scopepilot").joinpath(_RULES_NAME)
    assert res.is_file()
    text = res.read_text(encoding="utf-8")
    checkout = (_REPO_ROOT / "scopepilot" / _RULES_NAME).read_text(
        encoding="utf-8")
    assert text == checkout
    assert ao_adapter._load_rules() == text


@pytest.mark.unit
def test_e2_rules_version_marker_and_length():
    """AC-E2: an exact ``scopepilot-rules-version: 1`` marker line and
    under 60 lines."""
    text = _resource_text()
    assert text
    lines = text.splitlines()
    assert _MARKER_LINE in lines
    assert len(lines) < 60
    assert text.endswith("\n")


@pytest.mark.unit
def test_e2_rules_cover_status_planning_dispatch_acceptance():
    """AC-E2: the rules name scopepilot commands for each of the four
    orchestrator verbs."""
    text = _resource_text()
    for cmd in ("run status",                # status
                "task add", "plan approve",  # planning
                "run start",                 # dispatch
                "gate verdict", "milestone accept", "publish"):  # acceptance
        assert f"scopepilot {cmd}" in text, cmd


@pytest.mark.unit
def test_e2_rules_forbid_direct_worker_spawn():
    """AC-E2: the rules forbid the orchestrator session spawning
    workers itself (no `ao spawn`); the only allowed AO worker start is
    the scopepilot command that binds the session to a fenced
    attempt."""
    lines = _resource_text().splitlines()
    assert any("never" in l.lower() and "`ao spawn`" in l
               for l in lines)
    assert "scopepilot ao spawn-worker" in _resource_text()


@pytest.mark.unit
def test_e2_rules_require_reporting_command_output():
    """AC-E2: the rules require reporting the scopepilot command
    output, not an invented result."""
    assert any("report" in l.lower() and "output" in l.lower()
               for l in _resource_text().splitlines())


@pytest.mark.unit
def test_e2_rules_shipped_as_package_data():
    """AC-E2: pyproject's setuptools package-data declares ao_rules.md
    for the scopepilot package so a wheel carries it."""
    import tomllib

    with open(_REPO_ROOT / "pyproject.toml", "rb") as f:
        pkg_data = tomllib.load(f)["tool"]["setuptools"]["package-data"]
    assert _RULES_NAME in pkg_data.get("scopepilot", [])


# ------------------------------------------------------------------
# AC-E2: CLI integration through a fake `ao` (integration)
# ------------------------------------------------------------------

FAKE_AO = """#!/usr/bin/env python3
import json, os, sys

st_path = os.environ["AO_FAKE_STATE"]
with open(st_path) as f:
    st = json.load(f)
with open(st["log"], "a") as f:
    f.write(json.dumps(sys.argv[1:]) + "\\n")
args = sys.argv[1:]

if args[:2] == ["project", "get"]:
    p = st["projects"].get(args[2])
    if p is None:
        print("project %s not found" % args[2], file=sys.stderr)
        sys.exit(3)
    print(json.dumps({"status": "ok", "project": p}))
    sys.exit(0)

if args[:2] == ["project", "set-config"]:
    p = st["projects"].get(args[2])
    if p is None:
        sys.exit(3)
    cfg = p.setdefault("config", {})
    # Real AO 0.15.6 field placement (confirmed live): field flags
    # change only the fields they name. --orchestrator-agent writes
    # config.orchestrator.agent; --orchestrator-rules and
    # --orchestrator-rules-file write the TOP-LEVEL siblings
    # config.orchestratorRules / config.orchestratorRulesFile, and an
    # empty value removes the key (json:",omitempty").
    for flag, key in (("--orchestrator-rules", "orchestratorRules"),
                      ("--orchestrator-rules-file",
                       "orchestratorRulesFile")):
        if flag in args:
            v = args[args.index(flag) + 1]
            if v:
                cfg[key] = v
            else:
                cfg.pop(key, None)
    if "--orchestrator-agent" in args:
        cfg.setdefault("orchestrator", {})["agent"] = \\
            args[args.index("--orchestrator-agent") + 1]
    with open(st_path, "w") as f:
        json.dump(st, f)
    print(json.dumps({"status": "ok"}))
    sys.exit(0)

sys.exit(2)
"""


@pytest.fixture
def fake_ao(tmp_path, monkeypatch):
    """Minimal fake `ao` on AO_BIN: logs argv, serves canned
    `project get --json`, applies set-config field flags with the real
    AO 0.15.6 sibling-field placement."""
    script = tmp_path / "fake-ao"
    script.write_text(FAKE_AO)
    script.chmod(0o755)
    state = tmp_path / "ao_state.json"
    log = tmp_path / "ao_calls.log"
    state.write_text(json.dumps({"log": str(log), "projects": {}}))
    monkeypatch.setenv("AO_BIN", str(script))
    monkeypatch.setenv("AO_FAKE_STATE", str(state))
    return SimpleNamespace(state=state, log=log)


def _add_project(fake, pid, config):
    st = json.loads(fake.state.read_text())
    st["projects"][pid] = {"id": pid, "name": pid, "config": config}
    fake.state.write_text(json.dumps(st))


def _calls(fake):
    if not fake.log.exists():
        return []
    return [json.loads(l) for l in fake.log.read_text().splitlines()]


def _project_config(fake, pid):
    return json.loads(fake.state.read_text())["projects"][pid]["config"]


@pytest.mark.integration
def test_e2_cli_enable_sends_packaged_rules_and_status_enabled(
        fake_ao, tmp_path, capsys):
    """AC-E2 through the real CLI: `scopepilot ao enable` passes the
    packaged ao_rules.md text verbatim to --orchestrator-rules (which
    real AO stores at the sibling config.orchestratorRules), and
    `ao status` then prints 'enabled' because the live rules carry the
    version marker."""
    _add_project(fake_ao, "p1",
                 {"orchestrator": {"agent": "devin", "agentConfig": {}},
                  "orchestratorRules": "old"})
    data_dir = str(tmp_path / "data")
    assert cli.main(["--data-dir", data_dir, "ao", "enable", "p1",
                     "--harness", "claude-code"]) == 0
    capsys.readouterr()
    set_cfg = _calls(fake_ao)[-1]
    assert set_cfg[:3] == ["project", "set-config", "p1"]
    rules_arg = set_cfg[set_cfg.index("--orchestrator-rules") + 1]
    assert rules_arg == _resource_text()
    assert _MARKER_LINE in rules_arg.splitlines()
    # the live sibling rules now carry the marker: status is enabled
    config = _project_config(fake_ao, "p1")
    assert config.get("orchestratorRules") == _resource_text()
    assert cli.main(["--data-dir", data_dir,
                     "ao", "status", "p1"]) == 0
    assert capsys.readouterr().out.strip() == "enabled"


@pytest.mark.integration
def test_e2_cli_enable_disable_cycle_restores_prior_rules(
        fake_ao, tmp_path, capsys):
    """AC-E2/D1 with the REAL packaged rules and the REAL AO shape:
    enable installs them at config.orchestratorRules, disable restores
    the prior orchestrator object AND the exact prior sibling rules —
    end to end via the CLI."""
    prior_orch = {"agent": "devin", "agentConfig": {"x": 1}}
    prior_rules = "prior rules body"
    _add_project(fake_ao, "p1",
                 {"orchestrator": dict(prior_orch),
                  "orchestratorRules": prior_rules,
                  "other": {"keep": 1}})
    data_dir = str(tmp_path / "data")
    assert cli.main(["--data-dir", data_dir, "ao", "enable", "p1",
                     "--harness", "codex"]) == 0
    live = _project_config(fake_ao, "p1")
    assert live["orchestrator"]["agent"] == "codex"
    assert live["orchestratorRules"] == _resource_text()
    assert cli.main(["--data-dir", data_dir,
                     "ao", "disable", "p1"]) == 0
    capsys.readouterr()
    live = _project_config(fake_ao, "p1")
    # Full orchestrator and exact prior rules restored; other fields preserved.
    assert live["orchestrator"] == prior_orch
    assert live["orchestratorRules"] == prior_rules
    assert live["other"] == {"keep": 1}
    assert cli.main(["--data-dir", data_dir,
                     "ao", "status", "p1"]) == 0
    assert capsys.readouterr().out.strip() == "disabled"


@pytest.mark.integration
def test_e2_cli_enable_disable_cycle_restores_absent_rules(
        fake_ao, tmp_path, capsys):
    """Absent-prior-rules round trip at the real AO shape: disable
    removes config.orchestratorRules entirely (real AO omitempty) and
    restores the prior orchestrator agent."""
    prior_orch = {"agent": "devin", "agentConfig": {}}
    _add_project(fake_ao, "p1", {"orchestrator": dict(prior_orch)})
    data_dir = str(tmp_path / "data")
    assert cli.main(["--data-dir", data_dir, "ao", "enable", "p1",
                     "--harness", "claude-code"]) == 0
    live = _project_config(fake_ao, "p1")
    assert live["orchestrator"]["agent"] == "claude-code"
    assert live["orchestratorRules"] == _resource_text()
    assert cli.main(["--data-dir", data_dir,
                     "ao", "disable", "p1"]) == 0
    capsys.readouterr()
    live = _project_config(fake_ao, "p1")
    assert live["orchestrator"] == prior_orch
    assert live.get("orchestratorRules") in (None, "")
    assert cli.main(["--data-dir", data_dir,
                     "ao", "status", "p1"]) == 0
    assert capsys.readouterr().out.strip() == "disabled"


# ------------------------------------------------------------------
# AC-L1: live AO check (marker live, gated on SCOPEPILOT_LIVE_AO=1)
# ------------------------------------------------------------------


def _config_of(project_id):
    """Live ``config`` object via the documented read-only
    ``ao project get <id> --json`` (real envelope
    ``{"status": "ok", "project": {...}}``)."""
    data = run_ao(["project", "get", project_id, "--json"],
                  parse_json=True)
    proj = data.get("project") if isinstance(data, dict) else data
    config = proj.get("config") if isinstance(proj, dict) else None
    return config if isinstance(config, dict) else {}


def _state_files(data_dir, project_id):
    """Adapter state files for this project under the data dir."""
    return glob.glob(os.path.join(data_dir, "ao-adapter",
                                  project_id + "*.json"))


def _make_repo(path):
    subprocess.run(["git", "init", "-b", "main", str(path)],
                   check=True, capture_output=True)
    subprocess.run(["git", "-C", str(path),
                    "-c", "user.name=scopepilot-live",
                    "-c", "user.email=scopepilot-live@localhost",
                    "commit", "--allow-empty", "-m", "init"],
                   check=True, capture_output=True)


def _register(repo, pid):
    """Documented registration: a repo without a remote needs
    --default-branch (ao project add --help, 0.15.6)."""
    run_ao(["project", "add", "--path", str(repo), "--id", pid,
            "--name", "scopepilot live throwaway",
            "--default-branch", "main"], timeout=60)


def _enable_cycle(pid, data_dir, harness, capsys):
    """Enable through the real CLI, assert the live config carries the
    packaged rules at the sibling ``config.orchestratorRules`` with
    the requested orchestrator agent, assert status is enabled, then
    disable, assert status is disabled and the adapter state file is
    gone; returns the post-disable live ``config`` for the caller's
    restore comparison."""
    assert cli.main(["--data-dir", data_dir, "ao", "enable", pid,
                     "--harness", harness]) == 0
    capsys.readouterr()
    config = _config_of(pid)
    orch = config.get("orchestrator")
    assert isinstance(orch, dict)
    assert orch.get("agent") == harness
    assert config.get("orchestratorRules") == _resource_text()
    assert _MARKER_LINE in config["orchestratorRules"].splitlines()
    assert cli.main(["--data-dir", data_dir,
                     "ao", "status", pid]) == 0
    assert capsys.readouterr().out.strip() == "enabled"

    assert cli.main(["--data-dir", data_dir,
                     "ao", "disable", pid]) == 0
    capsys.readouterr()
    assert cli.main(["--data-dir", data_dir,
                     "ao", "status", pid]) == 0
    assert capsys.readouterr().out.strip() == "disabled"
    assert not _state_files(data_dir, pid)
    return _config_of(pid)


@pytest.mark.live
def test_l1_live_ao_project_enable_disable_cycle(tmp_path, capsys):
    """AC-L1: TWO throwaway-project round trips against the real AO
    daemon — one seeded with nonempty exact prior
    ``config.orchestratorRules``, one with the field absent. Each
    registers a temp git repo as an AO project through the documented
    ``ao project add``/``ao project rm`` surface, enables via the real
    CLI, reads the live config back, disables, and compares the
    restored config (full ``config.orchestrator`` and exact prior
    rules; an absent prior allows absent/empty). Every registered
    project is removed in ``finally`` and cleanup is asserted even
    when an earlier assertion fails. Never spawns a session; no other
    AO project or config is touched."""
    if os.environ.get("SCOPEPILOT_LIVE_AO") != "1":
        pytest.skip("AC-L1 requires SCOPEPILOT_LIVE_AO=1")
    if shutil.which("git") is None:
        pytest.skip("git binary not on PATH")
    if shutil.which("ao") is None and not (
            os.path.isfile(os.path.expanduser("~/.local/bin/ao"))
            and os.access(os.path.expanduser("~/.local/bin/ao"),
                          os.X_OK)):
        pytest.skip("ao binary not found on PATH or ~/.local/bin/ao")

    data_dir = str(tmp_path / "data")
    pids = {"seeded": "sp-live-" + uuid.uuid4().hex[:10],
            "absent": "sp-live-" + uuid.uuid4().hex[:10]}
    registered = set()
    cleanup_errors = []
    try:
        # Round trip 1: nonempty exact prior rules + a prior agent
        # different from the enabled harness, so the restore of BOTH
        # is observable.
        repo = tmp_path / "sp-live-repo-seeded"
        _make_repo(repo)
        _register(repo, pids["seeded"])
        registered.add(pids["seeded"])
        prior_rules = ("prior orchestrator rules — exact body\n"
                       "second prior line αβγ")
        run_ao(["project", "set-config", pids["seeded"],
                "--orchestrator-agent", "codex",
                "--orchestrator-rules", prior_rules], timeout=60)
        prior_cfg = _config_of(pids["seeded"])
        prior_orch = prior_cfg.get("orchestrator")
        assert isinstance(prior_orch, dict)
        assert prior_orch.get("agent") == "codex"
        assert prior_cfg.get("orchestratorRules") == prior_rules
        after = _enable_cycle(pids["seeded"], data_dir, "claude-code",
                              capsys)
        assert after.get("orchestrator") == prior_orch
        assert after.get("orchestratorRules") == prior_rules

        # Round trip 2: absent prior rules (fresh default config).
        repo = tmp_path / "sp-live-repo-absent"
        _make_repo(repo)
        _register(repo, pids["absent"])
        registered.add(pids["absent"])
        prior_cfg = _config_of(pids["absent"])
        prior_orch = prior_cfg.get("orchestrator")
        assert isinstance(prior_orch, dict)
        assert "orchestratorRules" not in prior_cfg
        after = _enable_cycle(pids["absent"], data_dir, "codex",
                              capsys)
        assert after.get("orchestrator") == prior_orch
        assert after.get("orchestratorRules") in (None, "")
    finally:
        # best-effort restore for any adapter state file still on
        # disk, then ALWAYS remove every registered throwaway project
        # — even when an earlier assertion failed — and verify the
        # removal stuck (a post-rm project get must fail).
        for pid in pids.values():
            if _state_files(data_dir, pid):
                try:
                    rc = cli.main(["--data-dir", data_dir,
                                   "ao", "disable", pid])
                    if rc != 0:
                        cleanup_errors.append(
                            f"restore {pid}: disable rc={rc}")
                except Exception as e:
                    cleanup_errors.append(f"restore {pid}: {e}")
        for pid in sorted(registered):
            try:
                run_ao(["project", "rm", pid, "--yes"], timeout=60)
                try:
                    run_ao(["project", "get", pid, "--json"])
                    cleanup_errors.append(
                        f"{pid} still registered after project rm")
                except ScopePilotError:
                    pass
            except Exception as e:
                cleanup_errors.append(f"project rm {pid}: {e}")
        for e in cleanup_errors:
            print(f"AC-L1 cleanup warning: {e}", file=sys.stderr)
        assert not cleanup_errors, \
            f"AC-L1 cleanup failed: {cleanup_errors}"
