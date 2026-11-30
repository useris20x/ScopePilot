"""Tests for the packaged orchestrator rules (AC-E2) and the AC-L1
live AO check (M11, D-161).

- AC-E2: ``scopepilot/ao_rules.md`` is packaged data (read through
  importlib.resources), under 60 lines, carries the
  ``scopepilot-rules-version: 1`` marker line, and tells the
  orchestrator session to use ``scopepilot`` commands for status,
  planning, dispatch and acceptance, never to spawn workers directly,
  and to report command output. Unit tests pin the content; a CLI
  integration test proves the real packaged text reaches
  ``--orchestrator-rules`` through ``scopepilot ao enable`` against a
  fake ``ao`` executable — no dependency on the parallel adapter
  tests' monkeypatched rules.
- AC-L1 (marker ``live``, gated on ``SCOPEPILOT_LIVE_AO=1``): registers
  a throwaway temp git repo as an AO project through the documented
  ``ao project add``/``ao project rm`` surface, enables the adapter via
  the real CLI, reads the live config back, disables, compares the
  restored config against the prior one, and removes the project in
  ``finally``. It never spawns a session and touches no other AO
  project.
"""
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
    orch = p.setdefault("config", {}).setdefault("orchestrator", {})
    for flag, key in (("--orchestrator-agent", "agent"),
                      ("--orchestrator-rules", "rules")):
        if flag in args:
            orch[key] = args[args.index(flag) + 1]
    with open(st_path, "w") as f:
        json.dump(st, f)
    print(json.dumps({"status": "ok"}))
    sys.exit(0)

sys.exit(2)
"""


@pytest.fixture
def fake_ao(tmp_path, monkeypatch):
    """Minimal fake `ao` on AO_BIN: logs argv, serves canned
    `project get --json`, applies set-config field flags."""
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


@pytest.mark.integration
def test_e2_cli_enable_sends_packaged_rules_and_status_enabled(
        fake_ao, tmp_path, capsys):
    """AC-E2 through the real CLI: `scopepilot ao enable` passes the
    packaged ao_rules.md text verbatim to --orchestrator-rules, and
    `ao status` then prints 'enabled' because the live rules carry the
    version marker."""
    _add_project(fake_ao, "p1", {"orchestrator": {"agent": "devin",
                                                  "rules": "old"}})
    data_dir = str(tmp_path / "data")
    assert cli.main(["--data-dir", data_dir, "ao", "enable", "p1",
                     "--harness", "claude-code"]) == 0
    capsys.readouterr()
    set_cfg = _calls(fake_ao)[-1]
    assert set_cfg[:3] == ["project", "set-config", "p1"]
    rules_arg = set_cfg[set_cfg.index("--orchestrator-rules") + 1]
    assert rules_arg == _resource_text()
    assert _MARKER_LINE in rules_arg.splitlines()
    # the live rules now carry the marker, so status reports enabled
    assert cli.main(["--data-dir", data_dir,
                     "ao", "status", "p1"]) == 0
    assert capsys.readouterr().out.strip() == "enabled"


@pytest.mark.integration
def test_e2_cli_enable_disable_cycle_restores_prior_rules(
        fake_ao, tmp_path, capsys):
    """AC-E2/D1 with the REAL packaged rules: enable installs them,
    disable restores the prior orchestrator verbatim — end to end via
    the CLI."""
    prior = {"agent": "devin", "rules": "prior rules body"}
    _add_project(fake_ao, "p1", {"orchestrator": dict(prior),
                                 "other": {"keep": 1}})
    data_dir = str(tmp_path / "data")
    assert cli.main(["--data-dir", data_dir, "ao", "enable", "p1",
                     "--harness", "codex"]) == 0
    live = json.loads(fake_ao.state.read_text())["projects"]["p1"]
    assert live["config"]["orchestrator"]["rules"] == _resource_text()
    assert cli.main(["--data-dir", data_dir,
                     "ao", "disable", "p1"]) == 0
    capsys.readouterr()
    live = json.loads(fake_ao.state.read_text())["projects"]["p1"]
    assert live["config"]["orchestrator"] == prior
    assert live["config"]["other"] == {"keep": 1}
    assert cli.main(["--data-dir", data_dir,
                     "ao", "status", "p1"]) == 0
    assert capsys.readouterr().out.strip() == "disabled"


# ------------------------------------------------------------------
# AC-L1: live AO check (marker live, gated on SCOPEPILOT_LIVE_AO=1)
# ------------------------------------------------------------------


def _norm_orch(orch):
    """config.orchestrator normalized for compare: an absent value and
    an empty-string field are the same configuration (the adapter
    restores an absent prior as "")."""
    d = dict(orch) if isinstance(orch, dict) else {}
    d["agent"] = d.get("agent") or ""
    d["rules"] = d.get("rules") or ""
    return d


def _orch_of(project_id):
    """Live config.orchestrator via the documented read-only
    `ao project get <id> --json`."""
    data = run_ao(["project", "get", project_id, "--json"],
                  parse_json=True)
    proj = data.get("project") if isinstance(data, dict) else data
    config = proj.get("config") if isinstance(proj, dict) else None
    return config.get("orchestrator") if isinstance(config, dict) \
        else None


@pytest.mark.live
def test_l1_live_ao_project_enable_disable_cycle(tmp_path, capsys):
    """AC-L1: register a throwaway git repo as an AO project, enable
    the ScopePilot orchestrator rules through the real CLI, read the
    config back, disable, compare the restored config against the
    prior one, and remove the project in finally. Never spawns a
    session; no other AO project or config is touched."""
    if os.environ.get("SCOPEPILOT_LIVE_AO") != "1":
        pytest.skip("AC-L1 requires SCOPEPILOT_LIVE_AO=1")
    if shutil.which("git") is None:
        pytest.skip("git binary not on PATH")
    if shutil.which("ao") is None and not (
            os.path.isfile(os.path.expanduser("~/.local/bin/ao"))
            and os.access(os.path.expanduser("~/.local/bin/ao"),
                          os.X_OK)):
        pytest.skip("ao binary not found on PATH or ~/.local/bin/ao")

    repo = tmp_path / "sp-live-repo"
    subprocess.run(["git", "init", "-b", "main", str(repo)],
                   check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo),
                    "-c", "user.name=scopepilot-live",
                    "-c", "user.email=scopepilot-live@localhost",
                    "commit", "--allow-empty", "-m", "init"],
                   check=True, capture_output=True)

    pid = "sp-live-" + uuid.uuid4().hex[:10]
    data_dir = str(tmp_path / "data")
    state_file = os.path.join(data_dir, "ao-adapter", pid + ".json")
    registered = False
    cleanup_errors = []
    try:
        # documented registration: a repo without a remote needs
        # --default-branch (ao project add --help, 0.15.6)
        run_ao(["project", "add", "--path", str(repo), "--id", pid,
                "--name", "scopepilot live throwaway",
                "--default-branch", "main"], timeout=60)
        registered = True
        prior = _orch_of(pid)

        assert cli.main(["--data-dir", data_dir, "ao", "enable", pid,
                         "--harness", "claude-code"]) == 0
        capsys.readouterr()
        live = _orch_of(pid)
        assert isinstance(live, dict)
        assert live.get("agent") == "claude-code"
        assert live.get("rules") == _resource_text()
        assert _MARKER_LINE in (live.get("rules") or "").splitlines()
        assert cli.main(["--data-dir", data_dir,
                         "ao", "status", pid]) == 0
        assert capsys.readouterr().out.strip() == "enabled"

        assert cli.main(["--data-dir", data_dir,
                         "ao", "disable", pid]) == 0
        capsys.readouterr()
        assert _norm_orch(_orch_of(pid)) == _norm_orch(prior)
        assert not os.path.exists(state_file)
        assert cli.main(["--data-dir", data_dir,
                         "ao", "status", pid]) == 0
        assert capsys.readouterr().out.strip() == "disabled"
    finally:
        # best-effort restore first (only if our state file is still
        # there), then always remove the throwaway registration
        if os.path.exists(state_file):
            try:
                cli.main(["--data-dir", data_dir, "ao", "disable", pid])
            except Exception as e:
                cleanup_errors.append(f"restore: {e}")
        if registered:
            try:
                run_ao(["project", "rm", pid, "--yes"], timeout=60)
            except Exception as e:
                cleanup_errors.append(f"project rm: {e}")
        for e in cleanup_errors:
            print(f"AC-L1 cleanup warning: {e}", file=sys.stderr)
    assert not cleanup_errors
