"""Integration tests for Orchestrator.inc (AO) support (M9, AC-5, AC-6).

AC-5: ``test_ac5_cli_ao_enable_status_spawn_worker_disable`` runs the
REAL ``python3 -m scopepilot`` CLI end to end — ``ao enable`` ->
``ao status`` -> ``ao spawn-worker`` -> ``ao disable`` — against a fake
``ao`` executable (AO_BIN) that records every argv call and answers
from a JSON state file modelling the verified AO 0.15.6 surface. No
live AO daemon or ~/.ao state is touched.

``test_ac5_live_ao_status_scopepilot_readonly`` is opt-in
(``@pytest.mark.live``): it runs ``scopepilot ao status scopepilot``
against the real installed ``ao``. It is strictly read-only — ``ao
status`` performs ``ao project get`` and nothing else; no set-config,
no spawn, no ~/.ao mutation.

AC-6 (README "Use ScopePilot from Orchestrator.inc") is documentation,
not a test.
"""
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).parent.parent))

import helpers
import test_ao_agent as tao
from scopepilot import ao_agent, gitops

REPO_ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def fake_ao(tmp_path, monkeypatch):
    """The same fake `ao` as test_ao_agent: an argv-recording executable
    on AO_BIN backed by a JSON state file."""
    script = tmp_path / "fake-ao"
    script.write_text(tao.FAKE_AO_SCRIPT)
    script.chmod(0o755)
    state_path = tmp_path / "ao_state.json"
    log = tmp_path / "ao_calls.log"
    state = {
        "log": str(log), "session_id": "sess-abc123",
        "sessions": [],
        "supported": [
            {"id": "claude-code", "label": "Claude Code",
             "authStatus": "authorized"},
            {"id": "codex", "label": "Codex",
             "authStatus": "authorized"},
            {"id": "devin", "label": "Devin",
             "authStatus": "authorized"},
        ],
        "accounts": [dict(a) for a in tao.FAKE_ACCOUNTS],
        "projects": {},
    }
    state_path.write_text(json.dumps(state))
    monkeypatch.setenv("AO_BIN", str(script))
    monkeypatch.setenv("AO_FAKE_STATE", str(state_path))
    return tao.FakeAo(str(script), state_path, log)


def run_cli(data_dir, *argv):
    """Run the real `python3 -m scopepilot` CLI in a subprocess: argv
    list only, JSON result on stdout, `error: ...` on stderr (rc 2)."""
    env = dict(os.environ)
    pp = env.get("PYTHONPATH")
    env["PYTHONPATH"] = str(REPO_ROOT) + (os.pathsep + pp if pp else "")
    return subprocess.run(
        [sys.executable, "-m", "scopepilot",
         "--data-dir", str(data_dir), *argv],
        capture_output=True, text=True, env=env, cwd=str(REPO_ROOT),
        timeout=60)


@pytest.mark.integration
def test_ac5_cli_ao_enable_status_spawn_worker_disable(
        env, fake_ao, tmp_path):
    """AC-5: the real CLI drives enable -> status -> spawn-worker ->
    disable end to end against the fake `ao` recording calls."""
    # AO project 'p1' is backed by a real repo holding the attempt base.
    _, head, seed = helpers.make_repo(tmp_path)
    tao.add_ao_project(fake_ao, "p1", seed)
    original_cfg = fake_ao.get_config("p1")
    # ScopePilot-side state: enrolled devin account, ao task, queued attempt.
    tao.make_account(env, "a1", harness="devin",
                     grants=[("p1", "worker", "ao")])
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    tao.insert_ao_attempt(env, "att1", account_id="a1", base_sha=head,
                          fence=7)

    # --- enable -------------------------------------------------------
    r = run_cli(env.data_dir, "ao", "enable", "p1")
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout)
    assert out["enabled"] is True
    assert out["harness"] == "claude-code"
    assert out["rules_file"] == ao_agent.DEFAULT_REPO_RULES_RELPATH
    rules = Path(seed) / ao_agent.DEFAULT_REPO_RULES_RELPATH
    assert rules.is_file()
    assert rules.read_text() == \
        ao_agent.RULES_TEMPLATE_PATH.read_text()
    cfg = fake_ao.get_config("p1")
    assert cfg["orchestrator"]["agent"] == "claude-code"
    assert cfg["orchestratorRulesFile"] == \
        ao_agent.DEFAULT_REPO_RULES_RELPATH
    # unrelated saved config preserved through the CLI path
    assert cfg["orchestrator"]["agentConfig"] == {"x": 1}
    assert cfg["worker"] == original_cfg["worker"]
    assert cfg["customKey"] == original_cfg["customKey"]

    # --- status --------------------------------------------------------
    r = run_cli(env.data_dir, "ao", "status", "p1")
    assert r.returncode == 0, r.stderr
    st = json.loads(r.stdout)
    assert st["enabled"] is True
    assert st["orchestrator_agent"] == "claude-code"
    assert st["rules_file"] == ao_agent.DEFAULT_REPO_RULES_RELPATH
    assert st["repo_path"] == str(seed)

    # --- spawn-worker --------------------------------------------------
    r = run_cli(env.data_dir, "ao", "spawn-worker", "att1")
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout)
    assert out["session_id"] == "sess-abc123"
    assert out["state"] == "running"
    assert out["harness"] == "devin"
    spawn = fake_ao.spawn_calls()
    assert len(spawn) == 1
    assert spawn[0][:3] == ["spawn", "--project", "p1"]
    assert spawn[0][spawn[0].index("--kind") + 1] == "worker"
    assert spawn[0][spawn[0].index("--harness") + 1] == "devin"
    assert spawn[0][spawn[0].index("--branch") + 1].startswith(
        "scopepilot/att1/")
    assert spawn[0][spawn[0].index("--base") + 1] == "scopepilot/att1-base"
    # base ref published in the AO project's own repository
    assert gitops.rev_parse_or_none(seed, "scopepilot/att1-base") == head
    att = helpers.attempt_row(env, "att1")
    assert att["state"] == "running"
    assert att["external_handle"] == "sess-abc123"
    assert att["runner"] == "ao"

    # --- disable -------------------------------------------------------
    r = run_cli(env.data_dir, "ao", "disable", "p1")
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout)
    assert out["enabled"] is False
    assert fake_ao.get_config("p1") == original_cfg
    r = run_cli(env.data_dir, "ao", "status", "p1")
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["enabled"] is False

    # recorded AO call sequence: exactly one spawn, field-flag
    # set-config on both enable and restore — AO 0.15.6 exposes no
    # config revision/CAS, so --config-json (a whole-config replace
    # that would erase a racing external write) is never sent
    calls = fake_ao.calls()
    assert sum(1 for c in calls if c and c[0] == "spawn") == 1
    sc = [c for c in calls if c[:2] == ["project", "set-config"]]
    assert len(sc) == 2
    assert all("--orchestrator-agent" in c for c in sc)
    assert not any("--config-json" in c for c in sc)


@pytest.mark.live
def test_ac5_live_ao_status_scopepilot_readonly(tmp_path, monkeypatch):
    """AC-5 (live): `scopepilot ao status scopepilot` against the real
    installed `ao`. Read-only: status performs `ao project get` only —
    no set-config, no spawn, no ~/.ao mutation."""
    monkeypatch.delenv("AO_BIN", raising=False)
    ao = shutil.which("ao")
    if ao is None:
        fallback = Path.home() / ".local" / "bin" / "ao"
        if fallback.exists():
            ao = str(fallback)
    if ao is None:
        pytest.skip("ao binary not installed")
    r = run_cli(tmp_path / "live-data", "ao", "status", "scopepilot")
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout)
    assert out["project_id"] == "scopepilot"
    assert isinstance(out["enabled"], bool)
    assert "orchestrator_agent" in out
    assert "rules_file" in out
    assert out["repo_path"]
