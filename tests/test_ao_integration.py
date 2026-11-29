"""Integration tests for Orchestrator.inc (AO) support (M9D re-plan,
owner decision D-41, correction D-44).

AO 0.15.6 is the WORKER RUNTIME ONLY — the orchestrator-mode surface
(``ao enable``/``ao disable``, config snapshot/restore) is gone, so
``test_d44_cli_ao_spawn_worker_status_stop`` drives the remaining real
CLI end to end — ``ao spawn-worker`` -> ``ao status`` ->
``attempt stop`` — against a fake ``ao`` executable (AO_BIN) that
records every argv call and answers from a JSON state file modelling
the verified AO 0.15.6 surface. No live AO daemon or ~/.ao state is
touched. The test proves the D-44 evidence chain through the real CLI:
spawn stdout is never parsed (the session id is bound from
``ao session ls``), and the recorded-session stop runs
``ao session kill`` followed by a confirmation listing before slots
are released.

``test_live_ao_status_scopepilot_readonly`` is opt-in
(``@pytest.mark.live``): it runs ``scopepilot ao status scopepilot``
against the real installed ``ao``. It is strictly read-only —
``ao session ls`` and nothing else; no spawn, no kill, no ~/.ao
mutation.

AC-6 (README "Use ScopePilot from Orchestrator.inc") is documentation,
not a test. The full AO integration flow is a dependent task and is
deliberately not asserted here.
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
from scopepilot import gitops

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
def test_d44_cli_ao_spawn_worker_status_stop(env, fake_ao, tmp_path):
    """D-44/AC-1/AC-2: the real CLI drives spawn-worker -> status ->
    attempt stop against the fake `ao` — session id bound from
    `ao session ls` (never stdout), stop runs `ao session kill` +
    confirmation before releasing."""
    # AO project 'p1' is backed by a real repo holding the attempt base.
    _, head, seed = helpers.make_repo(tmp_path)
    tao.add_ao_project(fake_ao, "p1", seed)
    tao._sync_ao_repos(env)
    tao.make_account(env, "a1", grants=[("p1", "worker", "ao")])
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = tao.reserve_attempt(env)

    # --- spawn-worker -------------------------------------------------
    r = run_cli(env.data_dir, "ao", "spawn-worker", att_id)
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout)
    assert out["session_id"] == "sess-abc123"
    assert out["state"] == "running"
    assert out["harness"] == "claude-code"
    spawn = fake_ao.spawn_calls()
    assert len(spawn) == 1
    assert spawn[0][:3] == ["spawn", "--project", "p1"]
    assert spawn[0][spawn[0].index("--kind") + 1] == "worker"
    assert spawn[0][spawn[0].index("--harness") + 1] == "claude-code"
    assert spawn[0][spawn[0].index("--account") + 1] == "device-claude"
    assert spawn[0][spawn[0].index("--branch") + 1] == \
        f"scopepilot/{att_id}/{head[:12]}"
    assert spawn[0][spawn[0].index("--base") + 1] == \
        f"scopepilot/{att_id}-base"
    # base ref published in the AO project's own repository
    assert gitops.rev_parse_or_none(seed, f"scopepilot/{att_id}-base") \
        == head
    att = helpers.attempt_row(env, att_id)
    assert att["state"] == "running"
    assert att["external_handle"] == "sess-abc123"
    assert att["runner"] == "ao"

    # --- status --------------------------------------------------------
    r = run_cli(env.data_dir, "ao", "status", "p1")
    assert r.returncode == 0, r.stderr
    st = json.loads(r.stdout)
    assert st["project_id"] == "p1"
    assert st["sessions"] == [{
        "attempt_id": att_id, "session_id": "sess-abc123",
        "state": "running", "account_id": "a1", "live": True,
        "harness": "claude-code",
        "branch": f"scopepilot/{att_id}/{head[:12]}"}]
    assert st["unaccounted_sessions"] == []

    # --- attempt stop: kill + confirm, then release --------------------
    r = run_cli(env.data_dir, "attempt", "stop", "--id", att_id)
    assert r.returncode == 0, r.stderr
    att = helpers.attempt_row(env, att_id)
    assert att["state"] == "stopped"
    kills = [c for c in fake_ao.calls()
             if c[:2] == ["session", "kill"]]
    assert kills == [["session", "kill", "sess-abc123",
                      "--project", "p1"]]
    # the confirmation listing ran after the kill
    calls = fake_ao.calls()
    kill_idx = calls.index(kills[0])
    assert any(c[:2] == ["session", "ls"] for c in calls[kill_idx:])

    # recorded AO call sequence: only the allowed runtime verbs —
    # spawn, session ls, session kill — never a set-config,
    # --config-json or --clear argv
    allowed = {("spawn",), ("session", "ls"), ("session", "kill")}
    for c in calls:
        head_args = tuple(c[:2]) if c[:1] == ["session"] else tuple(c[:1])
        assert head_args in allowed
        assert "set-config" not in c
        assert "--config-json" not in c
        assert "--clear" not in c


@pytest.mark.live
def test_live_ao_status_scopepilot_readonly(tmp_path, monkeypatch):
    """Live (opt-in): `scopepilot ao status scopepilot` against the real
    installed `ao`. Read-only: status performs `ao session ls` only —
    no spawn, no kill, no ~/.ao mutation."""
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
    assert isinstance(out["sessions"], list)
    assert isinstance(out["scanned_sessions"], int)
    assert isinstance(out["unaccounted_sessions"], list)
    assert isinstance(out["bound_sessions"], list)
