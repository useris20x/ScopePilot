"""Integration tests for Orchestrator.inc (AO) support (M9D re-plan,
owner decision D-41, correction D-44; M9I flock spawn locks, D-101).

AO 0.15.6 is the WORKER RUNTIME ONLY — the orchestrator-mode surface
inside ``ao_agent`` (enable/disable entry points, config
snapshot/restore) is gone; the CLI's ``ao enable|disable|status`` are
the separate M11/D-161 rules adapter, and the session listing moved
to ``ao sessions``. Every
test here drives the REAL ``python3 -m scopepilot`` CLI end to end
against a fake ``ao`` executable (AO_BIN) that records every argv call
and answers from a JSON state file modelling the verified AO 0.15.6
surface. No live AO daemon or ~/.ao state is touched.

- ``test_d44_cli_ao_spawn_worker_sessions_stop`` — happy path:
  ``ao spawn-worker`` -> ``ao sessions`` -> ``attempt stop``; the
  session id is bound from ``ao session ls`` (spawn stdout is never
  parsed), and stop runs ``ao session kill`` plus a confirmation
  listing before slots are released.
- ``test_cli_ao_ambiguous_spawn_quarantine_resolve_stop`` — the
  post-spawn listing returns 0 novel sessions -> the attempt
  quarantines HOLDING its slots; a late-listed novel session warns via
  ``ao sessions`` (the tick never binds); ``ao resolve --session``
  binds it against a fresh listing; ``attempt stop`` then kills +
  releases.
- ``test_cli_ao_quarantined_null_stop_refuses_resolve_none`` — a
  quarantined NULL-handle attempt refuses ``attempt stop`` naming
  ``ao resolve``; an unproven same-branch session blocks ``--none``;
  a clean listing lets ``ao resolve --none`` stop + release.
- ``test_cli_ao_lock_held_resolve_flock_semantics`` — the
  claim->post-listing crash window: a running attempt holding the
  per-project spawn lock refuses ``attempt stop``; ``ao resolve --none``
  is refused while the flock file is actually locked by a live process
  (fail closed), and resolves stop + release once the flock is free and
  no recorded PID identity is alive.
- ``test_cli_ao_legacy_lock_never_auto_releases`` — a pre-flock lock
  row (no flock file identity) is reported ``legacy_unknown`` (with a
  count) by ``ao sessions`` and never auto-releases: ``ao resolve``
  refuses, slots stay held.

``test_live_ao_sessions_scopepilot_readonly`` is opt-in
(``@pytest.mark.live``) and read-only: it runs
``scopepilot ao sessions scopepilot`` against the real installed ``ao``
— the ``scopepilot`` AO project the coordinator's own ScopePilot
workers spawn into (D-91) — and asserts only a well-formed status
payload (project id plus typed session lists). It does NOT assert a
ScopePilot worker session is present, so live D-91 worker-session
visibility is not established by this test; proving that would need a
real spawn, which read-only scope forbids. The bind/status mechanism
is covered by the fake-AO tests above. ``ao session ls`` is the only
verb exercised — no spawn, no kill, no ~/.ao mutation.
"""
import fcntl
import json
import os
import shutil
import subprocess
import sys
import time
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


def _ao_attempt_env(env, fake_ao, tmp_path):
    """AO project p1 registered in the fake daemon (repo declared
    ScopePilot-side), enrolled claude-code account a1 with an ao grant,
    task t1 and a real reserved attempt. Returns (att_id, head)."""
    _, head, seed = helpers.make_repo(tmp_path)
    tao.add_ao_project(fake_ao, "p1", seed)
    tao._sync_ao_repos(env)
    tao.make_account(env, "a1", grants=[("p1", "worker", "ao")])
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    return tao.reserve_attempt(env), head


def _branch(att_id, head):
    """The dedicated --branch spawn_worker passes for an attempt."""
    return f"scopepilot/{att_id}/{head[:12]}"


def _slots_held(env, att_id):
    """(account, worker) slot rows still bound to the attempt."""
    acct = env.conn.execute(
        "SELECT COUNT(*) FROM account_slots WHERE attempt_id=?",
        (att_id,)).fetchone()[0]
    worker = env.conn.execute(
        "SELECT COUNT(*) FROM worker_slots WHERE attempt_id=?",
        (att_id,)).fetchone()[0]
    return acct, worker


def _lock_row(env, att_id):
    return env.conn.execute(
        "SELECT * FROM ao_spawn_lock WHERE attempt_id=?",
        (att_id,)).fetchone()


def _alerts(env, pid="p1"):
    return [json.loads(r["payload"]).get("session_id") for r in
            env.conn.execute(
                "SELECT payload FROM events WHERE kind='ao.owner_alert'"
                " AND project_id=?", (pid,))]


def _dead_pid():
    """A pid that provably no longer exists (reaped child)."""
    proc = subprocess.Popen([sys.executable, "-c", "pass"])
    proc.wait()
    return proc.pid


@pytest.mark.integration
def test_d44_cli_ao_spawn_worker_sessions_stop(env, fake_ao, tmp_path):
    """D-44/AC-1/AC-2: the real CLI drives spawn-worker -> sessions ->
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
        _branch(att_id, head)
    assert spawn[0][spawn[0].index("--base") + 1] == \
        f"scopepilot/{att_id}-base"
    # base ref published in the AO project's own repository
    assert gitops.rev_parse_or_none(seed, f"scopepilot/{att_id}-base") \
        == head
    att = helpers.attempt_row(env, att_id)
    assert att["state"] == "running"
    assert att["external_handle"] == "sess-abc123"
    assert att["runner"] == "ao"
    # the resolved listing freed the project's spawn lock in the bind tx
    assert _lock_row(env, att_id) is None
    assert _slots_held(env, att_id) == (1, 1)

    # --- sessions --------------------------------------------------------
    r = run_cli(env.data_dir, "ao", "sessions", "p1")
    assert r.returncode == 0, r.stderr
    st = json.loads(r.stdout)
    assert st["project_id"] == "p1"
    assert st["sessions"] == [{
        "attempt_id": att_id, "session_id": "sess-abc123",
        "state": "running", "account_id": "a1", "live": True,
        "harness": "claude-code",
        "branch": _branch(att_id, head)}]
    assert st["unaccounted_sessions"] == []

    # --- attempt stop: kill + confirm, then release --------------------
    r = run_cli(env.data_dir, "attempt", "stop", "--id", att_id)
    assert r.returncode == 0, r.stderr
    att = helpers.attempt_row(env, att_id)
    assert att["state"] == "stopped"
    assert _slots_held(env, att_id) == (0, 0)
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


@pytest.mark.integration
def test_cli_ao_ambiguous_spawn_quarantine_resolve_stop(
        env, fake_ao, tmp_path):
    """D-44/D-58: the post-spawn listing returns ZERO novel sessions on
    the attempt's branch -> the attempt quarantines holding its slots
    and the lock frees. A session the daemon registers late warns via
    `ao sessions` (one ao.owner_alert; the tick never binds), the
    operator's `ao resolve --session` binds it verified against a fresh
    listing, and `attempt stop` kills + confirms + releases."""
    att_id, head = _ao_attempt_env(env, fake_ao, tmp_path)
    tao.set_spawn_mode(fake_ao, "silent")  # rc 0, no session created

    r = run_cli(env.data_dir, "ao", "spawn-worker", att_id)
    assert r.returncode == 2
    assert "ambiguous" in r.stderr
    assert len(fake_ao.spawn_calls()) == 1  # the spawn ran once
    att = helpers.attempt_row(env, att_id)
    assert att["state"] == "quarantined"
    assert att["external_handle"] is None
    # quarantine preserves the reservation slots; the lock row freed in
    # the same transaction (the release guard now owns the hold)
    assert _slots_held(env, att_id) == (1, 1)
    assert _lock_row(env, att_id) is None

    # The daemon registers the session late: novel on the attempt's
    # dedicated branch — `ao sessions` warns once, never binds.
    tao.set_live_sessions(fake_ao, [tao.live_session(
        "sess-late1", branch=_branch(att_id, head), project="p1")])
    r = run_cli(env.data_dir, "ao", "sessions", "p1")
    assert r.returncode == 0, r.stderr
    st = json.loads(r.stdout)
    assert st["unaccounted_sessions"] == ["sess-late1"]
    assert _alerts(env) == ["sess-late1"]
    att = helpers.attempt_row(env, att_id)
    assert att["external_handle"] is None
    assert att["state"] == "quarantined"

    # Operator resolution: --session verifies the id against a FRESH
    # listing (live, worker, dedicated branch + harness, absent from the
    # persisted pre-spawn baseline) then binds under CAS -> running.
    r = run_cli(env.data_dir, "ao", "resolve", att_id,
                "--session", "sess-late1")
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout)
    assert out["resolution"] == "bound"
    assert out["session_id"] == "sess-late1"
    assert out["state"] == "running"
    att = helpers.attempt_row(env, att_id)
    assert att["state"] == "running"
    assert att["external_handle"] == "sess-late1"
    assert _slots_held(env, att_id) == (1, 1)

    # Stop of a resolve-bound attempt routes through kill + confirm
    # before the slots release.
    r = run_cli(env.data_dir, "attempt", "stop", "--id", att_id)
    assert r.returncode == 0, r.stderr
    att = helpers.attempt_row(env, att_id)
    assert att["state"] == "stopped"
    assert _slots_held(env, att_id) == (0, 0)
    kills = [c for c in fake_ao.calls()
             if c[:2] == ["session", "kill"]]
    assert kills == [["session", "kill", "sess-late1",
                      "--project", "p1"]]
    calls = fake_ao.calls()
    kill_idx = calls.index(kills[0])
    assert any(c[:2] == ["session", "ls"] for c in calls[kill_idx:])


@pytest.mark.integration
def test_cli_ao_quarantined_null_stop_refuses_resolve_none(
        env, fake_ao, tmp_path):
    """D-58: a quarantined NULL-handle attempt refuses `attempt stop`
    naming `ao resolve`; an unproven same-branch session blocks
    `resolve --none` naming the id; a clean listing lets --none stop
    the attempt and release its slots — the only release path it has."""
    att_id, head = _ao_attempt_env(env, fake_ao, tmp_path)
    tao.set_spawn_mode(fake_ao, "silent")  # rc 0, no session created
    r = run_cli(env.data_dir, "ao", "spawn-worker", att_id)
    assert r.returncode == 2
    att = helpers.attempt_row(env, att_id)
    assert att["state"] == "quarantined"
    assert att["external_handle"] is None

    # stop refuses: the spawn outcome is unresolved — quarantine holds
    r = run_cli(env.data_dir, "attempt", "stop", "--id", att_id)
    assert r.returncode == 2
    assert f"ao resolve {att_id}" in r.stderr
    att = helpers.attempt_row(env, att_id)
    assert att["state"] == "quarantined"
    assert _slots_held(env, att_id) == (1, 1)
    kills = [c for c in fake_ao.calls()
             if c[:2] == ["session", "kill"]]
    assert kills == []

    # an unproven session on the attempt's branch blocks --none
    tao.set_live_sessions(fake_ao, [tao.live_session(
        "sess-orphan", branch=_branch(att_id, head), project="p1")])
    r = run_cli(env.data_dir, "ao", "resolve", att_id, "--none")
    assert r.returncode == 2
    assert "sess-orphan" in r.stderr
    att = helpers.attempt_row(env, att_id)
    assert att["state"] == "quarantined"
    assert att["external_handle"] is None
    assert _slots_held(env, att_id) == (1, 1)

    # a clean listing resolves as 'nothing launched': stopped + freed
    tao.set_live_sessions(fake_ao, [])
    r = run_cli(env.data_dir, "ao", "resolve", att_id, "--none")
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout)
    assert out["resolution"] == "none"
    assert out["state"] == "stopped"
    att = helpers.attempt_row(env, att_id)
    assert att["state"] == "stopped"
    assert _slots_held(env, att_id) == (0, 0)
    assert env.conn.execute(
        "SELECT COUNT(*) FROM events WHERE kind='ao.resolved'"
        " AND attempt_id=?", (att_id,)).fetchone()[0] == 1


@pytest.mark.integration
def test_cli_ao_lock_held_resolve_flock_semantics(
        env, fake_ao, tmp_path):
    """M9I AC-F2/F5 through the real CLI: the claim->post-listing crash
    window (running, NULL handle, spawn-lock row held with a real flock
    file). `attempt stop` refuses naming `ao resolve`. `resolve --none`
    is refused while a live process actually holds the flock — fail
    closed — and resolves stop + release once the flock is free and the
    recorded owner identity is dead."""
    att_id, head = _ao_attempt_env(env, fake_ao, tmp_path)

    # Simulate the coordinator crash window: the reserved->running claim
    # committed (runner marker + flock-backed lock row), the pre-spawn
    # snapshot persisted, and the coordinator then died — the recorded
    # owner identity is rewritten to a provably dead pid for recovery.
    env.conn.execute(
        "UPDATE attempts SET runner='ao' WHERE attempt_id=?", (att_id,))
    ao_agent._claim_reserved(env.conn, att_id, "a1", env.clock.now())
    tao._record_snapshot(env, att_id, _branch(att_id, head))
    lock_path = os.path.join(env.data_dir, "locks", "p1.spawn.lock")
    env.conn.execute(
        "UPDATE ao_spawn_lock SET owner_pid=?, owner_start='0',"
        " claimed_at=? WHERE attempt_id=?",
        (_dead_pid(), str(time.time()), att_id))
    lock = _lock_row(env, att_id)
    assert lock is not None and lock["flock_path"] == lock_path
    att = helpers.attempt_row(env, att_id)
    assert att["state"] == "running"
    assert att["external_handle"] is None

    # stop refuses — the unresolved spawn quarantines retaining slots;
    # the lock row stays for `ao resolve`
    r = run_cli(env.data_dir, "attempt", "stop", "--id", att_id)
    assert r.returncode == 2
    assert f"ao resolve {att_id}" in r.stderr
    att = helpers.attempt_row(env, att_id)
    assert att["state"] == "quarantined"
    assert _slots_held(env, att_id) == (1, 1)
    assert _lock_row(env, att_id) is not None

    # while a live process holds the kernel flock, recovery fails closed
    held = os.open(lock_path, os.O_RDWR | os.O_CLOEXEC)
    try:
        fcntl.flock(held, fcntl.LOCK_EX)
        r = run_cli(env.data_dir, "ao", "resolve", att_id, "--none")
        assert r.returncode == 2
        assert "flock" in r.stderr
    finally:
        os.close(held)
    att = helpers.attempt_row(env, att_id)
    assert att["state"] == "quarantined"
    assert att["external_handle"] is None
    assert _slots_held(env, att_id) == (1, 1)
    assert _lock_row(env, att_id) is not None

    # flock free and no recorded identity alive -> --none resolves
    r = run_cli(env.data_dir, "ao", "resolve", att_id, "--none")
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout)
    assert out["resolution"] == "none"
    att = helpers.attempt_row(env, att_id)
    assert att["state"] == "stopped"
    assert _slots_held(env, att_id) == (0, 0)
    assert _lock_row(env, att_id) is None


@pytest.mark.integration
def test_cli_ao_legacy_lock_never_auto_releases(
        env, fake_ao, tmp_path):
    """M9I AC-F5 through the real CLI: a lock row written before the
    flock mechanism (flock_path NULL) is reported legacy_unknown — with
    a count — by `ao sessions`, `ao resolve` refuses it, and nothing
    auto-releases it: attempt, slots and lock row all stay."""
    att_id, _ = _ao_attempt_env(env, fake_ao, tmp_path)
    env.conn.execute(
        "UPDATE attempts SET state='running', runner='ao'"
        " WHERE attempt_id=?", (att_id,))
    env.conn.execute(
        "INSERT INTO ao_spawn_lock (project_id, attempt_id, claimed_at)"
        " VALUES ('p1', ?, ?)", (att_id, str(time.time())))

    r = run_cli(env.data_dir, "ao", "sessions", "p1")
    assert r.returncode == 0, r.stderr
    st = json.loads(r.stdout)
    assert st["legacy_locks_count"] == 1
    assert st["legacy_locks"] == [{
        "attempt_id": att_id, "project_id": "p1",
        "claimed_at": st["legacy_locks"][0]["claimed_at"],
        "status": "legacy_unknown",
        "operator_action":
            "manual investigation required; no automatic release"}]

    r = run_cli(env.data_dir, "ao", "resolve", att_id, "--none")
    assert r.returncode == 2
    assert "legacy_unknown" in r.stderr
    att = helpers.attempt_row(env, att_id)
    assert att["state"] == "running"
    assert _slots_held(env, att_id) == (1, 1)
    assert _lock_row(env, att_id) is not None


@pytest.mark.live
def test_live_ao_sessions_scopepilot_readonly(tmp_path, monkeypatch):
    """Live (opt-in): `scopepilot ao sessions scopepilot` against the
    real installed `ao` — the `scopepilot` AO project the
    coordinator's own ScopePilot workers spawn into (D-91). Asserts a
    well-formed sessions payload only (project id, typed session
    lists); it does NOT assert a worker session is present, so live
    worker-session visibility is not established here — a real spawn
    would mutate AO state. Read-only: `ao sessions` performs
    `ao session ls` only — no spawn, no kill, no ~/.ao mutation."""
    monkeypatch.delenv("AO_BIN", raising=False)
    ao = shutil.which("ao")
    if ao is None:
        fallback = Path.home() / ".local" / "bin" / "ao"
        if fallback.exists():
            ao = str(fallback)
    if ao is None:
        pytest.skip("ao binary not installed")
    r = run_cli(tmp_path / "live-data", "ao", "sessions", "scopepilot")
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout)
    assert out["project_id"] == "scopepilot"
    assert isinstance(out["sessions"], list)
    assert isinstance(out["scanned_sessions"], int)
    assert isinstance(out["unaccounted_sessions"], list)
    assert isinstance(out["bound_sessions"], list)
