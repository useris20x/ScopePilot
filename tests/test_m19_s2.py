"""M19 AC-S2: bounded whole-tree termination for local workers."""

import builtins
import hashlib
import json
import os
import shlex
import shutil
import signal
import stat
import time

import pytest

from scopepilot import accounts, gitops, scheduler
from scopepilot.cli import main as cli_main
from scopepilot.db import tx
from scopepilot.runners import (LocalRunner, _TreeEvidence, _expand_process_tree,
                                _owned_pid, _pid_state, _proc_identity,
                                _process_tree_closure, _read_proc_table,
                                _signal_process_tree, _tree_evidence_state)
import scopepilot.runners as runners

from helpers import (attempt_row, exact, free_account_slots, make_account,
                     make_task, task_row)

BWRAP = shutil.which("bwrap")
requires_bwrap = pytest.mark.skipif(
    BWRAP is None, reason="real bwrap integration requires bwrap")


def _info(ppid, pgid, sid, start):
    return {"ppid": ppid, "pgid": pgid, "sid": sid,
            "identity": ("boot", str(start))}


def _live_info(ppid, pgid, sid, start):
    info = _info(ppid, pgid, sid, start)
    info["state"] = "S"
    return info


@pytest.mark.unit
def test_ac_s2_unit_tree_closure_includes_orphaned_group_members():
    """AC-S2: tree evidence is not only ppid ancestry: a background child
    orphaned out of the launcher subtree is still included through the
    launcher process group/session it inherited while the seed is trusted."""
    table = {
        100: _live_info(10, 100, 100, 1),   # supervisor/root session
        101: _live_info(100, 100, 100, 2),  # direct sandbox/launcher child
        102: _live_info(101, 102, 102, 3),  # bwrap-created inner session
        103: _live_info(1, 102, 102, 4),    # orphaned background child
        200: _live_info(1, 200, 200, 5),    # unrelated process
    }

    members = _process_tree_closure({100}, table)

    assert set(members) == {100, 101, 102, 103}
    assert 200 not in members


@pytest.mark.unit
def test_ac_s2_unit_never_signals_low_or_own_process_group(monkeypatch):
    """AC-S2: the kill path validates every process group before the first
    signal: pgid <= 1 and the coordinator's own group are refused."""
    killpg_calls = []
    kill_calls = []
    monkeypatch.setattr(os, "killpg",
                        lambda pgid, sig: killpg_calls.append((pgid, sig)))
    monkeypatch.setattr(os, "kill",
                        lambda pid, sig: kill_calls.append((pid, sig)))

    for bad_pgid in (0, 1, os.getpgrp()):
        members = {300: _info(1, bad_pgid, 400, 1)}
        with pytest.raises(RuntimeError, match="unsafe process group"):
            _signal_process_tree(members, signal.SIGTERM)

    assert killpg_calls == []
    assert kill_calls == []


@pytest.mark.unit
def test_ac_s2_unit_reused_pid_is_not_adopted_or_signaled(monkeypatch):
    """AC-S2 regression: the lead's reused-pid case. PID 123 was recorded
    as ('boot', 'old') in pgid/sid 123, but is now an unrelated process
    ('boot', 'new') in pgid/sid 456. Expansion must retain the old member
    evidence, must not adopt the unrelated process or group, and no signal
    may reach pid 123 or pgid 456."""
    recorded = {123: _info(1, 123, 123, "old")}
    current = _live_info(1, 456, 456, "new")
    table = {123: current}

    expanded = _expand_process_tree(recorded, table)

    assert expanded[123]["identity"] == ("boot", "old")
    assert expanded[123]["pgid"] == 123
    assert all(info["pgid"] != 456 for info in expanded.values())
    assert all(info["sid"] != 456 for info in expanded.values())

    killpg_calls = []
    kill_calls = []
    monkeypatch.setattr(os, "killpg",
                        lambda pgid, sig: killpg_calls.append((pgid, sig)))
    monkeypatch.setattr(os, "kill",
                        lambda pid, sig: kill_calls.append((pid, sig)))
    monkeypatch.setattr(runners, "_read_process_info", lambda pid: current)
    monkeypatch.setattr(runners, "_pid_state", lambda pid: "alive")
    monkeypatch.setattr(runners, "_proc_identity",
                        lambda pid: current["identity"])

    _signal_process_tree(expanded, signal.SIGTERM)

    assert killpg_calls == []
    assert kill_calls == []


@pytest.mark.unit
def test_ac_s2_unit_recycled_group_or_session_is_not_lineage(monkeypatch):
    """AC-S2: group/session numbers are lineage only while anchored by an
    identity-matching live member. Once the recorded member is gone, a new
    process reusing those numbers is unrelated evidence and is neither
    adopted nor signalled."""
    recorded = {123: _info(1, 123, 123, "old")}
    recycled = _live_info(1, 123, 123, "new")
    table = {124: recycled}

    expanded = _expand_process_tree(recorded, table)

    assert 124 not in expanded
    assert set(expanded) == {123}
    killpg_calls = []
    kill_calls = []
    monkeypatch.setattr(os, "killpg",
                        lambda pgid, sig: killpg_calls.append((pgid, sig)))
    monkeypatch.setattr(os, "kill",
                        lambda pid, sig: kill_calls.append((pid, sig)))
    monkeypatch.setattr(runners, "_read_process_info", lambda pid: recycled)
    monkeypatch.setattr(runners, "_pid_state", lambda pid: "alive")
    monkeypatch.setattr(runners, "_proc_identity",
                        lambda pid: recycled["identity"])
    _signal_process_tree(expanded, signal.SIGTERM)
    assert killpg_calls == []
    assert kill_calls == []


@pytest.mark.unit
def test_ac_s2_unit_group_signal_requires_current_matching_membership(
        monkeypatch):
    """AC-S2: identity alone cannot authorize the SNAPSHOT pgid. If the
    same live process has moved from pgid 300 to pgid 456, the stale saved
    group is never signalled; only a fresh same-identity same-pgid sample
    authorizes killpg."""
    pid = 300
    recorded = {pid: _info(1, 300, 300, 10)}
    current = _live_info(1, 456, 456, 10)
    monkeypatch.setattr(runners, "_read_process_info", lambda p: current)
    monkeypatch.setattr(runners, "_pid_state", lambda p: "alive")
    monkeypatch.setattr(runners, "_proc_identity",
                        lambda p: current["identity"])
    killpg_calls = []
    kill_calls = []
    monkeypatch.setattr(os, "killpg",
                        lambda pgid, sig: killpg_calls.append((pgid, sig)))
    monkeypatch.setattr(os, "kill",
                        lambda p, sig: kill_calls.append((p, sig)))

    _signal_process_tree(recorded, signal.SIGTERM)
    assert killpg_calls == []               # saved pgid 300 is stale
    assert kill_calls == [(pid, signal.SIGTERM)]

    killpg_calls.clear()
    kill_calls.clear()
    expanded = _expand_process_tree(recorded, {pid: current})
    assert expanded[pid]["pgid"] == 456     # same identity may be refreshed
    _signal_process_tree(expanded, signal.SIGTERM)
    assert killpg_calls == [(456, signal.SIGTERM)]
    assert kill_calls == [(pid, signal.SIGTERM)]


@pytest.mark.unit
def test_ac_s2_unit_pid_reuse_guard_blocks_signals(monkeypatch):
    """AC-S2: a pid whose boot-id/start-time no longer matches the tree
    evidence is treated as reused/gone; neither its process group nor the
    numeric pid is signalled. Matching current group+identity does use
    killpg."""
    members = {300: _info(1, 300, 300, 10)}
    killpg_calls = []
    kill_calls = []
    monkeypatch.setattr(os, "killpg",
                        lambda pgid, sig: killpg_calls.append((pgid, sig)))
    monkeypatch.setattr(os, "kill",
                        lambda pid, sig: kill_calls.append((pid, sig)))
    monkeypatch.setattr(runners, "_pid_state", lambda pid: "alive")
    current = _live_info(1, 300, 300, 999)
    monkeypatch.setattr(runners, "_read_process_info", lambda pid: current)
    monkeypatch.setattr(runners, "_proc_identity",
                        lambda pid: current["identity"])

    _signal_process_tree(members, signal.SIGTERM)
    assert killpg_calls == []
    assert kill_calls == []

    current["identity"] = ("boot", "10")
    _signal_process_tree(members, signal.SIGTERM)
    assert killpg_calls == [(300, signal.SIGTERM)]
    assert kill_calls == [(300, signal.SIGTERM)]


@pytest.mark.unit
def test_ac_s2_unit_pid_state_distinguishes_eperm_from_esrch(monkeypatch):
    """AC-S2: EPERM/unreadable evidence is unknown, never proof of death;
    only ESRCH is confirmed absence."""
    def unreadable(pid):
        raise PermissionError("denied")

    monkeypatch.setattr(runners, "_read_process_info", unreadable)

    def eperm(pid, sig):
        raise PermissionError("denied")

    monkeypatch.setattr(os, "kill", eperm)
    assert _pid_state(123) == "unknown"
    assert _owned_pid(123, ("boot", "1")) == "unverifiable"

    def esrch(pid, sig):
        raise ProcessLookupError("missing")

    monkeypatch.setattr(os, "kill", esrch)
    assert _pid_state(123) == "gone"
    assert _owned_pid(123, ("boot", "1")) == "gone"


@pytest.mark.unit
def test_ac_s2_unit_unreadable_boot_identity_is_not_death(monkeypatch):
    """AC-S2: missing boot-id evidence is unreadable identity evidence,
    never the ESRCH proof that a process is absent."""
    real_open = builtins.open

    def fake_open(path, *args, **kwargs):
        if path == "/proc/sys/kernel/random/boot_id":
            raise PermissionError("denied")
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", fake_open)
    assert _pid_state(os.getpid()) == "unknown"
    assert _owned_pid(os.getpid(), ("boot", "1")) == "unverifiable"


@pytest.mark.unit
def test_ac_s2_unit_proc_table_errors_are_not_empty_evidence(monkeypatch):
    """AC-S2: a /proc scan failure is an error, and an unreadable numeric
    entry makes the table incomplete; neither may masquerade as a complete
    empty proof of death."""
    real_listdir = os.listdir

    def listdir_fails(path):
        if path == "/proc":
            raise PermissionError("denied")
        return real_listdir(path)

    monkeypatch.setattr(os, "listdir", listdir_fails)
    with pytest.raises(RuntimeError, match="process evidence unreadable"):
        _read_proc_table()

    monkeypatch.setattr(os, "listdir",
                        lambda path: ["123"] if path == "/proc"
                        else real_listdir(path))
    real_open = builtins.open

    def fake_open(path, *args, **kwargs):
        if path == "/proc/123/stat":
            raise PermissionError("denied")
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", fake_open)
    table = _read_proc_table()
    assert table == {}
    assert table.incomplete is True
    assert table.errors


@pytest.mark.unit
def test_ac_s2_unit_unverifiable_or_incomplete_tree_is_not_death(monkeypatch):
    """AC-S2: 'no identity-matching live member' is not death proof when
    evidence is unreadable, incomplete or ambiguous."""
    member = {300: _info(1, 300, 300, 10)}
    monkeypatch.setattr(runners, "_pid_state", lambda pid: "unknown")
    assert _tree_evidence_state(member) == "unknown"
    assert _tree_evidence_state(
        _TreeEvidence(member, incomplete=True)) == "unknown"
    assert _tree_evidence_state(
        _TreeEvidence(member, ambiguous=True)) == "unknown"


@pytest.mark.unit
def test_ac_s2_unit_start_new_session_and_records_identity(
        tmp_path, monkeypatch):
    """AC-S2: LocalRunner starts its supervisor in a new session and binds
    pid, boot-id/start-time, pgid and sid into the durable handle before
    that handle can authorize cancellation."""
    monkeypatch.setenv("SCOPEPILOT_WORKER_SANDBOX", "off")
    workdir = tmp_path / "wd"
    inbox = tmp_path / "inbox.git"
    workdir.mkdir()
    inbox.mkdir()
    spawned = {}

    class FakeProc:
        pid = 43210

    def fake_popen(argv, **kwargs):
        spawned["argv"] = argv
        spawned.update(kwargs)
        return FakeProc()

    monkeypatch.setattr(runners.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(runners, "_proc_identity",
                        lambda pid: ("boot", "123"))
    monkeypatch.setattr(os, "getpgid", lambda pid: pid)
    monkeypatch.setattr(os, "getsid", lambda pid: pid)
    runner = LocalRunner(str(tmp_path / "local.json"))

    handle = runner.start({
        "attempt_id": "att-ident", "task_id": "t1", "task_revision": 1,
        "cwd": str(workdir), "inbox": str(inbox), "launcher": "/bin/sh"})

    assert spawned["start_new_session"] is True
    assert spawned["argv"][1:3] == ["-I", "-S"]
    row = runner._load()["handles"][handle]
    assert row["pid"] == 43210
    assert row["proc_identity"] == ["boot", "123"]
    assert row["pgid"] == 43210
    assert row["sid"] == 43210


@pytest.mark.unit
def test_ac_s2_unit_cancel_missing_identity_fails_closed(tmp_path):
    """AC-S2: missing PID identity is ambiguous evidence. cancel refuses
    to signal anything and marks the handle unknown rather than cancelled."""
    runner = LocalRunner(str(tmp_path / "local.json"))
    runner._save({"handles": {"local-att": {
        "attempt_id": "att", "pid": 99999999, "status": "running"}}})

    with pytest.raises(RuntimeError, match="missing pid identity"):
        runner.cancel("local-att")

    row = runner._load()["handles"]["local-att"]
    assert row["status"] == "unknown"
    assert row["termination_unknown"] is True
    assert runner.inspect("local-att")["status"] == "unknown"


@pytest.mark.unit
def test_ac_s2_unit_exit_proof_empty_is_terminal_only_when_bound(tmp_path):
    """AC-S2: supervisor exit evidence may prove an empty descendant tree,
    but only when it is bound to both the recorded supervisor pid and the
    per-launch nonce. Absent/forged evidence remains ambiguity."""
    runner = LocalRunner(str(tmp_path / "local.json"))
    proof_path = tmp_path / "proof.json"
    nonce = "proof-secret"
    proof_path.write_text(json.dumps({
        "pid": 99999999, "nonce": nonce, "complete": True,
        "members": {}, "evidence": "subreaper-wait-echild-v1"}))

    def handle_row():
        return {"attempt_id": "att", "pid": 99999999,
                "proc_identity": ["boot", "missing"],
                "exit_proof_path": str(proof_path),
                "exit_proof_nonce_sha256": hashlib.sha256(
                    nonce.encode()).hexdigest(),
                "status": "running"}

    runner._save({"handles": {"local-att": handle_row()}})
    assert runner.inspect("local-att")["status"] == "exited"
    runner.cancel("local-att")
    assert runner.inspect("local-att")["status"] == "exited"

    bad = json.loads(proof_path.read_text())
    bad["nonce"] = "forged"
    proof_path.write_text(json.dumps(bad))
    runner._save({"handles": {"local-att": handle_row()}})
    assert runner.inspect("local-att")["status"] == "unknown"
    with pytest.raises(RuntimeError, match="identity/tree evidence"):
        runner.cancel("local-att")
    row = runner._load()["handles"]["local-att"]
    assert row["status"] == "unknown"
    assert row["termination_unknown"] is True

    bad["nonce"] = nonce
    bad["pid"] = 99999998
    proof_path.write_text(json.dumps(bad))
    runner._save({"handles": {"local-att": handle_row()}})
    with pytest.raises(RuntimeError, match="identity/tree evidence"):
        runner.cancel("local-att")

    bad["pid"] = 99999999
    bad["members"] = {"123": {"ppid": 99999999, "pgid": 123, "sid": 123,
                              "identity": ["boot", "x"]}}
    proof_path.write_text(json.dumps(bad))
    runner._save({"handles": {"local-att": handle_row()}})
    assert runner.inspect("local-att")["status"] == "unknown"
    with pytest.raises(RuntimeError, match="identity/tree evidence"):
        runner.cancel("local-att")


@pytest.mark.unit
def test_ac_s2_unit_cancel_timeout_marks_unknown_evidence(
        tmp_path, monkeypatch):
    """AC-S2: when the bounded whole-tree proof is inconclusive, cancel
    raises instead of writing cancellation evidence; the persisted unknown
    state is what scheduler.stop_attempt turns into a quarantine."""
    runner = LocalRunner(str(tmp_path / "local.json"))
    runner._save({"handles": {"local-att": {
        "attempt_id": "att", "pid": 300,
        "proc_identity": ["boot", "1"], "status": "running"}}})
    member = {300: _info(1, 300, 300, 1)}
    monkeypatch.setattr(runners, "_snapshot_process_tree",
                        lambda pid, ident: member)
    monkeypatch.setattr(runner, "_terminate_tree",
                        lambda members: (False, members))

    with pytest.raises(RuntimeError, match="bounded wait"):
        runner.cancel("local-att")

    row = runner._load()["handles"]["local-att"]
    assert row["status"] == "unknown"
    assert row["termination_unknown"] is True
    assert row["tree_members"]["300"]["identity"] == ["boot", "1"]


@pytest.mark.unit
def test_ac_s2_unit_term_escalates_to_kill_before_proof(tmp_path,
                                                        monkeypatch):
    """AC-S2: termination is a verified TERM then KILL sequence, not a
    bare cooperative SIGTERM."""
    runner = LocalRunner(str(tmp_path / "local.json"))
    runner.term_grace = 0.005
    runner.kill_grace = 0.005
    runner.tree_poll = 0.001
    member = {300: _info(1, 300, 300, 10)}
    signals = []
    live = True

    def fake_signal(members, sig):
        nonlocal live
        signals.append(sig)
        if sig == signal.SIGKILL:
            live = False

    monkeypatch.setattr(runners, "_expand_process_tree", lambda m: m)
    monkeypatch.setattr(runners, "_signal_process_tree", fake_signal)
    monkeypatch.setattr(runners, "_tree_evidence_state",
                        lambda m: "live" if live else "dead")

    dead, _ = runner._terminate_tree(member)

    assert dead is True
    assert signals == [signal.SIGTERM, signal.SIGKILL]


@pytest.mark.unit
def test_ac_s2_unit_tree_termination_wait_is_bounded(tmp_path, monkeypatch):
    """AC-S2: TERM/KILL proof cannot wait forever; when live evidence never
    changes, cancel finishes inside the configured bounded grace and leaves
    unknown/quarantinable evidence."""
    runner = LocalRunner(str(tmp_path / "local.json"))
    runner.term_grace = 0.01
    runner.kill_grace = 0.01
    runner.tree_poll = 0.001
    member = {300: _info(1, 300, 300, 10)}
    monkeypatch.setattr(runners, "_expand_process_tree", lambda m: m)
    monkeypatch.setattr(runners, "_signal_process_tree",
                        lambda m, sig: None)
    monkeypatch.setattr(runners, "_tree_evidence_state", lambda m: "live")

    started = time.monotonic()
    dead, members = runner._terminate_tree(member)

    assert dead is False
    assert members == member
    assert time.monotonic() - started < 0.5


def _canonical(env, project_id="p1"):
    canon = gitops.init_canonical(os.path.join(env.data_dir, "repos"),
                                  project_id)
    seed = str(env.tmp_path / "seed-m19-s2")
    gitops.git("clone", canon, seed)
    with open(os.path.join(seed, "README.md"), "w") as f:
        f.write("base\n")
    gitops.git("add", "-A", cwd=seed)
    gitops.git("-c", "user.email=t@t", "-c", "user.name=t",
               "commit", "-m", "seed", cwd=seed)
    head = gitops.git("rev-parse", "HEAD", cwd=seed)
    gitops.git("fetch", seed, "HEAD:refs/heads/staging", cwd=canon)
    return canon, head


def _local_account(env, account_id, launcher, *, ro_paths=(), rw_paths=()):
    accounts.enroll(env.conn, account_id=account_id, provider="prov",
                    harness="har", alias=account_id, owner="owner",
                    capacity=1, sandbox_ro_paths=list(ro_paths),
                    sandbox_rw_paths=list(rw_paths), now=env.clock.now())
    accounts.verify(env.conn, account_id, assurance="provider-verified",
                    verification_type="canary", now=env.clock.now())
    accounts.grant(env.conn, account_id, "p1", "worker", "local")
    env.conn.execute(
        "UPDATE accounts SET launcher=? WHERE account_id=?",
        (launcher, account_id))


def _write_tree_launcher(path, *, wait=True):
    wait_line = "wait\n" if wait else ""
    path.write_text(
        "#!/bin/sh\n"
        "sleep 300 & echo $! > child.pid\n"
        + wait_line)
    path.chmod(stat.S_IRWXU)


def _wait_for(path, timeout=10):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if os.path.exists(path):
            return
        time.sleep(0.03)
    raise AssertionError(f"timed out waiting for {path}")


def _start_sleeping_tree(env, tmp_path, account_id, *, wait=True):
    _, head = _canonical(env)
    tools = tmp_path / f"tools-{account_id}"
    tools.mkdir()
    launcher = tools / "launcher.sh"
    _write_tree_launcher(launcher, wait=wait)
    evidence = tmp_path / f"evidence-{account_id}"
    evidence.mkdir()
    _local_account(env, account_id, shlex.quote(str(launcher)),
                   ro_paths=[str(tools)], rw_paths=[str(evidence)])
    make_task(env, "t1", selector=exact(account_id), backend="local",
              base_sha=head)
    runner = LocalRunner(os.path.join(env.data_dir, "local-runner.json"))

    out = scheduler.dispatch_pass(env.conn, "p1", {"local": runner},
                                  now=env.clock.now())

    assert out["launched"], out
    attempt_id = out["launched"][0]
    handle = f"local-{attempt_id}"
    workdir = os.path.join(env.data_dir, "workdirs", attempt_id)
    child_file = os.path.join(workdir, "child.pid")
    _wait_for(child_file)
    child_pid = int(open(child_file).read().strip())
    supervisor_pid = runner.inspect(handle)["pid"]
    row = runner._load()["handles"][handle]
    stored_supervisor_ident = tuple(row["proc_identity"])
    child_ident = _proc_identity(child_pid)
    supervisor_ident = _proc_identity(supervisor_pid)
    assert stored_supervisor_ident
    assert child_ident is not None
    return (runner, attempt_id, handle, supervisor_pid, child_pid,
            stored_supervisor_ident, child_ident)


def _assert_original_dead(pid, identity):
    assert _owned_pid(pid, identity) != "ours"


def _kill_verified_pid(pid, identity):
    if identity and _owned_pid(pid, identity) == "ours":
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


def _cleanup_tree(runner, handle, pids_idents):
    try:
        runner.cancel(handle)
    except Exception:
        pass
    for pid, ident in pids_idents:
        _kill_verified_pid(pid, ident)


def _assert_slots_held_and_quarantined(env, attempt_id):
    assert attempt_row(env, attempt_id)["state"] == "quarantined"
    assert env.conn.execute(
        "SELECT COUNT(*) FROM account_slots WHERE attempt_id=?",
        (attempt_id,)).fetchone()[0] == 1
    assert env.conn.execute(
        "SELECT COUNT(*) FROM worker_slots WHERE attempt_id=?",
        (attempt_id,)).fetchone()[0] == 1
    assert task_row(env, "t1")["status"] in ("reserved", "in_progress")


def _assert_stop_released_tree(env, runner, attempt_id, handle,
                               supervisor_pid, child_pid,
                               supervisor_ident, child_ident):
    row = runner._load()["handles"][handle]
    assert row["pgid"] == supervisor_pid
    assert row["pgid"] > 1
    assert row["pgid"] != os.getpgrp()
    assert runner.inspect(handle)["status"] in ("cancelled", "exited")
    tree = row["tree_members"]
    assert tree[str(supervisor_pid)]["identity"] == list(supervisor_ident)
    assert tree[str(child_pid)]["identity"] == list(child_ident)
    _assert_original_dead(supervisor_pid, supervisor_ident)
    _assert_original_dead(child_pid, child_ident)
    assert attempt_row(env, attempt_id)["state"] == "stopped"
    account_id = attempt_row(env, attempt_id)["account_id"]
    assert free_account_slots(env, account_id) == 1
    assert env.conn.execute(
        "SELECT COUNT(*) FROM worker_slots WHERE attempt_id IS NULL"
    ).fetchone()[0] == 2


@pytest.mark.integration
@requires_bwrap
def test_ac_s2_integration_real_bwrap_attempt_stop_kills_whole_tree(
        env, tmp_path, capsys):
    """AC-S2 real-bwrap integration: a sandboxed launcher runs
    `sleep 300 & echo $! > child.pid; wait`; CLI `attempt stop` returns
    only after both the detached supervisor and the background child are
    dead, and only then are the reservation slots released."""
    (runner, attempt_id, handle, supervisor_pid, child_pid,
     supervisor_ident, child_ident) = _start_sleeping_tree(
        env, tmp_path, "acct-s2-bwrap")

    rc = cli_main(["--data-dir", env.data_dir, "attempt", "stop",
                   "--id", attempt_id])
    assert rc == 0
    capsys.readouterr()

    _assert_stop_released_tree(
        env, runner, attempt_id, handle, supervisor_pid, child_pid,
        supervisor_ident, child_ident)


@pytest.mark.integration
@requires_bwrap
def test_ac_s2_integration_real_bwrap_orphaned_grandchild_cannot_escape(
        tmp_path):
    """AC-S2 tree proof: a worker that daemonizes through a short-lived
    intermediate is reparented to the supervisor (PR_SET_CHILD_SUBREAPER),
    so the cancellation snapshot cannot lose it across a ppid boundary."""
    workdir = tmp_path / "wd-daemon"
    workdir.mkdir()
    launcher = workdir / "launcher.sh"
    launcher.write_text(
        "#!/bin/sh\n"
        "/bin/sh -c 'sleep 300 & echo $! > daemon.pid; exit 0'\n"
        "sleep 300\n")
    launcher.chmod(stat.S_IRWXU)
    runner = LocalRunner(str(tmp_path / "local.json"))
    handle = runner.start({
        "attempt_id": "att-s2-daemon", "task_id": "t1",
        "task_revision": 1, "cwd": str(workdir),
        "launcher": str(launcher)})
    supervisor_pid = runner.inspect(handle)["pid"]
    daemon_file = workdir / "daemon.pid"
    _wait_for(str(daemon_file))
    daemon_pid = int(daemon_file.read_text().strip())

    def ppid(pid):
        try:
            with open(f"/proc/{pid}/stat") as f:
                return int(f.read().rsplit(")", 1)[1].split()[1])
        except OSError:
            return None

    deadline = time.monotonic() + 2
    while ppid(daemon_pid) != supervisor_pid and time.monotonic() < deadline:
        time.sleep(0.03)
    assert ppid(daemon_pid) == supervisor_pid
    supervisor_ident = _proc_identity(supervisor_pid)
    daemon_ident = _proc_identity(daemon_pid)
    cancel_error = None
    try:
        runner.cancel(handle)
    except Exception as e:          # cleanup below still must run
        cancel_error = e
    finally:
        for pid, ident in ((daemon_pid, daemon_ident),
                           (supervisor_pid, supervisor_ident)):
            _kill_verified_pid(pid, ident)
    assert cancel_error is None
    assert runner.inspect(handle)["status"] == "exited"
    _assert_original_dead(daemon_pid, daemon_ident)
    _assert_original_dead(supervisor_pid, supervisor_ident)


@pytest.mark.integration
def test_ac_s2_integration_sandbox_off_attempt_stop_kills_whole_tree(
        env, tmp_path, monkeypatch, capsys):
    """AC-S2 sandbox-off integration: the audited operator override uses
    the same start_new_session/tree proof; CLI stop kills supervisor and
    background child before releasing slots."""
    monkeypatch.setenv("SCOPEPILOT_WORKER_SANDBOX", "off")
    (runner, attempt_id, handle, supervisor_pid, child_pid,
     supervisor_ident, child_ident) = _start_sleeping_tree(
        env, tmp_path, "acct-s2-nosandbox")

    rc = cli_main(["--data-dir", env.data_dir, "attempt", "stop",
                   "--id", attempt_id])
    assert rc == 0
    capsys.readouterr()

    _assert_stop_released_tree(
        env, runner, attempt_id, handle, supervisor_pid, child_pid,
        supervisor_ident, child_ident)


@pytest.mark.integration
@pytest.mark.parametrize("mode", ["empty", "raise"])
def test_ac_s2_integration_bad_proc_evidence_stop_quarantines_slots(
        env, tmp_path, monkeypatch, capsys, mode):
    """AC-S2 unreadable/ambiguous integration: an empty or failing /proc
    scan is not death proof. CLI stop quarantines and keeps both slots;
    after evidence is restored the still-live test tree is cleaned up."""
    monkeypatch.setenv("SCOPEPILOT_WORKER_SANDBOX", "off")
    (runner, attempt_id, handle, supervisor_pid, child_pid,
     supervisor_ident, child_ident) = _start_sleeping_tree(
        env, tmp_path, f"acct-s2-badproc-{mode}")
    original_read_proc_table = runners._read_proc_table

    if mode == "empty":
        replacement = lambda: {}
    else:
        def replacement():
            raise RuntimeError("injected unreadable proc evidence")
    monkeypatch.setattr(runners, "_read_proc_table", replacement)

    try:
        rc = cli_main(["--data-dir", env.data_dir, "attempt", "stop",
                       "--id", attempt_id])
        assert rc == 0
        capsys.readouterr()
        _assert_slots_held_and_quarantined(env, attempt_id)
        row = runner._load()["handles"][handle]
        assert row["status"] == "unknown"
        assert row["termination_unknown"] is True
        assert runner.inspect(handle)["status"] == "unknown"
    finally:
        monkeypatch.setattr(
            runners, "_read_proc_table", original_read_proc_table)
        _cleanup_tree(runner, handle, (
            (child_pid, child_ident), (supervisor_pid, supervisor_ident)))


@pytest.mark.integration
def test_ac_s2_integration_supervisor_exit_proof_allows_tree_stop(
        env, tmp_path, monkeypatch, capsys):
    """AC-S2: before natural exit the supervisor reaps/kills remaining
    descendants while it is still a trusted subreaper, then writes
    nonce/pid-bound empty-tree evidence. Stop may release slots only from
    that proof."""
    monkeypatch.setenv("SCOPEPILOT_WORKER_SANDBOX", "off")
    (runner, attempt_id, handle, supervisor_pid, child_pid,
     supervisor_ident, child_ident) = _start_sleeping_tree(
        env, tmp_path, "acct-s2-exitproof", wait=False)

    deadline = time.monotonic() + 5
    while (_owned_pid(supervisor_pid, supervisor_ident) == "ours"
           and time.monotonic() < deadline):
        time.sleep(0.03)
    assert _owned_pid(supervisor_pid, supervisor_ident) != "ours"
    assert _owned_pid(child_pid, child_ident) != "ours"

    rc = cli_main(["--data-dir", env.data_dir, "attempt", "stop",
                   "--id", attempt_id])
    assert rc == 0
    capsys.readouterr()

    row = runner._load()["handles"][handle]
    assert runner.inspect(handle)["status"] in ("cancelled", "exited")
    assert row["tree_members"] == {}
    _assert_original_dead(child_pid, child_ident)
    assert attempt_row(env, attempt_id)["state"] == "stopped"
    account_id = attempt_row(env, attempt_id)["account_id"]
    assert free_account_slots(env, account_id) == 1


@pytest.mark.integration
def test_ac_s2_integration_supervisor_exit_with_descendant_quarantines(
        env, tmp_path, monkeypatch, capsys):
    """AC-S2: if the supervisor already exited while a sandbox-off
    descendant remains, the root can no longer anchor whole-tree lineage.
    Missing tree evidence quarantines and holds slots instead of releasing
    capacity under the survivor."""
    monkeypatch.setenv("SCOPEPILOT_WORKER_SANDBOX", "off")
    (runner, attempt_id, handle, supervisor_pid, child_pid,
     supervisor_ident, child_ident) = _start_sleeping_tree(
        env, tmp_path, "acct-s2-exited")

    _kill_verified_pid(supervisor_pid, supervisor_ident)
    deadline = time.monotonic() + 5
    while (_owned_pid(supervisor_pid, supervisor_ident) == "ours"
           and time.monotonic() < deadline):
        time.sleep(0.03)
    assert _owned_pid(supervisor_pid, supervisor_ident) != "ours"
    assert _owned_pid(child_pid, child_ident) == "ours"

    try:
        rc = cli_main(["--data-dir", env.data_dir, "attempt", "stop",
                       "--id", attempt_id])
        assert rc == 0
        capsys.readouterr()
        _assert_slots_held_and_quarantined(env, attempt_id)
        row = runner._load()["handles"][handle]
        assert row["status"] == "unknown"
        assert row["termination_unknown"] is True
        assert runner.inspect(handle)["status"] == "unknown"
    finally:
        _cleanup_tree(runner, handle, ((child_pid, child_ident),))


@pytest.mark.integration
def test_ac_s2_integration_missing_identity_stop_quarantines_slots(
        env, capsys):
    """AC-S2 missing-evidence path through CLI `attempt stop`: a local
    handle without PID identity cannot be signalled safely, so the attempt
    is quarantined and both reservation slots remain bound."""
    make_account(env, "acct-s2-missing",
                 grants=[("p1", "worker", "local")])
    make_task(env, "t1", selector=exact("acct-s2-missing"),
              backend="local")
    with tx(env.conn):
        att, reason = scheduler.reserve(
            env.conn, task_row(env, "t1"), now=env.clock.now(),
            runner_name="local")
    assert reason is None
    attempt_id = att["attempt_id"]
    env.conn.execute(
        "UPDATE attempts SET state='running', external_handle=?"
        " WHERE attempt_id=?", ("local-missing", attempt_id))
    runner = LocalRunner(os.path.join(env.data_dir, "local-runner.json"))
    runner._save({"handles": {"local-missing": {
        "attempt_id": attempt_id, "pid": 99999999, "status": "running"}}})

    rc = cli_main(["--data-dir", env.data_dir, "attempt", "stop",
                   "--id", attempt_id])
    assert rc == 0
    capsys.readouterr()

    _assert_slots_held_and_quarantined(env, attempt_id)
    row = runner._load()["handles"]["local-missing"]
    assert row["status"] == "unknown"
    assert row["termination_unknown"] is True
    payload = json.loads(env.conn.execute(
        "SELECT payload FROM events WHERE attempt_id=?"
        " AND kind='attempt.quarantined'", (attempt_id,)).fetchone()[0])
    assert payload["reason"] == "local-cancel-failed"
