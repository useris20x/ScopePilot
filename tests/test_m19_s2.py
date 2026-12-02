"""M19 AC-S2: bounded whole-tree termination for local workers."""

import builtins
import hashlib
import json
import os
import shlex
import shutil
import signal
import stat
import subprocess
import time

import pytest

from helpers import isolated_local_packet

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
    """AC-S2: LocalRunner starts its supervisor in a new session inside a
    bound transient user scope and binds pid, boot-id/start-time, pgid, sid,
    and cgroup scope identity into the durable handle before authorization."""
    monkeypatch.setenv("SCOPEPILOT_WORKER_SANDBOX", "off")
    workdir = tmp_path / "wd"
    inbox = tmp_path / "inbox.git"
    cg_root = tmp_path / "cgroup"
    unit = "sp-att-att-ident.scope"
    cg_dir = cg_root / "user.slice" / unit
    workdir.mkdir()
    inbox.mkdir()
    cg_dir.mkdir(parents=True)
    (cg_dir / "cgroup.procs").write_text("43210\n")
    (cg_dir / "cgroup.events").write_text("populated 1\nfrozen 0\n")
    cg_stat = os.stat(cg_dir)
    spawned = {}

    class FakeProc:
        pid = 43210
        returncode = None

        def poll(self):
            return None

    def fake_popen(argv, **kwargs):
        spawned["argv"] = argv
        spawned.update(kwargs)
        return FakeProc()

    monkeypatch.setattr(runners.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(runners, "_CGROUP_ROOT", str(cg_root))
    monkeypatch.setattr(runners, "_read_proc_cgroup_path",
                        lambda pid: f"/user.slice/{unit}")
    monkeypatch.setattr(
        runners, "_systemd_show_unit",
        lambda u: {
            "ok": True, "Id": u, "LoadState": "loaded",
            "ActiveState": "active", "SubState": "running",
            "ControlGroup": f"/user.slice/{unit}",
            "InvocationID": "inv-ident",
        },
    )
    monkeypatch.setattr(runners, "_proc_identity",
                        lambda pid: ("boot", "123"))
    monkeypatch.setattr(os, "getpgid", lambda pid: pid)
    monkeypatch.setattr(os, "getsid", lambda pid: pid)
    runner = LocalRunner(str(tmp_path / "local.json"))

    handle = runner.start(isolated_local_packet(tmp_path, {
        "attempt_id": "att-ident", "task_id": "t1", "task_revision": 1,
        "cwd": str(workdir), "inbox": str(inbox), "launcher": "/bin/sh"}))

    assert spawned["start_new_session"] is True
    sep = spawned["argv"].index("--")
    assert os.path.basename(spawned["argv"][0]) == "systemd-run"
    assert "--scope" in spawned["argv"][:sep]
    assert spawned["argv"][sep - 2:sep] == ["--unit", "sp-att-att-ident"]
    assert spawned["argv"][sep + 2:sep + 4] == ["-I", "-S"]
    row = runner._load()["handles"][handle]
    assert row["pid"] == 43210
    assert row["proc_identity"] == ["boot", "123"]
    assert row["pgid"] == 43210
    assert row["sid"] == 43210
    assert row["scope_unit"] == unit
    assert row["cgroup_path"] == str(cg_dir)
    assert row["cgroup_inode"] == [cg_stat.st_dev, cg_stat.st_ino]
    assert row["scope_invocation_id"] == "inv-ident"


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


def _write_tree_launcher(path, *, wait=True, ignore_term=False):
    wait_line = "wait\n" if wait else ""
    trap_line = "trap '' TERM\n" if ignore_term else ""
    path.write_text(
        "#!/bin/sh\n"
        + trap_line
        + "sleep 300 & printf '%s\\n' \"$!\" > child.pid.tmp"
        + " && mv child.pid.tmp child.pid\n"
        + wait_line)
    path.chmod(stat.S_IRWXU)


def _wait_for(path, timeout=10, poll=0.01):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if os.path.exists(path):
            return
        time.sleep(poll)
    raise AssertionError(f"timed out waiting for {path}")


def _read_int_file(path, timeout=10, poll=0.01):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if os.path.exists(path):
            try:
                with open(path) as f:
                    raw = f.read().strip()
                if raw:
                    val = int(raw)
                    if val > 0:
                        return val
            except (OSError, ValueError):
                pass
        time.sleep(poll)
    raise AssertionError(f"timed out waiting for integer in {path}")


def _proc_stat_entry(pid):
    try:
        with open(f"/proc/{pid}/stat") as f:
            parts = f.read().rsplit(")", 1)[1].split()
        return {"ppid": int(parts[1]), "state": parts[0]}
    except (OSError, IndexError, ValueError):
        return None


def _proc_nspids(pid):
    try:
        with open(f"/proc/{pid}/status") as f:
            for line in f:
                if line.startswith("NSpid:"):
                    return tuple(int(tok) for tok in line.split()[1:]
                                 if tok.isdigit())
    except OSError:
        pass
    return ()


def _proc_pid_ns(pid):
    try:
        return os.readlink(f"/proc/{pid}/ns/pid")
    except OSError:
        return None


def _has_ancestor(pid, ancestor_pid, stat_cache):
    cur = pid
    seen = set()
    while isinstance(cur, int) and cur > 1 and cur not in seen:
        if cur == ancestor_pid:
            return True
        seen.add(cur)
        st = stat_cache.get(cur)
        if st is None:
            st = _proc_stat_entry(cur)
            if st is None:
                return False
            stat_cache[cur] = st
        cur = st["ppid"]
    return cur == ancestor_pid


def _resolve_scope_ns_pids(row, expected_ns_pids, *, expect_child_ns,
                           timeout=5.0):
    """Map namespace (or host) PIDs to host PIDs inside the attempt's verified
    cgroup scope and supervisor lineage using kernel cgroup.procs, NSpid,
    and /proc/<pid>/ns/pid observations."""
    supervisor_pid = row["pid"]
    supervisor_ident = tuple(row["proc_identity"])
    cg_fs = row.get("cgroup_path")
    expected_inode = row.get("cgroup_inode")
    assert cg_fs, f"handle missing cgroup_path: {row}"
    self_nspids = _proc_nspids(os.getpid())
    self_pid_ns = _proc_pid_ns(os.getpid())
    assert self_nspids and self_pid_ns
    expected = list(expected_ns_pids)

    deadline = time.monotonic() + timeout
    last_diag = None
    while True:
        assert _owned_pid(supervisor_pid, supervisor_ident) == "ours", (
            f"supervisor {supervisor_pid} not alive while resolving {expected}")
        cg = runners._read_cgroup_dir_state(
            cg_fs, expected_inode=expected_inode)
        assert cg.get("exists") is True and not cg.get("error") and not cg.get(
            "inode_mismatch"), f"untrusted cgroup state for {cg_fs}: {cg}"
        stat_cache = {}
        live_info = {}
        for hpid in cg["pids"]:
            st = _proc_stat_entry(hpid)
            if st is None or st["state"] == "Z":
                continue
            stat_cache[hpid] = st
            nsp = _proc_nspids(hpid)
            pns = _proc_pid_ns(hpid)
            if not nsp or nsp[0] != hpid or pns is None:
                continue
            if _has_ancestor(hpid, supervisor_pid, stat_cache):
                live_info[hpid] = {
                    "ppid": st["ppid"], "nspids": nsp, "pid_ns": pns}
        last_diag = {"cg_pids": cg["pids"], "live_info": live_info}

        if expect_child_ns:
            expected_depth = len(self_nspids) + 1
            ns_inits = [
                p for p, inf in live_info.items()
                if inf["pid_ns"] != self_pid_ns
                and len(inf["nspids"]) == expected_depth
                and inf["nspids"][-1] == 1
            ]
            assert len(ns_inits) <= 1, (
                f"ambiguous child PID namespace inits in {cg_fs}: {ns_inits}")
            if len(ns_inits) == 1:
                ns_init_pid = ns_inits[0]
                worker_pid_ns = live_info[ns_init_pid]["pid_ns"]
                mapping = {}
                ok = True
                for ns_pid in expected:
                    matches = [
                        p for p, inf in live_info.items()
                        if inf["pid_ns"] == worker_pid_ns
                        and len(inf["nspids"]) == expected_depth
                        and inf["nspids"][-1] == ns_pid
                    ]
                    assert len(matches) <= 1, (
                        f"duplicate ns_pid {ns_pid} in {worker_pid_ns}: "
                        f"{matches}")
                    if not matches:
                        ok = False
                        break
                    mapping[ns_pid] = matches[0]
                if ok:
                    scope_pids = {}
                    for hpid in live_info:
                        ident = _proc_identity(hpid)
                        if ident is not None:
                            scope_pids[hpid] = ident
                    ns_init_ident = scope_pids.get(ns_init_pid)
                    if ns_init_ident is not None and all(
                            mapping[ns_pid] in scope_pids
                            for ns_pid in expected):
                        return {
                            "ns_init_pid": ns_init_pid,
                            "ns_init_ident": ns_init_ident,
                            "worker_pid_ns": worker_pid_ns,
                            "mapping": mapping,
                            "scope_pids": scope_pids,
                        }
        else:
            expected_depth = len(self_nspids)
            mapping = {}
            ok = True
            for ns_pid in expected:
                matches = [
                    p for p, inf in live_info.items()
                    if inf["pid_ns"] == self_pid_ns
                    and len(inf["nspids"]) == expected_depth
                    and inf["nspids"][-1] == ns_pid
                ]
                assert len(matches) <= 1, (
                    f"duplicate host pid {ns_pid} in {cg_fs}: {matches}")
                if not matches:
                    ok = False
                    break
                mapping[ns_pid] = matches[0]
            if ok:
                scope_pids = {}
                for hpid in live_info:
                    ident = _proc_identity(hpid)
                    if ident is not None:
                        scope_pids[hpid] = ident
                if all(mapping[ns_pid] in scope_pids for ns_pid in expected):
                    return {
                        "ns_init_pid": None,
                        "ns_init_ident": None,
                        "worker_pid_ns": self_pid_ns,
                        "mapping": mapping,
                        "scope_pids": scope_pids,
                    }

        if time.monotonic() >= deadline:
            raise AssertionError(
                f"failed to resolve ns pids {expected} "
                f"(expect_child_ns={expect_child_ns}) in {cg_fs}: {last_diag}")
        time.sleep(0.02)


def _start_sleeping_tree(env, tmp_path, account_id, *, wait=True,
                         ignore_term=False):
    _, head = _canonical(env)
    tools = tmp_path / f"tools-{account_id}"
    tools.mkdir()
    launcher = tools / "launcher.sh"
    _write_tree_launcher(launcher, wait=wait, ignore_term=ignore_term)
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
    row = runner._load()["handles"][handle]
    try:
        child_file = os.path.join(workdir, "child.pid")
        child_ns_pid = _read_int_file(child_file)
        supervisor_pid = runner.inspect(handle)["pid"]
        stored_supervisor_ident = tuple(row["proc_identity"])
        assert stored_supervisor_ident
        sandbox_off = os.environ.get("SCOPEPILOT_WORKER_SANDBOX") == "off"
        if not wait and sandbox_off:
            child_pid = child_ns_pid
            child_ident = _proc_identity(child_pid)
        else:
            supervisor_ident = _proc_identity(supervisor_pid)
            assert supervisor_ident == stored_supervisor_ident
            resolved = _resolve_scope_ns_pids(
                row, [child_ns_pid], expect_child_ns=not sandbox_off)
            child_pid = resolved["mapping"][child_ns_pid]
            child_ident = resolved["scope_pids"][child_pid]
        assert child_ident is not None
    except Exception:
        _cleanup_scope(row.get("scope_unit"), row.get("cgroup_path"))
        runner._reap_handle_proc(handle)
        raise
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


def _cleanup_scope(unit, cg_fs=None):
    if cg_fs and os.path.isdir(cg_fs):
        try:
            with open(os.path.join(cg_fs, "cgroup.kill"), "w") as f:
                f.write("1\n")
        except OSError:
            pass
    if unit:
        try:
            subprocess.run(
                ["systemctl", "--user", "kill", "--signal=SIGKILL", unit],
                capture_output=True, timeout=5)
        except Exception:
            pass


def _strip_scope_to_legacy(runner, handle):
    state = runner._load()
    row = state["handles"][handle]
    unit = row.pop("scope_unit", None)
    cg_fs = row.pop("cgroup_path", None)
    row.pop("cgroup_inode", None)
    row.pop("scope_invocation_id", None)
    row.pop("scope_exit_proof", None)
    runner._save(state)
    return unit, cg_fs


def _cleanup_tree(runner, handle, pids_idents, *, unit=None, cg_fs=None):
    try:
        runner.cancel(handle)
    except Exception:
        pass
    _cleanup_scope(unit, cg_fs)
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
    assert row["scope_unit"] == f"sp-att-{attempt_id}.scope"
    assert row["scope_exit_proof"] in runners._SCOPE_PROOFS
    assert row["tree_exit_proof"] == row["scope_exit_proof"]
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
        env, tmp_path, monkeypatch, capsys):
    """AC-S2 real-bwrap integration: a sandboxed launcher runs
    `sleep 300 & ... child.pid; wait` inside `--unshare-pid`; the namespace
    child PID maps via cgroup.procs + NSpid to a distinct host PID, and CLI
    `attempt stop` returns only after the detached supervisor, bwrap init,
    launcher, and background child are dead and the scope is empty/gone."""
    monkeypatch.delenv("SCOPEPILOT_WORKER_SANDBOX", raising=False)
    (runner, attempt_id, handle, supervisor_pid, child_pid,
     supervisor_ident, child_ident) = _start_sleeping_tree(
        env, tmp_path, "acct-s2-bwrap")
    row_init = runner._load()["handles"][handle]
    unit = row_init.get("scope_unit")
    cg_fs = row_init.get("cgroup_path")
    child_ns_pid = _read_int_file(
        os.path.join(env.data_dir, "workdirs", attempt_id, "child.pid"))
    resolved = _resolve_scope_ns_pids(
        row_init, [child_ns_pid], expect_child_ns=True)
    assert resolved["mapping"][child_ns_pid] == child_pid
    assert child_pid != child_ns_pid
    scope_pids = resolved["scope_pids"]

    try:
        rc = cli_main(["--data-dir", env.data_dir, "attempt", "stop",
                       "--id", attempt_id])
        assert rc == 0
        capsys.readouterr()

        _assert_stop_released_tree(
            env, runner, attempt_id, handle, supervisor_pid, child_pid,
            supervisor_ident, child_ident)
        row_after = runner._load()["handles"][handle]
        obs, _ = runners._observe_scope_state(row_after)
        assert obs in ("empty", "gone")
        for spid, sident in scope_pids.items():
            assert row_after["tree_members"][str(spid)]["identity"] == list(
                sident)
            _assert_original_dead(spid, sident)
    finally:
        _cleanup_tree(
            runner, handle, list(scope_pids.items()), unit=unit, cg_fs=cg_fs)


@pytest.mark.integration
@requires_bwrap
def test_ac_s2_integration_real_bwrap_orphaned_grandchild_cannot_escape(
        tmp_path, monkeypatch):
    """AC-S2 tree proof: inside real bwrap --unshare-pid, a worker that
    daemonizes through a short-lived intermediate is reparented to the PID
    namespace init under the subreaper supervisor inside the attempt scope,
    so it never escapes to host PID 1 and the cancellation snapshot +
    cgroup.kill terminate it completely."""
    monkeypatch.delenv("SCOPEPILOT_WORKER_SANDBOX", raising=False)
    workdir = tmp_path / "wd-daemon"
    workdir.mkdir()
    tool_dir = tmp_path / "tools-daemon"
    tool_dir.mkdir()
    launcher = tool_dir / "launcher.sh"
    launcher.write_text(
        "#!/bin/sh\n"
        "/bin/sh -c 'sleep 300 & printf \"%s\\n\" \"$!\" > daemon.pid.tmp"
        " && mv daemon.pid.tmp daemon.pid; exit 0'\n"
        "sleep 300\n")
    launcher.chmod(stat.S_IRWXU)
    runner = LocalRunner(str(tmp_path / "local.json"))
    handle = runner.start(isolated_local_packet(tmp_path, {
        "attempt_id": "att-s2-daemon", "task_id": "t1",
        "task_revision": 1, "cwd": str(workdir),
        "launcher": str(launcher)}))
    row_init = runner._load()["handles"][handle]
    unit = row_init.get("scope_unit")
    cg_fs = row_init.get("cgroup_path")
    supervisor_pid = runner.inspect(handle)["pid"]
    supervisor_ident = tuple(row_init["proc_identity"])
    daemon_file = workdir / "daemon.pid"

    def ppid(pid):
        st = _proc_stat_entry(pid)
        return None if st is None else st["ppid"]

    tracked = [(supervisor_pid, supervisor_ident)]
    cancel_error = None
    daemon_pid = daemon_ident = ns_init_pid = ns_init_ident = None
    try:
        daemon_ns_pid = _read_int_file(str(daemon_file))
        resolved = _resolve_scope_ns_pids(
            row_init, [daemon_ns_pid], expect_child_ns=True)
        daemon_pid = resolved["mapping"][daemon_ns_pid]
        ns_init_pid = resolved["ns_init_pid"]
        ns_init_ident = resolved["ns_init_ident"]
        daemon_ident = resolved["scope_pids"][daemon_pid]
        tracked = list(resolved["scope_pids"].items())
        assert daemon_pid != daemon_ns_pid
        assert ns_init_pid is not None and ns_init_pid > 1

        deadline = time.monotonic() + 2
        while ppid(daemon_pid) != ns_init_pid and time.monotonic() < deadline:
            time.sleep(0.02)
        assert ppid(daemon_pid) == ns_init_pid
        assert _has_ancestor(daemon_pid, supervisor_pid, {})
        cg_now = runners._read_cgroup_dir_state(
            cg_fs, expected_inode=row_init.get("cgroup_inode"))
        assert daemon_pid in cg_now["pids"]
        assert ns_init_pid in cg_now["pids"]

        try:
            runner.cancel(handle)
        except Exception as e:          # cleanup below still must run
            cancel_error = e
    finally:
        _cleanup_scope(unit, cg_fs)
        for pid, ident in tracked:
            _kill_verified_pid(pid, ident)

    assert cancel_error is None
    row_after = runner._load()["handles"][handle]
    assert row_after["scope_exit_proof"] in runners._SCOPE_PROOFS
    assert row_after["tree_exit_proof"] == row_after["scope_exit_proof"]
    assert row_after["tree_members"][str(daemon_pid)]["identity"] == list(
        daemon_ident)
    assert row_after["tree_members"][str(supervisor_pid)]["identity"] == list(
        supervisor_ident)
    obs, _ = runners._observe_scope_state(row_after)
    assert obs in ("empty", "gone")
    assert runner.inspect(handle)["status"] == "exited"
    _assert_original_dead(daemon_pid, daemon_ident)
    _assert_original_dead(ns_init_pid, ns_init_ident)
    _assert_original_dead(supervisor_pid, supervisor_ident)
    for pid, ident in tracked:
        _assert_original_dead(pid, ident)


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
    row_init = runner._load()["handles"][handle]
    unit = row_init.get("scope_unit")
    cg_fs = row_init.get("cgroup_path")

    try:
        rc = cli_main(["--data-dir", env.data_dir, "attempt", "stop",
                       "--id", attempt_id])
        assert rc == 0
        capsys.readouterr()

        _assert_stop_released_tree(
            env, runner, attempt_id, handle, supervisor_pid, child_pid,
            supervisor_ident, child_ident)
    finally:
        _cleanup_tree(
            runner, handle,
            ((child_pid, child_ident), (supervisor_pid, supervisor_ident)),
            unit=unit, cg_fs=cg_fs)


@pytest.mark.integration
@pytest.mark.parametrize("mode", ["empty", "raise"])
def test_ac_s2_integration_bad_proc_evidence_stop_quarantines_slots(
        env, tmp_path, monkeypatch, capsys, mode):
    """AC-S2 / AC-C3 legacy unreadable/ambiguous integration: on a
    pre-cgroup handle without scope identity, an empty or failing /proc scan
    is not death proof. CLI stop quarantines and keeps both slots; after
    evidence is restored the still-live test tree is cleaned up."""
    monkeypatch.setenv("SCOPEPILOT_WORKER_SANDBOX", "off")
    (runner, attempt_id, handle, supervisor_pid, child_pid,
     supervisor_ident, child_ident) = _start_sleeping_tree(
        env, tmp_path, f"acct-s2-badproc-{mode}")
    unit, cg_fs = _strip_scope_to_legacy(runner, handle)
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
        assert _owned_pid(child_pid, child_ident) == "ours"
        assert _owned_pid(supervisor_pid, supervisor_ident) == "ours"
    finally:
        monkeypatch.setattr(
            runners, "_read_proc_table", original_read_proc_table)
        _cleanup_tree(runner, handle, (
            (child_pid, child_ident), (supervisor_pid, supervisor_ident)),
            unit=unit, cg_fs=cg_fs)


@pytest.mark.integration
@pytest.mark.parametrize(
    "mode",
    ["false-empty-populated", "unreadable-cgroup", "missing-dir-systemd-error"],
)
def test_ac_s2_integration_bad_cgroup_evidence_stop_quarantines_slots(
        env, tmp_path, monkeypatch, capsys, mode):
    """AC-S2 / D-228 scoped unreadable/false-empty integration: when
    authoritative cgroup/systemd evidence is unreadable or falsely looks
    empty (populated=1 or missing dir + systemd error) while the worker
    remains alive, CLI stop quarantines and keeps both slots."""
    monkeypatch.setenv("SCOPEPILOT_WORKER_SANDBOX", "off")
    (runner, attempt_id, handle, supervisor_pid, child_pid,
     supervisor_ident, child_ident) = _start_sleeping_tree(
        env, tmp_path, f"acct-s2-badcg-{mode}", ignore_term=True)
    row_init = runner._load()["handles"][handle]
    unit = row_init["scope_unit"]
    cg_fs = row_init["cgroup_path"]

    orig_read_cg = runners._read_cgroup_dir_state
    orig_show = runners._systemd_show_unit
    orig_kill_cg = runners._write_cgroup_kill
    orig_kill_sys = runners._systemd_kill_unit
    orig_timeout = LocalRunner.scope_kill_timeout
    orig_poll = LocalRunner.tree_poll

    monkeypatch.setattr(LocalRunner, "scope_kill_timeout", 0.08)
    monkeypatch.setattr(LocalRunner, "tree_poll", 0.01)
    monkeypatch.setattr(
        runners, "_write_cgroup_kill",
        lambda *a, **k: (_ for _ in ()).throw(PermissionError("denied")),
    )
    monkeypatch.setattr(
        runners, "_systemd_kill_unit",
        lambda *a, **k: (False, "denied"),
    )
    if mode == "false-empty-populated":
        monkeypatch.setattr(
            runners, "_read_cgroup_dir_state",
            lambda *a, **k: {"exists": True, "pids": [], "populated": True},
        )
    elif mode == "unreadable-cgroup":
        monkeypatch.setattr(
            runners, "_read_cgroup_dir_state",
            lambda *a, **k: {"exists": None,
                             "error": "injected unreadable cgroup"},
        )
    else:
        monkeypatch.setattr(
            runners, "_read_cgroup_dir_state",
            lambda *a, **k: {"exists": False},
        )
        monkeypatch.setattr(
            runners, "_systemd_show_unit",
            lambda *a, **k: {"ok": False, "error": "injected systemd error"},
        )

    try:
        rc = cli_main(["--data-dir", env.data_dir, "attempt", "stop",
                       "--id", attempt_id])
        assert rc == 0
        capsys.readouterr()
        _assert_slots_held_and_quarantined(env, attempt_id)
        row = runner._load()["handles"][handle]
        assert row["status"] == "unknown"
        assert row["termination_unknown"] is True
        expected_inspect = (
            "running" if mode == "false-empty-populated" else "unknown"
        )
        assert runner.inspect(handle)["status"] == expected_inspect
        assert _owned_pid(child_pid, child_ident) == "ours"
        assert _owned_pid(supervisor_pid, supervisor_ident) == "ours"
    finally:
        monkeypatch.setattr(runners, "_read_cgroup_dir_state", orig_read_cg)
        monkeypatch.setattr(runners, "_systemd_show_unit", orig_show)
        monkeypatch.setattr(runners, "_write_cgroup_kill", orig_kill_cg)
        monkeypatch.setattr(runners, "_systemd_kill_unit", orig_kill_sys)
        monkeypatch.setattr(LocalRunner, "scope_kill_timeout", orig_timeout)
        monkeypatch.setattr(LocalRunner, "tree_poll", orig_poll)
        _cleanup_tree(runner, handle, (
            (child_pid, child_ident), (supervisor_pid, supervisor_ident)),
            unit=unit, cg_fs=cg_fs)


@pytest.mark.integration
def test_ac_s2_integration_proc_scan_failure_is_diagnostic_only_for_scoped_stop(
        env, tmp_path, monkeypatch, capsys):
    """D-228 / AC-C2: /proc scans are diagnostics only on scoped attempts.
    A failing /proc table neither blocks cgroup.kill nor prevents slot release
    once the scope is proven empty/gone."""
    monkeypatch.setenv("SCOPEPILOT_WORKER_SANDBOX", "off")
    (runner, attempt_id, handle, supervisor_pid, child_pid,
     supervisor_ident, child_ident) = _start_sleeping_tree(
        env, tmp_path, "acct-s2-procdiag")
    monkeypatch.setattr(
        runners, "_read_proc_table",
        lambda: (_ for _ in ()).throw(RuntimeError("injected /proc failure")),
    )

    rc = cli_main(["--data-dir", env.data_dir, "attempt", "stop",
                   "--id", attempt_id])
    assert rc == 0
    capsys.readouterr()

    row = runner._load()["handles"][handle]
    assert row["scope_exit_proof"] in runners._SCOPE_PROOFS
    assert row["tree_exit_proof"] == row["scope_exit_proof"]
    assert runner.inspect(handle)["status"] in ("cancelled", "exited")
    _assert_original_dead(supervisor_pid, supervisor_ident)
    _assert_original_dead(child_pid, child_ident)
    assert attempt_row(env, attempt_id)["state"] == "stopped"
    assert free_account_slots(env, "acct-s2-procdiag") == 1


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
    """AC-S2 / AC-C3 legacy regression: on a pre-cgroup handle without scope
    containment, if the supervisor already exited while a descendant remains,
    the dead root can no longer anchor whole-tree lineage. Missing proof
    quarantines and holds slots instead of releasing capacity under the survivor."""
    monkeypatch.setenv("SCOPEPILOT_WORKER_SANDBOX", "off")
    (runner, attempt_id, handle, supervisor_pid, child_pid,
     supervisor_ident, child_ident) = _start_sleeping_tree(
        env, tmp_path, "acct-s2-exited")
    unit, cg_fs = _strip_scope_to_legacy(runner, handle)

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
        assert _owned_pid(child_pid, child_ident) == "ours"
    finally:
        _cleanup_tree(runner, handle, ((child_pid, child_ident),),
                      unit=unit, cg_fs=cg_fs)


@pytest.mark.integration
def test_ac_s2_integration_scoped_supervisor_exit_with_descendant_killed_by_scope(
        env, tmp_path, monkeypatch, capsys):
    """D-228 / AC-C2: with transient cgroup user scope containment, even if
    the supervisor dies (SIGKILL) while a descendant remains alive, the scope
    keeps tracking the descendant (inspect=='running') and attempt stop kills
    the survivor via cgroup.kill before releasing slots."""
    monkeypatch.setenv("SCOPEPILOT_WORKER_SANDBOX", "off")
    (runner, attempt_id, handle, supervisor_pid, child_pid,
     supervisor_ident, child_ident) = _start_sleeping_tree(
        env, tmp_path, "acct-s2-scoped-exited")
    row_init = runner._load()["handles"][handle]
    unit = row_init["scope_unit"]
    cg_fs = row_init["cgroup_path"]

    _kill_verified_pid(supervisor_pid, supervisor_ident)
    deadline = time.monotonic() + 5
    while (_owned_pid(supervisor_pid, supervisor_ident) == "ours"
           and time.monotonic() < deadline):
        time.sleep(0.03)
    assert _owned_pid(supervisor_pid, supervisor_ident) != "ours"
    assert _owned_pid(child_pid, child_ident) == "ours"
    assert runner.inspect(handle)["status"] == "running"

    try:
        rc = cli_main(["--data-dir", env.data_dir, "attempt", "stop",
                       "--id", attempt_id])
        assert rc == 0
        capsys.readouterr()
        row = runner._load()["handles"][handle]
        assert row["scope_exit_proof"] in runners._SCOPE_PROOFS
        assert row["tree_exit_proof"] == row["scope_exit_proof"]
        assert runner.inspect(handle)["status"] in ("cancelled", "exited")
        _assert_original_dead(child_pid, child_ident)
        assert attempt_row(env, attempt_id)["state"] == "stopped"
        assert free_account_slots(env, "acct-s2-scoped-exited") == 1
    finally:
        _cleanup_tree(runner, handle, ((child_pid, child_ident),),
                      unit=unit, cg_fs=cg_fs)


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
