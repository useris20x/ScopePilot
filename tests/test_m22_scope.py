"""M22-SCOPE (D-228): transient cgroup v2 user scope containment for LocalRunner.

Covers:
- AC-C1: durable scope_unit + cgroup_path recorded before payload exec; crash
  recovery between record and exec (no orphan scope, consistent slots, no
  re-creation after proof).
- AC-C2 (closes M19-F1): cgroup.kill + systemctl --user kill fallback;
  authoritative proof ONLY cgroup.procs empty or unit definitively gone;
  real user scope + real double-fork reparenting script during cancellation
  with slot release ordering; /proc scans diagnostics only; fail-closed on
  ambiguity or identity reuse.
- AC-C3 (closes M19-F5): restart recovery never treats legacy scan-based
  proof as authoritative; scoped rows ignore scan/exit-proof artifacts.
- AC-S1 (M16-F3, M16-A1, M17-T2-A2): bwrap runtime socket masking (/run/user)
  and stripped D-Bus env prevent cgroup scope escape; attempt stop terminates
  the full scope before releasing slots.
"""

import hashlib
import json
import os
import shlex
import shutil
import signal
import sqlite3
import stat
import subprocess
import sys
import threading
import time

import pytest

from helpers import isolated_local_packet

from scopepilot import accounts, gitops, scheduler
from scopepilot.cli import main as cli_main
from scopepilot.db import tx
import scopepilot.runners as runners
from scopepilot.runners import (
    LocalRunner,
    _AmbiguousScopeError,
    _ScopeNotCreatedError,
    _observe_scope_state,
    _owned_pid,
    _proc_identity,
    _read_proc_cgroup_path,
    _systemd_show_unit,
    _validate_bound_scope_record,
)

from helpers import (
    attempt_row,
    exact,
    free_account_slots,
    make_account,
    make_task,
    task_row,
)

_WORKER_PYTHON = (
    "/usr/bin/python3"
    if os.path.exists("/usr/bin/python3")
    else sys.executable
)


def _assert_host_supports_scopes_and_bwrap():
    assert shutil.which("systemd-run"), "host must provide systemd-run"
    assert shutil.which("systemctl"), "host must provide systemctl"
    assert shutil.which("bwrap"), "host must provide bwrap"
    assert os.path.exists("/sys/fs/cgroup/cgroup.controllers"), (
        "host must run cgroup v2"
    )


def _wait_for(path, timeout=15.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if os.path.exists(path):
            return
        time.sleep(0.02)
    raise AssertionError(f"timed out waiting for {path}")


def _wait_pid_gone(pid, identity, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if _owned_pid(pid, identity) == "gone":
            return
        time.sleep(0.02)
    raise AssertionError(f"pid {pid} with identity {identity} still alive")


def _cleanup_scope(unit, cg_fs=None, pids=()):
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
                capture_output=True,
                timeout=5,
            )
        except Exception:
            pass
    for pid, ident in pids:
        if pid and ident and _owned_pid(pid, ident) == "ours":
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass


def _canonical(env, project_id="p1", suffix="m22-scope"):
    canon = gitops.init_canonical(
        os.path.join(env.data_dir, "repos"), project_id
    )
    seed = str(env.tmp_path / f"seed-{suffix}")
    gitops.git("clone", canon, seed)
    with open(os.path.join(seed, "README.md"), "w") as f:
        f.write("base\n")
    gitops.git("add", "-A", cwd=seed)
    gitops.git(
        "-c", "user.email=t@t", "-c", "user.name=t",
        "commit", "-m", "seed", cwd=seed,
    )
    head = gitops.git("rev-parse", "HEAD", cwd=seed)
    gitops.git("fetch", seed, "HEAD:refs/heads/staging", cwd=canon)
    return canon, head


def _local_account(env, account_id, launcher, *, ro_paths=(), rw_paths=()):
    accounts.enroll(
        env.conn, account_id=account_id, provider="prov", harness="har",
        alias=account_id, owner="owner", capacity=1,
        sandbox_ro_paths=list(ro_paths), sandbox_rw_paths=list(rw_paths),
        now=env.clock.now(),
    )
    accounts.verify(
        env.conn, account_id, assurance="provider-verified",
        verification_type="canary", now=env.clock.now(),
    )
    accounts.grant(env.conn, account_id, "p1", "worker", "local")
    env.conn.execute(
        "UPDATE accounts SET launcher=? WHERE account_id=?",
        (launcher, account_id),
    )


def _read_cgroup_pids(cg_fs):
    if not cg_fs or not os.path.isdir(cg_fs):
        return []
    try:
        with open(os.path.join(cg_fs, "cgroup.procs")) as f:
            return sorted(int(tok) for tok in f.read().split() if tok.isdigit())
    except OSError:
        return []


def _read_slots_ro(db_path, attempt_id):
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5.0)
    try:
        att = conn.execute(
            "SELECT state FROM attempts WHERE attempt_id=?", (attempt_id,)
        ).fetchone()
        acc = conn.execute(
            "SELECT COUNT(*) FROM account_slots WHERE attempt_id=?",
            (attempt_id,),
        ).fetchone()[0]
        wrk = conn.execute(
            "SELECT COUNT(*) FROM worker_slots WHERE attempt_id=?",
            (attempt_id,),
        ).fetchone()[0]
        return {
            "attempt_state": att[0] if att else None,
            "slots_released": (acc == 0 and wrk == 0),
        }
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# AC-C1: Durable scope/cgroup identity before payload exec + crash recovery
# ---------------------------------------------------------------------------

@pytest.mark.unit
def test_ac_c1_unit_launch_records_scope_and_cgroup_before_exec(
        tmp_path, monkeypatch):
    """AC-C1 unit: durable intent and handle record scope_unit, cgroup_path,
    cgroup_inode, and scope_invocation_id BEFORE _authorize_launch wakes the
    supervisor to exec the payload."""
    _assert_host_supports_scopes_and_bwrap()
    monkeypatch.setenv("SCOPEPILOT_WORKER_SANDBOX", "off")
    workdir = tmp_path / "wd"
    inbox = tmp_path / "inbox.git"
    workdir.mkdir()
    inbox.mkdir()
    started_marker = workdir / "payload-started"
    launcher = workdir / "worker.sh"
    launcher.write_text(
        f"#!/bin/sh\necho ran > {shlex.quote(str(started_marker))}\nsleep 30\n"
    )
    launcher.chmod(stat.S_IRWXU)

    runner = LocalRunner(str(tmp_path / "local.json"))
    attempt_id = f"c1-unit-{os.getpid()}"
    expected_unit = f"sp-att-{attempt_id}.scope"

    recorded_intents = []
    real_intent_write = runner._intents.write

    def spy_intent_write(aid, kind, extra=None):
        real_intent_write(aid, kind, extra=extra)
        if aid == attempt_id and extra:
            recorded_intents.append(dict(extra))

    monkeypatch.setattr(runner._intents, "write", spy_intent_write)

    gate_snapshot = {}
    real_authorize = LocalRunner._authorize_launch

    def spy_authorize(launch_w, cancel_path):
        row = runner._load()["handles"][f"local-{attempt_id}"]
        gate_snapshot["handle_row"] = dict(row)
        gate_snapshot["payload_exists_before_gate"] = started_marker.exists()
        gate_snapshot["intent_count"] = len(recorded_intents)
        gate_snapshot["last_intent"] = (
            dict(recorded_intents[-1]) if recorded_intents else None
        )
        return real_authorize(launch_w, cancel_path)

    monkeypatch.setattr(LocalRunner, "_authorize_launch", staticmethod(spy_authorize))

    handle = runner.start(isolated_local_packet(tmp_path, {
        "attempt_id": attempt_id,
        "task_id": "t1",
        "task_revision": 1,
        "cwd": str(workdir),
        "inbox": str(inbox),
        "launcher": str(launcher),
    }))
    try:
        assert gate_snapshot["payload_exists_before_gate"] is False
        pre = gate_snapshot["handle_row"]
        assert pre["status"] == "starting"
        assert pre["launch_authorized"] is False
        assert pre["scope_unit"] == expected_unit
        assert pre["cgroup_path"].startswith("/sys/fs/cgroup/")
        assert os.path.basename(pre["cgroup_path"]) == expected_unit
        assert isinstance(pre["cgroup_inode"], list) and len(pre["cgroup_inode"]) == 2
        assert pre["scope_invocation_id"]

        # Intent also durably held scope_unit + cgroup_path before handle save.
        assert gate_snapshot["intent_count"] >= 2
        assert gate_snapshot["last_intent"]["scope_unit"] == expected_unit
        assert gate_snapshot["last_intent"]["cgroup_path"] == pre["cgroup_path"]

        _wait_for(str(started_marker))
        post = runner._load()["handles"][handle]
        assert post["status"] == "running"
        assert post["launch_authorized"] is True
        assert _read_proc_cgroup_path(post["pid"]).endswith("/" + expected_unit)
    finally:
        try:
            runner.cancel(handle)
        finally:
            _cleanup_scope(expected_unit)


@pytest.mark.unit
def test_ac_c1_unit_scope_creation_failures_and_reuse_refusal(
        tmp_path, monkeypatch):
    """AC-C1 unit: scope creation failure distinguishes proven non-creation
    ('never') from ambiguous systemd errors or unit collision ('unknown'), and
    refuses re-creation once a handle/proof or unresolved intent exists."""
    runner = LocalRunner(str(tmp_path / "local.json"))
    runner._save({"handles": {}})

    class DeadProc:
        pid = 99999999
        returncode = 1

        def poll(self):
            return 1

    # 1) Proven non-creation: systemd-run exited and systemctl confirms not-found.
    monkeypatch.setattr(
        runners.subprocess, "Popen", lambda *a, **k: DeadProc()
    )
    monkeypatch.setattr(
        runners, "_systemd_show_unit",
        lambda unit: {
            "ok": True, "LoadState": "not-found",
            "ActiveState": "inactive", "SubState": "dead", "ControlGroup": "",
        },
    )
    with pytest.raises(_ScopeNotCreatedError):
        runner.start(isolated_local_packet(tmp_path, {"attempt_id": "att-notcreated", "launcher": "/bin/true"}))
    assert not runner._intents.exists("att-notcreated")
    assert runner.probe("att-notcreated") == "never"

    # 2) Ambiguous systemd error: systemctl show fails -> intent kept ('unknown').
    monkeypatch.setattr(
        runners, "_systemd_show_unit",
        lambda unit: {"ok": False, "error": "Failed to connect to bus"},
    )
    with pytest.raises(_AmbiguousScopeError):
        runner.start(isolated_local_packet(tmp_path, {"attempt_id": "att-dbuserr", "launcher": "/bin/true"}))
    assert runner._intents.exists("att-dbuserr")
    assert runner.probe("att-dbuserr") == "unknown"

    # 3) Scope identity collision: unit already active -> intent kept, not cleared.
    monkeypatch.setattr(
        runners, "_systemd_show_unit",
        lambda unit: {
            "ok": True, "LoadState": "loaded",
            "ActiveState": "active", "SubState": "running",
            "ControlGroup": "/user.slice/sp-att-att-collide.scope",
        },
    )
    with pytest.raises(_AmbiguousScopeError, match="already loaded or active"):
        runner.start(isolated_local_packet(tmp_path, {"attempt_id": "att-collide", "launcher": "/bin/true"}))
    assert runner._intents.exists("att-collide")
    assert runner.probe("att-collide") == "unknown"

    # 4) No re-creation after proof: an existing cancelled handle refuses start().
    state = runner._load()
    state["handles"]["local-att-proven"] = {
        "attempt_id": "att-proven",
        "scope_unit": "sp-att-att-proven.scope",
        "cgroup_path": "/sys/fs/cgroup/user.slice/sp-att-att-proven.scope",
        "scope_exit_proof": "systemd-unit-gone-v1",
        "status": "cancelled",
    }
    runner._save(state)
    with pytest.raises(RuntimeError, match="scope reuse refused"):
        runner.start(isolated_local_packet(tmp_path, {"attempt_id": "att-proven", "launcher": "/bin/true"}))


@pytest.mark.integration
def test_ac_c1_integration_crash_between_record_and_exec_recovered(
        env, tmp_path, monkeypatch):
    """AC-C1 integration: crash between durable scope/cgroup record and payload
    exec recovers cleanly on restart (no orphan scope, consistent slots,
    no payload execution, and no re-creation after proof)."""
    _assert_host_supports_scopes_and_bwrap()
    monkeypatch.setenv("SCOPEPILOT_WORKER_SANDBOX", "off")
    _, head = _canonical(env, suffix="c1-integ")
    tools = tmp_path / "tools-c1"
    tools.mkdir()
    marker = tmp_path / "payload-must-not-run"
    launcher = tools / "worker.sh"
    launcher.write_text(
        f"#!/bin/sh\necho ran > {shlex.quote(str(marker))}\nsleep 30\n"
    )
    launcher.chmod(stat.S_IRWXU)
    _local_account(env, "acct-c1", str(launcher), ro_paths=[str(tools)])
    make_task(env, "t-c1-a", selector=exact("acct-c1"), backend="local", base_sha=head)
    make_task(env, "t-c1-b", selector=exact("acct-c1"), backend="local", base_sha=head)

    runner = LocalRunner(os.path.join(env.data_dir, "local-runner.json"))

    # --- Case A: crash AFTER durable handle ('starting') BEFORE _authorize_launch ---
    def crash_before_exec(launch_w, cancel_path):
        raise RuntimeError("simulated coordinator crash before payload exec")

    monkeypatch.setattr(
        LocalRunner, "_authorize_launch", staticmethod(crash_before_exec)
    )
    with tx(env.conn):
        att_a, reason = scheduler.reserve(
            env.conn, task_row(env, "t-c1-a"), now=env.clock.now(),
            runner_name="local",
        )
    assert reason is None
    aid_a = att_a["attempt_id"]
    unit_a = f"sp-att-{aid_a}.scope"

    try:
        # Simulate abrupt crash during launch(): handle persisted in 'starting',
        # launch_authorized=False, attempt remains 'reserved'.
        with pytest.raises(RuntimeError, match="simulated coordinator crash"):
            runner.start(isolated_local_packet(tmp_path, {
                "attempt_id": aid_a, "task_id": "t-c1-a", "task_revision": 1,
                "cwd": str(tmp_path),
                "launcher": str(launcher),
            }))
        row_a = runner._load()["handles"][f"local-{aid_a}"]
        assert row_a["status"] == "starting"
        assert row_a["launch_authorized"] is False
        assert row_a["scope_unit"] == unit_a
        assert row_a["cgroup_path"].startswith("/sys/fs/cgroup/")

        # Fence bump simulates supersession/stop before restart reconcile.
        with tx(env.conn):
            env.conn.execute(
                "UPDATE attempts SET state='quarantined' WHERE attempt_id=?",
                (aid_a,),
            )

        restarted = LocalRunner(os.path.join(env.data_dir, "local-runner.json"))
        report = scheduler.reconcile(
            env.conn, {"local": restarted}, now=env.clock.now(), project_id="p1"
        )
        assert aid_a in report["released"]
        assert not marker.exists()
        assert attempt_row(env, aid_a)["state"] == "stopped"
        assert free_account_slots(env, "acct-c1") == 1
        assert _systemd_show_unit(unit_a)["LoadState"] == "not-found"
        assert not os.path.exists(row_a["cgroup_path"])
        # No re-creation after proof.
        with pytest.raises(RuntimeError, match="scope reuse refused"):
            restarted.start(isolated_local_packet(tmp_path, {"attempt_id": aid_a, "launcher": str(launcher)}))
    finally:
        _cleanup_scope(unit_a)

    # --- Case B: crash AFTER durable IntentStore (scope+cgroup) BEFORE handles.json ---
    monkeypatch.undo()
    monkeypatch.setenv("SCOPEPILOT_WORKER_SANDBOX", "off")
    with tx(env.conn):
        att_b, reason = scheduler.reserve(
            env.conn, task_row(env, "t-c1-b"), now=env.clock.now(),
            runner_name="local",
        )
    assert reason is None
    aid_b = att_b["attempt_id"]
    unit_b = f"sp-att-{aid_b}.scope"

    runner_b = LocalRunner(os.path.join(env.data_dir, "local-runner.json"))
    real_save = runner_b._save

    def crash_on_handle_save(state):
        if f"local-{aid_b}" in state.get("handles", {}):
            raise RuntimeError("simulated crash before handles.json commit")
        return real_save(state)

    monkeypatch.setattr(runner_b, "_save", crash_on_handle_save)
    try:
        with pytest.raises(RuntimeError, match="handles.json commit"):
            runner_b.start(isolated_local_packet(tmp_path, {
                "attempt_id": aid_b, "task_id": "t-c1-b", "task_revision": 1,
                "cwd": str(tmp_path), "launcher": str(launcher),
            }))
        intent_rec = runner_b._intents.read(aid_b)
        assert intent_rec is not None
        assert intent_rec["scope_unit"] == unit_b
        assert intent_rec["cgroup_path"].startswith("/sys/fs/cgroup/")

        restarted_b = LocalRunner(os.path.join(env.data_dir, "local-runner.json"))
        # Restart reconcile must fail closed ('unknown' -> quarantine, slots held).
        rep_b = scheduler.reconcile(
            env.conn, {"local": restarted_b}, now=env.clock.now(), project_id="p1"
        )
        assert aid_b in rep_b["quarantined"]
        assert aid_b not in rep_b["released"]
        assert free_account_slots(env, "acct-c1") == 0
        assert not marker.exists()

        # Orphan scope recovery via cancel('local-<aid>') cleans up intent + scope.
        restarted_b.cancel(f"local-{aid_b}")
        assert not restarted_b._intents.exists(aid_b)
        assert restarted_b.inspect(f"local-{aid_b}")["status"] == "exited"
        assert _systemd_show_unit(unit_b)["LoadState"] == "not-found"

        # Now that probe() sees the cancelled handle and attempt is quarantined/stale,
        # reconcile releases slots consistently.
        rep_b2 = scheduler.reconcile(
            env.conn, {"local": restarted_b}, now=env.clock.now(), project_id="p1"
        )
        assert aid_b in rep_b2["released"]
        assert free_account_slots(env, "acct-c1") == 1
    finally:
        _cleanup_scope(unit_b)


# ---------------------------------------------------------------------------
# AC-C2: cgroup.kill + fallback, authoritative proof, double-fork, ordering
# ---------------------------------------------------------------------------

@pytest.mark.unit
def test_ac_c2_unit_cancel_uses_cgroup_kill_and_systemctl_fallback(
        tmp_path, monkeypatch):
    """AC-C2 unit: cancel writes 1 to <cgroup>/cgroup.kill; falls back to
    systemctl --user kill --signal=SIGKILL when cgroup.kill write fails;
    and treats /proc scans as diagnostics only."""
    cg_root = tmp_path / "cgroup"
    cg_dir = cg_root / "user.slice" / "sp-att-c2u.scope"
    cg_dir.mkdir(parents=True)
    (cg_dir / "cgroup.procs").write_text("4242\n")
    (cg_dir / "cgroup.events").write_text("populated 1\nfrozen 0\n")
    st = os.stat(cg_dir)
    monkeypatch.setattr(runners, "_CGROUP_ROOT", str(cg_root))

    runner = LocalRunner(str(tmp_path / "local.json"))
    runner.tree_poll = 0.005
    runner.scope_kill_timeout = 0.5
    handle = "local-c2u"
    base_row = {
        "attempt_id": "c2u",
        "pid": 4242,
        "proc_identity": ["boot", "start"],
        "scope_unit": "sp-att-c2u.scope",
        "cgroup_path": str(cg_dir),
        "cgroup_inode": [st.st_dev, st.st_ino],
        "scope_invocation_id": "inv-1",
        "status": "running",
    }
    runner._save({"handles": {handle: dict(base_row)}})

    # Even if /proc table fails completely, cancel must proceed using cgroup only.
    monkeypatch.setattr(
        runners, "_snapshot_process_tree",
        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("proc failed")),
    )
    monkeypatch.setattr(
        runners, "_systemd_show_unit",
        lambda unit: {
            "ok": True, "Id": unit, "LoadState": "loaded",
            "ActiveState": "active", "SubState": "running",
            "ControlGroup": "/user.slice/sp-att-c2u.scope",
            "InvocationID": "inv-1",
        },
    )

    real_write_kill = runners._write_cgroup_kill
    kill_writes = []

    def spy_write_kill(cg_fs, *, expected_inode=None):
        real_write_kill(cg_fs, expected_inode=expected_inode)
        kill_writes.append((cg_fs, (cg_dir / "cgroup.kill").read_text()))
        (cg_dir / "cgroup.procs").write_text("")
        (cg_dir / "cgroup.events").write_text("populated 0\nfrozen 0\n")

    monkeypatch.setattr(runners, "_write_cgroup_kill", spy_write_kill)
    runner.cancel(handle)
    assert kill_writes == [(str(cg_dir), "1\n")]
    saved = runner._load()["handles"][handle]
    assert saved["status"] == "cancelled"
    assert saved["scope_exit_proof"] == "cgroup-procs-empty-v1"
    assert runner.inspect(handle)["status"] == "exited"

    # Fallback: cgroup.kill raises OSError -> systemctl --user kill SIGKILL runs.
    (cg_dir / "cgroup.procs").write_text("5252\n")
    (cg_dir / "cgroup.events").write_text("populated 1\nfrozen 0\n")
    runner._save({"handles": {handle: dict(base_row)}})

    def fail_primary(*a, **k):
        raise PermissionError("cgroup.kill denied")

    fallback_calls = []

    def fake_sys_kill(unit, *, sig="SIGKILL", timeout=5.0):
        fallback_calls.append((unit, sig))
        (cg_dir / "cgroup.procs").write_text("")
        (cg_dir / "cgroup.events").write_text("populated 0\nfrozen 0\n")
        return True, ""

    monkeypatch.setattr(runners, "_write_cgroup_kill", fail_primary)
    monkeypatch.setattr(runners, "_systemd_kill_unit", fake_sys_kill)
    runner.cancel(handle)
    assert fallback_calls == [("sp-att-c2u.scope", "SIGKILL")]
    assert runner._load()["handles"][handle]["status"] == "cancelled"


@pytest.mark.unit
def test_ac_c2_unit_false_empty_and_identity_reuse_fail_closed(
        tmp_path, monkeypatch):
    """AC-C2 unit: false empty/gone proofs (missing cgroup + systemd error,
    sub-cgroup populated=1, unreadable cgroup.procs, inode/InvocationID reuse,
    unbound unit/path) all return ambiguous/unknown and never authorize release."""
    cg_root = tmp_path / "cgroup"
    cg_dir = cg_root / "user.slice" / "sp-att-c2f.scope"
    cg_dir.mkdir(parents=True)
    (cg_dir / "cgroup.procs").write_text("")
    (cg_dir / "cgroup.events").write_text("populated 0\nfrozen 0\n")
    st = os.stat(cg_dir)
    monkeypatch.setattr(runners, "_CGROUP_ROOT", str(cg_root))

    runner = LocalRunner(str(tmp_path / "local.json"))
    runner.scope_kill_timeout = 0.05
    runner.tree_poll = 0.01

    base = {
        "attempt_id": "c2f",
        "pid": 111,
        "proc_identity": ["boot", "s"],
        "scope_unit": "sp-att-c2f.scope",
        "cgroup_path": str(cg_dir),
        "cgroup_inode": [st.st_dev, st.st_ino],
        "scope_invocation_id": "inv-orig",
        "status": "running",
    }

    # 1) Unbound unit/path refused by _validate_bound_scope_record.
    with pytest.raises(ValueError):
        _validate_bound_scope_record(
            {**base, "scope_unit": "sp-att-other.scope"}
        )
    runner._save({"handles": {"local-c2f": {**base, "scope_unit": "sp-att-other.scope"}}})
    assert runner.inspect("local-c2f")["status"] == "unknown"
    with pytest.raises(RuntimeError):
        runner.cancel("local-c2f")

    # 2) Sub-cgroup still populated -> live, NOT false empty!
    (cg_dir / "cgroup.events").write_text("populated 1\nfrozen 0\n")
    monkeypatch.setattr(
        runners, "_systemd_show_unit",
        lambda unit: {
            "ok": True, "Id": unit, "LoadState": "loaded",
            "ActiveState": "active", "SubState": "running",
            "ControlGroup": "/user.slice/sp-att-c2f.scope",
            "InvocationID": "inv-orig",
        },
    )
    obs, _ = _observe_scope_state(base)
    assert obs == "live"

    # 3) Inode mismatch (scope identity reuse on filesystem) -> ambiguous & no kill.
    (cg_dir / "cgroup.events").write_text("populated 0\nfrozen 0\n")
    bad_inode = {**base, "cgroup_inode": [st.st_dev, st.st_ino + 999]}
    obs, info = _observe_scope_state(bad_inode)
    assert obs == "ambiguous" and info.get("identity_mismatch") is True
    kill_attempted = []
    monkeypatch.setattr(
        runners, "_write_cgroup_kill", lambda *a, **k: kill_attempted.append(1)
    )
    runner._save({"handles": {"local-c2f": bad_inode}})
    with pytest.raises(RuntimeError, match="mismatch"):
        runner.cancel("local-c2f")
    assert kill_attempted == []

    # 4) InvocationID mismatch while active -> ambiguous & no kill.
    monkeypatch.setattr(
        runners, "_systemd_show_unit",
        lambda unit: {
            "ok": True, "Id": unit, "LoadState": "loaded",
            "ActiveState": "active", "SubState": "running",
            "ControlGroup": "/user.slice/sp-att-c2f.scope",
            "InvocationID": "inv-REUSED",
        },
    )
    obs, info = _observe_scope_state(base)
    assert obs == "ambiguous" and info.get("identity_mismatch") is True

    # 5) cgroup dir gone + systemd error -> ambiguous, NEVER false gone!
    shutil.rmtree(cg_dir)
    monkeypatch.setattr(
        runners, "_systemd_show_unit",
        lambda unit: {"ok": False, "error": "dbus connection lost"},
    )
    obs, _ = _observe_scope_state(base)
    assert obs == "ambiguous"
    runner._save({"handles": {"local-c2f": base}})
    assert runner.inspect("local-c2f")["status"] == "unknown"

    # 6) cgroup dir gone + unit still active/deactivating -> ambiguous, NOT gone!
    monkeypatch.setattr(
        runners, "_systemd_show_unit",
        lambda unit: {
            "ok": True, "Id": unit, "LoadState": "loaded",
            "ActiveState": "deactivating", "SubState": "stop-sigkill",
            "ControlGroup": "/user.slice/sp-att-c2f.scope",
            "InvocationID": "inv-orig",
        },
    )
    obs, _ = _observe_scope_state(base)
    assert obs == "ambiguous"


def _write_double_fork_worker(tools_dir):
    script = tools_dir / "double_fork.py"
    script.write_text(f"""#!{_WORKER_PYTHON}
import os, signal, time
signal.signal(signal.SIGTERM, signal.SIG_IGN)
with open("ready", "w") as f:
    f.write(str(os.getpid()))
while not os.path.exists("fork-now"):
    time.sleep(0.005)
p1 = os.fork()
if p1 == 0:
    os.setsid()
    p2 = os.fork()
    if p2 == 0:
        os.setsid()
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        with open("/proc/sys/kernel/random/boot_id") as bf:
            boot = bf.read().strip()
        with open("/proc/self/stat") as sf:
            parts = sf.read().rsplit(")", 1)[1].split()
        cg = open("/proc/self/cgroup").read().strip()
        with open("grandchild.meta.tmp", "w") as mf:
            mf.write(f"{{os.getpid()}} {{os.getppid()}} {{os.getsid(0)}} {{boot}} {{parts[19]}} {{cg}}")
        os.replace("grandchild.meta.tmp", "grandchild.meta")
        while True:
            time.sleep(1)
    os._exit(0)
os.waitpid(p1, 0)
while True:
    time.sleep(1)
""")
    script.chmod(stat.S_IRWXU)
    return script


def _hook_double_fork_on_cancel(monkeypatch, workdir, sup_pid):
    real_write_cancel = LocalRunner._write_cancel_request
    triggered = {"done": False}

    def trigger_double_fork_on_cancel(path):
        if not triggered["done"]:
            triggered["done"] = True
            with open(os.path.join(workdir, "fork-now"), "w") as f:
                f.write("go\n")
            _wait_for(os.path.join(workdir, "grandchild.meta"), timeout=5.0)
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                meta_txt = open(os.path.join(workdir, "grandchild.meta")).read().split()
                pid_g = int(meta_txt[0])
                try:
                    with open(f"/proc/{pid_g}/stat") as sf:
                        ppid_now = int(sf.read().rsplit(")", 1)[1].split()[1])
                    if ppid_now in (1, sup_pid) or ppid_now != int(meta_txt[1]):
                        break
                except OSError:
                    break
                time.sleep(0.005)
        return real_write_cancel(path)

    monkeypatch.setattr(
        LocalRunner, "_write_cancel_request",
        staticmethod(trigger_double_fork_on_cancel),
    )


@pytest.mark.integration
@pytest.mark.parametrize("sandboxed", [False, True])
def test_ac_c2_integration_real_scope_double_fork_reparent_during_cancel(
        env, tmp_path, monkeypatch, capsys, sandboxed):
    """AC-C2 (closes M19-F1) integration: real transient systemd user scope +
    real double-forking script (setsid + parent exit so grandchild reparents,
    ignoring SIGTERM) triggered during cancellation. Asserts supervisor/bwrap/
    launcher/grandchild run inside sp-att-<id>.scope, no survivor remains, and
    slots are released ONLY AFTER cgroup.procs is empty / unit is gone."""
    _assert_host_supports_scopes_and_bwrap()
    if sandboxed:
        monkeypatch.delenv("SCOPEPILOT_WORKER_SANDBOX", raising=False)
    else:
        monkeypatch.setenv("SCOPEPILOT_WORKER_SANDBOX", "off")

    _, head = _canonical(env, suffix=f"c2-df-{sandboxed}")
    tools = tmp_path / f"tools-{sandboxed}"
    tools.mkdir()
    script = _write_double_fork_worker(tools)
    account_id = f"acct-c2-df-{sandboxed}"
    _local_account(
        env, account_id, shlex.quote(str(script)), ro_paths=[str(tools)]
    )
    make_task(
        env, f"t-df-{sandboxed}", selector=exact(account_id),
        backend="local", base_sha=head,
    )
    make_task(
        env, f"t-next-{sandboxed}", selector=exact(account_id),
        backend="local", base_sha=head,
    )

    runner = LocalRunner(os.path.join(env.data_dir, "local-runner.json"))
    [attempt_id] = scheduler.dispatch_pass(
        env.conn, "p1", {"local": runner}, now=env.clock.now()
    )["launched"]
    handle = f"local-{attempt_id}"
    workdir = os.path.join(env.data_dir, "workdirs", attempt_id)
    db_path = os.path.join(env.data_dir, "scopepilot.db")
    row = runner._load()["handles"][handle]
    unit = row["scope_unit"]
    cg_fs = row["cgroup_path"]
    sup_pid = row["pid"]
    sup_ident = tuple(row["proc_identity"])

    gc_pid = gc_ident = None
    try:
        _wait_for(os.path.join(workdir, "ready"))
        assert unit == f"sp-att-{attempt_id}.scope"
        assert _read_proc_cgroup_path(sup_pid).endswith("/" + unit)
        assert sup_pid in _read_cgroup_pids(cg_fs)

        # Trigger double-fork deterministically right as cancellation begins
        # (inside _write_cancel_request, BEFORE cgroup.kill writes '1').
        _hook_double_fork_on_cancel(monkeypatch, workdir, sup_pid)

        # Observe slot release boundary + background sampler during attempt stop.
        orig_release = scheduler.release_slots
        release_boundary = []

        def guarded_release(conn, aid):
            if aid == attempt_id:
                cg_pids = _read_cgroup_pids(cg_fs)
                show = _systemd_show_unit(unit)
                release_boundary.append({
                    "cg_pids": cg_pids,
                    "load_state": show.get("LoadState"),
                    "active_state": show.get("ActiveState"),
                })
                assert cg_pids == [], f"cgroup.procs non-empty at release: {cg_pids}"
            return orig_release(conn, aid)

        monkeypatch.setattr(scheduler, "release_slots", guarded_release)

        samples = []
        stop_sampling = threading.Event()

        def sampler():
            while not stop_sampling.is_set():
                cg_pids = _read_cgroup_pids(cg_fs)
                slots = _read_slots_ro(db_path, attempt_id)
                samples.append((cg_pids, slots["slots_released"]))
                stop_sampling.wait(0.01)

        th = threading.Thread(target=sampler, daemon=True)
        th.start()
        try:
            rc = cli_main(
                ["--data-dir", env.data_dir, "attempt", "stop", "--id", attempt_id]
            )
            assert rc == 0
            capsys.readouterr()
        finally:
            stop_sampling.set()
            th.join(timeout=5)

        for cg_pids, released in samples:
            if cg_pids:
                assert not released, (
                    f"slots released while cgroup.procs={cg_pids}"
                )
        assert len(release_boundary) == 1

        meta = open(os.path.join(workdir, "grandchild.meta")).read().split()
        gc_pid = int(meta[0])
        gc_sid = int(meta[2])
        gc_ident = (meta[3], meta[4])
        gc_cg = meta[5]
        assert gc_sid == gc_pid
        assert gc_cg.endswith("/" + unit)

        _wait_pid_gone(gc_pid, gc_ident)
        _wait_pid_gone(sup_pid, sup_ident)
        assert _read_cgroup_pids(cg_fs) == []
        assert _systemd_show_unit(unit)["LoadState"] == "not-found"
        assert attempt_row(env, attempt_id)["state"] == "stopped"
        assert free_account_slots(env, account_id) == 1

        # Freed slot is now safely reusable by the queued task.
        [next_id] = scheduler.dispatch_pass(
            env.conn, "p1", {"local": runner}, now=env.clock.now()
        )["launched"]
        assert cli_main(
            ["--data-dir", env.data_dir, "attempt", "stop", "--id", next_id]
        ) == 0
        capsys.readouterr()
    finally:
        _cleanup_scope(unit, cg_fs, ((gc_pid, gc_ident), (sup_pid, sup_ident)))


@pytest.mark.integration
def test_ac_c2_integration_ambiguous_systemd_error_quarantines_slots(
        env, tmp_path, monkeypatch, capsys):
    """AC-C2 integration: when cgroup.kill and systemctl fallbacks fail or
    systemd is ambiguous during attempt stop, the attempt quarantines and keeps
    both reservation slots held (no premature slot release)."""
    _assert_host_supports_scopes_and_bwrap()
    monkeypatch.setenv("SCOPEPILOT_WORKER_SANDBOX", "off")
    _, head = _canonical(env, suffix="c2-ambig")
    tools = tmp_path / "tools-ambig"
    tools.mkdir()
    worker = tools / "sleep.sh"
    worker.write_text("#!/bin/sh\nsleep 300\n")
    worker.chmod(stat.S_IRWXU)
    _local_account(env, "acct-c2-ambig", str(worker), ro_paths=[str(tools)])
    make_task(
        env, "t-ambig", selector=exact("acct-c2-ambig"),
        backend="local", base_sha=head,
    )

    runner = LocalRunner(os.path.join(env.data_dir, "local-runner.json"))
    [attempt_id] = scheduler.dispatch_pass(
        env.conn, "p1", {"local": runner}, now=env.clock.now()
    )["launched"]
    handle = f"local-{attempt_id}"
    row = runner._load()["handles"][handle]
    unit = row["scope_unit"]
    cg_fs = row["cgroup_path"]
    sup_pid = row["pid"]
    sup_ident = tuple(row["proc_identity"])

    try:
        monkeypatch.setattr(LocalRunner, "scope_kill_timeout", 0.08)
        monkeypatch.setattr(
            runners, "_write_cgroup_kill",
            lambda *a, **k: (_ for _ in ()).throw(PermissionError("denied")),
        )
        monkeypatch.setattr(
            runners, "_systemd_kill_unit",
            lambda *a, **k: (False, "Failed to connect to bus"),
        )
        monkeypatch.setattr(
            runners, "_systemd_show_unit",
            lambda *a, **k: {"ok": False, "error": "Failed to connect to bus"},
        )
        rc = cli_main(
            ["--data-dir", env.data_dir, "attempt", "stop", "--id", attempt_id]
        )
        assert rc == 0
        capsys.readouterr()

        assert attempt_row(env, attempt_id)["state"] == "quarantined"
        assert env.conn.execute(
            "SELECT COUNT(*) FROM account_slots WHERE attempt_id=?",
            (attempt_id,),
        ).fetchone()[0] == 1
        assert env.conn.execute(
            "SELECT COUNT(*) FROM worker_slots WHERE attempt_id=?",
            (attempt_id,),
        ).fetchone()[0] == 1
        assert free_account_slots(env, "acct-c2-ambig") == 0
        assert runner._load()["handles"][handle]["status"] == "unknown"
        assert runner._load()["handles"][handle]["termination_unknown"] is True
    finally:
        monkeypatch.undo()
        _cleanup_scope(unit, cg_fs, ((sup_pid, sup_ident),))


# ---------------------------------------------------------------------------
# AC-C3: Legacy scan-based proofs rejected on restart (AC-L1 rule)
# ---------------------------------------------------------------------------

@pytest.mark.unit
def test_ac_c3_unit_scoped_handle_ignores_forged_echild_proof_and_legacy_scan(
        tmp_path, monkeypatch):
    """AC-C3 unit: a scoped handle ignores legacy scan proofs and even a valid
    ECHILD file while the scope is live or systemd is ambiguous; a legacy handle
    with scan proof still fails closed as unknown."""
    runner = LocalRunner(str(tmp_path / "local.json"))
    proof_path = tmp_path / "proof.json"
    nonce = "nonce-c3"
    proof_path.write_text(json.dumps({
        "pid": 99999999, "nonce": nonce, "complete": True,
        "members": {}, "evidence": "subreaper-wait-echild-v1",
    }))
    nonce_hash = hashlib.sha256(nonce.encode()).hexdigest()

    # 1) Legacy scan-based marker is rejected.
    runner._save({"handles": {"local-leg": {
        "attempt_id": "leg", "pid": 99999999,
        "proc_identity": ["boot", "missing"],
        "exit_proof_path": str(proof_path),
        "exit_proof_nonce_sha256": nonce_hash,
        "tree_members": {}, "tree_exit_proof": "supervisor-empty-v1",
        "status": "cancelled",
    }}})
    # Tamper proof evidence back to unversioned scan shape.
    proof_path.write_text(json.dumps({
        "pid": 99999999, "nonce": nonce, "complete": True, "members": {},
    }))
    assert runner.inspect("local-leg")["status"] == "unknown"
    assert runner.collect("local-leg")["outcome"] == "unknown"
    with pytest.raises(RuntimeError):
        runner.cancel("local-leg")

    # 2) Scoped handle ignores ECHILD proof file when scope is live/ambiguous.
    proof_path.write_text(json.dumps({
        "pid": 99999999, "nonce": nonce, "complete": True,
        "members": {}, "evidence": "subreaper-wait-echild-v1",
    }))
    cg_root = tmp_path / "cg"
    cg_dir = cg_root / "user.slice" / "sp-att-sc3.scope"
    cg_dir.mkdir(parents=True)
    (cg_dir / "cgroup.procs").write_text("7777\n")
    monkeypatch.setattr(runners, "_CGROUP_ROOT", str(cg_root))
    runner._save({"handles": {"local-sc3": {
        "attempt_id": "sc3", "pid": 99999999,
        "proc_identity": ["boot", "missing"],
        "scope_unit": "sp-att-sc3.scope",
        "cgroup_path": str(cg_dir),
        "exit_proof_path": str(proof_path),
        "exit_proof_nonce_sha256": nonce_hash,
        "status": "cancelled",
    }}})
    assert runner.inspect("local-sc3")["status"] == "running"


@pytest.mark.integration
def test_ac_c3_integration_restart_legacy_scan_row_follows_ac_l1(
        env, tmp_path):
    """AC-C3 integration: a stopped/released legacy row with scan-based proof
    (no scope_unit/cgroup_path) and a live descendant is never trusted by
    LocalRunner or restart reconcile; AC-L1 quarantines it and re-holds slots."""
    make_account(env, "acct-c3-leg", grants=[("p1", "worker", "local")])
    make_task(env, "t-c3", selector=exact("acct-c3-leg"), backend="local")
    cur = env.conn.execute(
        "INSERT INTO fences (attempt_id, created_at) VALUES ('att-c3', '0')"
    )
    fence = cur.lastrowid
    env.conn.execute(
        "UPDATE tasks SET status='in_progress', active_fence=? WHERE task_id='t-c3'",
        (fence,),
    )
    env.conn.execute(
        "INSERT INTO attempts (attempt_id, project_id, task_id, task_revision,"
        " role, backend, account_id, state, base_sha, packet_digest, fence,"
        " external_handle, runner, deadline_at, created_at, updated_at)"
        " VALUES ('att-c3', 'p1', 't-c3', 1, 'worker', 'local', 'acct-c3-leg',"
        " 'stopped', NULL, 'digest', ?, 'local-att-c3', 'local', ?, '0', '0')",
        (fence, env.clock.now() + 3600),
    )
    env.conn.execute(
        "INSERT INTO dispatch_intents (intent_id, attempt_id, packet_digest,"
        " status, created_at) VALUES ('di-c3', 'att-c3', 'digest', 'launched', '0')"
    )

    proc = subprocess.Popen(["sleep", "60"], start_new_session=True)
    try:
        ident = _proc_identity(proc.pid)
        pgid = os.getpgid(proc.pid)
        proof_path = tmp_path / "legacy-proof.json"
        nonce = "legacy-scan"
        proof_path.write_text(json.dumps({
            "pid": proc.pid, "nonce": nonce, "complete": True, "members": {},
        }))
        runner = LocalRunner(os.path.join(env.data_dir, "local-runner.json"))
        runner._save({"handles": {"local-att-c3": {
            "attempt_id": "att-c3",
            "pid": proc.pid,
            "proc_identity": list(ident),
            "pgid": pgid,
            "sid": pgid,
            "exit_proof_path": str(proof_path),
            "exit_proof_nonce_sha256": hashlib.sha256(nonce.encode()).hexdigest(),
            "tree_members": {},
            "tree_exit_proof": "supervisor-contained-empty-scan-v1",
            "status": "cancelled",
        }}})

        restarted = LocalRunner(os.path.join(env.data_dir, "local-runner.json"))
        # Scan-based proof is never trusted as 'exited'; empty tree_members
        # fails closed as 'unknown' instead of terminalizing the row.
        assert restarted.inspect("local-att-c3")["status"] == "unknown"
        assert restarted.collect("local-att-c3")["outcome"] == "unknown"
        report = scheduler.reconcile(
            env.conn, {"local": restarted}, now=env.clock.now(), project_id="p1"
        )
        assert "att-c3" in report["legacy_quarantined"]
        assert attempt_row(env, "att-c3")["state"] == "quarantined"
        assert free_account_slots(env, "acct-c3-leg") == 0
        assert env.conn.execute(
            "SELECT COUNT(*) FROM account_slots WHERE attempt_id=?",
            ("att-c3",),
        ).fetchone()[0] == 1
        assert env.conn.execute(
            "SELECT COUNT(*) FROM worker_slots WHERE attempt_id=?",
            ("att-c3",),
        ).fetchone()[0] == 1
    finally:
        try:
            proc.kill()
        except ProcessLookupError:
            pass
        proc.wait(timeout=5)


# ---------------------------------------------------------------------------
# AC-S1: bwrap confinement & scope escape prevention + attempt stop
# ---------------------------------------------------------------------------

@pytest.mark.unit
def test_ac_s1_unit_bwrap_masks_user_runtime_and_strips_dbus_env(tmp_path):
    """AC-S1 unit: _sandbox_argv masks /run/user so bwrap cannot connect to
    systemd --user D-Bus sockets, and _LOCAL_SUPERVISOR_SCRIPT strips D-Bus/XDG
    variables before spawning the worker."""
    home = tmp_path / "home"
    cwd = tmp_path / "wd"
    inbox = tmp_path / "inbox.git"
    for d in (home, cwd, inbox):
        d.mkdir(parents=True)
    runner = LocalRunner(str(tmp_path / "local.json"))
    argv = runner._sandbox_argv(
        bwrap="/usr/bin/bwrap", cwd=str(cwd), cwd_present=True,
        inbox=str(inbox), env={"HOME": str(home)}, packet_file=None,
        sandbox_ro=[], sandbox_rw=[],
    )
    pairs = [argv[i:i + 2] for i in range(len(argv) - 1)]
    if os.path.isdir("/run/user"):
        assert ["--tmpfs", "/run/user"] in pairs
        assert ["--remount-ro", "/run/user"] in pairs
    assert 'for k in ("PATH", "HOME", "TERM", "SCOPEPILOT_PACKET")' in (
        runners._LOCAL_SUPERVISOR_SCRIPT
    )


@pytest.mark.integration
def test_ac_s1_integration_bwrap_cannot_escape_scope_and_stop_kills_all(
        env, tmp_path, monkeypatch, capsys):
    """AC-S1 integration: inside a real bwrap + transient user scope, a worker
    attempting systemd-run --user --scope escape (explicitly probing /run/user
    bus and cgroup.procs write) is denied, D-Bus env vars are absent, and
    attempt stop kills the whole scope before releasing slots."""
    _assert_host_supports_scopes_and_bwrap()
    monkeypatch.delenv("SCOPEPILOT_WORKER_SANDBOX", raising=False)
    _, head = _canonical(env, suffix="s1-escape")
    tools = tmp_path / "tools-s1"
    tools.mkdir()
    probe = tools / "escape_probe.py"
    probe.write_text(f"""#!{_WORKER_PYTHON}
import json, os, subprocess, time
uid = os.getuid()
cg = open("/proc/self/cgroup").read().strip()
esc_env = dict(os.environ)
esc_env["XDG_RUNTIME_DIR"] = f"/run/user/{{uid}}"
esc_env["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path=/run/user/{{uid}}/bus"
esc = subprocess.run(
    ["systemd-run", "--user", "--scope", "--quiet",
     "--unit", f"sp-escape-{{os.getpid()}}", "--", "true"],
    env=esc_env, capture_output=True, text=True, timeout=5,
)
cg_write_err = None
try:
    rel = cg.split("::", 1)[1]
    with open("/sys/fs/cgroup" + rel + "/cgroup.procs", "w") as f:
        f.write(str(os.getpid()))
except OSError as e:
    cg_write_err = e.errno
with open("escape_report.json", "w") as f:
    json.dump({{
        "xdg_in_env": "XDG_RUNTIME_DIR" in os.environ,
        "dbus_in_env": "DBUS_SESSION_BUS_ADDRESS" in os.environ,
        "run_user_entries": os.listdir("/run/user") if os.path.isdir("/run/user") else [],
        "systemd_run_rc": esc.returncode,
        "cg_write_errno": cg_write_err,
        "self_cgroup": cg,
    }}, f)
while True:
    time.sleep(1)
""")
    probe.chmod(stat.S_IRWXU)
    _local_account(env, "acct-s1-esc", shlex.quote(str(probe)), ro_paths=[str(tools)])
    make_task(env, "t-s1-esc", selector=exact("acct-s1-esc"), backend="local", base_sha=head)

    runner = LocalRunner(os.path.join(env.data_dir, "local-runner.json"))
    [attempt_id] = scheduler.dispatch_pass(
        env.conn, "p1", {"local": runner}, now=env.clock.now()
    )["launched"]
    handle = f"local-{attempt_id}"
    workdir = os.path.join(env.data_dir, "workdirs", attempt_id)
    row = runner._load()["handles"][handle]
    unit = row["scope_unit"]
    cg_fs = row["cgroup_path"]

    try:
        report_path = os.path.join(workdir, "escape_report.json")
        _wait_for(report_path)
        rep = json.loads(open(report_path).read())
        assert rep["xdg_in_env"] is False
        assert rep["dbus_in_env"] is False
        assert rep["run_user_entries"] == []
        assert rep["systemd_run_rc"] != 0
        assert rep["cg_write_errno"] is not None
        assert rep["self_cgroup"].endswith("/" + unit)

        rc = cli_main(
            ["--data-dir", env.data_dir, "attempt", "stop", "--id", attempt_id]
        )
        assert rc == 0
        capsys.readouterr()
        assert attempt_row(env, attempt_id)["state"] == "stopped"
        assert free_account_slots(env, "acct-s1-esc") == 1
        assert _read_cgroup_pids(cg_fs) == []
        assert _systemd_show_unit(unit)["LoadState"] == "not-found"
    finally:
        _cleanup_scope(unit, cg_fs)


@pytest.mark.integration
def test_ac_c1_integration_real_sigkill_before_exec_reconciles(
        env, tmp_path, monkeypatch):
    """AC-C1 integration (real SIGKILL): a separate coordinator process is
    killed with SIGKILL after recording IntentStore + handles.json ('starting')
    and BEFORE _authorize_launch unblocks payload exec. Verifies payload never
    execs, durable launch identity survives, restart reconcile leaves no orphan
    scope and releases slots consistently, and scope reuse is refused."""
    _assert_host_supports_scopes_and_bwrap()
    _, head = _canonical(env, suffix="c1-sigkill")
    marker = tmp_path / "payload-ran-sigkill"
    tools = tmp_path / "tools-sigkill"
    tools.mkdir()
    launcher = tools / "worker.sh"
    launcher.write_text(
        f"#!/bin/sh\necho ran > {shlex.quote(str(marker))}\nsleep 30\n"
    )
    launcher.chmod(stat.S_IRWXU)
    _local_account(env, "acct-c1-sk", str(launcher), ro_paths=[str(tools)])
    make_task(env, "t-c1-sk", selector=exact("acct-c1-sk"), backend="local", base_sha=head)

    with tx(env.conn):
        att, reason = scheduler.reserve(
            env.conn, task_row(env, "t-c1-sk"), now=env.clock.now(),
            runner_name="local",
        )
    assert reason is None
    aid = att["attempt_id"]
    unit = f"sp-att-{aid}.scope"
    runner_path = os.path.join(env.data_dir, "local-runner.json")
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(runners.__file__)))

    child_packet = isolated_local_packet(tmp_path, {
        "attempt_id": aid, "task_id": "t-c1-sk", "task_revision": 1,
        "cwd": str(tmp_path), "launcher": str(launcher)})
    child_code = f"""
import os, signal, sys
sys.path.insert(0, {repo_root!r})
import scopepilot.runners as runners
from scopepilot.runners import LocalRunner
def sigkill_before_exec(launch_w, cancel_path):
    os.kill(os.getpid(), signal.SIGKILL)
LocalRunner._authorize_launch = staticmethod(sigkill_before_exec)
LocalRunner({runner_path!r}).start({child_packet!r})
"""
    try:
        proc = subprocess.Popen([sys.executable, "-c", child_code])
        rc = proc.wait(timeout=15)
        assert rc == -signal.SIGKILL
        assert not marker.exists()

        restarted = LocalRunner(runner_path)
        assert restarted.probe(aid) == "launched"
        row = restarted._load()["handles"][f"local-{aid}"]
        assert row["status"] == "starting"
        assert row["launch_authorized"] is False
        assert row["scope_unit"] == unit
        assert row["cgroup_path"].startswith("/sys/fs/cgroup/")

        with tx(env.conn):
            env.conn.execute(
                "UPDATE attempts SET state='quarantined' WHERE attempt_id=?",
                (aid,),
            )

        rep = scheduler.reconcile(
            env.conn, {"local": restarted}, now=env.clock.now(), project_id="p1"
        )
        assert aid in rep["released"]
        assert not marker.exists()
        assert attempt_row(env, aid)["state"] == "stopped"
        assert free_account_slots(env, "acct-c1-sk") == 1
        assert _systemd_show_unit(unit)["LoadState"] == "not-found"
        assert not os.path.exists(row["cgroup_path"])
        with pytest.raises(RuntimeError, match="scope reuse refused"):
            restarted.start(isolated_local_packet(tmp_path, {"attempt_id": aid, "launcher": str(launcher)}))
    finally:
        _cleanup_scope(unit)


@pytest.mark.integration
def test_ac_c2_integration_real_scope_systemctl_fallback_double_fork(
        env, tmp_path, monkeypatch, capsys):
    """AC-C2 integration: when cgroup.kill fails on a real transient user scope
    running a bwrap-confined double-forking worker, fallback to real
    systemctl --user kill --signal=SIGKILL kills all descendants (including the
    reparented grandchild), proves empty/gone, and releases slots only after."""
    _assert_host_supports_scopes_and_bwrap()
    monkeypatch.delenv("SCOPEPILOT_WORKER_SANDBOX", raising=False)

    _, head = _canonical(env, suffix="c2-fallback")
    tools = tmp_path / "tools-fb"
    tools.mkdir()
    script = _write_double_fork_worker(tools)
    _local_account(env, "acct-c2-fb", shlex.quote(str(script)), ro_paths=[str(tools)])
    make_task(env, "t-c2-fb", selector=exact("acct-c2-fb"), backend="local", base_sha=head)

    runner = LocalRunner(os.path.join(env.data_dir, "local-runner.json"))
    [attempt_id] = scheduler.dispatch_pass(
        env.conn, "p1", {"local": runner}, now=env.clock.now()
    )["launched"]
    handle = f"local-{attempt_id}"
    workdir = os.path.join(env.data_dir, "workdirs", attempt_id)
    row = runner._load()["handles"][handle]
    unit = row["scope_unit"]
    cg_fs = row["cgroup_path"]
    sup_pid = row["pid"]
    sup_ident = tuple(row["proc_identity"])

    gc_pid = gc_ident = None
    try:
        _wait_for(os.path.join(workdir, "ready"))
        _hook_double_fork_on_cancel(monkeypatch, workdir, sup_pid)

        def fail_cgroup_kill(*a, **k):
            raise PermissionError("simulated cgroup.kill EACCES")

        real_sys_kill = runners._systemd_kill_unit
        sys_kill_calls = []

        def spy_sys_kill(target_unit, *, sig="SIGKILL", timeout=5.0):
            res = real_sys_kill(target_unit, sig=sig, timeout=timeout)
            sys_kill_calls.append((target_unit, sig, res[0]))
            return res

        monkeypatch.setattr(runners, "_write_cgroup_kill", fail_cgroup_kill)
        monkeypatch.setattr(runners, "_systemd_kill_unit", spy_sys_kill)

        orig_release = scheduler.release_slots
        cg_at_release = []

        def guarded_release(conn, aid):
            if aid == attempt_id:
                pids = _read_cgroup_pids(cg_fs)
                cg_at_release.append(pids)
                assert pids == []
            return orig_release(conn, aid)

        monkeypatch.setattr(scheduler, "release_slots", guarded_release)

        rc = cli_main(
            ["--data-dir", env.data_dir, "attempt", "stop", "--id", attempt_id]
        )
        assert rc == 0
        capsys.readouterr()

        meta = open(os.path.join(workdir, "grandchild.meta")).read().split()
        gc_pid = int(meta[0])
        gc_ident = (meta[3], meta[4])
        _wait_pid_gone(gc_pid, gc_ident)
        _wait_pid_gone(sup_pid, sup_ident)

        assert sys_kill_calls and sys_kill_calls[0] == (unit, "SIGKILL", True)
        assert cg_at_release == [[]]
        saved = runner._load()["handles"][handle]
        assert saved["status"] == "cancelled"
        assert saved["scope_exit_proof"] in (
            "cgroup-procs-empty-v1", "systemd-unit-gone-v1"
        )
        assert _read_cgroup_pids(cg_fs) == []
        assert _systemd_show_unit(unit)["LoadState"] == "not-found"
        assert attempt_row(env, attempt_id)["state"] == "stopped"
        assert free_account_slots(env, "acct-c2-fb") == 1
    finally:
        _cleanup_scope(unit, cg_fs, ((gc_pid, gc_ident), (sup_pid, sup_ident)))
