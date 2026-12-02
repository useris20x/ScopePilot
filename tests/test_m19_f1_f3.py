"""M19-F1/M19-F3 correction regressions.

M19-F1 proves cancellation cannot release slots on mere disappearance of a
recorded tree: the live supervisor containment anchor must remain while a
child racing cancellation — including one in a new session — is found and
killed. M19-F3 proves launcher resolution is bound before the worker cwd
or sandbox can reinterpret it.
"""

import json
import os
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import threading
import time

import pytest

from helpers import isolated_local_packet

from scopepilot import accounts, gitops, scheduler
from scopepilot.cli import main as cli_main
from scopepilot.runners import (LocalRunner, _TreeEvidence, _owned_pid,
                                _proc_identity, _process_tree_closure)
import scopepilot.runners as runners

from helpers import (attempt_row, exact, free_account_slots, make_task,
                     task_row)

BWRAP = shutil.which("bwrap")
requires_bwrap = pytest.mark.skipif(
    BWRAP is None, reason="real bwrap integration requires bwrap")


def _wait_for(path, timeout=10):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if os.path.exists(path):
            return
        time.sleep(0.03)
    raise AssertionError(f"timed out waiting for {path}")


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


@pytest.mark.unit
def test_m19_f1_unit_mixed_time_ancestry_empty_scan_is_not_proof(
        tmp_path, monkeypatch):
    """M19-F1/T4: the critic's mixed-time /proc ancestry counterexample.
    A child sampled with a dead parent can be omitted from the closure even
    though it survived and was reparented. Repeated scans that merely LOOK
    empty must not terminate containment while the nonce-bound ECHILD proof
    is unavailable."""
    mixed_table = {
        100: {"ppid": 1, "pgid": 100, "sid": 100, "state": "S",
              "identity": ("boot", "root")},
        # Parent 101 exited before its own row was sampled. Child 102 was
        # sampled with that stale parent, so parent/child evidence appears
        # disconnected even though the child may still be a live descendant.
        102: {"ppid": 101, "pgid": 102, "sid": 102, "state": "S",
              "identity": ("boot", "hidden-child")},
    }
    assert 102 not in _process_tree_closure({100}, mixed_table)

    runner = LocalRunner(str(tmp_path / "local.json"))
    runner.term_grace = 0.02
    runner.kill_grace = 0.02
    runner.tree_poll = 0.001
    members = _TreeEvidence({
        100: {"ppid": 1, "pgid": 100, "sid": 100,
              "identity": ("boot", "root")},
    }, root_pid=100)
    members.proof_validator = lambda: None
    monkeypatch.setattr(runners, "_expand_process_tree", lambda m: m)
    monkeypatch.setattr(
        runners, "_owned_pid",
        lambda pid, identity: "ours" if pid == 100 else "gone")
    root_signals = []
    monkeypatch.setattr(runners, "_signal_identity_pid",
                        lambda *args: root_signals.append(args))
    monkeypatch.setattr(runners, "_signal_process_tree",
                        lambda *args, **kwargs: None)

    dead, _ = runner._terminate_tree(members)

    assert dead is False
    assert root_signals == []


@pytest.mark.unit
def test_m19_f1_unit_root_disappearance_requires_echild_proof(
        tmp_path, monkeypatch):
    """M19-F1/T4: even complete disappearance of the identity-verified root
    is ambiguous without the supervisor's waitpid/ECHILD proof; with that
    proof the same root exit is terminal evidence."""
    runner = LocalRunner(str(tmp_path / "local.json"))
    runner.term_grace = 0.01
    runner.kill_grace = 0.01
    runner.tree_poll = 0.001

    def members_with_proof(proof):
        members = _TreeEvidence({
            100: {"ppid": 1, "pgid": 100, "sid": 100,
                  "identity": ("boot", "root")},
        }, root_pid=100)
        members.proof_validator = lambda: proof
        return members

    monkeypatch.setattr(runners, "_expand_process_tree", lambda m: m)
    monkeypatch.setattr(runners, "_owned_pid", lambda pid, identity: "gone")
    monkeypatch.setattr(runners, "_signal_process_tree",
                        lambda *args, **kwargs: None)

    dead, _ = runner._terminate_tree(members_with_proof(None))
    assert dead is False
    dead, _ = runner._terminate_tree(members_with_proof(object()))
    assert dead is True


@pytest.mark.unit
def test_m19_f1_unit_reused_descendant_is_not_signal_authority(monkeypatch):
    """M19-F1/T4: containment signaling preserves the PID-reuse guard even
    while the root is protected; a numerically reused child is neither
    group-signalled nor pid-signalled, and the protected root is skipped."""
    members = _TreeEvidence({
        100: {"ppid": 1, "pgid": 100, "sid": 100,
              "identity": ("boot", "root")},
        101: {"ppid": 100, "pgid": 101, "sid": 101,
              "identity": ("boot", "old-child")},
    }, root_pid=100)
    killpg_calls = []
    kill_calls = []
    monkeypatch.setattr(os, "killpg",
                        lambda pgid, sig: killpg_calls.append((pgid, sig)))
    monkeypatch.setattr(os, "kill",
                        lambda pid, sig: kill_calls.append((pid, sig)))
    monkeypatch.setattr(runners, "_pid_state", lambda pid: "alive")
    monkeypatch.setattr(
        runners, "_proc_identity",
        lambda pid: ("boot", "root" if pid == 100 else "new-child"))
    monkeypatch.setattr(
        runners, "_read_process_info",
        lambda pid: {"ppid": 100, "pgid": pid, "sid": pid,
                     "state": "S",
                     "identity": ("boot", "root" if pid == 100
                                  else "new-child")})

    runners._signal_process_tree(
        members, signal.SIGTERM, protect_pids={100},
        protected_pgids={100})

    assert killpg_calls == []
    assert kill_calls == []




def _canonical(env, project_id="p1"):
    canon = gitops.init_canonical(os.path.join(env.data_dir, "repos"),
                                  project_id)
    seed = str(env.tmp_path / "seed-m19-f1")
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


def _write_cancel_race_launcher(path):
    """Launcher that forks a separate-session child from a test-controlled
    trigger. The test writes the trigger inside the coordinator's post-scan/
    pre-signal window, making the M19-F1 concurrency regression deterministic.
    The child ignores TERM, so only the contained scan plus KILL escalation
    can remove it."""
    # LocalRunner masks HOME inside bwrap; prefer a system interpreter that
    # remains visible there instead of the miniconda interpreter used by pytest.
    python = ("/usr/bin/python3" if os.access("/usr/bin/python3", os.X_OK)
              else sys.executable)
    path.write_text(f"""#!{python}
import os, signal, time
signal.signal(signal.SIGTERM, signal.SIG_IGN)
trigger_file = os.path.join(os.getcwd(), "fork-now")
child_file = os.path.join(os.getcwd(), "race-child.pid")
meta_file = os.path.join(os.getcwd(), "race-child.meta")
ready_file = os.path.join(os.getcwd(), "race-ready")

with open(ready_file, "w") as f:
    f.write(str(os.getpid()))
done = False
while True:
    if not done and os.path.exists(trigger_file):
        pid = os.fork()
        if pid == 0:
            try:
                os.setsid()
            except OSError:
                pass
            signal.signal(signal.SIGTERM, signal.SIG_IGN)
            try:
                with open("/proc/self/stat") as f:
                    start = f.read().rsplit(")", 1)[1].split()[19]
                with open(meta_file, "w") as f:
                    f.write(str(os.getpid()) + " " + str(os.getsid(0))
                            + " " + start)
            except Exception:
                pass
            while True:
                time.sleep(1)
        with open(child_file, "w") as f:
            f.write(str(pid))
        done = True
    time.sleep(0.001)
""")
    path.chmod(stat.S_IRWXU)


def _start_cancel_race_attempt(env, tmp_path, account_id):
    _, head = _canonical(env)
    tools = tmp_path / f"tools-{account_id}"
    tools.mkdir()
    launcher = tools / "race-launcher.py"
    _write_cancel_race_launcher(launcher)
    evidence = tmp_path / f"evidence-{account_id}"
    evidence.mkdir()
    _local_account(env, account_id, shlex.quote(str(launcher)),
                   ro_paths=[str(tools)], rw_paths=[str(evidence)])
    make_task(env, f"t-{account_id}", selector=exact(account_id),
              backend="local", base_sha=head)
    runner = LocalRunner(os.path.join(env.data_dir, "local-runner.json"))

    out = scheduler.dispatch_pass(env.conn, "p1", {"local": runner},
                                  now=env.clock.now())

    assert out["launched"], out
    attempt_id = out["launched"][0]
    handle = f"local-{attempt_id}"
    workdir = os.path.join(env.data_dir, "workdirs", attempt_id)
    _wait_for(os.path.join(workdir, "race-ready"))
    supervisor_pid = runner.inspect(handle)["pid"]
    supervisor_ident = _proc_identity(supervisor_pid)
    assert supervisor_ident is not None
    return runner, attempt_id, handle, supervisor_pid, supervisor_ident, workdir


def _race_child_evidence(workdir):
    with open(os.path.join(workdir, "race-child.pid")) as f:
        pid = int(f.read().strip())
    with open(os.path.join(workdir, "race-child.meta")) as f:
        meta_pid, sid, start = f.read().strip().split()
    assert int(meta_pid) == pid
    with open("/proc/sys/kernel/random/boot_id") as f:
        boot = f.read().strip()
    return pid, int(sid), (boot, start)


def _install_child_creation_window(monkeypatch, workdir):
    """Force the controlled fork into the pre-kill cancellation window.

    Under D-228 scoped cancellation, the hook triggers right as
    `_write_cancel_request` / `_write_cgroup_kill` runs (and keeps the legacy
    signal hooks as a shared-guard fallback). It writes the worker-visible
    trigger and waits until the separate-session child and its metadata exist,
    only then allowing cancellation and cgroup.kill to proceed. This is a
    deterministic test control, not production synchronization."""
    real_write_cancel = LocalRunner._write_cancel_request
    real_write_cgroup_kill = runners._write_cgroup_kill
    real_tree_signal = runners._signal_process_tree
    real_root_signal = runners._signal_identity_pid
    fired = {"done": False}

    def create_child_in_cancel_window():
        if fired["done"]:
            return
        fired["done"] = True
        with open(os.path.join(workdir, "fork-now"), "w") as f:
            f.write("go")
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            if (os.path.exists(os.path.join(workdir, "race-child.pid"))
                    and os.path.exists(os.path.join(
                        workdir, "race-child.meta"))):
                break
            time.sleep(0.001)

    def write_cancel_with_child_in_window(path):
        create_child_in_cancel_window()
        return real_write_cancel(path)

    def cgroup_kill_with_child_in_window(cg_fs, *, expected_inode=None):
        create_child_in_cancel_window()
        return real_write_cgroup_kill(cg_fs, expected_inode=expected_inode)

    def root_signal_with_child_in_window(pid, identity, sig):
        if sig == signal.SIGTERM:
            # The first cancellation signal is the controlled concurrency
            # boundary: the child did not exist in any pre-cancel evidence,
            # but exists before tree signaling can complete.
            create_child_in_cancel_window()
        return real_root_signal(pid, identity, sig)

    def tree_signal_with_child_in_window(members, sig, **kwargs):
        if sig == signal.SIGTERM:
            # If a supervisor root signal was not needed (or was patched out
            # by another test), still force the fork into the post-scan/
            # pre-signal window itself.
            create_child_in_cancel_window()
        return real_tree_signal(members, sig, **kwargs)

    monkeypatch.setattr(LocalRunner, "_write_cancel_request",
                        staticmethod(write_cancel_with_child_in_window))
    monkeypatch.setattr(runners, "_write_cgroup_kill",
                        cgroup_kill_with_child_in_window)
    monkeypatch.setattr(runners, "_signal_identity_pid",
                        root_signal_with_child_in_window)
    monkeypatch.setattr(runners, "_signal_process_tree",
                        tree_signal_with_child_in_window)


def _assert_slots_released(env, attempt_id):
    assert attempt_row(env, attempt_id)["state"] == "stopped"
    account_id = attempt_row(env, attempt_id)["account_id"]
    assert free_account_slots(env, account_id) == 1
    assert env.conn.execute(
        "SELECT COUNT(*) FROM worker_slots WHERE attempt_id IS NULL"
    ).fetchone()[0] == 2


def _assert_slots_held_and_quarantined(env, attempt_id, task_id):
    assert attempt_row(env, attempt_id)["state"] == "quarantined"
    assert env.conn.execute(
        "SELECT COUNT(*) FROM account_slots WHERE attempt_id=?",
        (attempt_id,)).fetchone()[0] == 1
    assert env.conn.execute(
        "SELECT COUNT(*) FROM worker_slots WHERE attempt_id=?",
        (attempt_id,)).fetchone()[0] == 1
    assert task_row(env, task_id)["status"] in ("reserved", "in_progress")


@pytest.mark.integration
def test_m19_f1_integration_sandbox_off_child_created_during_cancel_new_session(
        env, tmp_path, monkeypatch, capsys):
    """M19-F1/AC-C2 controlled concurrency regression, sandbox off: the
    payload forks a separate-session child (ignoring SIGTERM) right as
    cancellation begins. Under D-228 cgroup.kill terminates that child inside
    the scope, and stop releases slots only after the scope is empty/gone."""
    monkeypatch.setenv("SCOPEPILOT_WORKER_SANDBOX", "off")
    (runner, attempt_id, handle, supervisor_pid, supervisor_ident,
     workdir) = _start_cancel_race_attempt(
        env, tmp_path, "acct-f1-race-off")
    init_row = runner._load()["handles"][handle]
    unit = init_row.get("scope_unit")
    cg_fs = init_row.get("cgroup_path")
    child_pid = None
    child_ident = None
    _install_child_creation_window(monkeypatch, workdir)
    try:
        rc = cli_main(["--data-dir", env.data_dir, "attempt", "stop",
                       "--id", attempt_id])
        assert rc == 0
        capsys.readouterr()
        child_pid, child_sid, child_ident = _race_child_evidence(workdir)
        assert child_sid == child_pid, "child did not create a new session"
        assert _owned_pid(child_pid, child_ident) != "ours"
        assert _owned_pid(supervisor_pid, supervisor_ident) != "ours"
        row = runner._load()["handles"][handle]
        assert row["scope_exit_proof"] in runners._SCOPE_PROOFS
        assert row["tree_exit_proof"] == row["scope_exit_proof"]
        obs, _ = runners._observe_scope_state(row)
        assert obs in ("empty", "gone")
        _assert_slots_released(env, attempt_id)
    finally:
        child_file = os.path.join(workdir, "race-child.pid")
        if child_pid is None and os.path.exists(child_file):
            with open(child_file) as f:
                child_pid = int(f.read().strip())
            child_ident = _proc_identity(child_pid)
        _cleanup_scope(unit, cg_fs)
        _kill_verified_pid(child_pid, child_ident)
        _kill_verified_pid(supervisor_pid, supervisor_ident)


@pytest.mark.integration
@requires_bwrap
def test_m19_f1_integration_real_bwrap_child_created_during_cancel_new_session(
        env, tmp_path, monkeypatch, capsys):
    """M19-F1/AC-C2 controlled concurrency regression with real bwrap:
    the same cancellation-window race child is created inside the worker
    sandbox, calls setsid, ignores TERM, and is killed via cgroup.kill before
    slot release."""
    (runner, attempt_id, handle, supervisor_pid, supervisor_ident,
     workdir) = _start_cancel_race_attempt(
        env, tmp_path, "acct-f1-race-bwrap")
    init_row = runner._load()["handles"][handle]
    unit = init_row.get("scope_unit")
    cg_fs = init_row.get("cgroup_path")
    child_pid = None
    child_ident = None
    _install_child_creation_window(monkeypatch, workdir)
    try:
        rc = cli_main(["--data-dir", env.data_dir, "attempt", "stop",
                       "--id", attempt_id])
        assert rc == 0
        capsys.readouterr()
        child_pid, child_sid, child_ident = _race_child_evidence(workdir)
        assert child_sid == child_pid, "child did not create a new session"
        assert _owned_pid(child_pid, child_ident) != "ours"
        assert _owned_pid(supervisor_pid, supervisor_ident) != "ours"
        row = runner._load()["handles"][handle]
        assert row["scope_exit_proof"] in runners._SCOPE_PROOFS
        assert row["tree_exit_proof"] == row["scope_exit_proof"]
        obs, _ = runners._observe_scope_state(row)
        assert obs in ("empty", "gone")
        _assert_slots_released(env, attempt_id)
    finally:
        child_file = os.path.join(workdir, "race-child.pid")
        if child_pid is None and os.path.exists(child_file):
            with open(child_file) as f:
                child_pid = int(f.read().strip())
            child_ident = _proc_identity(child_pid)
        _cleanup_scope(unit, cg_fs)
        _kill_verified_pid(child_pid, child_ident)
        _kill_verified_pid(supervisor_pid, supervisor_ident)


@pytest.mark.integration
def test_m19_f1_integration_ambiguous_process_evidence_retains_quarantine(
        env, tmp_path, monkeypatch, capsys):
    """M19-F1/AC-C2: unreadable authoritative cgroup/systemd evidence remains
    ambiguous. CLI stop quarantines and retains both slots rather than
    treating unreadable cgroup state as proof that the scope exited."""
    monkeypatch.setenv("SCOPEPILOT_WORKER_SANDBOX", "off")
    (runner, attempt_id, handle, supervisor_pid, supervisor_ident,
     workdir) = _start_cancel_race_attempt(
        env, tmp_path, "acct-f1-ambiguous")
    init_row = runner._load()["handles"][handle]
    unit = init_row.get("scope_unit")
    cg_fs = init_row.get("cgroup_path")

    orig_read_cg = runners._read_cgroup_dir_state
    orig_show = runners._systemd_show_unit
    orig_kill_cg = runners._write_cgroup_kill
    orig_kill_sys = runners._systemd_kill_unit
    orig_timeout = LocalRunner.scope_kill_timeout
    orig_poll = LocalRunner.tree_poll

    monkeypatch.setattr(LocalRunner, "scope_kill_timeout", 0.08)
    monkeypatch.setattr(LocalRunner, "tree_poll", 0.01)
    monkeypatch.setattr(
        runners, "_read_cgroup_dir_state",
        lambda *a, **k: {"exists": None,
                         "error": "injected unreadable cgroup evidence"},
    )
    monkeypatch.setattr(
        runners, "_systemd_show_unit",
        lambda *a, **k: {"ok": False,
                         "error": "injected unreadable systemd evidence"},
    )
    monkeypatch.setattr(
        runners, "_write_cgroup_kill",
        lambda *a, **k: (_ for _ in ()).throw(PermissionError("denied")),
    )
    monkeypatch.setattr(
        runners, "_systemd_kill_unit",
        lambda *a, **k: (False, "denied"),
    )
    try:
        rc = cli_main(["--data-dir", env.data_dir, "attempt", "stop",
                       "--id", attempt_id])
        assert rc == 0
        capsys.readouterr()
        _assert_slots_held_and_quarantined(
            env, attempt_id, "t-acct-f1-ambiguous")
        row = runner._load()["handles"][handle]
        assert row["status"] == "unknown"
        assert row["termination_unknown"] is True
        assert _owned_pid(supervisor_pid, supervisor_ident) == "ours"
    finally:
        monkeypatch.setattr(runners, "_read_cgroup_dir_state", orig_read_cg)
        monkeypatch.setattr(runners, "_systemd_show_unit", orig_show)
        monkeypatch.setattr(runners, "_write_cgroup_kill", orig_kill_cg)
        monkeypatch.setattr(runners, "_systemd_kill_unit", orig_kill_sys)
        monkeypatch.setattr(LocalRunner, "scope_kill_timeout", orig_timeout)
        monkeypatch.setattr(LocalRunner, "tree_poll", orig_poll)
        try:
            runner.cancel(handle)
        except Exception:
            pass
        _cleanup_scope(unit, cg_fs)
        child_file = os.path.join(workdir, "race-child.pid")
        if os.path.exists(child_file):
            with open(child_file) as f:
                child_pid = int(f.read().strip())
            _kill_verified_pid(child_pid, _proc_identity(child_pid))
        _kill_verified_pid(supervisor_pid, supervisor_ident)


@pytest.mark.integration
def test_m19_f1_integration_mixed_time_scan_empty_child_survives_quarantines(
        env, tmp_path, monkeypatch, capsys):
    """M19-F1/AC-C2 false-empty regression: both `/proc` scans (`scan_rows`
    and `_expand_process_tree`) AND top-level `cgroup.procs` (`pids=[]`)
    falsely look empty while `cgroup.events` still reports `populated=1` and
    a real separate-session child survives. Cancellation fails closed and
    retains quarantine and both slots while that child is alive."""
    monkeypatch.setenv("SCOPEPILOT_WORKER_SANDBOX", "off")
    scan_empty_script = runners._LOCAL_SUPERVISOR_SCRIPT.replace(
        "def scan_rows():", "def scan_rows():\n    return {}\n", 1)
    assert scan_empty_script != runners._LOCAL_SUPERVISOR_SCRIPT
    monkeypatch.setattr(
        runners, "_LOCAL_SUPERVISOR_SCRIPT", scan_empty_script)
    monkeypatch.setattr(LocalRunner, "term_grace", 0.20)
    monkeypatch.setattr(LocalRunner, "kill_grace", 0.60)
    monkeypatch.setattr(LocalRunner, "scope_kill_timeout", 0.60)
    monkeypatch.setattr(LocalRunner, "tree_poll", 0.01)
    (runner, attempt_id, handle, supervisor_pid, supervisor_ident,
     workdir) = _start_cancel_race_attempt(
        env, tmp_path, "acct-f1-mixed-scan")
    init_row = runner._load()["handles"][handle]
    unit = init_row.get("scope_unit")
    cg_fs = init_row.get("cgroup_path")
    child_pid = None
    child_ident = None
    launcher_pid = None
    launcher_ident = None
    orig_read_cg = runners._read_cgroup_dir_state
    orig_kill_cg = runners._write_cgroup_kill
    orig_kill_sys = runners._systemd_kill_unit
    _install_child_creation_window(monkeypatch, workdir)
    # Coordinator /proc evidence is frozen at its pre-fork sample, and
    # cgroup.procs falsely reads empty while cgroup.events reports populated=1.
    monkeypatch.setattr(runners, "_expand_process_tree", lambda m: m)
    monkeypatch.setattr(
        runners, "_read_cgroup_dir_state",
        lambda *a, **k: {"exists": True, "pids": [], "populated": True},
    )
    monkeypatch.setattr(
        runners, "_write_cgroup_kill",
        lambda *a, **k: (_ for _ in ()).throw(PermissionError("denied")),
    )
    monkeypatch.setattr(
        runners, "_systemd_kill_unit",
        lambda *a, **k: (False, "denied"),
    )
    try:
        rc = cli_main(["--data-dir", env.data_dir, "attempt", "stop",
                       "--id", attempt_id])
        assert rc == 0
        capsys.readouterr()
        child_pid, child_sid, child_ident = _race_child_evidence(workdir)
        assert child_sid == child_pid
        # Both /proc and cgroup.procs presented empty lists, yet populated=1
        # and this real child is still alive: no slot may be released.
        assert _owned_pid(child_pid, child_ident) == "ours"
        _assert_slots_held_and_quarantined(
            env, attempt_id, "t-acct-f1-mixed-scan")
        row = runner._load()["handles"][handle]
        assert row["status"] == "unknown"
        assert row["termination_unknown"] is True
    finally:
        monkeypatch.setattr(runners, "_read_cgroup_dir_state", orig_read_cg)
        monkeypatch.setattr(runners, "_write_cgroup_kill", orig_kill_cg)
        monkeypatch.setattr(runners, "_systemd_kill_unit", orig_kill_sys)
        ready_file = os.path.join(workdir, "race-ready")
        if os.path.exists(ready_file):
            try:
                with open(ready_file) as f:
                    launcher_pid = int(f.read().strip())
                launcher_ident = _proc_identity(launcher_pid)
            except (OSError, ValueError):
                pass
        _cleanup_scope(unit, cg_fs)
        _kill_verified_pid(child_pid, child_ident)
        _kill_verified_pid(launcher_pid, launcher_ident)
        _kill_verified_pid(supervisor_pid, supervisor_ident)


@pytest.mark.unit
def test_m19_f4_unit_cancel_marker_blocks_launch_authorization(tmp_path):
    """M19-F4/T4: the launch gate fails closed when cancellation is already
    coordinator-visible; no activation byte enters the supervisor pipe."""
    cancel_path = tmp_path / "cancel"
    cancel_path.write_text("cancelled\n")
    read_fd, write_fd = os.pipe()
    try:
        with pytest.raises(RuntimeError, match="cancelled before worker"):
            LocalRunner._authorize_launch(write_fd, str(cancel_path))
        # Nothing was written for the supervisor to interpret as launch.
        os.set_blocking(read_fd, False)
        with pytest.raises(BlockingIOError):
            os.read(read_fd, 1)
    finally:
        os.close(read_fd)
        os.close(write_fd)


def _write_prelaunch_launcher(path):
    path.write_text(
        "#!/bin/sh\n"
        "echo launched > prelaunch-started\n"
        "sleep 300\n")
    path.chmod(stat.S_IRWXU)


def _popen_gated_supervisor_script():
    # Insert the controlled delay BEFORE the production final cancellation
    # re-check. Releasing the delay therefore exercises the same code path a
    # cancel-before-Popen race takes in production; it does not replace it
    # with test-only logic.
    needle = "# Closing the race as far as userland can:"
    gate = (
        "with open(os.path.join(json.loads(sys.argv[1]), "
        "\"before-popen\"), \"w\") as f:\n"
        "    f.write(\"ready\")\n"
        "while not os.path.exists(os.path.join(json.loads(sys.argv[1]), "
        "\"allow-popen\")):\n"
        "    time.sleep(0.001)\n"
        + needle)
    script = runners._LOCAL_SUPERVISOR_SCRIPT.replace(needle, gate, 1)
    assert script != runners._LOCAL_SUPERVISOR_SCRIPT
    return script


@pytest.mark.integration
def test_m19_f4_integration_cancel_before_popen_prevents_launch(
        env, tmp_path, monkeypatch, capsys):
    """M19-F4/AC-C2 controlled pre-Popen cancellation. The test supervisor
    is paused after activation but before its worker Popen. Cancellation is
    made visible while that pause is authoritative, then the pause is
    released: the worker must never launch, and cancellation completes only
    through D-228 cgroup scope emptiness/unit absence."""
    monkeypatch.setenv("SCOPEPILOT_WORKER_SANDBOX", "off")
    monkeypatch.setattr(runners, "_LOCAL_SUPERVISOR_SCRIPT",
                        _popen_gated_supervisor_script())
    _, head = _canonical(env)
    tools = tmp_path / "tools-prelaunch"
    tools.mkdir()
    launcher = tools / "prelaunch-launcher.sh"
    _write_prelaunch_launcher(launcher)
    evidence = tmp_path / "evidence-prelaunch"
    evidence.mkdir()
    account_id = "acct-f4-prelaunch"
    _local_account(env, account_id, shlex.quote(str(launcher)),
                   ro_paths=[str(tools)], rw_paths=[str(evidence)])
    make_task(env, f"t-{account_id}", selector=exact(account_id),
              backend="local", base_sha=head)
    runner = LocalRunner(os.path.join(env.data_dir, "local-runner.json"))
    out = scheduler.dispatch_pass(env.conn, "p1", {"local": runner},
                                  now=env.clock.now())
    assert out["launched"], out
    attempt_id = out["launched"][0]
    handle = f"local-{attempt_id}"
    workdir = os.path.join(env.data_dir, "workdirs", attempt_id)
    _wait_for(os.path.join(workdir, "before-popen"))
    row = runner._load()["handles"][handle]
    supervisor_pid = row["pid"]
    supervisor_ident = tuple(row["proc_identity"])
    cancel_path = row["cancel_path"]
    unit = row.get("scope_unit")
    cg_fs = row.get("cgroup_path")

    cancel_errors = []

    def cancel_in_thread():
        try:
            runner.cancel(handle)
        except Exception as e:
            cancel_errors.append(e)

    thread = threading.Thread(target=cancel_in_thread)
    thread.start()
    try:
        # Synchronization, not a timing assumption: cancellation is already
        # durable and visible while the test-controlled gate still proves the
        # worker Popen has not occurred.
        _wait_for(cancel_path)
        assert not os.path.exists(os.path.join(workdir, "prelaunch-started"))
        with open(os.path.join(workdir, "allow-popen"), "w") as f:
            f.write("go")
        thread.join(5)
        assert not thread.is_alive()
        assert cancel_errors == []
        assert not os.path.exists(os.path.join(workdir, "prelaunch-started"))
        row = runner._load()["handles"][handle]
        assert row["launch_authorized"] is True
        assert row["scope_exit_proof"] in runners._SCOPE_PROOFS
        assert row["tree_exit_proof"] == row["scope_exit_proof"]
        obs, _ = runners._observe_scope_state(row)
        assert obs in ("empty", "gone")
        assert _owned_pid(supervisor_pid, supervisor_ident) != "ours"

        rc = cli_main(["--data-dir", env.data_dir, "attempt", "stop",
                       "--id", attempt_id])
        assert rc == 0
        capsys.readouterr()
        _assert_slots_released(env, attempt_id)
    finally:
        if thread.is_alive():
            with open(os.path.join(workdir, "allow-popen"), "w") as f:
                f.write("go")
            thread.join(5)
        _cleanup_scope(unit, cg_fs)
        _kill_verified_pid(supervisor_pid, supervisor_ident)


@pytest.mark.unit
def test_m19_f3_unit_rejects_relative_path_entry(tmp_path, monkeypatch):
    """M19-F3/T2: a relative PATH entry is cwd-dependent and is rejected
    before the worker cwd or sandbox is entered; no process is spawned."""
    monkeypatch.setenv("PATH", "bin:/usr/bin:/bin")
    runner = LocalRunner(str(tmp_path / "local.json"))

    with pytest.raises(RuntimeError, match="relative or empty"):
        runner.start(isolated_local_packet(tmp_path, {"attempt_id": "att-f3-relpath", "task_id": "t",
                      "task_revision": 1, "launcher": "true"}))

    assert runner._load()["handles"] == {}


@pytest.mark.unit
def test_m19_f3_unit_rejects_empty_path_entry(tmp_path, monkeypatch):
    """M19-F3/T2: an empty PATH element means cwd on execvp and fails
    closed exactly like a spelled relative entry."""
    monkeypatch.setenv("PATH", "/usr/bin::/bin")
    runner = LocalRunner(str(tmp_path / "local.json"))

    with pytest.raises(RuntimeError, match="relative or empty"):
        runner.start(isolated_local_packet(tmp_path, {"attempt_id": "att-f3-emptypath", "task_id": "t",
                      "task_revision": 1, "launcher": "true"}))

    assert runner._load()["handles"] == {}


@pytest.mark.unit
def test_m19_f3_unit_rejects_worker_writable_path_entry(tmp_path, monkeypatch):
    """M19-F3/T2: even an absolute PATH entry inside the attempt cwd is
    worker-controlled and cannot authenticate launcher resolution."""
    workdir = tmp_path / "wd"
    bindir = workdir / "bin"
    bindir.mkdir(parents=True)
    monkeypatch.setenv("PATH", str(bindir) + os.pathsep + "/usr/bin:/bin")
    runner = LocalRunner(str(tmp_path / "local.json"))

    with pytest.raises(RuntimeError, match="worker-writable"):
        runner.start(isolated_local_packet(tmp_path, {"attempt_id": "att-f3-writablepath", "task_id": "t",
                      "task_revision": 1, "cwd": str(workdir),
                      "launcher": "true"}))

    assert runner._load()["handles"] == {}


@pytest.mark.integration
def test_m19_f3_integration_relative_path_entry_rejected_before_worker_spawn(
        tmp_path, monkeypatch):
    """M19-F3/T2 integration of the critic's counterexample: coordinator-cwd
    bin/tool and worktree bin/tool are different executables. The relative
    `bin` PATH entry is rejected before any worker process can execute the
    worktree interpretation, including with the sandbox off."""
    monkeypatch.setenv("SCOPEPILOT_WORKER_SANDBOX", "off")
    launchroot = tmp_path / "launchroot-relpath"
    workdir = tmp_path / "wd-relpath"
    (launchroot / "bin").mkdir(parents=True)
    (workdir / "bin").mkdir(parents=True)
    coordinator_tool = launchroot / "bin" / "tool"
    coordinator_tool.write_text("#!/bin/sh\nprintf coordinator > f3-path-result\n")
    coordinator_tool.chmod(stat.S_IRWXU)
    worker_tool = workdir / "bin" / "tool"
    worker_tool.write_text("#!/bin/sh\nprintf worker > f3-path-result\n")
    worker_tool.chmod(stat.S_IRWXU)
    monkeypatch.chdir(launchroot)
    monkeypatch.setenv("PATH", "bin:/usr/bin:/bin")
    runner = LocalRunner(str(tmp_path / "local-relpath.json"))

    with pytest.raises(RuntimeError, match="relative or empty"):
        runner.start(isolated_local_packet(tmp_path, {"attempt_id": "att-f3-relpath-real", "task_id": "t",
                      "task_revision": 1, "cwd": str(workdir),
                      "launcher": "tool"}))

    time.sleep(0.05)
    assert not (workdir / "f3-path-result").exists()
    assert runner._load()["handles"] == {}


def _fake_spawn(monkeypatch, spawned, tmp_path, attempt_id):
    cg_root = tmp_path / "cgroup"
    unit = f"sp-att-{attempt_id}.scope"
    cg_dir = cg_root / "user.slice" / unit
    cg_dir.mkdir(parents=True)
    (cg_dir / "cgroup.procs").write_text("43210\n")
    (cg_dir / "cgroup.events").write_text("populated 1\nfrozen 0\n")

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
            "InvocationID": f"inv-{attempt_id}",
        },
    )
    monkeypatch.setattr(runners, "_proc_identity",
                        lambda pid: ("boot", "123"))
    monkeypatch.setattr(os, "getpgid", lambda pid: pid)
    monkeypatch.setattr(os, "getsid", lambda pid: pid)


@pytest.mark.unit
def test_m19_f3_unit_path_resolution_binds_absolute_executable(
        tmp_path, monkeypatch):
    """M19-F3/T2: PATH lookup happens once in the coordinator and the
    runtime argv carries the validated canonical absolute executable."""
    monkeypatch.setenv("SCOPEPILOT_WORKER_SANDBOX", "off")
    bindir = tmp_path / "bin"
    bindir.mkdir()
    tool = bindir / "tool"
    tool.write_text("#!/bin/sh\nexit 0\n")
    tool.chmod(stat.S_IRWXU)
    monkeypatch.setenv("PATH", str(bindir) + os.pathsep + "/usr/bin:/bin")
    spawned = {}
    _fake_spawn(monkeypatch, spawned, tmp_path, "att-f3-pathbind")
    runner = LocalRunner(str(tmp_path / "local.json"))

    handle = runner.start(isolated_local_packet(tmp_path, {"attempt_id": "att-f3-pathbind", "task_id": "t",
                           "task_revision": 1, "launcher": "tool"}))

    sep = spawned["argv"].index("--")
    assert os.path.basename(spawned["argv"][0]) == "systemd-run"
    assert spawned["argv"][sep - 2:sep] == ["--unit", "sp-att-att-f3-pathbind"]
    assert spawned["argv"][-1] == os.path.realpath(tool)
    assert runner._load()["handles"][handle]["scope_unit"] == (
        "sp-att-att-f3-pathbind.scope")


@pytest.mark.unit
def test_m19_f3_unit_relative_executable_resolved_before_worker_cwd(
        tmp_path, monkeypatch):
    """M19-F3/T2: ./tool is resolved against the coordinator cwd at
    validation time, not reinterpreted after entering the worker cwd."""
    monkeypatch.setenv("SCOPEPILOT_WORKER_SANDBOX", "off")
    launchroot = tmp_path / "launchroot"
    workdir = tmp_path / "wd"
    launchroot.mkdir()
    workdir.mkdir()
    for directory, text in ((launchroot, "correct"), (workdir, "wrong")):
        tool = directory / "tool"
        tool.write_text(f"#!/bin/sh\nprintf {text}\n")
        tool.chmod(stat.S_IRWXU)
    monkeypatch.chdir(launchroot)
    spawned = {}
    _fake_spawn(monkeypatch, spawned, tmp_path, "att-f3-relexe")
    runner = LocalRunner(str(tmp_path / "local.json"))

    handle = runner.start(isolated_local_packet(tmp_path, {"attempt_id": "att-f3-relexe", "task_id": "t",
                           "task_revision": 1, "cwd": str(workdir),
                           "launcher": "./tool"}))

    sep = spawned["argv"].index("--")
    assert os.path.basename(spawned["argv"][0]) == "systemd-run"
    assert spawned["argv"][sep - 2:sep] == ["--unit", "sp-att-att-f3-relexe"]
    assert spawned["argv"][-1] == os.path.realpath(launchroot / "tool")
    assert spawned["argv"][-1] != os.path.realpath(workdir / "tool")
    assert runner._load()["handles"][handle]["scope_unit"] == (
        "sp-att-att-f3-relexe.scope")


@pytest.mark.integration
@pytest.mark.parametrize("sandboxed", [False, True])
def test_m19_f3_integration_relative_launcher_executes_validated_absolute_file(
        tmp_path, monkeypatch, sandboxed):
    """M19-F3/T2 real-process integration (sandbox off and real bwrap):
    coordinator-cwd ./tool and worker-cwd ./tool are different executables;
    the process runs the validated absolute coordinator-side file."""
    if sandboxed and BWRAP is None:
        pytest.skip("real bwrap integration requires bwrap")
    if sandboxed:
        monkeypatch.delenv("SCOPEPILOT_WORKER_SANDBOX", raising=False)
    else:
        monkeypatch.setenv("SCOPEPILOT_WORKER_SANDBOX", "off")
    launchroot = tmp_path / ("launchroot-sandbox" if sandboxed
                             else "launchroot-off")
    workdir = tmp_path / ("wd-sandbox" if sandboxed else "wd-off")
    launchroot.mkdir()
    workdir.mkdir()
    correct = launchroot / "tool"
    correct.write_text("#!/bin/sh\nprintf correct > f3-result\n")
    correct.chmod(stat.S_IRWXU)
    wrong = workdir / "tool"
    wrong.write_text("#!/bin/sh\nprintf wrong > f3-result\n")
    wrong.chmod(stat.S_IRWXU)
    monkeypatch.chdir(launchroot)
    runner = LocalRunner(str(tmp_path / f"local-{sandboxed}.json"))

    runner.start(isolated_local_packet(tmp_path, {"attempt_id": f"att-f3-real-{sandboxed}",
                  "task_id": "t", "task_revision": 1,
                  "cwd": str(workdir), "launcher": "./tool",
                  "sandbox_ro_paths": [str(launchroot)]}))

    result = workdir / "f3-result"
    _wait_for(str(result))
    assert result.read_text() == "correct"
