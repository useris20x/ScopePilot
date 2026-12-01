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
import sys
import time

import pytest

from scopepilot import accounts, gitops, scheduler
from scopepilot.cli import main as cli_main
from scopepilot.runners import (LocalRunner, _TreeEvidence, _owned_pid,
                                _proc_identity)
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


@pytest.mark.unit
def test_m19_f1_unit_root_is_not_signalled_until_stable_empty_scan(
        tmp_path, monkeypatch):
    """M19-F1/T4: non-root members are signalled under root protection;
    the containment root itself is signalled only after the empty scan has
    remained stable, never as part of the first scan/signal wave."""
    runner = LocalRunner(str(tmp_path / "local.json"))
    runner.term_grace = 0.02
    runner.kill_grace = 0.02
    runner.tree_poll = 0.001
    runner.tree_stable_grace = 0.002
    members = _TreeEvidence({
        100: {"ppid": 1, "pgid": 100, "sid": 100,
              "identity": ("boot", "root")},
        101: {"ppid": 100, "pgid": 100, "sid": 100,
              "identity": ("boot", "child")},
    }, root_pid=100)
    live = {100: True, 101: True}
    tree_signals = []
    root_signals = []

    monkeypatch.setattr(runners, "_expand_process_tree", lambda m: m)
    monkeypatch.setattr(
        runners, "_owned_pid",
        lambda pid, identity: "ours" if live.get(pid) else "gone")

    def fake_tree_signal(members_arg, sig, **kwargs):
        tree_signals.append((sig, kwargs))
        live[101] = False

    def fake_root_signal(pid, identity, sig):
        root_signals.append((pid, sig))
        live[100] = False

    monkeypatch.setattr(runners, "_signal_process_tree", fake_tree_signal)
    monkeypatch.setattr(runners, "_signal_identity_pid", fake_root_signal)

    dead, _ = runner._terminate_tree(members)

    assert dead is True
    assert tree_signals
    assert all(kwargs.get("protect_pids") == {100}
               for _, kwargs in tree_signals)
    assert all(kwargs.get("protected_pgids") == {100}
               for _, kwargs in tree_signals)
    assert root_signals
    assert all(pid == 100 for pid, _ in root_signals)


@pytest.mark.unit
def test_m19_f1_unit_recorded_disappearance_without_containment_is_unknown(
        tmp_path, monkeypatch):
    """M19-F1/T4: if the root disappears in the same signal wave as the
    recorded child, bare disappearance is not causal whole-tree proof. The
    bounded termination result stays False so cancellation quarantines."""
    runner = LocalRunner(str(tmp_path / "local.json"))
    runner.term_grace = 0.01
    runner.kill_grace = 0.01
    runner.tree_poll = 0.001
    members = _TreeEvidence({
        100: {"ppid": 1, "pgid": 100, "sid": 100,
              "identity": ("boot", "root")},
        101: {"ppid": 100, "pgid": 100, "sid": 100,
              "identity": ("boot", "child")},
    }, root_pid=100)
    live = {100: True, 101: True}
    monkeypatch.setattr(runners, "_expand_process_tree", lambda m: m)
    monkeypatch.setattr(
        runners, "_owned_pid",
        lambda pid, identity: "ours" if live.get(pid) else "gone")

    def kill_everything(members_arg, sig, **kwargs):
        live[100] = False
        live[101] = False

    monkeypatch.setattr(runners, "_signal_process_tree", kill_everything)

    dead, _ = runner._terminate_tree(members)

    assert dead is False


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
    """Force the controlled fork into the post-scan/pre-signal window.

    The wrapper runs at the exact point cancellation is about to signal the
    scanned tree. It writes the worker-visible trigger and waits until the
    separate-session child and its metadata exist, only then allowing the
    real signal wave through. This is a deterministic test control, not
    production synchronization."""
    real_signal = runners._signal_process_tree
    fired = {"done": False}

    def signal_with_child_in_window(members, sig, **kwargs):
        if sig == signal.SIGTERM and not fired["done"]:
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
        return real_signal(members, sig, **kwargs)

    monkeypatch.setattr(runners, "_signal_process_tree",
                        signal_with_child_in_window)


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
    """M19-F1/AC-S2 controlled concurrency regression, sandbox off: the
    payload forks a separate-session child only when cancellation's first
    TERM lands. Stop may release slots only after that child is provably
    dead too."""
    monkeypatch.setenv("SCOPEPILOT_WORKER_SANDBOX", "off")
    (runner, attempt_id, handle, supervisor_pid, supervisor_ident,
     workdir) = _start_cancel_race_attempt(
        env, tmp_path, "acct-f1-race-off")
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
        assert row["tree_exit_proof"] in (
            "supervisor-contained-empty-scan-v1", "supervisor-empty-v1")
        _assert_slots_released(env, attempt_id)
    finally:
        child_file = os.path.join(workdir, "race-child.pid")
        if child_pid is None and os.path.exists(child_file):
            with open(child_file) as f:
                child_pid = int(f.read().strip())
            child_ident = _proc_identity(child_pid)
        _kill_verified_pid(child_pid, child_ident)
        _kill_verified_pid(supervisor_pid, supervisor_ident)


@pytest.mark.integration
@requires_bwrap
def test_m19_f1_integration_real_bwrap_child_created_during_cancel_new_session(
        env, tmp_path, monkeypatch, capsys):
    """M19-F1/AC-S2 controlled concurrency regression with real bwrap:
    the same scan/signal race child is created inside the worker sandbox,
    calls setsid, ignores TERM, and is killed before slot release."""
    (runner, attempt_id, handle, supervisor_pid, supervisor_ident,
     workdir) = _start_cancel_race_attempt(
        env, tmp_path, "acct-f1-race-bwrap")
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
        assert row["tree_exit_proof"] in (
            "supervisor-contained-empty-scan-v1", "supervisor-empty-v1")
        _assert_slots_released(env, attempt_id)
    finally:
        child_file = os.path.join(workdir, "race-child.pid")
        if child_pid is None and os.path.exists(child_file):
            with open(child_file) as f:
                child_pid = int(f.read().strip())
            child_ident = _proc_identity(child_pid)
        _kill_verified_pid(child_pid, child_ident)
        _kill_verified_pid(supervisor_pid, supervisor_ident)


@pytest.mark.integration
def test_m19_f1_integration_ambiguous_process_evidence_retains_quarantine(
        env, tmp_path, monkeypatch, capsys):
    """M19-F1/AC-S2: unreadable process evidence remains ambiguous. CLI
    stop quarantines and retains both slots rather than treating a missing
    scan as proof that the complete tree exited."""
    monkeypatch.setenv("SCOPEPILOT_WORKER_SANDBOX", "off")
    (runner, attempt_id, handle, supervisor_pid, supervisor_ident,
     workdir) = _start_cancel_race_attempt(
        env, tmp_path, "acct-f1-ambiguous")
    original_read_proc_table = runners._read_proc_table

    def unreadable():
        raise RuntimeError("injected unreadable proc evidence")

    monkeypatch.setattr(runners, "_read_proc_table", unreadable)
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
    finally:
        monkeypatch.setattr(
            runners, "_read_proc_table", original_read_proc_table)
        try:
            runner.cancel(handle)
        except Exception:
            pass
        child_file = os.path.join(workdir, "race-child.pid")
        if os.path.exists(child_file):
            with open(child_file) as f:
                child_pid = int(f.read().strip())
            _kill_verified_pid(child_pid, _proc_identity(child_pid))
        _kill_verified_pid(supervisor_pid, supervisor_ident)


@pytest.mark.unit
def test_m19_f3_unit_rejects_relative_path_entry(tmp_path, monkeypatch):
    """M19-F3/T2: a relative PATH entry is cwd-dependent and is rejected
    before the worker cwd or sandbox is entered; no process is spawned."""
    monkeypatch.setenv("PATH", "bin:/usr/bin:/bin")
    runner = LocalRunner(str(tmp_path / "local.json"))

    with pytest.raises(RuntimeError, match="relative or empty"):
        runner.start({"attempt_id": "att-f3-relpath", "task_id": "t",
                      "task_revision": 1, "launcher": "true"})

    assert runner._load()["handles"] == {}


@pytest.mark.unit
def test_m19_f3_unit_rejects_empty_path_entry(tmp_path, monkeypatch):
    """M19-F3/T2: an empty PATH element means cwd on execvp and fails
    closed exactly like a spelled relative entry."""
    monkeypatch.setenv("PATH", "/usr/bin::/bin")
    runner = LocalRunner(str(tmp_path / "local.json"))

    with pytest.raises(RuntimeError, match="relative or empty"):
        runner.start({"attempt_id": "att-f3-emptypath", "task_id": "t",
                      "task_revision": 1, "launcher": "true"})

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
        runner.start({"attempt_id": "att-f3-writablepath", "task_id": "t",
                      "task_revision": 1, "cwd": str(workdir),
                      "launcher": "true"})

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
        runner.start({"attempt_id": "att-f3-relpath-real", "task_id": "t",
                      "task_revision": 1, "cwd": str(workdir),
                      "launcher": "tool"})

    time.sleep(0.05)
    assert not (workdir / "f3-path-result").exists()
    assert runner._load()["handles"] == {}


def _fake_spawn(monkeypatch, spawned):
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
    _fake_spawn(monkeypatch, spawned)
    runner = LocalRunner(str(tmp_path / "local.json"))

    runner.start({"attempt_id": "att-f3-pathbind", "task_id": "t",
                  "task_revision": 1, "launcher": "tool"})

    assert spawned["argv"][-1] == os.path.realpath(tool)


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
    _fake_spawn(monkeypatch, spawned)
    runner = LocalRunner(str(tmp_path / "local.json"))

    runner.start({"attempt_id": "att-f3-relexe", "task_id": "t",
                  "task_revision": 1, "cwd": str(workdir),
                  "launcher": "./tool"})

    assert spawned["argv"][-1] == os.path.realpath(launchroot / "tool")
    assert spawned["argv"][-1] != os.path.realpath(workdir / "tool")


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

    runner.start({"attempt_id": f"att-f3-real-{sandboxed}",
                  "task_id": "t", "task_revision": 1,
                  "cwd": str(workdir), "launcher": "./tool",
                  "sandbox_ro_paths": [str(launchroot)]})

    result = workdir / "f3-result"
    _wait_for(str(result))
    assert result.read_text() == "correct"
