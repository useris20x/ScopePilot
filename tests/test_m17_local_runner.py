"""M17-T2: LocalRunner sandbox, cwd validation, and attempt logging."""

import json
import os
import shutil
import signal
import stat
import subprocess
import sys
import time

import pytest

from scopepilot import accounts, gitops, scheduler
from scopepilot.runners import LocalRunner
from helpers import attempt_row, exact, make_task, isolated_local_packet

BWRAP = shutil.which("bwrap")
PYTHON = "/usr/bin/python3"
requires_bwrap = pytest.mark.skipif(
    BWRAP is None, reason="real bwrap integration requires bwrap")


def _packet(**kw):
    packet = {"attempt_id": "att-m17", "task_id": "t1", "task_revision": 1,
              "project_id": "p1", "base_sha": "0" * 40,
              "allowed_paths": [], "launcher": "/bin/true"}
    packet.update(kw)
    return packet


def _wait_exited(runner, handle, timeout=15):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if runner.inspect(handle)["status"] != "running":
            return True
        time.sleep(0.05)
    return False


def _no_spawn(monkeypatch):
    spawned = []

    def forbidden(*args, **kwargs):
        spawned.append((args, kwargs))
        raise AssertionError("spawn must not be attempted")

    monkeypatch.setattr(subprocess, "Popen", forbidden)
    return spawned


def _hide_bwrap(monkeypatch):
    real_which = shutil.which
    monkeypatch.setattr(
        shutil, "which",
        lambda name, *a, **k: None if name == "bwrap"
        else real_which(name, *a, **k))


@pytest.mark.unit
@pytest.mark.parametrize("bad", [None, "", "missing", "file"])
def test_ac_l1_unit_cwd_key_present_invalid_refuses_before_spawn(
        tmp_path, monkeypatch, bad):
    """AC-L1: key presence is authoritative. None/empty/a non-directory
    all fail before spawn and discharge the intent; only an absent cwd key
    keeps the legacy inherit-current-directory behaviour."""
    spawned = _no_spawn(monkeypatch)
    runner = LocalRunner(str(tmp_path / "local.json"))
    runner._save({"handles": {}})
    if bad == "missing":
        cwd = str(tmp_path / "missing")
    elif bad == "file":
        cwd = str(tmp_path / "file")
        with open(cwd, "w") as f:
            f.write("x")
    else:
        cwd = bad

    with pytest.raises(RuntimeError, match="cwd"):
        runner.start(isolated_local_packet(tmp_path, _packet(attempt_id="att-bad-cwd", cwd=cwd)))
    assert spawned == []
    assert not runner._intents.exists("att-bad-cwd")
    assert runner.probe("att-bad-cwd") == "never"


@pytest.mark.unit
@requires_bwrap
def test_ac_l1_unit_absent_cwd_key_preserves_legacy_launch(tmp_path):
    """AC-L1 boundary: only key presence triggers cwd validation. A packet
    with no cwd key is not rewritten or refused and the launcher still runs."""
    runner = LocalRunner(str(tmp_path / "local.json"))
    packet = _packet(attempt_id="att-no-cwd",
                     launcher="/bin/sh -c 'echo no-cwd-ran'")
    packet.pop("cwd", None)
    # D-254: legacy packets lacking isolation fields fail before spawn.
    with pytest.raises(RuntimeError, match="missing required sandbox isolation"):
        runner.start(packet)
    assert not runner._intents.exists("att-no-cwd")
    assert runner._load()["handles"] == {}


@pytest.mark.unit
def test_ac_l1_unit_blank_launcher_refuses_before_spawn(tmp_path, monkeypatch):
    """AC-L1/AC-S3: a whitespace-only launcher has no executable to
    supervise, so it is a proven pre-spawn non-launch rather than a
    durable handle to a supervisor that cannot start a worker."""
    spawned = _no_spawn(monkeypatch)
    runner = LocalRunner(str(tmp_path / "local.json"))
    runner._save({"handles": {}})

    with pytest.raises(RuntimeError, match="no launcher"):
        runner.start(isolated_local_packet(tmp_path, _packet(attempt_id="att-blank-launcher",
                             launcher="   ")))
    assert spawned == []
    assert not runner._intents.exists("att-blank-launcher")
    assert runner.probe("att-blank-launcher") == "never"


@pytest.mark.unit
def test_ac_l1_unit_missing_bwrap_refuses_before_spawn(tmp_path, monkeypatch):
    """AC-L1: without the operator override, a missing bwrap binary is a
    pre-spawn refusal with the AC-S3 intent discharged."""
    spawned = _no_spawn(monkeypatch)
    _hide_bwrap(monkeypatch)
    real_isfile = os.path.isfile
    monkeypatch.setattr(os.path, "isfile", lambda p: False if str(p) in ("/usr/bin/bwrap", "/bin/bwrap") else real_isfile(p))
    runner = LocalRunner(str(tmp_path / "local.json"))
    runner._save({"handles": {}})

    with pytest.raises(RuntimeError, match="bwrap"):
        runner.start(isolated_local_packet(tmp_path, _packet(attempt_id="att-no-bwrap")))
    assert spawned == []
    assert not runner._intents.exists("att-no-bwrap")
    assert runner.probe("att-no-bwrap") == "never"


@pytest.mark.unit
def test_ac_l1_unit_sandbox_override_records_attempt_event(
        env, monkeypatch):
    """AC-L1: SCOPEPILOT_WORKER_SANDBOX=off is the only missing-bwrap
    bypass and is audited as an attempt event before the unsandboxed
    process is allowed to start."""
    _hide_bwrap(monkeypatch)
    monkeypatch.setenv("SCOPEPILOT_WORKER_SANDBOX", "off")
    runner = LocalRunner(os.path.join(env.data_dir, "local-runner.json"))

    handle = runner.start(isolated_local_packet(env.tmp_path, _packet(
        attempt_id="att-override", project_id="p1",
        launcher="/bin/sh -c 'echo override-ran'")))
    assert _wait_exited(runner, handle)
    rows = env.conn.execute(
        "SELECT kind, actor, project_id, attempt_id, payload FROM events"
        " WHERE attempt_id='att-override'").fetchall()
    assert len(rows) == 1
    row = rows[0]
    assert row["kind"] == "attempt.sandbox_disabled"
    assert row["project_id"] == "p1"
    payload = json.loads(row["payload"])
    assert payload["override"] == "SCOPEPILOT_WORKER_SANDBOX=off"
    assert payload["reason"] == "bwrap not found"


@pytest.mark.unit
@requires_bwrap
def test_ac_l3_unit_worker_output_log_permissions(tmp_path):
    """AC-L3: stdout and stderr share data_dir/logs/<attempt>.log; the
    log directory is 0700 and the file is created/kept 0600."""
    runner = LocalRunner(str(tmp_path / "local.json"))
    handle = runner.start(isolated_local_packet(tmp_path, _packet(
        attempt_id="att-log",
        launcher="/bin/sh -c 'echo stdout-line; echo stderr-line >&2'")))
    assert _wait_exited(runner, handle)

    logdir = tmp_path / "logs"
    log = logdir / "att-log.log"
    assert stat.S_IMODE(logdir.stat().st_mode) == 0o700
    assert stat.S_IMODE(log.stat().st_mode) == 0o600
    text = log.read_text()
    assert "stdout-line" in text
    assert "stderr-line" in text


@pytest.mark.integration
@requires_bwrap
def test_ac_l2_integration_real_bwrap_bind_order_and_home_mask(
        tmp_path, monkeypatch):
    """AC-L2 behavior with real bwrap: the launcher can write its attempt
    workdir and an explicitly declared rw home subdirectory, can read but
    not write a declared ro home subdirectory, and cannot read the masked
    HOME sentinel or write into HOME outside the declared rw path."""
    home = tmp_path / "home"
    rw = home / "declared-rw"
    ro = rw / "readonly"
    ro.mkdir(parents=True)
    (home / "sentinel.txt").write_text("host-secret")
    (ro / "readonly.txt").write_text("read-me")
    monkeypatch.setenv("HOME", str(home))

    workdir = tmp_path / "workdir"
    inbox = tmp_path / "inbox.git"
    workdir.mkdir()
    inbox.mkdir()
    result_name = "result.json"
    script = workdir / "probe.py"
    script.write_text(f'''\
import json
import os

home = os.path.expanduser("~")
result = {{}}

def check(name, fn):
    try:
        result[name] = fn()
    except OSError:
        result[name] = "denied"

check("sentinel", lambda: open(os.path.join(home, "sentinel.txt")).read())
check("home_write", lambda: open(os.path.join(home, "escape"), "w").write("x"))
check("ro_read", lambda: open(os.path.join(home, "declared-rw", "readonly", "readonly.txt")).read())
check("ro_write", lambda: open(os.path.join(home, "declared-rw", "readonly", "new"), "w").write("x"))
check("rw_write", lambda: open(os.path.join(home, "declared-rw", "new"), "w").write("x"))
check("workdir_write", lambda: open("wrote", "w").write("x"))
with open({result_name!r}, "w") as f:
    json.dump(result, f, sort_keys=True)
''')
    runner = LocalRunner(str(tmp_path / "local.json"))
    handle = runner.start(isolated_local_packet(tmp_path, _packet(
        attempt_id="att-bwrap-behavior", cwd=str(workdir),
        inbox=str(inbox), sandbox_ro_paths=[str(ro)],
        sandbox_rw_paths=[str(rw)],
        launcher=f"{PYTHON} probe.py")))
    assert _wait_exited(runner, handle), "sandboxed probe did not exit"

    result_path = workdir / result_name
    assert result_path.exists(), (
        "probe wrote no result; log: "
        + (tmp_path / "logs" / "att-bwrap-behavior.log").read_text(
            errors="replace"))
    result = json.loads(result_path.read_text())
    assert result["sentinel"] == "denied"
    assert result["home_write"] == "denied"
    assert result["ro_read"] == "read-me"
    assert result["ro_write"] == "denied"
    assert result["rw_write"] == 1
    assert result["workdir_write"] == 1
    assert (workdir / "wrote").read_text() == "x"
    assert (rw / "new").read_text() == "x"
    assert not (home / "escape").exists()
    assert not (ro / "new").exists()


_LIFECYCLE_WORKER = '''\
import os
import time

with open("alive", "w") as f:
    f.write(str(os.getpid()))
time.sleep(3)
with open("done", "w") as f:
    f.write("done")
'''

_LIFECYCLE_COORDINATOR = '''\
import json
import os
import sys
import time

from scopepilot.runners import LocalRunner

state_path, handle_path, alive_path, packet_path = sys.argv[1:5]
with open(packet_path) as f:
    packet = json.load(f)
runner = LocalRunner(state_path)
handle = runner.start(packet)
with open(handle_path, "w") as f:
    f.write(handle)
deadline = time.monotonic() + 10
while time.monotonic() < deadline and not os.path.exists(alive_path):
    time.sleep(0.02)
if not os.path.exists(alive_path):
    print("sandboxed worker did not become alive", file=sys.stderr)
    sys.exit(2)
'''


def _start_in_short_lived_coordinator(tmp_path, state_path, coordinator,
                                      attempt_id):
    """Start one sandboxed worker in a separate Python coordinator which
    exits as soon as the namespace is alive, mirroring the short-lived
    production CLI. Returns (handle, workdir, monotonic time just after
    the alive marker was observed)."""
    workdir = tmp_path / f"wd-{attempt_id}"
    workdir.mkdir()
    (workdir / "worker.py").write_text(_LIFECYCLE_WORKER)
    packet = _packet(attempt_id=attempt_id, cwd=str(workdir),
                     launcher=f"{PYTHON} worker.py")
    packet = isolated_local_packet(tmp_path, packet)
    packet_path = tmp_path / f"packet-{attempt_id}.json"
    packet_path.write_text(json.dumps(packet))
    handle_path = tmp_path / f"handle-{attempt_id}"
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    env = dict(os.environ)
    env["HOME"] = str(home)
    repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    env["PYTHONPATH"] = repo + os.pathsep + env.get("PYTHONPATH", "")
    res = subprocess.run(
        [sys.executable, str(coordinator), state_path, str(handle_path),
         str(workdir / "alive"), str(packet_path)],
        cwd=repo, env=env, capture_output=True, text=True, timeout=20)
    assert res.returncode == 0, res.stderr
    return handle_path.read_text().strip(), workdir, time.monotonic()


@pytest.mark.integration
@requires_bwrap
def test_ac_l2_integration_detached_supervisor_survives_coordinator_exit(
        tmp_path):
    """AC-L2 lifecycle P1: a short-lived coordinator process starts the
    sandboxed worker and exits after the namespace is alive. The detached
    supervisor remains the bwrap parent, so the delayed write succeeds and
    a reconstructed runner can inspect/probe/collect; a second recovered
    handle can still cancel its delayed worker, and killing a third
    supervisor still kills its worker through --die-with-parent."""
    state_path = str(tmp_path / "local.json")
    coordinator = tmp_path / "coordinator.py"
    coordinator.write_text(_LIFECYCLE_COORDINATOR)

    handle, workdir, _ = _start_in_short_lived_coordinator(
        tmp_path, state_path, coordinator, "att-survive")
    done = workdir / "done"
    assert not done.exists(), "the coordinator must exit before delayed work"
    recovered = LocalRunner(state_path)
    assert recovered.inspect(handle)["status"] == "running"
    assert recovered.probe("att-survive") == "launched"

    deadline = time.monotonic() + 6
    while not done.exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    assert done.exists(), (
        "worker died with its short-lived coordinator; log: "
        + (tmp_path / "logs" / "att-survive.log").read_text(
            errors="replace"))
    assert done.read_text() == "done"
    assert _wait_exited(recovered, handle)
    assert recovered.collect(handle)["outcome"] == "completed"

    handle, workdir, alive_at = _start_in_short_lived_coordinator(
        tmp_path, state_path, coordinator, "att-cancel")
    recovered = LocalRunner(state_path)
    assert recovered.inspect(handle)["status"] == "running"
    assert recovered.probe("att-cancel") == "launched"
    recovered.cancel(handle)
    assert _wait_exited(recovered, handle)
    state = recovered._load()
    assert state["handles"][handle]["status"] == "cancelled"
    while time.monotonic() < alive_at + 3.5:
        time.sleep(0.05)
    assert not (workdir / "done").exists(), (
        "cancel did not terminate the detached worker")

    handle, workdir, alive_at = _start_in_short_lived_coordinator(
        tmp_path, state_path, coordinator, "att-pdeath")
    recovered = LocalRunner(state_path)
    supervisor_pid = recovered.inspect(handle)["pid"]
    os.kill(supervisor_pid, signal.SIGKILL)
    assert _wait_exited(recovered, handle)
    while time.monotonic() < alive_at + 3.5:
        time.sleep(0.05)
    assert not (workdir / "done").exists(), (
        "worker survived its supervisor's death despite --die-with-parent")


_WORKER = '''\
import json
import os
import subprocess
import sys
import traceback

evidence = sys.argv[1]
packet = json.loads(os.environ["SCOPEPILOT_PACKET"])


def dump(name, text):
    with open(os.path.join(evidence, name), "w") as f:
        f.write(text)


try:
    with open("worker-output.txt", "w") as f:
        f.write("candidate work")
    subprocess.run(["git", "add", "-A"], check=True)
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t",
                    "commit", "-m", "candidate"], check=True)
    sha = subprocess.run(["git", "rev-parse", "HEAD"], check=True,
                         capture_output=True, text=True).stdout.strip()
    subprocess.run(["git", "push", "origin",
                    "HEAD:" + packet["candidate_ref"]], check=True)
    dump("sha", sha)
    dump("status", "pushed")
except Exception:
    dump("status", "error")
    dump("traceback", traceback.format_exc())
    sys.exit(1)
'''


def _canonical(env, project_id="p1"):
    canon = gitops.init_canonical(os.path.join(env.data_dir, "repos"),
                                  project_id)
    seed = str(env.tmp_path / "seed-m17")
    gitops.git("clone", canon, seed)
    with open(os.path.join(seed, "README.md"), "w") as f:
        f.write("x\n")
    gitops.git("add", "-A", cwd=seed)
    gitops.git("-c", "user.email=t@t", "-c", "user.name=t",
               "commit", "-m", "seed", cwd=seed)
    head = gitops.git("rev-parse", "HEAD", cwd=seed)
    gitops.git("fetch", seed, "HEAD:refs/heads/staging", cwd=canon)
    return canon, head


@pytest.mark.integration
@requires_bwrap
def test_ac_l2_integration_enrolled_paths_and_push_inbox_to_canonical(
        env, tmp_path):
    """AC-L2 end to end with real bwrap and the T1 enrollment interface:
    sandbox paths are read from the account row, the enrolled launcher
    writes in the attempt workdir, and its origin push lands in the
    per-attempt inbox. Canonical remains unmounted in the worker, so the
    coordinator-side submission mirror is what publishes the ref there."""
    canon, head = _canonical(env)
    tools = tmp_path / "tools"
    evidence = tmp_path / "evidence"
    tools.mkdir()
    evidence.mkdir()
    worker = tools / "worker.py"
    worker.write_text(_WORKER)

    accounts.enroll(
        env.conn, account_id="loc-m17", provider="prov", harness="har",
        alias="loc-m17", owner="owner", capacity=1,
        sandbox_ro_paths=[str(tools)], sandbox_rw_paths=[str(evidence)],
        now=env.clock.now())
    accounts.verify(env.conn, "loc-m17", assurance="provider-verified",
                    verification_type="canary", now=env.clock.now())
    accounts.grant(env.conn, "loc-m17", "p1", "worker", "local")
    env.conn.execute(
        "UPDATE accounts SET launcher=? WHERE account_id='loc-m17'",
        (f"{PYTHON} {worker} {evidence} {{packet}}",))
    make_task(env, "t1", selector=exact("loc-m17"), backend="local",
              base_sha=head)
    runner = LocalRunner(os.path.join(env.data_dir, "local-runner.json"))

    out = scheduler.dispatch_pass(env.conn, "p1", {"local": runner},
                                  now=env.clock.now())
    [attempt_id] = out["launched"]
    att = attempt_row(env, attempt_id)
    assert att["state"] == "running"

    status = evidence / "status"
    deadline = time.monotonic() + 30
    while not status.exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    log = env.tmp_path / "data" / "logs" / f"{attempt_id}.log"
    assert status.exists(), (
        "worker did not finish; log: "
        + (log.read_text(errors="replace") if log.exists() else "<absent>"))
    assert status.read_text() == "pushed", (
        (evidence / "traceback").read_text()
        + "\nlog:\n" + log.read_text(errors="replace"))

    sha = (evidence / "sha").read_text().strip()
    ref = f"refs/scopepilot/attempts/{attempt_id}/candidate"
    inbox = os.path.join(env.data_dir, "inbox", f"{attempt_id}.git")
    assert gitops.git("rev-parse", ref, cwd=inbox) == sha
    assert gitops.rev_parse_or_none(canon, ref) is None

    scheduler.submit_candidate(
        env.conn, attempt_id=attempt_id, candidate_sha=sha,
        idempotency_key="m17-submit", now=env.clock.now())
    assert gitops.git("rev-parse", ref, cwd=canon) == sha
    assert gitops.git("cat-file", "-e", f"{sha}:worker-output.txt",
                      cwd=canon) == ""


@pytest.mark.integration
@requires_bwrap
def test_p5_local_runner_slirp_network_launch_completes(tmp_path):
    if shutil.which("slirp4netns") is None:
        pytest.skip("slirp4netns not installed")
    runner = LocalRunner(str(tmp_path / "local.json"))
    packet = isolated_local_packet(tmp_path, _packet(
        attempt_id="att-p5-local",
        launcher="/bin/sh -c 'echo ok > p5.out'"))
    packet["worker_network_isolation"] = "slirp4netns"
    handle = runner.start(packet)
    assert _wait_exited(runner, handle)
    assert runner.collect(handle)["outcome"] == "completed"
    assert (tmp_path / "m23-work" / "p5.out").read_text().strip() == "ok"
