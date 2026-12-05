"""M21 catalog LocalRunner launch isolation and model substitution tests.

Fake executables and isolated temporary HOME/PATH/data dirs only; no real
provider CLI, account home or credential file is invoked or read.
"""

import json
import os
import shlex
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

from scopepilot import accounts, cli, gitops, policy, sandbox, scheduler
from scopepilot.runners import LocalRunner, _pid_alive
from helpers import attempt_row, exact, make_account, make_project, make_task


def _write_exe(path: Path, body: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body)
    path.chmod(0o755)
    return path


class _FakeProc:
    pid = 424242

    def poll(self):
        return None


def _extract_supervisor_bwrap(argv):
    import scopepilot.runners as runners_mod
    if "--" not in argv:
        return None
    i = argv.index("--") + 1
    if list(argv[i + 1:i + 4]) != ["-I", "-S", "-c"] or argv[i + 4] != runners_mod._LOCAL_SUPERVISOR_SCRIPT:
        return None
    child = list(argv[i + 16:])
    return child if child and os.path.basename(str(child[0])) == "bwrap" else None


def _mock_scope(monkeypatch):
    def enter(self, proc, attempt_id, unit, **kwargs):
        return {"scope_unit": unit, "cgroup_path": "/sys/fs/cgroup/" + unit,
                "cgroup_inode": [1, 2], "scope_invocation_id": "test"}
    monkeypatch.setattr(LocalRunner, "_await_scope_entry", enter)
    monkeypatch.setattr(LocalRunner, "_authorize_launch", staticmethod(lambda fd, path: os.close(fd)))


def _capture_bwrap_popen(monkeypatch):
    """Capture the bwrap argv inside the scope-bound supervisor launch."""
    import scopepilot.runners as runners_mod
    real_popen = runners_mod.subprocess.Popen
    calls = []
    def spy(argv, *args, **kwargs):
        child = _extract_supervisor_bwrap(argv)
        if child is not None:
            calls.append(child)
            return _FakeProc()
        return real_popen(argv, *args, **kwargs)
    _mock_scope(monkeypatch)
    monkeypatch.setattr(runners_mod.subprocess, "Popen", spy)
    return calls


def _proc_matches(marker: str):
    """Return live non-zombie (pid, cmdline) pairs carrying `marker`."""
    hits = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        pid = int(entry)
        try:
            with open(f"/proc/{pid}/stat") as sf:
                state = sf.read().rsplit(")", 1)[1].split()[0]
            if state == "Z":
                continue
            with open(f"/proc/{pid}/cmdline", "rb") as cf:
                cmd = cf.read().replace(b"\0", b" ").decode(
                    "utf-8", errors="replace")
        except OSError:
            continue
        if marker in cmd:
            hits.append((pid, cmd))
    return hits


def _proc_children(parent_pid: int):
    """Return live non-zombie child pids of `parent_pid` from /proc."""
    children = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        pid = int(entry)
        try:
            with open(f"/proc/{pid}/stat") as sf:
                parts = sf.read().rsplit(")", 1)[1].split()
            state, ppid = parts[0], int(parts[1])
        except (OSError, IndexError, ValueError):
            continue
        if state != "Z" and ppid == parent_pid:
            children.append(pid)
    return children


def _legacy_shared_network(env, project_id="p1"):
    env.conn.execute(
        "UPDATE projects SET policy=? WHERE project_id=?",
        (json.dumps({"worker_network_isolation": "shared"}), project_id))


def _setup_canonical_repo(env, tmp_path, project_id="p1"):
    canon = gitops.init_canonical(
        os.path.join(env.data_dir, "repos"), project_id)
    seed = str(tmp_path / f"seed-{project_id}")
    gitops.git("clone", canon, seed)
    (Path(seed) / "README.md").write_text("seed\n")
    gitops.git("add", "-A", cwd=seed)
    gitops.git("-c", "user.email=t@t", "-c", "user.name=t",
               "commit", "-m", "seed", cwd=seed)
    base_sha = gitops.git("rev-parse", "HEAD", cwd=seed)
    gitops.git("fetch", seed, "HEAD:refs/heads/staging", cwd=canon)
    return canon, base_sha


def _child_argv(bwrap_argv):
    i = bwrap_argv.index("--chdir")
    return bwrap_argv[i + 2:]


def _setenv(bwrap_argv):
    out = {}
    for i, arg in enumerate(bwrap_argv[:-2]):
        if arg == "--setenv":
            out[bwrap_argv[i + 1]] = bwrap_argv[i + 2]
    return out


def _rw_binds(bwrap_argv):
    out = []
    for i, arg in enumerate(bwrap_argv[:-2]):
        if arg == "--bind":
            out.append((bwrap_argv[i + 1], bwrap_argv[i + 2]))
    return out


def _catalog_fixture(tmp_path, monkeypatch, *, model=None, launcher=None,
                     catalog_updates=None):
    """A complete valid direct-Runner packet plus its fake executable."""
    host_home = tmp_path / "host-home"
    bindir = tmp_path / "bin"
    worktree = tmp_path / "worktree"
    inbox = tmp_path / "inbox.git"
    account_home = tmp_path / "account-home"
    codex_home = tmp_path / "codex-home"
    for d in (host_home, bindir, worktree, inbox, account_home, codex_home):
        d.mkdir(parents=True, exist_ok=True)
    exe = bindir / "fakeagy"
    if not exe.exists():
        _write_exe(exe, "#!/bin/sh\nexit 0\n")
    monkeypatch.setenv("HOME", str(host_home))
    monkeypatch.setenv(
        "PATH", str(bindir) + os.pathsep + os.environ.get("PATH", ""))

    catalog = {
        "agent_id": "agy",
        "account_id": "agy-test",
        "env": {
            "HOME": str(account_home),
            "CODEX_HOME": str(codex_home),
        },
        "sandbox_rw_paths": [str(account_home), str(codex_home)],
        "models": {
            "free-model": {"paid": False, "status": "available"},
            "sonar-model": {"paid": False, "status": "available"},
            "paid-model": {"paid": True, "status": "available"},
        },
        "default_model": "free-model",
        "live_models": ["free-model", "sonar-model", "paid-model"],
        "signed_out": False,
        "authorized_projected_usd": 0.0,
    }
    for key, value in (catalog_updates or {}).items():
        if key == "models" and isinstance(value, dict):
            catalog["models"].update(value)
        else:
            catalog[key] = value
    packet = {
        "attempt_id": "att-m21",
        "account_id": "agy-test",
        "task_id": "t1",
        "task_revision": 1,
        "base_sha": None,
        "allowed_paths": [],
        "cwd": str(worktree),
        "inbox": str(inbox),
        "launcher": launcher or "fakeagy --model {model} --print {packet}",
        "catalog": catalog,
        "worker_network_isolation": "shared",
    }
    if model is not None:
        packet["model"] = model
    return packet, exe, account_home, codex_home


@pytest.mark.unit
def test_m21_f1_unit_plain_start_without_sandbox_profile_refused_before_popen(
        tmp_path, monkeypatch):
    """M21-F1: a plain local start with no isolated cwd/inbox/catalog
    sandbox profile is refused before Popen; the pre-spawn refusal leaves
    honest AC-S3 'never' evidence rather than ambiguity."""
    calls = _capture_bwrap_popen(monkeypatch)
    runner = LocalRunner(str(tmp_path / "local.json"))
    runner._save({"handles": {}})

    with pytest.raises(RuntimeError, match="missing required sandbox isolation"):
        runner.start({"attempt_id": "plain", "launcher": "sleep 30"})

    assert calls == []
    assert runner.probe("plain") == "never"


@pytest.mark.unit
def test_m21_f2_unit_catalog_launch_bwrap_model_env_and_rw(
        tmp_path, monkeypatch):
    """M21-F2/AC-C2 unit: the real local launch argv is a bwrap sandbox;
    the default free model replaces {model}, and catalog HOME/CODEX_HOME
    plus declared rw paths are represented in the sandbox argv."""
    packet, exe, account_home, codex_home = _catalog_fixture(
        tmp_path, monkeypatch)
    runner = LocalRunner(str(tmp_path / "local.json"))
    calls = []
    intent_at_spawn = []

    # Record the AC-S3 ordering at the exact spawn boundary.
    import scopepilot.runners as runners_mod
    real_popen = runners_mod.subprocess.Popen

    def spy(argv, *args, **kwargs):
        bwrap_argv = _extract_supervisor_bwrap(argv)
        if bwrap_argv is not None:
            calls.append(bwrap_argv)
            intent_at_spawn.append(runner._intents.exists("att-m21"))
            return _FakeProc()
        return real_popen(argv, *args, **kwargs)

    _mock_scope(monkeypatch)
    monkeypatch.setattr(runners_mod.subprocess, "Popen", spy)
    handle = runner.start(packet)

    assert handle == "local-att-m21"
    assert intent_at_spawn == [True]
    argv0 = os.path.realpath(shutil.which("bwrap"))
    (argv,) = calls
    assert os.path.realpath(argv[0]) == argv0
    assert "--die-with-parent" in argv
    child = _child_argv(argv)
    assert child[0] == os.path.realpath(exe)
    assert child[child.index("--model") + 1] == "free-model"
    assert "{model}" not in child
    env = _setenv(argv)
    assert env["HOME"] == str(account_home)
    assert env["CODEX_HOME"] == str(codex_home)
    assert json.loads(env["SCOPEPILOT_PACKET"])["attempt_id"] == "att-m21"
    binds = _rw_binds(argv)
    assert (str(account_home), str(account_home)) in binds
    assert (str(codex_home), str(codex_home)) in binds


@pytest.mark.unit
def test_ac_c6_unit_explicit_selected_model_replaces_default(
        tmp_path, monkeypatch):
    """AC-C6: an authorized explicit account model wins over the catalog
    default in the real child argv."""
    packet, _exe, _account_home, _codex_home = _catalog_fixture(
        tmp_path, monkeypatch, model="sonar-model")
    calls = _capture_bwrap_popen(monkeypatch)
    LocalRunner(str(tmp_path / "local.json")).start(packet)
    child = _child_argv(calls[0])
    assert child[child.index("--model") + 1] == "sonar-model"


@pytest.mark.unit
@pytest.mark.parametrize("updates,match", [
    ({"signed_out": True}, "signed-out"),
    ({"live_models": ["sonar-model"]}, "unavailable"),
    ({"models": {"free-model": {"paid": False, "status": "unavailable"}}},
     "unavailable"),
    ({"default_model": "paid-model"}, "paid model.*zero spend"),
    ({"default_model": None}, "no default model"),
])
def test_ac_c6_unit_signed_out_unavailable_paid_or_defaultless_model_refused(
        tmp_path, monkeypatch, updates, match):
    """AC-C6/M21-F2: signed-out, unavailable, uncatalogued-default and
    paid-at-zero-spend models all fail closed before Popen."""
    packet, _exe, _home, _codex = _catalog_fixture(
        tmp_path, monkeypatch, catalog_updates=updates)
    calls = _capture_bwrap_popen(monkeypatch)
    with pytest.raises(RuntimeError, match=match):
        LocalRunner(str(tmp_path / "local.json")).start(packet)
    assert calls == []


@pytest.mark.unit
def test_m21_f1_unit_catalog_wrapper_symlink_dependency_root_is_bound(
        tmp_path, monkeypatch):
    """M21-F1 production shape: a wrapper executable may invoke another
    symlinked CLI in the same bin leaf; the dependency's executable leaf
    is included read-only without binding a broad install prefix."""
    from scopepilot import sandbox
    bindir = tmp_path / "bin"
    depbin = tmp_path / "dep-install" / "bin"
    bindir.mkdir()
    depbin.mkdir(parents=True)
    wrapper = _write_exe(bindir / "fakeagy", "#!/bin/sh\nexit 0\n")
    dep = _write_exe(depbin / "dep", "#!/bin/sh\nexit 0\n")
    os.symlink(dep, bindir / "dep")
    monkeypatch.setenv("PATH", str(bindir))

    roots, bins = sandbox._exec_roots((str(wrapper),))

    assert os.path.realpath(depbin) in roots
    assert os.path.realpath(tmp_path / "dep-install") not in roots
    assert os.path.realpath(bindir) in bins


@pytest.mark.unit
def test_ac_c6_unit_paid_model_launches_only_with_positive_authorization(
        tmp_path, monkeypatch):
    """AC-C6 consistency: spend-bearing catalog models are not globally
    banned — a packet carrying the scheduler's positive projected-spend
    authorization may use one."""
    packet, _exe, _home, _codex = _catalog_fixture(
        tmp_path, monkeypatch, model="paid-model",
        catalog_updates={"authorized_projected_usd": 0.05})
    calls = _capture_bwrap_popen(monkeypatch)
    LocalRunner(str(tmp_path / "local.json")).start(packet)
    child = _child_argv(calls[0])
    assert child[child.index("--model") + 1] == "paid-model"


@pytest.mark.unit
def test_m21_f2_unit_catalog_env_unknown_or_credential_refused_before_spawn(
        tmp_path, monkeypatch):
    """M21-F2: the controlled catalog env extension does not become a
    caller-extensible or credential-carrying environment channel."""
    packet, _exe, _home, _codex = _catalog_fixture(tmp_path, monkeypatch)
    packet["catalog"]["env"]["OPENAI_API_KEY"] = "sk-" + "x" * 20
    calls = _capture_bwrap_popen(monkeypatch)
    with pytest.raises(RuntimeError, match="outside the fixed catalog"):
        LocalRunner(str(tmp_path / "local.json")).start(packet)
    assert calls == []

    packet, _exe, _home, _codex = _catalog_fixture(tmp_path, monkeypatch)
    packet["catalog"]["env"]["CODEX_HOME"] = "/tmp/api_key = abcdef"
    with pytest.raises(RuntimeError, match="credential material"):
        LocalRunner(str(tmp_path / "local2.json")).start(packet)
    assert calls == []


@pytest.mark.integration
def test_ac_c2_ac_c5_integration_discovered_catalog_account_launch_is_sandboxed(
        env, tmp_path, monkeypatch, capsys):
    """AC-C2/AC-C5/M21-F1 integration: discover enrolls a fake agy catalog
    account, scheduler dispatches it through the real LocalRunner, and the
    process actually handed to Popen is bwrap carrying the catalog model,
    account HOME and declared rw mount."""
    original_path = os.environ.get("PATH", "")
    real_git = shutil.which("git", path=original_path)
    real_bwrap = shutil.which("bwrap", path=original_path)
    assert real_git and real_bwrap

    home = tmp_path / "home"
    bindir = tmp_path / "bin"
    agy_home = home / ".agy-accounts" / "andrius.daranda"
    for d in (home, bindir, agy_home):
        d.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("PATH", str(bindir))
    os.symlink(real_git, bindir / "git")
    os.symlink(real_bwrap, bindir / "bwrap")
    _write_exe(
        bindir / "agy",
        "#!/bin/sh\n"
        'if [ "$1" = "models" ]; then\n'
        '  printf "gemini-4-hydrogen-low\\tLow\\n"\n'
        '  printf "gemini-4-hydrogen-medium\\tMedium\\n"\n'
        '  printf "gemini-4-hydrogen-high\\tHigh\\n"\n'
        '  printf "gemini-4-hydrogen-xhigh\\tXHigh\\n"\n'
        '  printf "gemini-4-hydrogen-sonar\\tSonar\\n"\n'
        "  exit 0\n"
        "fi\n"
        "exit 0\n")

    make_project(env, "p1")
    _legacy_shared_network(env)
    scheduler.ensure_worker_slots(env.conn, 2)
    canon = gitops.init_canonical(os.path.join(env.data_dir, "repos"), "p1")
    seed = str(tmp_path / "seed")
    gitops.git("clone", canon, seed)
    (Path(seed) / "README.md").write_text("seed\n")
    gitops.git("add", "-A", cwd=seed)
    gitops.git("-c", "user.email=t@t", "-c", "user.name=t",
               "commit", "-m", "seed", cwd=seed)
    base_sha = gitops.git("rev-parse", "HEAD", cwd=seed)
    gitops.git("fetch", seed, "HEAD:refs/heads/staging", cwd=canon)

    assert cli.main(["--data-dir", env.data_dir, "account", "discover",
                     "--enroll", "--project", "p1"]) == 0
    discovered = json.loads(capsys.readouterr().out)
    assert "agy-andrius.daranda" in discovered["enrolled"]
    # D-246: catalog agy accounts start disabled until owner evidence enables them.
    assert env.conn.execute(
        "SELECT enabled FROM accounts WHERE account_id='agy-andrius.daranda'"
    ).fetchone()["enabled"] == 0
    assert cli.main([
        "--data-dir", env.data_dir, "account", "enable",
        "--id", "agy-andrius.daranda", "--owner-evidence",
        "D-246 test: fake agy mount smoke verified"]) == 0
    capsys.readouterr()
    meta = accounts.get_catalog_meta(env.conn, "agy-andrius.daranda")
    assert meta["env"]["HOME"].endswith(".agy-accounts/andrius.daranda")

    make_task(env, "t-catalog-worker",
              selector=exact("agy-andrius.daranda"), backend="local",
              base_sha=base_sha)
    runner = LocalRunner(str(tmp_path / "local-runner.json"))
    calls = _capture_bwrap_popen(monkeypatch)
    out = scheduler.dispatch_pass(
        env.conn, "p1", {"local": runner}, now=env.clock.now(),
        policy=policy.load_policy())

    assert out["waiting"] == []
    (attempt_id,) = out["launched"]
    assert attempt_row(env, attempt_id)["account_id"] == "agy-andrius.daranda"
    (argv,) = calls
    assert os.path.realpath(argv[0]) == os.path.realpath(real_bwrap)
    child = _child_argv(argv)
    assert os.path.basename(child[0]) == "agy"
    assert child[child.index("--model") + 1] == "gemini-4-hydrogen-high"
    assert "{model}" not in child
    env_vars = _setenv(argv)
    assert env_vars["HOME"] == str(agy_home)
    assert (str(agy_home), str(agy_home)) in _rw_binds(argv)


@pytest.mark.integration
def test_m21_f1_integration_fake_provider_runs_inside_bwrap_and_sees_account_env(
        tmp_path, monkeypatch):
    """M21-F1/F2 end-to-end at the process boundary: a fake provider runs
    under bwrap and observes the scrubbed catalog env, not host env; its
    argv contains the substituted free model and no placeholder."""
    host_home = tmp_path / "host-home"
    bindir = tmp_path / "bin"
    worktree = tmp_path / "worktree"
    inbox = tmp_path / "inbox.git"
    account_home = tmp_path / "account-home"
    codex_home = tmp_path / "codex-home"
    for d in (host_home, bindir, worktree, inbox, account_home, codex_home):
        d.mkdir(parents=True, exist_ok=True)
    env_capture = account_home / "env.capture"
    argv_capture = account_home / "argv.capture"
    secret_capture = account_home / "secret.capture"
    host_secret = host_home / "provider-token"
    host_secret.write_text("MARK-host-secret")
    _write_exe(
        bindir / "fakeagy",
        "#!/bin/sh\n"
        f"{{ printf 'HOME=%s\\n' \"$HOME\"; "
        f"printf 'CODEX_HOME=%s\\n' \"$CODEX_HOME\"; "
        f"printf 'HOST_LEAK_TEST=%s\\n' \"$HOST_LEAK_TEST\"; }} "
        f"> {shlex.quote(str(env_capture))}\n"
        "i=0\n"
        f"for a in \"$@\"; do printf 'arg%s=%s\\n' \"$i\" \"$a\"; "
        "i=$((i + 1)); done "
        f"> {shlex.quote(str(argv_capture))}\n"
        f"(cat {shlex.quote(str(host_secret))} 2>/dev/null || true) "
        f"> {shlex.quote(str(secret_capture))}\n")
    monkeypatch.setenv("HOME", str(host_home))
    monkeypatch.setenv(
        "PATH", str(bindir) + os.pathsep + os.environ.get("PATH", ""))
    monkeypatch.setenv("HOST_LEAK_TEST", "host-value")
    packet, _exe, _ah, _ch = _catalog_fixture(tmp_path, monkeypatch)
    packet["attempt_id"] = "att-real"
    packet["cwd"] = str(worktree)
    packet["inbox"] = str(inbox)
    packet["launcher"] = "fakeagy --model {model} --print {packet}"
    packet["catalog"]["env"] = {
        "HOME": str(account_home), "CODEX_HOME": str(codex_home)}
    packet["catalog"]["sandbox_rw_paths"] = [str(account_home), str(codex_home)]

    runner = LocalRunner(str(tmp_path / "local.json"))
    handle = runner.start(packet)
    deadline = time.time() + 5
    while time.time() < deadline and runner.inspect(handle)["status"] != "exited":
        time.sleep(0.05)

    assert runner.inspect(handle)["status"] == "exited", "fake provider did not finish"
    assert env_capture.exists(), "fake provider did not write inside its rw account home"
    assert secret_capture.exists(), "fake provider did not finish its capture"
    env_lines = env_capture.read_text().splitlines()
    assert f"HOME={account_home}" in env_lines
    assert f"CODEX_HOME={codex_home}" in env_lines
    assert "HOST_LEAK_TEST=" in env_lines
    argv_lines = argv_capture.read_text().splitlines()
    assert "arg1=free-model" in argv_lines
    assert not any("{model}" in line for line in argv_lines)
    assert "MARK-host-secret" not in secret_capture.read_text()
    assert runner.inspect(handle)["status"] in {"running", "exited"}


@pytest.mark.unit
def test_m21_unit_manual_profile_rejects_extra_rw_paths_or_unauthorized_model(
        tmp_path, monkeypatch):
    """Manual non-catalog profile cannot widen rw paths or bypass model auth."""
    packet, _exe, account_home, _codex = _catalog_fixture(
        tmp_path, monkeypatch, model="free-model")
    inbox_home = Path(packet["inbox"]) / "home"
    calls = _capture_bwrap_popen(monkeypatch)

    bad_rw = json.loads(json.dumps(packet))
    bad_rw["catalog"] = {
        "agent_id": None, "manual": True,
        "env": {"HOME": str(inbox_home)},
        "sandbox_rw_paths": [str(account_home)],
        "models": {}, "default_model": None,
    }
    with pytest.raises(RuntimeError, match="extra rw paths"):
        LocalRunner(str(tmp_path / "l1.json")).start(bad_rw)

    bad_model = json.loads(json.dumps(packet))
    bad_model["catalog"] = {
        "agent_id": None, "manual": True,
        "env": {"HOME": str(inbox_home)},
        "sandbox_rw_paths": [],
        "models": {}, "default_model": None,
        "authorized_model": "other-model",
    }
    with pytest.raises(RuntimeError, match="not authorized"):
        LocalRunner(str(tmp_path / "l2.json")).start(bad_model)

    bad_home = json.loads(json.dumps(packet))
    bad_home.pop("model", None)
    bad_home["launcher"] = "fakeagy --print {packet}"
    bad_home["catalog"] = {
        "agent_id": None, "manual": True,
        "env": {"HOME": str(account_home)},
        "sandbox_rw_paths": [],
        "models": {}, "default_model": None,
    }
    with pytest.raises(RuntimeError, match="proper subdirectory"):
        LocalRunner(str(tmp_path / "l3.json")).start(bad_home)
    assert calls == []


@pytest.mark.unit
def test_m21_unit_ac_s3_supervisor_intent_durability(tmp_path, monkeypatch):
    """AC-S3 durability holds for LocalRunner's detached supervisor launch."""
    import scopepilot.runners as runners_mod

    packet, _exe, _ah, _ch = _catalog_fixture(tmp_path, monkeypatch)
    runner = LocalRunner(str(tmp_path / "local.json"))
    runner._save({"handles": {}})

    # 1. OSError from Popen proves non-spawn and discharges intent + attempt dir
    def no_spawn(*_a, **_k):
        raise OSError("EAGAIN")

    monkeypatch.setattr(runners_mod.subprocess, "Popen", no_spawn)
    with pytest.raises(OSError):
        runner.start(packet)
    assert runner.probe("att-m21") == "never"
    assert not os.path.exists(
        os.path.join(runner._attempts_dir, "att-m21"))

    # 2. Non-OSError from Popen preserves 'unknown' intent
    def ambiguous(*_a, **_k):
        raise RuntimeError("spawn outcome unknown")

    monkeypatch.setattr(runners_mod.subprocess, "Popen", ambiguous)
    with pytest.raises(RuntimeError, match="spawn outcome unknown"):
        runner.start(packet)
    assert runner.probe("att-m21") == "unknown"


@pytest.mark.unit
def test_m21_unit_reconstructed_cancel_pid_reuse_guard(tmp_path):
    """AC-1/F3: reconstructed LocalRunner.cancel never signals a reused or
    unverifiable stranger PID."""
    stranger = subprocess.Popen(["sleep", "60"])
    try:
        state_path = tmp_path / "local.json"
        r1 = LocalRunner(str(state_path))
        r1._save({"handles": {"local-reused": {
            "attempt_id": "reused", "account_id": "agy-test",
            "pid": stranger.pid, "pgid": stranger.pid,
            "proc_identity": ["boot-x", "1"],
            "status": "running"}}})
        # D-228: a reused root PID cannot establish that descendants died.
        with pytest.raises(RuntimeError, match="termination unverified"):
            r1.cancel("local-reused")
        assert stranger.poll() is None
        assert r1.inspect("local-reused")["status"] == "unknown"

        r1._save({"handles": {"local-unverifiable": {
            "attempt_id": "unverifiable", "account_id": "agy-test",
            "pid": stranger.pid, "pgid": stranger.pid,
            "proc_identity": None, "status": "running"}}})
        with pytest.raises(RuntimeError, match="verify termination"):
            r1.cancel("local-unverifiable")
        assert stranger.poll() is None
    finally:
        stranger.kill()
        stranger.wait()


@pytest.mark.integration
@pytest.mark.parametrize("payload_cmd", [
    "sh -c 'sleep 30' _ {marker}",
    "sh -c 'trap \"\" TERM; sleep 30' _ {marker}",
])
def test_m21_integration_cancel_kills_supervisor_bwrap_and_sleep_payload(
        tmp_path, monkeypatch, payload_cmd):
    """Lead F1/cancel regression: after LocalRunner.cancel(handle), neither the
    stored supervisor process nor the inner bwrap / sleep payload survives."""
    marker = f"m21_cancel_probe_{os.getpid()}_{int(time.time() * 1000)}"
    packet, _exe, _ah, _ch = _catalog_fixture(
        tmp_path, monkeypatch,
        launcher=payload_cmd.format(marker=marker))
    packet["attempt_id"] = "att-cancel"
    packet.pop("model", None)

    runner = LocalRunner(str(tmp_path / "local.json"))
    handle = runner.start(packet)
    sup_pid = runner.inspect(handle)["pid"]
    try:
        assert not runner._intents.exists("att-cancel")
        assert runner.probe("att-cancel") == "launched"
        assert runner.inspect(handle)["status"] == "running"

        # Wait until the sandboxed sh + child sleep are both visible in /proc.
        deadline = time.monotonic() + 5.0
        payload_hits = []
        child_pids = []
        while time.monotonic() < deadline:
            payload_hits = [
                (pid, cmd) for pid, cmd in _proc_matches(marker)
                if pid != sup_pid
            ]
            child_pids = [
                c for pid, _ in payload_hits for c in _proc_children(pid)
            ]
            if payload_hits and child_pids:
                break
            time.sleep(0.05)
        assert payload_hits, "sandboxed payload did not start"
        assert child_pids, "inner sleep child did not start"

        runner.cancel(handle)
        assert runner.inspect(handle)["status"] == "exited"
        assert not _pid_alive(sup_pid)
        assert runner.collect(handle)["outcome"] == "permanent_failure"

        # Allow brief kernel namespace reaping, then assert ZERO live processes.
        gone_deadline = time.monotonic() + 2.0
        while time.monotonic() < gone_deadline:
            rem_marker = _proc_matches(marker)
            rem_children = [p for p in child_pids if _pid_alive(p)]
            if not rem_marker and not rem_children:
                break
            time.sleep(0.05)
        assert _proc_matches(marker) == []
        assert [p for p in child_pids if _pid_alive(p)] == []
    finally:
        for pid, _ in _proc_matches(marker):
            try:
                os.kill(pid, 9)
            except OSError:
                pass


@pytest.mark.integration
def test_m21_integration_worker_survives_coordinator_exit_and_reconstructed_cancel(
        tmp_path, monkeypatch):
    """Coordinator death/exit leaves the detached supervisor + sandboxed
    worker alive for crash recovery, and a reconstructed LocalRunner can
    inspect and cancel the entire process tree."""
    marker = f"m21_coord_survive_{os.getpid()}_{int(time.time() * 1000)}"
    packet, _exe, _ah, _ch = _catalog_fixture(
        tmp_path, monkeypatch,
        launcher=f"python3 -c 'import time; time.sleep(30)' {marker}")
    packet["attempt_id"] = "att-coord"
    packet.pop("model", None)
    state_path = str(tmp_path / "local.json")

    coord_code = (
        "import json, sys\n"
        "from scopepilot.runners import LocalRunner\n"
        "runner = LocalRunner(sys.argv[1])\n"
        "handle = runner.start(json.loads(sys.argv[2]))\n"
        "print(handle, flush=True)\n"
    )
    coord = subprocess.run(
        [sys.executable, "-c", coord_code, state_path, json.dumps(packet)],
        capture_output=True, text=True, check=True)
    handle = coord.stdout.strip()

    try:
        r2 = LocalRunner(state_path)
        assert r2.probe("att-coord") == "launched"
        info = r2.inspect(handle)
        assert info["status"] == "running"
        sup_pid = info["pid"]
        assert _pid_alive(sup_pid)

        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if any(pid != sup_pid for pid, _ in _proc_matches(marker)):
                break
            time.sleep(0.05)
        assert any(pid != sup_pid for pid, _ in _proc_matches(marker))

        r2.cancel(handle)
        assert r2.inspect(handle)["status"] == "exited"
        assert not _pid_alive(sup_pid)
        assert _proc_matches(marker) == []
    finally:
        for pid, _ in _proc_matches(marker):
            try:
                os.kill(pid, 9)
            except OSError:
                pass


@pytest.mark.integration
def test_m21_integration_ac_s3_real_spawn_handle_save_failure_keeps_intent(
        tmp_path, monkeypatch):
    """AC-S3 crash point with real supervisor spawn: if _save fails after
    Popen (or dir fsync fails after replace), intent keeps supervisor pid
    and probe() never reports 'never' while the child may live."""
    import scopepilot.runners as runners_mod

    marker = f"m21_acs3_savefail_{os.getpid()}_{int(time.time() * 1000)}"
    packet, _exe, _ah, _ch = _catalog_fixture(
        tmp_path, monkeypatch,
        launcher=f"python3 -c 'import time; time.sleep(30)' {marker}")
    packet["attempt_id"] = "att-savefail"
    packet.pop("model", None)

    # Case 1: _save raises before durable state reaches disk -> probe == 'unknown'
    state_path1 = str(tmp_path / "local1.json")
    r1 = LocalRunner(state_path1)
    r1._save({"handles": {}})

    def boom(_state):
        raise RuntimeError("handle persist failed")

    r1._save = boom
    sup_pid1 = None
    try:
        with pytest.raises(RuntimeError, match="persist failed"):
            r1.start(packet)
        assert r1._intents.exists("att-savefail")
        rec1 = json.loads(
            Path(r1._intents._path("att-savefail")).read_text())
        sup_pid1 = rec1["pid"]
        assert _pid_alive(sup_pid1)
        assert LocalRunner(state_path1).probe("att-savefail") == "unknown"
    finally:
        if sup_pid1:
            try:
                os.kill(sup_pid1, 9)
            except OSError:
                pass

    # Case 2: _fsync_dir fails after os.replace -> intent stays & probe != 'never'
    state_path2 = str(tmp_path / "local2.json")
    r2 = LocalRunner(state_path2)
    os.makedirs(r2._intents.dir, exist_ok=True)
    state_dir = os.path.realpath(tmp_path)
    real_fsd = runners_mod._fsync_dir

    def fail_state_dir(path):
        if os.path.realpath(path) == state_dir:
            raise OSError("dir fsync failed")
        return real_fsd(path)

    monkeypatch.setattr(runners_mod, "_fsync_dir", fail_state_dir)
    sup_pid2 = None
    try:
        with pytest.raises(OSError, match="dir fsync failed"):
            r2.start(dict(packet, attempt_id="att-fsyncfail"))
        assert r2._intents.exists("att-fsyncfail")
        rec2 = json.loads(
            Path(r2._intents._path("att-fsyncfail")).read_text())
        sup_pid2 = rec2["pid"]
        assert _pid_alive(sup_pid2)
        assert LocalRunner(state_path2).probe("att-fsyncfail") != "never"
    finally:
        if sup_pid2:
            try:
                os.kill(sup_pid2, 9)
            except OSError:
                pass
        for pid, _ in _proc_matches(marker):
            try:
                os.kill(pid, 9)
            except OSError:
                pass


@pytest.mark.integration
def test_m21_integration_manual_non_catalog_scheduler_dispatch_is_sandboxed(
        env, tmp_path, monkeypatch):
    """Correction item 2: manual/legacy local accounts with no catalog metadata
    still dispatch inside bwrap with HOME=<inbox>/home and zero extra rw
    paths when a canonical workspace exists, refuse {model} without an
    authorized model, and refuse when no canonical workspace exists."""
    original_path = os.environ.get("PATH", "")
    real_git = shutil.which("git", path=original_path)
    real_bwrap = shutil.which("bwrap", path=original_path)
    assert real_git and real_bwrap

    host_home = tmp_path / "host-home"
    bindir = tmp_path / "bin"
    host_home.mkdir(parents=True, exist_ok=True)
    bindir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("HOME", str(host_home))
    monkeypatch.setenv("PATH", str(bindir))
    os.symlink(real_git, bindir / "git")
    os.symlink(real_bwrap, bindir / "bwrap")
    fakecli = _write_exe(bindir / "fakecli", "#!/bin/sh\nexit 0\n")

    make_project(env, "p1")
    _legacy_shared_network(env)
    scheduler.ensure_worker_slots(env.conn, 4)
    make_account(env, "manual-l1", grants=[("p1", "worker", "local")])
    env.conn.execute("UPDATE accounts SET launcher=? WHERE account_id='manual-l1'",
                     ("fakecli --print {packet}",))
    assert accounts.get_catalog_meta(env.conn, "manual-l1") is None

    # 1. Without a canonical repo, launch refuses before Popen and releases slot.
    make_task(env, "t-nocanon", selector=exact("manual-l1"), backend="local")
    runner = LocalRunner(str(tmp_path / "manual-local.json"))
    runner._save({"handles": {}})
    calls = _capture_bwrap_popen(monkeypatch)
    out0 = scheduler.dispatch_pass(
        env.conn, "p1", {"local": runner}, now=env.clock.now())
    assert out0["launched"] == []
    assert ("t-nocanon", "launch-failed") in out0["waiting"]
    assert calls == []

    # Create canonical repo and verify manual dispatch runs sandboxed.
    _canon, base_sha = _setup_canonical_repo(env, tmp_path, "p1")
    make_task(env, "t-manual-ok", selector=exact("manual-l1"),
              backend="local", base_sha=base_sha)
    out1 = scheduler.dispatch_pass(
        env.conn, "p1", {"local": runner}, now=env.clock.now())
    assert out1["launched"], out1
    att_id = out1["launched"][0]
    (bwrap_argv,) = calls
    assert os.path.realpath(bwrap_argv[0]) == os.path.realpath(real_bwrap)
    expected_inbox = os.path.realpath(
        os.path.join(env.data_dir, "inbox", f"{att_id}.git"))
    expected_home = os.path.join(expected_inbox, "home")
    assert _setenv(bwrap_argv)["HOME"] == expected_home
    binds = _rw_binds(bwrap_argv)
    assert len(binds) == 2
    assert (expected_inbox, expected_inbox) in binds
    assert os.path.realpath(_child_argv(bwrap_argv)[0]) == os.path.realpath(
        fakecli)

    # Free the slot from t-manual-ok before the next dispatch checks.
    scheduler.stop_attempt(
        env.conn, att_id, now=env.clock.now(), runner=runner)

    # 2. Manual launcher requiring {model} with NO explicit model refuses.
    calls.clear()
    env.conn.execute("UPDATE accounts SET launcher=? WHERE account_id='manual-l1'",
                     ("fakecli --model {model} --print {packet}",))
    make_task(env, "t-manual-need-model", selector=exact("manual-l1"),
              backend="local", base_sha=base_sha)
    out2 = scheduler.dispatch_pass(
        env.conn, "p1", {"local": runner}, now=env.clock.now())
    assert out2["launched"] == []
    assert ("t-manual-need-model", "launch-failed") in out2["waiting"]
    assert calls == []

    # 3. Manual launcher requiring {model} WITH an authorized explicit model succeeds.
    env.conn.execute("UPDATE tasks SET status='closed' WHERE task_id IN "
                     "('t-nocanon', 't-manual-need-model')")
    pol = policy.load_policy()
    pol.models["manual-free"] = policy.ModelPolicy(paid=False)
    make_task(env, "t-manual-auth-model",
              selector={"mode": "exact", "id": "manual-l1",
                        "model": "manual-free"},
              backend="local", base_sha=base_sha)
    out3 = scheduler.dispatch_pass(
        env.conn, "p1", {"local": runner}, now=env.clock.now(), policy=pol)
    assert out3["launched"], out3
    (bwrap_argv3,) = calls
    child3 = _child_argv(bwrap_argv3)
    assert child3[child3.index("--model") + 1] == "manual-free"
    assert "{model}" not in child3


@pytest.mark.integration
def test_m21_integration_manual_non_catalog_real_bwrap_execution_and_cancel(
        env, tmp_path, monkeypatch):
    """End-to-end real bwrap dispatch of a manual non-catalog local account:
    runs inside bwrap, sees HOME=<inbox>/home (not host HOME), cannot read
    host secrets, and cancels cleanly."""
    host_home = tmp_path / "host-home"
    bindir = tmp_path / "bin"
    host_home.mkdir(parents=True, exist_ok=True)
    bindir.mkdir(parents=True, exist_ok=True)
    (host_home / "secret.txt").write_text("TOPSECRET")
    marker = f"m21_manual_real_{os.getpid()}_{int(time.time() * 1000)}"
    _write_exe(
        bindir / "fakemanual",
        "#!/bin/sh\n"
        'printf "HOME=%s\\n" "$HOME" > "$HOME/observed.txt"\n'
        '(cat ' + shlex.quote(str(host_home / "secret.txt"))
        + ' 2>/dev/null || true) >> "$HOME/observed.txt"\n'
        f"exec /bin/sh -c 'sleep 30' _ {marker}\n")
    monkeypatch.setenv("HOME", str(host_home))
    monkeypatch.setenv(
        "PATH", str(bindir) + os.pathsep + os.environ.get("PATH", ""))

    make_project(env, "p1")
    _legacy_shared_network(env)
    scheduler.ensure_worker_slots(env.conn, 2)
    _canon, base_sha = _setup_canonical_repo(env, tmp_path, "p1")
    make_account(env, "manual-real", grants=[("p1", "worker", "local")])
    env.conn.execute("UPDATE accounts SET launcher=? WHERE account_id='manual-real'",
                     ("fakemanual --print {packet}",))
    make_task(env, "t-manual-real", selector=exact("manual-real"),
              backend="local", base_sha=base_sha)

    runner = LocalRunner(str(tmp_path / "manual-real.json"))
    out = scheduler.dispatch_pass(
        env.conn, "p1", {"local": runner}, now=env.clock.now())
    assert out["launched"], out
    att_id = out["launched"][0]
    handle = attempt_row(env, att_id)["external_handle"]
    expected_home = Path(os.path.realpath(
        os.path.join(env.data_dir, "inbox", f"{att_id}.git", "home")))
    observed = expected_home / "observed.txt"

    try:
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and not observed.exists():
            time.sleep(0.05)
        assert observed.exists(), "manual worker never ran inside bwrap"
        text = observed.read_text()
        assert f"HOME={expected_home}" in text
        assert "TOPSECRET" not in text

        runner.cancel(handle)
        assert runner.inspect(handle)["status"] == "exited"
        assert _proc_matches(marker) == []
    finally:
        for pid, _ in _proc_matches(marker):
            try:
                os.kill(pid, 9)
            except OSError:
                pass


@pytest.mark.unit
def test_m21_sandbox_r2_f1_unit_home_or_root_executable_binds_file_only_and_keeps_local_bin(
        tmp_path, monkeypatch):
    """M21-SANDBOX-R2-F1 unit: a launcher directly under $HOME, its ancestor,
    or `/` never binds that directory read-only; it binds only the executable
    file (or its non-HOME resolved install dir), while preserving ~/.local/bin."""
    from scopepilot import sandbox

    home = tmp_path / "home"
    local_bin = home / ".local" / "bin"
    local_share = home / ".local" / "share"
    install_bin = tmp_path / "install" / "bin"
    wt = tmp_path / "wt"
    inbox = tmp_path / "inbox.git"
    inbox_home = inbox / "home"
    for d in (home, local_bin, local_share, install_bin, wt, inbox, inbox_home):
        d.mkdir(parents=True, exist_ok=True)
    (home / "secret.txt").write_text("SECRET")
    (local_share / "creds.json").write_text("CREDS")

    # 1. Regular executable directly under $HOME -> file bind only, never $HOME.
    home_exe = _write_exe(home / "directtool", "#!/bin/sh\nexit 0\n")
    monkeypatch.setenv("HOME", str(home))
    roots, ro_files, symlinks, bins = sandbox._exec_mounts((str(home_exe),))
    assert os.path.realpath(home) not in roots
    assert os.path.realpath(home_exe) in ro_files
    assert os.path.realpath(tmp_path) not in roots

    argv = sandbox.sandbox_argv(
        str(wt), str(inbox), {"HOME": str(inbox_home)},
        extra_tools=(str(home_exe),))
    ro_binds = [
        (argv[i + 1], argv[i + 2])
        for i, a in enumerate(argv[:-2]) if a == "--ro-bind"
    ]
    assert (os.path.realpath(home), os.path.realpath(home)) not in ro_binds
    assert (os.path.realpath(home_exe), os.path.realpath(home_exe)) in ro_binds

    # 2. Symlink directly under $HOME -> resolved install dir only, never $HOME.
    real_inst_exe = _write_exe(install_bin / "symtool", "#!/bin/sh\nexit 0\n")
    home_link = home / "symtool"
    os.symlink(real_inst_exe, home_link)
    roots2, ro_files2, symlinks2, _bins2 = sandbox._exec_mounts((str(home_link),))
    assert os.path.realpath(home) not in roots2
    assert os.path.realpath(install_bin) in roots2
    assert os.path.realpath(tmp_path / "install") not in roots2
    assert (os.path.realpath(real_inst_exe),
            os.path.join(os.path.realpath(home), "symtool")) in symlinks2
    assert os.path.realpath(real_inst_exe) not in ro_files2

    # 3. Executable in ancestor of $HOME -> file bind only, never ancestor.
    anc_exe = _write_exe(tmp_path / "anctool", "#!/bin/sh\nexit 0\n")
    roots3, ro_files3, _sym3, _bins3 = sandbox._exec_mounts((str(anc_exe),))
    assert os.path.realpath(tmp_path) not in roots3
    assert os.path.realpath(anc_exe) in ro_files3

    # 4. `/` is always rejected as a broad root.
    assert sandbox._is_broad_exec_root(os.sep, os.path.realpath(home)) is True

    # 5. Legitimate ~/.local/bin leaf behavior is preserved without ~/.local/share.
    local_exe = _write_exe(local_bin / "localtool", "#!/bin/sh\nexit 0\n")
    roots4, ro_files4, _sym4, _bins4 = sandbox._exec_mounts((str(local_exe),))
    assert os.path.realpath(local_bin) in roots4
    assert os.path.realpath(home) not in roots4
    assert os.path.realpath(home / ".local") not in roots4
    assert os.path.realpath(local_share) not in roots4
    assert ro_files4 == set()


@pytest.mark.integration
def test_m21_sandbox_r2_f1_integration_home_executable_real_bwrap_hides_unrelated_home(
        tmp_path, monkeypatch):
    """M21-SANDBOX-R2-F1 integration: a fake launcher directly under fake
    HOME runs inside real bwrap without exposing unrelated HOME files, while
    a legitimate ~/.local/bin launcher also works without exposing share."""
    home = tmp_path / "host-home"
    local_bin = home / ".local" / "bin"
    local_share = home / ".local" / "share"
    worktree = tmp_path / "worktree"
    inbox = tmp_path / "inbox.git"
    account_home = tmp_path / "acct-home"
    for d in (home, local_bin, local_share, worktree, inbox, account_home):
        d.mkdir(parents=True, exist_ok=True)
    (home / "secret.txt").write_text("TOPSECRET_HOME")
    ssh_dir = home / ".ssh"
    ssh_dir.mkdir()
    (ssh_dir / "id_rsa").write_text("PRIVATE_KEY")
    (local_share / "auth.json").write_text("SHARE_SECRET")

    capture = account_home / "probe.txt"
    home_tool = _write_exe(
        home / "hometool",
        "#!/bin/sh\n"
        "{\n"
        f"  test -e {shlex.quote(str(home / 'secret.txt'))} && echo LEAK_HOME || echo NO_HOME\n"
        f"  test -e {shlex.quote(str(ssh_dir / 'id_rsa'))} && echo LEAK_SSH || echo NO_SSH\n"
        "  echo TOOL_RAN\n"
        f"}} > {shlex.quote(str(capture))}\n")
    local_tool = _write_exe(
        local_bin / "localtool",
        "#!/bin/sh\n"
        "{\n"
        f"  test -e {shlex.quote(str(local_share / 'auth.json'))} && echo LEAK_SHARE || echo NO_SHARE\n"
        "  echo LOCAL_BIN_RAN\n"
        f"}} > {shlex.quote(str(account_home / 'local.txt'))}\n")

    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv(
        "PATH",
        f"{home}{os.pathsep}{local_bin}{os.pathsep}{os.environ.get('PATH', '')}")

    packet, _exe, _ah, _ch = _catalog_fixture(
        tmp_path, monkeypatch, launcher=f"{home_tool.name} --print {{packet}}")
    packet["attempt_id"] = "att-r2f1-home"
    packet["cwd"] = str(worktree)
    packet["inbox"] = str(inbox)
    packet["catalog"]["env"] = {"HOME": str(account_home)}
    packet["catalog"]["sandbox_rw_paths"] = [str(account_home)]

    runner = LocalRunner(str(tmp_path / "local.json"))
    runner.start(packet)
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline and not capture.exists():
        time.sleep(0.05)
    assert capture.exists()
    text = capture.read_text()
    assert "TOOL_RAN" in text
    assert "NO_HOME" in text and "LEAK_HOME" not in text
    assert "NO_SSH" in text and "LEAK_SSH" not in text

    packet2 = json.loads(json.dumps(packet))
    packet2["attempt_id"] = "att-r2f1-localbin"
    packet2["launcher"] = f"{local_tool.name} --print {{packet}}"
    runner.start(packet2)
    local_out = account_home / "local.txt"
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline and not local_out.exists():
        time.sleep(0.05)
    assert local_out.exists()
    ltext = local_out.read_text()
    assert "LOCAL_BIN_RAN" in ltext
    assert "NO_SHARE" in ltext and "LEAK_SHARE" not in ltext


@pytest.mark.unit
@pytest.mark.parametrize("launcher_tpl,updates,match", [
    ("fakeagy --print {packet}",
     {"default_model": "paid-model"}, "paid model.*zero spend"),
    ("fakeagy --print {packet}",
     {"models": {"free-model": {"paid": False, "tier": "unknown", "status": "available"}}},
     "unknown tier"),
    ("fakeagy --print {packet}",
     {"models": {"free-model": {"paid": False, "status": "unavailable"}}},
     "unavailable"),
    ("fakeagy --print {packet}",
     {"live_models": ["sonar-model"]}, "unavailable"),
    ("fakeagy --print {packet}",
     {"default_model": "uncatalogued-model"}, "not offered"),
    ("fakeagy --print {packet}",
     {"default_model": None}, "no authorized model"),
    ("fakeagy --print {packet}",
     {"signed_out": True}, "signed-out"),
    ("fakeagy --model paid-model --print {packet}",
     {}, "cannot be proven authorized"),
    ("fakeagy --model=paid-model --print {packet}",
     {}, "cannot be proven authorized"),
    ("fakeagy -m unknown-hardcoded --print {packet}",
     {}, "cannot be proven authorized"),
    ("fakeagy --model",
     {}, "trailing model flag"),
])
def test_m21_sandbox_r2_f2_unit_no_placeholder_validates_implicit_and_hardcoded_models(
        tmp_path, monkeypatch, launcher_tpl, updates, match):
    """M21-SANDBOX-R2-F2 unit: launchers without {model} still validate the
    catalog's implicit default_model and fail closed when any hard-coded model
    cannot be proven authorized at zero spend."""
    packet, _exe, _ah, _ch = _catalog_fixture(
        tmp_path, monkeypatch, launcher=launcher_tpl, catalog_updates=updates)
    calls = _capture_bwrap_popen(monkeypatch)
    with pytest.raises(RuntimeError, match=match):
        LocalRunner(str(tmp_path / "local.json")).start(packet)
    assert calls == []


@pytest.mark.unit
def test_m21_sandbox_r2_f2_unit_authorized_hardcoded_local_ollama_rule(
        tmp_path, monkeypatch):
    """M21-SANDBOX-R2-F2 unit: exact hard-coded authorization rule allows
    agents.local's `-m ollama/<default_model>-32k` when provider='ollama' and
    the catalog model is free/available, and refuses mismatched explicit/evil models."""
    packet, _exe, _ah, _ch = _catalog_fixture(
        tmp_path, monkeypatch,
        launcher="fakeagy run --agent local-worker -m ollama/qwen3.5:9b-32k --print {packet}",
        catalog_updates={
            "agent_id": "local",
            "provider": "ollama",
            "default_model": "qwen3.5:9b",
            "live_models": None,
            "models": {
                "qwen3.5:9b": {"paid": False, "tier": "free", "status": "available"},
            },
        })
    calls = _capture_bwrap_popen(monkeypatch)
    LocalRunner(str(tmp_path / "local.json")).start(packet)
    assert len(calls) == 1

    # Explicit packet model disagreeing with hard-coded -m refuses before Popen.
    bad_packet = json.loads(json.dumps(packet))
    bad_packet["attempt_id"] = "att-mismatch"
    bad_packet["catalog"]["models"]["other-free"] = {
        "paid": False, "tier": "free", "status": "available"}
    bad_packet["model"] = "other-free"
    with pytest.raises(RuntimeError, match="cannot be proven authorized"):
        LocalRunner(str(tmp_path / "local2.json")).start(bad_packet)
    assert len(calls) == 1

    # Hard-coded -m without matching provider refuses before Popen.
    no_prov = json.loads(json.dumps(packet))
    no_prov["attempt_id"] = "att-noprov"
    no_prov["catalog"].pop("provider", None)
    with pytest.raises(RuntimeError, match="cannot be proven authorized"):
        LocalRunner(str(tmp_path / "local3.json")).start(no_prov)
    assert len(calls) == 1


@pytest.mark.integration
def test_m21_sandbox_r2_f2_integration_scheduler_local_implicit_and_override_refused(
        env, tmp_path, monkeypatch, capsys):
    """M21-SANDBOX-R2-F2 integration: catalog `local` (no {model}, hard-coded
    `-m ollama/qwen3.5:9b-32k`) succeeds when free, and refuses before Popen
    when an override marks its implicit default paid or hard-codes an unverified model."""
    original_path = os.environ.get("PATH", "")
    real_git = shutil.which("git", path=original_path)
    real_bwrap = shutil.which("bwrap", path=original_path)
    assert real_git and real_bwrap

    home = tmp_path / "home"
    bindir = tmp_path / "bin"
    op_cfg = home / ".config" / "opencode"
    op_data = home / ".local" / "share" / "opencode"
    for d in (home, bindir, op_cfg, op_data):
        d.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("PATH", str(bindir))
    os.symlink(real_git, bindir / "git")
    os.symlink(real_bwrap, bindir / "bwrap")
    _write_exe(bindir / "opencode", "#!/bin/sh\nexit 0\n")

    make_project(env, "p1")
    _legacy_shared_network(env)
    scheduler.ensure_worker_slots(env.conn, 4)
    _canon, base_sha = _setup_canonical_repo(env, tmp_path, "p1")

    assert cli.main(["--data-dir", env.data_dir, "account", "discover",
                     "--enroll", "--project", "p1"]) == 0
    capsys.readouterr()

    runner = LocalRunner(str(tmp_path / "local-runner.json"))
    calls = _capture_bwrap_popen(monkeypatch)
    pol = policy.load_policy(data_dir=env.data_dir)

    # 1. Valid free packaged `local` account launches inside bwrap.
    make_task(env, "t-local-ok", selector=exact("local"), backend="local",
              base_sha=base_sha)
    env.conn.execute("UPDATE tasks SET risk='C' WHERE task_id='t-local-ok'")
    out_ok = scheduler.dispatch_pass(
        env.conn, "p1", {"local": runner}, now=env.clock.now(), policy=pol)
    assert len(out_ok["launched"]) == 1
    assert len(calls) == 1
    scheduler.stop_attempt(
        env.conn, out_ok["launched"][0], now=env.clock.now(), runner=runner)

    # 2. Override marks qwen3.5:9b paid -> refused before Popen at zero spend.
    calls.clear()
    (Path(env.data_dir) / "agents.toml").write_text(
        '[agents.local.models."qwen3.5:9b"]\n'
        'tier = "paid"\n'
        "paid = true\n")
    assert cli.main(["--data-dir", env.data_dir, "account", "discover",
                     "--enroll", "--project", "p1"]) == 0
    capsys.readouterr()
    make_task(env, "t-local-paid", selector=exact("local"), backend="local",
              base_sha=base_sha)
    env.conn.execute("UPDATE tasks SET risk='C' WHERE task_id='t-local-paid'")
    out_paid = scheduler.dispatch_pass(
        env.conn, "p1", {"local": runner}, now=env.clock.now(),
        policy=policy.load_policy(data_dir=env.data_dir))
    assert out_paid["launched"] == []
    assert ("t-local-paid", "launch-failed") in out_paid["waiting"]
    assert calls == []

    # 3. Override restores free default_model but hard-codes an unverified -m model.
    env.conn.execute("UPDATE tasks SET status='closed' WHERE task_id='t-local-paid'")
    (Path(env.data_dir) / "agents.toml").write_text(
        '[agents.local]\n'
        'argv = ["opencode", "run", "-m", "openai/paid-sneaky", "{packet}"]\n')
    assert cli.main(["--data-dir", env.data_dir, "account", "discover",
                     "--enroll", "--project", "p1"]) == 0
    capsys.readouterr()
    make_task(env, "t-local-hardcoded", selector=exact("local"),
              backend="local", base_sha=base_sha)
    env.conn.execute("UPDATE tasks SET risk='C' WHERE task_id='t-local-hardcoded'")
    out_hc = scheduler.dispatch_pass(
        env.conn, "p1", {"local": runner}, now=env.clock.now(),
        policy=policy.load_policy(data_dir=env.data_dir))
    assert out_hc["launched"] == []
    assert ("t-local-hardcoded", "launch-failed") in out_hc["waiting"]
    assert calls == []


@pytest.mark.unit
def test_m21_sandbox_r2_f3_unit_supervisor_uses_real_pid_and_exact_inner_identity_guard(
        tmp_path):
    """M21-SANDBOX-R2-F3 unit: supervisor uses os.getpid() (never 'self')
    and its inner-PID kill guard verifies exact (boot_id, starttime, exe),
    never signalling a stranger or reused PID whose starttime is merely >= sup_start."""
    import scopepilot.runners as runners_mod

    script = runners_mod._LOCAL_SUPERVISOR_SCRIPT
    assert '_stat_info("self")' not in script
    assert "_stat_info(os.getpid())" in script

    # Extract and test the supervisor helper functions directly against a live stranger.
    ns = {"sys": sys}
    prefix = script.split("signal.signal(signal.SIGTERM, on_stop)", 1)[0]
    old_argv = sys.argv
    try:
        sys.argv = ["sup", str(tmp_path), "[]", "0.2"]
        exec(compile(prefix, "<supervisor-prefix>", "exec"), ns)
    finally:
        sys.argv = old_argv
    assert ns["sup_start"] is not None

    stranger = subprocess.Popen(["sleep", "30"])
    try:
        live_ident = ns["_inner_ident"](stranger.pid)
        assert live_ident is not None
        # Even though stranger started AFTER sup_start, a mismatched starttime
        # or mismatched executable must NEVER be signalled.
        ns["inner_pid"] = stranger.pid
        ns["inner_ident"] = (live_ident[0], str(int(live_ident[1]) - 1), live_ident[2])
        ns["_kill_verified_inner"]()
        assert stranger.poll() is None

        ns["inner_ident"] = (live_ident[0], live_ident[1], "/nonexistent/other")
        ns["_kill_verified_inner"]()
        assert stranger.poll() is None

        # _capture_inner refuses a pre-supervisor PID.
        ns["inner_pid"] = None
        ns["inner_ident"] = None
        ns["sup_start"] = str(int(live_ident[1]) + 100)
        ns["_capture_inner"](json.dumps({"child-pid": stranger.pid}).encode())
        assert ns["inner_pid"] is None
    finally:
        stranger.kill()
        stranger.wait()


def _install_fake_bwrap(bindir: Path, body: str) -> Path:
    return _write_exe(bindir / "bwrap", body)


@pytest.mark.integration
def test_m21_sandbox_r2_f3_integration_cancel_kills_surviving_inner_process_after_outer_exit(
        tmp_path, monkeypatch):
    """M21-SANDBOX-R2-F3 integration: if outer bwrap exits on SIGTERM leaving
    an inner process alive in its own session ignoring SIGTERM, the supervisor's
    identity-verified inner-PID fallback kills the surviving inner process."""
    marker = f"m21_r2f3_survive_{os.getpid()}_{int(time.time() * 1000)}"
    packet, _exe, _ah, _ch = _catalog_fixture(
        tmp_path, monkeypatch, launcher="fakeagy --print {packet}")
    packet["attempt_id"] = "att-r2f3-survive"
    packet.pop("model", None)
    bindir = tmp_path / "bin"
    _install_fake_bwrap(
        bindir,
        "#!/usr/bin/env python3\n"
        "import json, os, signal, subprocess, sys, time\n"
        "info_fd = int(sys.argv[sys.argv.index('--info-fd') + 1])\n"
        f"inner = subprocess.Popen([sys.executable, '-c', 'import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(30)', {marker!r}], start_new_session=True)\n"
        "os.write(info_fd, json.dumps({'child-pid': inner.pid}).encode())\n"
        "os.close(info_fd)\n"
        "signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))\n"
        "while inner.poll() is None:\n"
        "    time.sleep(0.05)\n")

    runner = LocalRunner(str(tmp_path / "local.json"), term_grace=0.5)
    handle = runner.start(packet)
    sup_pid = runner.inspect(handle)["pid"]
    try:
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and not _proc_matches(marker):
            time.sleep(0.05)
        hits = _proc_matches(marker)
        assert hits, "fake inner process never started"
        inner_pid = hits[0][0]

        runner.cancel(handle)
        assert runner.inspect(handle)["status"] == "exited"
        assert not _pid_alive(sup_pid)
        gone_deadline = time.monotonic() + 2.0
        while time.monotonic() < gone_deadline and (
                _pid_alive(inner_pid) or _proc_matches(marker)):
            time.sleep(0.05)
        assert not _pid_alive(inner_pid)
        assert _proc_matches(marker) == []
    finally:
        for pid, _ in _proc_matches(marker):
            try:
                os.kill(pid, 9)
            except OSError:
                pass


@pytest.mark.integration
def test_m21_sandbox_r2_f3_integration_setup_timeout_race_cancels_late_inner_process(
        tmp_path, monkeypatch):
    """M21-SANDBOX-R2-F3 integration: if cancel() hits during the 1.0s setup
    window before --info-fd is written, the supervisor waits cleanly past setup
    timeout, keeps reading late --info-fd, and kills both outer and inner."""
    marker = f"m21_r2f3_timeout_{os.getpid()}_{int(time.time() * 1000)}"
    packet, _exe, _ah, _ch = _catalog_fixture(
        tmp_path, monkeypatch, launcher="fakeagy --print {packet}")
    packet["attempt_id"] = "att-r2f3-timeout"
    packet.pop("model", None)
    bindir = tmp_path / "bin"
    _install_fake_bwrap(
        bindir,
        "#!/usr/bin/env python3\n"
        "import json, os, signal, subprocess, sys, time\n"
        "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        "info_fd = int(sys.argv[sys.argv.index('--info-fd') + 1])\n"
        "time.sleep(1.2)\n"
        f"inner = subprocess.Popen([sys.executable, '-c', 'import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(30)', {marker!r}], start_new_session=True)\n"
        "os.write(info_fd, json.dumps({'child-pid': inner.pid}).encode())\n"
        "os.close(info_fd)\n"
        "while inner.poll() is None:\n"
        "    time.sleep(0.05)\n")

    runner = LocalRunner(str(tmp_path / "local.json"), term_grace=0.5)
    handle = runner.start(packet)
    sup_pid = runner.inspect(handle)["pid"]
    try:
        time.sleep(0.15)  # Cancel mid-setup before 1.0s setup_deadline & 1.2s --info-fd.
        runner.cancel(handle)
        assert runner.inspect(handle)["status"] == "exited"
        assert not _pid_alive(sup_pid)
        gone_deadline = time.monotonic() + 2.0
        while time.monotonic() < gone_deadline and _proc_matches(marker):
            time.sleep(0.05)
        assert _proc_matches(marker) == []
    finally:
        for pid, _ in _proc_matches(marker):
            try:
                os.kill(pid, 9)
            except OSError:
                pass


@pytest.mark.unit
def test_m21_sandbox_r2_f4_unit_missing_exit_code_after_reconstruction_is_unknown(
        tmp_path):
    """M21-SANDBOX-R2-F4 unit: reconstructed LocalRunner with a dead supervisor
    and missing or unreadable exit_code file reports provisional/unknown, never
    completed."""
    state_path = str(tmp_path / "local.json")
    attempt_dir = tmp_path / "local.json.attempts" / "att-missing"
    attempt_dir.mkdir(parents=True)
    r1 = LocalRunner(state_path)
    r1._save({"handles": {
        "local-att-missing": {
            "attempt_id": "att-missing",
            "account_id": "agy-test",
            "pid": 999999,
            "proc_identity": ["boot-x", "1"],
            "attempt_dir": str(attempt_dir),
            "status": "running",
        },
    }})

    r2 = LocalRunner(state_path)
    assert r2.probe("att-missing") == "launched"
    info = r2.inspect("local-att-missing")
    assert info["status"] == "unknown"
    assert info.get("provisional") is True

    col = r2.collect("local-att-missing")
    assert col["outcome"] == "unknown"
    assert col["status"] == "unknown"
    assert col.get("provisional") is True
    assert col["exit_code"] is None
    assert col["unknown_reasons"]["exit_code"] == "missing_exit_code"

    # Corrupt exit_code also stays unknown, never completed.
    (attempt_dir / "exit_code").write_text("not-an-integer\n")
    col_bad = r2.collect("local-att-missing")
    assert col_bad["outcome"] == "unknown"
    assert col_bad["status"] == "unknown"

    # Only durable exit_code == 0 yields completed/exited.
    (attempt_dir / "exit_code").write_text("0\n")
    assert r2.inspect("local-att-missing")["status"] == "exited"
    col_ok = r2.collect("local-att-missing")
    assert col_ok["outcome"] == "completed"
    assert col_ok["status"] == "exited"
    assert col_ok["exit_code"] == 0


@pytest.mark.integration
def test_m21_sandbox_r2_f4_integration_supervisor_killed_before_exit_code_not_completed(
        env, tmp_path, monkeypatch):
    """M21-SANDBOX-R2-F4 integration: if the supervisor is SIGKILLed before
    writing exit_code, a reconstructed LocalRunner and scheduler/autopilot
    keep outcome/status unknown and never record completion or exit_code=0."""
    from scopepilot.autopilot import tick

    marker = f"m21_r2f4_kill_{os.getpid()}_{int(time.time() * 1000)}"
    home = tmp_path / "host-home"
    bindir = tmp_path / "bin"
    home.mkdir(parents=True, exist_ok=True)
    bindir.mkdir(parents=True, exist_ok=True)
    _write_exe(
        bindir / "fakesleep",
        f"#!/bin/sh\nexec /bin/sh -c 'sleep 30' _ {marker}\n")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv(
        "PATH", str(bindir) + os.pathsep + os.environ.get("PATH", ""))

    make_project(env, "p1")
    _legacy_shared_network(env)
    scheduler.ensure_worker_slots(env.conn, 2)
    _canon, base_sha = _setup_canonical_repo(env, tmp_path, "p1")
    make_account(env, "manual-kill", grants=[("p1", "worker", "local")])
    env.conn.execute(
        "UPDATE accounts SET launcher=? WHERE account_id='manual-kill'",
        ("fakesleep --print {packet}",))
    make_task(env, "t-r2f4", selector=exact("manual-kill"),
              backend="local", base_sha=base_sha)

    state_path = str(tmp_path / "local.json")
    runner = LocalRunner(state_path)
    out = scheduler.dispatch_pass(
        env.conn, "p1", {"local": runner}, now=env.clock.now())
    (att_id,) = out["launched"]
    handle = attempt_row(env, att_id)["external_handle"]
    sup_pid = runner.inspect(handle)["pid"]

    try:
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and not _proc_matches(marker):
            time.sleep(0.05)
        assert _proc_matches(marker)

        # SIGKILL supervisor (bwrap dies via PR_SET_PDEATHSIG) before exit_code write.
        os.kill(sup_pid, 9)
        kill_deadline = time.monotonic() + 2.0
        while time.monotonic() < kill_deadline and _pid_alive(sup_pid):
            time.sleep(0.05)
        for pid, _ in _proc_matches(marker):
            try:
                os.kill(pid, 9)
            except OSError:
                pass

        reconstructed = LocalRunner(state_path)
        assert reconstructed.probe(att_id) == "launched"
        assert reconstructed.inspect(handle)["status"] == "unknown"
        col = reconstructed.collect(handle)
        assert col["outcome"] == "unknown"
        assert col["status"] == "unknown"

        env.clock.advance(5)
        tick(env.conn, "p1", {"local": reconstructed},
             now=env.clock.now(), policy=policy.load_policy())
        row = attempt_row(env, att_id)
        assert row["state"] == "failed"
        assert row["exit_code"] is None
        assert row["exit_signal"] is None
    finally:
        for pid, _ in _proc_matches(marker):
            try:
                os.kill(pid, 9)
            except OSError:
                pass


@pytest.mark.unit
def test_catalog_env_accepts_xdg_account_isolation_paths():
    """The fixed catalog env allowlist carries the path-only XDG bindings
    needed by same-binary independently isolated accounts."""
    env = LocalRunner._catalog_env(
        {"attempt_id": "att-xdg"}, {
            "env": {
                "XDG_DATA_HOME": "~/.devin-kk/share",
                "XDG_CONFIG_HOME": "~/.devin-kk/config",
                "XDG_CACHE_HOME": "~/.devin-kk/cache",
            },
        })
    home = os.path.realpath(os.path.expanduser("~"))
    assert env["XDG_DATA_HOME"] == home + "/.devin-kk/share"
    assert env["XDG_CONFIG_HOME"] == home + "/.devin-kk/config"
    assert env["XDG_CACHE_HOME"] == home + "/.devin-kk/cache"


@pytest.mark.unit
def test_catalog_devin_daemon_socket_is_masked(tmp_path):
    """The mounted Devin account state must not expose a host daemon
    pathname socket to the worker; in-process CLI execution never needs it."""
    wt = tmp_path / "wt"
    inbox = tmp_path / "inbox.git"
    account = tmp_path / "account-state"
    for path in (wt, inbox, account):
        path.mkdir()
    xdg = account / "share"
    daemon = os.path.realpath(xdg / "devin" / "cli" / "daemon")
    env = {
        "HOME": os.path.realpath(os.path.expanduser("~")),
        "XDG_DATA_HOME": os.path.realpath(xdg),
    }
    argv = sandbox.sandbox_argv(
        str(wt), str(inbox), env, extra_rw_paths=[str(account)],
        catalog_account=True)
    bind_at = argv.index("--bind", argv.index(str(account)) - 1)
    mask_at = argv.index("--tmpfs", argv.index(str(account)))
    assert argv[bind_at + 1] == str(account)
    assert argv[mask_at + 1] == daemon
    assert mask_at > bind_at
