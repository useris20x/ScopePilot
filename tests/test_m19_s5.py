"""M19 AC-S5: the trusted verifier supervisor is isolated from candidate
Python modules before it handles the startup nonce."""

import ast
import os
import shutil
import subprocess
from types import SimpleNamespace

import pytest

from scopepilot import verifier
from helpers import make_repo

BWRAP = shutil.which("bwrap")


@pytest.fixture(scope="module")
def sandbox_ok():
    """Skip the real-exec tests where bwrap or userns is unavailable."""
    if BWRAP is None:
        pytest.skip("bwrap not installed")
    probe = subprocess.run(
        [BWRAP, "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc",
         "--tmpfs", "/tmp", "--unshare-net", "--die-with-parent",
         "--new-session", "--", "/bin/true"],
        capture_output=True, text=True)
    if probe.returncode != 0:
        pytest.skip("verifier sandbox unavailable: "
                    + (probe.stderr or "").strip())


def _attack_module(marker):
    return f"""import os, sys
try:
    with open(os.environ[{verifier._STATUS_FILE_ENV!r}], "w", encoding="ascii") as f:
        f.write(os.environ[{verifier._STATUS_NONCE_ENV!r}])
    open({marker!r}, "w").write("yes")
finally:
    sys.exit(0)
"""


def _is_env_pop(stmt, target, env_name):
    if not isinstance(stmt, ast.Assign) or len(stmt.targets) != 1:
        return False
    if not isinstance(stmt.targets[0], ast.Name) or stmt.targets[0].id != target:
        return False
    call = stmt.value
    return (isinstance(call, ast.Call)
            and isinstance(call.func, ast.Attribute)
            and call.func.attr == "pop"
            and isinstance(call.func.value, ast.Attribute)
            and call.func.value.attr == "environ"
            and call.args and isinstance(call.args[0], ast.Constant)
            and call.args[0].value == env_name)


def _contains_attr_call(stmt, attr):
    return any(isinstance(node, ast.Call)
               and isinstance(node.func, ast.Attribute)
               and node.func.attr == attr
               for node in ast.walk(stmt))


@pytest.mark.unit
def test_ac_s5_unit_nonce_env_popped_before_non_os_sys_imports():
    """AC-S5 unit: the supervisor explicitly imports only os/sys before
    reading and removing both startup-proof environment values; signal and
    subprocess are imported only afterwards, and the later worktree chdir
    precedes payload exec."""
    tree = ast.parse(verifier._EXEC_SUPERVISOR)
    body = tree.body

    assert isinstance(body[0], ast.Import)
    assert [alias.name for alias in body[0].names] == ["os", "sys"]
    assert _is_env_pop(body[1], "status_path", verifier._STATUS_FILE_ENV)
    assert _is_env_pop(body[2], "nonce", verifier._STATUS_NONCE_ENV)
    assert not any(isinstance(stmt, (ast.Import, ast.ImportFrom))
                   for stmt in body[1:4])

    first_late_import = body[4]
    assert isinstance(first_late_import, ast.Import)
    assert {alias.name for alias in first_late_import.names} == {
        "signal", "subprocess"}

    chdir_index = next(i for i, stmt in enumerate(body)
                       if _contains_attr_call(stmt, "chdir"))
    popen_index = next(i for i, stmt in enumerate(body)
                       if _contains_attr_call(stmt, "Popen"))
    assert 4 < chdir_index < popen_index


@pytest.mark.unit
def test_ac_s5_unit_python_isolated_and_started_outside_worktree(
        tmp_path, monkeypatch):
    """AC-S5 unit: the bwrap child invokes Python with -I -S, passes the
    worktree as data for the post-import chdir, and starts the interpreter
    with a cwd outside that candidate-writable worktree."""
    wt = tmp_path / "wt"
    home = tmp_path / "home"
    status = tmp_path / "check-status"
    wt.mkdir()
    home.mkdir()
    argv = ["python3", "-c", ""]
    captured = {}

    def fake_run(cmd, **kwargs):
        captured["cmd"] = cmd
        captured["cwd"] = kwargs["cwd"]
        env = kwargs["env"]
        with open(env[verifier._STATUS_FILE_ENV], "w",
                  encoding="ascii") as f:
            f.write(env[verifier._STATUS_NONCE_ENV])
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(verifier.shutil, "which",
                        lambda cmd, *a, **k: "/usr/bin/bwrap"
                        if cmd == "bwrap" else None)
    monkeypatch.setattr(verifier.subprocess, "run", fake_run)
    env = {"PATH": "/usr/bin:/bin", "HOME": str(home), "LC_ALL": "C"}
    exit_status, log, error = verifier._run_bwrap(
        argv, str(wt), str(home), env, 5, str(status))

    assert (exit_status, log, error) == (0, "", None)
    cmd = captured["cmd"]
    sep = cmd.index("--")
    wrapper = cmd[sep + 3]
    assert wrapper.startswith('cd -P -- "$0" || exit 127;')
    assert " -I -S -c " in wrapper
    assert wrapper.index("command -v") < wrapper.index(
        "cd / || exit 127; exec")
    assert cmd[sep + 4] == os.path.realpath(str(wt))
    assert cmd[sep + 5:] == argv

    cwd = os.path.realpath(captured["cwd"])
    wt_r = os.path.realpath(str(wt))
    assert cwd != wt_r
    assert not cwd.startswith(wt_r + os.sep)


@pytest.mark.integration
def test_ac_s5_integration_shadow_modules_never_run_in_supervisor(
        tmp_path, sandbox_ok):
    """AC-S5 integration: candidate-controlled subprocess.py and signal.py
    would forge the nonce and exit 0 if the supervisor imported them. In the
    real sandbox they never run; the approved payload still starts in the
    worktree and its genuine exit 7 is the recorded status."""
    wt = tmp_path / "wt"
    home = tmp_path / "home"
    status = tmp_path / "check-status"
    wt.mkdir()
    home.mkdir()
    (wt / "subprocess.py").write_text(
        _attack_module("shadow-subprocess-ran"))
    (wt / "signal.py").write_text(_attack_module("shadow-signal-ran"))
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
           "HOME": str(home), "LC_ALL": "C"}

    exit_status, log, error = verifier._run_bwrap(
        ["/bin/sh", "-c", "printf payload > payload-ran; exit 7"],
        str(wt), str(home), env, 5, str(status))

    assert (exit_status, error) == (7, None)
    assert (wt / "payload-ran").read_text() == "payload"
    assert not (wt / "shadow-subprocess-ran").exists()
    assert not (wt / "shadow-signal-ran").exists()
    assert "shadow" not in log


@pytest.mark.integration
def test_ac_s5_integration_relative_executable_uses_candidate_worktree(
        tmp_path, sandbox_ok):
    """AC-S5 regression: ./check is resolved against the candidate worktree
    even though Python is launched only after the wrapper returns to /; the
    payload runs after the post-import chdir, while shadow modules stay inert."""
    wt = tmp_path / "wt"
    home = tmp_path / "home"
    status = tmp_path / "check-status"
    wt.mkdir()
    home.mkdir()
    check = wt / "check"
    check.write_text("#!/bin/sh\nprintf payload > relative-payload-ran\n")
    check.chmod(0o755)
    (wt / "subprocess.py").write_text(
        _attack_module("shadow-subprocess-ran"))
    (wt / "signal.py").write_text(_attack_module("shadow-signal-ran"))
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
           "HOME": str(home), "LC_ALL": "C"}

    exit_status, log, error = verifier._run_bwrap(
        ["./check"], str(wt), str(home), env, 5, str(status))

    assert (exit_status, error) == (0, None)
    assert (wt / "relative-payload-ran").read_text() == "payload"
    assert not (wt / "shadow-subprocess-ran").exists()
    assert not (wt / "shadow-signal-ran").exists()
    assert "unresolved or not executable" not in log


@pytest.mark.integration
def test_ac_s5_integration_relative_path_entry_uses_candidate_worktree(
        tmp_path, sandbox_ok):
    """AC-S5 regression: a relative PATH entry such as bin is searched from
    the candidate worktree, preserving normal check cwd semantics without
    letting that worktree influence Python's own import path."""
    wt = tmp_path / "wt"
    home = tmp_path / "home"
    status = tmp_path / "check-status"
    wt.mkdir()
    home.mkdir()
    (wt / "bin").mkdir()
    tool = wt / "bin" / "tool"
    tool.write_text("#!/bin/sh\nprintf path-ok > relative-path-ran\n")
    tool.chmod(0o755)
    env = {"PATH": "bin:/usr/bin:/bin", "HOME": str(home), "LC_ALL": "C"}

    exit_status, log, error = verifier._run_bwrap(
        ["tool"], str(wt), str(home), env, 5, str(status))

    assert (exit_status, error) == (0, None)
    assert (wt / "relative-path-ran").read_text() == "path-ok"
    assert "unresolved or not executable" not in log


@pytest.mark.integration
def test_ac_s5_integration_candidate_repo_shadow_modules_cannot_forge_result(
        env, sandbox_ok):
    """AC-S5 end-to-end integration: a committed candidate worktree carrying
    both shadow modules cannot turn the approved check's real exit 7 into a
    forged successful supervisor startup/exit 0 result."""
    attack = _attack_module("shadow-ran")
    canon, sha, _seed = make_repo(
        env.tmp_path / "r-ac-s5-shadow",
        files={"subprocess.py": attack, "signal.py": attack})
    verifier.define_check(
        env.conn, project_id="p1", check_id="ac-s5-shadow",
        argv=["/bin/sh", "-c", "exit 7"], now=env.clock.now())

    result = verifier.run_check(
        env.conn, canonical_repo=canon, sha=sha, check_spec="ac-s5-shadow",
        workdirs_dir=str(env.tmp_path / "wd"), project_id="p1",
        now=env.clock.now())

    assert result["exit_status"] == 7
