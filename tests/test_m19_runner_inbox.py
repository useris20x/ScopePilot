"""M19 AC-S1: direct runners never resolve inboxes through worker Git data."""

import json
import os
import shutil
import stat
import subprocess
import time

import pytest

from scopepilot import gitops
from scopepilot.runners import AcpxRunner, LocalRunner


def _run_guard(monkeypatch):
    calls = []

    def spy_run(*args, **kwargs):
        calls.append((args, kwargs))
        raise AssertionError("inbox resolution must not spawn host Git")

    monkeypatch.setattr(subprocess, "run", spy_run)
    return calls


def _hostile_checkout_files(checkout):
    os.makedirs(os.path.join(checkout, ".git", "hooks"), exist_ok=True)
    with open(os.path.join(checkout, ".git", "config"), "w") as f:
        f.write('[remote "origin"]\n\turl = /decoy-inbox\n'
                '\tpushurl = /decoy-inbox\n')
    hook = os.path.join(checkout, ".git", "hooks", "pre-push")
    with open(hook, "w") as f:
        f.write("#!/bin/sh\nexit 0\n")
    os.chmod(hook, stat.S_IRWXU)


@pytest.mark.unit
def test_ac_s1_unit_local_missing_packet_inbox_uses_conventional_without_git(
        tmp_path, monkeypatch):
    """AC-S1/T1: with no packet inbox, LocalRunner uses only the
    coordinator-conventional inbox under its own data dir. A pre-existing
    checkout's worker-writable config is neither parsed nor handed to Git."""
    attempt_id = "att-local-unit"
    inbox = os.path.join(str(tmp_path), "inbox", attempt_id + ".git")
    checkout = os.path.join(str(tmp_path), "workdirs", attempt_id)
    os.makedirs(inbox)
    os.makedirs(checkout)
    _hostile_checkout_files(checkout)
    calls = _run_guard(monkeypatch)

    runner = LocalRunner(str(tmp_path / "local-runner.json"))
    got = runner._resolve_inbox({"attempt_id": attempt_id}, checkout)

    assert got == os.path.realpath(inbox)
    assert calls == []


@pytest.mark.unit
def test_ac_s1_unit_local_without_conventional_inbox_returns_none_without_git(
        tmp_path, monkeypatch):
    """AC-S1: absent both trusted inbox spellings, LocalRunner fails closed
    to no inbox rather than recovering a worker-controlled origin URL."""
    checkout = os.path.join(str(tmp_path), "workdirs", "att-local-none")
    os.makedirs(checkout)
    _hostile_checkout_files(checkout)
    calls = _run_guard(monkeypatch)

    runner = LocalRunner(str(tmp_path / "local-runner.json"))
    assert runner._resolve_inbox(
        {"attempt_id": "att-local-none"}, checkout) is None
    assert calls == []


@pytest.mark.unit
def test_ac_s1_unit_acpx_missing_packet_inbox_uses_conventional_without_git(
        tmp_path, monkeypatch):
    """AC-S1/T1: with no packet inbox, AcpxRunner uses the conventional
    sibling <data>/inbox/<attempt>.git. It never runs `git -C checkout` or
    trusts remote origin state written after the checkout became writable."""
    attempt_id = "att-acpx-unit"
    inbox = os.path.join(str(tmp_path), "inbox", attempt_id + ".git")
    checkout = os.path.join(str(tmp_path), "workdirs", attempt_id)
    attempt_dir = os.path.join(str(tmp_path), "profiles", "acpx",
                               "acct-a", "attempts", attempt_id)
    os.makedirs(inbox)
    os.makedirs(checkout)
    _hostile_checkout_files(checkout)
    calls = _run_guard(monkeypatch)

    runner = AcpxRunner(str(tmp_path / "profiles" / "acpx"))
    got = runner._resolve_inbox(
        {"attempt_id": attempt_id}, checkout, attempt_dir, attempt_id)

    assert got == os.path.realpath(inbox)
    assert calls == []


@pytest.mark.unit
def test_ac_s1_unit_acpx_attempt_fallback_is_local_and_no_git(
        tmp_path, monkeypatch):
    """AC-S1 regression guard: direct non-Git Acpx use keeps its existing
    per-attempt inbox fallback when no trusted conventional inbox exists."""
    attempt_id = "att-acpx-fallback"
    checkout = os.path.join(str(tmp_path), "loose-workdir")
    attempt_dir = os.path.join(str(tmp_path), "profiles", "acpx",
                               "acct-a", "attempts", attempt_id)
    os.makedirs(checkout)
    calls = _run_guard(monkeypatch)

    runner = AcpxRunner(str(tmp_path / "profiles" / "acpx"))
    got = runner._resolve_inbox(
        {"attempt_id": attempt_id}, checkout, attempt_dir, attempt_id)

    assert got == os.path.realpath(os.path.join(attempt_dir, "inbox"))
    assert os.path.isdir(got)
    assert stat.S_IMODE(os.stat(got).st_mode) == 0o700
    assert calls == []


_BWRAP_ROOTLESS = None


def require_rootless_bwrap():
    global _BWRAP_ROOTLESS
    if _BWRAP_ROOTLESS is None:
        bwrap = shutil.which("bwrap")
        ok = False
        if bwrap:
            res = subprocess.run(
                [bwrap, "--unshare-user", "--uid", "1500",
                 "--ro-bind", "/", "/", "/bin/true"],
                capture_output=True, text=True)
            ok = res.returncode == 0
        _BWRAP_ROOTLESS = ok
    if not _BWRAP_ROOTLESS:
        pytest.skip("rootless bubblewrap unavailable")


def _install_git_shim(tmp_path, monkeypatch):
    """Put a logging `git` first on PATH after all fixture repos exist."""
    log = tmp_path / "git-shim.ndjson"
    shim_dir = tmp_path / "git-shim-bin"
    shim_dir.mkdir()
    shim = shim_dir / "git"
    shim.write_text(f"""#!/usr/bin/python3
import json
import os
import sys
with open({str(log)!r}, "a") as f:
    f.write(json.dumps({{
        "cwd": os.getcwd(),
        "git_dir": os.environ.get("GIT_DIR"),
        "argv": sys.argv[1:],
    }}) + "\\n")
raise SystemExit(42)
""")
    shim.chmod(0o755)
    monkeypatch.setenv(
        "PATH", str(shim_dir) + os.pathsep + os.environ.get("PATH", ""))
    return log


def _git_shim_records(log):
    if not log.exists():
        return []
    return [json.loads(line) for line in log.read_text().splitlines()
            if line.strip()]


def _path_within(path, root):
    try:
        return os.path.commonpath((path, root)) == root
    except ValueError:
        return False


def _resolve_git_path(path, invocation_cwd):
    if os.path.isabs(path):
        return os.path.realpath(path)
    return os.path.realpath(os.path.join(invocation_cwd, path))


def _assert_no_git_uses_checkout(log, checkout):
    records = _git_shim_records(log)
    real_checkout = os.path.realpath(checkout)
    for rec in records:
        invocation_cwd = os.path.realpath(rec["cwd"])
        assert not _path_within(invocation_cwd, real_checkout)
        git_dir = rec.get("git_dir")
        if git_dir:
            assert not _path_within(
                _resolve_git_path(git_dir, invocation_cwd), real_checkout)
        args = list(rec.get("argv") or [])
        for i, arg in enumerate(args):
            if arg == "-C" and i + 1 < len(args):
                assert not _path_within(
                    _resolve_git_path(args[i + 1], invocation_cwd),
                    real_checkout)
            if arg == "--git-dir" and i + 1 < len(args):
                assert not _path_within(
                    _resolve_git_path(args[i + 1], invocation_cwd),
                    real_checkout)
            if arg.startswith("--git-dir="):
                assert not _path_within(
                    _resolve_git_path(arg.split("=", 1)[1], invocation_cwd),
                    real_checkout)


def _make_worker_checkout(root, attempt_id, marker):
    """Real bare inbox plus a real pre-existing checkout in the scheduler's
    conventional layout; setup completes before the PATH git shim exists."""
    inbox = os.path.join(str(root), "inbox", attempt_id + ".git")
    checkout = os.path.join(str(root), "workdirs", attempt_id)
    os.makedirs(os.path.dirname(inbox))
    os.makedirs(os.path.dirname(checkout))
    gitops.git_no_hooks("init", "--bare", inbox)
    gitops.git("clone", inbox, checkout)
    hooks = os.path.join(checkout, ".git", "hooks")
    for name in ("pre-push", "post-update", "reference-transaction"):
        hook = os.path.join(hooks, name)
        with open(hook, "w") as f:
            f.write(f"#!/bin/sh\necho {name} >> {marker}\n")
        os.chmod(hook, stat.S_IRWXU)
    with open(os.path.join(checkout, ".git", "config"), "a") as f:
        f.write('\n[include]\n\tpath = worker-controlled.inc\n')
    with open(os.path.join(checkout, ".git", "worker-controlled.inc"),
              "w") as f:
        f.write('[url "/decoy-inbox"]\n\tinsteadOf = '
                + inbox + '\n')
    return checkout, inbox


def _wait_status(runner, handle, want=("exited", "cancelled", "gone"),
                 timeout=15):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        info = runner.inspect(handle)
        if info["status"] in want:
            return info
        time.sleep(0.05)
    pytest.fail(f"{handle} never reached {want}: {runner.inspect(handle)}")


@pytest.mark.integration
def test_ac_s1_integration_local_direct_runner_preexisting_checkout(
        tmp_path, monkeypatch):
    """AC-S1 real boundary: LocalRunner.start receives a pre-existing
    worker-writable Git checkout and no packet inbox. It still launches and
    uses the conventional inbox, while no host Git invocation enters that
    checkout as cwd, -C, --git-dir or GIT_DIR and no hook executes."""
    require_rootless_bwrap()
    root = tmp_path / "direct-local"
    root.mkdir()
    attempt_id = "att-local-direct"
    marker = tmp_path / "local-hook-ran"
    checkout, inbox = _make_worker_checkout(root, attempt_id, str(marker))
    git_log = _install_git_shim(tmp_path, monkeypatch)

    runner = LocalRunner(str(root / "local-runner.json"))
    import shlex
    tool_dir = tmp_path / "direct-tools"
    tool_dir.mkdir()
    recorder = str(tool_dir / "record-packet-file.sh")
    with open(recorder, "w") as f:
        f.write("#!/bin/sh\n"
                f"here={shlex.quote(checkout)}\n"
                "printf '%s' \"$1\" > \"$here/packet-file-path\"\n"
                "printf ok > \"$here/direct-ok\"\n")
    os.chmod(recorder, stat.S_IRWXU)
    packet = {"attempt_id": attempt_id, "task_id": "t1",
              "task_revision": 1, "project_id": "p1",
              "base_sha": "0" * 40, "allowed_paths": [],
              "cwd": checkout,
              "launcher": recorder + " {packet_file}"}
    # D-254: a direct launch must bind the already-created attempt inbox.
    from helpers import isolated_local_packet
    packet["inbox"] = inbox
    packet = isolated_local_packet(tmp_path, packet)
    handle = runner.start(packet)
    try:
        info = _wait_status(runner, handle)
    finally:
        if runner.inspect(handle)["status"] == "running":
            runner.cancel(handle)

    assert info["status"] == "exited"
    assert (open(os.path.join(checkout, "direct-ok")).read() == "ok")
    packet_file = open(
        os.path.join(checkout, "packet-file-path")).read()
    assert packet_file.startswith(os.path.realpath(inbox) + os.sep)
    assert os.path.isfile(packet_file)
    _assert_no_git_uses_checkout(git_log, checkout)
    assert not marker.exists()


_FAKE_ACPX = """#!/bin/sh
if [ "${1:-}" = "--version" ]; then
    printf '%s\\n' "0.23.0"
    exit 0
fi
printf '%s\\n' '{"result":{"stopReason":"end_turn"}}'
exit 0
"""


@pytest.mark.integration
def test_ac_s1_integration_acpx_direct_runner_preexisting_checkout(
        tmp_path, monkeypatch):
    """AC-S1 real boundary: AcpxRunner.start receives a pre-existing
    worker-writable Git checkout and no packet inbox. It binds the trusted
    conventional inbox and completes the ordinary fake-provider lifecycle
    without any host Git use of the checkout or its GIT_DIR."""
    require_rootless_bwrap()
    root = tmp_path / "direct-acpx"
    root.mkdir()
    attempt_id = "att-acpx-direct"
    marker = tmp_path / "acpx-hook-ran"
    checkout, inbox = _make_worker_checkout(root, attempt_id, str(marker))
    git_log = _install_git_shim(tmp_path, monkeypatch)
    fake = root / "bin" / "acpx"
    fake.parent.mkdir()
    fake.write_text(_FAKE_ACPX)
    fake.chmod(0o755)

    runner = AcpxRunner(str(root / "profiles" / "acpx"),
                        acpx_path=str(fake))
    packet = {"attempt_id": attempt_id, "account_id": "acct-a",
              "cwd": checkout, "prompt": "finish the task"}
    assert "inbox" not in packet and "push_inbox" not in packet
    handle = runner.start(packet)
    try:
        info = _wait_status(runner, handle)
    finally:
        if runner.inspect(handle)["status"] == "running":
            runner.cancel(handle)

    assert info["status"] == "exited"
    assert runner.collect(handle)["outcome"] == "completed"
    state = runner._load()["handles"][handle]
    assert state["inbox"] == os.path.realpath(inbox)
    assert state["home"].startswith(os.path.realpath(inbox) + os.sep)
    _assert_no_git_uses_checkout(git_log, checkout)
    assert not marker.exists()
