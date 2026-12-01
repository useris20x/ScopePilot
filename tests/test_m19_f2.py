"""M19-F2 / AC-S1 / T7 tests: planner inbox loose-ref authority."""

import json
import os
import socket
import subprocess
import sys
import time

import pytest

import helpers
from scopepilot import gitops, planner, scheduler
from test_m5_planner import (
    _free_worker_slots,
    _handles,
    _plan_doc,
    _push_result,
    _result_files,
    _run,
    _setup,
    _task,
)


def _setup_inbox_with_packed_ref(inbox, ref, sha):
    os.makedirs(inbox, exist_ok=True)
    with open(os.path.join(inbox, "packed-refs"), "w") as f:
        f.write(f"# pack-refs with: peeled fully-peeled sorted\n{sha} {ref}\n")
    ref_path = os.path.join(inbox, *ref.split("/"))
    os.makedirs(os.path.dirname(ref_path), exist_ok=True)
    return ref_path


def _candidate_sha_in_isolated_subprocess(canon, inbox, ref):
    script = (
        "import json, sys; sys.path.insert(0, sys.argv[4]); "
        "from scopepilot import planner; "
        "print(json.dumps(list(planner._candidate_sha("
        "sys.argv[1], sys.argv[2], sys.argv[3]))))"
    )
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return subprocess.run(
        [sys.executable, "-I", "-S", "-c", script, canon, inbox, ref, root],
        cwd="/",
        env={"LC_ALL": "C"},
        capture_output=True,
        text=True,
        timeout=1,
    )


def _assert_invalid_no_fallback(canon, inbox, ref, *, expect_inconsistent=False):
    t0 = time.monotonic()
    sha, err = planner._read_inbox_ref(inbox, ref)
    elapsed_read = time.monotonic() - t0
    assert elapsed_read < 1.0
    assert sha is None and err is not None

    t1 = time.monotonic()
    assert planner._inbox_ref_sha(inbox, ref) is None
    assert (time.monotonic() - t1) < 1.0

    t2 = time.monotonic()
    cand_sha, bad = planner._candidate_sha(canon, inbox, ref)
    assert (time.monotonic() - t2) < 1.0
    assert cand_sha is None
    assert "invalid" in bad
    if expect_inconsistent:
        assert "inconsistent" in bad
    else:
        assert "candidate ref missing" in bad


@pytest.mark.unit
def test_m19_f2_unit_nonregular_loose_ref_with_valid_packed_ref_fails_closed_bounded(
        tmp_path, monkeypatch):
    """M19-F2 / AC-S1 / T7 unit: a valid packed-refs entry resolves only when
    the loose ref is genuinely absent; a FIFO, directory, or socket at the
    loose ref path fails closed promptly without falling back to packed-refs."""
    inbox = str(tmp_path / "inbox.git")
    missing_canon = str(tmp_path / "missing-canon.git")
    ref = gitops.attempt_ref("att-m19-f2-unit")
    packed_sha = "b" * 40
    ref_path = _setup_inbox_with_packed_ref(inbox, ref, packed_sha)

    def forbidden_git(*args, cwd=None, _stdin=None):
        raise AssertionError("host git must not resolve inbox refs")

    monkeypatch.setattr(gitops, "git", forbidden_git)

    # Baseline: absent loose ref legitimately resolves from valid packed-refs.
    assert planner._read_inbox_ref(inbox, ref) == (packed_sha, None)
    assert planner._candidate_sha(missing_canon, inbox, ref) == (packed_sha, None)

    # 1. Worker-planted FIFO alongside a valid packed-refs entry must not block
    # and must never fall back to packed-refs.
    os.mkfifo(ref_path)
    _assert_invalid_no_fallback(missing_canon, inbox, ref)
    proc = _candidate_sha_in_isolated_subprocess(missing_canon, inbox, ref)
    assert proc.returncode == 0, proc.stderr
    sub_sha, sub_bad = json.loads(proc.stdout.strip())
    assert sub_sha is None and "invalid" in sub_bad

    # 2. Directory in place of loose ref alongside valid packed-refs.
    os.unlink(ref_path)
    os.mkdir(ref_path)
    _assert_invalid_no_fallback(missing_canon, inbox, ref)

    # 3. Unix domain socket in place of loose ref alongside valid packed-refs.
    os.rmdir(ref_path)
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.bind(ref_path)
    except OSError:
        sock.close()
    else:
        sock.close()
        _assert_invalid_no_fallback(missing_canon, inbox, ref)
        os.unlink(ref_path)

    # 4. Nonregular packed-refs (FIFO) when loose ref is absent also fails
    # closed within bounded time.
    packed_path = os.path.join(inbox, "packed-refs")
    os.unlink(packed_path)
    os.mkfifo(packed_path)
    _assert_invalid_no_fallback(missing_canon, inbox, ref)
    proc = _candidate_sha_in_isolated_subprocess(missing_canon, inbox, ref)
    assert proc.returncode == 0, proc.stderr
    sub_sha, sub_bad = json.loads(proc.stdout.strip())
    assert sub_sha is None and "invalid" in sub_bad


@pytest.mark.unit
def test_m19_f2_unit_symlink_unreadable_and_malformed_loose_refs_no_packed_fallback(
        tmp_path, monkeypatch):
    """M19-F2 / AC-S1 / T7 unit: symlinks, unreadable files/directories,
    oversized/binary/malformed loose refs, and stale canonical mirrors never
    cause fallback to packed-refs."""
    canon, old_sha, _seed = helpers.make_repo(tmp_path)
    inbox = str(tmp_path / "inbox.git")
    missing_canon = str(tmp_path / "missing-canon.git")
    ref = gitops.attempt_ref("att-m19-f2-cases")
    packed_sha = "c" * 40
    ref_path = _setup_inbox_with_packed_ref(inbox, ref, packed_sha)

    real_git = gitops.git
    calls = []

    def spy_git(*args, cwd=None, _stdin=None):
        calls.append((args, cwd))
        return real_git(*args, cwd=cwd, _stdin=_stdin)

    monkeypatch.setattr(gitops, "git", spy_git)

    outside = tmp_path / "outside-ref"
    outside.write_text(("d" * 40) + "\n")

    # Symlink to a valid SHA file.
    os.symlink(str(outside), ref_path)
    _assert_invalid_no_fallback(missing_canon, inbox, ref)
    assert calls == []

    # Dangling/broken symlink.
    os.unlink(ref_path)
    os.symlink(str(tmp_path / "does-not-exist"), ref_path)
    _assert_invalid_no_fallback(missing_canon, inbox, ref)

    # Oversized, binary, empty, symbolic-ref, and non-hex regular files.
    os.unlink(ref_path)
    for payload in ("e" * 200, "ref: refs/heads/main\n", "", "not-an-oid\n"):
        with open(ref_path, "w") as f:
            f.write(payload)
        _assert_invalid_no_fallback(missing_canon, inbox, ref)
    with open(ref_path, "wb") as f:
        f.write(b"\xff\xfe" + b"a" * 38)
    _assert_invalid_no_fallback(missing_canon, inbox, ref)

    # Unreadable regular loose ref and unsearchable intermediate directory.
    if os.geteuid() != 0:
        with open(ref_path, "w") as f:
            f.write(("a" * 40) + "\n")
        os.chmod(ref_path, 0)
        try:
            _assert_invalid_no_fallback(missing_canon, inbox, ref)
        finally:
            os.chmod(ref_path, 0o600)

        attempt_dir = os.path.dirname(ref_path)
        os.chmod(attempt_dir, 0)
        try:
            _assert_invalid_no_fallback(missing_canon, inbox, ref)
        finally:
            os.chmod(attempt_dir, 0o700)

    # Intermediate directory replaced by a symlink or a regular file.
    os.unlink(ref_path)
    scope_dir = os.path.join(inbox, "refs", "scopepilot")
    os.rmdir(os.path.dirname(ref_path))
    os.rmdir(os.path.join(inbox, "refs", "scopepilot", "attempts"))
    os.rmdir(scope_dir)

    escaped_dir = tmp_path / "escaped-scope"
    escaped_ref = escaped_dir / "attempts" / "att-m19-f2-cases" / "candidate"
    escaped_ref.parent.mkdir(parents=True)
    escaped_ref.write_text(("f" * 40) + "\n")
    os.symlink(str(escaped_dir), scope_dir)
    _assert_invalid_no_fallback(missing_canon, inbox, ref)

    os.unlink(scope_dir)
    with open(scope_dir, "w") as f:
        f.write("not a dir\n")
    _assert_invalid_no_fallback(missing_canon, inbox, ref)

    # Canonical also holds a stale mirror while inbox loose ref is a FIFO and
    # packed-refs is valid: fail closed with inconsistent+invalid, never canon
    # or packed SHA.
    os.unlink(scope_dir)
    os.makedirs(os.path.dirname(ref_path), exist_ok=True)
    os.mkfifo(ref_path)
    gitops.git("update-ref", ref, old_sha, cwd=canon)
    calls.clear()
    _assert_invalid_no_fallback(canon, inbox, ref, expect_inconsistent=True)
    assert calls and all("-c" in args and "core.hooksPath=/dev/null" in args
                         for args, _cwd in calls)

    # Ambiguous duplicate entries in packed-refs fail closed when loose absent.
    os.unlink(ref_path)
    with open(os.path.join(inbox, "packed-refs"), "w") as f:
        f.write(f"# pack-refs\n{packed_sha} {ref}\n{old_sha} {ref}\n")
    _assert_invalid_no_fallback(missing_canon, inbox, ref)


@pytest.mark.integration
def test_m19_f2_integration_fifo_loose_ref_with_valid_packed_ref_fails_closed_bounded(
        env, tmp_path, monkeypatch):
    """M19-F2 / AC-S1 / T7 integration: through the real planner/scheduler
    boundary, a valid packed-refs candidate that also exists in canonical is
    NOT submitted or accepted when the loose ref is a FIFO; planner fails
    closed in bounded time with no tasks or submissions."""
    _setup(env)
    files = _result_files(env)
    real_git = gitops.git
    real_submit = scheduler.submit_candidate
    boundary_git_calls = []
    submit_calls = []
    state = {"recording": False, "t0": None}

    def spy_git(*args, cwd=None, _stdin=None):
        if state["recording"]:
            boundary_git_calls.append((args, cwd))
        return real_git(*args, cwd=cwd, _stdin=_stdin)

    def spy_submit(*args, **kwargs):
        submit_calls.append((args, kwargs))
        return real_submit(*args, **kwargs)

    monkeypatch.setattr(gitops, "git", spy_git)
    monkeypatch.setattr(scheduler, "submit_candidate", spy_submit)

    def collect(handle):
        attempt_id = _handles(env)[handle]["attempt_id"]
        _push_result(env, files, handle,
                     json.dumps(_plan_doc([_task("PACKED-T1")])))
        inbox = os.path.join(env.data_dir, "inbox", f"{attempt_id}.git")
        ref = gitops.attempt_ref(attempt_id)
        ref_path = os.path.join(inbox, *ref.split("/"))
        with open(ref_path) as f:
            pushed_sha = f.read().strip()
        with open(os.path.join(inbox, "packed-refs"), "w") as f:
            f.write(f"# pack-refs\n{pushed_sha} {ref}\n")
        os.unlink(ref_path)
        os.mkfifo(ref_path)
        state["inbox"] = os.path.realpath(inbox)
        state["recording"] = True
        state["t0"] = time.monotonic()
        return {"outcome": "completed", "handle": handle}

    env.runner.collect = collect
    out = _run(env, tmp_path)
    elapsed = time.monotonic() - state["t0"]

    assert elapsed < 1.0
    assert submit_calls == []
    assert out["outcome"] == "failed" and out["stage"] == "architect"
    assert out["error"] == "no_structured_output"
    assert "invalid" in out["detail"]
    assert helpers.task_row(env, "PACKED-T1") is None
    assert env.conn.execute(
        "SELECT COUNT(*) FROM submissions").fetchone()[0] == 0
    att = helpers.attempt_row(env, out["architect_attempt"])
    assert att["state"] == "failed"
    assert helpers.free_account_slots(env, "arch-1") == 1
    assert _free_worker_slots(env) == 2
    for args, cwd in boundary_git_calls:
        paths = [cwd] if cwd is not None else []
        sargs = [str(a) for a in args]
        for i, arg in enumerate(sargs):
            if arg in ("-C", "--git-dir") and i + 1 < len(sargs):
                paths.append(sargs[i + 1])
            elif arg.startswith("--git-dir="):
                paths.append(arg.split("=", 1)[1])
        for path in paths:
            assert os.path.commonpath(
                [os.path.realpath(path), state["inbox"]]) != state["inbox"]
        assert "-c" in args and "core.hooksPath=/dev/null" in args


@pytest.mark.integration
def test_m19_f2_integration_sandboxed_fifo_loose_ref_with_packed_ref_no_canon_mirror(
        env, tmp_path, monkeypatch):
    """M19-F2 / AC-S1 / T7 integration: when a sandboxed push never mirrored
    to canonical and the inbox holds a valid packed-refs alongside a FIFO
    loose ref, planner fails closed in bounded time without submission."""
    _setup(env)
    files = _result_files(env)
    real_submit = scheduler.submit_candidate
    submit_calls = []
    state = {"t0": None}

    def spy_submit(*args, **kwargs):
        submit_calls.append((args, kwargs))
        return real_submit(*args, **kwargs)

    monkeypatch.setattr(scheduler, "submit_candidate", spy_submit)

    def collect(handle):
        attempt_id = _handles(env)[handle]["attempt_id"]
        inbox = os.path.join(env.data_dir, "inbox", f"{attempt_id}.git")
        os.unlink(os.path.join(inbox, "hooks", "pre-receive"))
        _push_result(env, files, handle,
                     json.dumps(_plan_doc([_task("SANDBOX-PACKED")])))
        ref = gitops.attempt_ref(attempt_id)
        ref_path = os.path.join(inbox, *ref.split("/"))
        with open(ref_path) as f:
            pushed_sha = f.read().strip()
        with open(os.path.join(inbox, "packed-refs"), "w") as f:
            f.write(f"# pack-refs\n{pushed_sha} {ref}\n")
        os.unlink(ref_path)
        os.mkfifo(ref_path)
        state["t0"] = time.monotonic()
        return {"outcome": "completed", "handle": handle}

    env.runner.collect = collect
    out = _run(env, tmp_path)
    elapsed = time.monotonic() - state["t0"]

    assert elapsed < 1.0
    assert submit_calls == []
    assert out["outcome"] == "failed" and out["stage"] == "architect"
    assert out["error"] == "no_structured_output"
    assert "candidate ref missing" in out["detail"]
    assert "invalid" in out["detail"]
    assert helpers.task_row(env, "SANDBOX-PACKED") is None
    assert env.conn.execute(
        "SELECT COUNT(*) FROM submissions").fetchone()[0] == 0
    assert helpers.attempt_row(env, out["architect_attempt"])["state"] == "failed"
    assert helpers.free_account_slots(env, "arch-1") == 1
    assert _free_worker_slots(env) == 2
