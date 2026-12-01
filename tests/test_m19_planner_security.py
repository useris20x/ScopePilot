"""M19 AC-S1 planner inbox security tests."""

import json
import os
import shlex
import stat

import pytest

import helpers
from scopepilot import gitops, planner
from test_m5_planner import (
    _handles,
    _plan_doc,
    _push_result,
    _result_files,
    _run,
    _setup,
    _task,
    _verdict_doc,
    _workdir,
)


def _inside(path, root):
    try:
        return os.path.commonpath(
            [os.path.realpath(path), root]) == root
    except (OSError, ValueError):
        return False


def _hookless(args):
    return any(arg == "-c" and i + 1 < len(args)
               and args[i + 1] == "core.hooksPath=/dev/null"
               for i, arg in enumerate(args))


def _assert_never_in_inbox(calls, inbox):
    inbox = os.path.realpath(inbox)
    for args, cwd in calls:
        if cwd is not None:
            assert not _inside(cwd, inbox)
        args = [str(a) for a in args]
        for i, arg in enumerate(args):
            if arg == "-C" and i + 1 < len(args):
                assert not _inside(args[i + 1], inbox)
            if arg.startswith("--git-dir="):
                assert not _inside(arg.split("=", 1)[1], inbox)
            if arg == "--git-dir" and i + 1 < len(args):
                assert not _inside(args[i + 1], inbox)


def _assert_hookless_and_never_in_inbox(calls, inbox):
    _assert_never_in_inbox(calls, inbox)
    for args, _cwd in calls:
        assert _hookless([str(a) for a in args])


@pytest.mark.unit
def test_ac_s1_unit_inbox_ref_resolution_uses_no_host_git(
        tmp_path, monkeypatch):
    """AC-S1: loose and packed inbox refs are resolved without running
    host git in (or against) the worker-writable inbox."""
    inbox = str(tmp_path / "inbox.git")
    ref = gitops.attempt_ref("att-ac-s1")
    ref_path = os.path.join(inbox, *ref.split("/"))
    os.makedirs(os.path.dirname(ref_path))
    sha = "a" * 40
    with open(ref_path, "w") as f:
        f.write(sha + "\n")

    def forbidden_git(*args, cwd=None, _stdin=None):
        raise AssertionError("host git must not resolve inbox refs")

    monkeypatch.setattr(gitops, "git", forbidden_git)
    assert planner._candidate_sha(
        str(tmp_path / "missing-canon.git"), inbox, ref) == (sha, None)

    os.remove(ref_path)
    packed = os.path.join(inbox, "packed-refs")
    with open(packed, "w") as f:
        f.write(f"# pack-refs\n{sha} {ref}\n")
    assert planner._candidate_sha(
        str(tmp_path / "missing-canon.git"), inbox, ref) == (sha, None)

    # A worker-controlled FIFO must fail closed, never block the
    # planner while it inspects the untrusted ref namespace.
    os.remove(packed)
    os.mkfifo(ref_path)
    sha_out, bad = planner._candidate_sha(
        str(tmp_path / "missing-canon.git"), inbox, ref)
    assert sha_out is None and "candidate ref missing" in bad


@pytest.mark.unit
def test_ac_s1_unit_stale_canonical_and_symlink_are_not_inbox_evidence(
        tmp_path, monkeypatch):
    """AC-S1: a stale canonical mirror never becomes the authoritative
    inbox candidate, including when the inbox tries to symlink to it."""
    canon, old, seed = helpers.make_repo(tmp_path)
    ref = gitops.attempt_ref("att-ac-s1")
    inbox = str(tmp_path / "inbox.git")
    gitops.git("init", "--bare", inbox)
    gitops.git("update-ref", ref, old, cwd=canon)

    real_git = gitops.git
    calls = []

    def spy_git(*args, cwd=None, _stdin=None):
        calls.append((args, cwd))
        return real_git(*args, cwd=cwd, _stdin=_stdin)

    monkeypatch.setattr(gitops, "git", spy_git)
    sha, bad = planner._candidate_sha(canon, inbox, ref)
    assert sha is None and "inconsistent" in bad
    assert calls
    _assert_hookless_and_never_in_inbox(calls, inbox)

    # A symlinked refs/scopepilot component must not redirect the inbox
    # lookup into canonical's stale mirror files.
    scope_link = os.path.join(inbox, "refs", "scopepilot")
    os.symlink(os.path.join(canon, "refs", "scopepilot"), scope_link)
    sha, bad = planner._candidate_sha(canon, inbox, ref)
    assert sha is None and "inconsistent" in bad
    _assert_hookless_and_never_in_inbox(calls, inbox)

    # The final ref component is no-followed too: a direct symlink to
    # canonical's stale mirror is not inbox evidence either.
    os.unlink(scope_link)
    ref_path = os.path.join(inbox, *ref.split("/"))
    os.makedirs(os.path.dirname(ref_path), exist_ok=True)
    os.symlink(os.path.join(canon, *ref.split("/")), ref_path)
    sha, bad = planner._candidate_sha(canon, inbox, ref)
    assert sha is None and "inconsistent" in bad
    _assert_hookless_and_never_in_inbox(calls, inbox)

    # A genuine newer inbox ref still wins over the stale canonical copy.
    os.unlink(ref_path)
    with open(os.path.join(seed, "new.txt"), "w") as f:
        f.write("new\n")
    gitops.git("add", "new.txt", cwd=seed)
    gitops.git("-c", "user.email=t@t", "-c", "user.name=t",
               "commit", "-m", "new candidate", cwd=seed)
    new = gitops.git("rev-parse", "HEAD", cwd=seed)
    ref_path = os.path.join(inbox, *ref.split("/"))
    os.makedirs(os.path.dirname(ref_path), exist_ok=True)
    with open(ref_path, "w") as f:
        f.write(new + "\n")
    assert planner._candidate_sha(canon, inbox, ref) == (new, None)

    os.remove(ref_path)
    with open(os.path.join(inbox, "packed-refs"), "w") as f:
        f.write(f"# pack-refs\n{new} {ref}\n")
    assert planner._candidate_sha(canon, inbox, ref) == (new, None)


@pytest.mark.unit
def test_ac_s1_unit_result_blob_host_git_reads_are_hookless(
        tmp_path, monkeypatch):
    """AC-S1: canonical object reads of inbox-originated candidates are
    always invoked with repository hooks disabled."""
    canon, head, _seed = helpers.make_repo(tmp_path)
    real_git = gitops.git
    calls = []

    def spy_git(*args, cwd=None, _stdin=None):
        calls.append((args, cwd))
        return real_git(*args, cwd=cwd, _stdin=_stdin)

    monkeypatch.setattr(gitops, "git", spy_git)
    text, bad = planner._result_blob(canon, head, "README.md")
    assert bad is None and text == "x"
    assert len(calls) == 2
    assert all(cwd == canon for _args, cwd in calls)
    for args, _cwd in calls:
        assert args[:2] == ("-c", "core.hooksPath=/dev/null")


def _plant_hooks(repo, marker, names):
    hooks = os.path.join(repo, "hooks")
    os.makedirs(hooks, exist_ok=True)
    for name in names:
        hook = os.path.join(hooks, name)
        with open(hook, "w") as f:
            f.write("#!/bin/sh\n"
                    f"echo {name} >> {shlex.quote(str(marker))}\n")
        os.chmod(hook, stat.S_IRWXU)


@pytest.mark.integration
def test_ac_s1_integration_malicious_hooks_never_run_and_latest_inbox_wins(
        env, tmp_path, monkeypatch):
    """AC-S1 integration: through the real planner/scheduler boundary,
    hooks planted in the worker-writable inbox never run; the latest
    sandboxed inbox candidate, not the stale canonical mirror, is
    accepted and mirrored. The spy starts only after the simulated
    worker push, so the calls it audits are the host planner boundary."""
    _setup(env)
    files = _result_files(env)
    real_git = gitops.git
    boundary_git_calls = []
    recording = {"enabled": False}

    def spy_git(*args, cwd=None, _stdin=None):
        if recording["enabled"]:
            boundary_git_calls.append((args, cwd))
        return real_git(*args, cwd=cwd, _stdin=_stdin)

    monkeypatch.setattr(gitops, "git", spy_git)
    marker = tmp_path / "ac-s1-planner-hook-executed"
    inbox_hook_names = (
        "pre-push", "post-update", "reference-transaction",
        "pre-receive", "update", "post-receive", "post-checkout",
        "post-merge", "pre-auto-gc", "pre-fetch", "post-fetch")
    seen = {}

    def collect(handle):
        attempt_id = _handles(env)[handle]["attempt_id"]
        if not seen:
            _push_result(env, files, handle,
                         json.dumps(_plan_doc([_task("OLD")])))
            inbox = os.path.join(env.data_dir, "inbox",
                                 f"{attempt_id}.git")
            # Simulate the sandboxed second push: canonical is not
            # mounted, so the pre-receive mirror cannot run there.
            os.unlink(os.path.join(inbox, "hooks", "pre-receive"))
            _push_result(env, files, handle,
                         json.dumps(_plan_doc([_task("NEW")])))
            workdir = _workdir(env, attempt_id)
            seen["sha"] = gitops.git("rev-parse", "HEAD", cwd=workdir)
            seen["inbox"] = inbox
            canon = os.path.join(env.data_dir, "repos", "p1.git")
            seen["canon"] = canon
            _plant_hooks(inbox, marker, inbox_hook_names)
            recording["enabled"] = True
        else:
            _push_result(env, files, handle, json.dumps(_verdict_doc()))
        return {"outcome": "completed", "handle": handle}

    env.runner.collect = collect
    out = _run(env, tmp_path)

    assert out["outcome"] == "planned"
    _assert_never_in_inbox(boundary_git_calls, seen["inbox"])
    inbox_calls = [
        (args, cwd) for args, cwd in boundary_git_calls
        if any(str(a) == seen["inbox"] for a in args)]
    assert any("fetch" in [str(a) for a in args]
               for args, _cwd in inbox_calls)
    for args, _cwd in inbox_calls:
        assert _hookless([str(a) for a in args])
    result_reads = [
        args for args, cwd in boundary_git_calls
        if cwd == seen["canon"] and any(
            str(a).startswith(f"{seen['sha']}:") for a in args)]
    assert len(result_reads) == 2
    for args in result_reads:
        assert _hookless([str(a) for a in args])
    assert out["tasks_proposed"] == ["NEW"]
    assert not marker.exists()

    aid = out["architect_attempt"]
    ref = gitops.attempt_ref(aid)
    assert planner._inbox_ref_sha(seen["inbox"], ref) == seen["sha"]
    assert gitops.git_no_hooks("rev-parse", ref,
                               cwd=seen["canon"]) == seen["sha"]
    sub = env.conn.execute(
        "SELECT candidate_sha FROM submissions WHERE attempt_id=?",
        (aid,)).fetchone()
    assert sub["candidate_sha"] == seen["sha"]
