"""M28-REPOONLY tests (D-326 amended AC-3).

Declared check inputs are repo-only: every input must resolve inside the
fresh worktree under test. Outside paths, unresolvable paths, and symlinks
escaping that worktree fail closed at definition and again at run time.
"""

import json
import os
import subprocess
from types import SimpleNamespace

import pytest

from scopepilot import gitops, verifier
from scopepilot.errors import Conflict
from helpers import make_project, make_repo


def _fake_bwrap(monkeypatch, *, rc=0, version="0.9.0"):
    """Mock only the bwrap process boundary; exercise the real verifier path."""
    bwrap_bin = "/usr/bin/bwrap"
    monkeypatch.setattr(
        verifier.shutil, "which",
        lambda c, *a, **k: bwrap_bin if c == "bwrap" else None)
    monkeypatch.setattr(verifier, "_bwrap_version", lambda: version)
    real_run = subprocess.run
    calls = []

    def fake_run(cmd, *args, **kwargs):
        if cmd and cmd[0] == bwrap_bin:
            calls.append(cmd)
            env = kwargs.get("env") or {}
            status_file = env.get(verifier._STATUS_FILE_ENV)
            nonce = env.get(verifier._STATUS_NONCE_ENV)
            if status_file and nonce:
                with open(status_file, "w", encoding="ascii") as f:
                    f.write(nonce)
            return SimpleNamespace(returncode=rc, stdout="", stderr="")
        return real_run(cmd, *args, **kwargs)

    monkeypatch.setattr(subprocess, "run", fake_run)
    return calls


def _git_commit(seed, message):
    gitops.git("add", "-A", cwd=seed)
    gitops.git(
        "-c", "user.email=t@t", "-c", "user.name=t",
        "commit", "-m", message, cwd=seed)
    return gitops.git("rev-parse", "HEAD", cwd=seed)


def _publish_head(seed, canon):
    gitops.git("fetch", seed, "HEAD:refs/heads/staging", cwd=canon)


@pytest.mark.unit
def test_d326_absolute_input_outside_worktree_rejected_at_definition(
        env, tmp_path):
    """D-326: a declared host input outside the repo worktree is not made
    acceptable by being readable, regular, or outside any historical rw root.
    Before the repo-only fix this definition was accepted."""
    canon, _sha, _seed = make_repo(tmp_path / "r-outside")
    make_project(env, "p1")
    outside = tmp_path / "outside-input.txt"
    outside.write_text("host bytes\n")

    with pytest.raises(Conflict, match="outside the repo worktree"):
        verifier.define_check(
            env.conn, project_id="p1", check_id="c-outside",
            argv=["python3", "-c", "pass"], input_paths=[str(outside)],
            repo_path=canon, now=env.clock.now())


@pytest.mark.unit
def test_d326_missing_repo_input_is_unresolvable_at_definition(env, tmp_path):
    """D-326 fail-closed resolution: a declared input that cannot be resolved
    as a regular blob in the approved repository is refused when defined."""
    canon, _sha, _seed = make_repo(tmp_path / "r-missing-input")
    make_project(env, "p1")

    with pytest.raises(Conflict, match="unresolvable|missing"):
        verifier.define_check(
            env.conn, project_id="p1", check_id="c-missing",
            argv=["python3", "-c", "pass"],
            input_paths=["inputs/missing.txt"], repo_path=canon,
            now=env.clock.now())


@pytest.mark.unit
def test_d326_escaping_symlink_rejected_at_definition(env, tmp_path):
    """D-326: a repo symlink whose target leaves the worktree is refused at
    definition time, before any check execution can consume host bytes."""
    outside = tmp_path / "outside-target.txt"
    outside.write_text("host bytes\n")
    _canon, _sha, seed = make_repo(
        tmp_path / "r-def-symlink",
        files={"input.txt": "approved repo bytes\n"})
    victim = os.path.join(seed, "input.txt")
    os.unlink(victim)
    os.symlink(str(outside), victim)
    make_project(env, "p1")

    with pytest.raises(Conflict, match="escapes the repo worktree"):
        verifier.define_check(
            env.conn, project_id="p1", check_id="c-def-symlink",
            argv=["python3", "-c", "pass"],
            input_paths=["input.txt"], repo_path=seed,
            now=env.clock.now())


@pytest.mark.unit
def test_d326_symlink_swapped_after_definition_rejected_at_run(
        env, tmp_path, monkeypatch):
    """D-326 runtime race/change case: the definition names a regular repo
    input, but the leaf is swapped for a symlink escaping the worktree after
    its snapshot. The final run-time containment pass fails before bwrap."""
    outside = tmp_path / "swapped-target.txt"
    outside.write_text("host bytes\n")
    canon, sha, _seed = make_repo(
        tmp_path / "r-run-symlink",
        files={"inputs/config.txt": "approved repo bytes\n"})
    make_project(env, "p1")
    verifier.define_check(
        env.conn, project_id="p1", check_id="c-run-symlink",
        argv=["python3", "-c", "pass"], input_paths=["inputs/config.txt"],
        repo_path=canon, now=env.clock.now())
    _swap_leaf_after_snapshot(monkeypatch, "inputs/config.txt", outside)
    calls = _fake_bwrap(monkeypatch)

    result = verifier.run_check(
        env.conn, canonical_repo=canon, sha=sha,
        check_spec="c-run-symlink", workdirs_dir=str(tmp_path / "wd"),
        project_id="p1", now=env.clock.now())
    assert result["exit_status"] is None
    assert result["error"] == "input-refused"
    assert calls == []
    assert not verifier.result_binding_ok(
        env.conn, result, project_id="p1", sha=sha,
        canonical_repo=canon)


@pytest.mark.unit
def test_d326_symlinked_parent_escape_rejected_at_run(
        env, tmp_path, monkeypatch):
    """D-326 realpath containment: the post-definition swap may replace an
    input's parent directory with a symlink, not only the leaf. Resolving the
    leaf outside the fresh worktree is refused before bwrap."""
    outside_dir = tmp_path / "outside-input-dir"
    outside_dir.mkdir()
    (outside_dir / "config.txt").write_text("host bytes\n")
    canon, sha, _seed = make_repo(
        tmp_path / "r-parent-symlink",
        files={"inputs/config.txt": "approved repo bytes\n"})
    make_project(env, "p1")
    verifier.define_check(
        env.conn, project_id="p1", check_id="c-parent-symlink",
        argv=["python3", "-c", "pass"], input_paths=["inputs/config.txt"],
        repo_path=canon, now=env.clock.now())
    _swap_parent_after_snapshot(
        monkeypatch, "inputs/config.txt", outside_dir)
    calls = _fake_bwrap(monkeypatch)

    result = verifier.run_check(
        env.conn, canonical_repo=canon, sha=sha,
        check_spec="c-parent-symlink", workdirs_dir=str(tmp_path / "wd"),
        project_id="p1", now=env.clock.now())
    assert result["exit_status"] is None
    assert result["error"] == "input-refused"
    assert calls == []
    assert not verifier.result_binding_ok(
        env.conn, result, project_id="p1", sha=sha,
        canonical_repo=canon)


@pytest.mark.unit
def test_d326_bypassed_outside_input_rejected_at_runtime(env, tmp_path, monkeypatch):
    """D-326 runtime fence: a legacy/raw-SQL definition that bypassed
    define_check still cannot execute with an absolute outside input."""
    canon, sha, _seed = make_repo(tmp_path / "r-runtime-outside")
    make_project(env, "p1")
    outside = tmp_path / "legacy-outside.txt"
    outside.write_text("host bytes\n")
    env.conn.execute(
        "INSERT INTO check_definitions (check_id, version, project_id,"
        " argv, fixture_digest, env_digest, timeout_s, created_at,"
        " input_paths) VALUES ('c-runtime-outside', 1, 'p1', ?, '', 'e0',"
        " 60, '0', ?)",
        (json.dumps(["python3", "-c", "pass"]),
         json.dumps([str(outside)])))
    calls = _fake_bwrap(monkeypatch)

    result = verifier.run_check(
        env.conn, canonical_repo=canon, sha=sha,
        check_spec="c-runtime-outside", workdirs_dir=str(tmp_path / "wd"),
        project_id="p1", now=env.clock.now())
    assert result["exit_status"] is None
    assert result["error"] == "input-refused"
    assert calls == []
    assert not verifier.result_binding_ok(
        env.conn, result, project_id="p1", sha=sha, canonical_repo=canon)


@pytest.mark.unit
def test_d326_checkout_conversion_input_rejected_before_execution(
        env, tmp_path, monkeypatch):
    """D-326/F2: the bytes consumed for a repo input must be the immutable
    subject blob bytes. Git attribute checkout conversion (LF -> CRLF here)
    makes the worktree bytes differ, so the run refuses before bwrap instead
    of executing against input bytes result_binding_ok could never validate."""
    canon, sha, _seed = make_repo(
        tmp_path / "r-converted-input",
        files={
            ".gitattributes": "inputs/config.txt text eol=crlf\n",
            "inputs/config.txt": "approved repo bytes\n",
        })
    make_project(env, "p1")
    verifier.define_check(
        env.conn, project_id="p1", check_id="c-converted-input",
        argv=["python3", "-c", "pass"], input_paths=["inputs/config.txt"],
        repo_path=canon, now=env.clock.now())
    calls = _fake_bwrap(monkeypatch)

    result = verifier.run_check(
        env.conn, canonical_repo=canon, sha=sha,
        check_spec="c-converted-input", workdirs_dir=str(tmp_path / "wd"),
        project_id="p1", now=env.clock.now())
    assert result["exit_status"] is None
    assert result["error"] == "input-refused"
    assert calls == []
    assert not verifier.result_binding_ok(
        env.conn, result, project_id="p1", sha=sha, canonical_repo=canon)


@pytest.mark.unit
def test_d326_normal_repo_input_accepted_and_bound(env, tmp_path, monkeypatch):
    """D-326 acceptance case: an ordinary file inside the repo worktree is
    snapshotted, executed against, and bound to the immutable candidate SHA."""
    canon, sha, _seed = make_repo(
        tmp_path / "r-normal-input",
        files={"inputs/config.txt": "approved repo bytes\n"})
    make_project(env, "p1")
    verifier.define_check(
        env.conn, project_id="p1", check_id="c-normal-input",
        argv=["python3", "-c", "pass"], input_paths=["inputs/config.txt"],
        repo_path=canon, now=env.clock.now())
    calls = _fake_bwrap(monkeypatch)

    result = verifier.run_check(
        env.conn, canonical_repo=canon, sha=sha, check_spec="c-normal-input",
        workdirs_dir=str(tmp_path / "wd"), project_id="p1",
        now=env.clock.now())
    assert result["exit_status"] == 0
    assert result["error"] is None
    assert json.loads(result["bound_paths"]) == ["inputs/config.txt"]
    assert result["input_digest"]
    assert calls
    assert verifier.result_binding_ok(
        env.conn, result, project_id="p1", sha=sha, canonical_repo=canon)


@pytest.mark.unit
def test_d326_checkout_leaf_symlink_rejected_at_definition(env, tmp_path):
    """D-328 F1: in a non-bare checkout, replacing a committed input leaf
    with an uncommitted symlink escaping the worktree is refused when the
    check is defined, even though HEAD still contains a regular blob."""
    outside = tmp_path / "checkout-leaf-target.txt"
    outside.write_text("host bytes\n")
    _canon, _sha, seed = make_repo(
        tmp_path / "r-checkout-leaf",
        files={"inputs/config.txt": "approved repo bytes\n"})
    victim = os.path.join(seed, "inputs", "config.txt")
    os.unlink(victim)
    os.symlink(str(outside), victim)
    make_project(env, "p1")

    with pytest.raises(Conflict, match="escapes the repo worktree"):
        verifier.define_check(
            env.conn, project_id="p1", check_id="c-checkout-leaf",
            argv=["python3", "-c", "pass"],
            input_paths=["inputs/config.txt"], repo_path=seed,
            now=env.clock.now())


@pytest.mark.unit
def test_d326_checkout_parent_symlink_rejected_at_definition(env, tmp_path):
    """D-328 F1: in a non-bare checkout, replacing a committed input parent
    directory with an uncommitted escaping symlink is refused at definition."""
    outside_dir = tmp_path / "checkout-parent-target"
    outside_dir.mkdir()
    (outside_dir / "config.txt").write_text("host bytes\n")
    _canon, _sha, seed = make_repo(
        tmp_path / "r-checkout-parent",
        files={"inputs/config.txt": "approved repo bytes\n"})
    victim_dir = os.path.join(seed, "inputs")
    os.unlink(os.path.join(victim_dir, "config.txt"))
    os.rmdir(victim_dir)
    os.symlink(str(outside_dir), victim_dir)
    make_project(env, "p1")

    with pytest.raises(Conflict, match="escapes the repo worktree"):
        verifier.define_check(
            env.conn, project_id="p1", check_id="c-checkout-parent",
            argv=["python3", "-c", "pass"],
            input_paths=["inputs/config.txt"], repo_path=seed,
            now=env.clock.now())


@pytest.mark.unit
def test_d326_fixture_leaf_symlink_escape_rejected_at_definition(env, tmp_path):
    """D-330 F2: fixture paths use the same definition-time realpath
    containment seam as inputs; an uncommitted checkout leaf symlink escaping
    the worktree is refused even though HEAD still contains a regular blob."""
    outside = tmp_path / "fixture-leaf-target.txt"
    outside.write_text("host fixture bytes\n")
    _canon, _sha, seed = make_repo(
        tmp_path / "r-fixture-checkout-leaf",
        files={"fixtures/data.txt": "approved fixture bytes\n"})
    victim = os.path.join(seed, "fixtures", "data.txt")
    os.unlink(victim)
    os.symlink(str(outside), victim)
    make_project(env, "p1")

    with pytest.raises(Conflict, match="escapes the repo worktree"):
        verifier.define_check(
            env.conn, project_id="p1", check_id="c-fixture-checkout-leaf",
            argv=["python3", "-c", "pass"],
            fixture_paths=["fixtures/data.txt"], repo_path=seed,
            now=env.clock.now())


@pytest.mark.unit
def test_d326_fixture_parent_symlink_escape_rejected_at_definition(env, tmp_path):
    """D-330 F2: a parent directory symlink escaping a non-bare checkout is
    refused for a declared fixture at definition time."""
    outside_dir = tmp_path / "fixture-parent-target"
    outside_dir.mkdir()
    (outside_dir / "data.txt").write_text("host fixture bytes\n")
    _canon, _sha, seed = make_repo(
        tmp_path / "r-fixture-checkout-parent",
        files={"fixtures/data.txt": "approved fixture bytes\n"})
    victim_dir = os.path.join(seed, "fixtures")
    os.unlink(os.path.join(victim_dir, "data.txt"))
    os.rmdir(victim_dir)
    os.symlink(str(outside_dir), victim_dir)
    make_project(env, "p1")

    with pytest.raises(Conflict, match="escapes the repo worktree"):
        verifier.define_check(
            env.conn, project_id="p1", check_id="c-fixture-checkout-parent",
            argv=["python3", "-c", "pass"],
            fixture_paths=["fixtures/data.txt"], repo_path=seed,
            now=env.clock.now())


def _swap_leaf_after_snapshot(monkeypatch, rel_path, target):
    """Replace a just-snapshotted worktree leaf with an escaping symlink.

    The verifier's final pre-execution containment pass is the guard under
    test: immutable Git validation and the no-follow snapshot have already
    succeeded when this controlled post-snapshot swap occurs."""
    real_snapshot = verifier._snapshot_worktree_rel

    def wrapper(wt, rel, dest):
        snapshotted = real_snapshot(wt, rel, dest)
        if rel == rel_path and snapshotted[0] == "ok":
            victim = os.path.join(wt, *rel.split("/"))
            os.unlink(victim)
            os.symlink(str(target), victim)
        return snapshotted

    monkeypatch.setattr(verifier, "_snapshot_worktree_rel", wrapper)


def _swap_parent_after_snapshot(monkeypatch, rel_path, target_dir):
    """Replace a just-snapshotted parent directory with an escaping symlink."""
    real_snapshot = verifier._snapshot_worktree_rel

    def wrapper(wt, rel, dest):
        snapshotted = real_snapshot(wt, rel, dest)
        if rel == rel_path and snapshotted[0] == "ok":
            victim = os.path.join(wt, *rel.split("/"))
            parent = os.path.dirname(victim)
            os.unlink(victim)
            os.rmdir(parent)
            os.symlink(str(target_dir), parent)
        return snapshotted

    monkeypatch.setattr(verifier, "_snapshot_worktree_rel", wrapper)


@pytest.mark.unit
def test_d326_fixture_leaf_symlink_escape_rejected_at_run(
        env, tmp_path, monkeypatch):
    """D-330 F2: a fixture leaf swapped to an escaping symlink after its
    snapshot is refused by the final run-time containment pass before bwrap."""
    outside = tmp_path / "fixture-runtime-leaf-target.txt"
    outside.write_text("host fixture bytes\n")
    canon, sha, _seed = make_repo(
        tmp_path / "r-fixture-runtime-leaf",
        files={"fixtures/data.txt": "approved fixture bytes\n"})
    make_project(env, "p1")
    verifier.define_check(
        env.conn, project_id="p1", check_id="c-fixture-runtime-leaf",
        argv=["python3", "-c", "pass"], fixture_paths=["fixtures/data.txt"],
        repo_path=canon, now=env.clock.now())
    _swap_leaf_after_snapshot(monkeypatch, "fixtures/data.txt", outside)
    calls = _fake_bwrap(monkeypatch)

    result = verifier.run_check(
        env.conn, canonical_repo=canon, sha=sha,
        check_spec="c-fixture-runtime-leaf",
        workdirs_dir=str(tmp_path / "wd"), project_id="p1",
        now=env.clock.now())
    assert result["exit_status"] is None
    assert result["error"] == "fixture-invalid"
    assert calls == []
    assert not verifier.result_binding_ok(
        env.conn, result, project_id="p1", sha=sha, canonical_repo=canon)


@pytest.mark.unit
def test_d326_fixture_parent_symlink_escape_rejected_at_run(
        env, tmp_path, monkeypatch):
    """D-330 F2: a fixture parent directory swapped to an escaping symlink
    after snapshotting is refused before bwrap."""
    outside_dir = tmp_path / "fixture-runtime-parent-target"
    outside_dir.mkdir()
    (outside_dir / "data.txt").write_text("host fixture bytes\n")
    canon, sha, _seed = make_repo(
        tmp_path / "r-fixture-runtime-parent",
        files={"fixtures/data.txt": "approved fixture bytes\n"})
    make_project(env, "p1")
    verifier.define_check(
        env.conn, project_id="p1", check_id="c-fixture-runtime-parent",
        argv=["python3", "-c", "pass"], fixture_paths=["fixtures/data.txt"],
        repo_path=canon, now=env.clock.now())
    _swap_parent_after_snapshot(
        monkeypatch, "fixtures/data.txt", outside_dir)
    calls = _fake_bwrap(monkeypatch)

    result = verifier.run_check(
        env.conn, canonical_repo=canon, sha=sha,
        check_spec="c-fixture-runtime-parent",
        workdirs_dir=str(tmp_path / "wd"), project_id="p1",
        now=env.clock.now())
    assert result["exit_status"] is None
    assert result["error"] == "fixture-invalid"
    assert calls == []
    assert not verifier.result_binding_ok(
        env.conn, result, project_id="p1", sha=sha, canonical_repo=canon)


@pytest.mark.unit
def test_d326_normal_repo_fixture_accepted_and_bound(
        env, tmp_path, monkeypatch):
    """D-330 F2 positive case: an ordinary in-worktree fixture passes the
    shared containment seam, executes, and preserves a valid result binding."""
    canon, sha, seed = make_repo(
        tmp_path / "r-normal-fixture",
        files={"fixtures/data.txt": "approved fixture bytes\n"})
    make_project(env, "p1")
    env_digest = verifier.define_check(
        env.conn, project_id="p1", check_id="c-normal-fixture",
        argv=["python3", "-c", "pass"], fixture_paths=["fixtures/data.txt"],
        repo_path=seed, now=env.clock.now())
    calls = _fake_bwrap(monkeypatch)

    result = verifier.run_check(
        env.conn, canonical_repo=canon, sha=sha,
        check_spec="c-normal-fixture", workdirs_dir=str(tmp_path / "wd"),
        project_id="p1", now=env.clock.now())
    assert result["exit_status"] == 0
    assert result["error"] is None
    assert result["definition_env_digest"] == env_digest
    assert result["fixture_digest"]
    assert calls
    assert verifier.result_binding_ok(
        env.conn, result, project_id="p1", sha=sha, canonical_repo=canon)
