"""M28-BIND tests (AC-2, D-326 repo-only AC-3; F1, F2, D-61, M7A AC-3).

Each test targets a specific gap from architect/M28-lead-report.md and
demonstrates fail-closed behavior that would have failed/bypassed before the
M28-BIND fix. D-326 retires the rw-root history rules; declared data inputs
are repo-only, while trusted absolute argv entry files remain snapshot-bound.
"""

import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from types import SimpleNamespace

import pytest

from scopepilot import db, gitops, verifier
from scopepilot.clock import FakeClock
from scopepilot.errors import Conflict, ScopePilotError
from scopepilot.policy import load_policy
from helpers import make_project, make_repo, push_candidate


BWRAP = shutil.which("bwrap")


@pytest.fixture(scope="module")
def sandbox_ok():
    """Skip real-bwrap integration tests when bwrap/userns is unavailable."""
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


def _events(conn, kind):
    return conn.execute(
        "SELECT * FROM events WHERE kind=? ORDER BY event_id", (kind,)
    ).fetchall()


def _fake_bwrap(monkeypatch, *, rc=0, version="0.9.0"):
    """Mock bwrap execution (writing startup nonce) for unit tests."""
    bwrap_bin = "/usr/bin/bwrap"
    monkeypatch.setattr(verifier.shutil, "which",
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


def _commit_file(seed, rel_path, content, message="update"):
    p = os.path.join(seed, rel_path)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as f:
        f.write(content)
    gitops.git("add", "-A", cwd=seed)
    gitops.git("-c", "user.email=t@t", "-c", "user.name=t",
               "commit", "-m", message, cwd=seed)
    return gitops.git("rev-parse", "HEAD", cwd=seed)


def _commit_symlink(seed, rel_path, target, message="symlink"):
    p = os.path.join(seed, rel_path)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    if os.path.lexists(p):
        os.unlink(p)
    os.symlink(target, p)
    gitops.git("add", "-A", cwd=seed)
    gitops.git("-c", "user.email=t@t", "-c", "user.name=t",
               "commit", "-m", message, cwd=seed)
    return gitops.git("rev-parse", "HEAD", cwd=seed)


# ------------------------------------------------------------------ Schema


@pytest.mark.unit
def test_m28_migration_adds_missing_columns_and_preserves_v16_lineage(
        tmp_path):
    """Forward-only additive column repair keeps MIGRATIONS 1..16 intact
    while adding all required verifier binding columns idempotently."""
    assert sorted(db.MIGRATIONS) == list(range(1, 17))
    conn = db.connect(str(tmp_path / "data"))
    try:
        assert db.migrate(conn, FakeClock()) == list(range(1, 17))
        assert db.migrate(conn, FakeClock()) == []
        def_cols = {r[1] for r in conn.execute(
            "PRAGMA table_info(check_definitions)")}
        assert {"fixture_paths", "input_paths", "fixture_repo"} <= def_cols
        res_cols = {r[1] for r in conn.execute(
            "PRAGMA table_info(check_results)")}
        assert {
            "project_id", "sandbox_mode", "bwrap_version",
            "input_digest", "bound_paths", "canonical_repo",
            "definition_env_digest", "error",
        } <= res_cols
    finally:
        conn.close()


@pytest.mark.unit
def test_m28_migration_upgrades_pre_m28_db_and_fails_legacy_rows_closed(
        tmp_path):
    """Pre-M28 v16 database gains missing binding columns without data loss,
    backfills project_id on check_results, and refuses legacy unbound rows."""
    conn = db.connect(str(tmp_path / "data"))
    try:
        assert db.migrate(conn, FakeClock()) == list(range(1, 17))
        for col in ("fixture_paths", "input_paths", "fixture_repo"):
            conn.execute(f"ALTER TABLE check_definitions DROP COLUMN {col}")
        for col in ("project_id", "sandbox_mode", "bwrap_version",
                    "input_digest", "bound_paths", "canonical_repo",
                    "definition_env_digest", "error"):
            conn.execute(f"ALTER TABLE check_results DROP COLUMN {col}")

        argv = ["python3", "-c", ""]
        env_d = hashlib.sha256(
            json.dumps({"argv": argv, "fixtures": ""},
                       sort_keys=True).encode()).hexdigest()[:16]
        res_d = hashlib.sha256(
            json.dumps({"argv": argv, "fixtures": "", "sandbox": "bwrap"},
                       sort_keys=True).encode()).hexdigest()[:16]
        conn.execute(
            "INSERT INTO check_definitions (check_id, version, project_id,"
            " argv, fixture_digest, env_digest, timeout_s, created_at)"
            " VALUES ('c-old', 1, 'p1', ?, '', ?, 60, '0')",
            (json.dumps(argv), env_d))
        conn.execute(
            "INSERT INTO check_results (result_id, check_id, check_version,"
            " sha, env_digest, fixture_digest, exit_status, log_digest,"
            " ran_at, runner)"
            " VALUES ('cr-legacy01', 'c-old', 1, 'abc123', ?, '', 0, 'ld',"
            " '0', 'verifier-local')",
            (res_d,))

        assert db.migrate(conn, FakeClock()) == []
        assert db.migrate(conn, FakeClock()) == []

        row = conn.execute(
            "SELECT * FROM check_results WHERE result_id='cr-legacy01'"
        ).fetchone()
        assert row["project_id"] == "p1"
        assert row["sandbox_mode"] is None
        assert row["bwrap_version"] is None
        assert row["definition_env_digest"] is None
        assert not verifier.result_binding_ok(conn, row, project_id="p1",
                                              sha="abc123")
    finally:
        conn.close()


# ------------------------------------------------------------------ F1


@pytest.mark.unit
def test_f1_fixture_paths_persisted_and_head_drift_after_define_invalidates(
        env, monkeypatch):
    """F1 (baseline gap): before fix, fixture_paths were not persisted and
    run_check blindly copied chk['fixture_digest']. Now fixture_paths are
    stored, runtime-redigested, and drift after define_check fails binding."""
    canon, base, seed = make_repo(
        env.tmp_path / "r-f1-head", files={"fixtures/data.txt": "v1\n"})
    make_project(env, "p1")
    verifier.define_check(
        env.conn, project_id="p1", check_id="c-fix",
        argv=["python3", "-c", "pass"],
        fixture_paths=["fixtures/data.txt"], repo_path=canon,
        now=env.clock.now())

    defn = verifier.get_check(env.conn, "c-fix", "p1")
    assert json.loads(defn["fixture_paths"]) == ["fixtures/data.txt"]
    assert defn["fixture_repo"] == os.path.realpath(canon)
    assert defn["fixture_digest"]

    # Update HEAD fixture after define_check and match it in a candidate sha.
    new_sha = _commit_file(seed, "fixtures/data.txt", "v2\n", "bump fixture")
    gitops.git("fetch", seed, "HEAD:refs/heads/staging", cwd=canon)
    _fake_bwrap(monkeypatch)

    r = verifier.run_check(
        env.conn, canonical_repo=canon, sha=new_sha, check_spec="c-fix",
        workdirs_dir=str(env.tmp_path / "wd"), project_id="p1",
        now=env.clock.now())
    assert r["fixture_digest"] != defn["fixture_digest"]
    assert not verifier.result_binding_ok(
        env.conn, r, project_id="p1", sha=new_sha)


@pytest.mark.unit
def test_f1_fixture_change_after_run_invalidates_binding(env, monkeypatch):
    """F1: a clean result whose repo HEAD fixture changes after run_check
    immediately fails result_binding_ok."""
    canon, base, seed = make_repo(
        env.tmp_path / "r-f1-post", files={"fixtures/spec.json": '{"v":1}\n'})
    make_project(env, "p1")
    verifier.define_check(
        env.conn, project_id="p1", check_id="c-fix2",
        argv=["python3", "-c", "pass"],
        fixture_paths=["fixtures/spec.json"], repo_path=canon,
        now=env.clock.now())
    _fake_bwrap(monkeypatch)

    r = verifier.run_check(
        env.conn, canonical_repo=canon, sha=base, check_spec="c-fix2",
        workdirs_dir=str(env.tmp_path / "wd"), project_id="p1",
        now=env.clock.now())
    assert verifier.result_binding_ok(env.conn, r, project_id="p1", sha=base)

    # Fixture moves at HEAD after the check passed.
    _commit_file(seed, "fixtures/spec.json", '{"v":2}\n', "drift")
    gitops.git("fetch", seed, "HEAD:refs/heads/staging", cwd=canon)
    assert not verifier.result_binding_ok(
        env.conn, r, project_id="p1", sha=base)


@pytest.mark.unit
def test_f1_fixture_deletion_or_git_symlink_invalidates_and_define_refuses(
        env, monkeypatch):
    """F1/symlinks: git symlink fixtures are refused at define_check and
    replacing or deleting a repo fixture after run_check invalidates binding."""
    canon, base, seed = make_repo(
        env.tmp_path / "r-f1-sym", files={"fixtures/f.txt": "ok\n"})
    make_project(env, "p1")

    # Symlink in git HEAD refused at define_check.
    with pytest.raises(Conflict, match="repo_path"):
        verifier.define_check(
            env.conn, project_id="p1", check_id="c-norepo",
            argv=["python3", "-c", "pass"],
            fixture_paths=["fixtures/f.txt"], repo_path=None,
            now=env.clock.now())
    _commit_symlink(seed, "fixtures/sym.txt", "/etc/passwd", "add git symlink")
    gitops.git("fetch", seed, "HEAD:refs/heads/staging", cwd=canon)
    with pytest.raises(Conflict, match="regular blob"):
        verifier.define_check(
            env.conn, project_id="p1", check_id="c-sym",
            argv=["python3", "-c", "pass"],
            fixture_paths=["fixtures/sym.txt"], repo_path=canon,
            now=env.clock.now())

    # Valid fixture defined -> run_check passes -> replaced by git symlink later.
    verifier.define_check(
        env.conn, project_id="p1", check_id="c-ok",
        argv=["python3", "-c", "pass"],
        fixture_paths=["fixtures/f.txt"], repo_path=canon,
        now=env.clock.now())
    head_sha = gitops.git("rev-parse", "HEAD", cwd=canon)
    _fake_bwrap(monkeypatch)
    r = verifier.run_check(
        env.conn, canonical_repo=canon, sha=head_sha, check_spec="c-ok",
        workdirs_dir=str(env.tmp_path / "wd"), project_id="p1",
        now=env.clock.now())
    assert verifier.result_binding_ok(
        env.conn, r, project_id="p1", sha=head_sha)

    _commit_symlink(seed, "fixtures/f.txt", "/etc/passwd", "swap to symlink")
    gitops.git("fetch", seed, "HEAD:refs/heads/staging", cwd=canon)
    assert not verifier.result_binding_ok(
        env.conn, r, project_id="p1", sha=head_sha)


@pytest.mark.unit
def test_f1_candidate_sha_tampering_with_declared_fixture_fails_closed(
        env, monkeypatch):
    """F1: if a candidate SHA alters a declared fixture relative to HEAD,
    run_check fails closed without trusting the tampered fixture."""
    canon, base, seed = make_repo(
        env.tmp_path / "r-f1-tamper", files={"fixtures/f.txt": "approved\n"})
    make_project(env, "p1")
    verifier.define_check(
        env.conn, project_id="p1", check_id="c-tamper",
        argv=["python3", "-c", "pass"],
        fixture_paths=["fixtures/f.txt"], repo_path=canon,
        now=env.clock.now())
    cand_sha = push_candidate(
        seed, "att-1", {"fixtures/f.txt": "tampered\n"}, base=base)
    gitops.git("fetch", str(env.tmp_path / "r-f1-tamper" / "seed"),
               cwd=canon)
    calls = _fake_bwrap(monkeypatch)

    r = verifier.run_check(
        env.conn, canonical_repo=canon, sha=cand_sha, check_spec="c-tamper",
        workdirs_dir=str(env.tmp_path / "wd"), project_id="p1",
        now=env.clock.now())
    assert r["exit_status"] is None
    assert r["error"] == "fixture-mismatch"
    assert calls == []
    assert not verifier.result_binding_ok(
        env.conn, r, project_id="p1", sha=cand_sha)



@pytest.mark.unit
def test_f1_declared_input_paths_persisted_digested_and_mutations_invalidate(
        env, monkeypatch):
    """F1/D-326: repo-relative input_paths are persisted, snapshotted and
    digested at run_check. Because they are repo content, post-run mutation
    means a different candidate SHA rather than a mutable host file; the old
    result never rebinds to that changed SHA or to a forged bound set."""
    canon, sha, seed = make_repo(
        env.tmp_path / "r-in", files={"inputs/config.txt": "alpha\n"})
    make_project(env, "p1")

    verifier.define_check(
        env.conn, project_id="p1", check_id="c-in",
        argv=["python3", "-c", "pass"], input_paths=["inputs/config.txt"],
        repo_path=canon, now=env.clock.now())
    defn = verifier.get_check(env.conn, "c-in", "p1")
    assert json.loads(defn["input_paths"]) == ["inputs/config.txt"]

    _fake_bwrap(monkeypatch)
    r = verifier.run_check(
        env.conn, canonical_repo=canon, sha=sha, check_spec="c-in",
        workdirs_dir=str(env.tmp_path / "wd"), project_id="p1",
        now=env.clock.now())
    assert r["input_digest"]
    assert json.loads(r["bound_paths"]) == ["inputs/config.txt"]
    assert verifier.result_binding_ok(env.conn, r, project_id="p1", sha=sha)

    forged_unbound = dict(r)
    forged_unbound["bound_paths"] = "[]"
    assert not verifier.result_binding_ok(
        env.conn, forged_unbound, project_id="p1", sha=sha)

    changed_sha = push_candidate(
        seed, "att-input-change", {"inputs/config.txt": "beta\n"}, base=sha)
    assert changed_sha != sha
    assert verifier.result_binding_ok(env.conn, r, project_id="p1", sha=sha)
    assert not verifier.result_binding_ok(
        env.conn, r, project_id="p1", sha=changed_sha)


@pytest.mark.unit
def test_f1_tmp_argv_script_change_after_run_invalidates_binding(
        env, monkeypatch):
    """F1/entry binding: even when a /tmp script is only passed in argv (not explicit
    input_paths), run_check binds its snapshotted digest so editing it later
    invalidates result_binding_ok."""
    canon, sha, _ = make_repo(env.tmp_path / "r-tmp-argv")
    make_project(env, "p1")
    script = env.tmp_path / "journey.py"
    script.write_text("print('v1')\n")
    verifier.define_check(
        env.conn, project_id="p1", check_id="c-j",
        argv=["python3", str(script)], now=env.clock.now())
    _fake_bwrap(monkeypatch)

    r = verifier.run_check(
        env.conn, canonical_repo=canon, sha=sha, check_spec="c-j",
        workdirs_dir=str(env.tmp_path / "wd"), project_id="p1",
        now=env.clock.now())
    assert verifier.result_binding_ok(env.conn, r, project_id="p1", sha=sha)

    # F3 counterexample shape: a pre-correction row for the same argv had
    # no recorded entry-input binding. Even with otherwise valid metadata,
    # that unbound/live-root shape must never satisfy the seam.
    forged_unbound = dict(r)
    forged_unbound["bound_paths"] = "[]"
    assert not verifier.result_binding_ok(
        env.conn, forged_unbound, project_id="p1", sha=sha)

    script.write_text("print('v2')\n")
    assert not verifier.result_binding_ok(
        env.conn, r, project_id="p1", sha=sha)


@pytest.mark.unit
def test_f1_compat_plain_off_check_preserves_env_digest_and_argv_shape(env):
    """Compatibility: input-less / fixture-less check keeps plain argv JSON list
    and legacy sandbox='off' env_digest shape."""
    canon, sha, _ = make_repo(env.tmp_path / "r-compat")
    make_project(env, "p1")
    argv = ["python3", "-c", ""]
    verifier.define_check(
        env.conn, project_id="p1", check_id="c-compat", argv=argv,
        now=env.clock.now())
    defn = verifier.get_check(env.conn, "c-compat", "p1")
    assert json.loads(defn["argv"]) == argv
    r = verifier.run_check(
        env.conn, canonical_repo=canon, sha=sha, check_spec="c-compat",
        workdirs_dir=str(env.tmp_path / "wd"), project_id="p1",
        now=env.clock.now(), sandbox="off")
    expected_off = hashlib.sha256(json.dumps(
        {"argv": argv, "fixtures": "", "sandbox": "off"},
        sort_keys=True).encode()).hexdigest()[:16]
    assert r["env_digest"] == expected_off


# ------------------------------------------------------------------ F2


@pytest.mark.unit
def test_f2_unsandboxed_run_refused_without_explicit_opt_out(
        env, monkeypatch):
    """F2: a result produced with sandbox='off' (or transient env escape
    hatch) never satisfies result_binding_ok under default/bwrap policy."""
    canon, sha, _ = make_repo(env.tmp_path / "r-f2-off")
    make_project(env, "p1")
    verifier.define_check(
        env.conn, project_id="p1", check_id="c-f2",
        argv=["python3", "-c", "pass"], now=env.clock.now())

    r_call = verifier.run_check(
        env.conn, canonical_repo=canon, sha=sha, check_spec="c-f2",
        workdirs_dir=str(env.tmp_path / "wd"), project_id="p1",
        now=env.clock.now(), sandbox="off")
    assert r_call["sandbox_mode"] == "off"
    assert not verifier.result_binding_ok(
        env.conn, r_call, policy=load_policy(), project_id="p1", sha=sha)

    monkeypatch.setenv(verifier.SANDBOX_ENV_VAR, "off")
    r_env = verifier.run_check(
        env.conn, canonical_repo=canon, sha=sha, check_spec="c-f2",
        workdirs_dir=str(env.tmp_path / "wd"), project_id="p1",
        now=env.clock.now())
    # The environment override is still persistently set here. Even in
    # that state it is only an execution escape hatch, never project
    # policy, so the unsandboxed result cannot satisfy the binding seam.
    assert os.environ[verifier.SANDBOX_ENV_VAR] == "off"
    assert not verifier.result_binding_ok(
        env.conn, r_env, project_id="p1", sha=sha)
    assert not verifier.result_binding_ok(
        env.conn, r_env, project_id="p1", sha=sha, sandbox="off")


@pytest.mark.unit
def test_f2_bwrap_run_refused_under_explicit_opt_out_policy(
        env, monkeypatch):
    """F2/M7A AC-3: a bwrap result does not satisfy an explicit opt-out
    policy (isolation modes must match exactly)."""
    canon, sha, _ = make_repo(env.tmp_path / "r-f2-bw")
    make_project(env, "p1")
    verifier.define_check(
        env.conn, project_id="p1", check_id="c-f2b",
        argv=["python3", "-c", "pass"], now=env.clock.now())
    _fake_bwrap(monkeypatch)
    r = verifier.run_check(
        env.conn, canonical_repo=canon, sha=sha, check_spec="c-f2b",
        workdirs_dir=str(env.tmp_path / "wd"), project_id="p1",
        now=env.clock.now())
    assert verifier.result_binding_ok(env.conn, r, project_id="p1", sha=sha)
    assert not verifier.result_binding_ok(
        env.conn, r, policy={"verifier": {"isolation": "none"}},
        project_id="p1", sha=sha)


@pytest.mark.unit
def test_f2_explicit_policy_opt_out_forms_and_db_policy_propagation(env):
    """F2: explicit opt-out via policy dict, namespace, or DB projects.policy
    runs unisolated, emits verifier.unisolated, and binds when matched."""
    canon, sha, _ = make_repo(env.tmp_path / "r-f2-opt")
    make_project(env, "p1")
    verifier.define_check(
        env.conn, project_id="p1", check_id="c-opt",
        argv=["python3", "-c", "pass"], now=env.clock.now())

    for pol in (
        {"verifier": {"isolation": "none"}},
        {"verifier_isolation": "none"},
        {"verifier_sandbox": "off"},
        SimpleNamespace(verifier={"isolation": "none"}),
    ):
        r = verifier.run_check(
            env.conn, canonical_repo=canon, sha=sha, check_spec="c-opt",
            workdirs_dir=str(env.tmp_path / "wd"), project_id="p1",
            now=env.clock.now(), policy=pol)
        assert verifier.result_binding_ok(
            env.conn, r, policy=pol, project_id="p1", sha=sha)
        assert not verifier.result_binding_ok(
            env.conn, r, policy=None, project_id="p1", sha=sha)

    # DB projects.policy opt-out works even with policy=None / load_policy()
    env.conn.execute(
        "UPDATE projects SET policy=? WHERE project_id='p1'",
        (json.dumps({"verifier_isolation": "none"}),))
    r_db = verifier.run_check(
        env.conn, canonical_repo=canon, sha=sha, check_spec="c-opt",
        workdirs_dir=str(env.tmp_path / "wd"), project_id="p1",
        now=env.clock.now(), policy=load_policy())
    assert r_db["sandbox_mode"] == "off"
    assert verifier.result_binding_ok(
        env.conn, r_db, policy=load_policy(), project_id="p1", sha=sha)
    assert len(_events(env.conn, "verifier.unisolated")) == 5

    # Reverting projects.policy invalidates the previously unisolated result.
    env.conn.execute(
        "UPDATE projects SET policy='{}' WHERE project_id='p1'")
    assert not verifier.result_binding_ok(
        env.conn, r_db, project_id="p1", sha=sha)


@pytest.mark.unit
def test_f1_project_policy_cannot_be_defeated_by_env_or_per_call(
        env, monkeypatch):
    """M28-BIND-F1 regression: with explicit project policy, neither a
    persistent environment override nor sandbox= can choose another mode.
    Without that policy both overrides may execute off for M15
    compatibility, but the seam still rejects the result."""
    canon, sha, _ = make_repo(env.tmp_path / "r-f2-env")
    make_project(env, "p1")
    verifier.define_check(
        env.conn, project_id="p1", check_id="c-env",
        argv=["python3", "-c", "pass"], now=env.clock.now())

    # Persistent env=off alone: execution may use the escape hatch, but
    # validation with the variable still set must fail closed.
    monkeypatch.setenv(verifier.SANDBOX_ENV_VAR, "off")
    r_env = verifier.run_check(
        env.conn, canonical_repo=canon, sha=sha, check_spec="c-env",
        workdirs_dir=str(env.tmp_path / "wd"), project_id="p1",
        now=env.clock.now())
    assert r_env["sandbox_mode"] == "off"
    assert os.environ[verifier.SANDBOX_ENV_VAR] == "off"
    assert not verifier.result_binding_ok(
        env.conn, r_env, project_id="p1", sha=sha)
    assert not verifier.result_binding_ok(
        env.conn, r_env, project_id="p1", sha=sha, sandbox="off")

    # Explicit project bwrap policy defeats both env=off and sandbox='off'.
    bwrap_policy = {"verifier": {"isolation": "bwrap"}}
    _fake_bwrap(monkeypatch)
    r_bwrap = verifier.run_check(
        env.conn, canonical_repo=canon, sha=sha, check_spec="c-env",
        workdirs_dir=str(env.tmp_path / "wd"), project_id="p1",
        now=env.clock.now(), sandbox="off", policy=bwrap_policy)
    assert r_bwrap["sandbox_mode"] == "bwrap"
    assert verifier.result_binding_ok(
        env.conn, r_bwrap, policy=bwrap_policy, project_id="p1", sha=sha)

    # Explicit project opt-out likewise defeats env/per-call bwrap.
    off_policy = {"verifier": {"isolation": "none"}}
    monkeypatch.setenv(verifier.SANDBOX_ENV_VAR, "bwrap")
    r_off = verifier.run_check(
        env.conn, canonical_repo=canon, sha=sha, check_spec="c-env",
        workdirs_dir=str(env.tmp_path / "wd"), project_id="p1",
        now=env.clock.now(), sandbox="bwrap", policy=off_policy)
    assert r_off["sandbox_mode"] == "off"
    assert verifier.result_binding_ok(
        env.conn, r_off, policy=off_policy, project_id="p1", sha=sha)
    assert not verifier.result_binding_ok(
        env.conn, r_off, project_id="p1", sha=sha)


@pytest.mark.unit
def test_f1_conflicting_project_policy_sources_fail_closed(env, monkeypatch):
    """M28-BIND-F1: a caller-supplied policy cannot contradict the persisted
    projects.policy opt-out/in isolation choice; the conflict itself is a
    closed failure rather than a precedence loophole."""
    canon, sha, _ = make_repo(env.tmp_path / "r-f2-conflict")
    make_project(env, "p1")
    verifier.define_check(
        env.conn, project_id="p1", check_id="c-conflict",
        argv=["python3", "-c", "pass"], now=env.clock.now())
    env.conn.execute(
        "UPDATE projects SET policy=? WHERE project_id='p1'",
        (json.dumps({"verifier_isolation": "bwrap"}),))
    with pytest.raises(ScopePilotError, match="conflicting project"):
        verifier.run_check(
            env.conn, canonical_repo=canon, sha=sha, check_spec="c-conflict",
            workdirs_dir=str(env.tmp_path / "wd"), project_id="p1",
            now=env.clock.now(),
            policy={"verifier": {"isolation": "none"}})

    _fake_bwrap(monkeypatch)
    r = verifier.run_check(
        env.conn, canonical_repo=canon, sha=sha, check_spec="c-conflict",
        workdirs_dir=str(env.tmp_path / "wd"), project_id="p1",
        now=env.clock.now(), sandbox="off")
    assert r["sandbox_mode"] == "bwrap"
    assert verifier.result_binding_ok(env.conn, r, project_id="p1", sha=sha)
    assert not verifier.result_binding_ok(
        env.conn, r, policy={"verifier": {"isolation": "none"}},
        project_id="p1", sha=sha)


@pytest.mark.unit
def test_f2_unknown_or_conflicting_policy_isolation_fails_closed(env):
    """F2: unknown or conflicting isolation settings fail closed."""
    canon, sha, _ = make_repo(env.tmp_path / "r-f2-bad")
    make_project(env, "p1")
    verifier.define_check(
        env.conn, project_id="p1", check_id="c-bad",
        argv=["python3", "-c", "pass"], now=env.clock.now())

    for bad_pol in (
        {"verifier": {"isolation": "docker"}},
        {"verifier": {"unknown_key": "none"}},
        {"verifier": {"isolation": "bwrap"}, "verifier_sandbox": "off"},
        "off",
    ):
        with pytest.raises(ScopePilotError):
            verifier.resolve_isolation(policy=bad_pol)
        with pytest.raises(ScopePilotError):
            verifier.run_check(
                env.conn, canonical_repo=canon, sha=sha, check_spec="c-bad",
                workdirs_dir=str(env.tmp_path / "wd"), project_id="p1",
                now=env.clock.now(), policy=bad_pol)

    r_ok = verifier.run_check(
        env.conn, canonical_repo=canon, sha=sha, check_spec="c-bad",
        workdirs_dir=str(env.tmp_path / "wd"), project_id="p1",
        now=env.clock.now(), sandbox="off")
    env.conn.execute(
        "UPDATE projects SET policy='not-json' WHERE project_id='p1'")
    assert not verifier.result_binding_ok(
        env.conn, r_ok, project_id="p1", sha=sha)


# ------------------------------------------------------------------ M7A AC-3 & AC-2


@pytest.mark.unit
def test_m7a_ac3_bwrap_version_drift_invalidates_binding(env, monkeypatch):
    """M7A AC-3: before fix, no bwrap version was recorded or validated.
    A bwrap version change after execution invalidates result_binding_ok."""
    canon, sha, _ = make_repo(env.tmp_path / "r-bwver")
    make_project(env, "p1")
    verifier.define_check(
        env.conn, project_id="p1", check_id="c-ver",
        argv=["python3", "-c", "pass"], now=env.clock.now())
    _fake_bwrap(monkeypatch, version="0.9.0")

    r = verifier.run_check(
        env.conn, canonical_repo=canon, sha=sha, check_spec="c-ver",
        workdirs_dir=str(env.tmp_path / "wd"), project_id="p1",
        now=env.clock.now())
    assert r["bwrap_version"] == "0.9.0"
    assert verifier.result_binding_ok(env.conn, r, project_id="p1", sha=sha)

    monkeypatch.setattr(verifier, "_bwrap_version", lambda: "0.10.0")
    assert not verifier.result_binding_ok(
        env.conn, r, project_id="p1", sha=sha)


@pytest.mark.unit
def test_m7a_ac3_unknown_or_missing_bwrap_version_fails_closed(
        env, monkeypatch):
    """M7A AC-3: 'unknown' bwrap version never binds even if both recorded
    and current are 'unknown'."""
    canon, sha, _ = make_repo(env.tmp_path / "r-bwunk")
    make_project(env, "p1")
    verifier.define_check(
        env.conn, project_id="p1", check_id="c-unk",
        argv=["python3", "-c", "pass"], now=env.clock.now())
    _fake_bwrap(monkeypatch, version="0.9.0")
    r = verifier.run_check(
        env.conn, canonical_repo=canon, sha=sha, check_spec="c-unk",
        workdirs_dir=str(env.tmp_path / "wd"), project_id="p1",
        now=env.clock.now())

    # Simulate bwrap missing at validation time -> _bwrap_version() == "unknown"
    monkeypatch.setattr(verifier, "_bwrap_version", lambda: "unknown")
    assert not verifier.result_binding_ok(
        env.conn, r, project_id="p1", sha=sha)

    # Even if a row somehow claimed bwrap_version="unknown", it fails closed.
    env.conn.execute(
        "UPDATE check_results SET bwrap_version='unknown' WHERE result_id=?",
        (r["result_id"],))
    row = env.conn.execute(
        "SELECT * FROM check_results WHERE result_id=?", (r["result_id"],)
    ).fetchone()
    assert not verifier.result_binding_ok(
        env.conn, row, project_id="p1", sha=sha)

    # And run_check itself refuses exit_status when bwrap --version fails.
    _fake_bwrap(monkeypatch, version="unknown")
    r2 = verifier.run_check(
        env.conn, canonical_repo=canon, sha=sha, check_spec="c-unk",
        workdirs_dir=str(env.tmp_path / "wd"), project_id="p1",
        now=env.clock.now())
    assert r2["exit_status"] is None
    assert r2["error"] == "sandbox-version-unknown"


@pytest.mark.unit
def test_ac2_project_ownership_enforced_fail_closed(env, monkeypatch):
    """AC-2: project ownership binds fail closed across check_definitions,
    check_results, and result_binding_ok."""
    canon, sha, _ = make_repo(env.tmp_path / "r-proj")
    make_project(env, "p1")
    make_project(env, "p2")
    verifier.define_check(
        env.conn, project_id="p1", check_id="shared-id",
        argv=["python3", "-c", "pass"], now=env.clock.now())
    with pytest.raises(Conflict, match="belongs to project"):
        verifier.define_check(
            env.conn, project_id="p2", check_id="shared-id",
            argv=["python3", "-c", "pass"], now=env.clock.now())

    _fake_bwrap(monkeypatch)
    r = verifier.run_check(
        env.conn, canonical_repo=canon, sha=sha, check_spec="shared-id",
        workdirs_dir=str(env.tmp_path / "wd"), project_id="p1",
        now=env.clock.now())
    assert r["project_id"] == "p1"
    assert verifier.result_binding_ok(env.conn, r, project_id="p1", sha=sha)
    assert not verifier.result_binding_ok(
        env.conn, r, project_id="p2", sha=sha)

    # Missing or mismatched result project_id fails closed.
    env.conn.execute(
        "UPDATE check_results SET project_id=NULL WHERE result_id=?",
        (r["result_id"],))
    assert not verifier.result_binding_ok(env.conn, r["result_id"], sha=sha)
    env.conn.execute(
        "UPDATE check_results SET project_id='p2' WHERE result_id=?",
        (r["result_id"],))
    assert not verifier.result_binding_ok(
        env.conn, r["result_id"], project_id="p1", sha=sha)


@pytest.mark.unit
def test_ac2_sha_binding_enforced_fail_closed(env, monkeypatch):
    """AC-2: wrong SHA or empty SHA fails result_binding_ok."""
    canon, sha1, seed = make_repo(env.tmp_path / "r-sha")
    sha2 = _commit_file(seed, "README.md", "y\n", "next")
    make_project(env, "p1")
    verifier.define_check(
        env.conn, project_id="p1", check_id="c-sha",
        argv=["python3", "-c", "pass"], now=env.clock.now())
    _fake_bwrap(monkeypatch)
    r = verifier.run_check(
        env.conn, canonical_repo=canon, sha=sha1, check_spec="c-sha",
        workdirs_dir=str(env.tmp_path / "wd"), project_id="p1",
        now=env.clock.now())
    assert verifier.result_binding_ok(
        env.conn, r, project_id="p1", sha=sha1)
    assert not verifier.result_binding_ok(
        env.conn, r, project_id="p1", sha=sha2)
    assert not verifier.result_binding_ok(
        env.conn, r, project_id="p1", sha="")


@pytest.mark.unit
def test_ac2_definition_drift_tampering_and_error_rows_fail_closed(
        env, monkeypatch):
    """AC-2: redefining argv, tampering env_digest, deleting definition, or
    errored/NULL/non-expected exit rows fail closed."""
    canon, sha, _ = make_repo(env.tmp_path / "r-drift")
    make_project(env, "p1")
    verifier.define_check(
        env.conn, project_id="p1", check_id="c-drift",
        argv=["python3", "-c", "pass"], now=env.clock.now())
    _fake_bwrap(monkeypatch, rc=0)
    r = verifier.run_check(
        env.conn, canonical_repo=canon, sha=sha, check_spec="c-drift",
        workdirs_dir=str(env.tmp_path / "wd"), project_id="p1",
        now=env.clock.now())
    assert verifier.result_binding_ok(
        env.conn, r, project_id="p1", sha=sha, require_expected_exit=True)

    # Failing exit_status=1 is validly bound for binding check, but rejected
    # when require_expected_exit=True.
    _fake_bwrap(monkeypatch, rc=1)
    r_fail = verifier.run_check(
        env.conn, canonical_repo=canon, sha=sha, check_spec="c-drift",
        workdirs_dir=str(env.tmp_path / "wd"), project_id="p1",
        now=env.clock.now())
    assert verifier.result_binding_ok(
        env.conn, r_fail, project_id="p1", sha=sha,
        require_expected_exit=False)
    assert not verifier.result_binding_ok(
        env.conn, r_fail, project_id="p1", sha=sha,
        require_expected_exit=True)

    # Redefining argv invalidates previous result.
    verifier.define_check(
        env.conn, project_id="p1", check_id="c-drift",
        argv=["python3", "-c", "import sys; sys.exit(0)"],
        now=env.clock.now())
    assert not verifier.result_binding_ok(
        env.conn, r, project_id="p1", sha=sha)

    # Unknown result id / None / deleted definition fail closed.
    assert not verifier.result_binding_ok(env.conn, None)
    assert not verifier.result_binding_ok(env.conn, "cr-missing")
    env.conn.execute("DELETE FROM check_definitions WHERE check_id='c-drift'")
    assert not verifier.result_binding_ok(env.conn, r, project_id="p1")


# ------------------------------------------------------------- D-315 F5


@pytest.mark.unit
def test_f5_timeout_only_redefinition_invalidates_prior_result(
        env, monkeypatch):
    """D-315/F5: redefining only timeout_s changes the definition digest and
    invalidates a prior result. Before the fix argv/fixtures were unchanged,
    no timeout was recorded in either digest, and the old result still bound."""
    canon, sha, _seed = make_repo(env.tmp_path / "r-f5-timeout")
    make_project(env, "p1")
    argv = ["python3", "-c", "pass"]
    verifier.define_check(
        env.conn, project_id="p1", check_id="c-timeout", argv=argv,
        timeout_s=60, now=env.clock.now())
    _fake_bwrap(monkeypatch)
    r = verifier.run_check(
        env.conn, canonical_repo=canon, sha=sha, check_spec="c-timeout",
        workdirs_dir=str(env.tmp_path / "wd"), project_id="p1",
        now=env.clock.now())
    assert verifier.result_binding_ok(env.conn, r, project_id="p1", sha=sha)
    execution_definition = r["definition_env_digest"]
    assert execution_definition

    verifier.define_check(
        env.conn, project_id="p1", check_id="c-timeout", argv=argv,
        timeout_s=1, now=env.clock.now())
    current = verifier.get_check(env.conn, "c-timeout", "p1")
    assert current["timeout_s"] == 1
    assert current["env_digest"] != execution_definition
    assert not verifier.result_binding_ok(
        env.conn, r, project_id="p1", sha=sha)


@pytest.mark.unit
def test_f5_other_definition_semantics_redefinition_invalidates_result(
        env, monkeypatch):
    """D-315/F5: timeout is not a special case. Another check-definition
    semantic (expected_exit) is part of the bound definition digest, so a
    redefinition invalidates prior evidence even when binding does not itself
    require the expected exit."""
    canon, sha, _seed = make_repo(env.tmp_path / "r-f5-expected")
    make_project(env, "p1")
    argv = ["python3", "-c", "pass"]
    verifier.define_check(
        env.conn, project_id="p1", check_id="c-expected", argv=argv,
        timeout_s=60, expected_exit=0, now=env.clock.now())
    _fake_bwrap(monkeypatch, rc=0)
    r = verifier.run_check(
        env.conn, canonical_repo=canon, sha=sha, check_spec="c-expected",
        workdirs_dir=str(env.tmp_path / "wd"), project_id="p1",
        now=env.clock.now())
    assert verifier.result_binding_ok(
        env.conn, r, project_id="p1", sha=sha,
        require_expected_exit=False)

    verifier.define_check(
        env.conn, project_id="p1", check_id="c-expected", argv=argv,
        timeout_s=60, expected_exit=1, now=env.clock.now())
    assert not verifier.result_binding_ok(
        env.conn, r, project_id="p1", sha=sha,
        require_expected_exit=False)


# ------------------------------------------- D-326 inputs & entry binding


@pytest.mark.unit
def test_d326_define_check_refuses_absolute_system_and_prefix_inputs(
        env, monkeypatch, tmp_path):
    """D-326 subsumes the old system-tree input rule: every absolute
    declared input, including system trees and Python prefixes, is refused
    fail-closed at define_check."""
    make_project(env, "p1")
    venv = tmp_path / "venv"
    tool = venv / "bin" / "tool"
    tool.parent.mkdir(parents=True)
    tool.write_text("#!/bin/sh\n")
    monkeypatch.setattr(sys, "prefix", str(venv))
    monkeypatch.setattr(sys, "exec_prefix", str(venv))

    for bad in (
        "/usr/bin/python3",
        "/etc/passwd",
        "/bin/sh",
        "/dev/null",
        "/proc/cpuinfo",
        "/opt/something",
        "/root/secret",
        "/",
        "/tmp",
        str(tool),
    ):
        with pytest.raises(Conflict):
            verifier.define_check(
                env.conn, project_id="p1", check_id="c-sys",
                argv=["python3", "-c", "pass"], input_paths=[bad],
                now=env.clock.now())
    assert env.conn.execute(
        "SELECT COUNT(*) FROM check_definitions").fetchone()[0] == 0


@pytest.mark.unit
def test_ac3_define_check_refuses_home_and_ancestors_and_files_inside_home(
        env, monkeypatch, tmp_path):
    """D-326 subsumes the old HOME input rule: input_paths equal to $HOME,
    an ancestor of $HOME, or inside $HOME are absolute host paths and are
    refused fail-closed."""
    make_project(env, "p1")
    fake_parent = tmp_path / "homes"
    fake_home = fake_parent / "alice"
    fake_home.mkdir(parents=True)
    secret = fake_home / "secret.txt"
    secret.write_text("SECRET\n")
    monkeypatch.setenv("HOME", str(fake_home))

    for bad in (str(fake_home), str(fake_parent), str(secret)):
        with pytest.raises(Conflict):
            verifier.define_check(
                env.conn, project_id="p1", check_id="c-home",
                argv=["python3", "-c", "pass"], input_paths=[bad],
                now=env.clock.now())


@pytest.mark.unit
def test_ac3_define_check_refuses_symlinks_traversal_and_non_regular_files(
        env, tmp_path):
    """D-326: host symlinks, dangling symlinks, symlinked ancestor dirs,
    '..' traversal, directories, FIFOs, and trailing slashes are refused.
    Absolute host spellings fail simply because declared inputs are
    repo-only; repo symlinks are covered in test_m28_repoonly.py."""
    make_project(env, "p1")
    real_file = tmp_path / "real.txt"
    real_file.write_text("ok\n")
    real_dir = tmp_path / "adir"
    real_dir.mkdir()
    direct_sym = tmp_path / "direct_link"
    direct_sym.symlink_to(real_file)
    dangling_sym = tmp_path / "dangling_link"
    dangling_sym.symlink_to(tmp_path / "absent_target")
    sym_dir = tmp_path / "link_dir"
    sym_dir.symlink_to(real_dir)
    (real_dir / "nested.txt").write_text("hi\n")
    fifo = tmp_path / "pipe.fifo"
    os.mkfifo(fifo)

    for bad in (
        str(direct_sym),
        str(dangling_sym),
        str(sym_dir / "nested.txt"),
        str(real_dir),
        str(fifo),
        f"{tmp_path}/adir/../real.txt",
        f"{real_file}/",
        "../outside.txt",
        ".git/config",
        "",
    ):
        with pytest.raises(Conflict):
            verifier.define_check(
                env.conn, project_id="p1", check_id="c-sym",
                argv=["python3", "-c", "pass"], input_paths=[bad],
                now=env.clock.now())


@pytest.mark.unit
def test_d326_bypassed_db_definition_with_absolute_input_fails_closed(
        env, monkeypatch, tmp_path):
    """D-326: even if a check_definitions row bypassed define_check via
    raw SQL, run_check refuses absolute system/HOME/traversal inputs before
    spawning bwrap."""
    canon, sha, _ = make_repo(env.tmp_path / "r-bypass")
    make_project(env, "p1")
    calls = _fake_bwrap(monkeypatch)
    traversal = f"{tmp_path}/../evil.txt"
    for idx, bad in enumerate(
        ("/usr/bin/python3", os.path.expanduser("~"), traversal)
    ):
        cid = f"c-byp-{idx}"
        env.conn.execute(
            "INSERT INTO check_definitions (check_id, version, project_id,"
            " argv, fixture_digest, env_digest, timeout_s, created_at,"
            " input_paths) VALUES (?, 1, 'p1', ?, '', 'e0', 60, '0', ?)",
            (cid, json.dumps(["python3", "-c", "pass"]), json.dumps([bad])))
        r = verifier.run_check(
            env.conn, canonical_repo=canon, sha=sha, check_spec=cid,
            workdirs_dir=str(tmp_path / "wd"), project_id="p1",
            now=env.clock.now())
        assert r["exit_status"] is None
        assert r["error"] == "input-refused"
        assert not verifier.result_binding_ok(env.conn, r, project_id="p1",
                                              sha=sha)
    assert calls == []
    assert len(_events(env.conn, "verifier.isolation_error")) == 3




@pytest.mark.integration
def test_ac3_masked_ro_binds_refuses_symlinks_dirs_and_fake_home_under_tmp(
        env, sandbox_ok, monkeypatch, tmp_path):
    """AC-3 entry binding (would fail before fix): _masked_ro_binds previously accepted
    directories and $HOME files under /tmp. Inside real bwrap, passing a
    fake $HOME dir/file or symlink under /tmp in argv stays masked."""
    fake_home = tmp_path / "fake_home"
    fake_home.mkdir()
    secret = fake_home / "secret.txt"
    secret.write_text("TOP_SECRET_HOME\n")
    monkeypatch.setenv("HOME", str(fake_home))

    ext_dir = tmp_path / "ext_dir"
    ext_dir.mkdir()
    sym = tmp_path / "sym_file"
    sym.symlink_to(secret)

    binds = verifier._masked_ro_binds(
        [str(fake_home), str(secret), str(ext_dir), str(sym)], [])
    assert binds == []

    # A positional argv operand is a check-entry input: because it is inside
    # the fake host HOME it is refused at definition, never bound live.
    canon, sha, _ = make_repo(tmp_path / "r-mask")
    make_project(env, "p1")
    with pytest.raises(Conflict, match="host HOME"):
        verifier.define_check(
            env.conn, project_id="p1", check_id="c-leak-refused",
            argv=["/bin/sh", "-c", "true", str(secret)],
            now=env.clock.now())

    # By contrast, a path embedded in the shell command is an undeclared
    # arbitrary runtime read, not an input binding. It remains invisible
    # because host /tmp is masked; this preserves the M15 behavior without
    # pretending its bytes are bound evidence.
    verifier.define_check(
        env.conn, project_id="p1", check_id="c-leak",
        argv=["/bin/sh", "-c", f"test -e {str(secret)!r}"],
        now=env.clock.now())
    r = verifier.run_check(
        env.conn, canonical_repo=canon, sha=sha, check_spec="c-leak",
        workdirs_dir=str(tmp_path / "wd"), project_id="p1",
        now=env.clock.now())
    assert r["exit_status"] != 0



@pytest.mark.integration
def test_entry_snapshot_prevents_host_modification_and_deletion_race_real_bwrap(
        env, sandbox_ok, tmp_path):
    """Real bwrap: absolute argv check-entry files are snapshotted once
    into td/inputs and bound from snapshots (never live). Modifying/unlinking
    host files mid-check does not alter what the check reads, and post-run
    host changes invalidate result_binding_ok."""
    canon, sha, _ = make_repo(tmp_path / "r-race")
    make_project(env, "p1")
    inp = tmp_path / "fixture_input.txt"
    inp.write_text("BOUND_BYTES")
    script = tmp_path / "check_script.py"
    script.write_text(
        "import sys, time\n"
        "time.sleep(0.4)\n"
        "data = open(sys.argv[1]).read()\n"
        "sys.exit(0 if data == 'BOUND_BYTES' else 2)\n"
    )
    verifier.define_check(
        env.conn, project_id="p1", check_id="c-race",
        argv=["python3", str(script), str(inp)], now=env.clock.now())

    # Mutate host input and script while the sandboxed check is sleeping.
    def mutate_during_run():
        time.sleep(0.15)
        inp.write_text("MUTATED_DURING_RUN")
        script.unlink()

    import threading
    t = threading.Thread(target=mutate_during_run)
    t.start()
    try:
        r = verifier.run_check(
            env.conn, canonical_repo=canon, sha=sha, check_spec="c-race",
            workdirs_dir=str(tmp_path / "wd"), project_id="p1",
            now=env.clock.now())
    finally:
        t.join()

    # The check inside bwrap read the snapshot ('BOUND_BYTES') and exited 0.
    assert r["exit_status"] == 0
    # Post-run revalidation sees the host input changed/script unlinked -> False.
    assert not verifier.result_binding_ok(
        env.conn, r, project_id="p1", sha=sha)



@pytest.mark.unit
def test_entry_snapshot_failure_fails_closed_without_live_fallback(
        env, monkeypatch, tmp_path):
    """An unreadable argv entry input or FIFO that cannot be snapshotted
    fails closed without falling back to a live mount or spawning bwrap."""
    canon, sha, _ = make_repo(tmp_path / "r-snapfail")
    make_project(env, "p1")
    inp = tmp_path / "unreadable.txt"
    inp.write_text("x\n")
    inp.chmod(0)
    verifier.define_check(
        env.conn, project_id="p1", check_id="c-sf",
        argv=["python3", "-c", "pass", str(inp)], now=env.clock.now())
    calls = _fake_bwrap(monkeypatch)
    try:
        r = verifier.run_check(
            env.conn, canonical_repo=canon, sha=sha, check_spec="c-sf",
            workdirs_dir=str(tmp_path / "wd"), project_id="p1",
            now=env.clock.now())
    finally:
        inp.chmod(0o600)
    assert r["exit_status"] is None
    assert r["error"] == "snapshot-failed"
    assert calls == []
    assert len(_events(env.conn, "verifier.isolation_error")) == 1

    # Direct O_NOFOLLOW | O_NONBLOCK snapshot/hash refusal on symlink and FIFO.
    fifo = tmp_path / "direct.fifo"
    os.mkfifo(fifo)
    sym = tmp_path / "direct.sym"
    sym.symlink_to(inp)
    snap_dest = tmp_path / "snap_out"
    assert verifier._snapshot_file_nofollow(str(fifo), str(snap_dest)) is None
    assert not snap_dest.exists()
    assert verifier._snapshot_file_nofollow(str(sym), str(snap_dest)) is None
    assert not snap_dest.exists()
    assert verifier._hash_file_nofollow(str(fifo)) is None
    assert verifier._hash_file_nofollow(str(sym)) is None



@pytest.mark.integration
def test_entry_snapshot_preserves_executable_mode_real_bwrap(
        env, sandbox_ok, tmp_path):
    """An executable argv entry script preserves its +x mode in the
    private snapshot and runs inside real bwrap."""
    canon, sha, _ = make_repo(tmp_path / "r-exec")
    make_project(env, "p1")
    runner_sh = tmp_path / "run_input.sh"
    runner_sh.write_text("#!/bin/sh\nexit 0\n")
    runner_sh.chmod(0o755)
    verifier.define_check(
        env.conn, project_id="p1", check_id="c-exec",
        argv=[str(runner_sh)], now=env.clock.now())

    r = verifier.run_check(
        env.conn, canonical_repo=canon, sha=sha, check_spec="c-exec",
        workdirs_dir=str(tmp_path / "wd"), project_id="p1",
        now=env.clock.now())
    assert r["exit_status"] == 0
    assert verifier.result_binding_ok(env.conn, r, project_id="p1", sha=sha)


@pytest.mark.unit
def test_ac3_d61_python_prefix_equal_or_ancestor_of_home_refused(
        env, monkeypatch, tmp_path):
    """AC-3 / D-61: even under M15's / ro-bind layout, sys.prefix equal to
    $HOME or an ancestor of $HOME fails closed without spawning bwrap, while
    a prefix strictly inside $HOME succeeds."""
    canon, sha, _ = make_repo(tmp_path / "r-d61")
    make_project(env, "p1")
    verifier.define_check(
        env.conn, project_id="p1", check_id="c-d61",
        argv=["python3", "-c", "pass"], now=env.clock.now())
    fake_parent = tmp_path / "u"
    fake_home = fake_parent / "alice"
    fake_prefix_inside = fake_home / "miniconda3"
    fake_prefix_inside.mkdir(parents=True)
    monkeypatch.setenv("HOME", str(fake_home))

    calls = _fake_bwrap(monkeypatch)
    for bad_prefix in (str(fake_home), str(fake_parent), "/"):
        monkeypatch.setattr(sys, "prefix", bad_prefix)
        monkeypatch.setattr(sys, "exec_prefix", bad_prefix)
        r = verifier.run_check(
            env.conn, canonical_repo=canon, sha=sha, check_spec="c-d61",
            workdirs_dir=str(tmp_path / "wd"), project_id="p1",
            now=env.clock.now())
        assert r["exit_status"] is None
        assert r["error"] == "sandbox-bind-refused"
    assert calls == []

    monkeypatch.setattr(sys, "prefix", str(fake_prefix_inside))
    monkeypatch.setattr(sys, "exec_prefix", str(fake_prefix_inside))
    r_ok = verifier.run_check(
        env.conn, canonical_repo=canon, sha=sha, check_spec="c-d61",
        workdirs_dir=str(tmp_path / "wd"), project_id="p1",
        now=env.clock.now())
    assert r_ok["exit_status"] == 0
    assert len(calls) == 1
    assert verifier.result_binding_ok(env.conn, r_ok, project_id="p1", sha=sha)



@pytest.mark.integration
def test_m28_real_bwrap_end_to_end_binding_lifecycle(
        env, sandbox_ok, tmp_path):
    """Real bwrap integration covering AC-2/AC-3 end-to-end with both
    fixture_paths and repo-only input_paths."""
    canon, base, seed = make_repo(
        tmp_path / "r-e2e",
        files={
            "fixtures/expected.txt": "gold\n",
            "inputs/runtime.txt": "gold\n",
        })
    make_project(env, "p1")
    make_project(env, "p2")

    verifier.define_check(
        env.conn, project_id="p1", check_id="c-e2e",
        argv=[
            "python3", "-c",
            "import sys\n"
            "f = open('fixtures/expected.txt').read()\n"
            "i = open('inputs/runtime.txt').read()\n"
            "sys.exit(0 if f == i == 'gold\\n' else 1)\n",
        ],
        fixture_paths=["fixtures/expected.txt"],
        input_paths=["inputs/runtime.txt"],
        repo_path=canon,
        now=env.clock.now())

    r = verifier.run_check(
        env.conn, canonical_repo=canon, sha=base, check_spec="c-e2e",
        workdirs_dir=str(tmp_path / "wd"), project_id="p1",
        now=env.clock.now())
    assert r["exit_status"] == 0
    assert r["sandbox_mode"] == "bwrap"
    assert r["bwrap_version"] and r["bwrap_version"] != "unknown"
    assert verifier.result_binding_ok(
        env.conn, r, project_id="p1", sha=base, canonical_repo=canon,
        require_expected_exit=True)

    # Wrong project / wrong SHA / unknown SHA with sha=None / opt-out fail
    assert not verifier.result_binding_ok(
        env.conn, r, project_id="p2", sha=base, canonical_repo=canon)
    assert not verifier.result_binding_ok(
        env.conn, r, project_id="p1", sha="0" * 40, canonical_repo=canon)
    forged_sha = dict(r)
    forged_sha["sha"] = "0" * 40
    assert not verifier.result_binding_ok(
        env.conn, forged_sha, project_id="p1", canonical_repo=canon)
    assert not verifier.result_binding_ok(
        env.conn, r, policy={"verifier": {"isolation": "none"}},
        project_id="p1", sha=base, canonical_repo=canon)

    # Mutating repo HEAD fixture invalidates the old result.
    _commit_file(seed, "fixtures/expected.txt", "bronze\n", "change fixture")
    gitops.git("fetch", seed, "HEAD:refs/heads/staging", cwd=canon)
    assert not verifier.result_binding_ok(
        env.conn, r, project_id="p1", sha=base, canonical_repo=canon)


# ---------------------------------------------------------- correction F2/F3


@pytest.mark.integration
def test_d314_undeclared_worktree_file_invalid_when_candidate_sha_changes(
        env, sandbox_ok, tmp_path):
    """D-314 amended AC-3: undeclared worktree bytes are worker-influenced
    through the candidate SHA even though they are not input-bound. A result
    for the SHA whose bytes passed cannot satisfy the changed candidate."""
    canon, sha1, seed = make_repo(
        tmp_path / "r-d314", files={"undeclared.txt": "alpha\n"})
    make_project(env, "p1")
    verifier.define_check(
        env.conn, project_id="p1", check_id="c-d314-worktree-sha",
        argv=[
            "python3", "-c",
            "import sys\n"
            "data = open('undeclared.txt').read()\n"
            "sys.exit(0 if data == 'alpha\\n' else 1)\n",
        ],
        now=env.clock.now())

    r = verifier.run_check(
        env.conn, canonical_repo=canon, sha=sha1,
        check_spec="c-d314-worktree-sha",
        workdirs_dir=str(tmp_path / "wd"), project_id="p1",
        now=env.clock.now())
    assert r["exit_status"] == 0
    assert json.loads(r["bound_paths"]) == []
    assert r["input_digest"] == ""
    assert verifier.result_binding_ok(
        env.conn, r, project_id="p1", sha=sha1, canonical_repo=canon,
        require_expected_exit=True)

    sha2 = push_candidate(
        seed, "att-d314", {"undeclared.txt": "beta\n"},
        message="change undeclared worktree bytes")
    assert sha2 != sha1
    gitops.git("cat-file", "-e", f"{sha2}^{{commit}}", cwd=canon)
    assert verifier.result_binding_ok(
        env.conn, r, project_id="p1", sha=sha1, canonical_repo=canon,
        require_expected_exit=True)
    assert not verifier.result_binding_ok(
        env.conn, r, project_id="p1", sha=sha2, canonical_repo=canon,
        require_expected_exit=True)



@pytest.mark.integration
def test_f2_transient_input_swap_cannot_rebind_snapshot_bytes_real_bwrap(
        env, sandbox_ok, tmp_path, monkeypatch):
    """M28-BIND-F2 counterexample: replace an argv check-entry input after
    the snapshot/hash but before execution. The check must consume the
    private snapshot bytes (alpha), never the transient live bytes (beta);
    when the host bytes are restored, the recorded digest validates again."""
    canon, sha, _ = make_repo(tmp_path / "r-f2-transient")
    make_project(env, "p1")
    inp = tmp_path / "declared.bin"
    inp.write_text("alpha")
    script = tmp_path / "read_input.py"
    script.write_text(
        "import sys\n"
        "data = open(sys.argv[1]).read()\n"
        "sys.exit(0 if data == 'alpha' else 2)\n"
    )
    verifier.define_check(
        env.conn, project_id="p1", check_id="c-transient",
        argv=["python3", str(script), str(inp)], now=env.clock.now())

    real_snapshot = verifier._snapshot_file_nofollow

    def swap_after_snapshot(src, dst):
        digest = real_snapshot(src, dst)
        if src == str(inp):
            inp.write_text("beta")
        return digest

    monkeypatch.setattr(
        verifier, "_snapshot_file_nofollow", swap_after_snapshot)
    r = verifier.run_check(
        env.conn, canonical_repo=canon, sha=sha, check_spec="c-transient",
        workdirs_dir=str(tmp_path / "wd"), project_id="p1",
        now=env.clock.now())

    assert inp.read_text() == "beta"
    assert r["exit_status"] == 0
    assert not verifier.result_binding_ok(
        env.conn, r, project_id="p1", sha=sha)
    inp.write_text("alpha")
    assert verifier.result_binding_ok(
        env.conn, r, project_id="p1", sha=sha)


@pytest.mark.integration
def test_f2_self_modified_repo_fixture_cannot_be_consumed_real_bwrap(
        env, sandbox_ok, tmp_path):
    """M28-BIND-F2 counterexample: a check in the writable worktree tries to
    rename the fixture ancestor away, recreate it, and overwrite the declared
    fixture before reading. Read-only ancestor+file snapshot binds make the
    consumed bytes remain the approved gold bytes. Before the fix this test
    exits 2 because the self-modified bytes are consumed."""
    canon, base, _seed = make_repo(
        tmp_path / "r-f2-selfmod",
        files={"fixtures/deep/expected.txt": "gold\n"})
    make_project(env, "p1")
    code = (
        "import os, sys\n"
        "try: os.rename('fixtures', 'fixtures_moved')\n"
        "except OSError: pass\n"
        "try: os.makedirs('fixtures/deep', exist_ok=True)\n"
        "except OSError: pass\n"
        "try:\n"
        "    open('fixtures/deep/expected.txt', 'w').write('evil\\n')\n"
        "except OSError: pass\n"
        "try: data = open('fixtures/deep/expected.txt').read()\n"
        "except OSError: data = 'missing'\n"
        "sys.exit(0 if data == 'gold\\n' else 2)\n"
    )
    verifier.define_check(
        env.conn, project_id="p1", check_id="c-selfmod",
        argv=["python3", "-c", code],
        fixture_paths=["fixtures/deep/expected.txt"], repo_path=canon,
        now=env.clock.now())

    r = verifier.run_check(
        env.conn, canonical_repo=canon, sha=base, check_spec="c-selfmod",
        workdirs_dir=str(tmp_path / "wd"), project_id="p1",
        now=env.clock.now())
    assert r["exit_status"] == 0, r["log_digest"]
    assert verifier.result_binding_ok(
        env.conn, r, project_id="p1", sha=base, canonical_repo=canon)



@pytest.mark.integration
def test_f2_self_modified_relative_input_cannot_be_consumed_real_bwrap(
        env, sandbox_ok, tmp_path):
    """M28-BIND-F2: repo-relative declared input_paths get the same writable-
    worktree protection as fixture_paths; a self-modification attempt does
    not determine the bytes the check consumes."""
    canon, base, _seed = make_repo(
        tmp_path / "r-f2-relself",
        files={"inputs/config.txt": "gold\n"})
    make_project(env, "p1")
    code = (
        "import os, sys\n"
        "try: os.rename('inputs', 'inputs_moved')\n"
        "except OSError: pass\n"
        "try: os.makedirs('inputs', exist_ok=True)\n"
        "except OSError: pass\n"
        "try:\n"
        "    open('inputs/config.txt', 'w').write('evil\\n')\n"
        "except OSError: pass\n"
        "try: data = open('inputs/config.txt').read()\n"
        "except OSError: data = 'missing'\n"
        "sys.exit(0 if data == 'gold\\n' else 2)\n"
    )
    verifier.define_check(
        env.conn, project_id="p1", check_id="c-relself",
        argv=["python3", "-c", code], input_paths=["inputs/config.txt"],
        repo_path=canon, now=env.clock.now())

    r = verifier.run_check(
        env.conn, canonical_repo=canon, sha=base, check_spec="c-relself",
        workdirs_dir=str(tmp_path / "wd"), project_id="p1",
        now=env.clock.now())
    assert r["exit_status"] == 0
    assert r["input_digest"]
    assert json.loads(r["bound_paths"]) == ["inputs/config.txt"]
    assert verifier.result_binding_ok(
        env.conn, r, project_id="p1", sha=base, canonical_repo=canon)



@pytest.mark.unit
def test_f2_normal_relative_entry_script_accepted_and_bound(env, monkeypatch):
    """M28-BIND-F2 positive control: a regular interpreter-script operand in
    the candidate worktree remains accepted and is digest-bound when its
    checkout bytes exactly match the immutable subject blob."""
    canon, sha, _seed = make_repo(
        env.tmp_path / "r-entry-normal",
        files={"check.py": "import sys\nsys.exit(0)\n"})
    make_project(env, "p1")
    verifier.define_check(
        env.conn, project_id="p1", check_id="c-entry-normal",
        argv=["python3", "check.py"], now=env.clock.now())
    calls = _fake_bwrap(monkeypatch)

    r = verifier.run_check(
        env.conn, canonical_repo=canon, sha=sha, check_spec="c-entry-normal",
        workdirs_dir=str(env.tmp_path / "wd"), project_id="p1",
        now=env.clock.now())
    assert r["exit_status"] == 0
    assert r["error"] is None
    assert json.loads(r["bound_paths"]) == ["check.py"]
    assert r["input_digest"]
    assert calls
    assert verifier.result_binding_ok(
        env.conn, r, project_id="p1", sha=sha, canonical_repo=canon)


@pytest.mark.integration
def test_f2_root_relative_entry_script_cannot_be_replaced_real_bwrap(
        env, sandbox_ok, tmp_path):
    """M28-BIND-F2 root-level mount edge: a relative entry script at the
    writable worktree root is still consumed from its read-only snapshot. The
    payload cannot rename/replace that mountpoint and reread substitute bytes."""
    code = (
        "import os, sys\n"
        "try: os.rename('check.py', 'check-moved.py')\n"
        "except OSError: pass\n"
        "try:\n"
        "    open('check.py', 'w').write('evil\\n')\n"
        "except OSError: pass\n"
        "try: data = open('check.py').read()\n"
        "except OSError: data = 'missing'\n"
        "sys.exit(0 if 'ROOT_SCRIPT_MARK' in data else 2)\n"
        "# ROOT_SCRIPT_MARK\n"
    )
    canon, sha, _seed = make_repo(
        tmp_path / "r-entry-root-selfmod", files={"check.py": code})
    make_project(env, "p1")
    verifier.define_check(
        env.conn, project_id="p1", check_id="c-entry-root-selfmod",
        argv=["python3", "check.py"], now=env.clock.now())

    r = verifier.run_check(
        env.conn, canonical_repo=canon, sha=sha,
        check_spec="c-entry-root-selfmod", workdirs_dir=str(tmp_path / "wd"),
        project_id="p1", now=env.clock.now())
    assert r["exit_status"] == 0
    assert verifier.result_binding_ok(
        env.conn, r, project_id="p1", sha=sha, canonical_repo=canon)


@pytest.mark.unit
def test_f2_checkout_converted_relative_entry_script_refused_before_bwrap(
        env, monkeypatch):
    """M28-BIND-F2: relative interpreter-script entry bytes must also be the
    immutable subject blob bytes. If git attributes convert the worktree
    checkout (LF -> CRLF), execution refuses before bwrap instead of consuming
    bytes that result_binding_ok cannot revalidate from the candidate SHA."""
    canon, sha, _seed = make_repo(
        env.tmp_path / "r-entry-converted",
        files={
            ".gitattributes": "check.py text eol=crlf\n",
            "check.py": "import sys\nsys.exit(0)\n",
        })
    make_project(env, "p1")
    verifier.define_check(
        env.conn, project_id="p1", check_id="c-entry-converted",
        argv=["python3", "check.py"], now=env.clock.now())
    calls = _fake_bwrap(monkeypatch)

    r = verifier.run_check(
        env.conn, canonical_repo=canon, sha=sha,
        check_spec="c-entry-converted", workdirs_dir=str(env.tmp_path / "wd"),
        project_id="p1", now=env.clock.now())
    assert r["exit_status"] is None
    assert r["error"] == "input-refused"
    assert calls == []
    assert not verifier.result_binding_ok(
        env.conn, r, project_id="p1", sha=sha, canonical_repo=canon)


@pytest.mark.unit
def test_f2_off_mode_with_declared_or_entry_inputs_never_executes(env):
    """M28-BIND-F2: off mode cannot mount immutable snapshots. Even under an
    explicit project opt-out, a check with declared/check-entry inputs fails
    closed before exec rather than hashing one byte stream and consuming
    another through live paths."""
    canon, sha, _ = make_repo(
        env.tmp_path / "r-f2-off-input",
        files={"inputs/config.txt": "alpha\n"})
    make_project(env, "p1")
    probe = env.tmp_path / "payload-ran"
    code = f"open({str(probe)!r}, 'w').write('ran')"
    verifier.define_check(
        env.conn, project_id="p1", check_id="c-off-input",
        argv=["python3", "-c", code], input_paths=["inputs/config.txt"],
        repo_path=canon, now=env.clock.now())
    pol = {"verifier": {"isolation": "off"}}

    r = verifier.run_check(
        env.conn, canonical_repo=canon, sha=sha, check_spec="c-off-input",
        workdirs_dir=str(env.tmp_path / "wd"), project_id="p1",
        now=env.clock.now(), policy=pol)
    assert r["exit_status"] is None
    assert r["error"] == "snapshot-unenforceable"
    assert not probe.exists()
    assert not verifier.result_binding_ok(
        env.conn, r, policy=pol, project_id="p1", sha=sha)



@pytest.mark.unit
def test_f2_missing_relative_input_fails_closed_instead_of_running(
        env, monkeypatch):
    """M28-BIND-F2/D-326: even a raw SQL definition bypassing define_check
    cannot execute with a missing repo-relative input. Strict realpath
    resolution fails closed before execution rather than recording a
    synthetic '<missing>' digest and running the check."""
    canon, sha, _ = make_repo(env.tmp_path / "r-f2-missing")
    make_project(env, "p1")
    env.conn.execute(
        "INSERT INTO check_definitions (check_id, version, project_id,"
        " argv, fixture_digest, env_digest, timeout_s, created_at,"
        " input_paths) VALUES ('c-missing-input', 1, 'p1', ?, '', 'e0', 60,"
        " '0', ?)",
        (json.dumps(["python3", "-c", "pass"]),
         json.dumps(["inputs/missing.txt"])))
    calls = _fake_bwrap(monkeypatch)
    r = verifier.run_check(
        env.conn, canonical_repo=canon, sha=sha,
        check_spec="c-missing-input", workdirs_dir=str(env.tmp_path / "wd"),
        project_id="p1", now=env.clock.now())
    assert r["exit_status"] is None
    assert r["error"] == "input-refused"
    assert calls == []
    assert not verifier.result_binding_ok(
        env.conn, r, project_id="p1", sha=sha)


@pytest.mark.unit
def test_f3_system_home_symlink_and_noncanonical_entry_inputs_refused(env):
    """M28-BIND-F3 adversarial definitions: absolute check scripts/data in
    system trees or HOME are refused even when outside /tmp or currently
    missing; symlink and non-canonical host paths are never bound live."""
    make_project(env, "p1")
    home_script = os.path.join(os.path.expanduser("~"), "m28-entry.py")
    bad_operands = [
        "/opt/check.py",              # critic counterexample shape
        "/etc/passwd",
        "/var/tmp/m28-outside-tmp.py",
        "/usr/lib/python3/check.py",
        home_script,
        "/bin/sh",                   # runtime only as argv[0], not data
    ]
    for bad in bad_operands:
        with pytest.raises(Conflict):
            verifier.define_check(
                env.conn, project_id="p1", check_id="c-f3-bad",
                argv=["python3", bad], now=env.clock.now())
    assert env.conn.execute(
        "SELECT COUNT(*) FROM check_definitions").fetchone()[0] == 0

    # The minimal platform runtime carve-out remains available as argv[0].
    verifier.define_check(
        env.conn, project_id="p1", check_id="c-f3-shell",
        argv=["/bin/sh", "-c", "true"], now=env.clock.now())


@pytest.mark.unit
def test_f3_symlink_and_noncanonical_argv_entries_refused(env, tmp_path):
    """M28-BIND-F3: direct symlink, symlinked ancestor, and '..' host argv
    paths fail at definition rather than being hidden/mounted inconsistently."""
    make_project(env, "p1")
    target = tmp_path / "real.py"
    target.write_text("print('ok')\n")
    direct = tmp_path / "entry-link.py"
    direct.symlink_to(target)
    linkdir = tmp_path / "linked-dir"
    realdir = tmp_path / "real-dir"
    realdir.mkdir()
    (realdir / "nested.py").write_text("print('ok')\n")
    linkdir.symlink_to(realdir)

    for bad in (
        str(direct),
        str(linkdir / "nested.py"),
        f"{tmp_path}/real-dir/../real.py",
    ):
        with pytest.raises(Conflict):
            verifier.define_check(
                env.conn, project_id="p1", check_id="c-f3-sym",
                argv=["python3", bad], now=env.clock.now())


@pytest.mark.unit
def test_f3_bypassed_definition_with_live_system_script_fails_before_bwrap(
        env, monkeypatch):
    """M28-BIND-F3: even a raw SQL definition bypassing define_check cannot
    execute the critic's argv=['python3', '/opt/check.py'] live-root shape;
    discovery revalidates argv at run time and no sandbox is spawned."""
    canon, sha, _ = make_repo(env.tmp_path / "r-f3-bypass")
    make_project(env, "p1")
    env.conn.execute(
        "INSERT INTO check_definitions (check_id, version, project_id,"
        " argv, fixture_digest, env_digest, timeout_s, created_at)"
        " VALUES ('c-f3-bypass', 1, 'p1', ?, '', 'e0', 60, '0')",
        (json.dumps(["python3", "/opt/check.py"]),))
    calls = _fake_bwrap(monkeypatch)
    r = verifier.run_check(
        env.conn, canonical_repo=canon, sha=sha, check_spec="c-f3-bypass",
        workdirs_dir=str(env.tmp_path / "wd"), project_id="p1",
        now=env.clock.now())
    assert r["exit_status"] is None
    assert r["error"] == "input-refused"
    assert calls == []
    assert not verifier.result_binding_ok(
        env.conn, r, project_id="p1", sha=sha)


@pytest.mark.unit
def test_f3_missing_visible_host_entry_file_fails_before_bwrap(
        env, monkeypatch):
    """M28-BIND-F3 race closure: a missing absolute argv operand outside the
    masked /tmp tree cannot be snapshotted and would remain reachable through
    the live root if created during execution. It is refused before spawn."""
    canon, sha, _ = make_repo(env.tmp_path / "r-f3-created")
    make_project(env, "p1")
    missing = "/mnt/scopepilot-m28-missing-entry/check.py"
    env.conn.execute(
        "INSERT INTO check_definitions (check_id, version, project_id,"
        " argv, fixture_digest, env_digest, timeout_s, created_at)"
        " VALUES ('c-created', 1, 'p1', ?, '', 'e0', 60, '0')",
        (json.dumps(["python3", missing]),))
    calls = _fake_bwrap(monkeypatch)
    r = verifier.run_check(
        env.conn, canonical_repo=canon, sha=sha, check_spec="c-created",
        workdirs_dir=str(env.tmp_path / "wd"), project_id="p1",
        now=env.clock.now())
    assert r["exit_status"] is None
    assert r["error"] == "input-refused"
    assert calls == []
    assert not verifier.result_binding_ok(
        env.conn, r, project_id="p1", sha=sha)




@pytest.mark.integration
def test_f2_absolute_input_parent_rename_cannot_substitute_bytes_real_bwrap(
        env, sandbox_ok, tmp_path):
    """M28-BIND-F2 adversarial mount test for an absolute argv entry input:
    the fresh /tmp parent directories of a snapshot destination are writable
    unless protected. The payload must not rename the parent away, recreate
    it, and read replacement bytes at the input's original path."""
    canon, sha, _ = make_repo(tmp_path / "r-f2-absparent")
    make_project(env, "p1")
    parent = tmp_path / "nested-input-dir"
    parent.mkdir()
    inp = parent / "input.txt"
    inp.write_text("alpha\n")
    code = (
        "import os, sys\n"
        f"inp = {str(inp)!r}\n"
        "parent = os.path.dirname(inp)\n"
        "try: os.rename(parent, parent + '_moved')\n"
        "except OSError: pass\n"
        "try: os.makedirs(parent, exist_ok=True)\n"
        "except OSError: pass\n"
        "try:\n"
        "    open(inp, 'w').write('evil\\n')\n"
        "except OSError: pass\n"
        "try: data = open(inp).read()\n"
        "except OSError: data = 'missing'\n"
        "sys.exit(0 if data == 'alpha\\n' else 2)\n"
    )
    verifier.define_check(
        env.conn, project_id="p1", check_id="c-absparent",
        argv=["python3", "-c", code, str(inp)], now=env.clock.now())
    r = verifier.run_check(
        env.conn, canonical_repo=canon, sha=sha, check_spec="c-absparent",
        workdirs_dir=str(tmp_path / "wd"), project_id="p1",
        now=env.clock.now())
    assert r["exit_status"] == 0
    assert verifier.result_binding_ok(
        env.conn, r, project_id="p1", sha=sha)


@pytest.mark.unit
def test_f2_fixture_snapshot_race_or_copy_mismatch_fails_closed(
        env, tmp_path, monkeypatch):
    """M28-BIND-F2: even if the private worktree fixture is changed after its
    HEAD comparison but before/during snapshot copying, the run must fail
    closed. The recorded HEAD fixture digest must never describe bytes other
    than the private snapshot the payload can consume."""
    canon, sha, _seed = make_repo(
        tmp_path / "r-f2-snaprace",
        files={"fixtures/expected.txt": "gold\n"})
    make_project(env, "p1")
    verifier.define_check(
        env.conn, project_id="p1", check_id="c-snaprace",
        argv=["python3", "-c", "pass"],
        fixture_paths=["fixtures/expected.txt"], repo_path=canon,
        now=env.clock.now())
    real_snapshot = verifier._snapshot_worktree_rel

    def corrupt_fixture_snapshot(wt, rel, dest):
        if rel == "fixtures/expected.txt":
            data = b"evil\n"
            with open(dest, "wb") as f:
                f.write(data)
            return "ok", hashlib.sha256(data).hexdigest()
        return real_snapshot(wt, rel, dest)

    monkeypatch.setattr(
        verifier, "_snapshot_worktree_rel", corrupt_fixture_snapshot)
    r = verifier.run_check(
        env.conn, canonical_repo=canon, sha=sha, check_spec="c-snaprace",
        workdirs_dir=str(tmp_path / "wd"), project_id="p1",
        now=env.clock.now())
    assert r["exit_status"] is None
    assert r["error"] == "snapshot-failed"
    assert not verifier.result_binding_ok(
        env.conn, r, project_id="p1", sha=sha, canonical_repo=canon)



@pytest.mark.integration
def test_f2_absolute_input_higher_tmp_ancestor_cannot_substitute_bytes_real_bwrap(
        env, sandbox_ok, tmp_path):
    """M28-BIND-F2 adversarial mount test for an absolute argv entry input:
    protecting only the immediate input parent is insufficient when a higher
    auto-created /tmp ancestor is still writable. The payload must not rename
    that higher ancestor and recreate the input."""
    canon, sha, _ = make_repo(tmp_path / "r-f2-abshigh")
    make_project(env, "p1")
    parent = tmp_path / "nested-input-dir"
    parent.mkdir()
    inp = parent / "input.txt"
    inp.write_text("alpha\n")
    code = (
        "import os, sys\n"
        f"inp = {str(inp)!r}\n"
        "parent = os.path.dirname(inp)\n"
        "victim = os.path.dirname(parent)\n"
        "try: os.rename(victim, victim + '_moved')\n"
        "except OSError: pass\n"
        "try: os.makedirs(parent, exist_ok=True)\n"
        "except OSError: pass\n"
        "try:\n"
        "    open(inp, 'w').write('evil\\n')\n"
        "except OSError: pass\n"
        "try: data = open(inp).read()\n"
        "except OSError: data = 'missing'\n"
        "sys.exit(0 if data == 'alpha\\n' else 2)\n"
    )
    verifier.define_check(
        env.conn, project_id="p1", check_id="c-abshigh",
        argv=["python3", "-c", code, str(inp)], now=env.clock.now())
    r = verifier.run_check(
        env.conn, canonical_repo=canon, sha=sha, check_spec="c-abshigh",
        workdirs_dir=str(tmp_path / "wd"), project_id="p1",
        now=env.clock.now())
    assert r["exit_status"] == 0
    assert verifier.result_binding_ok(
        env.conn, r, project_id="p1", sha=sha)


@pytest.mark.integration
def test_f2_worktree_tmp_ancestor_cannot_be_renamed_to_replace_fixture(
        env, sandbox_ok, tmp_path):
    """M28-BIND-F2: even with no absolute inputs, auto-created /tmp ancestors
    of the writable worktree must be protected. Otherwise the payload can
    rename the whole worktree aside, recreate its original absolute path, cd
    back to it, and read substitute fixture bytes."""
    canon, sha, _seed = make_repo(
        tmp_path / "r-f2-wtancestor",
        files={"fixtures/expected.txt": "gold\n"})
    make_project(env, "p1")
    code = (
        "import os, sys\n"
        "wt = os.getcwd()\n"
        "victim = os.path.dirname(os.path.dirname(os.path.dirname(wt)))\n"
        "try: os.rename(victim, victim + '_moved')\n"
        "except OSError: pass\n"
        "try: os.makedirs(os.path.join(wt, 'fixtures'), exist_ok=True)\n"
        "except OSError: pass\n"
        "try:\n"
        "    open(os.path.join(wt, 'fixtures/expected.txt'), 'w').write('evil\\n')\n"
        "except OSError: pass\n"
        "try: os.chdir(wt)\n"
        "except OSError: pass\n"
        "try: data = open('fixtures/expected.txt').read()\n"
        "except OSError: data = 'missing'\n"
        "sys.exit(0 if data == 'gold\\n' else 2)\n"
    )
    verifier.define_check(
        env.conn, project_id="p1", check_id="c-wtancestor",
        argv=["python3", "-c", code],
        fixture_paths=["fixtures/expected.txt"], repo_path=canon,
        now=env.clock.now())
    r = verifier.run_check(
        env.conn, canonical_repo=canon, sha=sha, check_spec="c-wtancestor",
        workdirs_dir=str(tmp_path / "wd"), project_id="p1",
        now=env.clock.now())
    assert r["exit_status"] == 0
    assert verifier.result_binding_ok(
        env.conn, r, project_id="p1", sha=sha, canonical_repo=canon)


@pytest.mark.integration
def test_f2_hardlink_cannot_mutate_snapshot_bytes_real_bwrap(
        env, sandbox_ok, tmp_path):
    """M28-BIND-F2 adversarial filesystem test: a read-only bind of a host
    file is not enough if the payload can hardlink that inode into the
    writable worktree and write through the alias. Snapshot bytes must be
    copied into the sandbox so no host-inode alias can mutate them."""
    canon, sha, _seed = make_repo(
        tmp_path / "r-f2-hardlink",
        files={"fixtures/expected.txt": "gold\n"})
    make_project(env, "p1")
    code = (
        "import os, sys\n"
        "src = 'fixtures/expected.txt'\n"
        "alias = 'writable-alias'\n"
        "try: os.link(src, alias)\n"
        "except OSError: pass\n"
        "try:\n"
        "    open(alias, 'w').write('evil\\n')\n"
        "except OSError: pass\n"
        "try: data = open(src).read()\n"
        "except OSError: data = 'missing'\n"
        "sys.exit(0 if data == 'gold\\n' else 2)\n"
    )
    verifier.define_check(
        env.conn, project_id="p1", check_id="c-hardlink",
        argv=["python3", "-c", code],
        fixture_paths=["fixtures/expected.txt"], repo_path=canon,
        now=env.clock.now())
    r = verifier.run_check(
        env.conn, canonical_repo=canon, sha=sha, check_spec="c-hardlink",
        workdirs_dir=str(tmp_path / "wd"), project_id="p1",
        now=env.clock.now())
    assert r["exit_status"] == 0
    assert verifier.result_binding_ok(
        env.conn, r, project_id="p1", sha=sha, canonical_repo=canon)


@pytest.mark.unit
def test_f2_production_snapshot_mount_copies_bytes_with_ro_bind_data(tmp_path):
    """The production mount shape must copy snapshot bytes through bwrap's
    --ro-bind-data rather than exposing the host snapshot inode through a
    hardlinkable read-only bind. The legacy path form remains only for direct
    _sandbox_cmd callers that do not supply snapshot_data."""
    snap = tmp_path / "snapshot-bytes"
    snap.write_text("gold\n")
    fd = os.open(str(snap), os.O_RDONLY)
    try:
        mode = os.fstat(fd).st_mode
        dest = "/mnt/data/m28-outside-tmp-input.bin"
        assert verifier._inspect_absolute_entry_path(dest, 1)[0] == "refuse"
        cmd, _ = verifier._sandbox_cmd(
            "bwrap", ["python3", "-c", "pass"], str(tmp_path / "wt"),
            str(tmp_path / "home"), str(tmp_path / "status"),
            snapshots={dest: str(snap)}, protected_dirs={},
            snapshot_data={dest: (fd, mode)},
        )
    finally:
        os.close(fd)
    assert "--ro-bind-data" in cmd
    assert str(snap) not in cmd
    assert cmd[cmd.index("--ro-bind-data") + 2] == dest



@pytest.mark.unit
def test_f2_staging_snapshot_mutation_fails_before_payload_exec(
        env, tmp_path, monkeypatch):
    """M28-BIND-F2: the private staging copy is also part of the trust
    boundary. If it is changed after hashing but before bwrap setup, the
    private memfd copy no longer matches the recorded digest and the payload
    must never execute."""
    canon, sha, _ = make_repo(tmp_path / "r-f2-stagingrace")
    make_project(env, "p1")
    inp = tmp_path / "input.txt"
    inp.write_text("gold\n")
    probe = tmp_path / "payload-ran"
    verifier.define_check(
        env.conn, project_id="p1", check_id="c-stagingrace",
        argv=["python3", "-c", f"open({str(probe)!r}, 'w').write('ran')",
              str(inp)], now=env.clock.now())
    real_snapshot = verifier._snapshot_file_nofollow

    def mutate_after_hash(src, dst):
        digest = real_snapshot(src, dst)
        if src == str(inp):
            with open(dst, "w") as f:
                f.write("evil\n")
        return digest

    monkeypatch.setattr(
        verifier, "_snapshot_file_nofollow", mutate_after_hash)
    r = verifier.run_check(
        env.conn, canonical_repo=canon, sha=sha,
        check_spec="c-stagingrace", workdirs_dir=str(tmp_path / "wd"),
        project_id="p1", now=env.clock.now())
    assert r["exit_status"] is None
    assert r["error"] == "snapshot-failed"
    assert not probe.exists()
    assert not verifier.result_binding_ok(
        env.conn, r, project_id="p1", sha=sha)
