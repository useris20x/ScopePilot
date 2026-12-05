"""M15-V1-D: verifier.run_check executes approved checks inside a
rootless bubblewrap sandbox by default.

The sandbox argv is::

    bwrap --ro-bind / / --dev /dev --proc /proc --tmpfs /tmp
          --bind WT WT --bind HOME_TMP HOME_TMP --bind STATUS STATUS
          --unshare-net --unshare-pid
          --die-with-parent --new-session -- argv...

so the host filesystem is read-only (a fresh /tmp aside), the network
is isolated, and the only writable binds are the temporary check
worktree, its private HOME and the startup-status file.
SCOPEPILOT_VERIFIER_SANDBOX=off (or a
per-call ``sandbox="off"``) is the recorded operator escape hatch.
Infrastructure failures (missing/failed bwrap, payload never started,
exec failure, timeout) record ``exit_status`` NULL — no exit code was
observed, so the result can never equal a configured ``expected_exit``.
Startup is proven only by an exact per-run nonce in a status file, never
by stdout/stderr text.
"""
import hashlib
import json
import os
import shutil
import socket
import subprocess
import time

import pytest

from scopepilot import gates, milestone, scheduler, verifier
from scopepilot.errors import Conflict, ScopePilotError
from helpers import (exact, make_account, make_repo, make_task,
                     push_candidate)

BWRAP = shutil.which("bwrap")
_OLD_OUTPUT_MARKER = "__scopepilot_verifier_check_alive__"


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


def _repo(env, name):
    canon, sha, _seed = make_repo(env.tmp_path / name)
    return canon, sha


def _define(env, argv, check_id="c", **kw):
    verifier.define_check(env.conn, project_id="p1", check_id=check_id,
                          argv=argv, now=env.clock.now(), **kw)
    return check_id


def _run(env, canon, sha, check_id="c", **kw):
    return verifier.run_check(
        env.conn, canonical_repo=canon, sha=sha, check_spec=check_id,
        workdirs_dir=str(env.tmp_path / "wd"), project_id="p1",
        now=env.clock.now(), **kw)


def _last_check_ran(env):
    """Payload of the most recent check.ran event."""
    row = env.conn.execute(
        "SELECT payload FROM events WHERE kind='check.ran'"
        " ORDER BY event_id DESC LIMIT 1").fetchone()
    return json.loads(row["payload"])


def _expect_exit(conn, check_id, expected):
    conn.execute(
        "UPDATE check_definitions SET expected_exit=?"
        " WHERE check_id=? AND version=1", (expected, check_id))


def _project_canon(env, canon):
    """Install a copy of the test bare repo at the coordinator-owned path."""
    dest = os.path.join(env.data_dir, "repos", "p1.git")
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    shutil.copytree(canon, dest)
    return os.path.realpath(dest)


# -- AC1: writes outside the worktree cannot reach the host -----------

@pytest.mark.integration
def test_sandbox_blocks_writes_outside_worktree(env, sandbox_ok):
    """A check writing outside the worktree — here, to the original
    host HOME — fails inside the sandbox."""
    canon, sha = _repo(env, "r-home")
    probe = os.path.join(os.path.expanduser("~"),
                         f".scopepilot-m15-ac1-{os.getpid()}")
    assert not os.path.exists(probe)
    code = f"open({probe!r}, 'w').write('x')"
    _define(env, ["python3", "-c", code])
    try:
        r = _run(env, canon, sha)
        assert r["exit_status"] != 0
        assert not os.path.exists(probe)
        # control: the same argv succeeds unsandboxed — the probe path
        # really is writable on the host, so the failure is the sandbox
        r_off = _run(env, canon, sha, sandbox="off")
        assert r_off["exit_status"] == 0
        assert os.path.exists(probe)
    finally:
        if os.path.exists(probe):
            os.unlink(probe)


@pytest.mark.integration
def test_sandbox_home_is_writable_but_private(env, sandbox_ok):
    """The private HOME bind is writable; the worktree's parent
    scaffolding is not the host's."""
    canon, sha = _repo(env, "r-home2")
    _define(env, ["python3", "-c",
                  "import os\n"
                  "open(os.path.join(os.environ['HOME'], 'hprobe'),"
                  " 'w').write('x')"])
    r = _run(env, canon, sha)
    assert r["exit_status"] == 0


# -- AC2: no network ---------------------------------------------------

@pytest.mark.integration
def test_sandbox_blocks_tcp(env, sandbox_ok):
    """A TCP connection from inside the sandbox fails even to a
    listener on the host's loopback."""
    canon, sha = _repo(env, "r-net")
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    code = ("import socket,sys\n"
            "s=socket.socket(); s.settimeout(3)\n"
            f"sys.exit(0 if s.connect_ex(('127.0.0.1',{port}))!=0 else 1)\n")
    _define(env, ["python3", "-c", code])
    try:
        r = _run(env, canon, sha)
        assert r["exit_status"] == 0       # connect failed -> check passed
        # control: unsandboxed the same check observes the listener
        r_off = _run(env, canon, sha, sandbox="off")
        assert r_off["exit_status"] == 1
    finally:
        listener.close()


# -- AC3: legitimate checks still pass ---------------------------------

@pytest.mark.integration
def test_python_check_writing_in_worktree_passes(env, sandbox_ok):
    """A python check that writes inside the worktree passes."""
    canon, sha = _repo(env, "r-wt")
    _define(env, ["python3", "-c",
                  "open('m15-probe.txt','w').write('ok');"
                  "assert open('m15-probe.txt').read()=='ok'"])
    r = _run(env, canon, sha)
    assert r["exit_status"] == 0


# -- AC4: missing/failing bwrap is an error, never a pass --------------

@pytest.mark.integration
def test_missing_or_failed_bwrap_is_error_not_pass(env, monkeypatch):
    """bwrap absent, unexecutable, or dying before the payload all
    record exit_status NULL — no exit code was observed, so the result
    can never equal a configured expected_exit and the check.ran event
    carries the error kind. The check can never pass unsandboxed."""
    canon, sha = _repo(env, "r-nobwrap")
    _define(env, ["python3", "-c", ""])     # would exit 0 if it ran
    real_which = shutil.which

    # 1. bwrap missing entirely
    monkeypatch.setattr(
        shutil, "which",
        lambda c, *a, **k: None if c == "bwrap"
        else real_which(c, *a, **k))
    r = _run(env, canon, sha)
    assert r["exit_status"] is None
    assert _last_check_ran(env)["error"] == "sandbox-unavailable"
    monkeypatch.undo()

    # 2. bwrap resolves but cannot be executed
    real_run = subprocess.run

    def boom(cmd, *a, **k):
        if cmd and str(cmd[0]).endswith("bwrap"):
            raise OSError("cannot exec bwrap")
        return real_run(cmd, *a, **k)

    monkeypatch.setattr(subprocess, "run", boom)
    r = _run(env, canon, sha)
    assert r["exit_status"] is None
    assert _last_check_ran(env)["error"] == "sandbox-exec-failed"
    monkeypatch.undo()

    # 3. bwrap starts but exits before the payload. Its output even
    # contains the old alive marker and this run's nonce; output text
    # still proves nothing.
    nonce = "ab" * 16
    monkeypatch.setattr(verifier.secrets, "token_hex", lambda n: nonce)
    faux = env.tmp_path / "faux-wrap"
    faux.write_text(f"#!/bin/sh\necho {_OLD_OUTPUT_MARKER} {nonce} >&2\n"
                    "exit 1\n")
    faux.chmod(0o755)
    monkeypatch.setattr(
        shutil, "which",
        lambda c, *a, **k: str(faux) if c == "bwrap"
        else real_which(c, *a, **k))
    r = _run(env, canon, sha)
    assert r["exit_status"] is None
    assert _last_check_ran(env)["error"] == "payload-not-started"


@pytest.mark.integration
def test_check_timeout_records_null_not_fabricated_exit(env,
                                                        sandbox_ok):
    """A check killed at its deadline produced no exit status: the
    result is NULL (never a fabricated 124) in both sandbox modes, so
    expected_exit=124 cannot pass a hung check either."""
    canon, sha = _repo(env, "r-tmo")
    _define(env, ["python3", "-c", "import time; time.sleep(30)"],
            timeout_s=1)
    for kw in ({}, {"sandbox": "off"}):
        r = _run(env, canon, sha, **kw)
        assert r["exit_status"] is None
        assert _last_check_ran(env)["error"] == "timeout"


@pytest.mark.integration
def test_f5_unresolved_marker_executable_output_is_not_startup_proof(
        sandbox_ok, tmp_path):
    """D-205/F5 reproduction: the unresolved-executable diagnostic
    contains the old output-marker string, but the empty status file
    keeps startup false. Output text cannot manufacture a 127 result."""
    assert shutil.which(_OLD_OUTPUT_MARKER) is None
    wt = tmp_path / "wt"
    home = tmp_path / "home"
    wt.mkdir()
    home.mkdir()
    status = tmp_path / "check-status"
    run_env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
               "HOME": str(home), "LC_ALL": "C"}
    exit_status, log, error = verifier._run_bwrap(
        [_OLD_OUTPUT_MARKER], str(wt), str(home), run_env, 5,
        str(status))
    assert _OLD_OUTPUT_MARKER in log     # the old parser's false positive
    assert exit_status is None
    assert error == "payload-not-started"
    assert status.read_bytes() == b""


@pytest.mark.integration
def test_payload_printing_old_marker_records_only_real_exit(
        env, sandbox_ok):
    """D-205: a payload may print the old marker; that output neither
    rewrites its real exit status nor affects the startup decision."""
    canon, sha = _repo(env, "r-fake-marker")
    code = (f"print({_OLD_OUTPUT_MARKER!r})\n"
            "import sys; sys.exit(7)")
    _define(env, ["python3", "-c", code], check_id="cfakemarker")
    r = _run(env, canon, sha, check_id="cfakemarker")
    assert r["exit_status"] == 7
    assert "error" not in _last_check_ran(env)


@pytest.mark.integration
def test_startup_nonce_env_removed_before_payload(env, sandbox_ok):
    """D-205: the nonce and status path are transport secrets for the
    supervisor only; the exec'ed payload inherits neither variable."""
    canon, sha = _repo(env, "r-nonce-env")
    code = ("import os,sys\n"
            f"sys.exit(0 if {verifier._STATUS_NONCE_ENV!r} not in os.environ "
            f"and {verifier._STATUS_FILE_ENV!r} not in os.environ else 1)")
    _define(env, ["python3", "-c", code], check_id="cnonceenv")
    r = _run(env, canon, sha, check_id="cnonceenv")
    assert r["exit_status"] == 0


# -- P1 regression: infra errors can never match expected_exit ---------

@pytest.mark.integration
def test_infra_error_cannot_match_expected_exit_127(env, monkeypatch):
    """A sandbox startup failure records exit_status NULL, which cannot
    equal even a configured expected_exit=127: the submission gate
    rejects the candidate and the milestone gate raises — the old
    fabricated 127 would have passed both."""
    canon, base, seed = make_repo(env.tmp_path / "r127")
    _define(env, ["python3", "-c", ""], check_id="c127")
    _expect_exit(env.conn, "c127", 127)
    make_account(env, "acc-a", grants=[("p1", "worker", "fake")])
    make_task(env, "t1", selector=exact("acc-a"), base_sha=base,
              allowed_paths=["notes.py"], checks=["c127@1"],
              criteria=["AC-1"])
    att = scheduler.dispatch_pass(
        env.conn, "p1", {"fake": env.runner},
        now=env.clock.now())["launched"][0]
    sha = push_candidate(seed, att, {"notes.py": "x=1\n"})
    scheduler.submit_candidate(
        env.conn, attempt_id=att, candidate_sha=sha,
        idempotency_key=f"s-{att}", now=env.clock.now())

    # bwrap missing: the bound result is NULL + error, not 127
    real_which = shutil.which
    monkeypatch.setattr(
        shutil, "which",
        lambda c, *a, **k: None if c == "bwrap"
        else real_which(c, *a, **k))
    wd = str(env.tmp_path / "wd")

    # submission gate: NULL != 127 -> check-failed, attempt fails
    out = gates.verify_submission(
        env.conn, canonical_repo=canon, workdirs_dir=wd, attempt_id=att,
        now=env.clock.now())
    assert out["problems"] == ["check-failed:c127@1"]

    # milestone gate: the same NULL result fails the journey check
    # (staging still points at the seed commit from make_repo)
    with pytest.raises(Conflict, match="journey failed"):
        milestone.accept(
            env.conn, canon=_project_canon(env, canon), workdirs_dir=wd,
            project_id="p1", milestone_revision="M1",
            journey_check="c127@1", now=env.clock.now())


@pytest.mark.integration
def test_marker_named_missing_executable_expected_exit_127_fails_both_gates(
        env, sandbox_ok):
    """D-205/F5: an unresolved executable named exactly like the old
    output marker never reaches the payload. Even with expected_exit=127
    it cannot pass at either objective gate: both runs bind exit_status
    NULL plus an infrastructure-error event."""
    canon, base, seed = make_repo(env.tmp_path / "r-missing-exe")
    _define(env, [_OLD_OUTPUT_MARKER], check_id="cmissing")
    _expect_exit(env.conn, "cmissing", 127)
    make_account(env, "acc-a", grants=[("p1", "worker", "fake")])
    make_task(env, "t1", selector=exact("acc-a"), base_sha=base,
              allowed_paths=["notes.py"], checks=["cmissing@1"],
              criteria=["AC-1"])
    att = scheduler.dispatch_pass(
        env.conn, "p1", {"fake": env.runner},
        now=env.clock.now())["launched"][0]
    sha = push_candidate(seed, att, {"notes.py": "x=1\n"})
    scheduler.submit_candidate(
        env.conn, attempt_id=att, candidate_sha=sha,
        idempotency_key=f"s-{att}", now=env.clock.now())
    wd = str(env.tmp_path / "wd")

    out = gates.verify_submission(
        env.conn, canonical_repo=canon, workdirs_dir=wd, attempt_id=att,
        now=env.clock.now())
    assert out["problems"] == ["check-failed:cmissing@1"]
    row = env.conn.execute(
        "SELECT exit_status FROM check_results WHERE result_id=?",
        (out["check_results"][0],)).fetchone()
    assert row["exit_status"] is None
    ev = _last_check_ran(env)
    assert ev["exit_status"] is None
    assert ev["error"] == "payload-not-started"

    with pytest.raises(Conflict, match="journey failed"):
        milestone.accept(
            env.conn, canon=_project_canon(env, canon), workdirs_dir=wd,
            project_id="p1", milestone_revision="M1",
            journey_check="cmissing@1", now=env.clock.now())
    ev = _last_check_ran(env)
    assert ev["exit_status"] is None
    assert ev["error"] == "payload-not-started"


@pytest.mark.integration
def test_missing_interpreter_exec_failure_fails_both_gates(
        env, sandbox_ok, tmp_path):
    """D-200/F2: an executable whose shebang interpreter is absent passes
    command -v and the executable-bit check, but exec(2) fails. The
    close-on-exec pipe keeps that infrastructure failure distinct from a
    real payload 127: both objective gates bind NULL plus an error."""
    canon, base, seed = make_repo(env.tmp_path / "r-bad-interp")
    script = tmp_path / "missing-interpreter-check"
    script.write_text("#!/definitely-missing/scopepilot-interpreter\n")
    script.chmod(0o755)
    _define(env, [str(script)], check_id="cbadinterp")
    _expect_exit(env.conn, "cbadinterp", 127)
    make_account(env, "acc-a", grants=[("p1", "worker", "fake")])
    make_task(env, "t1", selector=exact("acc-a"), base_sha=base,
              allowed_paths=["notes.py"], checks=["cbadinterp@1"],
              criteria=["AC-1"])
    att = scheduler.dispatch_pass(
        env.conn, "p1", {"fake": env.runner},
        now=env.clock.now())["launched"][0]
    sha = push_candidate(seed, att, {"notes.py": "x=1\n"})
    scheduler.submit_candidate(
        env.conn, attempt_id=att, candidate_sha=sha,
        idempotency_key=f"s-{att}", now=env.clock.now())
    wd = str(env.tmp_path / "wd")

    out = gates.verify_submission(
        env.conn, canonical_repo=canon, workdirs_dir=wd, attempt_id=att,
        now=env.clock.now())
    assert out["problems"] == ["check-failed:cbadinterp@1"]
    row = env.conn.execute(
        "SELECT exit_status FROM check_results WHERE result_id=?",
        (out["check_results"][0],)).fetchone()
    assert row["exit_status"] is None
    ev = _last_check_ran(env)
    assert ev["exit_status"] is None
    assert ev["error"] == "payload-exec-failed"

    with pytest.raises(Conflict, match="journey failed"):
        milestone.accept(
            env.conn, canon=_project_canon(env, canon), workdirs_dir=wd,
            project_id="p1", milestone_revision="M1",
            journey_check="cbadinterp@1", now=env.clock.now())
    ev = _last_check_ran(env)
    assert ev["exit_status"] is None
    assert ev["error"] == "payload-exec-failed"


@pytest.mark.integration
def test_real_payload_exit_127_passes_both_objective_gates(
        env, sandbox_ok):
    """A genuine payload exit 127 is still an observed exit 127: it
    satisfies expected_exit=127 at the submission gate, and the milestone
    gate proceeds past the journey check to its next prerequisite."""
    canon, base, seed = make_repo(env.tmp_path / "r-real-127-gates")
    _define(env, ["python3", "-c", "import sys; sys.exit(127)"],
            check_id="creal127", expected_exit=127)
    make_account(env, "acc-a", grants=[("p1", "worker", "fake")])
    make_task(env, "t1", selector=exact("acc-a"), base_sha=base,
              allowed_paths=["notes.py"], checks=["creal127@1"],
              criteria=["AC-1"])
    att = scheduler.dispatch_pass(
        env.conn, "p1", {"fake": env.runner},
        now=env.clock.now())["launched"][0]
    sha = push_candidate(seed, att, {"notes.py": "x=1\n"})
    scheduler.submit_candidate(
        env.conn, attempt_id=att, candidate_sha=sha,
        idempotency_key=f"s-{att}", now=env.clock.now())
    wd = str(env.tmp_path / "wd")

    out = gates.verify_submission(
        env.conn, canonical_repo=canon, workdirs_dir=wd, attempt_id=att,
        now=env.clock.now())
    assert out["problems"] == []
    row = env.conn.execute(
        "SELECT exit_status FROM check_results WHERE result_id=?",
        (out["check_results"][0],)).fetchone()
    assert row["exit_status"] == 127
    assert "error" not in _last_check_ran(env)

    with pytest.raises(Conflict, match="no PASS milestone verdict"):
        milestone.accept(
            env.conn, canon=_project_canon(env, canon), workdirs_dir=wd,
            project_id="p1", milestone_revision="M1",
            journey_check="creal127@1", now=env.clock.now())
    ev = _last_check_ran(env)
    assert ev["exit_status"] == 127
    assert "error" not in ev


@pytest.mark.integration
def test_non_executable_argv0_is_infrastructure_error(env, sandbox_ok,
                                                      tmp_path):
    """command -v may echo back an explicit path even when it lacks the
    executable bit; the stub verifies -x before startup can be proven."""
    canon, sha = _repo(env, "r-not-x")
    script = tmp_path / "not-executable"
    script.write_text("#!/bin/sh\nexit 0\n")
    script.chmod(0o644)
    _define(env, [str(script)], check_id="cnotx")
    _expect_exit(env.conn, "cnotx", 127)
    r = _run(env, canon, sha, check_id="cnotx")
    assert r["exit_status"] is None
    assert _last_check_ran(env)["error"] == "payload-not-started"


@pytest.mark.integration
def test_shell_builtin_argv0_is_not_an_executable(env, sandbox_ok):
    """A shell builtin is not a verifiable executable file: fail closed."""
    canon, sha = _repo(env, "r-builtin")
    _define(env, ["cd", "must-not-run"], check_id="cbuiltin")
    r = _run(env, canon, sha, check_id="cbuiltin")
    assert r["exit_status"] is None
    assert _last_check_ran(env)["error"] == "payload-not-started"


@pytest.mark.integration
def test_real_payload_exit_127_still_distinguishable(env, sandbox_ok):
    """A payload that really exits 127 records int 127 — distinct from
    the NULL infrastructure error — and satisfies expected_exit=127."""
    canon, sha = _repo(env, "r-127")
    _define(env, ["python3", "-c", "import sys; sys.exit(127)"],
            check_id="c127")
    _expect_exit(env.conn, "c127", 127)
    r = _run(env, canon, sha, check_id="c127")
    assert r["exit_status"] == 127
    assert isinstance(r["exit_status"], int)
    chk = verifier.get_check(env.conn, "c127", "p1")
    assert r["exit_status"] == chk["expected_exit"]   # gate comparison
    assert "error" not in _last_check_ran(env)


# -- AC5: opt-out recorded in the bound result -------------------------

@pytest.mark.integration
def test_sandbox_mode_recorded_in_bound_result(env, sandbox_ok,
                                               monkeypatch):
    """sandbox=off vs sandbox=bwrap produce distinguishable bound
    results: the mode is mixed into env_digest, and the per-call value
    beats the operator env var."""
    canon, sha = _repo(env, "r-digest")
    argv = ["python3", "-c", ""]
    _define(env, argv)

    def digest(**kw):
        return _run(env, canon, sha, **kw)["env_digest"]

    d_bwrap = digest()
    assert digest(sandbox="bwrap") == d_bwrap
    d_off = digest(sandbox="off")
    assert d_off != d_bwrap

    # the env var opt-out binds the same digest as the per-call one
    monkeypatch.setenv(verifier.SANDBOX_ENV_VAR, "off")
    assert digest() == d_off
    # and a per-call value beats the env var
    assert digest(sandbox="bwrap") == d_bwrap

    # the digest really encodes the mode (argv + fixtures + sandbox)
    expected_off = hashlib.sha256(json.dumps(
        {"argv": argv, "fixtures": "", "sandbox": "off"},
        sort_keys=True).encode()).hexdigest()[:16]
    assert d_off == expected_off


@pytest.mark.unit
def test_unknown_sandbox_mode_rejected(env, monkeypatch):
    canon, sha = _repo(env, "r-badmode")
    _define(env, ["python3", "-c", ""])
    with pytest.raises(ScopePilotError, match="sandbox"):
        _run(env, canon, sha, sandbox="sideways")
    monkeypatch.setenv(verifier.SANDBOX_ENV_VAR, "sideways")
    with pytest.raises(ScopePilotError, match="sandbox"):
        _run(env, canon, sha)
    # case-insensitive opt-out still works
    monkeypatch.setenv(verifier.SANDBOX_ENV_VAR, "OFF")
    assert _run(env, canon, sha)["exit_status"] == 0


@pytest.mark.integration
def test_killed_sandbox_cannot_leave_payload_pipe_open(env, sandbox_ok,
                                                       tmp_path):
    """Timeout cleanup kills the whole forked payload tree: after the
    outer bwrap is SIGKILLed, no surviving child keeps the captured
    stdout/stderr pipes open (which would hang result collection)."""
    wt = tmp_path / "wt"
    home = tmp_path / "home"
    status = tmp_path / "check-status"
    wt.mkdir()
    home.mkdir()
    status.touch()
    nonce = "0123456789abcdef0123456789abcdef"
    cmd, wt_r = verifier._sandbox_cmd(
        BWRAP, ["/bin/sh", "-c", "sleep 3 & wait"], str(wt), str(home),
        str(status))
    run_env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
               "HOME": str(home), "LC_ALL": "C",
               verifier._STATUS_NONCE_ENV: nonce,
               verifier._STATUS_FILE_ENV: os.path.realpath(str(status))}
    proc = subprocess.Popen(cmd, cwd=wt_r, env=run_env,
                            stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True)
    try:
        deadline = time.monotonic() + 2
        while (status.read_bytes() != nonce.encode("ascii")
               and proc.poll() is None and time.monotonic() < deadline):
            time.sleep(0.01)
        assert status.read_bytes() == nonce.encode("ascii")
        proc.kill()                      # what subprocess timeout does
        try:
            proc.communicate(timeout=1.5)
        except subprocess.TimeoutExpired:
            proc.communicate(timeout=5)  # finite sleep cleans the leak
            pytest.fail("payload descendants survived outside the sandbox")
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.communicate()


# -- argv construction -------------------------------------------------

@pytest.mark.unit
def test_sandbox_cmd_shape_and_mount_order(tmp_path):
    """The bwrap argv keeps host / read-only, mounts a fresh /tmp before
    the writable binds (so WT/HOME under /tmp still land), isolates the
    network, and re-binds masked /tmp check inputs read-only."""
    wt = tmp_path / "wd" / "tmp1" / "wt"
    home = tmp_path / "wd" / "tmp1" / "home"
    status = tmp_path / "wd" / "tmp1" / "check-status"
    wt.mkdir(parents=True)
    home.mkdir(parents=True)
    status.touch()
    script = tmp_path / "check.py"
    script.write_text("pass\n")
    outside = tmp_path / "elsewhere" / "fixture.txt"
    outside.parent.mkdir()
    outside.write_text("x\n")
    argv = ["python3", str(script), str(outside)]

    cmd, wt_r = verifier._sandbox_cmd("/usr/bin/bwrap", argv,
                                    str(wt), str(home), str(status))
    assert cmd[0] == "/usr/bin/bwrap"
    assert cmd[1:6] == ["--unshare-user", "--uid", "1500", "--gid", "1500"]
    assert cmd[6:9] == ["--ro-bind", "/", "/"]
    tmpfs_i = cmd.index("--tmpfs")
    assert cmd[tmpfs_i + 1] == "/tmp"
    # every --bind comes after --tmpfs /tmp: binds under /tmp land on
    # the fresh tmpfs instead of being masked by it
    bind_is = [i for i, a in enumerate(cmd) if a == "--bind"]
    assert bind_is and min(bind_is) > tmpfs_i
    binds = {cmd[i + 1] for i in bind_is}
    assert binds == {os.path.realpath(str(wt)),
                     os.path.realpath(str(home)),
                     os.path.realpath(str(status))}
    for flag in ("--unshare-net", "--unshare-pid",
                 "--die-with-parent", "--new-session"):
        assert flag in cmd
    # the payload argv is preserved verbatim after the -- separator,
    # behind the nonce-status exec wrapper; the retired output marker is
    # not embedded anywhere in that wrapper
    sep = cmd.index("--")
    assert cmd[sep + 1] == "/bin/sh"
    assert _OLD_OUTPUT_MARKER not in cmd[sep + 3]
    assert verifier._STATUS_NONCE_ENV in cmd[sep + 3]
    assert cmd[sep + 5:] == argv
    # check inputs under /tmp are re-bound read-only, also after tmpfs
    ro = {cmd[i + 1]: i for i, a in enumerate(cmd) if a == "--ro-bind"}
    for p in (str(script), str(outside)):
        assert p in ro and ro[p] > tmpfs_i
    # the writable binds themselves are never shadowed by ro binds
    assert not (set(binds) & set(ro))
    assert wt_r == os.path.realpath(str(wt))


@pytest.mark.unit
def test_masked_ro_binds_skips_rw_and_non_tmp(tmp_path):
    wt = tmp_path / "wt"
    wt.mkdir()
    script = tmp_path / "check.py"
    script.write_text("pass\n")
    visible = "/etc/hostname"          # exists, visible via --ro-bind / /
    rw = [os.path.realpath(str(wt))]
    binds = verifier._masked_ro_binds(
        [str(wt), visible, str(script), str(tmp_path / "absent")], rw)
    # the rw worktree path, the already-visible /etc file and the
    # nonexistent path are all skipped; only the masked /tmp script
    # is re-bound
    assert binds == [os.path.realpath(str(script))]
