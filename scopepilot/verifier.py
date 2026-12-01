import hashlib
import json
import os
import secrets
import shlex
import shutil
import subprocess
import sys
import tempfile
import uuid

from .db import record_event
from .errors import NotFound, ScopePilotError
from .gitops import git

# Operator escape hatch for the verifier sandbox: 'bwrap' (default)
# runs every check inside a rootless bubblewrap namespace; 'off' keeps
# the legacy direct-exec path. A per-call `sandbox=` argument beats the
# env var; anything else is a config error, never a silent pass.
SANDBOX_ENV_VAR = "SCOPEPILOT_VERIFIER_SANDBOX"
SANDBOX_MODES = ("bwrap", "off")

# The sh preamble inside the sandbox resolves and verifies argv[0]
# before handing it to a Python exec supervisor. The supervisor proves
# startup through a coordinator-created status file, never through
# stdout/stderr: it removes the per-run nonce and status path from the
# environment before exec, then writes exactly that nonce only after
# subprocess.Popen's close-on-exec error pipe proves the payload's
# exec(2) succeeded. An exec failure (for example a script whose
# interpreter is missing) writes a distinct run-bound failure status,
# so it stays distinguishable from a payload that really exits 127.
# Infrastructure failures (missing/failed bwrap, payload never started,
# exec failure, timeout) record exit_status NULL: no exit code was
# observed, and NULL can never equal a configured expected_exit, so
# they fail closed at every gate instead of masquerading as a real exit
# like 127 or 124.
_STATUS_NONCE_ENV = "SCOPEPILOT_VERIFIER_START_NONCE"
_STATUS_FILE_ENV = "SCOPEPILOT_VERIFIER_STATUS_FILE"
_STATUS_EXEC_FAILED = "exec-failed"
_CHECK_EXEC_FAILED = "[scopepilot] check executable failed to exec:"
_PYTHON = os.path.realpath(sys.executable or "/usr/bin/python3")
_EXEC_SUPERVISOR = f"""
import os, sys
status_path = os.environ.pop({_STATUS_FILE_ENV!r}, "")
nonce = os.environ.pop({_STATUS_NONCE_ENV!r}, "")
if not status_path or not nonce:
    sys.exit(125)
import signal, subprocess

def write_status(text):
    with open(status_path, "w", encoding="ascii") as f:
        f.write(text)

try:
    write_status("")
except OSError:
    sys.exit(125)
check_cwd = sys.argv[1]
exe = sys.argv[2]
try:
    os.chdir(check_cwd)
except OSError:
    sys.exit(125)
try:
    proc = subprocess.Popen([exe] + sys.argv[3:])
except OSError as exc:
    try:
        write_status({_STATUS_EXEC_FAILED!r} + ":" + nonce)
    except OSError:
        pass
    print({_CHECK_EXEC_FAILED!r}, exc, file=sys.stderr, flush=True)
    sys.exit(126)
try:
    write_status(nonce)
except OSError:
    try:
        proc.kill()
    except OSError:
        pass
    proc.wait()
    sys.exit(126)
rc = proc.wait()
if rc < 0:
    signal.signal(-rc, signal.SIG_DFL)
    os.kill(os.getpid(), -rc)
sys.exit(rc)
"""
_CHECK_WRAPPER = (
    "cd -P -- \"$0\" || exit 127; "
    "exe=$(command -v -- \"$1\" 2>/dev/null) || exe=; "
    "case $exe in */*) ;; *) exe= ;; esac; "
    "if [ -z \"$exe\" ] || [ ! -x \"$exe\" ]; then "
    "printf '[scopepilot] check executable unresolved or not executable: "
    "%s\\n' \"$1\" >&2; exit 127; fi; shift; "
    "cd / || exit 127; exec "
    + shlex.quote(_PYTHON) + " -I -S -c " + shlex.quote(_EXEC_SUPERVISOR)
    + " \"$0\" \"$exe\" \"$@\"")


def define_check(conn, *, project_id, check_id, version=1, argv,
                 fixture_paths=(), repo_path=None, timeout_s=60, now=None):
    """Register an approved check. Definitions live in coordinator state,
    never in the worker-writable tree (§5)."""
    fixture_digest = _fixture_digest(repo_path, fixture_paths)
    env_digest = hashlib.sha256(
        json.dumps({"argv": argv, "fixtures": fixture_digest},
                   sort_keys=True).encode()).hexdigest()[:16]
    conn.execute(
        "INSERT OR REPLACE INTO check_definitions (check_id, version,"
        " project_id, argv, fixture_digest, env_digest, timeout_s,"
        " created_at) VALUES (?,?,?,?,?,?,?,?)",
        (check_id, version, project_id, json.dumps(argv), fixture_digest,
         env_digest, timeout_s, str(now)))
    record_event(conn, "check.defined", "coordinator", project_id=project_id,
                 payload=json.dumps({"check_id": check_id,
                                     "version": version}), now=now)
    return env_digest


def get_check(conn, check_spec: str, project_id=None):
    """check_spec is 'name@version' or 'name' (latest)."""
    if "@" in check_spec:
        check_id, version = check_spec.rsplit("@", 1)
        row = conn.execute(
            "SELECT * FROM check_definitions WHERE check_id=? AND version=?",
            (check_id, int(version))).fetchone()
    else:
        row = conn.execute(
            "SELECT * FROM check_definitions WHERE check_id=?"
            " ORDER BY version DESC LIMIT 1", (check_spec,)).fetchone()
    if row is None or (project_id and row["project_id"] != project_id):
        raise NotFound(f"check {check_spec}")
    return row


def run_check(conn, *, canonical_repo, sha, check_spec, workdirs_dir,
              project_id=None, now=None, runner="verifier-local",
              sandbox=None):
    """Materialize the SHA into a temp worktree and run the pinned argv with
    a scrubbed environment. Result is bound to sha+check+env+fixture (§5).

    sandbox: 'bwrap' (the default) executes the check inside a rootless
    bubblewrap namespace — the host filesystem is read-only except a
    fresh /tmp, /dev and /proc, the network is isolated, and the only
    writable binds are the check worktree and a private temporary HOME.
    'off' is the operator escape hatch (SCOPEPILOT_VERIFIER_SANDBOX=off
    globally, or sandbox='off' per call) and keeps the legacy direct-exec
    path. The resolved mode is mixed into the result's env_digest so
    bound results stay distinguishable.

    exit_status is the payload's observed exit code, or NULL when the
    check produced none (sandbox unavailable or failed to start, the
    payload never ran, timeout). NULL can never equal a configured
    expected_exit — gates compare with !=, so infrastructure failures
    always fail closed — and the check.ran event carries an 'error'
    kind saying why."""
    chk = get_check(conn, check_spec, project_id)
    argv = json.loads(chk["argv"])
    if not argv:
        raise ScopePilotError(f"check {check_spec} has an empty argv")
    mode = _sandbox_mode(sandbox)
    env_digest = _result_env_digest(chk, argv, mode)
    os.makedirs(workdirs_dir, exist_ok=True)
    result_id = f"cr-{uuid.uuid4().hex[:8]}"
    with tempfile.TemporaryDirectory(dir=workdirs_dir) as td:
        wt = os.path.join(td, "wt")
        git("worktree", "add", "--detach", wt, sha, cwd=canonical_repo)
        try:
            if mode == "bwrap":
                home = os.path.join(td, "home")
                os.makedirs(home, exist_ok=True)
                env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                       "HOME": os.path.realpath(home), "LC_ALL": "C"}
                exit_status, log, error = _run_bwrap(
                    argv, wt, home, env, chk["timeout_s"],
                    os.path.join(td, "check-status"))
            else:
                env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                       "HOME": td, "LC_ALL": "C"}
                exit_status, log, error = _run_plain(
                    argv, wt, env, chk["timeout_s"])
        finally:
            git("worktree", "remove", "--force", wt, cwd=canonical_repo)
    log_digest = hashlib.sha256(log.encode()).hexdigest()
    conn.execute(
        "INSERT INTO check_results (result_id, check_id, check_version, sha,"
        " env_digest, fixture_digest, exit_status, log_digest, ran_at,"
        " runner) VALUES (?,?,?,?,?,?,?,?,?,?)",
        (result_id, chk["check_id"], chk["version"], sha, env_digest,
         chk["fixture_digest"], exit_status, log_digest, str(now), runner))
    payload = {"check_id": chk["check_id"], "sha": sha,
               "exit_status": exit_status, "sandbox": mode}
    if error is not None:
        payload["error"] = error
    record_event(conn, "check.ran", runner, project_id=project_id,
                 payload=json.dumps(payload), now=now)
    return conn.execute(
        "SELECT * FROM check_results WHERE result_id=?", (result_id,)
    ).fetchone()


def _sandbox_mode(sandbox):
    """Resolve the verifier sandbox mode. An explicit per-call value
    (check-level) beats SCOPEPILOT_VERIFIER_SANDBOX (operator, global or
    per invocation); unset means 'bwrap'."""
    mode = sandbox if sandbox is not None else os.environ.get(
        SANDBOX_ENV_VAR)
    if mode is None or not str(mode).strip():
        return "bwrap"
    mode = str(mode).strip().lower()
    if mode in SANDBOX_MODES:
        return mode
    raise ScopePilotError(
        f"unknown verifier sandbox mode {mode!r}: expected one of "
        f"{', '.join(SANDBOX_MODES)}")


def _result_env_digest(chk, argv, mode):
    """env_digest bound into the RESULT row: the approved argv and
    fixture digest plus the sandbox mode actually used, so results
    produced under bwrap and under an operator opt-out are
    distinguishable."""
    return hashlib.sha256(json.dumps(
        {"argv": argv, "fixtures": chk["fixture_digest"],
         "sandbox": mode}, sort_keys=True).encode()).hexdigest()[:16]


def _covered(path, bound):
    return any(path == b or path.startswith(b + os.sep) for b in bound)


def _masked_ro_binds(argv, rw_paths):
    """Absolute argv paths under /tmp are invisible inside the sandbox
    (--tmpfs /tmp masks host /tmp), so trusted check scripts and
    fixtures stored there must be re-bound read-only at their real
    path. Only canonical spellings (realpath == the token itself) are
    rebound; anything intersecting the read-write binds is skipped —
    a check that needs such a path fails closed rather than widening
    the writable surface."""
    tmp = os.path.realpath("/tmp")
    cands = set()
    for tok in argv:
        if not isinstance(tok, str) or not os.path.isabs(tok):
            continue
        if os.path.realpath(tok) != tok or not os.path.exists(tok):
            continue
        if tok.startswith(tmp + os.sep):
            cands.add(tok)
    out = []
    for path in sorted(cands, key=lambda p: (p.count(os.sep), p)):
        if _covered(path, rw_paths):
            continue
        if any(_covered(r, [path]) for r in rw_paths):
            continue
        if _covered(path, out):
            continue
        out.append(path)
    return out


def _sandbox_cmd(bwrap, argv, wt, home, status_path):
    """bwrap argv for one verifier check: host / bound read-only, fresh
    /tmp, /dev and /proc, no network, and a private pid namespace.
    --die-with-parent plus the namespace reaper makes a killed or
    timed-out bwrap take the whole check process tree down with it. The
    only writable binds are the check worktree, its private HOME and the
    coordinator-created startup status file outside the worktree, emitted
    after --tmpfs /tmp so binds located under /tmp still land (mount
    ordering). Returns (cmd, worktree_realpath)."""
    wt_r = os.path.realpath(wt)
    home_r = os.path.realpath(home)
    status_r = os.path.realpath(status_path)
    rw = sorted({wt_r, home_r, status_r}, key=lambda p: p.count(os.sep))
    cmd = [bwrap, "--ro-bind", "/", "/",
           "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp"]
    for path in _masked_ro_binds([_PYTHON, *argv], rw):
        cmd += ["--ro-bind", path, path]
    for d in rw:
        cmd += ["--bind", d, d]
    cmd += ["--unshare-net", "--unshare-pid",
            "--die-with-parent", "--new-session",
            "--", "/bin/sh", "-c", _CHECK_WRAPPER,
            wt_r, *argv]
    return cmd, wt_r


def _run_bwrap(argv, wt, home, env, timeout_s, status_path):
    """Run the approved argv inside the bubblewrap sandbox.

    Returns (exit_status, log, error). exit_status is the payload's
    observed exit code, or None when the check produced none — bwrap
    missing or failing to start, executable resolution or exec(2)
    failing, the payload never running, or a timeout kill. None is
    stored as SQL NULL, which can never equal a configured
    expected_exit (gates compare with !=), so infrastructure
    failures fail closed at every gate rather than passing as a real
    exit like 127 or 124. `error` is a short machine-readable kind
    recorded on the check.ran event."""
    bwrap = shutil.which("bwrap")
    if bwrap is None:
        return None, ("verifier sandbox unavailable: bwrap not found on "
                      "PATH — refusing to run the check unsandboxed "
                      f"({SANDBOX_ENV_VAR}=off overrides)"), \
            "sandbox-unavailable"
    fd = os.open(status_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.close(fd)
    nonce = secrets.token_hex(16)
    nonce_b = nonce.encode("ascii")
    status_r = os.path.realpath(status_path)
    env = dict(env)
    env[_STATUS_NONCE_ENV] = nonce
    env[_STATUS_FILE_ENV] = status_r
    cmd, _wt_r = _sandbox_cmd(bwrap, argv, wt, home, status_r)
    try:
        proc = subprocess.run(cmd, cwd="/", env=env, capture_output=True,
                              text=True, timeout=timeout_s)
    except subprocess.TimeoutExpired as exc:
        return None, _timeout_log(exc, timeout_s, sandboxed=True), "timeout"
    except OSError as exc:
        return None, f"verifier sandbox failed to start: {exc}", \
            "sandbox-exec-failed"
    log = proc.stdout + proc.stderr
    try:
        with open(status_r, "rb") as f:
            proof = f.read()
    except OSError:
        proof = b""
    if proof != nonce_b:
        if proof == (_STATUS_EXEC_FAILED.encode("ascii") + b":" + nonce_b):
            return None, log, "payload-exec-failed"
        return None, (log.rstrip() + "\n[scopepilot] check payload never "
                      "started inside the verifier sandbox"), \
            "payload-not-started"
    return proc.returncode, log, None


def _run_plain(argv, cwd, env, timeout_s):
    """Direct-exec path for sandbox='off'. Same contract as _run_bwrap:
    exit_status is None — recorded as SQL NULL — when no exit code was
    observed, which here means only a timeout kill."""
    try:
        proc = subprocess.run(
            argv, cwd=cwd, env=env, capture_output=True, text=True,
            timeout=timeout_s)
        return proc.returncode, proc.stdout + proc.stderr, None
    except subprocess.TimeoutExpired as exc:
        return None, _timeout_log(exc, timeout_s, sandboxed=False), \
            "timeout"


def _timeout_log(exc, timeout_s, *, sandboxed):
    """Log for a check killed at its deadline: whatever partial output
    was captured plus an explicit marker. A timeout produces no exit
    status, so the bound result records NULL — never a fabricated one."""
    parts = []
    for chunk in (getattr(exc, "stdout", None),
                  getattr(exc, "stderr", None)):
        if not chunk:
            continue
        if isinstance(chunk, bytes):
            chunk = chunk.decode("utf-8", "replace")
        parts.append(chunk)
    partial = "".join(parts).rstrip()
    where = " inside the verifier sandbox" if sandboxed else ""
    note = f"[scopepilot] check timed out after {timeout_s}s{where}"
    return f"{partial}\n{note}" if partial else note


def _fixture_digest(repo_path, fixture_paths):
    if not fixture_paths:
        return ""
    h = hashlib.sha256()
    for p in sorted(fixture_paths):
        h.update(p.encode())
        h.update(git("show", f"HEAD:{p}", cwd=repo_path).encode())
    return h.hexdigest()[:16]
