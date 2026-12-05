import hashlib
import json
import os
import re
import secrets
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import uuid
from collections.abc import Mapping

from .db import record_event
from .errors import Conflict, NotFound, ScopePilotError
from .gitops import _INVALID, _MISSING, _open_nofollow, git
from .policy import Policy

# Operator escape hatch for the verifier sandbox: 'bwrap' (default)
# runs every check inside a rootless bubblewrap namespace; 'off' keeps
# the legacy direct-exec path. Explicit project policy is authoritative;
# absent such policy a per-call `sandbox=` argument beats the env var for
# execution, but neither escape hatch can authorize unsandboxed evidence.
# Anything else is a config error, never a silent pass.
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


_SYSTEM_FORBIDDEN_ROOTS = (
    "/", "/usr", "/bin", "/sbin",
    "/lib", "/lib32", "/lib64", "/libx32", "/libexec",
    "/etc", "/opt", "/dev", "/proc", "/sys", "/run", "/var",
    "/boot", "/root", "/home", "/snap", "/nix", "/system", "/vendor",
)
_POLICY_ISOLATION_MAP = {"bwrap": "bwrap", "off": "off", "none": "off"}


class _PrefixRefused(ScopePilotError):
    """Interpreter-prefix bind would expose host HOME or root."""


def _row_val(row, key, default=None):
    if isinstance(row, Mapping):
        return row.get(key, default)
    try:
        return row[key]
    except (KeyError, IndexError):
        return default


def _row_json_list(row, key):
    raw = _row_val(row, key, "[]")
    if raw is None or raw == "":
        return []
    if isinstance(raw, (list, tuple)):
        vals = list(raw)
    elif isinstance(raw, str):
        try:
            vals = json.loads(raw)
        except ValueError:
            return None
    else:
        return None
    if not isinstance(vals, list) or not all(isinstance(v, str) for v in vals):
        return None
    return vals


def _resolve_home():
    raw = os.environ.get("HOME") or os.path.expanduser("~")
    if not isinstance(raw, str) or not os.path.isabs(raw):
        return None
    return os.path.realpath(raw)


def _check_prefix_bind(prefix, home):
    """D-61 fail-closed guard: refuse interpreter prefixes equal to or
    ancestors of host HOME (or /), which would expose HOME if bound."""
    if home is None:
        raise _PrefixRefused("HOME unavailable; refusing interpreter bind")
    if prefix == os.sep or (
        home != os.sep and os.path.commonpath((prefix, home)) == prefix
    ):
        raise _PrefixRefused(
            f"interpreter prefix {prefix} would expose host HOME {home}"
        )


def _forbidden_system_roots():
    roots = set()
    for p in _SYSTEM_FORBIDDEN_ROOTS:
        roots.add(p)
        real = os.path.realpath(p)
        if real:
            roots.add(real)
    for pref in (sys.prefix, sys.exec_prefix):
        if isinstance(pref, str) and os.path.isabs(pref):
            roots.add(os.path.realpath(pref))
    exe_dir = os.path.dirname(_PYTHON)
    if exe_dir and exe_dir != os.sep:
        roots.add(exe_dir)
    return roots


def _is_home_or_system_path(path, *, allow_python=False):
    norm = os.path.normpath(path)
    real = os.path.realpath(path)
    tmp_real = os.path.realpath("/tmp")
    real_home = _resolve_home()
    raw_home = os.environ.get("HOME")
    home_candidates = []
    if real_home is not None:
        home_candidates.append(real_home)
    if isinstance(raw_home, str) and os.path.isabs(raw_home):
        norm_home = os.path.normpath(raw_home)
        if norm_home not in home_candidates:
            home_candidates.append(norm_home)
    sys_roots = _forbidden_system_roots()
    for candidate in (norm, real):
        if candidate == os.sep or candidate in ("/tmp", tmp_real):
            return f"system root {candidate}"
        for root in sys_roots:
            if root == os.sep:
                continue
            if _covered(candidate, [root]):
                if allow_python and candidate == _PYTHON:
                    continue
                return f"system tree {root}"
        if real_home is None:
            return "host HOME unavailable"
        for home in home_candidates:
            if home == os.sep:
                continue
            if _covered(candidate, [home]) or _covered(home, [candidate]):
                return f"host HOME {home}"
    return None


def _check_no_symlink_components(path):
    parts = [p for p in path.split("/") if p]
    cur = ""
    for part in parts:
        cur = f"{cur}/{part}"
        if os.path.islink(cur):
            return cur
    return None


def _validate_declared_input(path):
    """Validate the durable spelling of a declared check input.

    D-326 makes declared inputs repo-only. The stored spelling is always
    repo-relative; absolute host paths are outside the fresh worktree under
    test and are refused even when they are readable regular files."""
    if not isinstance(path, str) or not path or "\0" in path:
        raise Conflict(f"invalid declared input path {path!r}")
    if os.path.isabs(path):
        raise Conflict(
            f"declared input {path!r} is outside the repo worktree under "
            "test; input_paths must be repo-relative"
        )
    if path.endswith("/") or (os.sep != "/" and path.endswith(os.sep)):
        raise Conflict(f"declared input path {path!r} must name a file")
    segs = path.split("/")
    if "" in segs or "." in segs or ".." in segs or segs[0] == ".git":
        raise Conflict(f"invalid relative declared input {path!r}")
    return path


def _validate_repo_fixture_path(path):
    if not isinstance(path, str) or not path or "\0" in path:
        raise Conflict(f"invalid fixture path {path!r}")
    if path.startswith("/") or path.endswith("/"):
        raise Conflict(f"fixture path {path!r} must be repo-relative")
    segs = path.split("/")
    if "" in segs or "." in segs or ".." in segs or segs[0] == ".git":
        raise Conflict(f"invalid fixture path {path!r}")
    return path


def _validate_worktree_repo_containment(wt_real, rel_path, *, kind):
    """Resolve a declared repo-relative path inside ``wt_real`` fail-closed.

    This is the single realpath containment seam for declared inputs and
    fixtures, at both definition time (for a non-bare checkout) and run time
    (for the fresh worktree under test). Strict resolution refuses missing or
    unresolvable components; a leaf or parent symlink whose target resolves
    outside the worktree is refused before any snapshot or execution. Symlinks
    that remain inside are still rejected later by the no-follow snapshot and
    immutable blob checks; containment here is the outer repo boundary.
    """
    if kind == "input":
        rel = _validate_declared_input(rel_path)
    elif kind == "fixture":
        rel = _validate_repo_fixture_path(rel_path)
    else:
        raise ScopePilotError(f"unknown declared repo path kind {kind!r}")
    try:
        root_real = os.path.realpath(wt_real, strict=True)
    except (OSError, RuntimeError) as exc:
        raise Conflict(
            f"repo worktree under test is unresolvable for declared {kind} "
            f"{rel!r}"
        ) from exc
    candidate = os.path.join(root_real, *rel.split("/"))
    try:
        resolved = os.path.realpath(candidate, strict=True)
    except (OSError, RuntimeError) as exc:
        raise Conflict(
            f"declared {kind} {rel!r} is unresolvable in the repo worktree "
            "under test"
        ) from exc
    if resolved == root_real or not _covered(resolved, [root_real]):
        raise Conflict(
            f"declared {kind} {rel!r} escapes the repo worktree under test"
        )
    return resolved


def _validate_worktree_input_containment(wt_real, rel_path):
    return _validate_worktree_repo_containment(
        wt_real, rel_path, kind="input"
    )


def _validate_worktree_fixture_containment(wt_real, rel_path):
    return _validate_worktree_repo_containment(
        wt_real, rel_path, kind="fixture"
    )


def _git_repo_is_bare(repo_path):
    """Return whether ``repo_path`` is bare, failing closed when Git cannot
    establish the repository layout."""
    out = subprocess.run(
        ["git", "rev-parse", "--is-bare-repository"],
        cwd=repo_path, capture_output=True)
    if out.returncode != 0:
        raise Conflict(f"cannot inspect repository layout in {repo_path}")
    try:
        value = out.stdout.decode("ascii").strip()
    except UnicodeDecodeError as exc:
        raise Conflict(
            f"malformed repository layout answer in {repo_path}"
        ) from exc
    if value == "true":
        return True
    if value == "false":
        return False
    raise Conflict(f"malformed repository layout answer in {repo_path}")


def _definition_env_digest(argv, fixture_digest, fixture_paths=(),
                           input_paths=(), *, timeout_s, expected_exit):
    payload = {
        "argv": argv,
        "fixtures": fixture_digest,
        "timeout_s": timeout_s,
        "expected_exit": expected_exit,
    }
    if fixture_paths:
        payload["fixture_paths"] = list(fixture_paths)
    if input_paths:
        payload["inputs"] = list(input_paths)
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True).encode()).hexdigest()[:16]


def _extract_isolation_from_mapping(cfg, source):
    if not isinstance(cfg, Mapping):
        raise ScopePilotError(f"{source}: must be a mapping")
    found = []
    if "verifier" in cfg:
        ver = cfg["verifier"]
        if not isinstance(ver, Mapping):
            raise ScopePilotError(f"{source}.verifier: must be a mapping")
        for k, v in ver.items():
            if k not in ("isolation", "sandbox"):
                raise ScopePilotError(f"{source}.verifier.{k}: unknown key")
            if not isinstance(v, str):
                raise ScopePilotError(
                    f"{source}.verifier.{k}: must be a string"
                )
            norm = v.strip().lower()
            if norm not in _POLICY_ISOLATION_MAP:
                raise ScopePilotError(
                    f"{source}.verifier.{k}: unknown isolation {v!r}"
                )
            found.append(_POLICY_ISOLATION_MAP[norm])
    for key in ("verifier_isolation", "verifier_sandbox"):
        if key in cfg and cfg[key] is not None:
            v = cfg[key]
            if not isinstance(v, str):
                raise ScopePilotError(f"{source}.{key}: must be a string")
            norm = v.strip().lower()
            if norm not in _POLICY_ISOLATION_MAP:
                raise ScopePilotError(
                    f"{source}.{key}: unknown isolation {v!r}"
                )
            found.append(_POLICY_ISOLATION_MAP[norm])
    if not found:
        return None
    if len(set(found)) > 1:
        raise ScopePilotError(
            f"{source}: conflicting verifier isolation settings {found!r}"
        )
    return found[0]


def _extract_isolation_from_policy(policy):
    if policy is None:
        return None
    if isinstance(policy, Mapping):
        return _extract_isolation_from_mapping(policy, "policy")
    if isinstance(policy, (str, bytes, int, float, bool, list, tuple, set)):
        raise ScopePilotError(
            f"policy: invalid policy object {type(policy).__name__}"
        )
    ver = getattr(policy, "verifier", None)
    if ver is None:
        return None
    return _extract_isolation_from_mapping({"verifier": ver}, "policy")


def _extract_isolation_from_db(conn, project_id):
    if conn is None or not project_id:
        return None
    row = conn.execute(
        "SELECT policy FROM projects WHERE project_id=?",
        (project_id,)).fetchone()
    if row is None or not row["policy"]:
        return None
    try:
        cfg = json.loads(row["policy"])
    except ValueError as exc:
        raise ScopePilotError(
            f"projects.policy for {project_id!r} is invalid JSON"
        ) from exc
    return _extract_isolation_from_mapping(cfg, "projects.policy")


def _project_isolation_mode(conn=None, *, project_id=None, policy=None):
    """Extract the explicit project verifier isolation setting, if any.

    ``policy`` is the project-policy object supplied by the caller and
    ``projects.policy`` is the persisted project policy. If both sources
    name an isolation mode they must agree; a conflict is a configuration
    error rather than a silent precedence choice. Operator environment
    variables and per-call sandbox arguments are deliberately not read
    here: they are execution escape hatches only, never project policy.
    """
    pol_mode = _extract_isolation_from_policy(policy)
    db_mode = _extract_isolation_from_db(conn, project_id)
    if pol_mode is not None and db_mode is not None and pol_mode != db_mode:
        raise ScopePilotError(
            f"conflicting project verifier isolation settings "
            f"{pol_mode!r} and {db_mode!r}"
        )
    return pol_mode if pol_mode is not None else db_mode


def resolve_policy_isolation(conn=None, *, project_id=None, policy=None) -> str:
    """Authoritative project isolation mode for evidence binding.

    This is the mode gates validate against. It is explicit project policy
    when present and the secure default ``'bwrap'`` otherwise. Unlike
    ``resolve_isolation`` it never honors ``SCOPEPILOT_VERIFIER_SANDBOX``
    or a per-call ``sandbox=`` override, so an operator escape hatch alone
    cannot make unsandboxed evidence acceptable.
    """
    return _project_isolation_mode(
        conn, project_id=project_id, policy=policy
    ) or "bwrap"


def resolve_isolation(conn=None, *, project_id=None, policy=None,
                      sandbox=None) -> str:
    """Resolve the mode used for one verifier execution.

    Explicit project policy is authoritative and cannot be defeated by
    either ``sandbox=`` or ``SCOPEPILOT_VERIFIER_SANDBOX``. Those two
    operator escape hatches are honored only when the project has no
    explicit verifier isolation setting; per-call ``sandbox=`` then beats
    the environment for M15 compatibility. Unknown values and conflicting
    policy sources raise ScopePilotError (fail closed).
    """
    call_mode = None
    if sandbox is not None:
        if not isinstance(sandbox, str):
            raise ScopePilotError(
                f"unknown verifier sandbox mode {sandbox!r}: expected str"
            )
        if sandbox.strip():
            call_mode = sandbox.strip().lower()
            if call_mode not in SANDBOX_MODES:
                raise ScopePilotError(
                    f"unknown verifier sandbox mode {call_mode!r}: "
                    f"expected one of {', '.join(SANDBOX_MODES)}"
                )
    project_mode = _project_isolation_mode(
        conn, project_id=project_id, policy=policy
    )
    if project_mode is not None:
        return project_mode
    if call_mode is not None:
        return call_mode
    env_mode = os.environ.get(SANDBOX_ENV_VAR)
    if env_mode is not None and str(env_mode).strip():
        mode = str(env_mode).strip().lower()
        if mode in SANDBOX_MODES:
            return mode
        raise ScopePilotError(
            f"unknown verifier sandbox mode {mode!r}: expected one of "
            f"{', '.join(SANDBOX_MODES)}"
        )
    return "bwrap"


def _bwrap_version(bwrap_path=None):
    """Parse ``bwrap --version`` into a dotted version string, or 'unknown'
    on missing binary, spawn failure, non-zero exit, or unparseable output."""
    path = bwrap_path if bwrap_path is not None else shutil.which("bwrap")
    if not path:
        return "unknown"
    try:
        out = subprocess.run([path, "--version"], capture_output=True,
                             text=True, timeout=10)
        if out.returncode != 0:
            return "unknown"
        m = re.search(r"\d+(?:\.\d+)+", out.stdout or "")
        return m.group(0) if m else "unknown"
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def define_check(conn, *, project_id, check_id, version=1, argv,
                 fixture_paths=(), input_paths=(), repo_path=None,
                 timeout_s=60, expected_exit=0, now=None):
    """Register an approved check. Definitions live in coordinator state,
    never in the worker-writable tree (§5).

    ``fixture_paths`` are repo-relative paths digested from ``repo_path``
    at HEAD (refusing git symlinks/non-blobs) and persisted so ``run_check``
    and ``result_binding_ok`` re-verify them against current inputs.
    ``input_paths`` are repo-only files. They must be repo-relative, resolve
    as regular blobs at HEAD when defined, and resolve inside the fresh
    worktree under test at run time. Absolute host inputs, unresolvable
    paths, and symlinks escaping that worktree are refused fail-closed at
    both definition and execution."""
    if not isinstance(argv, (list, tuple)) or not argv or not all(
        isinstance(a, str) for a in argv
    ):
        raise ScopePilotError("check argv must be a non-empty list of strings")
    if isinstance(timeout_s, bool) or not isinstance(timeout_s, int) \
            or timeout_s <= 0:
        raise ScopePilotError("check timeout_s must be a positive integer")
    if isinstance(expected_exit, bool) or not isinstance(expected_exit, int):
        raise ScopePilotError("check expected_exit must be an integer")
    argv = list(argv)
    _validate_argv_entry_paths(argv)
    existing = conn.execute(
        "SELECT project_id FROM check_definitions"
        " WHERE check_id=? AND version=?",
        (check_id, version)).fetchone()
    if existing is not None and existing["project_id"] != project_id:
        raise Conflict(
            f"check {check_id}@{version} belongs to project "
            f"{existing['project_id']!r}"
        )
    clean_fixtures = sorted(
        {_validate_repo_fixture_path(p) for p in (fixture_paths or ())}
    )
    clean_inputs = sorted(
        {_validate_declared_input(p) for p in (input_paths or ())}
    )
    if (clean_fixtures or clean_inputs) and (
        not repo_path or not os.path.isdir(repo_path)
    ):
        raise Conflict("fixture_paths/input_paths require an existing repo_path")
    fixture_repo = os.path.realpath(repo_path) if repo_path else None
    if clean_inputs or clean_fixtures:
        bare_repo = _git_repo_is_bare(fixture_repo)
        for rel_input in clean_inputs:
            if not bare_repo:
                _validate_worktree_input_containment(fixture_repo, rel_input)
            _validate_repo_input_at_ref(fixture_repo, rel_input, "HEAD")
        if not bare_repo:
            for rel_fixture in clean_fixtures:
                _validate_worktree_fixture_containment(
                    fixture_repo, rel_fixture
                )
    fixture_digest = _fixture_digest(repo_path, clean_fixtures)
    env_digest = _definition_env_digest(
        argv, fixture_digest, clean_fixtures, clean_inputs,
        timeout_s=timeout_s, expected_exit=expected_exit,
    )
    conn.execute(
        "INSERT OR REPLACE INTO check_definitions (check_id, version,"
        " project_id, argv, fixture_digest, env_digest, timeout_s,"
        " expected_exit, created_at, fixture_paths, input_paths, fixture_repo)"
        " VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        (check_id, version, project_id, json.dumps(argv), fixture_digest,
         env_digest, timeout_s, expected_exit, str(now),
         json.dumps(clean_fixtures), json.dumps(clean_inputs), fixture_repo))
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


def _snapshot_file_nofollow(src_path, dest_path):
    """Open ``src_path`` component-by-component with O_NOFOLLOW (plus
    O_NONBLOCK on the leaf), verify S_ISREG, stream bytes once into sha256
    and ``dest_path`` preserving file mode. Returns hex digest or None."""
    norm = os.path.normpath(src_path)
    if not os.path.isabs(norm):
        return None
    parts = [p for p in norm.split("/") if p]
    if not parts:
        return None
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    directory = getattr(os, "O_DIRECTORY", 0)
    nonblock = getattr(os, "O_NONBLOCK", 0)
    dirfd = None
    src_fd = None
    dest_fd = None
    try:
        dirfd = os.open("/", os.O_RDONLY | directory)
        for part in parts[:-1]:
            nextfd = os.open(part, os.O_RDONLY | nofollow | directory,
                             dir_fd=dirfd)
            os.close(dirfd)
            dirfd = nextfd
        src_fd = os.open(parts[-1], os.O_RDONLY | nofollow | nonblock,
                         dir_fd=dirfd)
        st = os.fstat(src_fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        if st.st_nlink != 1:
            return None
        return _copy_fd_to_snapshot(src_fd, dest_path, st.st_mode)
    except OSError:
        return None
    finally:
        for fd in (src_fd, dirfd):
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass


def _copy_fd_to_snapshot(src_fd, dest_path, mode):
    """Copy an already-open regular file into ``dest_path`` while hashing
    exactly the copied bytes. The destination is O_EXCL and removed on any
    failure, so a partial snapshot is never reused."""
    dest_fd = None
    complete = False
    try:
        dest_fd = os.open(dest_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                          0o600)
        fh = hashlib.sha256()
        while True:
            chunk = os.read(src_fd, 1 << 20)
            if not chunk:
                break
            fh.update(chunk)
            view = memoryview(chunk)
            while view:
                written = os.write(dest_fd, view)
                view = view[written:]
        os.fchmod(dest_fd, stat.S_IMODE(mode))
        complete = True
        return fh.hexdigest()
    except OSError:
        return None
    finally:
        if dest_fd is not None:
            try:
                os.close(dest_fd)
            except OSError:
                pass
        if not complete:
            try:
                if os.path.lexists(dest_path):
                    os.unlink(dest_path)
            except OSError:
                pass


def _snapshot_worktree_rel(wt, rel_path, dest_path):
    """Snapshot a regular worktree file without following symlinks.

    Returns ``('ok', digest)``, ``('missing', None)`` or
    ``('invalid', None)``. The hashed bytes are the private copied bytes,
    not a second read of mutable worktree content.
    """
    opened = _open_nofollow(wt, rel_path.split("/"))
    if opened is _MISSING:
        return "missing", None
    if opened is _INVALID:
        return "invalid", None
    fd = opened
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return "invalid", None
        digest = _copy_fd_to_snapshot(fd, dest_path, st.st_mode)
        if digest is None:
            return "invalid", None
        return "ok", digest
    except OSError:
        return "invalid", None
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _hash_file_nofollow(src_path):
    """Read and sha256-digest ``src_path`` without following symlinks and
    without blocking on non-regular files. Returns hex digest or None."""
    norm = os.path.normpath(src_path)
    if not os.path.isabs(norm):
        return None
    parts = [p for p in norm.split("/") if p]
    if not parts:
        return None
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    directory = getattr(os, "O_DIRECTORY", 0)
    nonblock = getattr(os, "O_NONBLOCK", 0)
    dirfd = None
    src_fd = None
    try:
        dirfd = os.open("/", os.O_RDONLY | directory)
        for part in parts[:-1]:
            nextfd = os.open(part, os.O_RDONLY | nofollow | directory,
                             dir_fd=dirfd)
            os.close(dirfd)
            dirfd = nextfd
        src_fd = os.open(parts[-1], os.O_RDONLY | nofollow | nonblock,
                         dir_fd=dirfd)
        st = os.fstat(src_fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        if st.st_nlink != 1:
            return None
        fh = hashlib.sha256()
        while True:
            chunk = os.read(src_fd, 1 << 20)
            if not chunk:
                break
            fh.update(chunk)
        return fh.hexdigest()
    except OSError:
        return None
    finally:
        for fd in (src_fd, dirfd):
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass


def _hash_worktree_rel(wt, rel_path):
    """Hash a worktree-relative path without following symlinks.
    Returns ('ok', sha256_hex), ('missing', '<missing>'), or ('invalid', None)."""
    opened = _open_nofollow(wt, rel_path.split("/"))
    if opened is _MISSING:
        return "missing", "<missing>"
    if opened is _INVALID:
        return "invalid", None
    fd = opened
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return "invalid", None
        fh = hashlib.sha256()
        while True:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                break
            fh.update(chunk)
        return "ok", fh.hexdigest()
    except OSError:
        return "invalid", None
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _compute_inputs_digest(paths, hashes_by_path):
    if not paths:
        return ""
    h = hashlib.sha256()
    for p in sorted(paths):
        h.update(p.encode("utf-8"))
        h.update(b"\0")
        h.update(hashes_by_path[p].encode("ascii"))
        h.update(b"\0")
    return h.hexdigest()


def _system_executable_dirs():
    dirs = set()
    for path in ("/bin", "/usr/bin", "/sbin", "/usr/sbin"):
        real = os.path.realpath(path)
        if real:
            dirs.add(real)
    return dirs


def _is_platform_runtime_executable(path):
    """True only for the minimal host runtime carve-out: the Python
    interpreter/prefix needed by the verifier wrapper and standard shell/
    Python executables in system bin directories. Custom executables in
    system trees are check inputs, not part of this carve-out."""
    try:
        # Platform executables are allowed to be distribution symlinks
        # (/bin/sh -> /usr/bin/dash, python3 -> python3.x); non-runtime
        # input paths still use lstat/O_NOFOLLOW and reject every symlink.
        st = os.stat(path)
    except OSError:
        return False
    if not stat.S_ISREG(st.st_mode) or not (stat.S_IMODE(st.st_mode) & 0o111):
        return False
    real = os.path.realpath(path)
    if real == _PYTHON:
        return True
    base = os.path.basename(real)
    is_python = re.fullmatch(r"python(?:\d+(?:\.\d+)*)?", base) is not None
    if os.path.dirname(real) in _system_executable_dirs() and (
        base in ("sh", "bash", "dash", "env") or is_python
    ):
        return True
    if is_python:
        for pref in (sys.prefix, sys.exec_prefix):
            if isinstance(pref, str) and os.path.isabs(pref):
                real_pref = os.path.realpath(pref)
                if real_pref and _covered(real, [real_pref]):
                    return True
    return False


def _inspect_absolute_entry_path(path, position, *, runtime_paths=(),
                                 forbidden_paths=()):
    """Classify one absolute argv token as a host check-entry input.

    Returns ``('candidate', path)``, ``('ignore', None)`` or
    ``('refuse', reason)``. Only canonical, regular, non-symlink files
    outside HOME/system/coordinator trees can be snapshot-bound. Host
    ``/tmp`` non-files are ignored because the sandbox masks them with a
    fresh tmpfs; visible non-regular files are refused fail-closed.
    """
    if not isinstance(path, str) or not path or "\0" in path:
        return "refuse", "invalid absolute argv path"
    if os.path.normpath(path) != path or path.endswith("/"):
        return "refuse", f"non-canonical argv path {path!r}"
    if any(_covered(path, [r]) for r in runtime_paths):
        return "ignore", None
    if any(_covered(path, [r]) for r in forbidden_paths):
        return "refuse", (
            f"argv path {path!r} overlaps coordinator or verifier "
            "runtime state"
        )
    if position == 0 and _is_platform_runtime_executable(path):
        return "ignore", None
    link = _check_no_symlink_components(path)
    if link is not None:
        return "refuse", f"argv path {path!r} traverses symlink {link!r}"
    if os.path.realpath(path) != path:
        return "refuse", f"argv path {path!r} does not match realpath"
    reason = _is_home_or_system_path(path)
    if reason is not None:
        return "refuse", f"argv path {path!r} exposes {reason}"
    tmp_real = os.path.realpath("/tmp")
    if not os.path.lexists(path):
        if _covered(path, [tmp_real]):
            return "ignore", None
        return "refuse", (
            f"argv path {path!r} is missing and cannot be snapshot-bound"
        )
    try:
        st = os.lstat(path)
    except OSError:
        return "refuse", f"argv path {path!r} cannot be inspected"
    if stat.S_ISREG(st.st_mode):
        if st.st_nlink != 1:
            return "refuse", (
                f"argv path {path!r} has hardlink aliases; cannot prove "
                "snapshot bytes are isolated from every alias"
            )
        return "candidate", path
    if _covered(path, [tmp_real]):
        return "ignore", None
    return "refuse", f"argv path {path!r} is not a regular file"


def _entry_script_operand_indexes(argv):
    """Best-effort index of the script operand for interpreter argv forms
    such as ``python3 script.py`` and ``/bin/sh script.sh``. Options and
    inline-code/module operands are skipped; other data operands remain
    declared-input territory rather than automatic entry inputs."""
    if not argv:
        return set()
    base = os.path.basename(argv[0]).lower()
    if not (base.startswith("python") or base in ("sh", "bash", "dash")):
        return set()
    out = set()
    skip_next = False
    for idx in range(1, len(argv)):
        tok = argv[idx]
        if skip_next:
            skip_next = False
            continue
        if tok in ("-c", "-m"):
            skip_next = True
            continue
        if tok.startswith("-"):
            continue
        out.add(idx)
        break
    return out


def _inspect_relative_entry_path(wt, token):
    """Classify a worktree-relative script token. Relative operands that
    escape the worktree, traverse symlinks, or name non-regular files are
    refused; missing paths are ignored because they cannot contribute
    bytes at execution start (and declared inputs are handled elsewhere).
    Existing directories are ignored: recursive directory inputs are not
    part of the declared file-binding interface."""
    if wt is None or not isinstance(token, str) or not token:
        return "ignore", None
    if "\0" in token or token.startswith("-") or token.endswith("/"):
        return "ignore", None
    norm = os.path.normpath(token)
    if token.startswith("./"):
        token = norm
    if token != norm:
        return "refuse", f"non-canonical relative argv path {token!r}"
    try:
        rel = _validate_repo_fixture_path(norm)
    except Conflict:
        return "refuse", f"relative argv path {token!r} escapes the worktree"
    opened = _open_nofollow(wt, rel.split("/"))
    if opened is _MISSING:
        return "ignore", None
    if opened is _INVALID:
        return "refuse", f"relative argv path {rel!r} is a symlink or unsafe"
    fd = opened
    try:
        st = os.fstat(fd)
        if stat.S_ISREG(st.st_mode):
            return "candidate", rel
        return "ignore", None
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _discover_entry_inputs(argv, wt=None, *, runtime_paths=(),
                           forbidden_paths=()):
    """Discover check-entry file inputs explicitly present in ``argv``.

    Absolute regular-file operands are entry inputs wherever they live
    (not merely under ``/tmp``), except the minimal platform interpreter/
    shell carve-out. Relative script operands of Python and shell
    interpreters are entry inputs when they are regular files in the
    candidate worktree. Arbitrary files a payload chooses to open at run
    time are *not* silently promoted to inputs; callers must declare them
    in ``input_paths``/``fixture_paths`` for binding.

    Returns ``(absolute_paths, relative_paths, refusal_reason)``.
    """
    abs_paths, rel_paths = set(), set()
    script_indexes = _entry_script_operand_indexes(argv)
    for idx, tok in enumerate(argv):
        if not isinstance(tok, str):
            continue
        if os.path.isabs(tok):
            status, value = _inspect_absolute_entry_path(
                tok, idx, runtime_paths=runtime_paths,
                forbidden_paths=forbidden_paths,
            )
            if status == "refuse":
                return sorted(abs_paths), sorted(rel_paths), value
            if status == "candidate":
                abs_paths.add(value)
        elif (idx == 0 and "/" in tok) or idx in script_indexes:
            status, value = _inspect_relative_entry_path(wt, tok)
            if status == "refuse":
                return sorted(abs_paths), sorted(rel_paths), value
            if status == "candidate":
                rel_paths.add(value)
    return sorted(abs_paths), sorted(rel_paths), None


def _validate_argv_entry_paths(argv):
    """Fail check definition closed when an existing/unsafe absolute argv
    entry path could only be consumed live from HOME, a system tree, or a
    symlink/non-regular object. Safe files are rechecked and snapshotted
    at execution because they may change after definition."""
    _abs, _rel, refusal = _discover_entry_inputs(argv, None)
    if refusal is not None:
        raise Conflict(f"unsafe check argv entry input: {refusal}")


def _protected_worktree_dirs(wt_real, rel_paths):
    """Ancestor directories inside the writable worktree that must be
    remounted read-only so a payload cannot rename a directory away and
    recreate a protected file path. The worktree root itself is already a
    mount point and is deliberately left writable."""
    dirs = set()
    for rel in rel_paths:
        parts = rel.split("/")[:-1]
        cur = wt_real
        for part in parts:
            cur = os.path.join(cur, part)
            dirs.add(cur)
    return sorted(dirs, key=lambda p: (p.count(os.sep), p))


def _protected_tmp_mount_dirs(snapshots, mirror_root, *,
                              runtime_dirs=(), runtime_files=()):
    """Return ``{sandbox_dir: private_mirror_dir}`` for ancestors of mounts
    below the sandbox's writable fresh ``/tmp``. The mirror contains the
    complete nested chain, empty files at snapshot leaves, and placeholders
    for runtime mounts sharing those ancestors. The read-only ancestors are
    installed before writable worktree/HOME/status mounts, so the payload
    cannot rename any auto-created parent aside, recreate the original path,
    and consume substitute bytes or replace the runtime tree. This protection
    applies even when a check has no absolute inputs. Snapshot destinations
    inside runtime roots are worktree-relative files and are protected by the
    separate identity worktree directory binds, not by this /tmp mirror.
    """
    tmp_real = os.path.realpath("/tmp")
    runtime_roots = tuple(
        d for d in runtime_dirs
        if isinstance(d, str) and os.path.isabs(d)
    )
    dests = sorted(
        d for d in snapshots
        if isinstance(d, str) and os.path.isabs(d)
        and d != tmp_real and _covered(d, [tmp_real])
        and not any(_covered(d, [root]) for root in runtime_roots)
    )
    def mirror_path(path):
        return os.path.join(mirror_root, path.lstrip(os.sep))

    def ensure_dir(path):
        mp = mirror_path(path)
        if os.path.lexists(mp) and not os.path.isdir(mp):
            raise OSError(f"snapshot mirror path type conflict at {path}")
        os.makedirs(mp, exist_ok=True)

    def ensure_file(path):
        mp = mirror_path(path)
        if os.path.isdir(mp):
            raise OSError(f"snapshot mirror leaf is a directory: {path}")
        os.makedirs(os.path.dirname(mp), exist_ok=True)
        if not os.path.lexists(mp):
            fd = os.open(mp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.close(fd)

    try:
        for dest in dests:
            ensure_file(dest)
        # If a protected /tmp ancestor is also an ancestor of the writable
        # worktree/HOME/status or interpreter mount, that mount must still
        # have a destination inside the read-only mirror. These placeholders
        # are overmounted by the real writable/runtime binds later in setup.
        for d in runtime_dirs:
            if isinstance(d, str) and os.path.isabs(d) and _covered(
                d, [tmp_real]
            ):
                ensure_dir(d)
        for f in runtime_files:
            if isinstance(f, str) and os.path.isabs(f) and _covered(
                f, [tmp_real]
            ):
                ensure_file(f)
        out = {}
        chain_endpoints = set(dests)
        chain_endpoints.update(
            d for d in runtime_dirs
            if isinstance(d, str) and os.path.isabs(d)
            and d != tmp_real and _covered(d, [tmp_real])
        )
        chain_endpoints.update(
            f for f in runtime_files
            if isinstance(f, str) and os.path.isabs(f)
            and f != tmp_real and _covered(f, [tmp_real])
        )
        for endpoint in sorted(chain_endpoints):
            cur = os.path.dirname(endpoint)
            while cur != tmp_real and _covered(cur, [tmp_real]):
                out[cur] = mirror_path(cur)
                cur = os.path.dirname(cur)
        return out
    except OSError as exc:
        raise ScopePilotError(
            f"cannot construct snapshot mount mirror: {exc}"
        ) from exc


def _commit_exists(repo, sha):
    try:
        subprocess.run(
            ["git", "cat-file", "-e", f"{sha}^{{commit}}"],
            cwd=repo, check=True, capture_output=True)
        return True
    except (subprocess.CalledProcessError, OSError):
        return False


def _git_ls_tree_mode(repo_path, ref, rel_path):
    """Return ``(mode, object_type)`` for ``ref:rel_path`` or
    ``(None, None)`` when absent. Raises Conflict on git/encoding
    failure or malformed output."""
    tree_out = subprocess.run(
        ["git", "ls-tree", "-z", ref, "--", rel_path],
        cwd=repo_path, capture_output=True)
    if tree_out.returncode != 0:
        raise Conflict(
            f"cannot inspect fixture {rel_path!r} at {ref} in {repo_path}"
        )
    entries = [e for e in tree_out.stdout.split(b"\0") if e]
    if not entries:
        return None, None
    if len(entries) != 1:
        raise Conflict(f"unexpected git ls-tree entries for {rel_path!r}")
    header, sep, path_b = entries[0].partition(b"\t")
    if not sep or path_b.decode("utf-8", "surrogateescape") != rel_path:
        raise Conflict(f"unexpected git ls-tree entry for {rel_path!r}")
    parts = header.decode("ascii").split()
    if len(parts) != 3:
        raise Conflict(f"malformed git ls-tree header for {rel_path!r}")
    mode, obj_type, _oid = parts
    return mode, obj_type


def _validate_repo_input_at_ref(repo_path, rel_path, ref):
    """Require a declared input to resolve as a regular blob at ``ref``.

    Definition-time validation uses immutable git metadata rather than a
    mutable host checkout. Every parent must be a tree; a symlink parent or
    leaf is not a regular repo file and therefore cannot be proven contained
    in the worktree under test."""
    rel = _validate_declared_input(rel_path)
    parts = rel.split("/")
    for idx, part in enumerate(parts, start=1):
        prefix = "/".join(parts[:idx])
        mode, obj_type = _git_ls_tree_mode(repo_path, ref, prefix)
        if mode is None:
            raise Conflict(
                f"declared input {rel!r} is unresolvable in the repository: "
                f"{prefix!r} is missing at {ref}"
            )
        is_leaf = idx == len(parts)
        if not is_leaf:
            if obj_type != "tree":
                kind = "symlink" if mode == "120000" else obj_type or "non-tree"
                raise Conflict(
                    f"declared input {rel!r} is unresolvable in the "
                    f"repository: parent {prefix!r} is a {kind}"
                )
            continue
        if obj_type != "blob" or mode not in ("100644", "100755"):
            kind = "symlink" if mode == "120000" else obj_type or "non-file"
            raise Conflict(
                f"declared input {rel!r} is a {kind}, not a regular repo "
                "file"
            )


def _repo_entry_rel_inputs(argv, repo_path, sha):
    """Discover relative interpreter-script entry inputs in an immutable
    commit. Returns ``(paths, refusal)``. Regular blobs are candidates,
    directories/missing paths are ignored, and symlinks/submodules or
    traversal-like path syntax are refused fail-closed."""
    indexes = set(_entry_script_operand_indexes(argv))
    if argv and "/" in argv[0] and not os.path.isabs(argv[0]):
        indexes.add(0)
    paths = set()
    for idx in sorted(indexes):
        if idx >= len(argv):
            continue
        token = argv[idx]
        if not isinstance(token, str) or not token or "\0" in token:
            continue
        if os.path.isabs(token) or token.startswith("-") or token.endswith("/"):
            continue
        norm = os.path.normpath(token)
        if token.startswith("./"):
            token = norm
        if token != norm:
            return sorted(paths), (
                f"non-canonical relative argv path {token!r}"
            )
        try:
            rel = _validate_repo_fixture_path(norm)
        except Conflict:
            return sorted(paths), (
                f"relative argv path {token!r} escapes the worktree"
            )
        try:
            mode, obj_type = _git_ls_tree_mode(repo_path, sha, rel)
        except Conflict as exc:
            return sorted(paths), str(exc)
        if mode is None or obj_type == "tree":
            continue
        if obj_type == "blob" and mode in ("100644", "100755"):
            paths.add(rel)
            continue
        return sorted(paths), (
            f"relative argv path {rel!r} is not a regular blob"
        )
    return sorted(paths), None


def _read_git_blob_at_ref(repo_path, ref, rel_path):
    """Read a regular blob at ``ref:rel_path`` in ``repo_path``. Refuses
    symlinks (120000), directories (040000), submodules (160000), and missing
    paths."""
    tree_out = subprocess.run(
        ["git", "ls-tree", "-z", ref, "--", rel_path],
        cwd=repo_path, capture_output=True)
    if tree_out.returncode != 0:
        raise Conflict(
            f"cannot inspect fixture {rel_path!r} at {ref} in {repo_path}"
        )
    entries = [e for e in tree_out.stdout.split(b"\0") if e]
    if len(entries) != 1:
        raise Conflict(
            f"fixture {rel_path!r} missing at {ref} in {repo_path}"
        )
    header, sep, path_b = entries[0].partition(b"\t")
    if not sep or path_b.decode("utf-8", "surrogateescape") != rel_path:
        raise Conflict(f"unexpected git ls-tree entry for {rel_path!r}")
    parts = header.decode("ascii").split()
    if len(parts) != 3:
        raise Conflict(f"malformed git ls-tree header for {rel_path!r}")
    mode, obj_type, oid = parts
    if obj_type != "blob" or mode not in ("100644", "100755"):
        raise Conflict(
            f"fixture {rel_path!r} at {ref} must be a regular blob, got "
            f"{obj_type} mode {mode}"
        )
    blob = subprocess.run(
        ["git", "cat-file", "blob", oid],
        cwd=repo_path, capture_output=True)
    if blob.returncode != 0:
        raise Conflict(f"cannot read fixture blob {rel_path!r} at {ref}")
    return blob.stdout


def _fixture_digest_at_ref(repo_path, fixture_paths, ref="HEAD"):
    if not fixture_paths:
        return ""
    if not repo_path or not os.path.isdir(repo_path):
        raise Conflict("fixture_paths require an existing repo_path")
    h = hashlib.sha256()
    for p in sorted(set(fixture_paths)):
        rel = _validate_repo_fixture_path(p)
        data = _read_git_blob_at_ref(repo_path, ref, rel)
        h.update(rel.encode("utf-8"))
        h.update(b"\0")
        h.update(hashlib.sha256(data).hexdigest().encode("ascii"))
        h.update(b"\0")
    return h.hexdigest()


def _fixture_digest(repo_path, fixture_paths):
    return _fixture_digest_at_ref(repo_path, fixture_paths, "HEAD")


def _fixture_digest_safe(repo_path, fixture_paths, ref="HEAD"):
    try:
        return _fixture_digest_at_ref(repo_path, fixture_paths, ref)
    except (ScopePilotError, subprocess.SubprocessError, OSError):
        return None


def _worktree_files_digest_safe(wt, rel_paths):
    if not rel_paths:
        return ""
    h = hashlib.sha256()
    for p in sorted(set(rel_paths)):
        try:
            rel = _validate_repo_fixture_path(p)
        except Conflict:
            return None
        status, digest = _hash_worktree_rel(wt, rel)
        if status != "ok":
            return None
        h.update(rel.encode("utf-8"))
        h.update(b"\0")
        h.update(digest.encode("ascii"))
        h.update(b"\0")
    return h.hexdigest()


def run_check(conn, *, canonical_repo, sha, check_spec, workdirs_dir,
              project_id=None, now=None, runner="verifier-local",
              sandbox=None, policy=None):
    """Materialize ``sha`` and run the approved check, recording a bound result.

    Binding contract consumed by ``result_binding_ok`` (the single gate seam):

    * project, check id/version, argv, definition digests and candidate SHA
      are persisted on the result, including the exact definition digest
      authorized at execution so a later timeout/execution-semantics change
      invalidates the result even when the legacy result env digest shape is
      unchanged;
    * the actual execution isolation mode and bwrap version are persisted;
    * declared ``fixture_paths`` and repo-relative ``input_paths`` plus
      interpreter script operands discovered in argv are snapshotted from the
      fresh worktree and remounted read-only at their original paths. Fixture
      snapshot bytes must match the immutable HEAD blob byte-for-byte, and
      input and relative check-entry snapshot bytes must match the immutable
      subject-commit blob byte-for-byte. Their ancestor directories are also
      read-only so a check cannot rename the directory away, replace the
      file, and consume
      unbound bytes;
    * absolute file operands in argv (trusted check-entry files, not declared
      data inputs) are snapshotted without following symlinks and mounted
      from those snapshots, whether under ``/tmp`` or another allowed
      non-system tree;
    * files a payload merely chooses to open at run time are not bound unless
      declared as fixture/input paths or present as check-entry file operands
      in argv. This deliberate boundary avoids pretending that arbitrary
      runtime reads are evidence inputs;
    * sandbox-off execution remains available as the M15 operator escape
      hatch only when no project policy chooses a mode, but it cannot enforce
      snapshot semantics. Any declared/check-entry input therefore fails
      closed with ``snapshot-unenforceable`` and no payload execution in off
      mode; even an inputless off-mode result can satisfy gates only when
      project policy explicitly opts out.

    Unsafe HOME/system/symlink/non-regular check-entry inputs and declared
    inputs outside/unresolvable in the repo worktree fail closed with NULL
    ``exit_status`` and a machine-readable ``error``. ``exit_status``
    is the payload's observed exit code, or NULL on every infrastructure,
    isolation, snapshot or timeout failure."""
    chk = get_check(conn, check_spec, project_id)
    effective_project_id = chk["project_id"]
    argv = json.loads(chk["argv"])
    if not isinstance(argv, list) or not argv or not all(
        isinstance(a, str) for a in argv
    ):
        raise ScopePilotError(f"check {check_spec} has an empty or invalid argv")
    fixture_paths = _row_json_list(chk, "fixture_paths")
    input_paths = _row_json_list(chk, "input_paths")
    if fixture_paths is None or input_paths is None:
        raise ScopePilotError(
            f"check {check_spec} has malformed fixture_paths/input_paths"
        )
    mode = resolve_isolation(
        conn, project_id=effective_project_id, policy=policy, sandbox=sandbox
    )
    bwrap_ver = _bwrap_version() if mode == "bwrap" else None
    os.makedirs(workdirs_dir, exist_ok=True)
    result_id = f"cr-{uuid.uuid4().hex[:8]}"
    canonical_real = os.path.realpath(canonical_repo)
    workdirs_real = os.path.realpath(workdirs_dir)
    exit_status, log, error = None, "", None
    recorded_fixture_digest = chk["fixture_digest"]
    input_digest = ""
    bound_paths = []
    with tempfile.TemporaryDirectory(dir=workdirs_dir) as td:
        wt = os.path.join(td, "wt")
        git("worktree", "add", "--detach", wt, sha, cwd=canonical_repo)
        try:
            wt_r = os.path.realpath(wt)
            td_r = os.path.realpath(td)
            home = os.path.join(td, "home")
            os.makedirs(home, exist_ok=True)
            home_r = os.path.realpath(home)
            status_path = os.path.join(td, "check-status")
            status_r = os.path.realpath(status_path)

            if error is None and fixture_paths:
                try:
                    for p in fixture_paths:
                        _validate_worktree_fixture_containment(wt_r, p)
                    head_fix = _fixture_digest_safe(canonical_repo, fixture_paths)
                    wt_fix = _worktree_files_digest_safe(wt, fixture_paths)
                except Conflict as exc:
                    error = "fixture-invalid"
                    log = f"[scopepilot] {exc}"
                    recorded_fixture_digest = "<invalid>"
                else:
                    if head_fix is None or wt_fix is None:
                        error = "fixture-invalid"
                        log = (
                            "[scopepilot] declared repository fixture missing or "
                            "non-regular"
                        )
                        recorded_fixture_digest = "<invalid>"
                    elif wt_fix != head_fix:
                        error = "fixture-mismatch"
                        log = (
                            "[scopepilot] candidate worktree fixture differs "
                            "from HEAD"
                        )
                        recorded_fixture_digest = f"wt:{wt_fix}:head:{head_fix}"
                    else:
                        recorded_fixture_digest = head_fix

            fixture_blob_digests = {}
            if error is None and fixture_paths:
                try:
                    for p in fixture_paths:
                        blob = _read_git_blob_at_ref(canonical_repo, "HEAD", p)
                        fixture_blob_digests[p] = hashlib.sha256(
                            blob
                        ).hexdigest()
                except Conflict as exc:
                    error = "fixture-invalid"
                    log = f"[scopepilot] {exc}"
                    recorded_fixture_digest = "<invalid>"

            subject_blob_digests = {}
            if error is None and input_paths:
                try:
                    for p in input_paths:
                        _validate_worktree_input_containment(wt_r, p)
                        # The immutable subject tree is authoritative: a
                        # checkout-mode or post-checkout filesystem swap must
                        # never make a symlink/non-blob input look regular.
                        _validate_repo_input_at_ref(canonical_repo, p, sha)
                        subject_blob_digests[p] = hashlib.sha256(
                            _read_git_blob_at_ref(canonical_repo, sha, p)
                        ).hexdigest()
                except Conflict as exc:
                    error = "input-refused"
                    log = f"[scopepilot] {exc}"

            rel_inputs = sorted(input_paths)

            rw_paths = sorted(
                {wt_r, home_r, status_r}, key=lambda p: p.count(os.sep)
            )
            entry_abs, entry_rel = [], []
            if error is None:
                entry_abs, entry_rel, entry_refusal = _discover_entry_inputs(
                    argv, wt_r,
                    runtime_paths=rw_paths,
                    forbidden_paths=(td_r, workdirs_real, canonical_real),
                )
                if entry_refusal is not None:
                    error = "input-refused"
                    log = f"[scopepilot] unsafe check entry input: {entry_refusal}"
                elif entry_rel:
                    immutable_rel, immutable_refusal = _repo_entry_rel_inputs(
                        argv, canonical_repo, sha
                    )
                    if immutable_refusal is not None or (
                        set(immutable_rel) != set(entry_rel)
                    ):
                        error = "input-refused"
                        log = (
                            "[scopepilot] relative check entry input does "
                            "not match the immutable subject commit"
                        )
                    else:
                        try:
                            for rel in entry_rel:
                                subject_blob_digests[rel] = hashlib.sha256(
                                    _read_git_blob_at_ref(
                                        canonical_repo, sha, rel
                                    )
                                ).hexdigest()
                        except Conflict as exc:
                            error = "input-refused"
                            log = f"[scopepilot] {exc}"

            abs_bound = sorted(entry_abs)
            rel_bound = sorted(set(rel_inputs) | set(entry_rel))
            rel_snapshot_paths = sorted(set(fixture_paths) | set(rel_bound))
            bound_paths = sorted(set(abs_bound) | set(rel_bound))

            if error is None and mode == "off" and (
                fixture_paths or abs_bound or rel_bound
            ):
                error = "snapshot-unenforceable"
                log = (
                    "[scopepilot] declared/check-entry inputs require "
                    "snapshot enforcement; refusing unsandboxed execution"
                )

            if error is None and mode == "bwrap":
                try:
                    real_home = _resolve_home()
                    for pref in (os.path.realpath(sys.prefix),
                                 os.path.realpath(sys.exec_prefix)):
                        _check_prefix_bind(pref, real_home)
                except _PrefixRefused as exc:
                    error = "sandbox-bind-refused"
                    log = f"[scopepilot] {exc}"

            snapshots = {}
            hashes = {}
            snapshot_digests = {}
            if error is None and (abs_bound or rel_snapshot_paths):
                snapdir = os.path.join(td, "inputs")
                os.makedirs(snapdir, exist_ok=True)
                operations = (
                    [("abs", p, p) for p in abs_bound]
                    + [
                        ("rel", rel, os.path.join(wt_r, *rel.split("/")))
                        for rel in rel_snapshot_paths
                    ]
                )
                for idx, (kind, source, dest_mount) in enumerate(operations):
                    dest = os.path.join(snapdir, f"in{idx}")
                    if kind == "abs":
                        digest = _snapshot_file_nofollow(source, dest)
                        status = "invalid" if digest is None else "ok"
                    else:
                        status, digest = _snapshot_worktree_rel(
                            wt_r, source, dest
                        )
                    if status != "ok":
                        if kind == "rel" and source in rel_bound:
                            error = "input-refused"
                            log = (
                                f"[scopepilot] relative input {source!r} "
                                "is missing, a symlink, or non-regular"
                            )
                        else:
                            error = "snapshot-failed"
                            log = (
                                f"[scopepilot] input {source!r} could not "
                                "be safely snapshotted"
                            )
                        break
                    if (
                        kind == "rel" and source in subject_blob_digests
                        and digest != subject_blob_digests[source]
                    ):
                        error = "input-refused"
                        log = (
                            f"[scopepilot] input {source!r} does not match "
                            "the immutable subject commit blob"
                        )
                        break
                    if (
                        kind == "rel" and source in fixture_blob_digests
                        and digest != fixture_blob_digests[source]
                    ):
                        error = "snapshot-failed"
                        log = (
                            f"[scopepilot] fixture {source!r} changed before "
                            "its execution snapshot"
                        )
                        break
                    snapshots[dest_mount] = dest
                    snapshot_digests[dest_mount] = digest
                    if (kind == "abs" and source in abs_bound) or (
                        kind == "rel" and source in rel_bound
                    ):
                        hashes[source] = digest

            if error is None and bound_paths:
                try:
                    input_digest = _compute_inputs_digest(bound_paths, hashes)
                except KeyError:
                    error = "snapshot-failed"
                    log = "[scopepilot] bound input digest incomplete"
                    input_digest = ""

            protected_dir_binds = {}
            if error is None and mode == "bwrap":
                protected_dir_binds = {
                    p: p for p in _protected_worktree_dirs(
                        wt_r, rel_snapshot_paths
                    )
                }
                try:
                    protected_dir_binds.update(
                        _protected_tmp_mount_dirs(
                            snapshots, os.path.join(td, "input-mount-tree"),
                            runtime_dirs=(wt_r, home_r),
                            runtime_files=(status_r, _PYTHON),
                        )
                    )
                except ScopePilotError as exc:
                    error = "snapshot-failed"
                    log = f"[scopepilot] {exc}"

            if error is None and fixture_paths:
                try:
                    for p in fixture_paths:
                        _validate_worktree_fixture_containment(wt_r, p)
                except Conflict as exc:
                    error = "fixture-invalid"
                    log = f"[scopepilot] {exc}"
            if error is None and input_paths:
                try:
                    for p in input_paths:
                        _validate_worktree_input_containment(wt_r, p)
                except Conflict as exc:
                    error = "input-refused"
                    log = f"[scopepilot] {exc}"

            if error is None:
                if mode == "bwrap":
                    env = {
                        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                        "HOME": home_r,
                        "LC_ALL": "C",
                    }
                    exit_status, log, error = _run_bwrap(
                        argv, wt, home, env, chk["timeout_s"], status_path,
                        snapshots=snapshots,
                        protected_dirs=protected_dir_binds,
                        snapshot_digests=snapshot_digests,
                    )
                    if exit_status is not None and (
                        not bwrap_ver or bwrap_ver == "unknown"
                    ):
                        exit_status = None
                        error = "sandbox-version-unknown"
                        log = (
                            log.rstrip()
                            + "\n[scopepilot] bwrap --version unavailable"
                        ).lstrip()
                else:
                    record_event(
                        conn, "verifier.unisolated", runner,
                        project_id=effective_project_id,
                        payload=json.dumps(
                            {"check_id": chk["check_id"], "sha": sha}
                        ), now=now,
                    )
                    env = {
                        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                        "HOME": td,
                        "LC_ALL": "C",
                    }
                    exit_status, log, error = _run_plain(
                        argv, wt, env, chk["timeout_s"]
                    )
        finally:
            git("worktree", "remove", "--force", wt, cwd=canonical_repo)

    env_digest = _result_env_digest(
        chk, argv, mode, bwrap_version=bwrap_ver, input_digest=input_digest
    )
    log_digest = hashlib.sha256(log.encode()).hexdigest()
    conn.execute(
        "INSERT INTO check_results (result_id, check_id, check_version, sha,"
        " env_digest, fixture_digest, exit_status, log_digest, ran_at,"
        " runner, project_id, sandbox_mode, bwrap_version, input_digest,"
        " bound_paths, canonical_repo, definition_env_digest, error)"
        " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (result_id, chk["check_id"], chk["version"], sha, env_digest,
         recorded_fixture_digest, exit_status, log_digest, str(now), runner,
         effective_project_id, mode, bwrap_ver, input_digest,
         json.dumps(bound_paths), canonical_real, chk["env_digest"], error))
    payload = {
        "check_id": chk["check_id"],
        "sha": sha,
        "exit_status": exit_status,
        "sandbox": mode,
    }
    if bwrap_ver is not None:
        payload["bwrap_version"] = bwrap_ver
    if error is not None:
        payload["error"] = error
        if mode == "bwrap" or error in (
            "input-refused", "snapshot-failed", "snapshot-unenforceable",
            "fixture-invalid", "fixture-mismatch",
        ):
            record_event(
                conn, "verifier.isolation_error", runner,
                project_id=effective_project_id,
                payload=json.dumps(payload), now=now,
            )
    record_event(conn, "check.ran", runner, project_id=effective_project_id,
                 payload=json.dumps(payload), now=now)
    return conn.execute(
        "SELECT * FROM check_results WHERE result_id=?", (result_id,)
    ).fetchone()

def result_binding_ok(conn, result_row, policy=None, *, project_id=None,
                      sha=None, sandbox=None, canonical_repo=None,
                      require_expected_exit=False) -> bool:
    """Single fail-closed binding seam for ``gates.py`` and ``milestone.py``.

    Gate integration contract: pass the database connection, a result row or
    ``cr-*`` id, the subject's ``project_id`` and SHA, and the project policy
    object when one was supplied to the gate. ``canonical_repo`` may override
    the recorded repo but is normally omitted. Set
    ``require_expected_exit=True`` when the gate needs the result to satisfy
    the check's configured ``expected_exit``. The function returns only a
    boolean and never treats prose, exceptions or malformed metadata as
    evidence.

    Execution-semantics binding contract for the gate worker: do not compare
    only the legacy result ``env_digest``. That digest intentionally keeps
    its M15 shape for compatibility; the exact definition digest authorized
    at execution (currently including argv, fixture/input declarations,
    timeout_s and expected_exit) is persisted separately as
    ``check_results.definition_env_digest`` and must match the recomputed
    current definition digest. Rows without that metadata are legacy and
    fail closed.

    A result is valid only when all of these bind exactly: project ownership;
    non-empty candidate/staging SHA; existing current check definition and
    definition env digest; clean non-NULL execution; recorded isolation mode;
    valid current bwrap version for bwrap results; result env digest; declared
    fixture bytes at both HEAD and the subject SHA; the exact definition
    digest authorized at execution (timeout/execution semantics included);
    and the exact set and bytes of declared/check-entry inputs. Declared
    repo-relative inputs are revalidated from the immutable subject commit;
    absolute check-entry host inputs are re-opened without following symlinks
    and rehashed.

    Isolation is compared with ``resolve_policy_isolation``: explicit project
    policy, defaulting to bwrap. ``SCOPEPILOT_VERIFIER_SANDBOX`` is never
    consulted here. The legacy ``sandbox=`` keyword is retained only as a
    consistency check for old callers; it cannot lower the required isolation
    or make an off-mode result valid absent explicit project policy.
    """
    if result_row is None:
        return False
    if isinstance(result_row, str):
        result_row = conn.execute(
            "SELECT * FROM check_results WHERE result_id=?", (result_row,)
        ).fetchone()
        if result_row is None:
            return False
    elif not (isinstance(result_row, Mapping) or hasattr(result_row, "keys")):
        return False

    check_id = _row_val(result_row, "check_id")
    check_version = _row_val(result_row, "check_version")
    if (
        not isinstance(check_id, str) or not check_id
        or isinstance(check_version, bool) or not isinstance(check_version, int)
    ):
        return False

    defn = conn.execute(
        "SELECT * FROM check_definitions WHERE check_id=? AND version=?",
        (check_id, check_version)).fetchone()
    if defn is None:
        return False

    defn_project = _row_val(defn, "project_id")
    res_project = _row_val(result_row, "project_id")
    if not isinstance(defn_project, str) or not defn_project:
        return False
    if not isinstance(res_project, str) or not res_project:
        return False
    if res_project != defn_project:
        return False
    if project_id is not None and defn_project != project_id:
        return False

    res_sha = _row_val(result_row, "sha")
    if not isinstance(res_sha, str) or not res_sha.strip():
        return False
    if sha is not None and res_sha != sha:
        return False

    if _row_val(result_row, "error") is not None:
        return False
    exit_status = _row_val(result_row, "exit_status")
    if exit_status is None:
        return False
    if require_expected_exit and exit_status != _row_val(defn, "expected_exit"):
        return False

    try:
        argv = json.loads(_row_val(defn, "argv", ""))
    except (TypeError, ValueError):
        return False
    if not isinstance(argv, list) or not argv or not all(
        isinstance(a, str) for a in argv
    ):
        return False

    fixture_paths = _row_json_list(defn, "fixture_paths")
    input_paths = _row_json_list(defn, "input_paths")
    bound_paths = _row_json_list(result_row, "bound_paths")
    if fixture_paths is None or input_paths is None or bound_paths is None:
        return False

    defn_fixture_digest = _row_val(defn, "fixture_digest", "")
    expected_defn_env = _definition_env_digest(
        argv, defn_fixture_digest, fixture_paths, input_paths,
        timeout_s=_row_val(defn, "timeout_s"),
        expected_exit=_row_val(defn, "expected_exit"),
    )
    if _row_val(defn, "env_digest") != expected_defn_env:
        return False
    if _row_val(result_row, "definition_env_digest") != expected_defn_env:
        return False

    try:
        expected_mode = resolve_policy_isolation(
            conn, project_id=defn_project, policy=policy
        )
    except ScopePilotError:
        return False

    if sandbox is not None and str(sandbox).strip():
        if not isinstance(sandbox, str):
            return False
        override_mode = str(sandbox).strip().lower()
        if override_mode not in SANDBOX_MODES or override_mode != expected_mode:
            return False

    actual_mode = _row_val(result_row, "sandbox_mode")
    if actual_mode not in SANDBOX_MODES or actual_mode != expected_mode:
        return False

    actual_bwrap = _row_val(result_row, "bwrap_version")
    current_bwrap = None
    if expected_mode == "bwrap":
        current_bwrap = _bwrap_version()
        if (
            not isinstance(actual_bwrap, str)
            or not actual_bwrap
            or actual_bwrap == "unknown"
            or not current_bwrap
            or current_bwrap == "unknown"
            or actual_bwrap != current_bwrap
        ):
            return False
    elif actual_bwrap not in (None, ""):
        return False

    repo = (
        canonical_repo
        or _row_val(result_row, "canonical_repo")
        or _row_val(defn, "fixture_repo")
    )
    if not repo or not os.path.isdir(repo) or not _commit_exists(repo, res_sha):
        return False
    # Entry inputs are recalculated from the current definition and subject
    # commit. In particular, an old result that executed an absolute host
    # script through the live root bind but recorded no digest has an empty
    # bound set here and fails closed.
    entry_abs, _ignored_rel, entry_refusal = _discover_entry_inputs(
        argv, None,
        forbidden_paths=(os.path.realpath(repo),),
    )
    entry_rel, rel_entry_refusal = _repo_entry_rel_inputs(argv, repo, res_sha)
    if entry_refusal is not None or rel_entry_refusal is not None:
        return False

    res_fixture_digest = _row_val(result_row, "fixture_digest")
    if fixture_paths:
        head_fix = _fixture_digest_safe(repo, fixture_paths, "HEAD")
        if head_fix is None:
            return False
        if defn_fixture_digest != head_fix or res_fixture_digest != head_fix:
            return False
        sha_fix = _fixture_digest_safe(repo, fixture_paths, res_sha)
        if sha_fix != head_fix:
            return False
    else:
        if defn_fixture_digest != "" or res_fixture_digest != "":
            return False

    try:
        for p in input_paths:
            _validate_declared_input(p)
    except Conflict:
        return False

    expected_bound = set(input_paths) | set(entry_abs) | set(entry_rel)
    if set(bound_paths) != expected_bound:
        return False

    res_input_digest = _row_val(result_row, "input_digest")
    if not isinstance(res_input_digest, str):
        return False
    if bound_paths:
        hashes = {}
        for p in bound_paths:
            if os.path.isabs(p):
                status, value = _inspect_absolute_entry_path(
                    p, 1, forbidden_paths=(os.path.realpath(repo),)
                )
                if status != "candidate" or value != p:
                    return False
                digest = _hash_file_nofollow(p)
                if digest is None:
                    return False
                hashes[p] = digest
            else:
                try:
                    rel = _validate_repo_fixture_path(p)
                    data = _read_git_blob_at_ref(repo, res_sha, rel)
                except Conflict:
                    return False
                hashes[p] = hashlib.sha256(data).hexdigest()
        try:
            current_input_digest = _compute_inputs_digest(bound_paths, hashes)
        except KeyError:
            return False
        if res_input_digest != current_input_digest:
            return False
    else:
        current_input_digest = ""
        if res_input_digest != "":
            return False

    expected_res_env = _result_env_digest(
        defn,
        argv,
        expected_mode,
        bwrap_version=current_bwrap if expected_mode == "bwrap" else None,
        input_digest=current_input_digest,
    )
    if _row_val(result_row, "env_digest") != expected_res_env:
        return False

    return True

def _sandbox_mode(sandbox):
    """Resolve the verifier sandbox mode. An explicit per-call value
    (check-level) beats SCOPEPILOT_VERIFIER_SANDBOX (operator, global or
    per invocation); unset means 'bwrap'."""
    return resolve_isolation(sandbox=sandbox)


def _result_env_digest(chk, argv, mode, *, bwrap_version=None,
                       input_digest=""):
    """env_digest bound into the RESULT row: the approved argv, fixture
    digest, sandbox mode, bwrap_version (when bwrap), and runtime input
    digest (when non-empty). This shape is deliberately retained for M15
    compatibility; execution-definition semantics such as timeout_s are
    bound separately in ``definition_env_digest``."""
    payload = {
        "argv": argv,
        "fixtures": chk["fixture_digest"],
        "sandbox": mode,
    }
    if mode == "bwrap" and bwrap_version is not None:
        payload["bwrap_version"] = bwrap_version
    if input_digest:
        payload["inputs"] = input_digest
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True).encode()).hexdigest()[:16]


def _covered(path, bound):
    return any(
        path == b
        or (b == os.sep and path.startswith(os.sep))
        or (b != os.sep and path.startswith(b + os.sep))
        for b in bound
    )


def _masked_ro_binds(argv, rw_paths):
    """Absolute argv paths under /tmp are invisible inside the sandbox
    (--tmpfs /tmp masks host /tmp), so trusted check scripts and
    fixtures stored there must be re-bound read-only at their real
    path. Only canonical regular non-symlink files outside rw_paths,
    host HOME, and system/interpreter trees are eligible."""
    tmp = os.path.realpath("/tmp")
    cands = set()
    for tok in argv:
        if not isinstance(tok, str) or not os.path.isabs(tok):
            continue
        if os.path.normpath(tok) != tok or os.path.islink(tok):
            continue
        if _check_no_symlink_components(tok) is not None:
            continue
        if os.path.realpath(tok) != tok:
            continue
        try:
            st = os.lstat(tok)
        except OSError:
            continue
        if not stat.S_ISREG(st.st_mode):
            continue
        if not tok.startswith(tmp + os.sep):
            continue
        if _is_home_or_system_path(tok, allow_python=(tok == _PYTHON)) is not None:
            continue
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


def _sandbox_cmd(bwrap, argv, wt, home, status_path, snapshots=None,
                 protected_dirs=(), snapshot_data=None):
    """bwrap argv for one verifier check: host / bound read-only, fresh
    /tmp, /dev and /proc, no network, a private pid namespace, and the
    worker-like runtime uid/gid 1500 inside a user namespace.
    --die-with-parent plus the namespace reaper makes a killed or
    timed-out bwrap take the whole check process tree down with it. The
    only writable binds are the check worktree, its private HOME and the
    coordinator-created startup status file outside the worktree, emitted
    after --tmpfs /tmp so binds located under /tmp still land (mount
    ordering).

    When ``snapshots`` is supplied by ``run_check`` it is authoritative:
    production execution re-copies snapshot bytes into private memfd
    storage (verifying the recorded digest) and copies them through
    ``--ro-bind-data`` so neither the live host inode, staging-file
    mutation, nor a hardlink alias can change the bytes consumed by the
    payload; the path fallback remains for direct legacy unit construction.
    For worktree-relative inputs, ``protected_dirs`` are remounted read-only
    after the writable worktree and before file snapshots. Absolute inputs
    below the fresh writable /tmp use private mirror directories for the
    same purpose. This prevents the payload from renaming an ancestor
    directory away and recreating a declared fixture/input path with
    unbound bytes. ``snapshots=None``
    preserves the legacy direct-call shape used by sandbox unit tests.
    Returns (cmd, worktree_realpath)."""
    real_home = _resolve_home()
    for pref in (os.path.realpath(sys.prefix),
                 os.path.realpath(sys.exec_prefix)):
        _check_prefix_bind(pref, real_home)
    wt_r = os.path.realpath(wt)
    home_r = os.path.realpath(home)
    status_r = os.path.realpath(status_path)
    rw = sorted({wt_r, home_r, status_r}, key=lambda p: p.count(os.sep))
    # shortcut: undeclared host paths read by approved check code remain a
    # residual outside the evidence binding because the host root is still
    # bound read-only; upgrade to an empty-rootfs verifier before live
    # release (P-5).
    cmd = [bwrap, "--unshare-user", "--uid", "1500",
           "--gid", "1500", "--ro-bind", "/", "/",
           "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp"]
    protected_items = {}
    if snapshots is not None:
        if isinstance(protected_dirs, Mapping):
            protected_items = dict(protected_dirs)
        else:
            protected_items = {p: p for p in protected_dirs}
    tmp_real = os.path.realpath("/tmp")
    tmp_protected = {
        p: src for p, src in protected_items.items()
        if p != tmp_real and _covered(p, [tmp_real]) and src != p
    }
    other_protected = {
        p: src for p, src in protected_items.items()
        if p not in tmp_protected
    }
    # /tmp ancestor mirrors must be installed before the writable runtime
    # mounts. Their private mirror contains placeholder destinations for any
    # runtime mount sharing the ancestor, so installing them first does not
    # hide the worktree/HOME/status mounts. This is what closes parent-rename
    # substitution even when tests place inputs and workdirs under one /tmp
    # ancestor.
    for path, source in sorted(
        tmp_protected.items(), key=lambda kv: (kv[0].count(os.sep), kv[0])
    ):
        cmd += ["--ro-bind", source, path]
    for d in rw:
        cmd += ["--bind", d, d]
    if snapshots is None:
        for path in _masked_ro_binds([_PYTHON, *argv], rw):
            cmd += ["--ro-bind", path, path]
    else:
        if os.path.isabs(_PYTHON) and _PYTHON not in snapshots:
            for path in _masked_ro_binds([_PYTHON], rw):
                cmd += ["--ro-bind", path, path]
        for path, source in sorted(
            other_protected.items(), key=lambda kv: (kv[0].count(os.sep), kv[0])
        ):
            if path == wt_r or any(_covered(r, [path]) for r in rw):
                continue
            cmd += ["--ro-bind", source, path]
        for dest, snap in sorted(
            snapshots.items(), key=lambda kv: (kv[0].count(os.sep), kv[0])
        ):
            # A file inside the writable worktree may and must be rebound;
            # only the writable mount roots themselves (or their parents)
            # are excluded as destinations.
            if dest in rw or any(_covered(r, [dest]) for r in rw):
                continue
            data = (snapshot_data or {}).get(dest)
            if data is not None:
                fd, mode = data
                cmd += [
                    "--perms", format(stat.S_IMODE(mode), "04o"),
                    "--ro-bind-data", str(fd), dest,
                ]
            else:
                cmd += ["--ro-bind", snap, dest]
    cmd += ["--unshare-net", "--unshare-pid",
            "--die-with-parent", "--new-session",
            "--", "/bin/sh", "-c", _CHECK_WRAPPER,
            wt_r, *argv]
    return cmd, wt_r


def _run_bwrap(argv, wt, home, env, timeout_s, status_path, snapshots=None,
               protected_dirs=(), snapshot_digests=None):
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
    snapshot_data = {}
    snapshot_fds = []
    if snapshots:
        try:
            for dest, snap in snapshots.items():
                src_fd = os.open(
                    snap, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                )
                try:
                    mode = os.fstat(src_fd).st_mode
                    memfd = os.memfd_create(
                        f"sp-input-{len(snapshot_fds)}", 0
                    )
                    fh = hashlib.sha256()
                    while True:
                        chunk = os.read(src_fd, 1 << 20)
                        if not chunk:
                            break
                        fh.update(chunk)
                        view = memoryview(chunk)
                        while view:
                            written = os.write(memfd, view)
                            view = view[written:]
                    expected = (snapshot_digests or {}).get(dest)
                    if expected is not None and fh.hexdigest() != expected:
                        os.close(memfd)
                        raise OSError(
                            f"snapshot for {dest!r} changed before execution"
                        )
                    os.lseek(memfd, 0, os.SEEK_SET)
                    snapshot_fds.append(memfd)
                    snapshot_data[dest] = (memfd, mode)
                finally:
                    try:
                        os.close(src_fd)
                    except OSError:
                        pass
        except (OSError, AttributeError) as exc:
            for fd in snapshot_fds:
                try:
                    os.close(fd)
                except OSError:
                    pass
            return None, (
                f"verifier snapshot input could not be copied privately: {exc}"
            ), "snapshot-failed"
    try:
        try:
            cmd, _wt_r = _sandbox_cmd(
                bwrap, argv, wt, home, status_r, snapshots=snapshots,
                protected_dirs=protected_dirs, snapshot_data=snapshot_data,
            )
        except _PrefixRefused as exc:
            return None, f"verifier sandbox bind refused: {exc}", \
                "sandbox-bind-refused"
        try:
            proc = subprocess.run(
                cmd, cwd="/", env=env, capture_output=True, text=True,
                timeout=timeout_s, pass_fds=tuple(snapshot_fds),
            )
        except subprocess.TimeoutExpired as exc:
            return None, _timeout_log(exc, timeout_s, sandboxed=True), "timeout"
        except OSError as exc:
            return None, f"verifier sandbox failed to start: {exc}", \
                "sandbox-exec-failed"
    finally:
        for fd in snapshot_fds:
            try:
                os.close(fd)
            except OSError:
                pass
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
