import os
import re
import shutil
import stat
import subprocess
import tempfile

from .errors import Conflict, ScopePilotError

ATTEMPT_REF_PREFIX = "refs/scopepilot/attempts/"
CHECKPOINT_REF_PREFIX = "refs/scopepilot/checkpoints/"

# Worker pushes may only land in the attempt/checkpoint namespaces.
# Accepted/staging refs are coordinator-owned and unreachable by push.
UPDATE_HOOK = """#!/bin/sh
# refname $1, oldrev $2, newrev $3
case "$1" in
  refs/scopepilot/attempts/*|refs/scopepilot/checkpoints/*) exit 0 ;;
  *) echo "scopepilot: ref $1 is coordinator-owned" >&2; exit 1 ;;
esac
"""


def git(*args, cwd=None, _stdin=None):
    return subprocess.run(
        ["git", *args], cwd=cwd, input=_stdin, check=True,
        capture_output=True, text=True
    ).stdout.strip()


def git_no_hooks(*args, cwd=None, _stdin=None):
    """Git with repository hooks disabled. Required when a command may
    read worker-writable repository data on the host."""
    return git("-c", "core.hooksPath=/dev/null", *args,
               cwd=cwd, _stdin=_stdin)


def _is_attempt_inbox(repo):
    norm = os.path.normpath(repo)
    return (os.path.basename(os.path.dirname(norm)) == "inbox"
            and os.path.basename(norm).endswith(".git"))


_MISSING = object()
_INVALID = object()


def _open_nofollow(root, parts):
    """Open a path below root without following symlinks.

    The final component is opened O_NONBLOCK so a worker-planted FIFO or
    device cannot block the coordinator before fstat proves it is a
    regular file. Returns _MISSING for an absent path, _INVALID for any
    other open failure, or the file descriptor."""
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    directory = getattr(os, "O_DIRECTORY", 0)
    nonblock = getattr(os, "O_NONBLOCK", 0)
    dirfd = None
    try:
        dirfd = os.open(root, os.O_RDONLY | nofollow | directory)
        for part in parts[:-1]:
            nextfd = os.open(part, os.O_RDONLY | nofollow | directory,
                             dir_fd=dirfd)
            os.close(dirfd)
            dirfd = nextfd
        return os.open(parts[-1], os.O_RDONLY | nofollow | nonblock,
                       dir_fd=dirfd)
    except FileNotFoundError:
        return _MISSING
    except OSError:
        return _INVALID
    finally:
        if dirfd is not None:
            os.close(dirfd)


def _read_nofollow(root, parts, limit):
    """Read a bounded regular file below root.

    Returns (exists, text). A missing path is (False, None); a symlink,
    FIFO, device, directory, oversized file, unreadable file or malformed
    encoding is (True, None), allowing callers to fail closed instead of
    treating hostile entries as absent."""
    opened = _open_nofollow(root, parts)
    if opened is _MISSING:
        return False, None
    if opened is _INVALID:
        return True, None
    fd = opened
    data = b""
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return True, None
        while len(data) <= limit:
            chunk = os.read(fd, limit + 1 - len(data))
            if not chunk:
                break
            data += chunk
    except OSError:
        return True, None
    finally:
        os.close(fd)
    if len(data) > limit:
        return True, None
    try:
        return True, data.decode("ascii")
    except UnicodeDecodeError:
        return True, None


def _oid(text):
    value = (text or "").strip()
    if len(value) == 40 and all(c in "0123456789abcdefABCDEF"
                               for c in value):
        return value.lower()
    return None


def _inbox_rev_parse_or_none(repo, ref):
    parts = ref.split("/")
    if (not ref.startswith("refs/") or not parts
            or any(p in ("", ".", "..") for p in parts)):
        return None
    loose_exists, loose = _read_nofollow(repo, parts, 128)
    if loose_exists:
        # A present loose ref is authoritative even when malformed or
        # non-regular: falling back to packed-refs would convert hostile
        # loose state into accepted evidence instead of failing closed.
        return _oid(loose)
    packed_exists, packed = _read_nofollow(
        repo, ["packed-refs"], 1024 * 1024)
    if not packed_exists or packed is None:
        return None
    for line in packed.splitlines():
        if not line or line.startswith(("#", "^")):
            continue
        fields = line.split()
        if len(fields) >= 2 and fields[1] == ref:
            return _oid(fields[0])
    return None


def rev_parse_or_none(repo, ref):
    if _is_attempt_inbox(repo):
        return _inbox_rev_parse_or_none(repo, ref)
    try:
        return git("rev-parse", "--verify", "-q", ref, cwd=repo)
    except subprocess.CalledProcessError:
        return None


def _write_update_hook(path):
    hooks = os.path.join(path, "hooks")
    hook = os.path.join(hooks, "update")
    with open(hook, "w") as f:
        f.write(UPDATE_HOOK)
    os.chmod(hook, stat.S_IRWXU)


def init_canonical(repos_dir: str, project_id: str) -> str:
    path = os.path.join(repos_dir, f"{project_id}.git")
    if not os.path.exists(path):
        git("init", "--bare", "-b", "staging", path)
    _write_update_hook(path)
    return path


def adopt_canonical(repos_dir: str, project_id: str, source_path: str,
                    ref: str = "HEAD") -> tuple[str, str]:
    """Create a project's canonical repo by fetching a local source ref
    into refs/heads/staging. The final repo appears only after the fetch
    succeeds; every failure removes the temporary repo."""
    path = os.path.join(repos_dir, f"{project_id}.git")
    if os.path.exists(path):
        raise Conflict(f"canonical repo exists: {path}")
    os.makedirs(repos_dir, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix=f".{project_id}.adopt-", dir=repos_dir)
    try:
        git("init", "--bare", "-b", "staging", tmp)
        _write_update_hook(tmp)
        source = os.path.abspath(source_path)
        try:
            git("fetch", "--no-tags", source, f"{ref}:refs/heads/staging",
                cwd=tmp)
        except subprocess.CalledProcessError as e:
            detail = (e.stderr or "").strip() or str(e)
            raise ScopePilotError(
                f"cannot adopt {source_path} at {ref}: {detail}") from e
        sha = git("rev-parse", "--verify", "refs/heads/staging^{commit}",
                  cwd=tmp)
        try:
            os.rename(tmp, path)
        except OSError as e:
            raise ScopePilotError(
                f"cannot install canonical repo {path}: {e}") from e
    except Exception:
        shutil.rmtree(tmp, ignore_errors=True)
        raise
    return path, sha


def attempt_ref(attempt_id: str) -> str:
    return f"{ATTEMPT_REF_PREFIX}{attempt_id}/candidate"


_CONFIG_SECTION = re.compile(
    r"([A-Za-z][A-Za-z0-9-]*)(?:[ \t]+\"([A-Za-z0-9._/@:+-]+)\")?")
_CONFIG_KEY = re.compile(r"[a-z][a-z0-9-]*")
_WORKTREE_CONFIG_LIMIT = 64 * 1024


def _parse_simple_git_config(text):
    """Parse the unambiguous subset of git-config syntax ScopePilot writes.

    Existing attempt checkouts are worker-writable, so host Git must never
    interpret their config. This parser accepts only simple sections,
    simple keys and literal unquoted values; includes, continuations,
    escapes, repeated keys/sections and every other ambiguity make it
    return None, which callers treat as untrusted."""
    sections = {}
    current = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("["):
            if not line.endswith("]"):
                return None
            match = _CONFIG_SECTION.fullmatch(line[1:-1].strip())
            if match is None:
                return None
            current = (match.group(1).lower(), match.group(2))
            if current in sections:
                return None
            sections[current] = {}
            continue
        if current is None or "=" not in line:
            return None
        key, value = line.split("=", 1)
        key = key.strip().lower()
        value = value.strip()
        if (_CONFIG_KEY.fullmatch(key) is None or not value
                or any(ord(c) < 32 for c in value)
                or value.startswith(("\"", "'"))
                or "\\" in value or "#" in value or ";" in value):
            return None
        entries = sections[current]
        if key in entries:
            return None
        entries[key] = value
    return sections


def _untrusted_worktree(path, reason):
    return ScopePilotError(
        f"existing attempt worktree {path}: untrusted configuration "
        f"({reason}); refusing reuse")


def _validate_existing_attempt_workdir(path, origin_url):
    """Verify a reused checkout's origin binding without invoking Git.

    The checkout (including .git/config) is worker-writable after launch,
    so `git config`/`git remote` in it would cross the host trust
    boundary. Read the config as a bounded regular file and accept only an
    unambiguous remote.origin whose fetch URL and effective push URL are
    exactly the coordinator-created inbox. Any include or URL-rewrite
    section, parse ambiguity, mismatch or missing evidence refuses reuse;
    the directory is never modified or removed because a live worker may
    still own it."""
    try:
        st = os.lstat(path)
    except OSError as e:
        raise _untrusted_worktree(path, f"cannot lstat: {e}") from e
    if not stat.S_ISDIR(st.st_mode):
        raise _untrusted_worktree(path, "not a non-symlink directory")
    exists, text = _read_nofollow(
        path, [".git", "config"], _WORKTREE_CONFIG_LIMIT)
    if not exists:
        raise _untrusted_worktree(path, ".git/config is missing")
    if text is None:
        raise _untrusted_worktree(
            path, ".git/config is not a bounded regular file")
    sections = _parse_simple_git_config(text)
    if sections is None:
        raise _untrusted_worktree(path, "unsupported or ambiguous syntax")
    for (section, _subsection), entries in sections.items():
        if section in ("include", "includeif", "url"):
            raise _untrusted_worktree(
                path, f"{section} configuration can redirect origin")
        if any(key in ("insteadof", "pushinsteadof") for key in entries):
            raise _untrusted_worktree(
                path, "URL rewrite keys can redirect origin")
    remote = sections.get(("remote", "origin"))
    if remote is None:
        raise _untrusted_worktree(path, "remote.origin is missing")
    if remote.get("url") != origin_url:
        raise _untrusted_worktree(path, "remote.origin.url mismatch")
    if remote.get("pushurl", origin_url) != origin_url:
        raise _untrusted_worktree(path, "remote.origin.pushurl mismatch")


def attempt_workdir(canonical: str, workdirs_dir: str, attempt_id: str,
                    base_sha: str = None, origin_url: str = None) -> str:
    """Isolated per-attempt clone. Never shares a writable checkout with
    another attempt (§6.3 handoff rule as default)."""
    path = os.path.join(workdirs_dir, attempt_id)
    if os.path.lexists(path):
        if not origin_url:
            raise _untrusted_worktree(
                path, "no coordinator inbox URL available for validation")
        _validate_existing_attempt_workdir(path, origin_url)
        return path
    os.makedirs(workdirs_dir, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix=f".{attempt_id}.prepare-",
                           dir=workdirs_dir)
    try:
        git("clone", canonical, tmp)
        if base_sha:
            git("checkout", base_sha, cwd=tmp)
        if origin_url:
            git("remote", "set-url", "origin", origin_url, cwd=tmp)
            git("remote", "set-url", "--push", "origin", origin_url,
                cwd=tmp)
        if os.path.lexists(path):
            raise FileExistsError(path)
        os.rename(tmp, path)
    except Exception:
        shutil.rmtree(tmp, ignore_errors=True)
        raise
    return path


def has_commit(repo: str, sha: str) -> bool:
    try:
        git("cat-file", "-e", f"{sha}^{{commit}}", cwd=repo)
        return True
    except subprocess.CalledProcessError:
        return False


def is_ancestor(repo: str, ancestor: str, descendant: str) -> bool:
    try:
        git("merge-base", "--is-ancestor", ancestor, descendant, cwd=repo)
        return True
    except subprocess.CalledProcessError:
        return False


def changed_paths(repo: str, base_sha: str, candidate_sha: str) -> list[str]:
    out = git("diff", "--name-only", base_sha, candidate_sha, cwd=repo)
    return [p for p in out.splitlines() if p]
