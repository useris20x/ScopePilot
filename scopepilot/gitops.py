import os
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


def rev_parse_or_none(repo, ref):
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


def attempt_workdir(canonical: str, workdirs_dir: str, attempt_id: str,
                    base_sha: str = None) -> str:
    """Isolated per-attempt clone. Never shares a writable checkout with
    another attempt (§6.3 handoff rule as default)."""
    path = os.path.join(workdirs_dir, attempt_id)
    if not os.path.exists(path):
        git("clone", canonical, path)
        if base_sha:
            git("checkout", base_sha, cwd=path)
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
