import os
import stat
import subprocess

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


def rev_parse_or_none(repo, ref):
    try:
        return git("rev-parse", "--verify", "-q", ref, cwd=repo)
    except subprocess.CalledProcessError:
        return None


def init_canonical(repos_dir: str, project_id: str) -> str:
    path = os.path.join(repos_dir, f"{project_id}.git")
    if not os.path.exists(path):
        git("init", "--bare", "-b", "staging", path)
    hooks = os.path.join(path, "hooks")
    hook = os.path.join(hooks, "update")
    with open(hook, "w") as f:
        f.write(UPDATE_HOOK)
    os.chmod(hook, stat.S_IRWXU)
    return path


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
