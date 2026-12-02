import json
import os
import shutil
import stat
import subprocess
import tempfile

from . import gitops, template
from .errors import Conflict, ScopePilotError


def _write_update_hook(path):
    hooks = os.path.join(path, "hooks")
    hook = os.path.join(hooks, "update")
    with open(hook, "w") as f:
        f.write(gitops.UPDATE_HOOK)
    os.chmod(hook, stat.S_IRWXU)


def _same_file(a, b):
    return (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino)


def _remove_owned_tree(path, claim_stat):
    try:
        current = os.lstat(path)
    except OSError:
        return
    if _same_file(current, claim_stat):
        shutil.rmtree(path, ignore_errors=True)


def claim_canonical(repos_dir: str, project_id: str) -> tuple[str, os.stat_result]:
    """Reserve the canonical path before any repository content exists.

    os.mkdir is the ownership boundary: the invocation that creates the
    directory may populate or remove it, while every concurrent create fails
    without touching the winner's repository.
    """
    try:
        os.makedirs(repos_dir, exist_ok=True)
    except OSError as e:
        raise ScopePilotError(
            f"cannot prepare canonical repos dir {repos_dir}: {e}") from e
    path = os.path.join(repos_dir, f"{project_id}.git")
    try:
        os.mkdir(path)
    except FileExistsError as e:
        raise Conflict(f"canonical repo exists: {path}") from e
    except OSError as e:
        raise ScopePilotError(f"cannot claim canonical repo {path}: {e}") from e
    try:
        claim_stat = os.lstat(path)
    except OSError as e:
        shutil.rmtree(path, ignore_errors=True)
        raise ScopePilotError(
            f"cannot inspect claimed canonical repo {path}: {e}") from e
    return path, claim_stat


def claim_sot(path: str) -> os.stat_result:
    """Reserve the source-of-truth path before materializing it.

    The final directory itself is the exclusive claim, so a concurrent
    create cannot have its partial tree mistaken for ours or be removed
    by this invocation's failure cleanup.
    """
    parent = os.path.dirname(path) or "."
    try:
        os.makedirs(parent, exist_ok=True)
    except OSError as e:
        raise ScopePilotError(
            f"cannot prepare source-of-truth parent {parent}: {e}") from e
    try:
        os.mkdir(path)
    except FileExistsError as e:
        raise Conflict(f"source-of-truth dir exists: {path}") from e
    except OSError as e:
        raise ScopePilotError(
            f"cannot claim source-of-truth dir {path}: {e}") from e
    try:
        return os.lstat(path)
    except OSError as e:
        shutil.rmtree(path, ignore_errors=True)
        raise ScopePilotError(
            f"cannot inspect claimed source-of-truth dir {path}: {e}") from e


def _materialize_claimed_sot(path: str, project_id: str, template_dir):
    """Materialize beside the claimed empty dir, then move entries in.

    template.materialize() owns cleanup of its staging tree; the claimed
    final path remains the only cleanup unit for create_project().
    """
    parent = os.path.dirname(path) or "."
    container = tempfile.mkdtemp(prefix=".materialize-", dir=parent)
    try:
        staging = os.path.join(container, "tree")
        digest, base_sha = template.materialize(
            staging, project_id, template_dir)
        for name in os.listdir(staging):
            os.rename(os.path.join(staging, name), os.path.join(path, name))
        return digest, base_sha
    finally:
        shutil.rmtree(container, ignore_errors=True)


def _init_claimed_canonical(path: str) -> None:
    gitops.git("init", "--bare", "-b", "staging", path)
    _write_update_hook(path)


def _adopt_claimed_canonical(path: str, source_path: str, ref: str) -> str:
    _init_claimed_canonical(path)
    source = os.path.abspath(source_path)
    try:
        gitops.git("fetch", "--no-tags", source,
                   f"{ref}:refs/heads/staging", cwd=path)
    except subprocess.CalledProcessError as e:
        detail = (e.stderr or "").strip() or str(e)
        raise ScopePilotError(
            f"cannot adopt {source_path} at {ref}: {detail}") from e
    try:
        return gitops.git("rev-parse", "--verify",
                          "refs/heads/staging^{commit}", cwd=path)
    except subprocess.CalledProcessError as e:
        detail = (e.stderr or "").strip() or str(e)
        raise ScopePilotError(
            f"cannot adopt {source_path} at {ref}: not a commit: {detail}") from e


def create_project(conn, data_dir: str, *, project_id: str, owner: str,
                   goal_revision: str, outcome: str = "", journey: str = "",
                   template_dir=None, sot_dir=None, from_repo=None, ref=None,
                   now=None):
    if ref is not None and not from_repo:
        raise ScopePilotError("--ref requires --from-repo")
    if conn.execute(
            "SELECT 1 FROM projects WHERE project_id=?",
            (project_id,)).fetchone():
        raise ScopePilotError(f"project {project_id} already exists")

    sot = sot_dir or os.path.join(data_dir, "sot", project_id)
    canonical, canonical_stat = claim_canonical(
        os.path.join(data_dir, "repos"), project_id)
    sot_stat = None
    try:
        if from_repo:
            project_base_sha = _adopt_claimed_canonical(
                canonical, from_repo, ref if ref is not None else "HEAD")
        else:
            _init_claimed_canonical(canonical)
            project_base_sha = None
        sot_stat = claim_sot(sot)
        digest, sot_base_sha = _materialize_claimed_sot(
            sot, project_id, template_dir)
        conn.execute(
            "INSERT INTO projects (project_id, owner, goal_revision,"
            " outcome, journey, sot_path, template_digest, sot_base_sha,"
            " base_sha, policy, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (project_id, owner, goal_revision, outcome, journey, sot,
             digest, sot_base_sha, project_base_sha,
             json.dumps({"mode": "shadow"}, sort_keys=True), str(now)))
    except BaseException:
        if sot_stat is not None:
            _remove_owned_tree(sot, sot_stat)
        _remove_owned_tree(canonical, canonical_stat)
        raise
    return {"project_id": project_id, "sot": sot,
            "template_digest": digest, "sot_base_sha": sot_base_sha,
            "base_sha": project_base_sha}
