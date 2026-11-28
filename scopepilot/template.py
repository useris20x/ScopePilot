import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path

from .errors import Conflict

DEFAULT_TEMPLATE = Path(__file__).parent / "templates" / "project"

_GIT_ENV = {
    "GIT_AUTHOR_NAME": "scopepilot",
    "GIT_AUTHOR_EMAIL": "scopepilot@local",
    "GIT_COMMITTER_NAME": "scopepilot",
    "GIT_COMMITTER_EMAIL": "scopepilot@local",
}


def digest_dir(path) -> str:
    """Content digest of the materialized tree — the recorded
    source-of-truth revision."""
    h = hashlib.sha256()
    for p in sorted(Path(path).rglob("*")):
        if p.is_file() and ".git" not in p.relative_to(path).parts:
            h.update(str(p.relative_to(path)).encode())
            h.update(p.read_bytes())
    return h.hexdigest()


def _git(dest, *args):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(_GIT_ENV)
    return subprocess.run(["git", "-C", str(dest), *args],
                          env=env, check=True, capture_output=True,
                          text=True).stdout.strip()


def materialize(dest, project_id, template_dir=None):
    """Every project starts from the template: copy the skeleton, stamp
    project.json, git-init the source of truth with a template commit.
    Returns (digest, base_sha)."""
    src = Path(template_dir) if template_dir else DEFAULT_TEMPLATE
    if not src.is_dir():
        raise Conflict(f"template not found: {src}")
    dest = Path(dest)
    if dest.exists():
        raise Conflict(f"source-of-truth dir exists: {dest}")
    try:
        shutil.copytree(src, dest)
        manifest = dest / "project.json"
        if manifest.exists():
            m = json.loads(manifest.read_text())
            m["project_id"] = project_id
            manifest.write_text(json.dumps(m, indent=2) + "\n")
        _git(dest, "init", "--template=", "--initial-branch=main", "-q")
        _git(dest, "add", "-A")
        _git(dest, "commit", "-q", "-m", "ScopePilot project template bootstrap")
        sha = _git(dest, "rev-parse", "HEAD")
    except BaseException:
        shutil.rmtree(dest, ignore_errors=True)
        raise
    return digest_dir(dest), sha
