import hashlib
import json
import shutil
from pathlib import Path

from .errors import Conflict

DEFAULT_TEMPLATE = Path(__file__).parent / "templates" / "project"


def digest_dir(path) -> str:
    """Content digest of the materialized tree — the recorded
    source-of-truth revision."""
    h = hashlib.sha256()
    for p in sorted(Path(path).rglob("*")):
        if p.is_file():
            h.update(str(p.relative_to(path)).encode())
            h.update(p.read_bytes())
    return h.hexdigest()


def materialize(dest, project_id, template_dir=None) -> str:
    """Every project starts from the template: copy the skeleton, stamp
    project.json, return the tree digest."""
    src = Path(template_dir) if template_dir else DEFAULT_TEMPLATE
    if not src.is_dir():
        raise Conflict(f"template not found: {src}")
    dest = Path(dest)
    if dest.exists():
        raise Conflict(f"source-of-truth dir exists: {dest}")
    shutil.copytree(src, dest)
    manifest = dest / "project.json"
    if manifest.exists():
        m = json.loads(manifest.read_text())
        m["project_id"] = project_id
        manifest.write_text(json.dumps(m, indent=2) + "\n")
    return digest_dir(dest)
