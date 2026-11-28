import hashlib
import json
import os
import subprocess
import tempfile
import uuid

from .db import record_event
from .errors import NotFound
from .gitops import git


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
              project_id=None, now=None, runner="verifier-local"):
    """Materialize the SHA into a temp worktree and run the pinned argv with
    a scrubbed environment. Result is bound to sha+check+env+fixture (§5).

    shortcut: process runs as the current uid with an empty env and a temp
    HOME; upgrade to setpriv/bwrap + no network before the live release."""
    chk = get_check(conn, check_spec, project_id)
    argv = json.loads(chk["argv"])
    os.makedirs(workdirs_dir, exist_ok=True)
    result_id = f"cr-{uuid.uuid4().hex[:8]}"
    with tempfile.TemporaryDirectory(dir=workdirs_dir) as td:
        wt = os.path.join(td, "wt")
        git("worktree", "add", "--detach", wt, sha, cwd=canonical_repo)
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
               "HOME": td, "LC_ALL": "C"}
        try:
            proc = subprocess.run(
                argv, cwd=wt, env=env, capture_output=True, text=True,
                timeout=chk["timeout_s"])
            exit_status, log = proc.returncode, proc.stdout + proc.stderr
        except subprocess.TimeoutExpired:
            exit_status, log = 124, "timeout"
        finally:
            git("worktree", "remove", "--force", wt, cwd=canonical_repo)
    log_digest = hashlib.sha256(log.encode()).hexdigest()
    conn.execute(
        "INSERT INTO check_results (result_id, check_id, check_version, sha,"
        " env_digest, fixture_digest, exit_status, log_digest, ran_at,"
        " runner) VALUES (?,?,?,?,?,?,?,?,?,?)",
        (result_id, chk["check_id"], chk["version"], sha, chk["env_digest"],
         chk["fixture_digest"], exit_status, log_digest, str(now), runner))
    record_event(conn, "check.ran", runner, project_id=project_id,
                 payload=json.dumps({"check_id": chk["check_id"], "sha": sha,
                                     "exit_status": exit_status}), now=now)
    return conn.execute(
        "SELECT * FROM check_results WHERE result_id=?", (result_id,)
    ).fetchone()


def _fixture_digest(repo_path, fixture_paths):
    if not fixture_paths:
        return ""
    h = hashlib.sha256()
    for p in sorted(fixture_paths):
        h.update(p.encode())
        h.update(git("show", f"HEAD:{p}", cwd=repo_path).encode())
    return h.hexdigest()[:16]
