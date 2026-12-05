import json
import os
from pathlib import Path

from scopepilot import accounts, gitops


def make_project(env, project_id="p1"):
    env.conn.execute(
        "INSERT OR IGNORE INTO projects"
        " (project_id, owner, goal_revision, created_at)"
        " VALUES (?, 'owner', 'G1', ?)",
        (project_id, str(env.clock.now())))


def make_account(env, account_id, *, pools=(), grants=(), capacity=1,
                 assurance="provider-verified"):
    accounts.enroll(env.conn, account_id=account_id, provider="claude",
                    harness="claude-code", alias=account_id,
                    owner="admin", capacity=capacity, now=env.clock.now())
    accounts.verify(env.conn, account_id, assurance=assurance,
                    verification_type="canary", now=env.clock.now())
    for project_id, role, backend in grants:
        accounts.grant(env.conn, account_id, project_id, role, backend)
    for p in pools:
        accounts.add_to_pool(env.conn, p, account_id)


def make_task(env, task_id, *, selector, project_id="p1", role="worker",
              backend="fake", base_sha=None, allowed_paths=(), checks=(),
              criteria=(), deps=()):
    make_project(env, project_id)
    if backend == "local":
        # Termination/mount tests exercise local-runner mechanics independent
        # of P-5 networking; P-5 has dedicated slirp integration tests.
        row = env.conn.execute(
            "SELECT policy FROM projects WHERE project_id=?",
            (project_id,)).fetchone()
        pol = json.loads(row["policy"]) if row and row["policy"] else {}
        pol.setdefault("worker_network_isolation", "shared")
        env.conn.execute(
            "UPDATE projects SET policy=? WHERE project_id=?",
            (json.dumps(pol), project_id))
    env.conn.execute(
        "INSERT INTO tasks (task_id, task_revision, project_id, goal_revision,"
        " milestone_revision, outcome_id, role, backend, base_sha,"
        " allowed_paths, mandatory_checks, dependencies, criterion_ids,"
        " account_selector, status, created_at)"
        " VALUES (?, 1, ?, 'G1', 'M1', 'O1', ?, ?, ?, ?, ?, ?, ?, ?,"
        " 'eligible', ?)",
        (task_id, project_id, role, backend, base_sha,
         json.dumps(list(allowed_paths)), json.dumps(list(checks)),
         json.dumps(list(deps)), json.dumps(list(criteria)),
         json.dumps(selector), str(env.clock.now())))


def exact(account_id):
    return {"mode": "exact", "id": account_id}


def pool(name):
    return {"mode": "pool", "name": name}


def task_row(env, task_id):
    return env.conn.execute(
        "SELECT * FROM tasks WHERE task_id=?", (task_id,)).fetchone()


def attempt_row(env, attempt_id):
    return env.conn.execute(
        "SELECT * FROM attempts WHERE attempt_id=?", (attempt_id,)).fetchone()


def free_account_slots(env, account_id):
    return env.conn.execute(
        "SELECT COUNT(*) FROM account_slots WHERE account_id=?"
        " AND attempt_id IS NULL", (account_id,)).fetchone()[0]


def make_repo(tmp_path, files=None):
    """Canonical bare repo + a seed commit. Returns (canonical, head_sha,
    seed_workdir)."""
    canon = str(tmp_path / "canon.git")
    gitops.init_canonical(str(tmp_path), "canon")   # creates canon.git
    canon = str(tmp_path / "canon.git")
    seed = str(tmp_path / "seed")
    gitops.git("clone", canon, seed)
    for name, content in (files or {"README.md": "x\n"}).items():
        p = os.path.join(seed, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write(content)
    gitops.git("add", "-A", cwd=seed)
    gitops.git("-c", "user.email=t@t", "-c", "user.name=t",
               "commit", "-m", "seed", cwd=seed)
    head = gitops.git("rev-parse", "HEAD", cwd=seed)
    # coordinator-side write: fetch objects + move the staging ref locally,
    # so the update hook (which only gates pushes) is not involved
    gitops.git("fetch", seed, "HEAD:refs/heads/staging", cwd=canon)
    return canon, head, seed


def push_candidate(seed, attempt_id, files, message="candidate", base=None):
    """Commit files in the seed workdir and push to the attempt namespace.
    Returns the candidate SHA (now reachable in canonical)."""
    if base:
        gitops.git("checkout", "-B", f"att-{attempt_id}", base, cwd=seed)
    for name, content in files.items():
        p = os.path.join(seed, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write(content)
    gitops.git("add", "-A", cwd=seed)
    gitops.git("-c", "user.email=t@t", "-c", "user.name=t",
               "commit", "-m", message, cwd=seed)
    sha = gitops.git("rev-parse", "HEAD", cwd=seed)
    gitops.git("push", "origin",
               f"HEAD:{gitops.attempt_ref(attempt_id)}", cwd=seed)
    return sha


def make_local_packet(
    tmp_path,
    *,
    attempt_id="att-1",
    account_id="local-test",
    launcher="sleep 30",
    model=None,
    task_id="t1",
    task_revision=1,
    base_sha=None,
    allowed_paths=(),
    catalog_updates=None,
):
    """Build an isolated sandboxed LocalRunner packet under tmp_path."""
    root = Path(tmp_path) / f"local-{attempt_id}"
    cwd = root / "worktree"
    inbox = root / "inbox.git"
    home = inbox / "home"
    for d in (cwd, inbox, home):
        d.mkdir(parents=True, exist_ok=True)
    catalog = {
        "agent_id": "test",
        "account_id": account_id,
        "env": {"HOME": str(home)},
        "sandbox_rw_paths": [],
        "models": {},
    }
    if catalog_updates:
        catalog.update(catalog_updates)
    packet = {
        "attempt_id": attempt_id,
        "account_id": account_id,
        "task_id": task_id,
        "task_revision": task_revision,
        "base_sha": base_sha,
        "allowed_paths": list(allowed_paths),
        "cwd": str(cwd),
        "inbox": str(inbox),
        "launcher": launcher,
        "catalog": catalog,
    }
    if model is not None:
        packet["model"] = model
    return packet


def isolated_local_packet(tmp_path, packet):
    """Complete a direct LocalRunner fixture with D-254 isolation fields."""
    root = Path(tmp_path)
    work = root / "m23-work"
    inbox = Path(packet.get("inbox") or (root / ("m23-inbox-" + str(packet["attempt_id"]))))
    work.mkdir(exist_ok=True)
    inbox.mkdir(parents=True, exist_ok=True)
    home = inbox / "home"
    home.mkdir(exist_ok=True)
    result = dict(packet)
    result.setdefault("cwd", str(work))
    result.setdefault("inbox", str(inbox))
    result.setdefault("account_id", "m23-fixture")
    result.setdefault("catalog", {"agent_id": "manual", "manual": True,
                                  "env": {"HOME": str(home)},
                                  "sandbox_rw_paths": [], "models": {}})
    result.setdefault("worker_network_isolation", "shared")
    return result
