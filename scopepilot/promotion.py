import json
import os
import shutil
import subprocess
import tempfile
import uuid

from . import gitops
from .db import record_event, tx
from .errors import Conflict, NotFound

ZERO = "0" * 40


def integrate(conn, *, canon, workdirs_dir, project_id, task_id,
              task_revision, staging_ref="refs/heads/staging", now=None):
    """Serially merge an approved candidate into the milestone staging ref.
    A merge conflict or failed check holds this integration only — other
    work stays eligible (§7.2)."""
    task = conn.execute(
        "SELECT * FROM tasks WHERE task_id=? AND task_revision=?"
        " AND project_id=?", (task_id, task_revision, project_id)).fetchone()
    if task is None or task["status"] != "approved":
        raise Conflict(f"task {task_id}-r{task_revision} not approved")
    sub = conn.execute(
        "SELECT s.candidate_sha FROM submissions s JOIN attempts a"
        " ON s.attempt_id=a.attempt_id WHERE a.task_id=?"
        " AND a.task_revision=? ORDER BY s.created_at DESC LIMIT 1",
        (task_id, task_revision)).fetchone()
    if sub is None:
        raise Conflict("no submission to integrate")
    candidate = sub["candidate_sha"]
    expected = _head(canon, staging_ref)
    os.makedirs(workdirs_dir, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=workdirs_dir) as td:
        wt = os.path.join(td, "wt")
        if expected != ZERO:
            gitops.git("worktree", "add", "--detach", wt, expected, cwd=canon)
        else:
            gitops.git("worktree", "add", "--detach", wt, candidate, cwd=canon)
        try:
            if expected != ZERO:
                if gitops.is_ancestor(canon, expected, candidate):
                    merged = candidate               # fast-forward
                else:
                    proc = subprocess.run(
                        ["git", "merge", "--no-edit", candidate], cwd=wt,
                        capture_output=True, text=True)
                    if proc.returncode != 0:
                        record_event(conn, "integration.conflict",
                                     "coordinator", project_id=project_id,
                                     payload=json.dumps(
                                         {"task_id": task_id,
                                          "candidate": candidate}), now=now)
                        raise Conflict(
                            f"merge conflict integrating {task_id}")
                    merged = gitops.git("rev-parse", "HEAD", cwd=wt)
            else:
                merged = candidate
        finally:
            gitops.git("worktree", "remove", "--force", wt, cwd=canon)
    _update_ref(canon, [(staging_ref, merged, expected)])
    with tx(conn):
        conn.execute(
            "UPDATE tasks SET status='staged' WHERE task_id=?"
            " AND task_revision=?", (task_id, task_revision))
        record_event(conn, "integration.staged", "coordinator",
                     project_id=project_id,
                     payload=json.dumps({"task_id": task_id,
                                         "staging_sha": merged}), now=now)
    return merged


def publish(conn, *, canon, project_id, milestone_revision,
            accepted_ref="refs/heads/accepted", now=None):
    """CAS promotion of staging head → accepted, plus a unique marker ref in
    the same git transaction. The intent is persisted first so a crash can
    be reconciled (§7.2 step 5)."""
    staging_sha = _head(canon, "refs/heads/staging")
    if staging_sha == ZERO:
        raise Conflict("staging is empty")
    expected = _head(canon, accepted_ref)
    intent_id = f"pub-{uuid.uuid4().hex[:8]}"
    marker_ref = f"refs/scopepilot/promotions/{intent_id}"
    with tx(conn):
        conn.execute(
            "INSERT INTO promotions (intent_id, project_id,"
            " milestone_revision, target_ref, expected_old, new_sha,"
            " marker_ref, status, created_at) VALUES (?,?,?,?,?,?,?,"
            " 'pending', ?)",
            (intent_id, project_id, milestone_revision, accepted_ref,
             expected, staging_sha, marker_ref, str(now)))
    try:
        _update_ref(canon, [(accepted_ref, staging_sha, expected),
                            (marker_ref, staging_sha, ZERO)])
    except subprocess.CalledProcessError:
        with tx(conn):
            conn.execute(
                "UPDATE promotions SET status='failed', resolved_at=?"
                " WHERE intent_id=?", (str(now), intent_id))
        raise Conflict("stale compare-and-swap: accepted ref moved")
    with tx(conn):
        conn.execute(
            "UPDATE promotions SET status='applied', resolved_at=?"
            " WHERE intent_id=?", (str(now), intent_id))
        conn.execute(
            "UPDATE tasks SET status='delivered' WHERE project_id=?"
            " AND status='staged'", (project_id,))
        record_event(conn, "promotion.applied", "coordinator",
                     project_id=project_id,
                     payload=json.dumps({"intent_id": intent_id,
                                         "new_sha": staging_sha}), now=now)
    return intent_id


def reconcile_promotions(conn, *, canon, now=None):
    """Post-crash: pending intents are resolved by observing the canonical
    repo — marker + head prove application (§7.2)."""
    report = {"applied": [], "unapplied": [], "held": []}
    for p in conn.execute(
            "SELECT * FROM promotions WHERE status='pending'").fetchall():
        marker = gitops.rev_parse_or_none(canon, p["marker_ref"])
        head = _head(canon, p["target_ref"])
        if marker and head == p["new_sha"]:
            status = "applied"
        elif head == p["expected_old"] and not marker:
            status = "unapplied"
        else:
            status = "held"
        with tx(conn):
            conn.execute(
                "UPDATE promotions SET status=?, resolved_at=?"
                " WHERE intent_id=?", (status, str(now), p["intent_id"]))
            if status == "applied":
                conn.execute(
                    "UPDATE tasks SET status='delivered' WHERE project_id=?"
                    " AND status='staged'", (p["project_id"],))
            record_event(conn, "promotion.reconciled", "coordinator",
                         project_id=p["project_id"],
                         payload=json.dumps({"intent_id": p["intent_id"],
                                             "result": status}), now=now)
        report[status].append(p["intent_id"])
    return report


def backup(data_dir, dest_dir):
    from .db import backup_db, connect
    os.makedirs(dest_dir, exist_ok=True)
    backup_db(connect(data_dir), os.path.join(dest_dir, "scopepilot.db"))
    src = os.path.join(data_dir, "repos")
    if os.path.isdir(src):
        dst = os.path.join(dest_dir, "repos")
        if os.path.exists(dst):
            shutil.rmtree(dst)
        shutil.copytree(src, dst)


def restore(backup_dir, data_dir):
    os.makedirs(data_dir, exist_ok=True)
    shutil.copy(os.path.join(backup_dir, "scopepilot.db"),
                os.path.join(data_dir, "scopepilot.db"))
    src = os.path.join(backup_dir, "repos")
    if os.path.isdir(src):
        dst = os.path.join(data_dir, "repos")
        if os.path.exists(dst):
            shutil.rmtree(dst)
        shutil.copytree(src, dst)


def _head(repo, ref):
    try:
        return gitops.git("rev-parse", ref, cwd=repo)
    except subprocess.CalledProcessError:
        return ZERO


def _update_ref(repo, updates):
    """update-ref --stdin: 'update <ref> <new> <old>' per line, atomic."""
    stdin = "".join(f"update {ref} {new} {old}\n"
                    for ref, new, old in updates)
    gitops.git("update-ref", "--stdin", cwd=repo, _stdin=stdin)
