import json
import uuid

from . import gitops, verifier
from .db import record_event, tx
from .errors import Conflict, NotFound

EMPTY_TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
DEFAULT_MAX_ATTEMPTS = 4


def verify_submission(conn, *, canonical_repo, workdirs_dir, attempt_id,
                      now=None):
    """After submit_candidate: validate ancestry + scope vs the recorded
    base, then run mandatory checks. Objective gates run before the Critic
    verdict is consumed (§3.1/§5)."""
    att = conn.execute(
        "SELECT * FROM attempts WHERE attempt_id=? AND state='submitted'",
        (attempt_id,)).fetchone()
    if att is None:
        raise NotFound(f"submitted attempt {attempt_id}")
    task = conn.execute(
        "SELECT * FROM tasks WHERE task_id=? AND task_revision=?",
        (att["task_id"], att["task_revision"])).fetchone()
    sub = conn.execute(
        "SELECT * FROM submissions WHERE attempt_id=?"
        " ORDER BY created_at DESC LIMIT 1", (attempt_id,)).fetchone()
    sha = sub["candidate_sha"]
    problems = []
    if not gitops.has_commit(canonical_repo, sha):
        problems.append("candidate-not-in-canonical")
    elif att["base_sha"] and not gitops.is_ancestor(
            canonical_repo, att["base_sha"], sha):
        problems.append("ancestry-violation")
    if not problems:
        allowed = set(json.loads(task["allowed_paths"]))
        base = att["base_sha"] or EMPTY_TREE
        for p in gitops.changed_paths(canonical_repo, base, sha):
            if p not in allowed:
                problems.append(f"out-of-scope:{p}")
    results = []
    if not problems:
        for spec in json.loads(task["mandatory_checks"]):
            r = verifier.run_check(
                conn, canonical_repo=canonical_repo, sha=sha,
                check_spec=spec, workdirs_dir=workdirs_dir,
                project_id=task["project_id"], now=now)
            results.append(r["result_id"])
            chk = verifier.get_check(conn, spec, task["project_id"])
            if r["exit_status"] != chk["expected_exit"]:
                problems.append(f"check-failed:{spec}")
    with tx(conn):
        if problems:
            _recycle_task(conn, task, now)
            conn.execute(
                "UPDATE attempts SET state='failed', updated_at=?"
                " WHERE attempt_id=?", (str(now), attempt_id))
        else:
            conn.execute(
                "UPDATE tasks SET status='verified' WHERE task_id=?"
                " AND task_revision=?",
                (task["task_id"], task["task_revision"]))
        record_event(conn, "submission.verified" if not problems
                     else "submission.rejected", "verifier",
                     project_id=task["project_id"], attempt_id=attempt_id,
                     payload=json.dumps({"sha": sha, "problems": problems,
                                         "results": results}), now=now)
    return {"problems": problems, "check_results": results}


def record_verdict(conn, *, review_job_id, gate, project_id, subject_revision,
                   criteria_revision, verdict, criterion_evidence=None,
                   findings=None, base_sha=None, candidate_sha=None,
                   evidence_manifest_digest=None, adjudicates=None,
                   attempt_id=None, now=None):
    """Consume a Critic verdict. Stale SHAs, wrong subjects, superseded
    criteria revisions and missing criterion coverage are rejected (§5)."""
    if gate == "task":
        task_id, rev = _parse_subject(subject_revision)
        task = conn.execute(
            "SELECT * FROM tasks WHERE task_id=? AND task_revision=?"
            " AND project_id=?", (task_id, rev, project_id)).fetchone()
        if task is None:
            raise Conflict(f"verdict subject {subject_revision} not found")
        latest = conn.execute(
            "SELECT max(task_revision) AS r FROM tasks WHERE task_id=?"
            " AND project_id=?", (task_id, project_id)).fetchone()["r"]
        if int(criteria_revision) != latest:
            raise Conflict(
                f"verdict on prior criteria revision {criteria_revision}")
    else:
        # other gates name their own subject (milestone rev, plan digest);
        # the criteria revision is that same subject's revision
        task, task_id, rev = None, subject_revision, 0
        if str(criteria_revision) != subject_revision:
            raise Conflict(
                f"verdict on prior criteria revision {criteria_revision}")
    if adjudicates is not None:
        prior = conn.execute(
            "SELECT 1 FROM verdicts WHERE verdict_id=?", (adjudicates,)
        ).fetchone()
        if prior is None:
            raise Conflict(f"adjudicated verdict {adjudicates} unknown")
        dupe = conn.execute(
            "SELECT 1 FROM verdicts WHERE adjudicates=?", (adjudicates,)
        ).fetchone()
        if dupe is not None:
            raise Conflict(f"{adjudicates} already adjudicated once")
    if gate == "task":
        if adjudicates is None and task["status"] not in (
                "verified", "approved"):
            raise Conflict(f"task {task_id} not awaiting verdict "
                           f"({task['status']})")
        sub = conn.execute(
            "SELECT s.candidate_sha FROM submissions s JOIN attempts a"
            " ON s.attempt_id=a.attempt_id WHERE a.task_id=?"
            " AND a.task_revision=? ORDER BY s.created_at DESC LIMIT 1",
            (task_id, rev)).fetchone()
        if sub is None or sub["candidate_sha"] != candidate_sha:
            raise Conflict("verdict SHA does not match pending submission")
        if task["status"] == "approved":
            raise Conflict("gate already satisfied; late verdict rejected")
        if verdict == "PASS":
            missing = [c for c in json.loads(task["criterion_ids"])
                       if not (criterion_evidence or {}).get(c)]
            if missing:
                raise Conflict(
                    f"PASS lacks evidence for criteria {missing}")
        if verdict == "INCONCLUSIVE" and task["reviews_used"] >= 1:
            raise Conflict("review retry allowance exhausted")
    vid = f"v-{uuid.uuid4().hex[:8]}"
    with tx(conn):
        conn.execute(
            "INSERT INTO verdicts (verdict_id, review_job_id, gate,"
            " project_id, subject_revision, criteria_revision, base_sha,"
            " candidate_sha, evidence_manifest_digest, verdict,"
            " criterion_evidence, findings, adjudicates, created_at)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (vid, review_job_id, gate, project_id, subject_revision,
             str(criteria_revision), base_sha, candidate_sha,
             evidence_manifest_digest, verdict,
             json.dumps(criterion_evidence or {}),
             json.dumps(findings or []), adjudicates, str(now)))
        if gate == "task":
            if verdict == "PASS":
                conn.execute(
                    "UPDATE tasks SET status='approved' WHERE task_id=?"
                    " AND task_revision=?", (task_id, rev))
            elif verdict == "CHANGES_REQUIRED":
                if task["repair_count"] + 1 >= _repair_cap(
                        conn, task["project_id"]):
                    _park_repair_exhausted(conn, task, now,
                                           attempt_id=attempt_id)
                else:
                    _recycle_task(conn, task, now)
            else:
                conn.execute(
                    "UPDATE tasks SET reviews_used=reviews_used+1"
                    " WHERE task_id=? AND task_revision=?", (task_id, rev))
        record_event(conn, f"verdict.{verdict.lower()}", "critic",
                     project_id=project_id,
                     payload=json.dumps({"subject": subject_revision,
                                         "verdict": verdict}), now=now)
        if attempt_id is not None:
            # the consuming attempt's replay marker lives in this same
            # transaction: a crash can never leave a verdict committed
            # without its marker (or a marker without its verdict)
            record_event(conn, "verdict.consumed", "coordinator",
                         project_id=project_id, attempt_id=attempt_id,
                         payload=json.dumps({"verdict_id": vid}), now=now)
    return vid


def _repair_cap(conn, project_id):
    """Project policy ``max_attempts`` bounds CHANGES_REQUIRED repair
    re-queues (M27D AC-5); absent or malformed values use the default."""
    row = conn.execute(
        "SELECT policy FROM projects WHERE project_id=?",
        (project_id,)).fetchone()
    policy = json.loads(row["policy"] or "{}") if row else {}
    cap = policy.get("max_attempts") if isinstance(policy, dict) else None
    if isinstance(cap, bool) or not isinstance(cap, int) or cap < 1:
        return DEFAULT_MAX_ATTEMPTS
    return cap


def _park_repair_exhausted(conn, task, now, *, attempt_id=None):
    """Repair budget spent: park the revision as 'waiting' — the owner
    report lists it blocked — instead of queueing another repair."""
    repair_count = task["repair_count"] + 1
    conn.execute(
        "UPDATE tasks SET status='waiting', repair_count=?"
        " WHERE task_id=? AND task_revision=?",
        (repair_count, task["task_id"], task["task_revision"]))
    record_event(conn, "task.repair_exhausted", "coordinator",
                 project_id=task["project_id"], attempt_id=attempt_id,
                 payload=json.dumps({"task_id": task["task_id"],
                                     "repair_count": repair_count}),
                 now=now)


def _recycle_task(conn, task, now):
    """Back to eligible for a repair attempt under a fresh fence."""
    cur = conn.execute("INSERT INTO fences (created_at) VALUES (?)",
                       (str(now),))
    conn.execute(
        "UPDATE tasks SET status='eligible', repair_count=repair_count+1,"
        " active_fence=? WHERE task_id=? AND task_revision=?",
        (cur.lastrowid, task["task_id"], task["task_revision"]))


def _parse_subject(subject_revision):
    task_id, _, rev = subject_revision.rpartition("-r")
    if not task_id or not rev.isdigit():
        raise Conflict(f"bad subject revision {subject_revision!r}")
    return task_id, int(rev)
