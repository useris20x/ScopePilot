import json
import os
import uuid

from . import gitops, verifier
from .db import record_event, tx
from .errors import Conflict, NotFound

EMPTY_TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
DEFAULT_MAX_ATTEMPTS = 4
RESULT_PREFIX = "cr-"


def verify_submission(conn, *, canonical_repo, workdirs_dir, attempt_id,
                      now=None, policy=None):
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
                project_id=task["project_id"], now=now, policy=policy)
            results.append(r["result_id"])
            chk = verifier.get_check(conn, spec, task["project_id"])
            if r["exit_status"] != chk["expected_exit"]:
                problems.append(f"check-failed:{spec}")
            elif not verifier.result_binding_ok(
                    conn, r, policy, project_id=task["project_id"], sha=sha,
                    canonical_repo=canonical_repo,
                    require_expected_exit=True):
                problems.append(f"check-env-mismatch:{spec}")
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


def resolve_project_canonical_repo(conn, project_id):
    """Resolve the project's coordinator-owned canonical repository.

    This is the same data-dir layout used by the CLI and autopilot: the
    per-project ``repos/<project>.git`` path, with the legacy single-project
    ``../canon.git`` fallback only when exactly one project is registered.
    The returned path is realpath-normalized so caller-controlled aliases
    cannot compare equal by spelling alone.
    """
    row = conn.execute("PRAGMA database_list").fetchone()
    db_path = row[2] if row else ""
    data_dir = os.path.dirname(db_path) if db_path else "."
    canonical = os.path.join(data_dir, "repos", f"{project_id}.git")
    if os.path.isdir(canonical):
        return os.path.realpath(canonical)
    legacy = os.path.normpath(os.path.join(data_dir, "..", "canon.git"))
    project_count = conn.execute(
        "SELECT COUNT(*) FROM projects").fetchone()[0]
    if project_count == 1 and os.path.isdir(legacy):
        return os.path.realpath(legacy)
    return None


def require_project_canonical_repo(conn, project_id, supplied=None):
    """Return the canonical repo, refusing missing or foreign repositories."""
    canonical = resolve_project_canonical_repo(conn, project_id)
    if canonical is None:
        raise Conflict("project canonical repository is missing")
    if supplied is not None:
        if (not isinstance(supplied, str)
                or os.path.realpath(supplied) != canonical):
            raise Conflict("repository is not the project canonical repository")
    return canonical


def required_milestone_criteria(conn, *, project_id, milestone_revision):
    """Union current task-gate criteria for a milestone, fail-closed on drift.

    There are no milestone/criteria tables; the authoritative source is the
    same versioned task contract column that task gates use. Only each
    task's latest revision contributes to the current milestone contract.
    """
    rows = conn.execute(
        "SELECT t.task_id, t.criterion_ids FROM tasks t"
        " WHERE t.project_id=? AND t.milestone_revision=?"
        " AND t.role!='critic'"
        " AND t.task_revision=("
        " SELECT max(n.task_revision) FROM tasks n"
        " WHERE n.task_id=t.task_id AND n.project_id=t.project_id"
        " AND n.status!='proposed')"
        " ORDER BY t.task_id",
        (project_id, milestone_revision)).fetchall()
    required, seen = [], set()
    for row in rows:
        try:
            cids = json.loads(row["criterion_ids"] or "[]")
        except (TypeError, ValueError) as exc:
            raise Conflict(
                f"milestone criteria source is malformed for {row['task_id']}"
            ) from exc
        if (not isinstance(cids, list) or any(
                not isinstance(c, str) or not c for c in cids)):
            raise Conflict(
                f"milestone criteria source is malformed for {row['task_id']}")
        for cid in cids:
            if cid not in seen:
                seen.add(cid)
                required.append(cid)
    return tuple(required)


def require_pass_evidence(conn, *, project_id, subject_sha,
                          criterion_evidence, required_criteria=(),
                          policy=None, canonical_repo=None):
    """Fail closed unless every PASS criterion cites a bound ``cr-*``.

    Non-``cr-*`` references may accompany a valid check result, but they are
    never evidence by themselves. Every claimed ``cr-*`` reference must exist,
    belong to the project, bind to the authoritative subject SHA under the
    current definition and isolation policy, and have the definition's
    expected non-NULL exit status. When a canonical repository is supplied,
    the result's recorded repository must be the same realpath. Returns the
    distinct validated result rows for caller auditing.
    """
    if not isinstance(criterion_evidence, dict) or not criterion_evidence:
        raise Conflict("PASS lacks evidence")
    if not isinstance(subject_sha, str) or not subject_sha.strip():
        raise Conflict("PASS requires an authoritative subject SHA")

    missing = [c for c in (required_criteria or ())
               if not criterion_evidence.get(c)]
    if missing:
        raise Conflict(f"PASS lacks evidence for criteria {missing}")

    malformed, unknown, unbound, no_valid = [], [], [], []
    rows = {}
    for criterion, refs in criterion_evidence.items():
        if not isinstance(criterion, str) or not criterion:
            malformed.append(repr(criterion))
            continue
        if isinstance(refs, str) or not isinstance(refs, (list, tuple)):
            malformed.append(criterion)
            continue
        if not refs:
            no_valid.append(criterion)
            continue
        valid = False
        for ref in refs:
            if not isinstance(ref, str) or not ref:
                malformed.append(criterion)
                continue
            if not ref.startswith(RESULT_PREFIX):
                continue
            row = conn.execute(
                "SELECT * FROM check_results WHERE result_id=?", (ref,)
            ).fetchone()
            if row is None:
                unknown.append(ref)
                continue
            if canonical_repo is not None:
                row_repo = row["canonical_repo"]
                if (not isinstance(row_repo, str) or not row_repo
                        or os.path.realpath(row_repo)
                        != os.path.realpath(canonical_repo)):
                    unbound.append(ref)
                    continue
            if not verifier.result_binding_ok(
                    conn, row, policy, project_id=project_id,
                    sha=subject_sha, canonical_repo=canonical_repo,
                    require_expected_exit=True):
                unbound.append(ref)
                continue
            valid = True
            rows[ref] = row
        if not valid:
            no_valid.append(criterion)

    if malformed:
        raise Conflict(
            "PASS criterion evidence is malformed for criteria "
            f"{sorted(set(malformed))}")
    if unknown:
        raise Conflict(
            "PASS evidence is not a recorded check result: "
            f"{sorted(set(unknown))}")
    if unbound:
        raise Conflict(
            "PASS evidence is not bound to the authoritative subject SHA: "
            f"{sorted(set(unbound))}")
    if no_valid:
        raise Conflict(
            "PASS evidence for criteria "
            f"{sorted(set(no_valid))} lacks a valid check result")
    return list(rows.values())


def _authoritative_staging_sha(canonical_repo):
    """Read the milestone staging head from the canonical repository.

    The verdict's candidate_sha is only a claim to compare against this
    coordinator-owned ref, never the source of truth."""
    staged = gitops.rev_parse_or_none(canonical_repo, "refs/heads/staging")
    if staged is None:
        raise Conflict("milestone staging is empty")
    return staged


def record_verdict(conn, *, review_job_id, gate, project_id, subject_revision,
                   criteria_revision, verdict, criterion_evidence=None,
                   findings=None, base_sha=None, candidate_sha=None,
                   evidence_manifest_digest=None, adjudicates=None,
                   attempt_id=None, now=None, policy=None,
                   canonical_repo=None):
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
        if rev != latest:
            raise Conflict(
                f"verdict subject {subject_revision} is superseded")
        if int(criteria_revision) != rev:
            raise Conflict(
                "verdict criteria revision does not match its subject revision")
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
        if verdict == "INCONCLUSIVE" and task["reviews_used"] >= 1:
            raise Conflict("review retry allowance exhausted")
        authoritative_sha = sub["candidate_sha"]
    else:
        authoritative_sha = candidate_sha
    if gate == "milestone":
        canonical_repo = require_project_canonical_repo(
            conn, project_id, canonical_repo)
    if verdict == "PASS" and gate in ("task", "milestone"):
        required = ()
        if task is not None:
            required = tuple(json.loads(task["criterion_ids"]))
        if gate == "milestone":
            required = required_milestone_criteria(
                conn, project_id=project_id,
                milestone_revision=subject_revision)
            if not required:
                raise Conflict("milestone has no required criteria")
        require_pass_evidence(
            conn, project_id=project_id, subject_sha=authoritative_sha,
            criterion_evidence=criterion_evidence,
            required_criteria=required, policy=policy,
            canonical_repo=canonical_repo)
        if gate == "milestone":
            staged_sha = _authoritative_staging_sha(canonical_repo)
            if candidate_sha != staged_sha:
                raise Conflict(
                    "verdict SHA does not match milestone staging")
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
