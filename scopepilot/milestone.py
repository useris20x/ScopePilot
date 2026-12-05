import json
import subprocess

from . import gates, gitops, promotion, verifier
from .db import record_event, tx
from .errors import Conflict


def accept(conn, *, canon, workdirs_dir, project_id, milestone_revision,
           journey_check=None, accepted_by="pm", now=None, policy=None):
    """Milestone gate (§7.2 step 4): full journey + mandatory checks on the
    exact staging SHA, a PASS milestone verdict bound to that SHA, and PM
    acceptance — then promotion (step 5)."""
    required = gates.required_milestone_criteria(
        conn, project_id=project_id, milestone_revision=milestone_revision)
    if not required:
        raise Conflict("milestone has no required criteria")
    canon = gates.require_project_canonical_repo(conn, project_id, canon)
    staging_sha = _head(canon, "refs/heads/staging")
    if staging_sha == promotion.ZERO:
        raise Conflict("staging is empty")
    if journey_check:
        r = verifier.run_check(
            conn, canonical_repo=canon, sha=staging_sha,
            check_spec=journey_check, workdirs_dir=workdirs_dir,
            project_id=project_id, now=now, policy=policy)
        chk = verifier.get_check(conn, journey_check, project_id)
        bound = verifier.result_binding_ok(
            conn, r, policy, project_id=project_id, sha=staging_sha,
            canonical_repo=canon, require_expected_exit=True)
        if r["exit_status"] != chk["expected_exit"] or not bound:
            record_event(conn, "milestone.journey_failed", "verifier",
                         project_id=project_id,
                         payload=json.dumps({"sha": staging_sha}), now=now)
            raise Conflict(f"integrated journey failed on {staging_sha[:8]}")
    v = conn.execute(
        "SELECT * FROM verdicts WHERE gate='milestone' AND project_id=?"
        " AND subject_revision=? ORDER BY created_at DESC LIMIT 1",
        (project_id, milestone_revision)).fetchone()
    if v is None or v["verdict"] != "PASS":
        raise Conflict("no PASS milestone verdict")
    if v["candidate_sha"] != staging_sha:
        raise Conflict("milestone verdict bound to a stale SHA")
    try:
        evidence = json.loads(v["criterion_evidence"] or "{}")
    except ValueError as exc:
        raise Conflict("milestone verdict evidence is malformed") from exc
    try:
        gates.require_pass_evidence(
            conn, project_id=project_id, subject_sha=staging_sha,
            criterion_evidence=evidence, required_criteria=required,
            policy=policy, canonical_repo=canon)
    except Conflict as exc:
        raise Conflict(
            f"milestone verdict evidence is no longer valid: {exc}"
        ) from exc
    with tx(conn):
        record_event(conn, "milestone.pm_accepted", accepted_by,
                     project_id=project_id,
                     payload=json.dumps({"milestone": milestone_revision,
                                         "sha": staging_sha}), now=now)
    intent = promotion.publish(conn, canon=canon, project_id=project_id,
                               milestone_revision=milestone_revision, now=now)
    from . import reports
    reports.accepted(conn, project_id, milestone_revision, now=now)
    return intent


def _head(repo, ref):
    try:
        return gitops.git("rev-parse", ref, cwd=repo)
    except subprocess.CalledProcessError:
        return promotion.ZERO
