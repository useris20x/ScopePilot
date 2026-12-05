import pytest

from scopepilot import contracts, gates, scheduler, verifier
from scopepilot.errors import Conflict
from helpers import (attempt_row, exact, make_account, make_project,
                     make_repo, make_task, push_candidate, task_row)
from test_m3_tick import evidence_for

pytestmark = pytest.mark.unit

GRANT = ("p1", "worker", "fake")
APP = {"notes.py": "import uuid\n\ndef save(t): return str(uuid.uuid4())\n"}


@pytest.fixture
def shipped(env):
    """A verified submission ready for the task-gate verdict."""
    canon, base, seed = make_repo(env.tmp_path / "r1")
    make_account(env, "acc-a", grants=[GRANT])
    make_task(env, "t-save", selector=exact("acc-a"), base_sha=base,
              allowed_paths=["notes.py"], criteria=["AC-distinct-ids"])
    out = scheduler.dispatch_pass(env.conn, "p1", {"fake": env.runner},
                                  now=env.clock.now())
    att = out["launched"][0]
    sha = push_candidate(seed, att, APP, "impl")
    scheduler.submit_candidate(env.conn, attempt_id=att, candidate_sha=sha,
                               idempotency_key="s1", now=env.clock.now())
    return {"canon": canon, "seed": seed, "base": base, "att": att, "sha": sha}


def test_u2_stale_sha_verdict_rejected(env, shipped):
    gates.verify_submission(env.conn, canonical_repo=shipped["canon"],
                            workdirs_dir=str(env.tmp_path / "wd"),
                            attempt_id=shipped["att"], now=env.clock.now())
    with pytest.raises(Conflict, match="does not match pending"):
        gates.record_verdict(
            env.conn, review_job_id="R1", gate="task", project_id="p1",
            subject_revision="t-save-r1", criteria_revision="1",
            verdict="PASS", candidate_sha="e" * 40,
            criterion_evidence={"AC-distinct-ids": ["cr-x"]},
            now=env.clock.now())


def test_u2_wrong_subject_rejected(env, shipped):
    gates.verify_submission(env.conn, canonical_repo=shipped["canon"],
                            workdirs_dir=str(env.tmp_path / "wd"),
                            attempt_id=shipped["att"], now=env.clock.now())
    with pytest.raises(Conflict, match="subject"):
        gates.record_verdict(
            env.conn, review_job_id="R2", gate="task", project_id="p1",
            subject_revision="t-other-r1", criteria_revision="1",
            verdict="PASS", candidate_sha=shipped["sha"],
            now=env.clock.now())


def test_u2_pass_without_criterion_coverage_rejected(env, shipped):
    gates.verify_submission(env.conn, canonical_repo=shipped["canon"],
                            workdirs_dir=str(env.tmp_path / "wd"),
                            attempt_id=shipped["att"], now=env.clock.now())
    with pytest.raises(Conflict, match="lacks evidence"):
        gates.record_verdict(
            env.conn, review_job_id="R3", gate="task", project_id="p1",
            subject_revision="t-save-r1", criteria_revision="1",
            verdict="PASS", candidate_sha=shipped["sha"],
            criterion_evidence={}, now=env.clock.now())


def test_u2_prior_criteria_revision_rejected(env, shipped):
    gates.verify_submission(env.conn, canonical_repo=shipped["canon"],
                            workdirs_dir=str(env.tmp_path / "wd"),
                            attempt_id=shipped["att"], now=env.clock.now())
    contracts.revise_task(env.conn, "t-save", project_id="p1",
                          now=env.clock.now())
    with pytest.raises(Conflict, match="superseded|does not match"):
        gates.record_verdict(
            env.conn, review_job_id="R4", gate="task", project_id="p1",
            subject_revision="t-save-r1", criteria_revision="1",
            verdict="PASS", candidate_sha=shipped["sha"],
            criterion_evidence={"AC-distinct-ids": ["cr-x"]},
            now=env.clock.now())


def test_u2_happy_path_pass_approves(env, shipped):
    gates.verify_submission(env.conn, canonical_repo=shipped["canon"],
                            workdirs_dir=str(env.tmp_path / "wd"),
                            attempt_id=shipped["att"], now=env.clock.now())
    vid = gates.record_verdict(
        env.conn, review_job_id="R5", gate="task", project_id="p1",
        subject_revision="t-save-r1", criteria_revision="1",
        verdict="PASS", candidate_sha=shipped["sha"],
        criterion_evidence=evidence_for(
            env, shipped["canon"], shipped["sha"], ("AC-distinct-ids",)),
        now=env.clock.now())
    assert vid
    assert task_row(env, "t-save")["status"] == "approved"
    # and a second, late verdict cannot reopen the satisfied gate
    with pytest.raises(Conflict):
        gates.record_verdict(
            env.conn, review_job_id="R6", gate="task", project_id="p1",
            subject_revision="t-save-r1", criteria_revision="1",
            verdict="CHANGES_REQUIRED", candidate_sha=shipped["sha"],
            now=env.clock.now())


def test_i10_dispute_adjudication_once(env, shipped):
    gates.verify_submission(env.conn, canonical_repo=shipped["canon"],
                            workdirs_dir=str(env.tmp_path / "wd"),
                            attempt_id=shipped["att"], now=env.clock.now())
    v1 = gates.record_verdict(
        env.conn, review_job_id="R7", gate="task", project_id="p1",
        subject_revision="t-save-r1", criteria_revision="1",
        verdict="CHANGES_REQUIRED", candidate_sha=shipped["sha"],
        findings=[{"criterion": "AC-distinct-ids", "severity": "blocker"}],
        now=env.clock.now())
    # counterevidence earns exactly one fresh adjudication
    v2 = gates.record_verdict(
        env.conn, review_job_id="R8", gate="task", project_id="p1",
        subject_revision="t-save-r1", criteria_revision="1",
        verdict="INCONCLUSIVE", candidate_sha=shipped["sha"],
        adjudicates=v1, now=env.clock.now())
    assert v2
    with pytest.raises(Conflict, match="already adjudicated"):
        gates.record_verdict(
            env.conn, review_job_id="R9", gate="task", project_id="p1",
            subject_revision="t-save-r1", criteria_revision="1",
            verdict="PASS", candidate_sha=shipped["sha"],
            adjudicates=v1, criterion_evidence={"AC-distinct-ids": ["c"]},
            now=env.clock.now())


def test_i7_task_without_outcome_rejected(env):
    make_project(env)
    with pytest.raises(Conflict, match="outcome"):
        contracts.add_task(
            env.conn, task_id="t-x", task_revision=1, project_id="p1",
            goal_revision="G1", milestone_revision="M1", outcome_id="",
            role="worker", backend="fake",
            account_selector=exact("acc-a"), now=env.clock.now())


def test_i7_plan_review_enqueues_validated_slice(env):
    make_project(env)
    contracts.add_task(env.conn, task_id="t-dep", task_revision=1,
                       project_id="p1", goal_revision="G1",
                       milestone_revision="M1", outcome_id="O1",
                       role="worker", backend="fake",
                       account_selector=exact("a"), now=env.clock.now())
    contracts.add_task(env.conn, task_id="t-next", task_revision=1,
                       project_id="p1", goal_revision="G1",
                       milestone_revision="M1", outcome_id="O1",
                       role="worker", backend="fake",
                       account_selector=exact("a"),
                       dependencies=["t-dep"], now=env.clock.now())
    promoted = contracts.approve_plan(env.conn, "p1",
                                      milestone_revision="M1",
                                      now=env.clock.now())
    assert set(promoted) == {"t-dep", "t-next"}
    with pytest.raises(Conflict, match="cycle"):
        contracts.add_task(env.conn, task_id="t-dep", task_revision=2,
                           project_id="p1", goal_revision="G1",
                           milestone_revision="M1", outcome_id="O1",
                           role="worker", backend="fake",
                           account_selector=exact("a"),
                           dependencies=["t-next"], now=env.clock.now())
