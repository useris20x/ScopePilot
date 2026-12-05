"""M28-GATE tests (AC-1/AC-4): PASS verdicts need bound check evidence.

The unit tests use the verifier's explicit project-policy opt-out so they do
not depend on bubblewrap. The integration test is deliberately end-to-end
through real bwrap: define_check -> run_check -> record_verdict. Their negative
cases are behavior-sensitive: prose, a failing result, another SHA, fixture
drift and unsandboxed journey execution fail only because the gate consults
verifier.result_binding_ok.
"""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from scopepilot import contracts, gates, gitops, milestone, scheduler, verifier
from scopepilot.errors import Conflict
from helpers import (exact, make_account, make_project, make_repo, make_task,
                     push_candidate, task_row)

BWRAP = shutil.which("bwrap")
GRANT = ("p1", "worker", "fake")
APP = {"src/x.py": "x = 1\n"}


@pytest.fixture(scope="module")
def sandbox_ok():
    """Skip only the real-bwrap integration test when userns is unavailable."""
    if BWRAP is None:
        pytest.skip("bwrap not installed")
    probe = subprocess.run(
        [BWRAP, "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc",
         "--tmpfs", "/tmp", "--unshare-net", "--die-with-parent",
         "--new-session", "--", "/bin/true"],
        capture_output=True, text=True)
    if probe.returncode != 0:
        pytest.skip("verifier sandbox unavailable: "
                    + (probe.stderr or "").strip())


def _off_policy(env):
    env.conn.execute(
        "UPDATE projects SET policy=? WHERE project_id='p1'",
        (json.dumps({"verifier_isolation": "off"}),))
    return {"verifier": {"isolation": "off"}}


def _make_project_canon(env, files=None, seed_name="canonical-seed"):
    """Create the canonical repo at the exact data-dir project location."""
    repos_dir = Path(env.data_dir) / "repos"
    repos_dir.mkdir(parents=True, exist_ok=True)
    canon = gitops.init_canonical(str(repos_dir), "p1")
    seed = env.tmp_path / seed_name
    gitops.git("clone", canon, str(seed))
    for name, content in (files or {"README.md": "x\n"}).items():
        target = seed / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content)
    gitops.git("add", "-A", cwd=str(seed))
    gitops.git("-c", "user.email=t@t", "-c", "user.name=t",
               "commit", "-m", "seed", cwd=str(seed))
    head = gitops.git("rev-parse", "HEAD", cwd=str(seed))
    gitops.git("fetch", str(seed), "HEAD:refs/heads/staging", cwd=canon)
    return canon, head, str(seed)


def _define_once(env, check_id, argv=None, **kw):
    row = env.conn.execute(
        "SELECT 1 FROM check_definitions WHERE check_id=? AND version=1",
        (check_id,)).fetchone()
    if row is None:
        verifier.define_check(
            env.conn, project_id="p1", check_id=check_id,
            argv=argv or ["python3", "-c", "pass"], now=env.clock.now(), **kw)


def _run_result(env, canon, sha, check_id="m28-evidence", *, workdir="evidence-wd",
                policy=None):
    _define_once(env, check_id)
    return verifier.run_check(
        env.conn, canonical_repo=canon, sha=sha, check_spec=f"{check_id}@1",
        workdirs_dir=str(env.tmp_path / workdir), project_id="p1",
        now=env.clock.now(), policy=policy)


def _verified_submission(env, canon, seed, base, *, criteria=("AC-1",),
                         checks=(), task_id="t1"):
    make_account(env, "acc-a", grants=[GRANT])
    make_task(env, task_id, selector=exact("acc-a"), base_sha=base,
              allowed_paths=list(APP), checks=list(checks), criteria=list(criteria))
    att = scheduler.dispatch_pass(env.conn, "p1", {"fake": env.runner},
                                  now=env.clock.now())["launched"][0]
    sha = push_candidate(seed, att, APP, base=base)
    scheduler.submit_candidate(env.conn, attempt_id=att, candidate_sha=sha,
                               idempotency_key=f"s-{att}",
                               now=env.clock.now())
    out = gates.verify_submission(
        env.conn, canonical_repo=canon,
        workdirs_dir=str(env.tmp_path / "verify-wd"), attempt_id=att,
        now=env.clock.now())
    assert out["problems"] == []
    assert task_row(env, task_id)["status"] == "verified"
    return {"attempt": att, "sha": sha, "verification": out}


def _off_verified(env, *, criteria=("AC-1",)):
    canon, base, seed = make_repo(env.tmp_path / "repo")
    ctx = _verified_submission(env, canon, seed, base, criteria=criteria)
    policy = _off_policy(env)
    result = _run_result(env, canon, ctx["sha"], policy=policy)
    assert result["exit_status"] == 0
    assert verifier.result_binding_ok(
        env.conn, result, policy=policy, project_id="p1", sha=ctx["sha"],
        canonical_repo=canon, require_expected_exit=True)
    evidence = {c: [result["result_id"]] for c in criteria}
    return {"canon": canon, "seed": seed, "base": base, "policy": policy,
            "result": result, "evidence": evidence, **ctx}


def _record_task_pass(env, ctx, evidence):
    return gates.record_verdict(
        env.conn, review_job_id="R-task", gate="task", project_id="p1",
        subject_revision="t1-r1", criteria_revision="1", verdict="PASS",
        candidate_sha=ctx["sha"], criterion_evidence=evidence,
        now=env.clock.now(), policy=ctx["policy"], canonical_repo=ctx["canon"])


# ---------------------------------------------------------------- task gate


@pytest.mark.unit
def test_ac1_task_pass_accepts_one_valid_cr_per_criterion(env):
    """AC-1 positive control: two required criteria may cite the same bound
    project result when that result is current, on the authoritative candidate
    SHA, correctly isolated, and at its expected exit."""
    ctx = _off_verified(env, criteria=("AC-1", "AC-2"))
    vid = _record_task_pass(env, ctx, ctx["evidence"])
    assert vid
    assert task_row(env, "t1")["status"] == "approved"


@pytest.mark.unit
@pytest.mark.parametrize("evidence", [
    None,
    {},
    {"AC-1": []},
    {"AC-1": ["prose: the behavior looked correct"]},
    {"AC-1": ["artifact-review-only"]},
    {"AC-1": ["cr-missing"]},
    {"AC-1": "cr-not-a-list"},
    {"AC-1": [None]},
    {"AC-1": [42]},
])
def test_ac1_task_pass_refuses_missing_prose_unknown_or_malformed_evidence(
        env, evidence):
    """AC-1/F7: prose-only, missing, unknown and malformed evidence cannot
    satisfy PASS; without the gate fix every non-empty prose placeholder was
    accepted and empty coverage was the only rejection."""
    ctx = _off_verified(env)
    with pytest.raises(Conflict):
        _record_task_pass(env, ctx, evidence)
    assert task_row(env, "t1")["status"] == "verified"


@pytest.mark.unit
def test_ac1_task_pass_refuses_invalid_cr_even_when_valid_cr_is_present(env):
    """Fail closed on a dangling cr-* reference instead of letting one valid
    ID launder arbitrary invalid evidence in the same criterion."""
    ctx = _off_verified(env)
    bad = {"AC-1": [ctx["result"]["result_id"], "cr-missing"]}
    with pytest.raises(Conflict, match="not a recorded check result"):
        _record_task_pass(env, ctx, bad)
    assert task_row(env, "t1")["status"] == "verified"


@pytest.mark.unit
def test_ac1_prose_may_only_accompany_a_valid_cr(env):
    """The amendment refuses prose-only evidence; it does not prohibit a
    critic from adding traceable prose next to the mandatory check result."""
    ctx = _off_verified(env)
    evidence = {"AC-1": [ctx["result"]["result_id"],
                         "manual review notes cross-reference"]}
    assert _record_task_pass(env, ctx, evidence)
    assert task_row(env, "t1")["status"] == "approved"


@pytest.mark.unit
def test_ac1_task_pass_requires_coverage_of_every_criterion(env):
    ctx = _off_verified(env, criteria=("AC-1", "AC-2"))
    with pytest.raises(Conflict, match="lacks evidence"):
        _record_task_pass(env, ctx, {"AC-1": ctx["evidence"]["AC-1"]})
    assert task_row(env, "t1")["status"] == "verified"


@pytest.mark.unit
def test_ac1_task_pass_rejects_result_on_another_sha(env):
    """AC-1/F7: the result SHA must be the submission SHA read from the DB,
    not merely any SHA named by the critic or present in check_results."""
    ctx = _off_verified(env)
    other = _run_result(env, ctx["canon"], ctx["base"], policy=ctx["policy"])
    assert other["exit_status"] == 0 and other["sha"] != ctx["sha"]
    with pytest.raises(Conflict, match="authoritative subject SHA"):
        _record_task_pass(env, ctx, {"AC-1": [other["result_id"]]})
    assert task_row(env, "t1")["status"] == "verified"


@pytest.mark.unit
def test_ac1_task_pass_rejects_result_owned_by_another_project(env):
    """Project ownership is part of evidence validity even when both projects
    happen to run a check over the same disposable canonical repository."""
    ctx = _off_verified(env)
    make_project(env, "p2")
    verifier.define_check(
        env.conn, project_id="p2", check_id="p2-evidence",
        argv=["python3", "-c", "pass"], now=env.clock.now())
    foreign = verifier.run_check(
        env.conn, canonical_repo=ctx["canon"], sha=ctx["sha"],
        check_spec="p2-evidence@1", workdirs_dir=str(env.tmp_path / "p2-wd"),
        project_id="p2", now=env.clock.now(), policy=ctx["policy"])
    assert foreign["exit_status"] == 0
    assert verifier.result_binding_ok(
        env.conn, foreign, policy=ctx["policy"], project_id="p2",
        sha=ctx["sha"], canonical_repo=ctx["canon"],
        require_expected_exit=True)
    assert not verifier.result_binding_ok(
        env.conn, foreign, policy=ctx["policy"], project_id="p1",
        sha=ctx["sha"], canonical_repo=ctx["canon"],
        require_expected_exit=True)
    with pytest.raises(Conflict, match="authoritative subject SHA"):
        _record_task_pass(env, ctx, {"AC-1": [foreign["result_id"]]})
    assert task_row(env, "t1")["status"] == "verified"


@pytest.mark.unit
def test_ac1_task_pass_rejects_failing_and_null_exit_results(env):
    """A nonzero result that does not meet expected_exit is not evidence;
    replacing an observed exit with SQL NULL (timeout/error shape) also fails."""
    ctx = _off_verified(env)
    verifier.define_check(
        env.conn, project_id="p1", check_id="m28-failing",
        argv=["python3", "-c", "import sys; sys.exit(1)"],
        expected_exit=0, now=env.clock.now())
    failing = verifier.run_check(
        env.conn, canonical_repo=ctx["canon"], sha=ctx["sha"],
        check_spec="m28-failing@1", workdirs_dir=str(env.tmp_path / "fail-wd"),
        project_id="p1", now=env.clock.now(), policy=ctx["policy"])
    assert failing["exit_status"] == 1
    with pytest.raises(Conflict, match="authoritative subject SHA"):
        _record_task_pass(env, ctx, {"AC-1": [failing["result_id"]]})

    env.conn.execute(
        "UPDATE check_results SET exit_status=NULL WHERE result_id=?",
        (ctx["result"]["result_id"],))
    with pytest.raises(Conflict, match="authoritative subject SHA"):
        _record_task_pass(env, ctx, ctx["evidence"])
    assert task_row(env, "t1")["status"] == "verified"


@pytest.mark.unit
def test_ac1_task_pass_rejects_result_after_check_definition_drift(env):
    """The gate consults the current definition binding, not merely the
    historical exit code: changing execution semantics invalidates the row."""
    ctx = _off_verified(env)
    env.conn.execute(
        "UPDATE check_definitions SET timeout_s=timeout_s+1"
        " WHERE check_id='m28-evidence' AND version=1")
    assert not verifier.result_binding_ok(
        env.conn, ctx["result"], policy=ctx["policy"], project_id="p1",
        sha=ctx["sha"], canonical_repo=ctx["canon"],
        require_expected_exit=True)
    with pytest.raises(Conflict, match="authoritative subject SHA"):
        _record_task_pass(env, ctx, ctx["evidence"])
    assert task_row(env, "t1")["status"] == "verified"


@pytest.mark.unit
def test_ac1_non_pass_verdicts_do_not_require_cr_evidence(env):
    """Existing non-PASS semantics are preserved: CHANGES_REQUIRED remains a
    finding-driven repair signal, not a positive evidence claim."""
    ctx = _off_verified(env)
    vid = gates.record_verdict(
        env.conn, review_job_id="R-changes", gate="task", project_id="p1",
        subject_revision="t1-r1", criteria_revision="1",
        verdict="CHANGES_REQUIRED", candidate_sha=ctx["sha"],
        findings=[{"criterion": "AC-1", "severity": "P1", "status": "open"}],
        now=env.clock.now())
    assert vid
    assert task_row(env, "t1")["status"] == "eligible"


@pytest.mark.unit
def test_ac1_plan_pass_is_not_a_code_evidence_gate(env):
    """The M28 rule is scoped to task and milestone gates; planner verdicts
    review a plan digest, not a candidate or staged commit, and keep their
    existing no-evidence PASS semantics."""
    make_project(env, "p1")
    vid = gates.record_verdict(
        env.conn, review_job_id="R-plan", gate="plan", project_id="p1",
        subject_revision="M1-r1", criteria_revision="M1-r1", verdict="PASS",
        criterion_evidence={}, now=env.clock.now())
    assert vid


@pytest.mark.unit
def test_f4_proposed_revision_cannot_drop_approved_milestone_criteria(env):
    """F4: an unapproved proposed revision is not the current milestone
    contract; the previously approved/gated criteria still apply until the
    replacement revision itself is approved."""
    _milestone_ctx(env, criteria=("ac-save",))
    contracts.revise_task(
        env.conn, "m1-gated-task", project_id="p1", criterion_ids=[],
        now=env.clock.now())
    proposed = env.conn.execute(
        "SELECT status FROM tasks WHERE task_id='m1-gated-task'"
        " AND task_revision=2").fetchone()
    assert proposed["status"] == "proposed"
    assert gates.required_milestone_criteria(
        env.conn, project_id="p1", milestone_revision="M1") == ("ac-save",)


@pytest.mark.unit
def test_f5_task_subject_and_criteria_revision_must_be_same_current_revision(env):
    """F5: a critic cannot pair an old task subject with the latest criteria
    revision. The subject revision, criteria revision and latest task revision
    must all be one coherent revision."""
    ctx = _off_verified(env)
    contracts.revise_task(
        env.conn, "t1", project_id="p1", criterion_ids=["AC-1", "AC-new"],
        now=env.clock.now())
    with pytest.raises(Conflict, match="superseded|does not match"):
        gates.record_verdict(
            env.conn, review_job_id="R-stale", gate="task", project_id="p1",
            subject_revision="t1-r1", criteria_revision="2", verdict="PASS",
            candidate_sha=ctx["sha"], criterion_evidence=ctx["evidence"],
            now=env.clock.now(), policy=ctx["policy"],
            canonical_repo=ctx["canon"])
    assert task_row(env, "t1")["status"] == "verified"


# ------------------------------------------------------------- verify binding


@pytest.mark.unit
def test_ac1_verify_submission_rejects_unsandboxed_env_override_by_default(
        env, monkeypatch):
    """The operator escape hatch may execute inputless checks off-sandbox, but
    it is not project policy: verify_submission must not verify that result."""
    canon, base, seed = make_repo(env.tmp_path / "repo")
    make_account(env, "acc-a", grants=[GRANT])
    verifier.define_check(
        env.conn, project_id="p1", check_id="objective",
        argv=["python3", "-c", "pass"], now=env.clock.now())
    make_task(env, "t1", selector=exact("acc-a"), base_sha=base,
              allowed_paths=list(APP), checks=["objective@1"],
              criteria=["AC-1"])
    att = scheduler.dispatch_pass(env.conn, "p1", {"fake": env.runner},
                                  now=env.clock.now())["launched"][0]
    sha = push_candidate(seed, att, APP, base=base)
    scheduler.submit_candidate(env.conn, attempt_id=att, candidate_sha=sha,
                               idempotency_key=f"s-{att}",
                               now=env.clock.now())
    monkeypatch.setenv(verifier.SANDBOX_ENV_VAR, "off")

    out = gates.verify_submission(
        env.conn, canonical_repo=canon,
        workdirs_dir=str(env.tmp_path / "verify-wd"), attempt_id=att,
        now=env.clock.now())
    assert out["problems"] == ["check-env-mismatch:objective@1"]
    row = env.conn.execute(
        "SELECT sandbox_mode, exit_status FROM check_results WHERE result_id=?",
        (out["check_results"][0],)).fetchone()
    assert (row["sandbox_mode"], row["exit_status"]) == ("off", 0)
    assert task_row(env, "t1")["status"] == "eligible"


@pytest.mark.unit
def test_ac1_verify_and_pass_honor_explicit_project_policy_opt_out(env):
    """Positive opt-out control: an inputless off-mode result is evidence only
    when the persisted project policy explicitly chooses verifier isolation off."""
    canon, base, seed = make_repo(env.tmp_path / "repo")
    make_account(env, "acc-a", grants=[GRANT])
    verifier.define_check(
        env.conn, project_id="p1", check_id="objective",
        argv=["python3", "-c", "pass"], now=env.clock.now())
    make_task(env, "t1", selector=exact("acc-a"), base_sha=base,
              allowed_paths=list(APP), checks=["objective@1"],
              criteria=["AC-1"])
    _off_policy(env)
    att = scheduler.dispatch_pass(env.conn, "p1", {"fake": env.runner},
                                  now=env.clock.now())["launched"][0]
    sha = push_candidate(seed, att, APP, base=base)
    scheduler.submit_candidate(env.conn, attempt_id=att, candidate_sha=sha,
                               idempotency_key=f"s-{att}",
                               now=env.clock.now())
    out = gates.verify_submission(
        env.conn, canonical_repo=canon,
        workdirs_dir=str(env.tmp_path / "verify-wd"), attempt_id=att,
        now=env.clock.now())
    assert out["problems"] == [] and len(out["check_results"]) == 1

    vid = gates.record_verdict(
        env.conn, review_job_id="R-off", gate="task", project_id="p1",
        subject_revision="t1-r1", criteria_revision="1", verdict="PASS",
        candidate_sha=sha, criterion_evidence={"AC-1": out["check_results"]},
        now=env.clock.now(), canonical_repo=canon)
    assert vid
    assert task_row(env, "t1")["status"] == "approved"


# ------------------------------------------------------------ milestone gate


def _milestone_ctx(env, criteria=("journey",)):
    canon, head, seed = _make_project_canon(env)
    make_task(env, "m1-gated-task", selector=exact("unused"),
              criteria=list(criteria))
    policy = _off_policy(env)
    verifier.define_check(
        env.conn, project_id="p1", check_id="journey",
        argv=["python3", "-c", "pass"], now=env.clock.now())
    result = verifier.run_check(
        env.conn, canonical_repo=canon, sha=head, check_spec="journey@1",
        workdirs_dir=str(env.tmp_path / "journey-wd"), project_id="p1",
        now=env.clock.now(), policy=policy)
    assert result["exit_status"] == 0
    return {"canon": canon, "seed": seed, "head": head, "policy": policy,
            "result": result, "criteria": tuple(criteria),
            "evidence": {"journey": [result["result_id"]]}}


def _record_milestone_pass(env, ctx, evidence, *, candidate_sha=None,
                           canonical_repo="ctx"):
    repo = ctx["canon"] if canonical_repo == "ctx" else canonical_repo
    return gates.record_verdict(
        env.conn, review_job_id="R-mile", gate="milestone", project_id="p1",
        subject_revision="M1", criteria_revision="M1", verdict="PASS",
        candidate_sha=candidate_sha or ctx["head"],
        criterion_evidence=evidence, now=env.clock.now(),
        policy=ctx["policy"], canonical_repo=repo)


def _insert_milestone_verdict(env, ctx, evidence):
    """Insert a pre-correction/legacy verdict row without record_verdict."""
    env.conn.execute(
        "INSERT INTO verdicts (verdict_id, review_job_id, gate, project_id,"
        " subject_revision, criteria_revision, base_sha, candidate_sha,"
        " evidence_manifest_digest, verdict, criterion_evidence, findings,"
        " adjudicates, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        ("v-legacy", "R-legacy", "milestone", "p1", "M1", "M1", None,
         ctx["head"], None, "PASS", json.dumps(evidence), "[]", None,
         str(env.clock.now())))


@pytest.mark.unit
def test_ac1_milestone_pass_accepts_valid_staged_cr(env):
    ctx = _milestone_ctx(env)
    assert _record_milestone_pass(env, ctx, ctx["evidence"])
    row = env.conn.execute(
        "SELECT candidate_sha FROM verdicts WHERE gate='milestone'"
    ).fetchone()
    assert row["candidate_sha"] == ctx["head"]


@pytest.mark.unit
def test_ac1_milestone_criteria_use_current_gated_task_revisions(env):
    """Superseded task revisions and derivative critic-task copies are not
    independent milestone criteria sources; the current gated contract is."""
    ctx = _milestone_ctx(env, criteria=("superseded",))
    rev = contracts.revise_task(
        env.conn, "m1-gated-task", project_id="p1", now=env.clock.now())
    env.conn.execute(
        "UPDATE tasks SET criterion_ids=?, status='eligible'"
        " WHERE task_id=? AND task_revision=?",
        (json.dumps(["journey"]), "m1-gated-task", rev))
    make_task(env, "critic-copy", selector=exact("unused"), role="critic",
              criteria=["critic-copy-criterion"])
    assert _record_milestone_pass(env, ctx, ctx["evidence"])


@pytest.mark.unit
def test_ac1_milestone_pass_accepts_complete_union_of_task_criteria(env):
    """Positive union control: one bound staged result may evidence every
    required criterion contributed by separate current gated tasks."""
    ctx = _milestone_ctx(env, criteria=("journey",))
    make_task(env, "m1-second-gated-task", selector=exact("unused"),
              criteria=["integrated"])
    evidence = {"journey": ctx["evidence"]["journey"],
                "integrated": ctx["evidence"]["journey"]}
    assert _record_milestone_pass(env, ctx, evidence)


@pytest.mark.unit
def test_ac1_milestone_pass_refuses_missing_required_criterion(env):
    """The milestone contract is the union of current gated task criteria;
    keys present in the verdict do not define that contract."""
    ctx = _milestone_ctx(env, criteria=("journey",))
    make_task(env, "m1-second-gated-task", selector=exact("unused"),
              criteria=["integrated"])
    with pytest.raises(Conflict, match="lacks evidence"):
        _record_milestone_pass(env, ctx, ctx["evidence"])
    assert env.conn.execute("SELECT COUNT(*) FROM verdicts").fetchone()[0] == 0


@pytest.mark.unit
def test_ac1_milestone_pass_refuses_empty_required_criteria(env):
    """No tasks/criteria in the milestone contract is not a passable empty
    checklist: acceptance evidence has no authoritative requirement set."""
    ctx = _milestone_ctx(env, criteria=())
    with pytest.raises(Conflict, match="no required criteria"):
        _record_milestone_pass(env, ctx, ctx["evidence"])
    assert env.conn.execute("SELECT COUNT(*) FROM verdicts").fetchone()[0] == 0


@pytest.mark.unit
@pytest.mark.parametrize("evidence", [
    None,
    {},
    {"journey": []},
    {"journey": ["passed by inspection"]},
    {"journey": ["cr-missing"]},
])
def test_ac1_milestone_pass_refuses_prose_missing_or_unknown_evidence(
        env, evidence):
    ctx = _milestone_ctx(env)
    with pytest.raises(Conflict):
        _record_milestone_pass(env, ctx, evidence)


@pytest.mark.unit
def test_ac1_milestone_staging_ref_is_authoritative_not_caller_sha(env):
    """After staging moves, replaying a verdict for the old evidence/SHA is
    refused at the gate; the caller's candidate_sha cannot redefine staging."""
    ctx = _milestone_ctx(env)
    p = Path(ctx["seed"]) / "src" / "moved.py"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("moved = True\n")
    gitops.git("add", "-A", cwd=ctx["seed"])
    gitops.git("-c", "user.email=t@t", "-c", "user.name=t", "commit",
               "-m", "move staging", cwd=ctx["seed"])
    new_head = gitops.git("rev-parse", "HEAD", cwd=ctx["seed"])
    gitops.git("fetch", ctx["seed"], "HEAD:refs/heads/staging", cwd=ctx["canon"])
    assert new_head != ctx["head"]

    with pytest.raises(Conflict, match="milestone staging"):
        _record_milestone_pass(env, ctx, ctx["evidence"])


@pytest.mark.unit
def test_ac1_milestone_repo_is_resolved_from_project_data_dir(env):
    """Autopilot verdict consumption does not pass a repository object: the
    gate resolves the coordinator canonical repo from the project data dir,
    never from a caller-supplied SHA, path or evidence-row location."""
    ctx = _milestone_ctx(env)
    vid = gates.record_verdict(
        env.conn, review_job_id="R-mile-resolved", gate="milestone",
        project_id="p1", subject_revision="M1", criteria_revision="M1",
        verdict="PASS", candidate_sha=ctx["head"],
        criterion_evidence=ctx["evidence"], now=env.clock.now(),
        policy=ctx["policy"])
    assert vid


@pytest.mark.unit
def test_ac1_milestone_record_refuses_caller_foreign_repo(env):
    """A caller cannot select a foreign repository with its own old staging
    ref; realpath equality with the project canonical repo is required."""
    ctx = _milestone_ctx(env)
    foreign = str(env.tmp_path / "foreign-mile" / "canon.git")
    shutil.copytree(ctx["canon"], foreign)
    assert gitops.git("rev-parse", "refs/heads/staging", cwd=foreign) == ctx["head"]
    with pytest.raises(Conflict, match="not the project canonical"):
        _record_milestone_pass(
            env, ctx, ctx["evidence"], canonical_repo=foreign)
    assert env.conn.execute("SELECT COUNT(*) FROM verdicts").fetchone()[0] == 0


@pytest.mark.unit
def test_ac1_milestone_record_refuses_row_supplied_foreign_repo(env):
    """When the caller omits the repository, a check result's recorded foreign
    canonical path still cannot substitute for the project repository even
    though the same SHA is reachable in canonical staging."""
    ctx = _milestone_ctx(env)
    foreign = str(env.tmp_path / "foreign-row" / "canon.git")
    shutil.copytree(ctx["canon"], foreign)
    foreign_result = verifier.run_check(
        env.conn, canonical_repo=foreign, sha=ctx["head"],
        check_spec="journey@1", workdirs_dir=str(env.tmp_path / "foreign-wd"),
        project_id="p1", now=env.clock.now(), policy=ctx["policy"])
    assert foreign_result["exit_status"] == 0

    with pytest.raises(Conflict, match="authoritative subject SHA"):
        gates.record_verdict(
            env.conn, review_job_id="R-mile-row-foreign", gate="milestone",
            project_id="p1", subject_revision="M1", criteria_revision="M1",
            verdict="PASS", candidate_sha=ctx["head"],
            criterion_evidence={"journey": [foreign_result["result_id"]]},
            now=env.clock.now(), policy=ctx["policy"])
    assert env.conn.execute("SELECT COUNT(*) FROM verdicts").fetchone()[0] == 0


@pytest.mark.unit
def test_ac1_milestone_accept_publishes_only_with_current_bound_evidence(env):
    """Positive milestone.accept control: journey execution, verdict evidence
    and the staged SHA all bind under the explicit opt-out policy."""
    ctx = _milestone_ctx(env)
    _record_milestone_pass(env, ctx, ctx["evidence"])
    intent = milestone.accept(
        env.conn, canon=ctx["canon"], workdirs_dir=str(env.tmp_path / "accept-wd"),
        project_id="p1", milestone_revision="M1", journey_check="journey@1",
        now=env.clock.now())
    assert intent
    assert gitops.git("rev-parse", "refs/heads/accepted", cwd=ctx["canon"]) \
        == ctx["head"]


@pytest.mark.unit
def test_ac1_milestone_accept_refuses_missing_required_criterion(env):
    """A legacy/foreign-write verdict that omits a required criterion stays
    unpublished even if it somehow entered the verdict table."""
    ctx = _milestone_ctx(env, criteria=("journey", "integrated"))
    _insert_milestone_verdict(env, ctx, ctx["evidence"])
    with pytest.raises(Conflict, match="lacks evidence"):
        milestone.accept(
            env.conn, canon=ctx["canon"],
            workdirs_dir=str(env.tmp_path / "accept-wd"), project_id="p1",
            milestone_revision="M1", now=env.clock.now())
    assert env.conn.execute("SELECT COUNT(*) FROM promotions").fetchone()[0] == 0


@pytest.mark.unit
def test_ac1_milestone_accept_refuses_empty_required_criteria(env):
    """milestone.accept computes the requirement set itself and fails closed
    when the milestone has no current gated-task criteria."""
    ctx = _milestone_ctx(env, criteria=())
    _insert_milestone_verdict(env, ctx, ctx["evidence"])
    with pytest.raises(Conflict, match="no required criteria"):
        milestone.accept(
            env.conn, canon=ctx["canon"],
            workdirs_dir=str(env.tmp_path / "accept-wd"), project_id="p1",
            milestone_revision="M1", now=env.clock.now())
    assert env.conn.execute("SELECT COUNT(*) FROM promotions").fetchone()[0] == 0


@pytest.mark.unit
def test_ac1_milestone_accept_refuses_foreign_canonical_repo(env):
    """The acceptance path also binds its staging reads and publication to
    the project canonical repository, not a caller-selected lookalike."""
    ctx = _milestone_ctx(env)
    _record_milestone_pass(env, ctx, ctx["evidence"])
    foreign = str(env.tmp_path / "foreign-accept" / "canon.git")
    shutil.copytree(ctx["canon"], foreign)
    assert gitops.git("rev-parse", "refs/heads/staging", cwd=foreign) == ctx["head"]
    with pytest.raises(Conflict, match="not the project canonical"):
        milestone.accept(
            env.conn, canon=foreign, workdirs_dir=str(env.tmp_path / "accept-wd"),
            project_id="p1", milestone_revision="M1", now=env.clock.now())
    assert env.conn.execute("SELECT COUNT(*) FROM promotions").fetchone()[0] == 0


@pytest.mark.unit
def test_ac1_milestone_accept_revalidates_evidence_after_policy_drift(env):
    """Evidence can drift after record_verdict: when the explicit opt-out is
    removed, the previously recorded off-mode result no longer satisfies the
    default bwrap policy and publication is held."""
    ctx = _milestone_ctx(env)
    _record_milestone_pass(env, ctx, ctx["evidence"])
    env.conn.execute("UPDATE projects SET policy='{}' WHERE project_id='p1'")

    with pytest.raises(Conflict, match="no longer valid"):
        milestone.accept(
            env.conn, canon=ctx["canon"],
            workdirs_dir=str(env.tmp_path / "accept-wd"), project_id="p1",
            milestone_revision="M1", now=env.clock.now())
    assert env.conn.execute("SELECT COUNT(*) FROM promotions").fetchone()[0] == 0
    assert env.conn.execute(
        "SELECT COUNT(*) FROM events WHERE kind='milestone.pm_accepted'"
    ).fetchone()[0] == 0


@pytest.mark.integration
def test_ac1_milestone_accept_rejects_unsandboxed_journey_override(
        env, monkeypatch, sandbox_ok):
    """The milestone journey has the same binding rule: an operator-level off
    execution may exist, but under default bwrap policy it is not evidence."""
    canon, head, _seed = _make_project_canon(
        env, seed_name="mile-bwrap-seed")
    make_task(env, "m1-gated-task", selector=exact("unused"),
              criteria=["journey"])
    verifier.define_check(
        env.conn, project_id="p1", check_id="journey",
        argv=["python3", "-c", "pass"], now=env.clock.now())
    evidence_result = verifier.run_check(
        env.conn, canonical_repo=canon, sha=head, check_spec="journey@1",
        workdirs_dir=str(env.tmp_path / "journey-evidence-wd"),
        project_id="p1", now=env.clock.now())
    assert evidence_result["sandbox_mode"] == "bwrap"
    gates.record_verdict(
        env.conn, review_job_id="R-mile-bwrap", gate="milestone",
        project_id="p1", subject_revision="M1", criteria_revision="M1",
        verdict="PASS", candidate_sha=head,
        criterion_evidence={"journey": [evidence_result["result_id"]]},
        now=env.clock.now(), canonical_repo=canon)

    monkeypatch.setenv(verifier.SANDBOX_ENV_VAR, "off")
    with pytest.raises(Conflict, match="journey failed"):
        milestone.accept(
            env.conn, canon=canon, workdirs_dir=str(env.tmp_path / "accept-wd"),
            project_id="p1", milestone_revision="M1",
            journey_check="journey@1", now=env.clock.now())
    assert env.conn.execute("SELECT COUNT(*) FROM promotions").fetchone()[0] == 0


# ------------------------------------------------------ real bwrap AC-4 path


@pytest.mark.integration
def test_ac4_real_bwrap_define_run_pass_and_reject_bad_evidence(
        env, sandbox_ok):
    """Required AC-4 real path: define_check -> real bwrap run_check -> PASS.

    The same verdict is independently rejected with prose-only evidence, a
    failing check result, a result on another SHA, and the otherwise-valid
    result after its declared fixture changes. Each negative fails only when
    the gate uses the verifier binding seam; pre-M28 prose/fake IDs passed."""
    canon, base, seed = make_repo(
        env.tmp_path / "bw-repo",
        files={"fixtures/data.txt": "v1\n", "src/x.py": "x = 0\n"})
    make_account(env, "acc-a", grants=[GRANT])
    verifier.define_check(
        env.conn, project_id="p1", check_id="bw-evidence",
        argv=["python3", "-c",
              "from pathlib import Path; import sys; "
              "sys.exit(0 if Path('fixtures/data.txt').read_text() == 'v1\\n' else 1)"],
        fixture_paths=["fixtures/data.txt"], repo_path=canon,
        now=env.clock.now())
    make_task(env, "t1", selector=exact("acc-a"), base_sha=base,
              allowed_paths=["src/x.py"], criteria=["AC-1"])
    att = scheduler.dispatch_pass(env.conn, "p1", {"fake": env.runner},
                                  now=env.clock.now())["launched"][0]
    sha = push_candidate(seed, att, {"src/x.py": "x = 1\n"}, base=base)
    scheduler.submit_candidate(env.conn, attempt_id=att, candidate_sha=sha,
                               idempotency_key=f"s-{att}",
                               now=env.clock.now())
    verified = gates.verify_submission(
        env.conn, canonical_repo=canon,
        workdirs_dir=str(env.tmp_path / "verify-wd"), attempt_id=att,
        now=env.clock.now())
    assert verified["problems"] == []

    result = verifier.run_check(
        env.conn, canonical_repo=canon, sha=sha, check_spec="bw-evidence@1",
        workdirs_dir=str(env.tmp_path / "bw-wd"), project_id="p1",
        now=env.clock.now())
    assert result["exit_status"] == 0
    assert result["sandbox_mode"] == "bwrap"
    assert verifier.result_binding_ok(
        env.conn, result, project_id="p1", sha=sha, canonical_repo=canon,
        require_expected_exit=True)
    good = {"AC-1": [result["result_id"]]}

    def record(evidence):
        return gates.record_verdict(
            env.conn, review_job_id="R-bw", gate="task", project_id="p1",
            subject_revision="t1-r1", criteria_revision="1", verdict="PASS",
            candidate_sha=sha, criterion_evidence=evidence,
            now=env.clock.now(), canonical_repo=canon)

    with pytest.raises(Conflict, match="valid check result"):
        record({"AC-1": ["the check passed when inspected"]})

    verifier.define_check(
        env.conn, project_id="p1", check_id="bw-failing",
        argv=["python3", "-c", "import sys; sys.exit(1)"], expected_exit=0,
        now=env.clock.now())
    failing = verifier.run_check(
        env.conn, canonical_repo=canon, sha=sha, check_spec="bw-failing@1",
        workdirs_dir=str(env.tmp_path / "bw-fail-wd"), project_id="p1",
        now=env.clock.now())
    assert failing["exit_status"] == 1
    with pytest.raises(Conflict, match="authoritative subject SHA"):
        record({"AC-1": [failing["result_id"]]})

    other_sha = verifier.run_check(
        env.conn, canonical_repo=canon, sha=base, check_spec="bw-evidence@1",
        workdirs_dir=str(env.tmp_path / "bw-other-wd"), project_id="p1",
        now=env.clock.now())
    assert other_sha["exit_status"] == 0 and other_sha["sha"] != sha
    with pytest.raises(Conflict, match="authoritative subject SHA"):
        record({"AC-1": [other_sha["result_id"]]})

    # Change the declared fixture at the canonical HEAD. The old result was
    # valid when produced, but revalidation must now fail closed.
    fixture = env.tmp_path / "bw-repo" / "seed" / "fixtures" / "data.txt"
    fixture.write_text("v2\n")
    gitops.git("add", "fixtures/data.txt", cwd=seed)
    gitops.git("-c", "user.email=t@t", "-c", "user.name=t", "commit",
               "-m", "drift fixture", cwd=seed)
    gitops.git("fetch", seed, "HEAD:refs/heads/staging", cwd=canon)
    with pytest.raises(Conflict, match="authoritative subject SHA"):
        record(good)

    # Restore the approved fixture revision; the unchanged candidate result is
    # then accepted with its real cr-* id, proving the positive control.
    gitops.git("update-ref", "refs/heads/staging", base, cwd=canon)
    vid = record(good)
    assert vid
    assert task_row(env, "t1")["status"] == "approved"
