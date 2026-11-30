"""M5 planner tests (AC-1, AC-2; D-139 AC-R1..R3, AC-D1..D2, AC-P1,
AC-S3).

FakeRunner drives both role attempts. D-139 AC-R: each role 'agent'
writes ONE strict JSON object to its per-attempt result file — the
path is carried in the dispatch packet — and the collect stub then
reports the terminal outcome; runner stdout/'output' is never used.

D-43: plan role attempts are ordinary attempts — the planner reserves
through scheduler.reserve and launches through scheduler.launch, so
the tests exercise the scheduler's own reserve/launch/reconcile/quota
paths rather than planner-local slot code. D-139 AC-S1/S2 (the
scheduler task): a plan attempt holds its global worker slot exactly
like a worker's hold.
"""

import json
import os
import shutil
import threading
import time

import pytest

import helpers
from scopepilot import cli, contracts, gitops, planner, scheduler
from scopepilot.errors import Conflict, ScopePilotError

GOAL = "# Goal\nShip the notes app.\n"


def _plan_doc(tasks, project="p1", goal_rev="G1", milestone_rev="M1-r1"):
    return {"schema_version": 1, "project_id": project,
            "goal_revision": goal_rev,
            "milestones": [{"milestone_id": "M1", "revision": milestone_rev,
                            "outcome_id": "O1",
                            "journey": "save a note, reopen, see it",
                            "deadline": "2026-12-31T23:59:00Z",
                            "tasks": tasks}]}


def _task(tid, deps=(), acs=None, role="worker"):
    return {"task_id": tid, "role": role, "backend": "fake",
            "outcome_id": "O1", "allowed_paths": [f"src/{tid}.py"],
            "acceptance_criteria": [{"id": a, "text": f"{a} holds"}
                                    for a in (acs or (f"AC-{tid}",))],
            "deadline": "2026-12-30T23:59:00Z",
            "dependencies": list(deps)}


def _verdict_doc(verdict="PASS", findings=(), project="p1",
                 subject="M1-r1"):
    return {"schema_version": 1, "review_job_id": "R-plan-1",
            "gate": "plan", "project_id": project,
            "subject_revision": subject, "criteria_revision": subject,
            "verdict": verdict, "criterion_evidence": {},
            "findings": list(findings), "assumptions": []}


def _finding(fid, severity="P1", rule="T-1 scope", status="open"):
    return {"id": fid, "rule": rule, "evidence": "plan review",
            "consequence": "fault", "clearance": "revise the plan",
            "owner": "architect", "severity": severity,
            "status": status}


def _setup(env, project="p1", suffix=""):
    helpers.make_project(env, project)
    helpers.make_account(env, f"arch-1{suffix}", pools=("architects",),
                         grants=[(project, "architect", "fake")])
    helpers.make_account(env, f"crit-1{suffix}", pools=("critics",),
                         grants=[(project, "critic", "fake")])


def _project(env, project="p1"):
    return env.conn.execute(
        "SELECT * FROM projects WHERE project_id=?",
        (project,)).fetchone()


def _goal_file(tmp_path):
    p = tmp_path / "goal.md"
    p.write_text(GOAL)
    return str(p)


def _handles(env):
    try:
        with open(env.runner.state_path) as f:
            return json.load(f)["handles"]
    except FileNotFoundError:
        return {}


def _result_paths(env):
    """attempt_id -> the result_path its dispatch packet carried
    (AC-R1). Wraps runner.start."""
    paths = {}
    orig = env.runner.start

    def start(packet):
        paths[packet["attempt_id"]] = packet["result_path"]
        return orig(packet)
    env.runner.start = start
    return paths


def _emit(env, paths, handle, text):
    """The role 'agent' writes its result file BEFORE collect reports
    the terminal outcome (AC-R1)."""
    attempt_id = _handles(env)[handle]["attempt_id"]
    with open(paths[attempt_id], "w") as f:
        f.write(text)


def _queued(env, *texts):
    """FakeRunner fixture: each completed round's agent wrote exactly
    one JSON object to its result file; stdout is never a channel."""
    paths = _result_paths(env)
    it = iter(texts)

    def collect(handle):
        _emit(env, paths, handle, next(it))
        return {"outcome": "completed", "handle": handle}
    return collect


def _capture_packets(env):
    packets = []
    orig = env.runner.start

    def start(packet):
        packets.append(dict(packet))
        return orig(packet)
    env.runner.start = start
    return packets


def _free_worker_slots(env):
    return env.conn.execute(
        "SELECT COUNT(*) FROM worker_slots WHERE attempt_id IS NULL"
    ).fetchone()[0]


def _run(env, tmp_path, project="p1", **kw):
    return planner.run_plan(
        env.conn, project_id=project, goal_file=_goal_file(tmp_path),
        runners={"fake": env.runner}, clock=env.clock,
        data_dir=env.data_dir, **kw)


def _reserve(env, role="architect", backend="fake", account="arch-1",
             project="p1"):
    """scheduler.reserve through the planner's own task path."""
    return planner._reserve_plan_task(
        env.conn, project=_project(env, project), role=role,
        backend=backend, selector=helpers.exact(account),
        clock=env.clock)


def _events(env, kind):
    return env.conn.execute(
        "SELECT payload FROM events WHERE kind=? ORDER BY event_id",
        (kind,)).fetchall()


# --- AC-1: architect structured output -> contracted tasks --------------

def test_ac1_plan_passes_and_enqueues_tasks(env, tmp_path):
    """AC-1/AC-2: valid architect plan, PASS verdict -> tasks eligible;
    dep ordering is normalized so T-1 inserts before dependent T-2.
    Plan rounds are ordinary attempts on the scheduler path (D-43) and
    the critic packet carries the goal document (F6)."""
    _setup(env)
    gitops.init_canonical(f"{env.data_dir}/repos", "p1")  # real repo
    plan = _plan_doc([_task("T-2", deps=("T-1",)),
                      _task("T-1", acs=("AC-a",))])
    env.runner.collect = _queued(env, json.dumps(plan),
                                 json.dumps(_verdict_doc()))
    packets = _capture_packets(env)
    out = _run(env, tmp_path)
    assert out["outcome"] == "planned"
    assert out["eligible"] == ["T-1", "T-2"] and out["held"] == []
    t1, t2 = helpers.task_row(env, "T-1"), helpers.task_row(env, "T-2")
    assert t1["status"] == "eligible" and t2["status"] == "eligible"
    # versioned contracts materialize: revision, milestone, criteria
    assert t1["task_revision"] == 1 and t1["milestone_revision"] == "M1-r1"
    assert json.loads(t1["criterion_ids"]) == ["AC-a"]
    assert json.loads(t2["dependencies"]) == ["T-1"]
    v = env.conn.execute(
        "SELECT * FROM verdicts WHERE project_id='p1'").fetchone()
    assert v["gate"] == "plan" and v["verdict"] == "PASS"
    assert v["subject_revision"] == "M1-r1"
    assert v["criteria_revision"] == "M1-r1"
    # plan rounds are ORDINARY attempts (D-43): real task rows claimed
    # through reserve, digest-bound intents, launch claims recorded
    roles = {r[0]: r for r in env.conn.execute(
        "SELECT role, task_id, state, packet_digest, fence FROM attempts")}
    assert set(roles) == {"architect", "critic"}
    for r in roles.values():
        assert r["state"] == "completed"
        assert r["packet_digest"] and r["fence"]
    intents = {r[0]: r[1] for r in env.conn.execute(
        "SELECT attempt_id, status FROM dispatch_intents")}
    assert set(intents.values()) == {"launched"}
    assert helpers.task_row(env, "plan-p1-architect")["status"] == "closed"
    assert helpers.task_row(env, "plan-p1-critic")["status"] == "closed"
    # slots are released after the rounds
    assert helpers.free_account_slots(env, "arch-1") == 1
    assert helpers.free_account_slots(env, "crit-1") == 1
    assert _free_worker_slots(env) == 2
    # F6: the critic sees the goal document, not only the plan
    assert GOAL in packets[1]["prompt"]
    assert packets[1]["role"] == "critic"


def test_ac1_plan_contract_event_persists_criteria(env, tmp_path):
    """AC-1 (D-43): the durable versioned contract persists milestone,
    task and criterion TEXT — the schema has no criteria table, so the
    plan.contract receipt event is the durable copy."""
    _setup(env)
    plan = _plan_doc([_task("T-1", acs=("AC-a",))])
    env.runner.collect = _queued(env, json.dumps(plan),
                                 json.dumps(_verdict_doc()))
    out = _run(env, tmp_path)
    assert out["outcome"] == "planned"
    [ev] = _events(env, "plan.contract")
    doc = json.loads(ev[0])
    ms = doc["milestones"][0]
    assert ms["revision"] == "M1-r1" and ms["outcome_id"] == "O1"
    ac = ms["tasks"][0]["acceptance_criteria"][0]
    assert ac == {"id": "AC-a", "text": "AC-a holds"}


def test_ac1_architect_output_binding_mismatch_fails(env, tmp_path):
    """AC-1/AC-R3: a plan bound to another goal revision fails the
    architect attempt through the scheduler's own path — the contract
    check runs before the attempt can be marked completed."""
    _setup(env)
    plan = _plan_doc([_task("T-1")], goal_rev="G9")
    env.runner.collect = _queued(env, json.dumps(plan))
    out = _run(env, tmp_path)
    assert out["outcome"] == "failed" and out["stage"] == "architect"
    assert out["error"] == "no_structured_output"
    assert "binding_mismatch" in out["detail"]
    assert helpers.task_row(env, "T-1") is None
    att = helpers.attempt_row(env, out["architect_attempt"])
    assert att["state"] == "failed"
    assert helpers.free_account_slots(env, "arch-1") == 1
    assert len(_handles(env)) == 1          # no critic round


def test_ac1_architect_unusable_output_fails(env, tmp_path):
    """AC-1/AC-R2: non-JSON architect output -> no_structured_output,
    nothing proposed."""
    _setup(env)
    env.runner.collect = _queued(env, "sorry, cannot plan that")
    out = _run(env, tmp_path)
    assert out["outcome"] == "failed" and out["stage"] == "architect"
    assert out["error"] == "no_structured_output"
    n = env.conn.execute(
        "SELECT COUNT(*) FROM tasks WHERE task_id LIKE 'T-%'"
    ).fetchone()[0]
    assert n == 0
    assert len(_handles(env)) == 1


def test_ac1_no_architect_account_fails_closed(env, tmp_path):
    """AC-1: without a granted architect there is no plan at all."""
    helpers.make_project(env, "p1")
    out = _run(env, tmp_path)
    assert out["outcome"] == "failed" and out["error"] == "no_account"


@pytest.mark.parametrize("deps", [["proj-x:T-9"], ["T-ghost"]])
def test_ac1_plan_rejects_bad_dependencies(env, tmp_path, deps):
    """AC-1/AC-R3: validate_dependencies rejects cross-project/unknown
    deps INSIDE the round — the architect attempt fails through the
    scheduler path with no tasks created, never a bare Conflict."""
    _setup(env)
    plan = _plan_doc([_task("T-1", deps=deps)])
    env.runner.collect = _queued(env, json.dumps(plan))
    out = _run(env, tmp_path)
    assert out["outcome"] == "failed" and out["stage"] == "architect"
    assert out["error"] == "no_structured_output"
    assert helpers.task_row(env, "T-1") is None
    att = helpers.attempt_row(env, out["architect_attempt"])
    assert att["state"] == "failed"
    assert helpers.free_account_slots(env, "arch-1") == 1
    assert _free_worker_slots(env) == 2


def test_ac1_plan_rejects_dependency_cycle(env, tmp_path):
    """AC-1/AC-R3: an intra-plan dep cycle invalidates the contract —
    same fail-closed surface as unknown deps."""
    _setup(env)
    plan = _plan_doc([_task("T-1", deps=("T-2",)),
                      _task("T-2", deps=("T-1",))])
    env.runner.collect = _queued(env, json.dumps(plan))
    out = _run(env, tmp_path)
    assert out["outcome"] == "failed" and out["stage"] == "architect"
    assert out["error"] == "no_structured_output"
    assert helpers.task_row(env, "T-1") is None
    assert helpers.task_row(env, "T-2") is None
    att = helpers.attempt_row(env, out["architect_attempt"])
    assert att["state"] == "failed"


def test_goal_file_must_exist(env, tmp_path):
    _setup(env)
    with pytest.raises(ScopePilotError):
        planner.run_plan(
            env.conn, project_id="p1",
            goal_file=str(tmp_path / "missing.md"),
            runners={"fake": env.runner}, clock=env.clock,
            data_dir=env.data_dir)


# --- AC-R: result-file contract (D-139) ---------------------------------

def test_ac_r1_packet_carries_result_path_outside_repos(env, tmp_path):
    """AC-R1: the packet carries a per-attempt result_path under the
    coordinator data dir — outside every repo — and the prompt directs
    the agent to write exactly one JSON object there."""
    _setup(env)
    plan = _plan_doc([_task("T-1")])
    env.runner.collect = _queued(env, json.dumps(plan),
                                 json.dumps(_verdict_doc()))
    packets = _capture_packets(env)
    out = _run(env, tmp_path)
    assert out["outcome"] == "planned"
    assert len(packets) == 2
    results_dir = os.path.join(os.path.abspath(env.data_dir),
                               "plan-results")
    for i, pkt in enumerate(packets):
        rp = pkt["result_path"]
        assert os.path.dirname(rp) == results_dir
        assert os.path.isabs(rp)
        assert not any(seg in rp for seg in ("/repos/", "/workdirs/",
                                             "/inbox/"))
        assert rp.endswith(".json")
        # the packet's own attempt owns the file
        assert pkt["attempt_id"] in os.path.basename(rp)
        # the prompt instructs the one-JSON-object contract
        assert rp in pkt["prompt"]
        assert "one JSON object" in pkt["prompt"]
    assert packets[0]["attempt_id"] == out["architect_attempt"]
    assert packets[1]["attempt_id"] == out["critic_attempt"]


def test_ac_r2_result_file_unit(tmp_path):
    """AC-R2 unit: _read_result_file bounds at 1 MiB, requires one
    strict JSON object and schema validity; every defect is
    no_structured_output."""
    missing = str(tmp_path / "none.json")
    r = planner._read_result_file(missing, "critic")
    assert r.error == "no_structured_output" and "missing" in r.detail

    empty = tmp_path / "empty.json"
    empty.write_text("")
    r = planner._read_result_file(str(empty), "critic")
    assert r.error == "no_structured_output" and "empty" in r.detail

    big = tmp_path / "big.json"
    big.write_bytes(b" " * (planner.RESULT_FILE_MAX_BYTES + 1))
    r = planner._read_result_file(str(big), "critic")
    assert r.error == "no_structured_output" and "MiB" in r.detail

    prose = tmp_path / "prose.json"
    prose.write_text('note: {"a": 1} trailing')
    r = planner._read_result_file(str(prose), "critic")
    assert r.error == "no_structured_output"
    assert r.detail.startswith("not_json")

    two = tmp_path / "two.json"
    two.write_text('{"a": 1} {"b": 2}')
    r = planner._read_result_file(str(two), "critic")
    assert r.error == "no_structured_output"

    nonobj = tmp_path / "arr.json"
    nonobj.write_text("[1, 2, 3]")
    r = planner._read_result_file(str(nonobj), "critic")
    assert r.error == "no_structured_output"

    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"schema_version": 1}))   # missing fields
    r = planner._read_result_file(str(bad), "critic")
    assert r.error == "no_structured_output"
    assert r.detail.startswith("schema_invalid")

    ok = tmp_path / "ok.json"
    ok.write_text(json.dumps(_verdict_doc()))
    r = planner._read_result_file(str(ok), "critic")
    assert r.ok and r.doc["verdict"] == "PASS"


def test_ac_r2_stdout_output_is_never_a_channel(env, tmp_path):
    """AC-R1/R3: collect/inspect 'output' carrying a valid plan is
    IGNORED — without a result file the round fails closed as
    no_structured_output."""
    _setup(env)
    plan = _plan_doc([_task("T-1")])

    def collect(handle):
        return {"outcome": "completed", "handle": handle,
                "output": json.dumps(plan)}
    env.runner.collect = collect
    env.runner.inspect = lambda handle: {"output": json.dumps(plan)}
    out = _run(env, tmp_path)
    assert out["outcome"] == "failed" and out["stage"] == "architect"
    assert out["error"] == "no_structured_output"
    assert helpers.task_row(env, "T-1") is None
    att = helpers.attempt_row(env, out["architect_attempt"])
    assert att["state"] == "failed"


def test_ac_r2_oversize_result_file_fails_closed(env, tmp_path):
    """AC-R2 integration: an agent writing past the 1 MiB bound fails
    the round closed through the scheduler's own path."""
    _setup(env)
    paths = _result_paths(env)

    def collect(handle):
        att = _handles(env)[handle]["attempt_id"]
        with open(paths[att], "w") as f:
            f.write(" " * (planner.RESULT_FILE_MAX_BYTES + 1))
        return {"outcome": "completed", "handle": handle}
    env.runner.collect = collect
    out = _run(env, tmp_path)
    assert out["outcome"] == "failed" and out["stage"] == "architect"
    assert out["error"] == "no_structured_output"
    att = helpers.attempt_row(env, out["architect_attempt"])
    assert att["state"] == "failed"
    assert helpers.free_account_slots(env, "arch-1") == 1


def test_ac_r3_missing_result_file_fails_attempt(env, tmp_path):
    """AC-R3 integration: a completed round whose agent never wrote the
    result file fails the attempt through the scheduler's own path —
    no tasks, both slot classes released."""
    _setup(env)
    env.runner.collect = lambda handle: {"outcome": "completed",
                                         "handle": handle}
    out = _run(env, tmp_path)
    assert out["outcome"] == "failed" and out["stage"] == "architect"
    assert out["error"] == "no_structured_output"
    att = helpers.attempt_row(env, out["architect_attempt"])
    assert att["state"] == "failed"
    assert helpers.free_account_slots(env, "arch-1") == 1
    assert _free_worker_slots(env) == 2


def test_ac_r3_contract_checks_unit(env):
    """AC-R3 unit: _architect_check binds subject and materializes the
    whole contract atomically — a misbound doc and each invalid
    dependency shape yield a detail with NOTHING created; a valid plan
    yields None and leaves every task 'deferred'. _critic_check binds
    the verdict to project/gate/subject."""
    _setup(env)
    project = _project(env)
    check = planner._architect_check(
        env.conn, project, policy=planner.policy_mod.load_policy(),
        clock=env.clock)

    def arch_res(doc):
        # the check sees the schema-validated doc (defaults applied),
        # exactly what _read_result_file returns in a round
        return planner.outputs.Result(
            "architect", "plan",
            doc=planner.schemas.validate("plan", doc))

    bad = check(arch_res(_plan_doc([_task("T-1")], goal_rev="G9")))
    assert bad.startswith("binding_mismatch:")
    assert helpers.task_row(env, "T-1") is None
    for doc in (_plan_doc([_task("T-1", deps=("proj-x:T-9",))]),
                _plan_doc([_task("T-1", deps=("T-ghost",))]),
                _plan_doc([_task("T-1", deps=("T-2",)),
                           _task("T-2", deps=("T-1",))])):
        assert check(arch_res(doc)).startswith("invalid_contract:")
        assert helpers.task_row(env, "T-1") is None
        assert helpers.task_row(env, "T-2") is None
    good = check(arch_res(_plan_doc([_task("T-2", deps=("T-1",)),
                                     _task("T-1")])))
    assert good is None
    assert helpers.task_row(env, "T-1")["status"] == "deferred"
    assert helpers.task_row(env, "T-2")["status"] == "deferred"

    ccheck = planner._critic_check(project, "M1-r1")
    vres = planner.outputs.Result("critic", "critic_verdict",
                                  doc=_verdict_doc(subject="WRONG"))
    assert ccheck(vres).startswith("binding_mismatch:")
    vres = planner.outputs.Result("critic", "critic_verdict",
                                  doc=_verdict_doc())
    assert ccheck(vres) is None


def test_ac_r3_invalid_outputs_fail_attempts_via_scheduler(env, tmp_path):
    """AC-R3 integration: unusable result files fail each role attempt
    through the scheduler's own resolution — fence bumped, slots
    released, usage recorded, no work created or released."""
    _setup(env)
    plan = _plan_doc([_task("T-1")])
    env.runner.collect = _queued(env, json.dumps(plan), "{broken json")
    out = _run(env, tmp_path)
    assert out["outcome"] == "held" and out["reason"] == "no_structured_output"
    assert helpers.task_row(env, "T-1")["status"] == "deferred"
    att = helpers.attempt_row(env, out["critic_attempt"])
    assert att["state"] == "failed"
    # released by the scheduler path: both slot classes free
    assert helpers.free_account_slots(env, "crit-1") == 1
    assert _free_worker_slots(env) == 2
    assert helpers.task_row(env, "plan-p1-critic")["status"] == "deferred"
    use = env.conn.execute(
        "SELECT 1 FROM usage_records WHERE attempt_id=?",
        (att["attempt_id"],)).fetchone()
    assert use is not None


# --- AC-2: exactly one critic round; scoped holds; minor findings -------

def test_ac2_critical_finding_holds_only_cited_task(env, tmp_path):
    """AC-2: PASS + P1 finding citing T-1 -> T-1 held, T-2 eligible;
    the P3 finding attaches to its task as a receipt event."""
    _setup(env)
    plan = _plan_doc([_task("T-1"), _task("T-2")])
    findings = [_finding("F1", "P1", rule="T-1 boundary leak"),
                _finding("F2", "P3", rule="AC-T-2 wording vague")]
    env.runner.collect = _queued(
        env, json.dumps(plan),
        json.dumps(_verdict_doc(findings=findings)))
    out = _run(env, tmp_path)
    assert out["outcome"] == "partial"
    assert out["held"] == ["T-1"] and out["eligible"] == ["T-2"]
    assert helpers.task_row(env, "T-1")["status"] == "deferred"
    assert helpers.task_row(env, "T-2")["status"] == "eligible"
    held_ev = _events(env, "plan.task_held")[0]
    assert json.loads(held_ev[0])["finding_ids"] == ["F1"]
    att = _events(env, "plan.finding_attached")
    assert len(att) == 1
    payload = json.loads(att[0][0])
    assert payload["task_id"] == "T-2" and payload["finding_id"] == "F2"


def test_ac2_shared_criterion_id_holds_all_declaring_tasks(env, tmp_path):
    """F7 regression: two tasks declaring AC-1 — a P1 finding citing
    AC-1 holds BOTH tasks, not just the last one mapped."""
    _setup(env)
    plan = _plan_doc([_task("T-1", acs=("AC-1",)),
                      _task("T-2", acs=("AC-1",)),
                      _task("T-3", acs=("AC-9",))])
    findings = [_finding("F1", "P1", rule="AC-1 untestable as written")]
    env.runner.collect = _queued(
        env, json.dumps(plan),
        json.dumps(_verdict_doc(findings=findings)))
    out = _run(env, tmp_path)
    assert out["held"] == ["T-1", "T-2"] and out["eligible"] == ["T-3"]
    for tid in ("T-1", "T-2"):
        assert helpers.task_row(env, tid)["status"] == "deferred"
    assert helpers.task_row(env, "T-3")["status"] == "eligible"


def test_ac2_unscoped_critical_finding_holds_all(env, tmp_path):
    """AC-2: a blocking finding naming no task cannot be scoped."""
    _setup(env)
    plan = _plan_doc([_task("T-1"), _task("T-2", deps=("T-1",))])
    findings = [_finding("F1", "P1",
                         rule="milestone lacks outcome coverage")]
    env.runner.collect = _queued(
        env, json.dumps(plan),
        json.dumps(_verdict_doc(findings=findings)))
    out = _run(env, tmp_path)
    assert out["outcome"] == "held"
    assert out["held"] == ["T-1", "T-2"]
    for tid in ("T-1", "T-2"):
        assert helpers.task_row(env, tid)["status"] == "deferred"


def test_ac2_changes_required_scoped_finding_holds_only_cited(env, tmp_path):
    """F5 regression: CHANGES_REQUIRED with a P1 scoped to T-1 holds
    ONLY T-1 — the verdict label does not widen the hold."""
    _setup(env)
    plan = _plan_doc([_task("T-1"), _task("T-2")])
    findings = [_finding("F1", "P1", rule="T-1 scope leak")]
    env.runner.collect = _queued(
        env, json.dumps(plan),
        json.dumps(_verdict_doc(verdict="CHANGES_REQUIRED",
                                findings=findings)))
    out = _run(env, tmp_path)
    assert out["verdict"] == "CHANGES_REQUIRED"
    assert out["held"] == ["T-1"] and out["eligible"] == ["T-2"]
    assert helpers.task_row(env, "T-1")["status"] == "deferred"
    assert helpers.task_row(env, "T-2")["status"] == "eligible"
    assert len(_handles(env)) == 2          # exactly one critic round


@pytest.mark.parametrize("verdict", ["CHANGES_REQUIRED", "INCONCLUSIVE"])
def test_ac2_nonpass_verdict_without_blockers_executes(env, tmp_path,
                                                   verdict):
    """A2 (owner ruling): a verdict with zero critical blockers
    executes — the verdict label alone holds nothing."""
    _setup(env)
    plan = _plan_doc([_task("T-1"), _task("T-2")])
    env.runner.collect = _queued(
        env, json.dumps(plan), json.dumps(_verdict_doc(verdict=verdict)))
    out = _run(env, tmp_path)
    assert out["outcome"] == "planned" and out["held"] == []
    for tid in ("T-1", "T-2"):
        assert helpers.task_row(env, tid)["status"] == "eligible"
    assert len(_handles(env)) == 2          # exactly one critic round


# --- AC-D: shared deadline bounds everything -----------------------------

def test_ac_d1_collect_over_budget_quarantines_and_holds(env, tmp_path):
    """AC-D1/AC-S3: the critic attempt outlives the shared budget with
    the child possibly still running -> quarantined with BOTH slots
    held; reconcile then cancel-verifies and releases it. All work
    stays held unreviewed."""
    _setup(env)
    plan = _plan_doc([_task("T-1"), _task("T-2")])
    paths = _result_paths(env)
    calls = []

    def collect(handle):
        calls.append(handle)
        if len(calls) == 1:
            _emit(env, paths, handle, json.dumps(plan))
            return {"outcome": "completed", "handle": handle}
        env.clock.advance(400)
        return {"outcome": "unknown"}
    env.runner.collect = collect
    out = _run(env, tmp_path)
    assert out["outcome"] == "held" and out["reason"] == "budget_exceeded"
    handles = _handles(env)
    assert len(handles) == 2
    att = helpers.attempt_row(env, out["critic_attempt"])
    assert att["state"] == "quarantined"
    # no premature release: BOTH slot holds are kept until evidence
    assert helpers.free_account_slots(env, "crit-1") == 0
    assert _free_worker_slots(env) == 1
    assert helpers.task_row(env, "plan-p1-critic")["status"] == "deferred"
    for tid in ("T-1", "T-2"):
        assert helpers.task_row(env, tid)["status"] == "deferred"
    # reconcile resolves the quarantine on probe + cancel evidence
    rep = scheduler.reconcile(env.conn, {"fake": env.runner},
                              now=env.clock.now())
    assert att["attempt_id"] in rep["released"]
    assert helpers.attempt_row(env, att["attempt_id"])["state"] == "stopped"
    assert helpers.free_account_slots(env, "crit-1") == 1
    assert _free_worker_slots(env) == 2


def test_ac_d2_late_terminal_result_is_ignored(env, tmp_path):
    """AC-D2/F4: a critic verdict completing after the task deadline is
    ignored — round reports budget_exceeded, plan.late_result is
    logged, no verdict is recorded and every task stays ineligible."""
    _setup(env)
    plan = _plan_doc([_task("T-1"), _task("T-2")])
    paths = _result_paths(env)

    def collect(handle):
        if not hasattr(collect, "done"):
            collect.done = True
            _emit(env, paths, handle, json.dumps(plan))
            return {"outcome": "completed", "handle": handle}
        env.clock.advance(400)
        _emit(env, paths, handle, json.dumps(_verdict_doc()))
        return {"outcome": "completed", "handle": handle}
    env.runner.collect = collect
    out = _run(env, tmp_path)
    assert out["outcome"] == "held" and out["reason"] == "budget_exceeded"
    [ev] = _events(env, "plan.late_result")
    payload = json.loads(ev[0])
    assert payload["task_id"] == "plan-p1-critic"
    assert set(payload["held"]) == {"T-1", "T-2"}
    assert env.conn.execute(
        "SELECT COUNT(*) FROM verdicts").fetchone()[0] == 0
    for tid in ("T-1", "T-2"):
        assert helpers.task_row(env, tid)["status"] == "deferred"


def test_ac_d2_deadline_inside_disposition_releases_nothing(
        env, tmp_path, monkeypatch):
    """AC-D2/F4: the deadline gate covers verdict recording AND task
    disposition — a verdict that becomes late while being recorded
    still leaves every task ineligible."""
    _setup(env)
    plan = _plan_doc([_task("T-1"), _task("T-2")])
    env.runner.collect = _queued(env, json.dumps(plan),
                                 json.dumps(_verdict_doc()))
    orig = planner.gates.record_verdict

    def slow_record(*a, **kw):
        env.clock.advance(400)        # deadline passes mid-recording
        return orig(*a, **kw)
    monkeypatch.setattr(planner.gates, "record_verdict", slow_record)
    out = _run(env, tmp_path)
    assert out["outcome"] == "held" and out["reason"] == "budget_exceeded"
    assert out["held"] == ["T-1", "T-2"]
    for tid in ("T-1", "T-2"):
        assert helpers.task_row(env, tid)["status"] == "deferred"
    evs = _events(env, "plan.late_result")
    assert evs and json.loads(evs[-1][0])["stage"] == "disposition"


def test_ac_d1_blocked_provider_call_times_out(env, tmp_path):
    """AC-D1: a collect that never returns cannot outlive the shared
    budget — the call is abandoned at the bound, the child cancelled
    and verified dead (slots released), tasks held."""
    _setup(env)
    plan = _plan_doc([_task("T-1")])
    paths = _result_paths(env)
    blocker = threading.Event()
    calls = []

    def collect(handle):
        calls.append(handle)
        if len(calls) == 1:
            _emit(env, paths, handle, json.dumps(plan))
            return {"outcome": "completed", "handle": handle}
        blocker.wait(30)
        return {"outcome": "completed", "handle": handle}
    env.runner.collect = collect
    try:
        out = _run(env, tmp_path, budget_seconds=0.3, poll_seconds=0.01)
    finally:
        blocker.set()
    assert out["outcome"] == "held"
    assert out["reason"] == "budget_exceeded"
    assert helpers.task_row(env, "T-1")["status"] == "deferred"
    att = helpers.attempt_row(env, out["critic_attempt"])
    assert att["state"] == "stopped"      # cancel verified -> released
    assert helpers.free_account_slots(env, "crit-1") == 1
    assert _free_worker_slots(env) == 2


def test_ac_d1_runner_calls_capped_by_policy_timeout(env, tmp_path):
    """AC-D1: the runner timeout is min(remaining deadline, policy
    timeout) — a policy attempt_seconds_limit far below the 300s
    budget still abandons the blocked call quickly."""
    _setup(env)
    env.conn.execute(
        "UPDATE projects SET policy=? WHERE project_id='p1'",
        (json.dumps({"attempt_seconds_limit": 0.5}),))
    plan = _plan_doc([_task("T-1")])
    paths = _result_paths(env)
    blocker = threading.Event()
    calls = []

    def collect(handle):
        calls.append(handle)
        if len(calls) == 1:
            _emit(env, paths, handle, json.dumps(plan))
            return {"outcome": "completed", "handle": handle}
        blocker.wait(60)
        return {"outcome": "completed", "handle": handle}
    env.runner.collect = collect
    started = time.monotonic()
    try:
        out = _run(env, tmp_path)
    finally:
        blocker.set()
    elapsed = time.monotonic() - started
    assert out["outcome"] == "held" and out["reason"] == "budget_exceeded"
    assert elapsed < 30          # the 0.5s policy cap fired, not 300s
    att = helpers.attempt_row(env, out["critic_attempt"])
    assert att["state"] == "stopped"
    assert helpers.task_row(env, "T-1")["status"] == "deferred"


def test_ac_d1_start_bounded_by_deadline(env, tmp_path):
    """AC-D1: runner.start is bounded too — a spawn call still live at
    the bound is abandoned, and the attempt quarantines (the start is
    in flight, never 'never launched')."""
    _setup(env)
    gate = threading.Event()
    orig_start = env.runner.start

    def start(packet):
        gate.wait(10)
        return orig_start(packet)
    env.runner.start = start
    try:
        out = _run(env, tmp_path, budget_seconds=0.3, poll_seconds=0.01)
    finally:
        gate.set()
    assert out["outcome"] == "failed" and out["stage"] == "architect"
    assert out["error"] == "launch_quarantined"
    att = helpers.attempt_row(env, out["architect_attempt"])
    assert att["state"] == "quarantined"
    assert helpers.free_account_slots(env, "arch-1") == 0
    assert _free_worker_slots(env) == 1
    # durable evidence distinguishes 'start in flight' from 'never
    # launched' after a real restart
    [ev] = _events(env, "attempt.launch_quarantined")
    assert "in flight" in json.loads(ev[0])["error"]


def test_ac2_critic_unusable_output_holds_all(env, tmp_path):
    """AC-2/AC-R3: one unusable critic round -> nothing proceeds
    unreviewed."""
    _setup(env)
    plan = _plan_doc([_task("T-1")])
    env.runner.collect = _queued(env, json.dumps(plan), "not a verdict")
    out = _run(env, tmp_path)
    assert out["outcome"] == "held" \
        and out["reason"] == "no_structured_output"
    assert helpers.task_row(env, "T-1")["status"] == "deferred"


# --- fail-closed pending review (F1) -------------------------------------

def test_collect_exception_quarantines_and_holds(env, tmp_path):
    """F1/F2 regression: a provider error mid-collect leaves the child
    fate unknown -> quarantined attempt, BOTH slots held, tasks
    deferred."""
    _setup(env)
    plan = _plan_doc([_task("T-1"), _task("T-2")])
    paths = _result_paths(env)
    calls = []

    def collect(handle):
        calls.append(handle)
        if len(calls) == 1:
            _emit(env, paths, handle, json.dumps(plan))
            return {"outcome": "completed", "handle": handle}
        raise RuntimeError("provider connection lost")
    env.runner.collect = collect
    out = _run(env, tmp_path)
    assert out["outcome"] == "held" and out["reason"] == "collect_failed"
    att = helpers.attempt_row(env, out["critic_attempt"])
    assert att["state"] == "quarantined"
    # no premature release: the account AND worker slots stay bound
    assert helpers.free_account_slots(env, "crit-1") == 0
    assert _free_worker_slots(env) == 1
    assert helpers.task_row(env, "plan-p1-critic")["status"] == "deferred"
    for tid in ("T-1", "T-2"):
        assert helpers.task_row(env, tid)["status"] == "deferred"


def test_verdict_recording_error_holds_all(env, tmp_path, monkeypatch):
    """F1 regression: an exception while recording the verdict must not
    leave tasks available — they stay held with a blocker event."""
    _setup(env)
    plan = _plan_doc([_task("T-1"), _task("T-2")])
    env.runner.collect = _queued(env, json.dumps(plan),
                                 json.dumps(_verdict_doc()))

    def boom(**kw):
        raise RuntimeError("db write blew up")
    monkeypatch.setattr(planner.gates, "record_verdict", boom)
    out = _run(env, tmp_path)
    assert out["outcome"] == "held"
    assert out["reason"].startswith("review_error:")
    for tid in ("T-1", "T-2"):
        assert helpers.task_row(env, tid)["status"] == "deferred"
    assert _events(env, "plan.review_blocked")


def test_plan_approve_cannot_preempt_review(env, tmp_path):
    """F1 regression: `plan approve` racing the critic round cannot
    promote pending-review tasks — they were never 'proposed'."""
    _setup(env)
    plan = _plan_doc([_task("T-1"), _task("T-2")])
    paths = _result_paths(env)
    approved = []

    def collect(handle):
        if not hasattr(collect, "done"):
            collect.done = True
            _emit(env, paths, handle, json.dumps(plan))
            return {"outcome": "completed", "handle": handle}
        # concurrent approval mid-review over a second connection
        # (collect runs in the bounded worker thread): no 'proposed'
        # rows exist to promote
        from scopepilot.db import connect
        conn2 = connect(env.data_dir)
        try:
            approved.extend(contracts.approve_plan(
                conn2, "p1", milestone_revision="M1-r1",
                now=env.clock.now()))
        finally:
            conn2.close()
        _emit(env, paths, handle, json.dumps(_verdict_doc()))
        return {"outcome": "completed", "handle": handle}
    env.runner.collect = collect
    out = _run(env, tmp_path)
    assert approved == []                 # nothing promotable
    assert out["outcome"] == "planned"
    for tid in ("T-1", "T-2"):
        assert helpers.task_row(env, tid)["status"] == "eligible"


# --- ordinary-attempt launch/failure paths (D-43 F2/F3/F8, AC-S3) --------

def test_start_failure_probe_never_releases(env, tmp_path):
    """F2/AC-S3: runner.start raised and probe says the child never
    existed — scheduler._resolve_start_error releases via
    _fail_launch."""
    _setup(env)
    with open(env.runner.state_path, "w") as f:
        json.dump({"handles": {}}, f)     # lets probe answer 'never'
    env.runner.fail_next_start()
    out = _run(env, tmp_path)
    assert out["outcome"] == "failed" and out["stage"] == "architect"
    assert out["error"] == "start_failed"
    att = helpers.attempt_row(env, out["architect_attempt"])
    assert att["state"] == "failed"
    assert helpers.free_account_slots(env, "arch-1") == 1
    assert _free_worker_slots(env) == 2


def test_start_failure_ambiguous_quarantines(env, tmp_path):
    """F2/AC-S3: runner.start raised while probe sees a live child
    whose cancel cannot be verified -> _resolve_start_error
    quarantines and BOTH reservation slots stay held."""
    _setup(env)
    env.runner.fail_next_start()
    env.runner.probe = lambda attempt_id: "launched"
    env.runner.handle_for = lambda attempt_id: "ghost-handle"

    def bad_cancel(handle):
        raise RuntimeError("cannot verify termination")
    env.runner.cancel = bad_cancel
    out = _run(env, tmp_path)
    assert out["outcome"] == "failed" and out["stage"] == "architect"
    assert out["error"] == "launch_quarantined"
    att = helpers.attempt_row(env, out["architect_attempt"])
    assert att["state"] == "quarantined"
    assert helpers.free_account_slots(env, "arch-1") == 0
    assert _free_worker_slots(env) == 1
    assert helpers.task_row(env, "plan-p1-architect")["status"] == "deferred"


def test_ac_s3_in_flight_start_reaped_not_untracked(env, tmp_path):
    """AC-S3/F2: runner.start still running past its bound -> the
    attempt quarantines (not released); when the late spawn lands the
    reaper claims the handle and cancel-verifies the child so it can
    never run untracked."""
    _setup(env)
    gate = threading.Event()
    orig_start = env.runner.start

    def start(packet):
        gate.wait(30)
        return orig_start(packet)
    env.runner.start = start
    try:
        out = _run(env, tmp_path, budget_seconds=0.3, poll_seconds=0.01)
    finally:
        gate.set()
    assert out["outcome"] == "failed"
    assert out["error"] == "launch_quarantined"
    att = helpers.attempt_row(env, out["architect_attempt"])
    assert att["state"] == "quarantined"
    assert helpers.free_account_slots(env, "arch-1") == 0
    assert _free_worker_slots(env) == 1
    # the abandoned start completes the spawn; the reaper must claim
    # and cancel-verify the late child
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        handles = _handles(env)
        if handles and all(h["status"] == "cancelled"
                           for h in handles.values()):
            break
        time.sleep(0.05)
    assert handles, "late start never persisted a handle"
    [h] = handles.values()
    assert h["status"] == "cancelled"
    # reconcile then resolves the quarantined attempt on evidence
    rep = scheduler.reconcile(env.conn, {"fake": env.runner},
                              now=env.clock.now())
    assert att["attempt_id"] in rep["released"]
    assert helpers.attempt_row(env, att["attempt_id"])["state"] == "stopped"
    assert helpers.free_account_slots(env, "arch-1") == 1
    assert _free_worker_slots(env) == 2


def test_ac_s3_reconcile_during_in_flight_start_holds_slots(env, tmp_path):
    """AC-S3/F2 integration: runner.start blocks inside the bounded
    wrapper; the planner abandons it and quarantines. A reconcile that
    probes 'never' WHILE the spawn is still in flight must NOT release
    either slot — the spawn can still land. Once it lands and is
    verified dead, reconcile releases both holds."""
    _setup(env)
    with open(env.runner.state_path, "w") as f:
        json.dump({"handles": {}}, f)     # probe -> 'never'
    gate = threading.Event()
    orig_start = env.runner.start

    def start(packet):
        gate.wait(30)
        return orig_start(packet)
    env.runner.start = start
    out = _run(env, tmp_path, budget_seconds=0.3, poll_seconds=0.01)
    try:
        assert out["error"] == "launch_quarantined"
        att = helpers.attempt_row(env, out["architect_attempt"])
        assert att["state"] == "quarantined"
        # the abandoned inner spawn is still blocked — registered as
        # in flight, so 'never' is not release evidence yet
        assert scheduler.start_in_flight(att["attempt_id"])
        rep = scheduler.reconcile(env.conn, {"fake": env.runner},
                                  now=env.clock.now())
        assert att["attempt_id"] not in rep["released"]
        assert helpers.attempt_row(env, att["attempt_id"])["state"] \
            == "quarantined"
        assert helpers.free_account_slots(env, "arch-1") == 0
        assert _free_worker_slots(env) == 1
    finally:
        gate.set()
    # the late spawn lands; the reaper claims and cancel-verifies it
    deadline = time.monotonic() + 10
    handles = {}
    while time.monotonic() < deadline:
        handles = _handles(env)
        if handles and all(h["status"] == "cancelled"
                           for h in handles.values()):
            break
        time.sleep(0.05)
    assert handles, "late start never persisted a handle"
    [h] = handles.values()
    assert h["status"] == "cancelled"
    # in-flight cleared, probe is trustworthy again — reconcile
    # releases both holds on verified termination
    assert not scheduler.start_in_flight(att["attempt_id"])
    rep = scheduler.reconcile(env.conn, {"fake": env.runner},
                              now=env.clock.now())
    assert att["attempt_id"] in rep["released"]
    assert helpers.free_account_slots(env, "arch-1") == 1
    assert _free_worker_slots(env) == 2


def test_ac_s3_cancel_return_alone_is_not_proof(env, tmp_path):
    """AC-S3/F11: a cancel that returns successfully but leaves the
    child running is NOT termination evidence — the attempt stays
    quarantined with both slots until real evidence arrives."""
    _setup(env)
    plan = _plan_doc([_task("T-1")])
    paths = _result_paths(env)
    calls = []
    real_cancel = env.runner.cancel

    def collect(handle):
        calls.append(handle)
        if len(calls) == 1:
            _emit(env, paths, handle, json.dumps(plan))
            return {"outcome": "completed", "handle": handle}
        env.clock.advance(400)
        return {"outcome": "unknown"}

    def lying_cancel(handle):
        return None                 # returns OK; child keeps running
    env.runner.collect = collect
    env.runner.cancel = lying_cancel
    out = _run(env, tmp_path)
    assert out["outcome"] == "held" and out["reason"] == "budget_exceeded"
    att = helpers.attempt_row(env, out["critic_attempt"])
    assert att["state"] == "quarantined"
    assert helpers.free_account_slots(env, "crit-1") == 0
    assert _free_worker_slots(env) == 1
    # with real cancellation evidence reconcile can release
    env.runner.cancel = real_cancel
    rep = scheduler.reconcile(env.conn, {"fake": env.runner},
                              now=env.clock.now())
    assert att["attempt_id"] in rep["released"]
    assert helpers.free_account_slots(env, "crit-1") == 1
    assert _free_worker_slots(env) == 2


def test_account_slot_reservation_is_atomic(env, tmp_path):
    """D-43/F3: scheduler.reserve claims the slot inside ONE tx — an
    exhausted account aborts the whole reservation: no attempt row, no
    leftover eligible plan task, nothing spawned."""
    _setup(env)
    env.conn.execute(
        "INSERT INTO attempts (attempt_id, project_id, task_id,"
        " task_revision, role, backend, state, created_at, updated_at)"
        " VALUES ('filler', 'p1', 'T-x', 1, 'worker', 'fake', 'running',"
        " '0', '0')")
    env.conn.execute(
        "UPDATE account_slots SET attempt_id='filler'"
        " WHERE account_id='arch-1' AND ordinal=0")
    out = _run(env, tmp_path)
    assert out["outcome"] == "failed" and out["stage"] == "architect"
    assert out["error"] == "no_account"   # pool-empty on full capacity
    n = env.conn.execute(
        "SELECT COUNT(*) FROM tasks WHERE task_id LIKE 'plan-%'"
    ).fetchone()[0]
    assert n == 0                         # task row rolled back too
    assert len(_handles(env)) == 0        # nothing ever spawned
    held = env.conn.execute(
        "SELECT attempt_id FROM account_slots WHERE account_id='arch-1'"
        " AND ordinal=0").fetchone()
    assert held[0] == "filler"            # first hold untouched


def test_double_reserve_fails_closed_on_capacity(env, tmp_path):
    """F3/concurrency: a second reservation against the same capacity-1
    account fails atomically without disturbing the first hold."""
    _setup(env)
    attempt, _, _ = _reserve(env)
    with pytest.raises(Conflict):
        _reserve(env)
    # the first reservation keeps its account slot untouched
    assert helpers.free_account_slots(env, "arch-1") == 0
    held = env.conn.execute(
        "SELECT attempt_id FROM account_slots WHERE attempt_id=?",
        (attempt["attempt_id"],)).fetchone()
    assert held[0] == attempt["attempt_id"]


def test_spawned_pending_attempt_reattaches(env, tmp_path):
    """F3: crash between runner.start and the handle claim — the
    durable pending intent lets reconcile probe and reattach the
    orphan as a managed running attempt (keeps BOTH slots)."""
    _setup(env)
    attempt, _, _ = _reserve(env)
    env.runner.start({"attempt_id": attempt["attempt_id"]})
    rep = scheduler.reconcile(env.conn, {"fake": env.runner},
                              now=env.clock.now())
    assert attempt["attempt_id"] in rep["reattached"]
    row = helpers.attempt_row(env, attempt["attempt_id"])
    assert row["state"] == "running" and row["external_handle"]
    intent = env.conn.execute(
        "SELECT status FROM dispatch_intents WHERE attempt_id=?",
        (attempt["attempt_id"],)).fetchone()
    assert intent[0] == "launched"


def test_stale_spawned_attempt_released_on_evidence(env, tmp_path):
    """F3: a spawned orphan whose reservation went stale (fate
    ambiguous -> quarantined) is cancel-verified by reconcile before
    the slot is released."""
    _setup(env)
    attempt, _, _ = _reserve(env)
    env.runner.start({"attempt_id": attempt["attempt_id"]})
    env.conn.execute(
        "UPDATE attempts SET state='quarantined' WHERE attempt_id=?",
        (attempt["attempt_id"],))
    rep = scheduler.reconcile(env.conn, {"fake": env.runner},
                              now=env.clock.now())
    assert attempt["attempt_id"] in rep["released"]
    row = helpers.attempt_row(env, attempt["attempt_id"])
    assert row["state"] == "stopped"
    assert helpers.free_account_slots(env, "arch-1") == 1
    assert _free_worker_slots(env) == 2


def test_orphaned_attempt_unknown_probe_quarantined(env, tmp_path):
    """F3: no probe evidence at all -> reconcile quarantines the
    attempt and keeps both slots held."""
    _setup(env)
    attempt, _, _ = _reserve(env)
    # no runner state file -> probe 'unknown': fate unverifiable
    rep = scheduler.reconcile(env.conn, {"fake": env.runner},
                              now=env.clock.now())
    assert attempt["attempt_id"] in rep["quarantined"]
    assert helpers.attempt_row(env, attempt["attempt_id"])["state"] \
        == "quarantined"
    assert helpers.free_account_slots(env, "arch-1") == 0
    assert _free_worker_slots(env) == 1


def test_stripped_quarantine_slots_restored(env, tmp_path):
    """F2/F3/F8: a quarantined plan attempt whose slots were stripped
    re-binds BOTH holds on the next reservation — scheduler's own
    _restore_pending_quarantines, no planner-local copy (D-43)."""
    _setup(env)
    attempt, _, _ = _reserve(env)
    env.conn.execute(
        "UPDATE attempts SET state='quarantined' WHERE attempt_id=?",
        (attempt["attempt_id"],))
    scheduler.release_slots(env.conn, attempt["attempt_id"])
    assert helpers.free_account_slots(env, "arch-1") == 1
    assert _free_worker_slots(env) == 2
    helpers.make_account(env, "arch-2", pools=("architects",),
                         grants=[("p1", "architect", "fake")])
    _reserve(env, account="arch-2")
    # the quarantined attempt re-bound its slots before the new reserve
    assert helpers.free_account_slots(env, "arch-1") == 0
    assert helpers.free_account_slots(env, "arch-2") == 0
    assert _free_worker_slots(env) == 0


# --- AC-P1: project-namespaced planning ids -------------------------------

def test_ac_p1_plan_task_ids_namespaced_by_project(env, tmp_path):
    """AC-P1/F10: internal planning task ids carry the project —
    plan-<project>-<role> — so planning two projects in one data dir
    yields distinct task ids and no (task_id, revision) collision."""
    _setup(env, "p1")
    helpers.make_project(env, "p2")
    gitops.init_canonical(f"{env.data_dir}/repos", "p1")  # real repo
    gitops.init_canonical(f"{env.data_dir}/repos", "p2")
    helpers.make_account(env, "arch-2", pools=("architects",),
                         grants=[("p2", "architect", "fake")])
    helpers.make_account(env, "crit-2", pools=("critics",),
                         grants=[("p2", "critic", "fake")])
    p1_plan = _plan_doc([_task("T-1")], project="p1")
    p2_plan = _plan_doc([_task("T-9")], project="p2")
    env.runner.collect = _queued(
        env, json.dumps(p1_plan), json.dumps(_verdict_doc(project="p1")),
        json.dumps(p2_plan), json.dumps(_verdict_doc(project="p2")))
    out1 = _run(env, tmp_path, project="p1")
    out2 = _run(env, tmp_path, project="p2")
    assert out1["outcome"] == "planned" and out2["outcome"] == "planned"
    ids = {r[0] for r in env.conn.execute(
        "SELECT DISTINCT task_id FROM tasks WHERE task_id LIKE 'plan-%'")}
    assert ids == {"plan-p1-architect", "plan-p1-critic",
                   "plan-p2-architect", "plan-p2-critic"}
    # each project's round is its own revision 1 — no PK collision
    for tid in ids:
        rows = env.conn.execute(
            "SELECT project_id, task_revision, status FROM tasks"
            " WHERE task_id=?", (tid,)).fetchall()
        assert len(rows) == 1 and rows[0]["task_revision"] == 1
    assert helpers.task_row(env, "T-1")["status"] == "eligible"
    assert helpers.task_row(env, "T-9")["status"] == "eligible"


def test_ac_p1_second_project_reservation_survives_first(env, tmp_path):
    """AC-P1 unit: after p1's plan-architect r1 exists, reserving p2's
    first plan-architect must not collide on the (task_id, revision)
    key."""
    _setup(env, "p1")
    helpers.make_project(env, "p2")
    helpers.make_account(env, "arch-2", pools=("architects",),
                         grants=[("p2", "architect", "fake")])
    a1, t1, r1 = _reserve(env, project="p1")
    a2, t2, r2 = _reserve(env, project="p2", account="arch-2")
    assert (t1, r1) == ("plan-p1-architect", 1)
    assert (t2, r2) == ("plan-p2-architect", 1)
    assert a1["attempt_id"] != a2["attempt_id"]


# --- A1: real adapter packet compatibility without a provider call ------

def test_acpx_adapter_accepts_plan_packet(env, tmp_path, monkeypatch):
    """A1: the scheduler-built dispatch packet for a plan role
    satisfies the real AcpxRunner contract — start/probe/cancel work
    with zero provider traffic (Popen and subprocess.run are faked),
    the role prompt is the planner's (with the result-file directive),
    and the packet carries result_path (AC-R1). Structured-output
    extraction on the real adapter stays a live gap; this pins packet
    + lifecycle compatibility."""
    pytest.importorskip("scopepilot.sandbox")
    if not shutil.which("bwrap"):
        pytest.skip("bwrap not installed")
    from scopepilot.runners import AcpxRunner

    helpers.make_project(env, "p1")
    gitops.init_canonical(f"{env.data_dir}/repos", "p1")
    helpers.make_account(env, "arch-1", pools=("architects",),
                         grants=[("p1", "architect", "acpx")])
    attempt, task_id, _ = _reserve(env, backend="acpx")
    packet = scheduler._launch_packet(env.conn, attempt)
    assert os.path.isdir(packet["cwd"])   # isolated attempt worktree

    spawned = []

    class _DeadProc:
        pid = os.getpid()

        def poll(self):
            return 0

    def fake_popen(argv, **kw):
        spawned.append(argv)
        return _DeadProc()

    def fake_run(argv, **kw):
        class R:
            stdout = "0.23.0\n" if "--version" in argv else ""
            stderr = ""
            returncode = 0 if "--version" in argv else 1
        return R()

    monkeypatch.setattr("scopepilot.runners.subprocess.Popen", fake_popen)
    monkeypatch.setattr("scopepilot.runners.subprocess.run", fake_run)
    runner = AcpxRunner(str(tmp_path / "profiles"),
                        acpx_path="/bin/true")
    rpath = str(tmp_path / "plan-results" / f"{attempt['attempt_id']}.json")
    pr = planner._PlanRunner(runner, "plan this", clock=env.clock,
                             deadline=env.clock.now() + 300,
                             cap_seconds=None, result_path=rpath)
    handle = pr.start(packet)
    assert handle == f"acpx-{attempt['attempt_id']}"
    # the sandboxed child argv targets the packet's isolated cwd and
    # the attempt-scoped acpx session
    child_argv = json.loads(spawned[0][8])
    assert "--cwd" in child_argv
    assert child_argv[child_argv.index("--cwd") + 1] == packet["cwd"]
    assert f"sp-arch-1-{attempt['attempt_id']}" in child_argv
    # the role prompt — not the generic worker instruction — was
    # written for the child, with the result-file directive (AC-R1)
    h = runner._load()["handles"][handle]
    with open(os.path.join(h["attempt_dir"], "prompt.txt")) as f:
        body = f.read()
    assert body.startswith("plan this")
    assert rpath in body and "one JSON object" in body
    assert runner.probe(attempt["attempt_id"]) == "launched"
    runner.cancel(handle)                 # verified termination
    assert runner.collect(handle)["outcome"] == "permanent_failure"
    # the live reservation + pending intent reattaches on probe
    # evidence — the scheduler's own orphan path manages it
    rep = scheduler.reconcile(env.conn, {"acpx": runner},
                              now=env.clock.now())
    assert attempt["attempt_id"] in rep["reattached"]
    assert helpers.attempt_row(env, attempt["attempt_id"])["state"] \
        == "running"
    assert _free_worker_slots(env) == 1


# --- integration: real CLI argv -> dispatch -> FakeRunner ----------------

def test_ac1_plan_cli_end_to_end(env, tmp_path, monkeypatch):
    """AC-1+AC-2+AC-R1 integration: `scopepilot plan P --goal-file F`
    through cli.main dispatches both role rounds on the fake backend,
    the agents write their result files, and the task ships eligible.
    A disposable canonical repo gives the packet a real workspace."""
    _setup(env)
    gitops.init_canonical(f"{env.data_dir}/repos", "p1")
    plan = _plan_doc([_task("T-1")])
    env.runner.collect = _queued(env, json.dumps(plan),
                                 json.dumps(_verdict_doc()))
    monkeypatch.setattr(cli, "_all_runners",
                        lambda args: {"fake": env.runner})
    rc = cli.main(["--data-dir", env.data_dir, "plan", "p1",
                   "--goal-file", _goal_file(tmp_path)])
    assert rc == 0
    assert helpers.task_row(env, "T-1")["status"] == "eligible"
    # the result files were per-attempt, under the data dir, outside
    # the canonical repo
    rdir = os.path.join(env.data_dir, "plan-results")
    assert len(os.listdir(rdir)) == 2


def test_plan_cli_run_subcommand_equivalent(env, tmp_path, monkeypatch):
    """AC-1 integration: `scopepilot plan run P --goal-file F` is the
    same grammar as the bare `plan P` form."""
    _setup(env)
    plan = _plan_doc([_task("T-1")])
    env.runner.collect = _queued(env, json.dumps(plan),
                                 json.dumps(_verdict_doc()))
    monkeypatch.setattr(cli, "_all_runners",
                        lambda args: {"fake": env.runner})
    rc = cli.main(["--data-dir", env.data_dir, "plan", "run", "p1",
                   "--goal-file", _goal_file(tmp_path)])
    assert rc == 0
    assert helpers.task_row(env, "T-1")["status"] == "eligible"
