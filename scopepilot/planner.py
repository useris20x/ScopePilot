"""M5 planner: `scopepilot plan PROJECT --goal-file F` (AC-1, AC-2).

One planning pass under a single shared 300-second wall-clock budget
(spec "Initial planning": queueing, architect and critic time all
count — including provider calls still in flight when the deadline
passes). The architect role produces the milestone plan as structured
output validated against the bundled plan schema; the validated
milestone/task/criteria contract is durable (every proposed task is a
versioned contracts.add_task row — milestone revision, task revision,
acceptance-criterion ids — and a plan.contract receipt event persists
the full validated document, criterion text included) and
contracts.add_task / validate_dependencies rejects cross-project,
unknown and cyclic dependencies.

Structured output contract (D-139 AC-R1..R3): the packet carries a
per-attempt `result_path` — <data_dir>/plan-results/<attempt>.json,
outside every repository — and the role agent writes ONE strict JSON
object there. After a 'completed' outcome the planner reads the file
bounded at 1 MiB, requires exactly one JSON object and validates it
against the role schema, then runs the role's contract check WHILE
the attempt is still unresolved: the architect check binds the plan
to the project/goal revision and materializes every proposed task
through contracts.add_task's own validate_dependencies inside ONE
transaction — unknown, cross-project and cyclic dependencies,
duplicate ids and existing revisions all roll back. Only a fully
valid contract marks the attempt 'completed'. Missing, empty,
oversize, non-JSON, schema-invalid, misbound or contract-invalid
output fails closed as 'no_structured_output': no tasks are created
and the attempt is failed through the scheduler's own path. Runner
stdout and inspect()["output"] are never parsed.

Planning attempts are ORDINARY attempts (D-43): the role's own
project-namespaced plan-<project>-<role> task contract (AC-P1) is
created and reserved through scheduler.reserve (conditional task
claim + account slot + worker slot + fence + digest-bound dispatch
intent, atomically) and launched through scheduler.launch, whose own
_fail_launch/_resolve_start_error/_resolve_orphan paths resolve every
failure mode. On timeout or an ambiguous launch the attempt is
quarantined and keeps its slots — the existing quarantine invariant;
reconcile resolves it on probe evidence. Every provider call —
including cancel and probe — is bounded by min(remaining shared
deadline, the project's authorized attempt_seconds_limit), and a slot
is released only on verified termination: the runner reporting
gone/exited/cancelled or probe 'never launched' sampled while no
in-process start is still in flight (AC-S3). The inner spawn call
runs inside scheduler.track_start, so a 'never' probe — in
_resolve_start_error or in a racing reconcile — cannot release the
reservation while the spawn may still land; and a start call
abandoned at its bound is reaped: when the late spawn completes its
handle is claimed and cancel-verified so the child cannot run
untracked. The registry is process-local: after a real coordinator
restart every in-flight start is gone with the process, so 'never'
is trustworthy evidence again (in-flight vs never-launched stays
distinguishable).

Proposed tasks are committed 'deferred' — unreachable by dispatch,
plan-approve and decision-resume — until exactly one plan critic round
dispositions them. An open P1/P2 finding holds only the tasks it cites
(by task_id or acceptance-criterion id; a criterion shared by several
tasks holds all of them) and an unscoped critical finding holds the
whole plan; a verdict carrying no blocking findings makes every task
eligible whatever its label. Non-blocking findings attach to their
tasks as receipt events. A critic verdict whose round completes after
the task deadline is ignored: the round reports budget_exceeded, the
deadline is re-checked before the verdict is recorded and again inside
the disposition transaction, work stays ineligible and
plan.late_result is logged (AC-D1/D2). Any exit before a usable
verdict — budget exhausted, provider failure, exception or crash —
leaves tasks held.
"""

import json
import os
import re
import sqlite3
import threading
import time

from . import accounts, contracts, gates, outputs, scheduler, schemas
from . import policy as policy_mod
from .db import record_event, tx
from .errors import Conflict, ScopePilotError

PLAN_BUDGET_SECONDS = 300.0
RESULT_FILE_MAX_BYTES = 1024 * 1024
NO_STRUCTURED_OUTPUT = "no_structured_output"
_FINDING_FIELDS = ("id", "rule", "evidence", "consequence", "clearance",
                   "owner")


class _DeadlineExceeded(Exception):
    """A provider call outlived its bound (shared budget or the
    attempt's authorized policy timeout) and keeps running detached."""


class _ReserveMiss(Exception):
    """The account seen in pre-flight was lost inside reserve's tx."""


def run_plan(conn, *, project_id, goal_file, runners, clock, data_dir,
             policy=None, budget_seconds=PLAN_BUDGET_SECONDS,
             poll_seconds=1.0):
    """Run one planning pass and return a report dict.

    ScopePilotError is raised only for pre-flight problems (missing
    project, unreadable or empty goal file); mid-pass failures —
    including an unusable or contract-invalid architect plan — are
    recorded and reported as 'failed'/'held' outcomes."""
    project = conn.execute(
        "SELECT * FROM projects WHERE project_id=?",
        (project_id,)).fetchone()
    if project is None:
        raise ScopePilotError(f"project {project_id} not found")
    try:
        with open(goal_file, errors="replace") as f:
            goal_text = f.read()
    except OSError as e:
        raise ScopePilotError(f"cannot read goal file {goal_file}: {e}")
    if not goal_text.strip():
        raise ScopePilotError(f"goal file {goal_file} is empty")
    if policy is None:
        policy = policy_mod.load_policy()
    # D-43/F4: every provider call is bounded by min(remaining shared
    # deadline, the policy timeout scheduler.reserve will authorize for
    # the attempt)
    proj_policy = json.loads(project["policy"] or "{}")
    cap_seconds = float(
        proj_policy.get("attempt_seconds_limit")
        or scheduler.DEFAULT_ATTEMPT_SECONDS_LIMIT)
    deadline = clock.now() + float(budget_seconds)
    report = {"project_id": project_id, "deadline_at": deadline}

    # AC-R3: the architect check binds the plan and materializes every
    # task contract inside the round — before the attempt is marked
    # 'completed' — so an invalid contract fails the attempt through
    # the scheduler's own path with no tasks created
    arch = _role_round(conn, runners=runners, policy=policy,
                       project=project, role="architect",
                       prompt=_architect_prompt(project, goal_text),
                       check=_architect_check(conn, project,
                                              policy=policy, clock=clock),
                       clock=clock, deadline=deadline,
                       cap_seconds=cap_seconds,
                       poll_seconds=poll_seconds, data_dir=data_dir)
    report["architect_attempt"] = arch["attempt_id"]
    res = arch["result"]
    if res is None or not res.ok:
        detail = arch["detail"] or (res.detail if res else "")
        err = arch["error"] or (res.error if res else "unknown")
        if arch["late"]:
            record_event(conn, "plan.late_result", "coordinator",
                         project_id=project_id,
                         attempt_id=arch["attempt_id"],
                         payload=json.dumps(
                             {"task_id": arch["task_id"],
                              "role": "architect"}),
                         now=clock.now())
        record_event(conn, "plan.architect_failed", "coordinator",
                     project_id=project_id,
                     attempt_id=arch["attempt_id"],
                     payload=json.dumps({"error": err, "detail": detail}),
                     now=clock.now())
        report.update(outcome="failed", stage="architect", error=err,
                      detail=detail)
        return report
    plan_doc = res.doc
    # the contract already materialized inside the round's check —
    # recompute the flat list for the review disposition (deterministic;
    # _plan_tasks cannot fail on a doc the check accepted)
    plan_tasks = _plan_tasks(plan_doc)
    task_ids = {t["task_id"] for t in plan_tasks}
    report["tasks_proposed"] = sorted(task_ids)

    try:
        return _review_and_dispose(
            conn, report=report, plan_tasks=plan_tasks, task_ids=task_ids,
            runners=runners, policy=policy, project=project,
            goal_text=goal_text, plan_doc=plan_doc, clock=clock,
            deadline=deadline, cap_seconds=cap_seconds,
            poll_seconds=poll_seconds, data_dir=data_dir)
    except Exception as e:
        # anything unexpected after the tasks exist: fail closed — the
        # pending-review 'deferred' rows stay held with a blocker event
        return _hold_unreviewed(conn, report, plan_tasks,
                                reason=f"review_error:{e}", clock=clock,
                                project_id=project_id)


def _review_and_dispose(conn, *, report, plan_tasks, task_ids, runners,
                        policy, project, goal_text, plan_doc, clock,
                        deadline, cap_seconds, poll_seconds, data_dir):
    subject = _plan_subject(plan_doc)

    def late(stage):
        record_event(conn, "plan.late_result", "coordinator",
                     project_id=project["project_id"],
                     attempt_id=report.get("critic_attempt"),
                     payload=json.dumps({"stage": stage,
                                         "held": sorted(task_ids)}),
                     now=clock.now())
        return _hold_unreviewed(conn, report, plan_tasks,
                                reason="budget_exceeded", clock=clock,
                                project_id=project["project_id"],
                                attempt_id=report.get("critic_attempt"))

    if clock.now() >= deadline:
        return _hold_unreviewed(conn, report, plan_tasks,
                                reason="budget_exceeded", clock=clock,
                                project_id=project["project_id"])
    crit = _role_round(conn, runners=runners, policy=policy,
                       project=project, role="critic",
                       prompt=_critic_prompt(project, goal_text, plan_doc,
                                             subject),
                       check=_critic_check(project, subject),
                       clock=clock, deadline=deadline,
                       cap_seconds=cap_seconds,
                       poll_seconds=poll_seconds, data_dir=data_dir)
    report["critic_attempt"] = crit["attempt_id"]
    if crit["late"]:
        # AC-D2/F4: the verdict landed after the task deadline — the
        # round's work is ineligible regardless of what it contains
        record_event(conn, "plan.late_result", "coordinator",
                     project_id=project["project_id"],
                     attempt_id=crit["attempt_id"],
                     payload=json.dumps(
                         {"task_id": crit["task_id"], "role": "critic",
                          "held": sorted(task_ids)}),
                     now=clock.now())
    vres = crit["result"]
    if vres is None or not vres.ok:
        reason = crit["error"] or vres.error
        return _hold_unreviewed(conn, report, plan_tasks, reason=reason,
                                clock=clock,
                                project_id=project["project_id"],
                                attempt_id=crit["attempt_id"])
    if clock.now() >= deadline:
        # AC-D2: the shared deadline is gone before the verdict could
        # be recorded — it is ignored and nothing becomes eligible
        return late("verdict")
    vdoc = vres.doc
    report["verdict"] = vdoc["verdict"]
    report["verdict_id"] = gates.record_verdict(
        conn, review_job_id=vdoc["review_job_id"], gate="plan",
        project_id=project["project_id"], subject_revision=subject,
        criteria_revision=subject, verdict=vdoc["verdict"],
        criterion_evidence=vdoc["criterion_evidence"],
        findings=vdoc["findings"], base_sha=vdoc.get("base_sha"),
        candidate_sha=vdoc.get("candidate_sha"),
        attempt_id=crit["attempt_id"], now=clock.now())

    # criterion id -> every task declaring it (ids may repeat across
    # tasks — a finding citing a shared criterion affects them all)
    ac_to_tasks = {}
    for t in plan_tasks:
        for ac in t["acceptance_criteria"]:
            ac_to_tasks.setdefault(ac["id"], set()).add(t["task_id"])
    blocking = vres.blocking_findings()
    held = set()
    for f in blocking:
        held |= _cited_tasks(f, ac_to_tasks, task_ids) or task_ids
    minor = [f for f in vdoc["findings"]
             if not (f.get("severity", "P2") in ("P1", "P2")
                     and f.get("status", "open") == "open")]
    late_disposition = False
    with tx(conn):
        # AC-D2: the deadline gate is re-checked inside the same
        # transaction as the eligibility flip — a verdict still being
        # dispositioned when the deadline passes releases nothing and
        # the round reports budget_exceeded
        if clock.now() >= deadline:
            late_disposition = True
            held = set(task_ids)
            minor = []
            record_event(conn, "plan.late_result", "coordinator",
                         project_id=project["project_id"],
                         attempt_id=crit["attempt_id"],
                         payload=json.dumps(
                             {"stage": "disposition",
                              "held": sorted(task_ids)}),
                         now=clock.now())
        for t in plan_tasks:
            tid = t["task_id"]
            if tid in held:
                fids = [f["id"] for f in blocking
                        if tid in _cited_tasks(f, ac_to_tasks, task_ids)]
                record_event(
                    conn, "plan.task_held", "critic",
                    project_id=project["project_id"],
                    payload=json.dumps(
                        {"task_id": tid,
                         "finding_ids":
                             fids or [f["id"] for f in blocking],
                         "verdict": vdoc["verdict"]}), now=clock.now())
            else:
                conn.execute(
                    "UPDATE tasks SET status='eligible' WHERE task_id=?"
                    " AND task_revision=? AND status='deferred'",
                    (tid, t["revision"]))
        for f in minor:
            for tid in sorted(_cited_tasks(f, ac_to_tasks, task_ids)
                              or {None}):
                record_event(
                    conn, "plan.finding_attached", "critic",
                    project_id=project["project_id"],
                    payload=json.dumps(
                        {"task_id": tid, "finding_id": f["id"],
                         "severity": f["severity"],
                         "status": f["status"], "rule": f["rule"]}),
                    now=clock.now())
    report["eligible"] = sorted(task_ids - held)
    report["held"] = sorted(held)
    report["outcome"] = ("planned" if not held else "partial"
                         if held < task_ids else "held")
    if late_disposition:
        report["reason"] = "budget_exceeded"
    return report


def _role_round(conn, *, runners, policy, project, role, prompt, clock,
                deadline, cap_seconds, poll_seconds, data_dir, check=None):
    """Reserve and launch ONE ordinary role attempt (D-43): the role's
    plan-<project>-<role> task goes through scheduler.reserve +
    scheduler.launch, so the reservation, failure and quarantine paths
    are the scheduler's own. Collect until a terminal outcome or the
    shared deadline, then read the agent's per-attempt result file —
    the only output channel (D-139 AC-R). `check` is the role's
    contract check (AC-R3): called on a schema-valid result WHILE the
    attempt is still unresolved; a returned detail string turns the
    result into 'no_structured_output' and the attempt is failed
    through the scheduler's own stop path rather than marked
    'completed'. Never raises for provider problems: they come back
    in `error`."""
    out = {"attempt_id": None, "task_id": None, "result": None,
           "error": None, "detail": "", "late": False}
    try:
        selector = policy_mod.route(policy, role)
    except ScopePilotError as e:
        out.update(error="no_account", detail=str(e))
        return out
    # reserve does its own account pick per backend — no separate
    # pre-flight select, so a pool miss on one backend still tries the
    # next and every failure rolls back atomically with its task row
    attempt = task_id = task_rev = None
    miss = "no runners"
    for backend in sorted(runners):
        try:
            attempt, task_id, task_rev = _reserve_plan_task(
                conn, project=project, role=role, backend=backend,
                selector=selector, clock=clock)
            break
        except Conflict as e:
            miss = f"capacity:{e}"
            break                          # global worker slots full —
            # no other backend can help
        except _ReserveMiss as e:
            miss = str(e)
    if attempt is None:
        out.update(error="capacity_full" if miss.startswith("capacity:")
                   else "no_account", detail=miss)
        return out
    attempt_id = attempt["attempt_id"]
    out["attempt_id"] = attempt_id
    out["task_id"] = task_id
    # AC-R1: the per-attempt result file lives under the coordinator
    # data dir, outside every repo. The packet carries it and the
    # prompt directs the agent to write one strict JSON object there.
    try:
        result_dir = os.path.join(os.path.abspath(data_dir),
                                  "plan-results")
        os.makedirs(result_dir, mode=0o700, exist_ok=True)
    except OSError as e:
        # nothing was launched — release through the scheduler's own
        # path rather than leaving a live reservation
        _close_plan_task(conn, task_id, task_rev, "deferred")
        _finish_round_attempt(conn, attempt_id, "failed", clock)
        out.update(error="launch_failed",
                   detail=f"result dir unusable: {e}")
        return out
    result_path = os.path.join(result_dir, f"{attempt_id}.json")
    runner = _PlanRunner(runners[backend], prompt, clock=clock,
                         deadline=deadline, cap_seconds=cap_seconds,
                         result_path=result_path)
    try:
        handle = scheduler.launch(conn, runner, attempt,
                                  now=clock.now())
    except Exception as e:
        # an unexpected failure around the spawn: the child's fate is
        # ambiguous — hold the reservation until evidence resolves it
        _quarantine(conn, attempt_id, "launch_error", clock)
        _close_plan_task(conn, task_id, task_rev, "deferred")
        out.update(error="launch_failed", detail=str(e))
        return out
    if handle is None:
        # scheduler.launch resolved or held the reservation itself:
        # failed (_fail_launch / probe 'never'), quarantined (ambiguous
        # or in-flight start), or superseded (orphan verified dead, or
        # the claim was declined while still 'reserved')
        att = _att(conn, attempt_id)
        if att["state"] == "reserved":
            _quarantine(conn, attempt_id, "launch_unclaimed", clock)
            state = "quarantined"
        else:
            state = att["state"]
        _close_plan_task(conn, task_id, task_rev, "deferred")
        out.update(
            error={"failed": "start_failed",
                   "quarantined": "launch_quarantined"}.get(
                       state, "superseded"),
            detail=f"attempt {state}")
        return out
    try:
        col = runner.collect(handle)
        while (col.get("outcome") or "unknown") == "unknown" \
                and clock.now() < deadline:
            time.sleep(poll_seconds)
            col = runner.collect(handle)
    except _DeadlineExceeded:
        _close_plan_task(conn, task_id, task_rev, "deferred")
        _stop_or_quarantine(conn, runner, attempt_id, handle, clock)
        out.update(error="budget_exceeded")
        return out
    except Exception as e:
        # provider error mid-flight with a live handle: the child may
        # still run — quarantine, never release on a guess
        _close_plan_task(conn, task_id, task_rev, "deferred")
        _quarantine(conn, attempt_id, "collect_error", clock)
        out.update(error="collect_failed", detail=str(e))
        return out
    outcome = col.get("outcome") or "unknown"
    if outcome == "unknown":
        _close_plan_task(conn, task_id, task_rev, "deferred")
        _stop_or_quarantine(conn, runner, attempt_id, handle, clock)
        out.update(error="budget_exceeded")
        return out
    if outcome != "completed":
        _close_plan_task(conn, task_id, task_rev, "deferred")
        _finish_round_attempt(conn, attempt_id, "failed", clock)
        out.update(error=outcome, detail=str(col.get("detail") or ""))
        return out
    if clock.now() >= deadline:
        # AC-D2: a terminal result that lands after the task deadline
        # is ignored — the child is done, so finish on evidence; the
        # caller leaves the work ineligible and logs plan.late_result
        _close_plan_task(conn, task_id, task_rev, "deferred")
        _finish_round_attempt(conn, attempt_id, "completed", clock)
        out.update(error="budget_exceeded", late=True)
        return out
    res = _read_result_file(result_path, role)
    if res.ok and check is not None:
        # AC-R3: full contract check — subject binding plus the role's
        # contract materialization — while the attempt is still
        # unresolved, so an invalid contract fails the attempt and
        # creates nothing. A check that itself blows up is unusable
        # output for this round — same fail-closed surface.
        try:
            bad = check(res)
        except Exception as e:
            bad = f"invalid_contract: {e}"
        if bad is not None:
            res = outputs.Result(role, res.schema,
                                 error=NO_STRUCTURED_OUTPUT,
                                 detail=bad, doc=res.doc)
    _close_plan_task(conn, task_id, task_rev,
                     "closed" if res.ok else "deferred")
    # AC-R3: a completed round whose result file is unusable fails the
    # attempt through the scheduler's own stop path — terminal outcome
    # is already evidence the child exited
    _finish_round_attempt(conn, attempt_id,
                          "completed" if res.ok else "failed", clock)
    out["result"] = res
    return out


def _read_result_file(path, role):
    """AC-R2/R3: read the per-attempt result file — strictly ONE JSON
    object, bounded at 1 MiB, schema-validated. Every defect maps to
    error 'no_structured_output' so the round fails closed; binding
    mismatches stay distinguishable via Result.expect downstream."""
    schema = outputs.ROLE_SCHEMAS[role]
    try:
        size = os.path.getsize(path)
    except OSError:
        return outputs.Result(role, schema, error=NO_STRUCTURED_OUTPUT,
                              detail="result file missing")
    if size == 0:
        return outputs.Result(role, schema, error=NO_STRUCTURED_OUTPUT,
                              detail="result file empty")
    if size > RESULT_FILE_MAX_BYTES:
        return outputs.Result(role, schema, error=NO_STRUCTURED_OUTPUT,
                              detail="result file exceeds 1 MiB bound")
    with open(path, "rb") as f:
        raw = f.read(RESULT_FILE_MAX_BYTES + 1)
    if len(raw) > RESULT_FILE_MAX_BYTES:
        return outputs.Result(role, schema, error=NO_STRUCTURED_OUTPUT,
                              detail="result file exceeds 1 MiB bound")
    try:
        doc = json.loads(raw.decode("utf-8", errors="replace"),
                         parse_constant=outputs._reject_constant)
    except ValueError as e:
        return outputs.Result(role, schema, error=NO_STRUCTURED_OUTPUT,
                              detail=f"not_json: {e}")
    if not isinstance(doc, dict):
        return outputs.Result(role, schema, error=NO_STRUCTURED_OUTPUT,
                              detail="not_json: not a JSON object")
    try:
        validated = schemas.validate(schema, doc)
    except schemas.ValidationError as e:
        return outputs.Result(role, schema, error=NO_STRUCTURED_OUTPUT,
                              detail=f"schema_invalid: {e}", doc=doc)
    return outputs.Result(role, schema, doc=validated)


def _architect_check(conn, project, *, policy, clock):
    """AC-R3 contract check for the architect round: the plan must bind
    this project and goal revision, then materialize every proposed
    task contract atomically — all BEFORE the originating attempt can
    be marked completed. A returned detail string fails the round as
    no_structured_output with nothing created."""
    def check(res):
        bound = res.expect(project_id=project["project_id"],
                           goal_revision=project["goal_revision"])
        if not bound.ok:
            return f"binding_mismatch: {bound.detail}"
        return _create_plan_tasks(conn, bound.doc, project,
                                  policy=policy, clock=clock)
    return check


def _critic_check(project, subject):
    """AC-R3 contract check for the critic round: the verdict must bind
    this project, the 'plan' gate and the plan's subject revision."""
    def check(res):
        bound = res.expect(project_id=project["project_id"], gate="plan",
                           subject_revision=subject,
                           criteria_revision=subject)
        return None if bound.ok else f"binding_mismatch: {bound.detail}"
    return check


def _create_plan_tasks(conn, plan_doc, project, *, policy, clock):
    """Validate AND materialize the plan contract in ONE transaction:
    _plan_tasks ordering, revision-existence and contracts.add_task's
    own validate_dependencies (cross-project, unknown and cyclic deps)
    — every new row left 'deferred' pending the critic round, and the
    durable plan.contract receipt bound to the same commit. Any
    contract failure rolls the whole thing back and returns a detail
    string; None means the contract is durable."""
    try:
        plan_tasks = _plan_tasks(plan_doc)
        with tx(conn):
            for t in plan_tasks:
                if conn.execute(
                        "SELECT 1 FROM tasks WHERE task_id=?"
                        " AND task_revision=?",
                        (t["task_id"], t["revision"])).fetchone():
                    raise Conflict(
                        f"{t['task_id']}: revision {t['revision']} exists")
                contracts.add_task(
                    conn, task_id=t["task_id"],
                    task_revision=t["revision"],
                    project_id=project["project_id"],
                    goal_revision=project["goal_revision"],
                    milestone_revision=t["_milestone_revision"],
                    outcome_id=t["outcome_id"], role=t["role"],
                    backend=t["backend"],
                    account_selector=t.get("account_selector")
                    or policy_mod.route(policy, t["role"]),
                    base_sha=t.get("base_sha"),
                    allowed_paths=t["allowed_paths"],
                    mandatory_checks=t["mandatory_checks"],
                    dependencies=t["dependencies"],
                    criterion_ids=[c["id"]
                                   for c in t["acceptance_criteria"]],
                    now=clock.now())
                # fail closed: 'deferred' is unreachable by dispatch,
                # plan-approve and decision-resume until the critic
                # round dispositions the task — exception, crash or
                # concurrent approval can never expose unreviewed work
                conn.execute(
                    "UPDATE tasks SET status='deferred' WHERE task_id=?"
                    " AND task_revision=?",
                    (t["task_id"], t["revision"]))
            # durable versioned milestone + criteria contract: the
            # schema has no milestone/criteria tables, so the receipt
            # event is the durable copy of the validated document —
            # criterion text included — bound to the same commit as the
            # task contracts
            record_event(conn, "plan.contract", "coordinator",
                         project_id=project["project_id"],
                         payload=json.dumps(plan_doc), now=clock.now())
            record_event(conn, "plan.tasks_pending_review", "coordinator",
                         project_id=project["project_id"],
                         payload=json.dumps(
                             {"tasks": sorted(t["task_id"]
                                              for t in plan_tasks)}),
                         now=clock.now())
    except (ScopePilotError, sqlite3.Error) as e:
        return f"invalid_contract: {e}"
    return None


def _reserve_plan_task(conn, *, project, role, backend, selector, clock):
    """Ordinary-attempt reservation (D-43): a durable versioned task
    contract for the plan role (plan-<project>-<role> rN — AC-P1, so
    planning two projects in one data dir can never collide), then
    scheduler.reserve — the conditional task claim, account slot,
    worker slot, fence and digest-bound dispatch intent — inside ONE
    transaction. A miss rolls the task row back too: no eligible plan
    task is ever left behind for dispatch to pick up."""
    task_id = f"plan-{project['project_id']}-{role}"
    now = clock.now()
    with tx(conn):
        row = conn.execute(
            "SELECT max(task_revision) AS r FROM tasks WHERE task_id=?"
            " AND project_id=?",
            (task_id, project["project_id"])).fetchone()
        rev = (row["r"] or 0) + 1
        contracts.add_task(
            conn, task_id=task_id, task_revision=rev,
            project_id=project["project_id"],
            goal_revision=project["goal_revision"],
            milestone_revision="plan", outcome_id="plan", role=role,
            backend=backend, account_selector=selector,
            allowed_paths=[], mandatory_checks=[], dependencies=[],
            criterion_ids=[], now=now)
        conn.execute(
            "UPDATE tasks SET status='eligible' WHERE task_id=?"
            " AND task_revision=?", (task_id, rev))
        task = conn.execute(
            "SELECT * FROM tasks WHERE task_id=? AND task_revision=?",
            (task_id, rev)).fetchone()
        attempt, reason = scheduler.reserve(
            conn, task, now=now, runner_name=backend)
        if attempt is None:
            if reason == "capacity-full":
                # same surface as the scheduler's own capacity Conflict
                raise Conflict("account capacity-full")
            raise _ReserveMiss(reason or "no account")
        record_event(conn, "plan.attempt_started", "coordinator",
                     project_id=project["project_id"],
                     attempt_id=attempt["attempt_id"],
                     payload=json.dumps(
                         {"role": role, "task_id": task_id,
                          "task_revision": rev, "backend": backend}),
                     now=now)
    return attempt, task_id, rev


class _PlanRunner:
    """Runner shim for the scheduler path (D-43): launch() rebuilds the
    digest-bound packet and calls start() — start() swaps the generic
    worker instruction for the role's planning instruction and adds the
    per-attempt `result_path` (D-139 AC-R1, a launch-time field like
    prompt/cwd/launcher, not digest-bound contract). Every provider
    call — including cancel and probe — is bounded by min(remaining
    shared deadline, policy timeout); a call still live at the bound
    raises _DeadlineExceeded and the caller resolves the attempt under
    ambiguity — quarantine keeps the slots."""

    def __init__(self, inner, prompt, *, clock, deadline, cap_seconds,
                 result_path):
        self._inner = inner
        self._prompt = prompt
        self._clock = clock
        self._deadline = deadline
        self._cap = cap_seconds
        self._result_path = result_path

    def __getattr__(self, name):
        return getattr(self._inner, name)

    def _bound(self, fn):
        return _bounded(fn, self._clock, self._deadline, self._cap)

    def start(self, packet):
        prompt = (self._prompt
                  + "\n\nWrite your complete answer as exactly one JSON"
                  " object — no prose, no markdown fences — to the"
                  f" result file at {self._result_path} before you"
                  " finish.")
        packet = dict(packet, prompt=prompt,
                      result_path=self._result_path)
        # A start abandoned at its bound is not 'never launched': the
        # inner call may still complete the spawn, so it runs inside
        # scheduler.track_start — a 'never' probe sampled in
        # _resolve_start_error or a racing reconcile cannot release the
        # reservation while the spawn may still land (AC-S3/F2) — and a
        # detached reaper claims the late handle and cancel-verifies
        # the child so it can never run untracked.
        remaining = float(self._deadline) - float(self._clock.now())
        if self._cap is not None:
            remaining = min(remaining, float(self._cap))
        if remaining <= 0:
            raise _DeadlineExceeded("runner.start: no budget left")
        box = {}

        def body():
            try:
                box["v"] = self._tracked_start(packet)
            except BaseException as e:
                box["e"] = e

        t = threading.Thread(target=body, daemon=True)
        t.start()
        t.join(remaining)
        if t.is_alive():
            threading.Thread(target=self._reap_start, args=(box, t),
                             daemon=True).start()
            raise _DeadlineExceeded(
                "runner.start still in flight at bound")
        if "e" in box:
            raise box["e"]
        return box.get("v")

    def _tracked_start(self, packet):
        """AC-S3/F2: register the spawn in the scheduler's in-process
        in-flight registry until it returns or raises — while this call
        is live, scheduler.start_in_flight makes a 'never' probe
        untrustworthy for releasing the reservation, in this process
        and across a concurrent reconcile."""
        att_id = packet.get("attempt_id")
        if att_id is None:
            return self._inner.start(packet)
        with scheduler.track_start(att_id):
            return self._inner.start(packet)

    def _reap_start(self, box, t):
        """Join the abandoned start thread; when it produced a handle,
        cancel-verify the child so it cannot run untracked."""
        t.join()
        handle = box.get("v")
        if handle is None:
            return                     # the start failed — nothing ran
        try:
            self._inner.cancel(handle)
            dead = scheduler._termination_verified(self._inner, handle)
        except Exception:
            dead = False
        # unverifiable: the attempt's quarantine stays the standing
        # guard — no further in-process action is possible
        _ = dead

    def collect(self, handle):
        return self._bound(lambda: self._inner.collect(handle))

    def inspect(self, handle):
        return self._bound(lambda: self._inner.inspect(handle))

    def cancel(self, handle):
        # AC-D1: bounded by the same shared deadline — a post-deadline
        # round cannot even ask; unverified termination quarantines
        # rather than releasing (AC-S3)
        return self._bound(lambda: self._inner.cancel(handle))

    def probe(self, attempt_id):
        if not hasattr(self._inner, "probe"):
            return "unknown"
        return self._bound(lambda: self._inner.probe(attempt_id))

    def handle_for(self, attempt_id):
        if not hasattr(self._inner, "handle_for"):
            return None
        return self._bound(lambda: self._inner.handle_for(attempt_id))


def _att(conn, attempt_id):
    return conn.execute(
        "SELECT * FROM attempts WHERE attempt_id=?",
        (attempt_id,)).fetchone()


def _close_plan_task(conn, task_id, task_rev, status):
    """Terminal status for the plan-role task so scheduler cleanup can
    never recycle it to 'eligible' and have dispatch re-run it as
    ordinary work — this round is over; replanning is a new revision.
    'eligible' is covered too: the scheduler's own failure paths may
    already have recycled the task before the planner reasserts the
    terminal status."""
    conn.execute(
        "UPDATE tasks SET status=? WHERE task_id=? AND task_revision=?"
        " AND status IN ('reserved','in_progress','eligible')",
        (status, task_id, task_rev))


def _finish_round_attempt(conn, attempt_id, state, clock):
    """Terminal resolution on evidence (a terminal outcome or verified
    cancel): scheduler.stop_attempt bumps the task fence, releases the
    slots and records usage; the usage insert is idempotent."""
    scheduler.stop_attempt(conn, attempt_id, now=clock.now(),
                           final_state=state)
    with tx(conn):
        att = _att(conn, attempt_id)
        if att["account_id"]:
            accounts.record_attempt_usage(conn, att, clock.now())


def _termination_verified(runner, handle, attempt_id):
    """AC-S3/F11: cancel returning is not proof of death — the runner
    must REPORT termination (the scheduler's _termination_verified —
    a positive exited/cancelled/finished status, never 'gone', which
    is a lost record not a dead child) or probe must prove the child
    never launched while no in-process start is still in flight."""
    if scheduler._termination_verified(runner, handle):
        return True
    probe = getattr(runner, "probe", None)
    if probe is None:
        return False
    try:
        return (probe(attempt_id) == "never"
                and not scheduler.start_in_flight(attempt_id))
    except Exception:
        return False


def _stop_or_quarantine(conn, runner, attempt_id, handle, clock):
    """A provider call outlived the round with the child possibly still
    live: release only on verified termination — a cancel that cannot
    prove the child dead quarantines the attempt with its slots held."""
    try:
        runner.cancel(handle)
    except Exception:
        pass                      # cancel returning is not proof (F11)
    if _termination_verified(runner, handle, attempt_id):
        scheduler.stop_attempt(conn, attempt_id, now=clock.now(),
                               final_state="stopped")
    else:
        _quarantine(conn, attempt_id, "termination_unverified", clock)


def _quarantine(conn, attempt_id, reason, clock):
    """Ambiguous child fate: hold the reservation — the slot hold is
    re-bound if stripped — until probe/cancel evidence resolves the
    attempt. Same quarantine invariant reconcile enforces."""
    with tx(conn):
        cur = conn.execute(
            "UPDATE attempts SET state='quarantined', updated_at=?"
            " WHERE attempt_id=? AND state IN"
            " ('reserved','running','stopped')",
            (str(clock.now()), attempt_id))
        if not cur.rowcount:
            return
        att = _att(conn, attempt_id)
        scheduler._ensure_quarantined_slots(conn, att)
        record_event(conn, "plan.attempt_quarantined", "coordinator",
                     project_id=att["project_id"], attempt_id=attempt_id,
                     payload=json.dumps({"reason": reason}),
                     now=clock.now())


def _bounded(fn, clock, deadline, cap_seconds=None):
    """Run one provider call inside its bound: min(remaining shared
    deadline, the attempt's policy timeout). A call still live at the
    bound is abandoned in a daemon thread — its fate is unknown, so
    callers must treat _DeadlineExceeded as ambiguous and quarantine
    rather than release."""
    remaining = float(deadline) - float(clock.now())
    if cap_seconds is not None:
        remaining = min(remaining, float(cap_seconds))
    if remaining <= 0:
        raise _DeadlineExceeded
    box = {}

    def body():
        try:
            box["v"] = fn()
        except BaseException as e:
            box["e"] = e

    t = threading.Thread(target=body, daemon=True)
    t.start()
    t.join(remaining)
    if t.is_alive():
        raise _DeadlineExceeded
    if "e" in box:
        raise box["e"]
    return box.get("v")


def _hold_unreviewed(conn, report, plan_tasks, *, reason, clock,
                     project_id, attempt_id=None):
    """No usable verdict inside the budget: the spec holds unreviewed
    work; one pass has no follow-up window, so tasks stay deferred
    with a recorded blocker until a later plan revision resolves them."""
    held = [t["task_id"] for t in plan_tasks]
    with tx(conn):
        for t in plan_tasks:
            conn.execute(
                "UPDATE tasks SET status='deferred' WHERE task_id=?"
                " AND task_revision=? AND status NOT IN"
                " ('reserved','in_progress')",
                (t["task_id"], t["revision"]))
        record_event(conn, "plan.review_blocked", "coordinator",
                     project_id=project_id, attempt_id=attempt_id,
                     payload=json.dumps({"reason": reason,
                                         "held": sorted(held)}),
                     now=clock.now())
    report.update(outcome="held", reason=reason, eligible=[],
                  held=sorted(held))
    return report


def _plan_subject(plan_doc):
    """Verdict subject binding: the milestone revision for the common
    single-milestone plan, else a digest of the whole plan."""
    ms = plan_doc["milestones"]
    if len(ms) == 1:
        return ms[0]["revision"]
    return "plan-" + scheduler.packet_digest(plan_doc)[:12]


def _plan_tasks(plan_doc):
    """Flatten milestone tasks into dependency order (deps first).
    Ordering is best-effort — contracts.add_task /
    validate_dependencies is the authority on unknown and cyclic deps."""
    tasks = []
    for m in plan_doc["milestones"]:
        for t in m["tasks"]:
            t = dict(t, _milestone_revision=m["revision"])
            tasks.append(t)
    by_id = {}
    for t in tasks:
        if t["task_id"] in by_id:
            raise Conflict(f"duplicate task_id {t['task_id']} in plan")
        by_id[t["task_id"]] = t
    ordered, placed, remaining = [], set(), list(tasks)
    while remaining:
        ready = [t for t in remaining
                 if all(d in placed or d not in by_id
                        for d in t["dependencies"])]
        if not ready:
            # every remaining task waits on another plan task: a cycle
            raise Conflict(
                f"dependency cycle in plan: "
                + ", ".join(t["task_id"] for t in remaining))
        for t in ready:
            ordered.append(t)
            placed.add(t["task_id"])
            remaining.remove(t)
    return ordered


def _cited_tasks(finding, ac_to_tasks, task_ids):
    """Tasks a finding names: a task_id or one of its acceptance-
    criterion ids appearing as a whole token in the finding text. A
    criterion id shared by several tasks cites every one of them."""
    text = " ".join(str(finding.get(k) or "")
                    for k in _FINDING_FIELDS)
    out = {t for t in task_ids
           if re.search(r"(?<![\w.-])" + re.escape(t) + r"(?![\w.-])",
                        text)}
    for ac, tids in ac_to_tasks.items():
        if re.search(r"(?<![\w.-])" + re.escape(ac) + r"(?![\w.-])",
                     text):
            out |= tids
    return out


def _architect_prompt(project, goal_text):
    return (
        f"You are the planning architect for project "
        f"{project['project_id']} (goal revision "
        f"{project['goal_revision']}). Decompose the goal into "
        "milestones and tasks. Reply with exactly one JSON plan object "
        "and no prose: schema_version 1, project_id, goal_revision, "
        "milestones[] of {milestone_id, revision, outcome_id, deadline "
        "(ISO-8601 with offset), tasks[] of {task_id, role, backend, "
        "outcome_id, allowed_paths, acceptance_criteria [{id, text}], "
        "deadline; optional dependencies, mandatory_checks, base_sha, "
        "account_selector}.\n"
        f"Goal document:\n{goal_text}")


def _critic_prompt(project, goal_text, plan_doc, subject):
    return (
        f"You are the plan critic for project {project['project_id']}. "
        "Check the plan below against the goal document it must "
        "satisfy: every goal requirement must be covered by the "
        "decomposition and the contracts must be executable. Reply "
        "with exactly one JSON critic verdict and no prose: "
        "schema_version 1, review_job_id, gate \"plan\", project_id, "
        f"subject_revision {subject!r}, criteria_revision {subject!r}, "
        "verdict (PASS|CHANGES_REQUIRED|INCONCLUSIVE), "
        "criterion_evidence, findings[], assumptions[]. Cite the "
        "task_id or criterion id a finding affects in its rule or "
        "evidence.\n"
        f"Goal document:\n{goal_text}\n"
        f"Plan:\n{json.dumps(plan_doc, indent=2)}")
