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

Structured output contract (D-143 AC-R1..R3): the packet instructs
the role agent to write ONE strict JSON object to its role's result
file — scopepilot-plan.json (architect) / scopepilot-verdict.json
(critic) — at the root of its own attempt worktree, commit it and
push to the per-attempt candidate ref through the attempt's push
inbox (the only path that works inside the D-12 sandbox, where the
worktree and inbox are the only writable trees). After a 'completed'
outcome the planner resolves the pushed sha from the attempt ref in
the per-attempt INBOX — the only place the workdir can push, so its
ref is the latest candidate while a canonical copy is only a mirror
a sandboxed push can leave stale; a missing inbox is a missing push
target and canonical refs are never a fallback (D-148) — and accepts
it through
scheduler.submit_candidate under the CURRENT fence, which mirrors
the inbox into canonical and fails closed when the sha is absent.
Only then is the file read from canonical via `git show` under a
strict 1 MiB cap, parsed as exactly one JSON object, schema-validated
and run through the role's contract check: the architect check binds
the plan to the project/goal revision and materializes every proposed
task through contracts.add_task's own validate_dependencies inside
ONE transaction — unknown, cross-project and cyclic dependencies,
duplicate ids and existing revisions all roll back. Missing
ref/file, a stale fence, oversize, non-JSON, schema-invalid, misbound
or contract-invalid output fails closed as 'no_structured_output':
no tasks are created and the attempt is failed through the
scheduler's own path — stop_attempt while unsubmitted, or the
explicit submitted->failed transition gates.verify_submission uses
when the candidate was already accepted. Runner stdout and
inspect()["output"] are never parsed.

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
gone/exited/cancelled or probe 'never launched' — which under the
durable start-intent record (D-143) means no intent AND no handle:
an intent surviving without a handle reads 'unknown' across a real
coordinator restart, never 'never' (AC-S3). The inner spawn call
also runs inside scheduler.track_start, so a 'never' probe — in
_resolve_start_error or in a racing reconcile — cannot release the
reservation while the spawn may still land; and a start call
abandoned at its bound is reaped: when the late spawn completes its
handle is claimed and cancel-verified so the child cannot run
untracked.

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

import contextlib
import json
import os
import re
import sqlite3
import subprocess
import threading
import time

from . import accounts, contracts, gates, gitops, outputs, scheduler
from . import schemas
from . import policy as policy_mod
from .db import record_event, tx
from .errors import Conflict, ScopePilotError

PLAN_BUDGET_SECONDS = 300.0
RESULT_FILE_MAX_BYTES = 1024 * 1024
RESULT_FILES = {"architect": "scopepilot-plan.json",
                "critic": "scopepilot-verdict.json"}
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
    shared deadline, then read the result file the agent committed and
    pushed to its attempt ref — the only output channel (D-143 AC-R).
    `check` is the role's contract check (AC-R3): called on a
    schema-valid result WHILE the attempt is still unresolved; a
    returned detail string turns the result into 'no_structured_output'
    and the attempt is failed through the scheduler's own path rather
    than marked 'completed'. Never raises for provider problems: they
    come back in `error`."""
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
    # AC-R1 (D-143): the packet instructs the agent to commit the role's
    # result file at the worktree root and push it to the attempt's own
    # candidate ref — readable inside the D-12 sandbox, unlike any
    # host-side result path.
    runner = _PlanRunner(runners[backend], prompt, clock=clock,
                         deadline=deadline, cap_seconds=cap_seconds,
                         result_file=RESULT_FILES[role],
                         data_dir=data_dir)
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
    # the round's task never sits 'in_progress' while its candidate is
    # being accepted — autopilot's verification pass only scans
    # 'submitted' attempts on in_progress tasks, and this plan task
    # must never enter that pipeline
    _close_plan_task(conn, task_id, task_rev, "deferred")
    try:
        res, accepted = _pushed_result(conn, attempt_id, role,
                                       data_dir=data_dir, clock=clock)
    except Exception as e:
        res, accepted = outputs.Result(
            role, outputs.ROLE_SCHEMAS[role],
            error=NO_STRUCTURED_OUTPUT,
            detail=f"result_read: {e}"), False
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
    if res.ok:
        conn.execute(
            "UPDATE tasks SET status='closed' WHERE task_id=?"
            " AND task_revision=?", (task_id, task_rev))
    # AC-R3: a completed round whose pushed result is unusable fails
    # the attempt through the scheduler's own path — stop_attempt while
    # it is still unsubmitted, or the explicit submitted->failed
    # transition once submit_candidate accepted the candidate (the
    # terminal outcome is already evidence the child exited)
    if accepted:
        _finish_accepted_attempt(conn, attempt_id,
                                 "completed" if res.ok else "failed",
                                 clock)
    else:
        _finish_round_attempt(conn, attempt_id, "failed", clock)
    out["result"] = res
    return out


def _pushed_result(conn, attempt_id, role, *, data_dir, clock):
    """AC-R1..R3 (D-143): the round's structured output is the commit
    the role agent pushed to its own attempt ref. Resolve the candidate
    sha from the per-attempt INBOX — the only place the workdir can
    push, so its ref is the agent's latest candidate; a canonical copy
    is only a mirror a sandboxed push can leave stale — then accept
    it through scheduler.submit_candidate under the CURRENT fence: a
    stale fence,
    superseded revision or non-running state rejects there while the
    attempt is still unsubmitted, and the mirror fails closed when the
    sha never reached canonical. Only then is the result file read
    from canonical via git show under a strict 1 MiB cap, parsed and
    schema-validated. Returns (result, accepted): 'accepted' tells the
    caller the attempt is now 'submitted' — slots already released and
    usage recorded — so its terminal state needs the explicit
    post-submission transition rather than stop_attempt."""
    schema = outputs.ROLE_SCHEMAS[role]
    att = _att(conn, attempt_id)
    root = os.path.abspath(data_dir)
    canon = os.path.join(root, "repos", f"{att['project_id']}.git")
    inbox = os.path.join(root, "inbox", f"{attempt_id}.git")
    ref = gitops.attempt_ref(attempt_id)
    sha, bad = _candidate_sha(canon, inbox, ref)
    if sha is None:
        return outputs.Result(
            role, schema, error=NO_STRUCTURED_OUTPUT, detail=bad), False
    try:
        scheduler.submit_candidate(
            conn, attempt_id=attempt_id, candidate_sha=sha,
            idempotency_key=f"plan-{attempt_id}", now=clock.now())
    except Exception as e:
        return outputs.Result(
            role, schema, error=NO_STRUCTURED_OUTPUT,
            detail=f"submit_failed: {e}"), False
    raw, bad = _result_blob(canon, sha, RESULT_FILES[role])
    if bad is not None:
        return outputs.Result(role, schema, error=NO_STRUCTURED_OUTPUT,
                              detail=bad), True
    return _parse_result(raw, role), True


def _read_inbox_ref(inbox, ref):
    """Resolve a ref from the bare inbox's loose/packed ref files.

    Returns (sha, invalid_detail):
      - (sha, None) when resolved to a valid 40-hex OID
      - (None, reason) when a present ref entry is nonregular, symlinked,
        unreadable, oversized, non-ASCII, malformed or ambiguous (fail
        closed, never falling back to packed-refs or canonical)
      - (None, None) when the ref is genuinely absent
    """
    parts = ref.split("/")
    if (not ref.startswith("refs/") or len(parts) < 2
            or any(p in ("", ".", "..") for p in parts)):
        return None, "invalid ref name"
    loose_exists, loose = gitops._read_nofollow(inbox, parts, 128)
    if loose_exists:
        # A present loose ref is authoritative even when nonregular,
        # unreadable or malformed: never fall back to packed-refs.
        if loose is None:
            return None, "invalid or unreadable loose ref"
        oid = gitops._oid(loose)
        if oid is None:
            return None, "malformed loose ref"
        return oid, None
    packed_exists, packed = gitops._read_nofollow(
        inbox, ["packed-refs"], 1024 * 1024)
    if packed_exists:
        if packed is None:
            return None, "invalid or unreadable packed-refs"
        matches = []
        for line in packed.splitlines():
            if not line or line.startswith(("#", "^")):
                continue
            fields = line.split()
            if len(fields) >= 2 and fields[1] == ref:
                matches.append(fields[0])
        if len(matches) == 1:
            oid = gitops._oid(matches[0])
            if oid is None:
                return None, "malformed packed ref"
            return oid, None
        if len(matches) > 1:
            return None, "ambiguous packed ref"
    return None, None


def _inbox_ref_sha(inbox, ref):
    """Resolve a ref from the bare inbox's loose/packed ref files.
    This must not invoke host git: the inbox is worker-writable, so the
    planner must never use it as git cwd or GIT_DIR. The only
    inbox-related host git in this flow is scheduler's canonical-side
    fetch. Symlink escapes are refused component by component, which
    prevents a canonical mirror file from masquerading as inbox state."""
    sha, _ = _read_inbox_ref(inbox, ref)
    return sha


def _trusted_rev_parse_or_none(repo, ref):
    try:
        return gitops.git_no_hooks("rev-parse", "--verify", "-q", ref,
                                   cwd=repo)
    except subprocess.CalledProcessError:
        return None


def _candidate_sha(canon, inbox, ref):
    """(sha, None) or (None, detail): resolve the attempt's candidate
    sha. The per-attempt inbox is AUTHORITATIVE — the workdir's fetch
    and push URLs both point there, so its ref is exactly what the
    agent last pushed; canonical only ever receives attempt refs as
    mirror copies, which a sandboxed push leaves stale. A missing
    inbox dir is a missing push target (D-148): canonical refs are
    NEVER a fallback, not even a surviving mirror. Fail closed on
    inconsistency too: an inbox missing a ref canonical still holds
    means the mirror is stale (e.g. the ref was deleted
    sandbox-side) — never resurrect it. An invalid or unreadable inbox
    ref also fails closed and is reported explicitly."""
    if not os.path.isdir(inbox):
        return None, "candidate inbox missing"
    inbox_sha, ref_err = _read_inbox_ref(inbox, ref)
    if inbox_sha is not None:
        return inbox_sha, None
    canon_sha = (_trusted_rev_parse_or_none(canon, ref)
                 if os.path.isdir(canon) else None)
    if ref_err is not None:
        if canon_sha is not None:
            return None, (
                f"candidate ref inconsistent ({ref_err}): canonical holds"
                f" {ref} while the attempt inbox ref is invalid")
        return None, f"candidate ref missing or invalid: {ref_err} ({ref})"
    if canon_sha is not None:
        return None, (f"candidate ref inconsistent: canonical holds"
                      f" {ref} the attempt inbox does not")
    return None, f"candidate ref missing: nothing pushed to {ref}"


def _result_blob(repo, sha, name):
    """(text, None) or (None, detail): read the pushed result file from
    canonical via `git show <sha>:<name>` under a strict 1 MiB cap —
    the blob size is checked BEFORE the read so an oversize artifact
    never materializes in memory."""
    try:
        size = int(gitops.git_no_hooks("cat-file", "-s", f"{sha}:{name}",
                                       cwd=repo))
    except Exception:
        return None, "result file missing"
    if size > RESULT_FILE_MAX_BYTES:
        return None, "result file exceeds 1 MiB bound"
    try:
        return gitops.git_no_hooks("show", f"{sha}:{name}", cwd=repo), None
    except Exception:
        return None, "result file unreadable"


def _parse_result(raw, role):
    """AC-R2/R3: strictly ONE JSON object, schema-validated. Every
    defect maps to error 'no_structured_output' so the round fails
    closed; binding mismatches stay distinguishable via Result.expect
    downstream."""
    schema = outputs.ROLE_SCHEMAS[role]
    if not raw.strip():
        return outputs.Result(role, schema, error=NO_STRUCTURED_OUTPUT,
                              detail="result file empty")
    try:
        doc = json.loads(raw, parse_constant=outputs._reject_constant)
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


def _finish_accepted_attempt(conn, attempt_id, state, clock):
    """Terminal resolution for a round whose candidate submit_candidate
    already accepted: the submission marked the attempt 'submitted',
    released its slots and recorded usage, so the round's own verdict —
    'completed' on a fully valid contract, 'failed' on any unusable
    output — is the explicit post-submission transition
    gates.verify_submission/autopilot use."""
    with tx(conn):
        cur = conn.execute(
            "UPDATE attempts SET state=?, updated_at=? WHERE attempt_id=?"
            " AND state='submitted'",
            (state, str(clock.now()), attempt_id))
        if not cur.rowcount:
            return
        att = _att(conn, attempt_id)
        record_event(conn, f"plan.attempt_{state}", "coordinator",
                     project_id=att["project_id"], attempt_id=attempt_id,
                     now=clock.now())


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
    role's `result_file` name (D-143 AC-R1, a launch-time field like
    prompt/cwd/launcher, not digest-bound contract). Every provider
    call — including cancel and probe — is bounded by min(remaining
    shared deadline, policy timeout); a call still live at the bound
    raises _DeadlineExceeded and the caller resolves the attempt under
    ambiguity — quarantine keeps the slots. A start that outlives its
    bound keeps BOTH durable covers: the runner's start-intent is
    planted before the detached thread exists and the scheduler-side
    launch intent is never discharged on the outer timeout — only the
    reaper discharges it, once the start's outcome is durable
    (D-146)."""

    def __init__(self, inner, prompt, *, clock, deadline, cap_seconds,
                 result_file, data_dir=None):
        self._inner = inner
        self._prompt = prompt
        self._clock = clock
        self._deadline = deadline
        self._cap = cap_seconds
        self._result_file = result_file
        # the coordinator data dir — needed to discharge the
        # scheduler-side launch intent once a detached start's outcome
        # is durable (D-146); without it the residue only degrades a
        # 'never' probe to 'unknown' (fail closed)
        self._data_dir = data_dir

    def __getattr__(self, name):
        return getattr(self._inner, name)

    def _bound(self, fn):
        return _bounded(fn, self._clock, self._deadline, self._cap)

    def start(self, packet):
        ref = packet["candidate_ref"]
        prompt = (self._prompt
                  + "\n\nWrite your complete answer as exactly one JSON"
                  " object — no prose, no markdown fences — in the file"
                  f" {self._result_file} at the root of the worktree,"
                  " commit it and push the commit to"
                  f" {ref} (git push origin HEAD:{ref}) before you"
                  " finish.")
        packet = dict(packet, prompt=prompt,
                      result_file=self._result_file)
        # A start abandoned at its bound is not 'never launched': the
        # inner call may still complete the spawn on its detached
        # thread, and that thread's first step — planting the durable
        # intent, registering track_start — can itself be delayed past
        # the bound. So BOTH covers are planted HERE in the calling
        # thread before the thread exists (D-146): the runner's durable
        # start-intent leaves no pre-intent window a foreign probe
        # could read as 'never', and the in-flight registration is held
        # by the detached body until the inner call returns — while it
        # is held, scheduler.launch keeps its own launch intent rather
        # than discharging it on this outer timeout ('unknown', never
        # 'never'). The detached reaper then claims a late handle,
        # cancel-verifies the child so it can never run untracked, and
        # discharges the launch intent once the outcome is durable.
        remaining = float(self._deadline) - float(self._clock.now())
        if self._cap is not None:
            remaining = min(remaining, float(self._cap))
        if remaining <= 0:
            raise _DeadlineExceeded("runner.start: no budget left")
        box = {}
        att_id = packet.get("attempt_id")
        intents = getattr(self._inner, "_intents", None)
        if att_id is not None and intents is not None:
            intents.write(att_id, getattr(self._inner, "name", "runner"))
        guard = (scheduler.track_start(att_id) if att_id is not None
                 else contextlib.nullcontext())
        guard.__enter__()

        def body():
            try:
                box["v"] = self._inner.start(packet)
            except BaseException as e:
                box["e"] = e
            finally:
                guard.__exit__(None, None, None)

        t = threading.Thread(target=body, daemon=True)
        try:
            t.start()
        except BaseException:
            # the detached start never ran — proven never for this
            # call: discharge the planted residue and re-raise
            if att_id is not None and intents is not None:
                intents.clear(att_id)
            guard.__exit__(None, None, None)
            raise
        t.join(remaining)
        if t.is_alive():
            threading.Thread(target=self._reap_start,
                             args=(box, t, att_id), daemon=True).start()
            raise _DeadlineExceeded(
                "runner.start still in flight at bound")
        if "e" in box:
            raise box["e"]
        return box.get("v")

    def _reap_start(self, box, t, attempt_id):
        """Join the abandoned start thread and settle its outcome on
        durable evidence only (D-147/D-148). A PERSISTED handle — the
        record handle_for() can read after the join — is a verified
        start: the child is cancel-verified so it cannot run
        untracked, and the scheduler-side launch intent the outer
        timeout kept is discharged (D-146: an outer timeout never
        discharges it). A 'never' probe — read only after the thread
        has joined, so a detached spawn can no longer land mid-sample
        — is proven non-spawn and also discharges. Everything else
        keeps the intent so the next reconcile reads 'unknown' and
        quarantines retaining both slots: a raised thread, 'unknown',
        a raised probe, no probe at all — and a RETURNED-BUT-
        UNPERSISTED handle, whose bare return value is not durable
        corroboration and may still point at a live unrecorded child
        (D-148/M5P-F1). The process-local start registry is never
        consulted."""
        t.join()
        handle = box.get("v")
        persisted = (self._persisted_handle(attempt_id)
                     if attempt_id is not None else None)
        for h in dict.fromkeys(h for h in (handle, persisted)
                               if h is not None):
            try:
                self._inner.cancel(h)
                dead = scheduler._termination_verified(self._inner, h)
            except Exception:
                dead = False
            # unverifiable: the attempt's quarantine stays the standing
            # guard — no further in-process action is possible
            _ = dead
        if attempt_id is None:
            return
        settled = (persisted is not None
                   or (handle is None and self._probe_never(attempt_id)))
        if settled:
            scheduler.clear_launch_intent(self._data_dir, attempt_id)
        elif handle is None:
            # D-151: the detached start COMPLETED (joined) with no
            # durable settlement — record 'settled' on the retained
            # residue so a later corroborated 'never' is real evidence
            # again; the spawn question is then only what the runner's
            # durable state says. A returned-but-unpersisted handle
            # stays UNSETTLED — positive spawn evidence a live
            # unrecorded child may exist.
            scheduler.settle_launch_intent(self._data_dir, attempt_id)

    def _persisted_handle(self, attempt_id):
        """The durable handle the finished start left behind, if any —
        a thread that raised after persisting it is still a verified
        start."""
        handle_for = getattr(self._inner, "handle_for", None)
        if handle_for is None:
            return None
        try:
            return handle_for(attempt_id)
        except Exception:
            return None

    def _probe_never(self, attempt_id):
        """Proven non-spawn: the runner's durable probe answers 'never'
        — no intent and no handle — read only after the start thread
        has joined."""
        probe = getattr(self._inner, "probe", None)
        if probe is None:
            return False
        try:
            return probe(attempt_id) == "never"
        except Exception:
            return False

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
    never launched — which under the durable start-intent record means
    no intent AND no handle, so 'never' is trustworthy on its own
    (D-143: an intent surviving without a handle reads 'unknown')."""
    if scheduler._termination_verified(runner, handle):
        return True
    probe = getattr(runner, "probe", None)
    if probe is None:
        return False
    try:
        return probe(attempt_id) == "never"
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
