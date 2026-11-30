import argparse
import json
import math
import os
import re
import shutil
import sys

from . import accounts, contracts, decisions, gates, gitops, handoff
from . import milestone, planner, policy, promotion, readiness, scheduler, verifier
from .clock import Clock
from .db import connect, migrate
from .errors import ScopePilotError
from .runners import AcpxRunner, FakeRunner

_ACCOUNT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
_PLAN_SUBCOMMANDS = ("approve", "run")


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    # `plan PROJECT --goal-file F` predates the plan subcommands;
    # normalize it to `plan run PROJECT ...` for one argparse grammar.
    i = 0
    while i < len(argv) and argv[i].startswith("-"):
        i += 2 if argv[i] == "--data-dir" else 1
    if (i + 1 < len(argv) and argv[i] == "plan"
            and argv[i + 1] not in _PLAN_SUBCOMMANDS
            and not argv[i + 1].startswith("-")):
        argv.insert(i + 1, "run")

    p = argparse.ArgumentParser(prog="scopepilot")
    p.add_argument("--data-dir", default=".scopepilot")
    sub = p.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("project")
    ssub = sp.add_subparsers(dest="sub", required=True)
    c = ssub.add_parser("create")
    c.add_argument("--id", required=True)
    c.add_argument("--owner", required=True)
    c.add_argument("--goal-rev", required=True)
    c.add_argument("--outcome", default="")
    c.add_argument("--journey", default="")
    c.add_argument("--template", help="skeleton dir (default: built-in)")
    c.add_argument("--sot-dir", help="source-of-truth destination")
    c = ssub.add_parser("set-spend-limit")
    c.add_argument("--project", required=True)
    c.add_argument("--usd", type=float, required=True)

    sp = sub.add_parser("owner")
    ssub = sp.add_subparsers(dest="sub", required=True)
    c = ssub.add_parser("questions")
    c.add_argument("--project")
    c = ssub.add_parser("answer")
    c.add_argument("qid")
    c.add_argument("--text", required=True)
    c = ssub.add_parser("reports")
    c.add_argument("--project")
    c.add_argument("--since", type=float)

    sp = sub.add_parser("account")
    ssub = sp.add_subparsers(dest="sub", required=True)
    c = ssub.add_parser("enroll")
    c.add_argument("--id", required=True)
    c.add_argument("--alias", required=True)
    c.add_argument("--provider", required=True)
    c.add_argument("--harness", required=True)
    c.add_argument("--owner", required=True)
    c.add_argument("--credential-ref")
    c.add_argument("--capacity", type=int, default=1)
    c.add_argument("--pool", action="append", default=[])
    c.add_argument("--grant", action="append", default=[],
                   help="project:role:backend, repeatable")
    c.add_argument("--launcher", help="argv template; {packet} = prompt")
    c.add_argument("--limit-5h", type=int, help="max seconds per rolling 5h")
    c.add_argument("--limit-week", type=int, help="max seconds per week")
    c = ssub.add_parser("verify")
    c.add_argument("--id", required=True)
    c.add_argument("--assurance", required=True,
                   choices=["operator-attested", "provider-verified"])
    c.add_argument("--verification-type", default="manual")
    for name in ("drain", "revoke", "show", "enable", "disable"):
        c = ssub.add_parser(name)
        c.add_argument("--id", required=True)
    c = ssub.add_parser("limits")
    c.add_argument("--id", required=True)
    c.add_argument("--5h", dest="h5", type=int)
    c.add_argument("--week", type=int)
    c = ssub.add_parser("usage")
    c.add_argument("--id")
    c = ssub.add_parser("discover")
    c.add_argument("--enroll", action="store_true")
    c.add_argument("--project", help="grant project:worker:local when enrolling")
    c = ssub.add_parser("health")
    c.add_argument("--id", required=True)
    c.add_argument("--state", required=True, choices=["ok", "cooldown", "expired"])
    c.add_argument("--cooldown-until", type=float)
    ssub.add_parser("list")

    sp = sub.add_parser("task")
    ssub = sp.add_subparsers(dest="sub", required=True)
    c = ssub.add_parser("add")
    c.add_argument("--id", required=True)
    c.add_argument("--revision", type=int, default=1)
    c.add_argument("--project", required=True)
    c.add_argument("--goal-rev", required=True)
    c.add_argument("--milestone-rev", required=True)
    c.add_argument("--outcome-id", required=True)
    c.add_argument("--role", required=True,
                   choices=["pm", "architect", "worker", "critic"])
    c.add_argument("--backend", required=True,
                   choices=["acpx", "ao", "fake", "local"])
    c.add_argument("--selector", required=True,
                   help='{"mode":"exact","id":...} or {"mode":"pool","name":...}')
    c.add_argument("--base-sha")
    c.add_argument("--allowed-paths", default="[]")
    c.add_argument("--checks", default="[]")
    c.add_argument("--dependencies", default="[]")
    c.add_argument("--criteria", default="[]")

    sp = sub.add_parser("plan")
    ssub = sp.add_subparsers(dest="sub", required=True)
    c = ssub.add_parser("approve")
    c.add_argument("--project", required=True)
    c.add_argument("--milestone-rev", required=True)
    c = ssub.add_parser("run")
    c.add_argument("project")
    c.add_argument("--goal-file", required=True)

    sp = sub.add_parser("check")
    ssub = sp.add_subparsers(dest="sub", required=True)
    c = ssub.add_parser("define")
    c.add_argument("--id", required=True)
    c.add_argument("--version", type=int, default=1)
    c.add_argument("--project", required=True)
    c.add_argument("--argv", required=True, help="JSON array")
    c.add_argument("--timeout", type=int, default=60)
    c = ssub.add_parser("run")
    c.add_argument("--spec", required=True, help="check-id@version")
    c.add_argument("--project", required=True)
    c.add_argument("--sha", required=True)

    sp = sub.add_parser("gate")
    ssub = sp.add_subparsers(dest="sub", required=True)
    c = ssub.add_parser("verdict")
    c.add_argument("--review-job", required=True)
    c.add_argument("--gate", required=True,
                   choices=["plan", "task", "integration", "milestone"])
    c.add_argument("--project", required=True)
    c.add_argument("--subject", required=True, help="e.g. T-save-r2")
    c.add_argument("--criteria-rev", required=True)
    c.add_argument("--verdict", required=True,
                   choices=["PASS", "CHANGES_REQUIRED", "INCONCLUSIVE"])
    c.add_argument("--candidate-sha")
    c.add_argument("--evidence", default="{}")
    c.add_argument("--findings", default="[]")
    c.add_argument("--adjudicates")

    sp = sub.add_parser("submission")
    ssub = sp.add_subparsers(dest="sub", required=True)
    c = ssub.add_parser("verify")
    c.add_argument("--attempt", required=True)
    c.add_argument("--project", required=True)

    sp = sub.add_parser("decision")
    ssub = sp.add_subparsers(dest="sub", required=True)
    c = ssub.add_parser("ask")
    c.add_argument("--project", required=True)
    c.add_argument("--class", dest="klass", required=True,
                   choices=["implementation", "technical", "product", "owner",
                            "design_flaw", "spend_over_limit"])
    c.add_argument("--owner", required=True)
    c.add_argument("--deadline", type=float)
    c.add_argument("--default")
    c.add_argument("--default-authorized", action="store_true")
    c.add_argument("--task", action="append", default=[])
    c.add_argument("--retain-execution", action="store_true")
    c.add_argument("--projected-spend-usd", type=float)
    c = ssub.add_parser("answer")
    c.add_argument("--id", required=True)
    c.add_argument("--text", required=True)
    c.add_argument("--by", default="owner")
    ssub.add_parser("tick")

    sp = sub.add_parser("run")
    ssub = sp.add_subparsers(dest="sub", required=True)
    c = ssub.add_parser("start")
    c.add_argument("--project", required=True)
    c.add_argument("--worker-slots", type=int, default=2)
    c.add_argument("--policy", help="policy TOML (default: packaged)")
    c = ssub.add_parser("status")
    c.add_argument("--project", required=True)

    sp = sub.add_parser("attempt")
    ssub = sp.add_subparsers(dest="sub", required=True)
    c = ssub.add_parser("submit")
    c.add_argument("--id", required=True)
    c.add_argument("--candidate", required=True)
    c.add_argument("--idempotency-key", required=True)
    c.add_argument("--report-digest", default="")
    c = ssub.add_parser("stop")
    c.add_argument("--id", required=True)
    c = ssub.add_parser("handoff")
    c.add_argument("--id", required=True)
    c.add_argument("--backend", required=True,
                   choices=["acpx", "ao", "fake", "local"])
    c.add_argument("--reason", required=True)
    c.add_argument("--checkpoint")
    c = ssub.add_parser("attach")
    c.add_argument("--id", required=True)
    c.add_argument("--external-session", required=True)
    c.add_argument("--account", required=True)

    sp = sub.add_parser("integrate")
    sp.add_argument("--project", required=True)
    sp.add_argument("--task", required=True)
    sp.add_argument("--revision", type=int, required=True)

    sp = sub.add_parser("publish")
    sp.add_argument("--project", required=True)
    sp.add_argument("--milestone-rev", required=True)

    sp = sub.add_parser("milestone")
    ssub = sp.add_subparsers(dest="sub", required=True)
    c = ssub.add_parser("accept")
    c.add_argument("--project", required=True)
    c.add_argument("--milestone-rev", required=True)
    c.add_argument("--journey-check")
    c.add_argument("--by", default="pm")

    sp = sub.add_parser("promotion")
    ssub = sp.add_subparsers(dest="sub", required=True)
    ssub.add_parser("reconcile")

    sp = sub.add_parser("backup")
    sp.add_argument("--dest", required=True)
    sp = sub.add_parser("restore")
    sp.add_argument("--from", dest="src", required=True)

    sub.add_parser("reconcile")
    c = sub.add_parser("receipt")
    c.add_argument("--project", required=True)
    c = sub.add_parser("readiness")
    c.add_argument("--canary", action="store_true",
                   help="run authenticated acpx canaries (opt-in; "
                        "default records canary_result=skipped)")

    args = p.parse_args(argv)
    clock = Clock()
    conn = connect(args.data_dir)
    migrate(conn, clock)
    try:
        out = _dispatch(args, conn, clock)
    except ScopePilotError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    if out is not None:
        print(json.dumps(out, indent=2, default=str))
    return 0


def _dispatch(args, conn, clock):
    now = clock.now()
    if args.cmd == "project" and args.sub == "set-spend-limit":
        if not math.isfinite(args.usd) or args.usd < 0:
            raise ScopePilotError("spend limit must be a finite non-negative amount")
        cur = conn.execute("UPDATE projects SET spend_limit_usd=? WHERE project_id=?",
                           (args.usd, args.project))
        if not cur.rowcount:
            raise ScopePilotError(f"project {args.project} not found")
        return {"project_id": args.project, "spend_limit_usd": args.usd}
    if args.cmd == "owner":
        if args.sub == "answer":
            row = conn.execute("SELECT decision_class FROM decisions WHERE question_id=? AND status='open'", (args.qid,)).fetchone()
            if row is None or row["decision_class"] not in ("design_flaw", "spend_over_limit"):
                raise ScopePilotError("open owner question not found")
            decisions.answer(conn, args.qid, text=args.text, answered_by="owner", now=now)
            return {"question_id": args.qid, "status": "answered"}
        if args.sub == "questions":
            sql = "SELECT * FROM decisions WHERE status='open' AND decision_class IN ('design_flaw','spend_over_limit')"
            params = []
            if args.project:
                sql += " AND project_id=?"
                params.append(args.project)
            return [dict(row) for row in conn.execute(sql + " ORDER BY created_at, question_id", params)]
        if args.sub == "reports":
            from . import reports
            reports.export_pending(conn, args.data_dir, now=now)
            return reports.list_reports(conn, project_id=args.project, since=args.since)
    if args.cmd == "project" and args.sub == "create":
        from . import template
        sot = args.sot_dir or f"{args.data_dir}/sot/{args.id}"
        digest, base_sha = template.materialize(sot, args.id, args.template)
        conn.execute(
            "INSERT INTO projects (project_id, owner, goal_revision, outcome,"
            " journey, sot_path, template_digest, sot_base_sha, created_at)"
            " VALUES (?,?,?,?,?,?,?,?,?)",
            (args.id, args.owner, args.goal_rev, args.outcome, args.journey,
             sot, digest, base_sha, str(now)))
        gitops.init_canonical(f"{args.data_dir}/repos", args.id)
        return {"project_id": args.id, "sot": sot,
                "template_digest": digest, "sot_base_sha": base_sha}

    if args.cmd == "account":
        if args.sub == "enroll":
            if not _ACCOUNT_ID_RE.match(args.id):
                raise ValueError(f"invalid account_id: {args.id!r}")
            acpx_base = os.path.abspath(os.path.join(args.data_dir, "profiles", "acpx"))
            home = os.path.join(acpx_base, args.id, "home")
            abs_home = os.path.abspath(home)
            if not abs_home.startswith(acpx_base + os.sep):
                raise ValueError(f"account home path traversal: {args.id!r}")
            accounts.enroll(conn, account_id=args.id, provider=args.provider,
                            harness=args.harness, alias=args.alias,
                            owner=args.owner, credential_ref=args.credential_ref,
                            capacity=args.capacity, now=now)
            if args.credential_ref:
                os.makedirs(os.path.dirname(abs_home), exist_ok=True)
                if os.path.islink(abs_home) or os.path.exists(abs_home):
                    if os.path.islink(abs_home):
                        os.unlink(abs_home)
                    elif os.path.isdir(abs_home):
                        shutil.rmtree(abs_home)
                    else:
                        os.remove(abs_home)
                os.symlink(os.path.abspath(args.credential_ref), abs_home)
            if args.launcher:
                conn.execute("UPDATE accounts SET launcher=? WHERE account_id=?",
                             (args.launcher, args.id))
            if args.limit_5h is not None or args.limit_week is not None:
                accounts.set_limits(conn, args.id, limit_5h=args.limit_5h,
                                    limit_week=args.limit_week, now=now)
            for g in args.grant:
                project_id, role, backend = g.split(":")
                accounts.grant(conn, args.id, project_id, role, backend)
            for pool in args.pool:
                accounts.add_to_pool(conn, pool, args.id)
            return {"account_id": args.id}
        if args.sub == "verify":
            accounts.verify(conn, args.id, assurance=args.assurance,
                            verification_type=args.verification_type, now=now)
            return {"account_id": args.id, "lifecycle": "active"}
        if args.sub == "drain":
            accounts.drain(conn, args.id, now=now)
            return {"account_id": args.id, "lifecycle": "draining"}
        if args.sub == "revoke":
            accounts.revoke(conn, args.id, now=now)
            return {"account_id": args.id, "lifecycle": "revoked"}
        if args.sub == "enable":
            accounts.set_enabled(conn, args.id, True, now=now)
            return {"account_id": args.id, "enabled": True}
        if args.sub == "disable":
            accounts.set_enabled(conn, args.id, False, now=now)
            return {"account_id": args.id, "enabled": False}
        if args.sub == "limits":
            accounts.set_limits(conn, args.id, limit_5h=args.h5,
                                limit_week=args.week, now=now)
            return {"account_id": args.id}
        if args.sub == "usage":
            return accounts.usage_report(conn, args.id, now=now)
        if args.sub == "discover":
            return _discover(args, conn, now)
        if args.sub == "health":
            accounts.set_health(conn, args.id, args.state,
                                cooldown_until=args.cooldown_until, now=now)
            return {"account_id": args.id, "health": args.state}
        if args.sub == "show":
            row = conn.execute(
                "SELECT * FROM accounts WHERE account_id=?",
                (args.id,)).fetchone()
            if row is None:
                raise ScopePilotError(f"account {args.id} not found")
            return dict(row)
        if args.sub == "list":
            return [dict(r) for r in conn.execute(
                "SELECT account_id, alias, provider, harness, lifecycle,"
                " assurance, health, capacity FROM accounts")]

    if args.cmd == "task" and args.sub == "add":
        sel = json.loads(args.selector)
        if sel.get("mode") not in ("exact", "pool"):
            raise ScopePilotError("selector mode must be exact|pool")
        contracts.add_task(
            conn, task_id=args.id, task_revision=args.revision,
            project_id=args.project, goal_revision=args.goal_rev,
            milestone_revision=args.milestone_rev, outcome_id=args.outcome_id,
            role=args.role, backend=args.backend, account_selector=sel,
            base_sha=args.base_sha,
            allowed_paths=json.loads(args.allowed_paths),
            mandatory_checks=json.loads(args.checks),
            dependencies=json.loads(args.dependencies),
            criterion_ids=json.loads(args.criteria), now=now)
        return {"task_id": args.id, "status": "proposed"}

    if args.cmd == "plan" and args.sub == "approve":
        return {"eligible": contracts.approve_plan(
            conn, args.project, milestone_revision=args.milestone_rev,
            now=now)}

    if args.cmd == "plan" and args.sub == "run":
        return planner.run_plan(
            conn, project_id=args.project, goal_file=args.goal_file,
            runners=_all_runners(args), clock=clock,
            data_dir=args.data_dir)

    if args.cmd == "check" and args.sub == "define":
        repo = f"{args.data_dir}/repos/{args.project}.git"
        return {"env_digest": verifier.define_check(
            conn, project_id=args.project, check_id=args.id,
            version=args.version, argv=json.loads(args.argv),
            repo_path=repo, timeout_s=args.timeout, now=now)}

    if args.cmd == "check" and args.sub == "run":
        r = verifier.run_check(
            conn, canonical_repo=f"{args.data_dir}/repos/{args.project}.git",
            sha=args.sha, check_spec=args.spec,
            workdirs_dir=f"{args.data_dir}/workdirs",
            project_id=args.project, now=now)
        return dict(r)

    if args.cmd == "gate" and args.sub == "verdict":
        vid = gates.record_verdict(
            conn, review_job_id=args.review_job, gate=args.gate,
            project_id=args.project, subject_revision=args.subject,
            criteria_revision=args.criteria_rev, verdict=args.verdict,
            criterion_evidence=json.loads(args.evidence),
            findings=json.loads(args.findings),
            candidate_sha=args.candidate_sha,
            adjudicates=args.adjudicates, now=now)
        return {"verdict_id": vid}

    if args.cmd == "submission" and args.sub == "verify":
        return gates.verify_submission(
            conn, canonical_repo=f"{args.data_dir}/repos/{args.project}.git",
            workdirs_dir=f"{args.data_dir}/workdirs",
            attempt_id=args.attempt, now=now)

    if args.cmd == "decision":
        if args.sub == "ask":
            qid = decisions.ask(
                conn, project_id=args.project, decision_class=args.klass,
                owner=args.owner, deadline=args.deadline,
                default_action=args.default,
                default_authorized=args.default_authorized,
                affected_tasks=args.task,
                stop_execution=not args.retain_execution,
                projected_spend_usd=args.projected_spend_usd, now=now)
            return {"question_id": qid}
        if args.sub == "answer":
            decisions.answer(conn, args.id, text=args.text,
                             answered_by=args.by, now=now)
            return {"question_id": args.id, "status": "answered"}
        if args.sub == "tick":
            from . import notify, reports
            notify.retry(conn, now=now)
            reports.export_pending(conn, args.data_dir, now=now)
            return {"defaulted": decisions.apply_due_defaults(conn, now=now)}

    if args.cmd == "run" and args.sub == "start":
        scheduler.ensure_worker_slots(conn, args.worker_slots)
        scheduler.reconcile(conn, _all_runners(args), now=now)
        return scheduler.dispatch_pass(
            conn, args.project, _all_runners(args), now=now,
            policy=policy.load_policy(args.policy))

    if args.cmd == "run" and args.sub == "status":
        out = scheduler.status(conn, args.project)
        out["usage"] = accounts.usage_report(conn, now=now)
        return out

    if args.cmd == "attempt" and args.sub == "submit":
        sid = scheduler.submit_candidate(
            conn, attempt_id=args.id, candidate_sha=args.candidate,
            idempotency_key=args.idempotency_key,
            report_digest=args.report_digest, now=now)
        return {"submission_id": sid}

    if args.cmd == "attempt" and args.sub == "stop":
        scheduler.stop_attempt(conn, args.id, now=now)
        return {"attempt_id": args.id, "state": "stopped"}

    if args.cmd == "attempt" and args.sub == "handoff":
        return {"successor": handoff.handoff(
            conn, attempt_id=args.id, to_backend=args.backend,
            reason=args.reason, checkpoint_sha=args.checkpoint, now=now)}

    if args.cmd == "attempt" and args.sub == "attach":
        handoff.attach(conn, attempt_id=args.id,
                       external_session=args.external_session,
                       account_id=args.account, now=now)
        return {"attempt_id": args.id, "state": "running"}

    if args.cmd == "integrate":
        return {"staging_sha": promotion.integrate(
            conn, canon=f"{args.data_dir}/repos/{args.project}.git",
            workdirs_dir=f"{args.data_dir}/workdirs",
            project_id=args.project, task_id=args.task,
            task_revision=args.revision, now=now)}

    if args.cmd == "publish":
        return {"intent_id": promotion.publish(
            conn, canon=f"{args.data_dir}/repos/{args.project}.git",
            project_id=args.project,
            milestone_revision=args.milestone_rev, now=now)}

    if args.cmd == "milestone" and args.sub == "accept":
        return {"intent_id": milestone.accept(
            conn, canon=f"{args.data_dir}/repos/{args.project}.git",
            workdirs_dir=f"{args.data_dir}/workdirs",
            project_id=args.project, milestone_revision=args.milestone_rev,
            journey_check=args.journey_check, accepted_by=args.by, now=now)}

    if args.cmd == "promotion" and args.sub == "reconcile":
        repos = f"{args.data_dir}/repos"
        out = {}
        for repo in os.listdir(repos) if os.path.isdir(repos) else []:
            canon = os.path.join(repos, repo)
            r = promotion.reconcile_promotions(conn, canon=canon, now=now)
            for k, v in r.items():
                out.setdefault(k, []).extend(v)
        return out

    if args.cmd == "backup":
        promotion.backup(args.data_dir, args.dest)
        return {"backup": args.dest}

    if args.cmd == "restore":
        promotion.restore(args.src, args.data_dir)
        return {"restored": args.data_dir}

    if args.cmd == "reconcile":
        return scheduler.reconcile(conn, _all_runners(args), now=now)

    if args.cmd == "receipt":
        return [dict(r) for r in conn.execute(
            "SELECT event_id, kind, actor, attempt_id, payload, created_at"
            " FROM events WHERE project_id=? ORDER BY event_id",
            (args.project,))]

    if args.cmd == "readiness":
        return readiness.run_readiness(conn, args.data_dir,
                                       canary=args.canary, now=now)
    raise ScopePilotError(f"unknown command {args.cmd} {args.sub}")


def _all_runners(args):
    from .runners import LocalRunner
    return {"fake": FakeRunner(f"{args.data_dir}/fake-runner.json"),
            "acpx": AcpxRunner(f"{args.data_dir}/profiles/acpx"),
            "local": LocalRunner(f"{args.data_dir}/local-runner.json")}


# agent_id -> (binary, provider, harness, launcher template or None)
_KNOWN_LOCAL = {
    "claude": ("claude", "anthropic", "claude-code", 'claude -p "{packet}"'),
    "devin": ("devin", "cognition", "devin", None),
    "antigravity": ("antigravity", "google", "antigravity", None),
    "kiro": ("kiro-cli", "aws", "kiro", None),
    "codex": ("codex", "openai", "codex-cli", 'codex exec "{packet}"'),
    "opencode": ("opencode", "opencode", "opencode",
                 'opencode run "{packet}"'),
    "windsurf": ("windsurf", "codeium", "windsurf", None),
}


def _discover(args, conn, now):
    import shutil
    found, enrolled = [], []
    for name, (binary, provider, harness, launcher) in _KNOWN_LOCAL.items():
        path = shutil.which(binary)
        if not path:
            continue
        found.append({"agent": name, "binary": path})
        if args.enroll:
            account_id = f"local-{name}"
            exists = conn.execute(
                "SELECT 1 FROM accounts WHERE account_id=?",
                (account_id,)).fetchone()
            if exists:
                continue
            accounts.enroll(conn, account_id=account_id, provider=provider,
                            harness=harness, alias=name, owner="operator",
                            credential_ref=os.path.dirname(path), now=now)
            if launcher:
                conn.execute(
                    "UPDATE accounts SET launcher=? WHERE account_id=?",
                    (launcher, account_id))
            if args.project:
                accounts.grant(conn, account_id, args.project,
                               "worker", "local")
            enrolled.append(account_id)
    return {"found": found, "enrolled": enrolled}


if __name__ == "__main__":
    sys.exit(main())
