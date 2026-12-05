import argparse
import json
import math
import os
import re
import shutil
import sys

from . import accounts, ao_adapter, ao_agent, contracts, cutover, decisions
from . import gates, gitops, handoff, lessons, milestone, planner, policy, project_create
from . import promotion, readiness, scheduler, shadow_compare, teamrun_import, verifier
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
    c.add_argument("--from-repo", help="adopt a local git repository")
    c.add_argument("--ref", help="source ref to adopt with --from-repo "
                                 "(default: HEAD)")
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
    c.add_argument("--teamrun-agent",
                   help="team-run ledger agent this account maps to")
    c.add_argument("--sandbox-ro", dest="sandbox_ro_paths",
                   action="append", default=[], metavar="PATH",
                   help="additional read-only sandbox path, repeatable")
    c.add_argument("--sandbox-rw", dest="sandbox_rw_paths",
                   action="append", default=[], metavar="PATH",
                   help="additional read-write sandbox path, repeatable")
    c = ssub.add_parser("verify")
    c.add_argument("--id", required=True)
    c.add_argument("--assurance", required=True,
                   choices=["operator-attested", "provider-verified"])
    c.add_argument("--verification-type", default="manual")
    for name in ("drain", "revoke", "show", "enable", "disable"):
        c = ssub.add_parser(name)
        c.add_argument("--id", required=True)
        if name == "enable":
            c.add_argument("--owner-evidence",
                           help="required when enabling a catalog-disabled account")
    c = ssub.add_parser("limits")
    c.add_argument("--id", required=True)
    c.add_argument("--5h", dest="h5", type=int)
    c.add_argument("--week", type=int)
    c = ssub.add_parser("usage")
    c.add_argument("--id")
    c = ssub.add_parser("discover")
    c.add_argument("--enroll", action="store_true")
    c.add_argument("--project",
                   help="grant catalog roles on local backend when enrolling")
    c = ssub.add_parser("health")
    c.add_argument("--id", required=True)
    c.add_argument("--state", required=True, choices=["ok", "cooldown", "expired"])
    c.add_argument("--cooldown-until", type=float)
    c = ssub.add_parser("list")
    c.add_argument("--catalog", action="store_true",
                   help="show every catalog entry with its current state")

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
    c.add_argument("--tier", choices=["A", "B", "C"])
    c.add_argument("--threats", help="comma-separated tier-A threat IDs")

    sp = sub.add_parser("lesson")
    ssub = sp.add_subparsers(dest="sub", required=True)
    c = ssub.add_parser("add")
    c.add_argument("text")
    c.add_argument("--paths", action="append", default=[])
    c.add_argument("--tags", action="append", default=[])
    c.add_argument("--source")
    ssub.add_parser("list")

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
    c.add_argument("--report-json", help="worker report JSON object")
    c = ssub.add_parser("show")
    c.add_argument("id")
    c = ssub.add_parser("stop")
    c.add_argument("--id", required=True)
    c = ssub.add_parser("resolve")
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

    sp = sub.add_parser("ao")
    ssub = sp.add_subparsers(dest="sub", required=True)
    c = ssub.add_parser("sessions",
                        help="list recorded AO sessions for a project")
    c.add_argument("project")
    c = ssub.add_parser("spawn-worker")
    c.add_argument("attempt_id")
    c.add_argument("--project", default=None)
    c.add_argument("--harness", default=None,
                   help="AO harness (default: the enrolled account's "
                        "harness; only claude-code/codex carry a "
                        "documented per-session credential binding)")
    c.add_argument("--account", default=None,
                   help="ScopePilot account_id")
    c.add_argument("--ao-account", default=None,
                   help="AO subscription account id; may only confirm "
                        "the account's enrolled credential_ref "
                        "(claude-code/codex only)")
    c = ssub.add_parser("resolve",
                        help="operator resolution for a lock-held or "
                             "quarantined-NULL AO attempt (D-58)")
    c.add_argument("attempt_id")
    g = c.add_mutually_exclusive_group(required=True)
    g.add_argument("--session", dest="session_id", default=None,
                   help="bind this verified novel AO session id")
    g.add_argument("--none", action="store_true",
                   help="the spawn produced no session — verify the "
                        "listing is clean, then stop and release")
    # M11/D-161: ScopePilot-as-orchestrator rules adapter. `status`
    # prints the adapter state (enabled|disabled|drifted); the session
    # listing moved to `ao sessions`. --data-dir is accepted after each
    # subcommand too (SUPPRESS keeps the global value when absent).
    for name in ("enable", "disable", "status"):
        c = ssub.add_parser(name)
        c.add_argument("project")
        c.add_argument("--data-dir", default=argparse.SUPPRESS)
        if name == "enable":
            c.add_argument("--harness", required=True,
                           choices=list(ao_adapter._HARNESSES))

    sp = sub.add_parser("import")
    ssub = sp.add_subparsers(dest="sub", required=True)
    c = ssub.add_parser("team-run")
    c.add_argument("ledger")
    c.add_argument("--project", required=True)

    sp = sub.add_parser("shadow")
    ssub = sp.add_subparsers(dest="sub", required=True)
    c = ssub.add_parser("compare")
    c.add_argument("project")
    c.add_argument("--ledger", required=True)
    c = ssub.add_parser("follow")
    c.add_argument("project")
    c.add_argument("--ledger", required=True)
    c.add_argument("--once", action="store_true")
    c.add_argument("--interval", type=float,
                   default=cutover.DEFAULT_INTERVAL_S)
    c.add_argument("--policy", help="policy TOML (default: packaged)")

    sp = sub.add_parser("cutover")
    sp.add_argument("project")
    sp.add_argument("--approval",
                    help="approval evidence text; required to go live,"
                         " optional reason on --revert")
    sp.add_argument("--revert", action="store_true",
                    help="return the project to shadow mode")

    sub.add_parser("reconcile")
    c = sub.add_parser("receipt")
    c.add_argument("--project", required=True)
    c = sub.add_parser("readiness")
    c.add_argument("--project",
                   help="project id for the per-project production checks")
    rmode = c.add_mutually_exclusive_group()
    rmode.add_argument("--canary", action="store_true",
                       help="run authenticated acpx canaries (opt-in; "
                            "default records canary_result=skipped)")
    rmode.add_argument("--production", action="store_true",
                       help="production readiness gate: named checks "
                            "with pass/fail/skip, read-only, exit 1 "
                            "when any check fails")

    args = p.parse_args(argv)
    # M11/D-161: the rules-adapter commands never touch the DB — state
    # lives under <data-dir>/ao-adapter/ and all I/O is the documented
    # AO get/set-config surface. Dispatch them BEFORE connect/migrate
    # so `ao status` (and a refused enable/disable) never creates the
    # data dir or scopepilot.db (AC-S1 read-only).
    if args.cmd == "ao" and args.sub in ("enable", "disable", "status"):
        try:
            out = _ao_adapter_cmd(args)
        except ScopePilotError as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
        if out is not None:
            print(json.dumps(out, indent=2, default=str))
        return 0
    clock = Clock()
    # AC-P1: the production gate is strictly read-only — it must not
    # run connect()/migrate() at all (connect() chmods the data dir,
    # creates the db file and sets journal_mode; migrate() rewrites
    # hold triggers). The gate opens the db mode=ro itself.
    if args.cmd == "readiness" and args.production:
        try:
            out = readiness.run_production_gate(
                args.data_dir, project_id=args.project, now=clock.now())
        except ScopePilotError as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
        print(json.dumps(out, indent=2, default=str))
        return 1 if any(c.get("status") == "fail" for c in out) else 0
    # Restore replaces the target DB itself; connecting/migrating first would
    # create empty WAL sidecars that can mask the copied backup.
    if args.cmd == "restore":
        try:
            promotion.restore(args.src, args.data_dir)
        except ScopePilotError as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
        print(json.dumps({"restored": args.data_dir}, indent=2, default=str))
        return 0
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
        return project_create.create_project(
            conn, args.data_dir, project_id=args.id, owner=args.owner,
            goal_revision=args.goal_rev, outcome=args.outcome,
            journey=args.journey, template_dir=args.template,
            sot_dir=args.sot_dir, from_repo=args.from_repo, ref=args.ref,
            now=now)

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
                            capacity=args.capacity,
                            teamrun_agent=args.teamrun_agent,
                            sandbox_ro_paths=args.sandbox_ro_paths,
                            sandbox_rw_paths=args.sandbox_rw_paths,
                            now=now)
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
            # D-44/F7/D-58: revoke releases live attempts' slots inside
            # accounts.revoke — ensure the AO sessions of this account's
            # live attempts are dead first (recorded handle via
            # kill+confirm; NULL-handle claimed attempts are an
            # unresolved spawn → quarantine + refusal to `ao resolve`)
            # so no release bypasses the kill+confirm contract or
            # strands an orphan session. An unconfirmable kill aborts
            # the revoke rather than freeing a live session's slots.
            for r in conn.execute(
                    "SELECT attempt_id FROM attempts WHERE account_id=?"
                    " AND backend='ao'"
                    " AND state IN ('reserved','running',"
                    " 'waiting_decision','cancelling','quarantined')",
                    (args.id,)):
                ao_agent.ensure_no_live_session(
                    conn, r["attempt_id"], now=now)
            accounts.revoke(conn, args.id, now=now, runners=_all_runners(args))
            return {"account_id": args.id, "lifecycle": "revoked"}
        if args.sub == "enable":
            accounts.set_enabled(conn, args.id, True, now=now,
                                 owner_evidence=args.owner_evidence,
                                 data_dir=args.data_dir)
            out = {"account_id": args.id, "enabled": True}
            if args.owner_evidence:
                out["owner_evidence"] = args.owner_evidence.strip()
            return out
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
            if args.catalog:
                return _list_catalog(args, conn)
            return [dict(r) for r in conn.execute(
                "SELECT account_id, alias, provider, harness, lifecycle,"
                " assurance, health, capacity, teamrun_agent FROM accounts")]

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
            criterion_ids=json.loads(args.criteria), risk=args.tier,
            threats=args.threats, now=now)
        return {"task_id": args.id, "status": "proposed"}

    if args.cmd == "lesson":
        if args.sub == "add":
            return {"lesson_id": lessons.add_lesson(
                conn, args.text, paths=args.paths, tags=args.tags,
                source=args.source, now=now)}
        if args.sub == "list":
            return lessons.list_lessons(conn)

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
            if not args.retain_execution:
                # D-44/F7: stop_execution releases the latest live
                # attempt of each affected task inside decisions.ask —
                # kill that same attempt's AO session evidence first
                # (mirroring ask's own selection so no other attempt's
                # session is killed and no release bypasses the
                # kill+confirm contract or strands an orphan session).
                # An unconfirmable kill aborts the ask.
                for task_id in args.task:
                    r = conn.execute(
                        "SELECT a.attempt_id, a.backend"
                        " FROM attempts a JOIN tasks t"
                        " ON a.task_id=t.task_id"
                        " AND a.task_revision=t.task_revision"
                        " WHERE t.task_id=? AND a.state IN"
                        " ('reserved','running','quarantined')"
                        " ORDER BY a.created_at DESC LIMIT 1",
                        (task_id,)).fetchone()
                    if r is not None and r["backend"] == "ao":
                        ao_agent.ensure_no_live_session(
                            conn, r["attempt_id"], now=now)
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
        out = scheduler.dispatch_pass(
            conn, args.project, _all_runners(args), now=now,
            policy=policy.load_policy(args.policy))
        out["ao_unaccounted"] = _ao_detect_all(
            conn, now, project_id=args.project)
        return out

    if args.cmd == "run" and args.sub == "status":
        out = scheduler.status(conn, args.project)
        out["usage"] = accounts.usage_report(conn, now=now)
        return out

    if args.cmd == "attempt" and args.sub == "submit":
        report = json.loads(args.report_json) if args.report_json else None
        if report is not None and not isinstance(report, dict):
            raise ScopePilotError("--report-json must be a JSON object")
        sid = scheduler.submit_candidate(
            conn, attempt_id=args.id, candidate_sha=args.candidate,
            idempotency_key=args.idempotency_key,
            report_digest=args.report_digest, report=report, now=now,
            runner=_attempt_runner(conn, args.id, _all_runners(args)))
        return {"submission_id": sid}

    if args.cmd == "attempt" and args.sub == "show":
        row = conn.execute(
            "SELECT * FROM attempts WHERE attempt_id=?", (args.id,)).fetchone()
        if row is None:
            raise ScopePilotError(f"attempt {args.id}: not found")
        return dict(row)

    if args.cmd == "attempt" and args.sub == "stop":
        # D-44: a recorded AO session is killed + confirmed via
        # ao session ls before slots release; other attempts keep
        # scheduler.stop_attempt semantics while supplying runner evidence.
        ao_agent.stop_session(
            conn, args.id, now=now,
            runner=_attempt_runner(conn, args.id, _all_runners(args)))
        return {"attempt_id": args.id, "state": "stopped"}

    if args.cmd == "attempt" and args.sub == "resolve":
        return scheduler.resolve_legacy_quarantine(
            conn, args.id, runners=_all_runners(args), now=now)

    if args.cmd == "attempt" and args.sub == "handoff":
        # D-44: handoff releases the source attempt's slots inside
        # handoff.handoff — a recorded AO session must be killed and
        # confirmed dead first, or the source quarantines and the
        # handoff is refused.
        ao_agent.ensure_session_dead(conn, args.id, now=now)
        return {"successor": handoff.handoff(
            conn, attempt_id=args.id, to_backend=args.backend,
            reason=args.reason, checkpoint_sha=args.checkpoint, now=now,
            runner=_attempt_runner(conn, args.id, _all_runners(args)))}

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

    if args.cmd == "reconcile":
        report = scheduler.reconcile(conn, _all_runners(args), now=now)
        report["ao_unaccounted"] = _ao_detect_all(conn, now)
        return report

    if args.cmd == "import" and args.sub == "team-run":
        return teamrun_import.import_ledger(
            conn, args.ledger, project_id=args.project, now=now)

    if args.cmd == "shadow" and args.sub == "compare":
        result = shadow_compare.compare_project(conn, args.project,
                                                args.ledger)
        return {"project_id": result["report"]["project_id"],
                "ledger_sha256": result["report"]["ledger_sha256"],
                "totals": result["report"]["totals"],
                "mismatches": result["report"]["mismatches"],
                "json_path": result["json_path"],
                "markdown_path": result["markdown_path"]}

    if args.cmd == "shadow" and args.sub == "follow":
        return {"project_id": args.project,
                "cycles": cutover.follow(
                    conn, args.project, args.ledger, _all_runners(args),
                    clock=clock, interval_s=args.interval, once=args.once,
                    policy=(policy.load_policy(args.policy)
                            if args.policy else None))}

    if args.cmd == "cutover":
        if args.revert:
            return cutover.revert(conn, args.project,
                                  approval=args.approval, now=now)
        if not args.approval or not args.approval.strip():
            raise ScopePilotError("cutover requires --approval TEXT")
        return cutover.cutover(conn, args.project,
                               approval=args.approval, now=now)

    if args.cmd == "ao":
        if args.sub == "sessions":
            return ao_agent.status(conn, args.project, now=now)
        if args.sub == "spawn-worker":
            return ao_agent.spawn_worker(
                conn, args.attempt_id, project_id=args.project,
                harness=args.harness, account_id=args.account,
                ao_account=args.ao_account, now=now)
        if args.sub == "resolve":
            return ao_agent.resolve_attempt(
                conn, args.attempt_id, session_id=args.session_id,
                none=args.none, now=now)

    if args.cmd == "receipt":
        return [dict(r) for r in conn.execute(
            "SELECT event_id, kind, actor, attempt_id, payload, created_at"
            " FROM events WHERE project_id=? ORDER BY event_id",
            (args.project,))]

    if args.cmd == "readiness":
        return readiness.run_readiness(conn, args.data_dir,
                                       canary=args.canary, now=now)
    raise ScopePilotError(f"unknown command {args.cmd} {args.sub}")


def _ao_adapter_cmd(args):
    """M11/D-161 rules-adapter commands — DB-free, so they are
    dispatched before connect/migrate and `ao status` stays strictly
    read-only."""
    if args.sub == "enable":
        return ao_adapter.enable(args.data_dir, args.project,
                                 harness=args.harness)
    if args.sub == "disable":
        return ao_adapter.disable(args.data_dir, args.project)
    if args.sub == "status":
        print(ao_adapter.status(args.data_dir, args.project))
        return None
    raise ScopePilotError(f"unknown ao adapter command {args.sub}")


def _all_runners(args):
    from .runners import LocalRunner
    return {"fake": FakeRunner(f"{args.data_dir}/fake-runner.json"),
            "acpx": AcpxRunner(f"{args.data_dir}/profiles/acpx"),
            "local": LocalRunner(f"{args.data_dir}/local-runner.json")}


def _attempt_runner(conn, attempt_id, runners):
    row = conn.execute(
        "SELECT runner, backend FROM attempts WHERE attempt_id=?",
        (attempt_id,)).fetchone()
    if row is None:
        return None
    return runners.get(row["runner"] or row["backend"])


def _ao_detect_all(conn, now, project_id=None):
    """Unaccounted-session detection on every coordinator tick: scan
    each project AO activity touches (ao-backend attempts) for live
    sessions ScopePilot did not launch — warning-only alerts; the tick
    never binds (D-58). Read-only ``ao session ls`` per project; an
    unreachable daemon fails closed like every other ao call."""
    q = "SELECT DISTINCT project_id FROM attempts WHERE backend='ao'"
    if project_id:
        q = f"SELECT project_id FROM ({q}) WHERE project_id=?"
        args = (project_id,)
    else:
        q = f"SELECT project_id FROM ({q}) WHERE project_id IS NOT NULL"
        args = ()
    out = {}
    for row in conn.execute(q, args).fetchall():
        scan = ao_agent.detect_unaccounted_sessions(
            conn, row["project_id"], now=now)
        if scan["unaccounted"] or scan["bound"]:
            out[row["project_id"]] = scan
    return out


_CATALOG_GRANT_ROLE = {
    "lead": "pm",
    "worker": "worker",
    "critic": "critic",
}


def _discover(args, conn, now):
    from . import agent_catalog
    from .db import record_event, tx

    cat = agent_catalog.load_catalog(data_dir=args.data_dir)
    found, enrolled, disabled, unusable = [], [], [], []
    candidates = []
    signed_out_updates = []

    for agent, acct in cat.iter_accounts():
        usable, u_reason = agent_catalog.check_account_usability(agent, acct)
        if not usable:
            unusable.append({
                "agent": agent.agent_id,
                "account_id": acct.account_id,
                "reason": u_reason,
                "status": f"unusable({u_reason})",
            })
            continue
        existing = conn.execute(
            "SELECT enabled FROM accounts WHERE account_id=?",
            (acct.account_id,)).fetchone()
        meta_existing = (accounts.get_catalog_meta(conn, acct.account_id)
                         if existing is not None else None)
        enable_state = accounts.catalog_enable_state(
            conn, acct.account_id, data_dir=args.data_dir, catalog=cat)
        current_evidence = enable_state["current_owner_evidence"]
        stored_evidence = enable_state["stored_owner_evidence"]
        has_ev = bool(
            current_evidence
            or (stored_evidence
                and not enable_state["operator_hard_disabled"]))
        eff_enabled = (
            bool(existing["enabled"])
            if (existing is not None and (acct.enabled or has_ev))
            else acct.enabled
        )
        pf = None
        if eff_enabled and agent.model_list_argv:
            pf = agent_catalog.probe_account_models(agent, acct)
            if pf and pf.get("status") == "signed-out":
                unusable.append({
                    "agent": agent.agent_id,
                    "account_id": acct.account_id,
                    "reason": "signed-out",
                    "status": "unusable(signed-out)",
                })
                signed_out_updates.append((agent, acct, pf))
                continue
        found.append({
            "agent": agent.agent_id,
            "account_id": acct.account_id,
            "binary": shutil.which(agent.binary),
            "home_dir": acct.home_dir,
            "enabled": eff_enabled,
        })
        if not eff_enabled:
            disabled.append({
                "agent": agent.agent_id,
                "account_id": acct.account_id,
                "reason": (enable_state["disabled_reason"]
                           or acct.disabled_reason
                           or (meta_existing or {}).get("disabled_reason")
                           or "disabled"),
            })
        candidates.append((agent, acct, pf, enable_state))

    if signed_out_updates or args.enroll:
        with tx(conn):
            for agent, acct, pf in signed_out_updates:
                exists = conn.execute(
                    "SELECT 1 FROM accounts WHERE account_id=?",
                    (acct.account_id,)).fetchone()
                if exists is not None:
                    accounts.upsert_catalog_meta(
                        conn, acct.account_id, agent_id=agent.agent_id,
                        home_dir=acct.home_dir, env=acct.env,
                        sandbox_rw_paths=acct.sandbox_rw_paths,
                        disabled_reason=acct.disabled_reason,
                        catalog_disabled=acct.catalog_disabled,
                        owner_evidence=acct.owner_evidence,
                        allowed_tiers=agent.allowed_tiers, now=now)
                    accounts.record_model_preflight(
                        conn, acct.account_id, agent=agent, result=pf, now=now)
            if args.enroll:
                for agent, acct, pf, enable_state in candidates:
                    aid = acct.account_id
                    row = conn.execute(
                        "SELECT enabled FROM accounts WHERE account_id=?",
                        (aid,)).fetchone()
                    launcher = agent_catalog.render_launcher(agent)
                    if row is None:
                        accounts.enroll(
                            conn,
                            account_id=aid,
                            provider=agent.provider,
                            harness=agent.harness,
                            alias=aid,
                            owner="operator",
                            credential_ref=os.path.expanduser(acct.home_dir),
                            capacity=acct.capacity,
                            teamrun_agent=agent.teamrun_agent,
                            now=now,
                        )
                        accounts.verify(
                            conn, aid, assurance="operator-attested",
                            verification_type="discover", now=now)
                        conn.execute(
                            "UPDATE accounts SET launcher=? WHERE account_id=?",
                            (launcher, aid))
                        if not acct.enabled:
                            conn.execute(
                                "UPDATE accounts SET enabled=0"
                                " WHERE account_id=?", (aid,))
                            record_event(
                                conn, "account.disabled", "operator",
                                payload=json.dumps({
                                    "account_id": aid,
                                    "reason": acct.disabled_reason}),
                                now=now)
                        enrolled.append(aid)
                    else:
                        conn.execute(
                            "UPDATE accounts SET launcher=?, teamrun_agent=?,"
                            " capacity=? WHERE account_id=?",
                            (launcher, agent.teamrun_agent, acct.capacity,
                             aid))
                        current_evidence = enable_state[
                            "current_owner_evidence"]
                        if not acct.enabled and not current_evidence:
                            meta = accounts.get_catalog_meta(conn, aid)
                            stored_evidence = (
                                meta and meta.get("owner_evidence"))
                            if (enable_state["operator_hard_disabled"]
                                    or not stored_evidence):
                                conn.execute(
                                    "UPDATE accounts SET enabled=0"
                                    " WHERE account_id=?", (aid,))
                        elif acct.enabled and current_evidence:
                            conn.execute(
                                "UPDATE accounts SET enabled=1"
                                " WHERE account_id=?", (aid,))
                    accounts.upsert_catalog_meta(
                        conn, aid,
                        agent_id=agent.agent_id,
                        home_dir=acct.home_dir,
                        env=acct.env,
                        sandbox_rw_paths=acct.sandbox_rw_paths,
                        disabled_reason=enable_state["disabled_reason"],
                        catalog_disabled=acct.catalog_disabled,
                        owner_evidence=acct.owner_evidence,
                        allowed_tiers=agent.allowed_tiers,
                        now=now,
                    )
                    accounts.sync_account_models(
                        conn, aid, agent.models, now=now, prune=True)
                    if pf is not None:
                        accounts.record_model_preflight(
                            conn, aid, agent=agent, result=pf, now=now)
                    for role in agent.roles:
                        accounts.add_to_pool(conn, f"pool:{role}", aid)
                    accounts.add_to_pool(conn, f"pool:{agent.agent_id}", aid)
                    if args.project:
                        for role in (*agent.roles, *agent.fallback_roles):
                            grant_role = _CATALOG_GRANT_ROLE.get(role)
                            if grant_role:
                                accounts.grant(conn, aid, args.project,
                                               grant_role, "local")
    return {
        "found": found,
        "enrolled": enrolled,
        "disabled": disabled,
        "unusable": unusable,
    }


def _list_catalog(args, conn):
    from . import agent_catalog

    cat = agent_catalog.load_catalog(data_dir=args.data_dir)
    enrolled_rows = {
        r["account_id"]: dict(r)
        for r in conn.execute("SELECT * FROM accounts").fetchall()
    }
    pool_map = {}
    for r in conn.execute(
            "SELECT account_id, pool_name FROM pools"
            " ORDER BY account_id, pool_name").fetchall():
        pool_map.setdefault(r["account_id"], []).append(r["pool_name"])

    out = []
    for agent, acct in cat.iter_accounts():
        aid = acct.account_id
        db_row = enrolled_rows.get(aid)
        is_enrolled = db_row is not None
        meta = accounts.get_catalog_meta(conn, aid) if is_enrolled else None
        acct_models = (accounts.get_account_models(conn, aid)
                       if is_enrolled else {})
        usable, u_reason = agent_catalog.check_account_usability(agent, acct)
        if usable and meta and meta.get("signed_out"):
            usable = False
            u_reason = "signed-out"

        db_enabled = bool(db_row["enabled"]) if is_enrolled else acct.enabled
        enable_state = accounts.catalog_enable_state(
            conn, aid, data_dir=args.data_dir, catalog=cat)
        has_evidence = bool(
            enable_state["current_owner_evidence"]
            or (enable_state["stored_owner_evidence"]
                and not enable_state["operator_hard_disabled"]))
        if is_enrolled:
            eff_enabled = (db_enabled
                           if (acct.enabled or has_evidence) else False)
        else:
            eff_enabled = acct.enabled
        acct_pools = pool_map.get(aid, [])

        if not eff_enabled:
            state = "disabled"
            reason = (enable_state["disabled_reason"]
                      or acct.disabled_reason
                      or (meta or {}).get("disabled_reason")
                      or "disabled")
        elif not usable:
            state = f"unusable({u_reason})"
            reason = u_reason
        elif is_enrolled and acct_pools:
            state = "enrolled-pooled"
            reason = None
        elif is_enrolled:
            state = "enrolled-unpooled"
            reason = "no-pool"
        else:
            state = "usable-not-enrolled"
            reason = "not-enrolled"

        models_info = {}
        for mid, mspec in agent.models.items():
            mrow = acct_models.get(mid)
            models_info[mid] = {
                "tier": mspec.tier,
                "paid": mspec.paid,
                "status": mrow["status"] if mrow else "catalog",
            }
        for mid, mrow in acct_models.items():
            if mid not in models_info:
                models_info[mid] = {
                    "tier": mrow["tier"],
                    "paid": mrow["paid"],
                    "status": mrow["status"],
                }

        out.append({
            "agent": agent.agent_id,
            "account_id": aid,
            "teamrun_agent": agent.teamrun_agent,
            "binary": agent.binary,
            "binary_found": bool(shutil.which(agent.binary)),
            "home_dir": acct.home_dir,
            "home_exists": os.path.isdir(os.path.expanduser(acct.home_dir)),
            "roles": list(agent.roles),
            "fallback_roles": list(agent.fallback_roles),
            "capacity": acct.capacity,
            "enrolled": is_enrolled,
            "enabled": eff_enabled,
            "pools": acct_pools,
            "state": state,
            "reason": reason,
            "sandbox_rw_paths": list(acct.sandbox_rw_paths),
            "models": models_info,
        })
    return out


if __name__ == "__main__":
    sys.exit(main())
