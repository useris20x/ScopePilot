import argparse
import json
import sys

from . import accounts, gitops, scheduler
from .clock import Clock
from .db import connect, migrate
from .errors import ScopePilotError
from .runners import AcpxRunner, FakeRunner


def main(argv=None):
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
    c = ssub.add_parser("verify")
    c.add_argument("--id", required=True)
    c.add_argument("--assurance", required=True,
                   choices=["operator-attested", "provider-verified"])
    c.add_argument("--verification-type", default="manual")
    for name in ("drain", "revoke", "show"):
        c = ssub.add_parser(name)
        c.add_argument("--id", required=True)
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
    c.add_argument("--backend", required=True, choices=["acpx", "ao", "fake"])
    c.add_argument("--selector", required=True,
                   help='{"mode":"exact","id":...} or {"mode":"pool","name":...}')
    c.add_argument("--base-sha")
    c.add_argument("--allowed-paths", default="[]")
    c.add_argument("--checks", default="[]")
    c.add_argument("--dependencies", default="[]")

    sp = sub.add_parser("run")
    ssub = sp.add_subparsers(dest="sub", required=True)
    c = ssub.add_parser("start")
    c.add_argument("--project", required=True)
    c.add_argument("--worker-slots", type=int, default=2)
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

    sub.add_parser("reconcile")
    c = sub.add_parser("receipt")
    c.add_argument("--project", required=True)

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
    if args.cmd == "project" and args.sub == "create":
        conn.execute(
            "INSERT INTO projects (project_id, owner, goal_revision, outcome,"
            " journey, created_at) VALUES (?,?,?,?,?,?)",
            (args.id, args.owner, args.goal_rev, args.outcome, args.journey,
             str(now)))
        gitops.init_canonical(f"{args.data_dir}/repos", args.id)
        return {"project_id": args.id}

    if args.cmd == "account":
        if args.sub == "enroll":
            accounts.enroll(conn, account_id=args.id, provider=args.provider,
                            harness=args.harness, alias=args.alias,
                            owner=args.owner, credential_ref=args.credential_ref,
                            capacity=args.capacity, now=now)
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
        conn.execute(
            "INSERT INTO tasks (task_id, task_revision, project_id,"
            " goal_revision, milestone_revision, outcome_id, role, backend,"
            " base_sha, allowed_paths, mandatory_checks, dependencies,"
            " account_selector, status, created_at)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,'eligible',?)",
            (args.id, args.revision, args.project, args.goal_rev,
             args.milestone_rev, args.outcome_id, args.role, args.backend,
             args.base_sha, args.allowed_paths, args.checks, args.dependencies,
             args.selector, str(now)))
        return {"task_id": args.id, "status": "eligible"}

    if args.cmd == "run" and args.sub == "start":
        scheduler.ensure_worker_slots(conn, args.worker_slots)
        scheduler.reconcile(conn, _all_runners(args), now=now)
        return scheduler.dispatch_pass(
            conn, args.project, _all_runners(args), now=now)

    if args.cmd == "run" and args.sub == "status":
        return scheduler.status(conn, args.project)

    if args.cmd == "attempt" and args.sub == "submit":
        sid = scheduler.submit_candidate(
            conn, attempt_id=args.id, candidate_sha=args.candidate,
            idempotency_key=args.idempotency_key,
            report_digest=args.report_digest, now=now)
        return {"submission_id": sid}

    if args.cmd == "attempt" and args.sub == "stop":
        scheduler.stop_attempt(conn, args.id, now=now)
        return {"attempt_id": args.id, "state": "stopped"}

    if args.cmd == "reconcile":
        return scheduler.reconcile(conn, _all_runners(args), now=now)

    if args.cmd == "receipt":
        return [dict(r) for r in conn.execute(
            "SELECT event_id, kind, actor, attempt_id, payload, created_at"
            " FROM events WHERE project_id=? ORDER BY event_id",
            (args.project,))]
    raise ScopePilotError(f"unknown command {args.cmd} {args.sub}")


def _all_runners(args):
    return {"fake": FakeRunner(f"{args.data_dir}/fake-runner.json"),
            "acpx": AcpxRunner(f"{args.data_dir}/profiles/acpx")}


if __name__ == "__main__":
    sys.exit(main())
