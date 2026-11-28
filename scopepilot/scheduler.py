import hashlib
import json
import os
import stat
import uuid

from . import accounts, gitops
from .db import record_event, tx
from .errors import Conflict, FenceError, NotFound

LIVE_STATES = ("reserved", "running", "waiting_decision", "cancelling",
               "quarantined")
WORKER_SLOT_DEFAULT = 2

# Per-attempt push inbox (§7.2): a workdir clone cannot be trusted to
# police its own pushes — it is fully under worker control — so its push
# URL points at a coordinator-owned bare repo whose update hook is bound
# to exactly this attempt's ref namespace at creation time.
_INBOX_UPDATE_HOOK = """#!/bin/sh
# refname $1, oldrev $2, newrev $3 — bound to one attempt at creation.
case "$1" in
  refs/scopepilot/attempts/__ATTEMPT_ID__/*) exit 0 ;;
  *) echo "scopepilot: ref $1 is outside this attempt's namespace" >&2
     exit 1 ;;
esac
"""

_INBOX_POST_RECEIVE = """#!/bin/sh
# Mirror accepted attempt refs into the canonical repo. The canonical
# update hook re-checks the namespace; coordinator-owned refs stay
# unreachable from the worker (§7.2).
canon="__CANON__"
while read old new ref; do
  case "$ref" in
    refs/scopepilot/attempts/*)
      if [ "$new" = "0000000000000000000000000000000000000000" ]; then
        git push "$canon" ":$ref" || true
      else
        git push "$canon" "+$ref:$ref" || exit 1
      fi ;;
  esac
done
exit 0
"""


def new_attempt_id() -> str:
    return uuid.uuid4().hex[:12]


def packet_digest(packet: dict) -> str:
    return hashlib.sha256(
        json.dumps(packet, sort_keys=True).encode()).hexdigest()


def ensure_worker_slots(conn, n: int = WORKER_SLOT_DEFAULT):
    for ordinal in range(n):
        conn.execute(
            "INSERT OR IGNORE INTO worker_slots (ordinal) VALUES (?)",
            (ordinal,))


def _contract_fields(task, *, attempt_id, account_id, fence, deadline_at,
                     outcome):
    """The immutable contract bound into the dispatch intent digest
    (§6.4): every field comes from the approved task revision or the
    persisted attempt record, so launch can prove nothing drifted
    between reserve and start."""
    return {
        "attempt_id": attempt_id,
        "project_id": task["project_id"],
        "task_id": task["task_id"],
        "task_revision": task["task_revision"],
        "goal_revision": task["goal_revision"],
        "milestone_revision": task["milestone_revision"],
        "outcome_id": task["outcome_id"],
        "outcome": outcome,
        "criterion_ids": json.loads(task["criterion_ids"]),
        "role": task["role"], "backend": task["backend"],
        "base_sha": task["base_sha"],
        "allowed_paths": json.loads(task["allowed_paths"]),
        "mandatory_checks": json.loads(task["mandatory_checks"]),
        "dependencies": json.loads(task["dependencies"]),
        "deadline_at": deadline_at,
        "fence": fence, "account_id": account_id,
    }


def _attempt_deadline(policy, now):
    """Authorized per-attempt wall-clock deadline: the project's
    `attempt_seconds_limit` policy offset from reservation time
    (§7.1: attempts carry a deadline; §7.3: reserve a deadline and an
    authorized usage allowance)."""
    limit = (policy or {}).get("attempt_seconds_limit")
    if limit is None or now is None:
        return None
    return float(now) + float(limit)


def _fence_current(conn, att):
    row = conn.execute(
        "SELECT active_fence FROM tasks WHERE task_id=? AND task_revision=?",
        (att["task_id"], att["task_revision"])).fetchone()
    return row is not None and row["active_fence"] == att["fence"]


def reserve(conn, task, *, min_assurance="none", now=None,
            runner_name=None):
    """Atomically: select account, claim account + worker slots, allocate
    fence, insert attempt and dispatch intent. Runs inside the caller's
    transaction; a slot-claim failure must abort the whole reserve."""
    selector = json.loads(task["account_selector"])
    account_id, reason = accounts.select_account(
        conn, selector, project_id=task["project_id"], role=task["role"],
        backend=task["backend"], min_assurance=min_assurance, now=now or 0)
    if account_id is None:
        return None, reason
    attempt_id = new_attempt_id()
    ts = str(now)
    conn.execute(
        "INSERT INTO attempts (attempt_id, project_id, task_id, task_revision,"
        " role, backend, account_id, state, base_sha, created_at, updated_at)"
        " VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        (attempt_id, task["project_id"], task["task_id"], task["task_revision"],
         task["role"], task["backend"], account_id, "reserved",
         task["base_sha"], ts, ts))
    slot = conn.execute(
        "UPDATE account_slots SET attempt_id=?"
        " WHERE account_id=? AND ordinal=("
        "   SELECT min(ordinal) FROM account_slots"
        "   WHERE account_id=? AND attempt_id IS NULL)",
        (attempt_id, account_id, account_id),
    )
    if slot.rowcount == 0:
        raise Conflict("capacity-full")
    if task["role"] == "worker":
        row = conn.execute(
            "SELECT min(ordinal) AS o FROM worker_slots"
            " WHERE attempt_id IS NULL").fetchone()
        if row["o"] is None:
            raise Conflict("worker-slots-full")
        conn.execute(
            "UPDATE worker_slots SET attempt_id=? WHERE ordinal=?",
            (attempt_id, row["o"]))
    cur = conn.execute(
        "INSERT INTO fences (attempt_id, created_at) VALUES (?, ?)",
        (attempt_id, ts))
    fence = cur.lastrowid
    project = conn.execute(
        "SELECT outcome, policy FROM projects WHERE project_id=?",
        (task["project_id"],)).fetchone()
    deadline_at = _attempt_deadline(
        json.loads(project["policy"]) if project else {}, now)
    packet = _contract_fields(
        task, attempt_id=attempt_id, account_id=account_id, fence=fence,
        deadline_at=deadline_at,
        outcome=project["outcome"] if project else "")
    digest = packet_digest(packet)
    conn.execute(
        "UPDATE attempts SET packet_digest=?, fence=?, deadline_at=?,"
        " runner=? WHERE attempt_id=?",
        (digest, fence, deadline_at, runner_name, attempt_id))
    conn.execute(
        "INSERT INTO dispatch_intents (intent_id, attempt_id, packet_digest,"
        " created_at) VALUES (?, ?, ?, ?)",
        (f"di-{attempt_id}", attempt_id, digest, ts))
    conn.execute(
        "UPDATE tasks SET status='reserved', active_fence=?"
        " WHERE task_id=? AND task_revision=?",
        (fence, task["task_id"], task["task_revision"]))
    record_event(conn, "attempt.reserved", "coordinator",
                 project_id=task["project_id"], attempt_id=attempt_id,
                 payload=json.dumps({"account_id": account_id, "fence": fence,
                                     "deadline_at": deadline_at}),
                 now=now)
    return conn.execute(
        "SELECT * FROM attempts WHERE attempt_id=?", (attempt_id,)
    ).fetchone(), None


def launch(conn, runner, attempt, *, now=None):
    """Persisted intent → authority re-check → runner.start → fenced
    claim. The reservation's fence and state are re-validated right
    before the spawn and again at the claim: a stop/handoff racing the
    launch must never end with a resurrected 'running' attempt or an
    unmanaged child (§7.1)."""
    attempt_id = attempt["attempt_id"]
    try:
        packet = _launch_packet(conn, attempt)
    except Exception as e:
        _fail_launch(conn, attempt, str(e), now)
        return None
    with tx(conn):
        att = _attempt(conn, attempt_id)
        authorized = (att["state"] == "reserved"
                      and _fence_current(conn, att))
    if not authorized:
        # fenced or quarantined before the spawn — the stop path or a
        # later reconcile resolves it; no child exists to clean up
        return None
    try:
        handle = runner.start(packet)
    except Exception as e:
        _resolve_start_error(conn, runner, attempt, e, now)
        return None
    with tx(conn):
        att = _attempt(conn, attempt_id)
        if (att["state"] == "reserved" and _fence_current(conn, att)
                and _digest_intact(conn, att)):
            conn.execute(
                "UPDATE attempts SET state='running', external_handle=?,"
                " heartbeat_at=?, updated_at=? WHERE attempt_id=?",
                (handle, now, str(now), attempt_id))
            conn.execute(
                "UPDATE dispatch_intents SET status='launched'"
                " WHERE attempt_id=?", (attempt_id,))
            conn.execute(
                "UPDATE tasks SET status='in_progress' WHERE task_id=?"
                " AND task_revision=?",
                (att["task_id"], att["task_revision"]))
            record_event(conn, "attempt.running", "coordinator",
                         project_id=att["project_id"],
                         attempt_id=attempt_id,
                         payload=json.dumps({"handle": handle}), now=now)
            claimed = True
        else:
            claimed = False
    if claimed:
        return handle
    _resolve_orphan(conn, runner, attempt, handle, now)
    return None


def _fail_launch(conn, attempt, error, now):
    """Launch never reached a child: abandon the intent, free the
    reservation and recycle the task. Conditional on the attempt still
    being 'reserved' — a concurrent stop/quarantine owns resolution."""
    with tx(conn):
        cur = conn.execute(
            "UPDATE attempts SET state='failed', updated_at=?"
            " WHERE attempt_id=? AND state='reserved'",
            (str(now), attempt["attempt_id"]))
        if cur.rowcount == 0:
            return
        conn.execute(
            "UPDATE dispatch_intents SET status='abandoned'"
            " WHERE attempt_id=?", (attempt["attempt_id"],))
        release_slots(conn, attempt["attempt_id"])
        conn.execute(
            "UPDATE tasks SET status='eligible' WHERE task_id=?"
            " AND task_revision=? AND active_fence=?",
            (attempt["task_id"], attempt["task_revision"],
             attempt["fence"]))
        att = _attempt(conn, attempt["attempt_id"])
        if att["account_id"]:
            accounts.record_attempt_usage(conn, att, now)
        record_event(conn, "attempt.launch_failed", "coordinator",
                     project_id=attempt["project_id"],
                     attempt_id=attempt["attempt_id"],
                     payload=json.dumps({"error": error}), now=now)


def _resolve_start_error(conn, runner, attempt, err, now):
    """runner.start raised: launch acknowledgment is ambiguous (§7.1).
    If the runner can prove a child exists, verify its termination
    before releasing the reservation; fail closed only on 'never'
    evidence and quarantine anything else — the slots stay held until
    the child's fate is known."""
    attempt_id = attempt["attempt_id"]
    probe = "unknown"
    if hasattr(runner, "probe"):
        try:
            probe = runner.probe(attempt_id)
        except Exception:
            probe = "unknown"
    if probe == "launched":
        try:
            runner.cancel(runner.handle_for(attempt_id))
        except Exception:
            probe = "unknown"          # could not prove the child dead
        else:
            _fail_launch(conn, attempt, str(err), now)
            return
    if probe == "never":
        _fail_launch(conn, attempt, str(err), now)
        return
    with tx(conn):
        cur = conn.execute(
            "UPDATE attempts SET state='quarantined', updated_at=?"
            " WHERE attempt_id=? AND state='reserved'",
            (str(now), attempt_id))
        if cur.rowcount:
            record_event(
                conn, "attempt.launch_quarantined", "coordinator",
                project_id=attempt["project_id"], attempt_id=attempt_id,
                payload=json.dumps({"error": str(err), "probe": probe}),
                now=now)


def _resolve_orphan(conn, runner, attempt, handle, now):
    """runner.start returned a handle but the attempt lost its fence or
    state while the child spawned (stop/handoff raced the launch): never
    mark it running. Verify child termination before the reservation is
    reusable; when termination cannot be proven the attempt is
    quarantined and keeps its slots (§7.1)."""
    attempt_id = attempt["attempt_id"]
    try:
        runner.cancel(handle)
        dead = True
    except Exception:
        dead = False
    with tx(conn):
        conn.execute(
            "UPDATE attempts SET state=?, updated_at=? WHERE attempt_id=?"
            " AND state IN ('reserved','quarantined','stopped')",
            ("stopped" if dead else "quarantined", str(now), attempt_id))
        conn.execute(
            "UPDATE dispatch_intents SET status='abandoned'"
            " WHERE attempt_id=? AND status='pending'", (attempt_id,))
        if dead:
            release_slots(conn, attempt_id)
            conn.execute(
                "UPDATE tasks SET status='eligible' WHERE task_id=?"
                " AND task_revision=? AND status='reserved'",
                (attempt["task_id"], attempt["task_revision"]))
            att = _attempt(conn, attempt_id)
            if att["account_id"]:
                accounts.record_attempt_usage(conn, att, now)
        record_event(conn, "attempt.launch_superseded", "coordinator",
                     project_id=attempt["project_id"], attempt_id=attempt_id,
                     payload=json.dumps({"handle": handle,
                                         "child_terminated": dead}),
                     now=now)


def _digest_intact(conn, att):
    """Re-derive the immutable contract from durable state and compare
    against the persisted dispatch-intent digest (§6.4)."""
    task = conn.execute(
        "SELECT * FROM tasks WHERE task_id=? AND task_revision=?",
        (att["task_id"], att["task_revision"])).fetchone()
    if task is None:
        return False
    project = conn.execute(
        "SELECT outcome FROM projects WHERE project_id=?",
        (att["project_id"],)).fetchone()
    packet = _contract_fields(
        task, attempt_id=att["attempt_id"], account_id=att["account_id"],
        fence=att["fence"], deadline_at=att["deadline_at"],
        outcome=project["outcome"] if project else "")
    return packet_digest(packet) == att["packet_digest"]


def _launch_packet(conn, attempt):
    """Rebuild the immutable dispatch packet from durable state, prove it
    still digests to the persisted intent (§6.4: the start request
    carries the immutable packet, deadline and fence), then attach
    launch-time fields: isolated workspace, prompt and account
    launcher."""
    task = conn.execute(
        "SELECT * FROM tasks WHERE task_id=? AND task_revision=?",
        (attempt["task_id"], attempt["task_revision"])).fetchone()
    if task is None:
        raise RuntimeError(
            f"attempt {attempt['attempt_id']}: task revision is gone")
    project = conn.execute(
        "SELECT outcome FROM projects WHERE project_id=?",
        (attempt["project_id"],)).fetchone()
    packet = _contract_fields(
        task, attempt_id=attempt["attempt_id"],
        account_id=attempt["account_id"], fence=attempt["fence"],
        deadline_at=attempt["deadline_at"],
        outcome=project["outcome"] if project else "")
    if packet_digest(packet) != attempt["packet_digest"]:
        raise RuntimeError(
            f"attempt {attempt['attempt_id']}: packet does not match the "
            "digest persisted in the dispatch intent")
    packet["packet_digest"] = attempt["packet_digest"]
    packet["candidate_ref"] = gitops.attempt_ref(attempt["attempt_id"])
    packet["prompt"] = _prompt(packet)
    cwd = _attempt_workspace(conn, attempt)
    if cwd:
        packet["cwd"] = cwd
    if attempt["account_id"]:
        row = conn.execute(
            "SELECT launcher FROM accounts WHERE account_id=?",
            (attempt["account_id"],)).fetchone()
        packet["launcher"] = row["launcher"] if row else None
    return packet


def _prompt(packet):
    """The approved, digest-bound instruction: outcome, criteria, scope
    and deadline from the persisted contract — never generated text the
    contract did not authorize."""
    lines = [
        f"Task {packet['task_id']} r{packet['task_revision']} of project "
        f"{packet['project_id']} (goal {packet['goal_revision']}, "
        f"milestone {packet['milestone_revision']}).",
        f"Outcome {packet['outcome_id']}: "
        f"{packet.get('outcome') or 'see the goal document'}.",
    ]
    if packet.get("criterion_ids"):
        lines.append("Acceptance criteria: "
                     + ", ".join(packet["criterion_ids"]) + ".")
    lines.append(
        f"Base commit {packet.get('base_sha') or 'repo HEAD'}; change "
        f"only the allowed paths {packet['allowed_paths']} and keep the "
        f"mandatory checks {packet['mandatory_checks']} passing.")
    if packet.get("dependencies"):
        lines.append(f"Dependency tasks: {packet['dependencies']}.")
    if packet.get("deadline_at") is not None:
        lines.append(f"Deadline: {packet['deadline_at']}.")
    lines.append(
        f"Push your finished commit to {packet['candidate_ref']} "
        "(git push origin HEAD:<ref>) and reply with the candidate git "
        "SHA and a worker report.")
    return "\n".join(lines)


def _attempt_workspace(conn, attempt):
    """Isolated per-attempt clone of the project's canonical repo (§7.2
    runner clones: never a shared writable checkout). Returns None when
    no canonical repo is enrolled — runners that require a workspace
    then refuse the packet rather than run in an arbitrary directory."""
    data_dir = _data_dir(conn)
    if not data_dir:
        return None
    canon = os.path.join(data_dir, "repos",
                         f"{attempt['project_id']}.git")
    if not os.path.isdir(canon):
        return None
    workdirs = os.path.join(data_dir, "workdirs")
    os.makedirs(workdirs, exist_ok=True)
    workdir = gitops.attempt_workdir(canon, workdirs, attempt["attempt_id"],
                                     attempt["base_sha"])
    _bind_attempt_push(canon, data_dir, workdir, attempt["attempt_id"])
    return workdir


def _bind_attempt_push(canon, data_dir, workdir, attempt_id):
    """§7.2: the worker may publish only inside its own attempt
    namespace. The clone keeps canonical as its fetch remote, but pushes
    go to a per-attempt inbox whose update hook is bound to this
    attempt; a post-receive hook mirrors accepted refs into canonical
    so verification keeps finding candidates there."""
    inbox = os.path.join(data_dir, "inbox", f"{attempt_id}.git")
    if not os.path.isdir(inbox):
        os.makedirs(os.path.dirname(inbox), exist_ok=True)
        gitops.git("init", "--bare", inbox)
        hooks = os.path.join(inbox, "hooks")
        for name, body in (("update", _INBOX_UPDATE_HOOK.replace(
                               "__ATTEMPT_ID__", attempt_id)),
                           ("post-receive", _INBOX_POST_RECEIVE.replace(
                               "__CANON__", canon))):
            path = os.path.join(hooks, name)
            with open(path, "w") as f:
                f.write(body)
            os.chmod(path, stat.S_IRWXU)
    gitops.git("remote", "set-url", "--push", "origin", inbox,
               cwd=workdir)


def _data_dir(conn):
    """Coordinator data dir, recovered from the DB file location
    (db.connect places scopepilot.db directly inside it). Absolute so a
    relative --data-dir still yields an absolute attempt workspace."""
    path = conn.execute("PRAGMA database_list").fetchone()["file"]
    return os.path.dirname(os.path.abspath(path)) if path else None


def project_usage_seconds(conn, project_id, now):
    recorded = conn.execute(
        "SELECT COALESCE(SUM(units),0) FROM usage_records WHERE project_id=?",
        (project_id,)).fetchone()[0]
    accrued = 0.0
    for a in conn.execute(
            "SELECT created_at FROM attempts WHERE project_id=? AND state IN"
            " ('reserved','running','waiting_decision','cancelling',"
            " 'quarantined')", (project_id,)).fetchall():
        try:
            accrued += max(0.0, (now or 0) - float(a["created_at"]))
        except (TypeError, ValueError):
            pass
    return recorded + accrued


def dispatch_pass(conn, project_id, runners: dict, *, now=None):
    launched, waiting = [], []
    policy = json.loads(conn.execute(
        "SELECT policy FROM projects WHERE project_id=?",
        (project_id,)).fetchone()["policy"])
    cap = policy.get("project_seconds_limit")
    tasks = conn.execute(
        "SELECT * FROM tasks WHERE project_id=? AND status='eligible'"
        " ORDER BY task_id", (project_id,)).fetchall()
    for task in tasks:
        if cap and project_usage_seconds(conn, project_id, now or 0) >= cap:
            waiting.append((task["task_id"], "project-budget"))
            continue
        runner = runners.get(task["backend"])
        if runner is None:
            waiting.append((task["task_id"], "no-runner"))
            continue
        unstaged = [d for d in json.loads(task["dependencies"])
                    if not _dep_staged(conn, task["project_id"], d)]
        if unstaged:
            waiting.append((task["task_id"], f"dependency-unstaged:{unstaged}"))
            continue
        try:
            with tx(conn):
                attempt, reason = reserve(conn, task, now=now,
                                          runner_name=runner.name)
        except Conflict as e:
            attempt, reason = None, str(e)
        if attempt is None:
            waiting.append((task["task_id"], reason))
            continue
        if launch(conn, runner, attempt, now=now):
            launched.append(attempt["attempt_id"])
    return {"launched": launched, "waiting": waiting}


def submit_candidate(conn, *, attempt_id, candidate_sha, idempotency_key,
                     report_digest="", now=None):
    """Validate live submission authority (fence + state), then commit a
    submission receipt. Identical retries return the original receipt."""
    with tx(conn):
        att = _attempt(conn, attempt_id)
        existing = conn.execute(
            "SELECT * FROM submissions WHERE idempotency_key=?",
            (idempotency_key,)).fetchone()
        if existing is not None:
            if (existing["attempt_id"] == att["attempt_id"]
                    and existing["candidate_sha"] == candidate_sha
                    and existing["report_digest"] == report_digest):
                return existing["submission_id"]
            raise Conflict(
                f"idempotency key {idempotency_key} reused with new contents")
        task = conn.execute(
            "SELECT active_fence FROM tasks WHERE task_id=? AND task_revision=?",
            (att["task_id"], att["task_revision"])).fetchone()
        latest = conn.execute(
            "SELECT max(task_revision) AS r FROM tasks WHERE task_id=?",
            (att["task_id"],)).fetchone()["r"]
        if latest != att["task_revision"]:
            raise FenceError(
                f"attempt {attempt_id} is on superseded revision "
                f"r{att['task_revision']} (current r{latest})")
        if att["state"] not in ("running", "waiting_decision"):
            raise FenceError(f"attempt {attempt_id} is {att['state']}")
        if att["fence"] != task["active_fence"]:
            raise FenceError(
                f"attempt {attempt_id} holds stale fence {att['fence']}")
        submission_id = f"sub-{attempt_id}"
        conn.execute(
            "INSERT INTO submissions (submission_id, idempotency_key,"
            " attempt_id, candidate_sha, report_digest, fence, created_at)"
            " VALUES (?,?,?,?,?,?,?)",
            (submission_id, idempotency_key, attempt_id, candidate_sha,
             report_digest, att["fence"], str(now)))
        conn.execute(
            "UPDATE attempts SET state='submitted', updated_at=?"
            " WHERE attempt_id=?", (str(now), attempt_id))
        release_slots(conn, attempt_id)
        accounts.record_attempt_usage(conn, att, now)
        record_event(conn, "attempt.submitted", "coordinator",
                     project_id=att["project_id"], attempt_id=attempt_id,
                     payload=json.dumps({"candidate_sha": candidate_sha}),
                     now=now)
        return submission_id


def stop_attempt(conn, attempt_id, *, now=None, final_state="stopped"):
    with tx(conn):
        att = _attempt(conn, attempt_id)
        _bump_task_fence(conn, att["task_id"], att["task_revision"], now)
        if att["state"] == "reserved":
            # a launch may be in flight: revoke authority now but keep
            # the slots until the launch path or reconcile proves the
            # child's fate (§7.1 quarantine of ambiguous executions)
            conn.execute(
                "UPDATE attempts SET state='quarantined', updated_at=?"
                " WHERE attempt_id=?", (str(now), attempt_id))
            record_event(conn, "attempt.quarantined", "coordinator",
                         project_id=att["project_id"],
                         attempt_id=attempt_id,
                         payload=json.dumps({"reason": "stop-reserved"}),
                         now=now)
        else:
            _release_and_finish(conn, attempt_id, final_state, now)
        conn.execute(
            "UPDATE tasks SET status='eligible' WHERE task_id=?"
            " AND task_revision=?",
            (att["task_id"], att["task_revision"]))


def reconcile(conn, runners: dict, *, now=None):
    """After a restart: resolve reserved/running/quarantined attempts
    whose launch or heartbeat evidence is ambiguous. Returns a small
    report."""
    report = {"reattached": [], "released": [], "quarantined": []}
    rows = conn.execute(
        "SELECT * FROM attempts WHERE state IN ('reserved','quarantined')"
        " OR (state='running' AND external_handle IS NULL)").fetchall()
    for att in rows:
        runner = runners.get(att["runner"] or "fake")
        probe = runner.probe(att["attempt_id"]) if runner else "unknown"
        handle_for = getattr(runner, "handle_for", None)
        task = conn.execute(
            "SELECT active_fence FROM tasks WHERE task_id=?"
            " AND task_revision=?",
            (att["task_id"], att["task_revision"])).fetchone()
        stale = task is None or task["active_fence"] != att["fence"]
        with tx(conn):
            if probe == "never":
                # evidence the launch never happened: safe to release
                conn.execute(
                    "UPDATE dispatch_intents SET status='abandoned'"
                    " WHERE attempt_id=? AND status='pending'",
                    (att["attempt_id"],))
                _release_and_finish(
                    conn, att["attempt_id"],
                    "abandoned" if att["state"] == "reserved"
                    else "stopped", now)
                conn.execute(
                    "UPDATE tasks SET status='eligible' WHERE task_id=?"
                    " AND task_revision=? AND active_fence=?",
                    (att["task_id"], att["task_revision"], att["fence"]))
                report["released"].append(att["attempt_id"])
            elif probe == "launched" and att["state"] == "quarantined" \
                    and stale:
                # fenced while ambiguous: the child must be verified
                # dead before the reservation is reusable
                handle = handle_for(att["attempt_id"]) if handle_for else None
                try:
                    if handle is None:
                        raise RuntimeError("no handle for attempt")
                    runner.cancel(handle)
                except Exception:
                    report["quarantined"].append(att["attempt_id"])
                else:
                    conn.execute(
                        "UPDATE dispatch_intents SET status='abandoned'"
                        " WHERE attempt_id=? AND status='pending'",
                        (att["attempt_id"],))
                    _release_and_finish(conn, att["attempt_id"], "stopped",
                                        now)
                    report["released"].append(att["attempt_id"])
            elif probe == "launched":
                handle = handle_for(att["attempt_id"]) if handle_for else None
                conn.execute(
                    "UPDATE attempts SET state='running', external_handle=?,"
                    " heartbeat_at=?, updated_at=? WHERE attempt_id=?",
                    (handle, now, str(now), att["attempt_id"]))
                conn.execute(
                    "UPDATE dispatch_intents SET status='launched'"
                    " WHERE attempt_id=?", (att["attempt_id"],))
                conn.execute(
                    "UPDATE tasks SET status='in_progress' WHERE task_id=?"
                    " AND task_revision=? AND status='reserved'",
                    (att["task_id"], att["task_revision"]))
                report["reattached"].append(att["attempt_id"])
            elif att["state"] != "quarantined":
                conn.execute(
                    "UPDATE attempts SET state='quarantined', updated_at=?"
                    " WHERE attempt_id=?", (str(now), att["attempt_id"]))
                report["quarantined"].append(att["attempt_id"])
            record_event(conn, "attempt.reconciled", "coordinator",
                         project_id=att["project_id"],
                         attempt_id=att["attempt_id"],
                         payload=json.dumps({"probe": probe}), now=now)
    return report


def _dep_staged(conn, project_id, dep_task_id):
    row = conn.execute(
        "SELECT status FROM tasks WHERE task_id=? AND project_id=?"
        " ORDER BY task_revision DESC LIMIT 1",
        (dep_task_id, project_id)).fetchone()
    return row is not None and row["status"] in ("staged", "delivered")


def release_slots(conn, attempt_id):
    conn.execute(
        "UPDATE account_slots SET attempt_id=NULL WHERE attempt_id=?",
        (attempt_id,))
    conn.execute(
        "UPDATE worker_slots SET attempt_id=NULL WHERE attempt_id=?",
        (attempt_id,))


def status(conn, project_id=None):
    q = "SELECT * FROM attempts"
    args = ()
    if project_id:
        q += " WHERE project_id=?"
        args = (project_id,)
    attempts = conn.execute(q + " ORDER BY created_at", args).fetchall()
    tasks = conn.execute(
        "SELECT * FROM tasks WHERE project_id=? ORDER BY task_id",
        (project_id,)).fetchall() if project_id else []
    return {
        "tasks": [dict(t) for t in tasks],
        "attempts": [dict(a) for a in attempts],
        "worker_slots_free": conn.execute(
            "SELECT COUNT(*) FROM worker_slots WHERE attempt_id IS NULL"
        ).fetchone()[0],
    }


def _attempt(conn, attempt_id):
    row = conn.execute(
        "SELECT * FROM attempts WHERE attempt_id=?", (attempt_id,)
    ).fetchone()
    if row is None:
        raise NotFound(f"attempt {attempt_id}")
    return row


def _bump_task_fence(conn, task_id, task_revision, now):
    cur = conn.execute(
        "INSERT INTO fences (created_at) VALUES (?)", (str(now),))
    conn.execute(
        "UPDATE tasks SET active_fence=? WHERE task_id=? AND task_revision=?",
        (cur.lastrowid, task_id, task_revision))


def _release_and_finish(conn, attempt_id, state, now):
    release_slots(conn, attempt_id)
    conn.execute(
        "UPDATE attempts SET state=?, updated_at=? WHERE attempt_id=?",
        (state, str(now), attempt_id))
    if state in ("stopped", "failed", "abandoned"):
        att = _attempt(conn, attempt_id)
        if att["account_id"]:
            accounts.record_attempt_usage(conn, att, now)
