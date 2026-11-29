import hashlib
import json
import os
import stat
import subprocess
import uuid

from . import accounts, gitops
from .db import record_event, tx
from .errors import Conflict, FenceError, NotFound

LIVE_STATES = ("reserved", "running", "waiting_decision", "cancelling",
               "quarantined")
WORKER_SLOT_DEFAULT = 2

# §6.4/§7.3: every start request must carry an authorized deadline —
# projects without an explicit attempt_seconds_limit get this one.
DEFAULT_ATTEMPT_SECONDS_LIMIT = 3600.0

# Per-attempt push inbox (§7.2): a workdir clone cannot be trusted to
# police its own pushes — it is fully under worker control — so its
# remote points at a coordinator-owned bare repo whose update hook is
# bound to exactly this attempt's ref namespace at creation time.
_INBOX_UPDATE_HOOK = """#!/bin/sh
# refname $1, oldrev $2, newrev $3 — bound to one attempt at creation.
case "$1" in
  refs/scopepilot/attempts/__ATTEMPT_ID__/*) exit 0 ;;
  *) echo "scopepilot: ref $1 is outside this attempt's namespace" >&2
     exit 1 ;;
esac
"""

# INTEG-F9: the mirror into canonical runs in pre-receive, BEFORE the
# inbox accepts the push, so a failed canonical write on the host
# rejects the push itself (a post-receive failure cannot). Inside the
# D-12 worker sandbox canonical is unmounted ([ ! -d "$canon" ]), so
# the inbox accepts the push into the attempt's own namespace and the
# coordinator mirrors inbox -> canonical in submit_candidate/reconcile
# (_mirror_attempt_inbox). The canonical update hook re-checks the
# namespace; coordinator-owned refs stay unreachable from the worker.
_INBOX_PRE_RECEIVE = """#!/bin/sh
canon="__CANON__"
if [ -d "$canon" ]; then
  # mirror BEFORE acceptance; objects stay visible via
  # GIT_OBJECT_DIRECTORY, but GIT_QUARANTINE_PATH would make canon's
  # receive-pack refuse the ref update — drop only the marker
  unset GIT_QUARANTINE_PATH
  while read old new ref; do
    case "$ref" in
      refs/scopepilot/attempts/__ATTEMPT_ID__/*)
        if [ "$new" = "0000000000000000000000000000000000000000" ]; then
          git push "$canon" ":$ref" || exit 1
        else
          git push "$canon" "+$new:$ref" || exit 1
        fi ;;
      *) exit 1 ;;
    esac
  done
fi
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


# Approved task-instruction sources searched in order (INTEG-F1):
# the per-task packet first, then the project goal/criteria brief.
_TASK_SPEC_CANDIDATES = (
    "docs/tasks/{task_id}.md",
    "tasks/{task_id}.md",
    "docs/01-goal-and-brief.md",
)


def _contract_fields(conn, task, *, attempt_id, account_id, fence,
                     deadline_at):
    """The immutable contract bound into the dispatch intent digest
    (§6.4): every field comes from the approved task revision, the
    persisted attempt record, or the project's declared sources of
    truth — projects.sot_path, the canonical repo at task.base_sha,
    projects.outcome/journey and check_definitions.

    Schema constraint (INTEG-F1/A3): db.py and contracts.py are outside
    this task's owned files, so task-specific objective/criterion prose
    has no column to live in. It is resolved here from those approved
    sources and digest-bound: whatever the worker sees is exactly what
    was authorized at reserve time, and drift between reserve and
    launch aborts the launch (fail closed)."""
    project = conn.execute(
        "SELECT outcome, journey, sot_path FROM projects"
        " WHERE project_id=?", (task["project_id"],)).fetchone()
    return {
        "attempt_id": attempt_id,
        "project_id": task["project_id"],
        "task_id": task["task_id"],
        "task_revision": task["task_revision"],
        "goal_revision": task["goal_revision"],
        "milestone_revision": task["milestone_revision"],
        "outcome_id": task["outcome_id"],
        "outcome": project["outcome"] if project else "",
        "journey": project["journey"] if project else "",
        "task_spec": _task_spec(conn, task, project),
        "check_specs": _check_specs(conn, task),
        "criterion_ids": json.loads(task["criterion_ids"]),
        "role": task["role"], "backend": task["backend"],
        "base_sha": task["base_sha"],
        "allowed_paths": json.loads(task["allowed_paths"]),
        "mandatory_checks": json.loads(task["mandatory_checks"]),
        "dependencies": json.loads(task["dependencies"]),
        "deadline_at": deadline_at,
        "fence": fence, "account_id": account_id,
    }


def _task_spec(conn, task, project):
    """Approved task-specific instruction text (INTEG-F1): the per-task
    packet or goal/criteria brief from the project's declared source of
    truth — sot_path checkout first, then the canonical repo at the
    task's base_sha. Empty when no approved spec exists."""
    sot = project["sot_path"] if project else None
    if sot and "/" not in task["task_id"] and "\\" not in task["task_id"]:
        for rel in _TASK_SPEC_CANDIDATES:
            path = os.path.join(sot, rel.format(task_id=task["task_id"]))
            try:
                with open(path, errors="replace") as f:
                    body = f.read()
            except OSError:
                continue
            if body:
                return body
    data_dir = _data_dir(conn)
    base = task["base_sha"]
    if not data_dir or not base:
        return ""
    canon = os.path.join(data_dir, "repos", f"{task['project_id']}.git")
    if not os.path.isdir(canon):
        return ""
    for rel in _TASK_SPEC_CANDIDATES:
        try:
            body = gitops.git(
                "show", f"{base}:{rel.format(task_id=task['task_id'])}",
                cwd=canon)
        except subprocess.CalledProcessError:
            continue
        if body:
            return body
    return ""


def _check_specs(conn, task):
    """Resolve every mandatory check name to its approved executable
    specification (INTEG-F1): the worker sees the actual argv and
    expected exit the trusted verifier will run, not opaque check ids.
    A 'name@version' pin resolves that version; a bare name takes the
    latest definition. An undefined name binds as a bare id so adding
    or changing a definition later is visible contract drift."""
    specs = []
    for name in json.loads(task["mandatory_checks"]):
        row = None
        if "@" in name:
            check_id, _, ver = name.rpartition("@")
            if ver.isdigit():
                row = conn.execute(
                    "SELECT check_id, version, argv, expected_exit FROM"
                    " check_definitions WHERE check_id=? AND version=?"
                    " AND project_id=?",
                    (check_id, int(ver), task["project_id"])).fetchone()
        else:
            row = conn.execute(
                "SELECT check_id, version, argv, expected_exit FROM"
                " check_definitions WHERE check_id=? AND project_id=?"
                " ORDER BY version DESC LIMIT 1",
                (name, task["project_id"])).fetchone()
        specs.append({"check_id": name} if row is None else {
            "check_id": row["check_id"], "version": row["version"],
            "argv": json.loads(row["argv"]),
            "expected_exit": row["expected_exit"]})
    return specs


def _attempt_deadline(policy, now):
    """Authorized per-attempt wall-clock deadline (§6.4/§7.3: every
    reservation carries one): the project's `attempt_seconds_limit`
    policy offset from reservation time, or the mandatory default."""
    limit = (policy or {}).get("attempt_seconds_limit")
    if limit is None:
        limit = DEFAULT_ATTEMPT_SECONDS_LIMIT
    limit_f = float(limit)
    if limit_f <= 0:
        raise RuntimeError("attempt_seconds_limit must be positive")
    base_now = float(now if now is not None else 0.0)
    return base_now + limit_f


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
    _restore_pending_quarantines(conn)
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
        "SELECT policy FROM projects WHERE project_id=?",
        (task["project_id"],)).fetchone()
    deadline_at = _attempt_deadline(
        json.loads(project["policy"]) if project else {}, now)
    packet = _contract_fields(
        conn, task, attempt_id=attempt_id, account_id=account_id,
        fence=fence, deadline_at=deadline_at)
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
                      and _fence_current(conn, att)
                      and _slots_intact(conn, att)
                      and _account_active(conn, att))
        if not authorized and att["state"] == "stopped":
            # handoff/revoke raced between reserve and spawn: no child
            # exists yet, so the pending intent is abandoned outright —
            # otherwise reconcile would hold the slot under ambiguity
            conn.execute(
                "UPDATE dispatch_intents SET status='abandoned'"
                " WHERE attempt_id=? AND status='pending'", (attempt_id,))
    if not authorized:
        # fenced, quarantined, slot-stripped or account-revoked before
        # the spawn — the stop path or a later reconcile resolves it;
        # no child exists to clean up
        return None
    try:
        handle = runner.start(packet)
    except Exception as e:
        _resolve_start_error(conn, runner, attempt, e, now)
        return None
    with tx(conn):
        att = _attempt(conn, attempt_id)
        if (att["state"] == "reserved" and _fence_current(conn, att)
                and _digest_intact(conn, att)
                and _slots_intact(conn, att)
                and _account_active(conn, att)):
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
        _recycle_task_if_unclaimed(
            conn, attempt["task_id"], attempt["task_revision"],
            attempt["attempt_id"])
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
        att = _attempt(conn, attempt_id)
        if dead:
            release_slots(conn, attempt_id)
            _recycle_task_if_unclaimed(
                conn, attempt["task_id"], attempt["task_revision"],
                attempt_id)
            if att["account_id"]:
                accounts.record_attempt_usage(conn, att, now)
        else:
            # fate still ambiguous: re-bind any slots a concurrent
            # handoff/revoke stripped (§7.1 — quarantine holds the
            # reservation)
            _ensure_quarantined_slots(conn, att)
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
    packet = _contract_fields(
        conn, task, attempt_id=att["attempt_id"],
        account_id=att["account_id"], fence=att["fence"],
        deadline_at=att["deadline_at"])
    return packet_digest(packet) == att["packet_digest"]


def _launch_packet(conn, attempt):
    """Rebuild the immutable dispatch packet from durable state, prove it
    still digests to the persisted intent (§6.4: the start request
    carries the immutable packet, deadline and fence), then attach
    launch-time fields: isolated workspace, prompt and account
    launcher."""
    if (attempt["deadline_at"] is None
            or float(attempt["deadline_at"]) <= 0):
        # §6.4/§7.3: a start request without an authorized deadline must
        # never reach a runner — every reservation carries one (F5)
        raise RuntimeError(
            f"attempt {attempt['attempt_id']}: missing required deadline_at")
    task = conn.execute(
        "SELECT * FROM tasks WHERE task_id=? AND task_revision=?",
        (attempt["task_id"], attempt["task_revision"])).fetchone()
    if task is None:
        raise RuntimeError(
            f"attempt {attempt['attempt_id']}: task revision is gone")
    packet = _contract_fields(
        conn, task, attempt_id=attempt["attempt_id"],
        account_id=attempt["account_id"], fence=attempt["fence"],
        deadline_at=attempt["deadline_at"])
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
    """The approved, digest-bound instruction (INTEG-F1): task identity,
    approved task_spec/outcome/journey, and the exact verification
    contract — assembled only from fields the persisted dispatch-intent
    digest authorizes, never generated text."""
    lines = [
        f"Task {packet['task_id']} r{packet['task_revision']} of project "
        f"{packet['project_id']} (goal {packet['goal_revision']}, "
        f"milestone {packet['milestone_revision']}, role "
        f"{packet['role']}).",
        f"Outcome {packet['outcome_id']}: "
        f"{packet.get('outcome') or 'see the approved brief'}.",
    ]
    if packet.get("task_spec"):
        lines.append("Approved task specification:\n"
                     + packet["task_spec"])
    if packet.get("journey"):
        lines.append(f"Milestone journey: {packet['journey']}.")
    if packet.get("criterion_ids"):
        lines.append("Acceptance criteria: "
                     + ", ".join(packet["criterion_ids"]) + ".")
    lines.append(
        f"Base commit {packet.get('base_sha') or 'repo HEAD'}; change "
        f"only the allowed paths {packet['allowed_paths']}.")
    if packet.get("check_specs"):
        rendered = []
        for spec in packet["check_specs"]:
            if "argv" in spec:
                rendered.append(
                    f"{spec['check_id']} v{spec['version']}: "
                    f"{spec['argv']} (expect exit "
                    f"{spec['expected_exit']})")
            else:
                rendered.append(str(spec["check_id"]))
        lines.append("Mandatory checks (run verbatim by the trusted "
                     "verifier): " + "; ".join(rendered) + ".")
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
    """§7.2/INTEG-F2: the worker may publish only inside its own attempt
    namespace and must never learn the canonical path — the clone's
    origin fetch AND push URLs both point at a per-attempt inbox whose
    update hook is bound to this attempt. Inside the D-12 sandbox the
    canonical repo is not mounted at all.

    INTEG-F9: the inbox's pre-receive hook mirrors accepted refs into
    canonical BEFORE accepting a host-side push (a failed canonical
    write rejects the push); inside the sandbox canonical is unmounted
    so the hook no-ops and the coordinator mirrors inbox -> canonical in
    submit_candidate/reconcile."""
    inbox = os.path.join(data_dir, "inbox", f"{attempt_id}.git")
    if not os.path.isdir(inbox):
        os.makedirs(os.path.dirname(inbox), exist_ok=True)
        gitops.git("init", "--bare", inbox)
        hooks = os.path.join(inbox, "hooks")
        for name, body in (("update", _INBOX_UPDATE_HOOK.replace(
                               "__ATTEMPT_ID__", attempt_id)),
                           ("pre-receive", _INBOX_PRE_RECEIVE.replace(
                               "__CANON__", canon).replace(
                               "__ATTEMPT_ID__", attempt_id))):
            path = os.path.join(hooks, name)
            with open(path, "w") as f:
                f.write(body)
            os.chmod(path, stat.S_IRWXU)
        # a stale post-receive from an older attempt inbox would mirror
        # after acceptance, where a canonical failure could not reject
        stale = os.path.join(hooks, "post-receive")
        if os.path.exists(stale):
            os.remove(stale)
    gitops.git("remote", "set-url", "origin", inbox, cwd=workdir)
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
        # INTEG-F9: inside the D-12 sandbox the candidate was pushed to
        # the attempt's inbox only; mirror it into canonical before
        # recording the submission so verification always finds the
        # candidate there. Fails closed when a canonical repo exists.
        _mirror_attempt_inbox(conn, att, require_sha=candidate_sha)
        submission_id = f"sub-{attempt_id}"
        conn.execute(
            "INSERT INTO submissions (submission_id, idempotency_key,"
            " attempt_id, candidate_sha, report_digest, fence, created_at)"
            " VALUES (?,?,?,?,?,?,?)",
            (submission_id, idempotency_key, attempt_id, candidate_sha,
             report_digest, att["fence"], str(now)))
        # D-58: release BEFORE marking 'submitted' — the
        # unresolved-AO-spawn guard inside release_slots keys on the
        # pre-submit state; releasing after the state update would
        # hide a claimed NULL-handle attempt behind a terminal state.
        release_slots(conn, attempt_id)
        conn.execute(
            "UPDATE attempts SET state='submitted', updated_at=?"
            " WHERE attempt_id=?", (str(now), attempt_id))
        accounts.record_attempt_usage(conn, att, now)
        record_event(conn, "attempt.submitted", "coordinator",
                     project_id=att["project_id"], attempt_id=attempt_id,
                     payload=json.dumps({"candidate_sha": candidate_sha}),
                     now=now)
        return submission_id


def spawn_in_flight(att) -> bool:
    """F1: a 'running' attempt whose external handle was never recorded
    is a launch still in flight — the AO spawn window between the slot
    claim and the session-id CAS. This is the same ambiguity reconcile
    keys on (state='running' AND external_handle IS NULL): the spawned
    session may yet be created, so stop/handoff must quarantine and
    hold both slots rather than release capacity a real child may be
    using."""
    return (att["state"] == "running"
            and att["external_handle"] is None)


def stop_attempt(conn, attempt_id, *, now=None, final_state="stopped"):
    with tx(conn):
        att = _attempt(conn, attempt_id)
        if att["state"] in ("stopped", "failed", "abandoned",
                            "submitted", "completed"):
            return  # already terminal: never clobber state or re-release
        if _fence_current(conn, att):
            # revoke submission authority only while this attempt still
            # holds the fence — after a handoff the fence belongs to the
            # successor and a late stop must not fence it out (F1)
            _bump_task_fence(
                conn, att["task_id"], att["task_revision"], now)
        if (att["state"] in ("reserved", "quarantined")
                or spawn_in_flight(att)):
            # INTEG-F7/F1: a launch may be in flight or the child fate
            # unknown — revoke authority now but keep state and slots
            # quarantined until reconcile/_resolve_orphan has runner
            # evidence (§7.1). Repeated stops must not re-release.
            conn.execute(
                "UPDATE attempts SET state='quarantined', updated_at=?"
                " WHERE attempt_id=?", (str(now), attempt_id))
            _ensure_quarantined_slots(conn, att)
            record_event(conn, "attempt.quarantined", "coordinator",
                         project_id=att["project_id"],
                         attempt_id=attempt_id,
                         payload=json.dumps(
                             {"reason": f"stop-{att['state']}"}),
                         now=now)
        else:
            _release_and_finish(conn, attempt_id, final_state, now)
            # recycle only on the release path, and only when no other
            # live attempt claims the task (F8): a quarantined attempt
            # keeps the task reserved until reconcile resolves it
            _recycle_task_if_unclaimed(
                conn, att["task_id"], att["task_revision"], attempt_id)


def reconcile(conn, runners: dict, *, now=None):
    """After a restart: resolve reserved/running/quarantined attempts
    whose launch or heartbeat evidence is ambiguous. Each row is
    re-read inside its own transaction so a concurrent
    reserve/stop/handoff cannot be undone by a stale snapshot, and a
    stopped attempt with a still-pending dispatch intent is resolved
    under ambiguity (INTEG-F3). Returns a small report."""
    report = {"reattached": [], "released": [], "quarantined": [],
              "mirror_errors": []}
    rows = conn.execute(
        "SELECT attempt_id, runner FROM attempts WHERE state IN"
        " ('reserved','quarantined')"
        " OR (state='running' AND external_handle IS NULL)"
        " OR (state='stopped' AND external_handle IS NULL AND attempt_id"
        "     IN (SELECT attempt_id FROM dispatch_intents WHERE"
        "         status='pending'))").fetchall()
    for row in rows:
        runner = runners.get(row["runner"] or "fake")
        probe = "unknown"
        if runner is not None:
            try:
                probe = runner.probe(row["attempt_id"])
            except Exception:
                probe = "unknown"
        handle_for = getattr(runner, "handle_for", None)
        with tx(conn):
            att = _attempt(conn, row["attempt_id"])
            # INTEG-F9: pull any refs a sandboxed worker pushed into its
            # inbox while canonical was unreachable for it
            try:
                _mirror_attempt_inbox(conn, att)
            except RuntimeError as e:
                report["mirror_errors"].append(
                    {"attempt_id": att["attempt_id"], "error": str(e)})
            task = conn.execute(
                "SELECT active_fence, status FROM tasks WHERE task_id=?"
                " AND task_revision=?",
                (att["task_id"], att["task_revision"])).fetchone()
            stale = (task is None or task["active_fence"] != att["fence"]
                     or att["state"] in ("quarantined", "stopped"))
            resolvable = (att["state"] in ("reserved", "quarantined")
                          or (att["state"] in ("running", "stopped")
                              and att["external_handle"] is None))
            if not resolvable:
                continue  # already resolved concurrently
            if _ao_release_blocked(conn, att):
                # D-58: reconcile must never release an AO attempt whose
                # spawn outcome is unresolved (lock held, or
                # quarantined-NULL) — force the ambiguous-probe branch:
                # quarantine, slots held, waiting on `ao resolve`.
                probe = "unknown"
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
                _recycle_task_if_unclaimed(
                    conn, att["task_id"], att["task_revision"],
                    att["attempt_id"])
                report["released"].append(att["attempt_id"])
            elif probe == "launched" and stale:
                # fenced/stopped while ambiguous (handoff/revoke raced
                # the launch): never reattach — verify the child dead
                # before the reservation is reusable
                handle = handle_for(att["attempt_id"]) if handle_for else None
                try:
                    if handle is None:
                        raise RuntimeError("no handle for attempt")
                    runner.cancel(handle)
                except Exception:
                    conn.execute(
                        "UPDATE attempts SET state='quarantined',"
                        " updated_at=? WHERE attempt_id=?",
                        (str(now), att["attempt_id"]))
                    _ensure_quarantined_slots(conn, att)
                    if att["attempt_id"] not in report["quarantined"]:
                        report["quarantined"].append(att["attempt_id"])
                else:
                    conn.execute(
                        "UPDATE dispatch_intents SET status='abandoned'"
                        " WHERE attempt_id=? AND status='pending'",
                        (att["attempt_id"],))
                    _release_and_finish(conn, att["attempt_id"], "stopped",
                                        now)
                    _recycle_task_if_unclaimed(
                        conn, att["task_id"], att["task_revision"],
                        att["attempt_id"])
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
                    " AND task_revision=? AND active_fence=?",
                    (att["task_id"], att["task_revision"], att["fence"]))
                report["reattached"].append(att["attempt_id"])
            else:
                # probe "unknown": fate ambiguous — hold the reservation
                conn.execute(
                    "UPDATE attempts SET state='quarantined', updated_at=?"
                    " WHERE attempt_id=?", (str(now), att["attempt_id"]))
                _ensure_quarantined_slots(conn, att)
                if att["attempt_id"] not in report["quarantined"]:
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


def _ao_release_blocked(conn, att):
    """D-58 release guard: an AO attempt whose spawn outcome is
    unresolved must never have its slots freed — a session its
    `ao spawn` may have created could still be live, or still be
    created. Unresolved shapes: the attempt holds the per-AO-project
    spawn lock (the claim->post-spawn-listing window; a coordinator
    crash leaves the row so the hold ends only via operator
    `scopepilot ao resolve`), or it has no recorded session id AND is
    either quarantined or CLAIMED (runner='ao' — the spawn_worker CAS
    marker; _undo_claim/_restore_claim_marker restore the pre-claim
    value so unclaimed and undone attempts never match) in a
    non-terminal, non-'reserved' state. The claimed clause covers a
    parked quarantine escape — decisions.ask --retain-execution
    rewrites quarantined->waiting_decision without releasing (F15):
    the spawn stays unresolved whatever state parked it."""
    if att["backend"] != "ao":
        return False
    if conn.execute(
            "SELECT 1 FROM ao_spawn_lock WHERE attempt_id=?",
            (att["attempt_id"],)).fetchone() is not None:
        return True
    if att["external_handle"] is not None:
        return False
    if att["state"] == "quarantined":
        return True
    return (att["runner"] == "ao"
            and att["state"] in ("running", "waiting_decision",
                                 "cancelling"))


def release_slots(conn, attempt_id):
    att = conn.execute(
        "SELECT attempt_id, backend, state, external_handle, runner"
        " FROM attempts WHERE attempt_id=?",
        (attempt_id,)).fetchone()
    if att is not None and _ao_release_blocked(conn, att):
        raise Conflict(
            f"attempt {attempt_id}: unresolved AO spawn — slots stay "
            f"held until operator resolution; run "
            f"`scopepilot ao resolve {attempt_id}`")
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


def _slots_intact(conn, att):
    """The reservation's slot rows still belong to this attempt (F3):
    a handoff/revoke may have released them while the dispatch intent
    was still pending."""
    if att["account_id"]:
        row = conn.execute(
            "SELECT 1 FROM account_slots WHERE attempt_id=?",
            (att["attempt_id"],)).fetchone()
        if row is None:
            return False
    if att["role"] == "worker":
        row = conn.execute(
            "SELECT 1 FROM worker_slots WHERE attempt_id=?",
            (att["attempt_id"],)).fetchone()
        if row is None:
            return False
    return True


def _account_active(conn, att):
    """The bound account still authorizes work: not revoked or
    disabled (F3)."""
    if not att["account_id"]:
        return True
    row = conn.execute(
        "SELECT lifecycle, enabled FROM accounts WHERE account_id=?",
        (att["account_id"],)).fetchone()
    return (row is not None and row["lifecycle"] != "revoked"
            and row["enabled"] != 0)


def _ensure_quarantined_slots(conn, att):
    """Re-bind the account and worker slot rows of an ambiguous attempt
    (§7.1 quarantine holds the reservation): a handoff/revoke may have
    stripped them while the child's fate was unknown. Best effort —
    claims only free slot rows, so a legitimately-taken slot is never
    stolen back."""
    if att["account_id"]:
        claimed = conn.execute(
            "SELECT 1 FROM account_slots WHERE attempt_id=?",
            (att["attempt_id"],)).fetchone()
        if claimed is None:
            conn.execute(
                "UPDATE account_slots SET attempt_id=?"
                " WHERE account_id=? AND ordinal=("
                "   SELECT min(ordinal) FROM account_slots"
                "   WHERE account_id=? AND attempt_id IS NULL)",
                (att["attempt_id"], att["account_id"], att["account_id"]))
    if att["role"] == "worker":
        claimed = conn.execute(
            "SELECT 1 FROM worker_slots WHERE attempt_id=?",
            (att["attempt_id"],)).fetchone()
        if claimed is None:
            conn.execute(
                "UPDATE worker_slots SET attempt_id=? WHERE ordinal=("
                "   SELECT min(ordinal) FROM worker_slots"
                "   WHERE attempt_id IS NULL)",
                (att["attempt_id"],))


def _restore_pending_quarantines(conn):
    """INTEG-F3: re-hold reservations whose slots were stripped while
    their launch fate was still ambiguous. If handoff/revoke cleared
    the slot rows of a 'stopped'/'quarantined' attempt whose dispatch
    intent is still pending, the next reserve() restores the hold
    before selecting any account — the child may exist, so the slots
    stay held until reconcile proves otherwise."""
    rows = conn.execute(
        "SELECT a.* FROM attempts a JOIN dispatch_intents d"
        " ON d.attempt_id=a.attempt_id"
        " WHERE d.status='pending'"
        " AND a.state IN ('quarantined','stopped')"
        " AND ((a.account_id IS NOT NULL AND NOT EXISTS"
        "      (SELECT 1 FROM account_slots s WHERE s.attempt_id=a.attempt_id))"
        "  OR (a.role='worker' AND NOT EXISTS"
        "      (SELECT 1 FROM worker_slots w WHERE w.attempt_id=a.attempt_id)))"
    ).fetchall()
    for att in rows:
        conn.execute(
            "UPDATE attempts SET state='quarantined', updated_at=updated_at"
            " WHERE attempt_id=? AND state IN ('quarantined','stopped')",
            (att["attempt_id"],))
        _ensure_quarantined_slots(conn, att)
        record_event(conn, "attempt.quarantine_restored", "coordinator",
                     project_id=att["project_id"],
                     attempt_id=att["attempt_id"],
                     payload=json.dumps({"reason": "pending-intent"}))


def _recycle_task_if_unclaimed(conn, task_id, task_revision,
                               old_attempt_id):
    """INTEG-F8: return the task to 'eligible' only when no other live
    attempt claims this revision — cleanup of a superseded attempt must
    never reset a task a successor already queued/reserved/runs."""
    conn.execute(
        "UPDATE tasks SET status='eligible' WHERE task_id=?"
        " AND task_revision=? AND status IN ('reserved','in_progress')"
        " AND NOT EXISTS ("
        "   SELECT 1 FROM attempts WHERE task_id=? AND task_revision=?"
        "   AND attempt_id != ? AND state IN"
        "   ('queued','reserved','running','waiting_decision',"
        "    'cancelling','quarantined'))",
        (task_id, task_revision, task_id, task_revision, old_attempt_id))


def _mirror_attempt_inbox(conn, att, *, require_sha=None):
    """INTEG-F9: coordinator-side mirror of attempt refs from the
    per-attempt inbox into canonical. Inside the D-12 sandbox canonical
    is unmounted, so worker pushes land only in the inbox; the
    coordinator publishes them here (canonical's update hook re-checks
    the namespace). Fails closed: a failed push or a required SHA absent
    from canonical raises."""
    data_dir = _data_dir(conn)
    if not data_dir:
        return
    inbox = os.path.join(data_dir, "inbox", f"{att['attempt_id']}.git")
    canon = os.path.join(data_dir, "repos", f"{att['project_id']}.git")
    if os.path.isdir(inbox) and os.path.isdir(canon):
        # a wildcard push fails when no refs match — check first
        refs = gitops.git(
            "for-each-ref",
            f"refs/scopepilot/attempts/{att['attempt_id']}",
            "--format=%(refname)", cwd=inbox)
        if refs.strip():
            try:
                gitops.git(
                    "push", canon,
                    f"+refs/scopepilot/attempts/{att['attempt_id']}/*:"
                    f"refs/scopepilot/attempts/{att['attempt_id']}/*",
                    cwd=inbox)
            except subprocess.CalledProcessError:
                raise RuntimeError(
                    "inbox mirror to canonical failed for "
                    f"{att['attempt_id']}")
    if require_sha is not None and os.path.isdir(canon):
        if not gitops.has_commit(canon, require_sha):
            raise RuntimeError(
                f"candidate {require_sha} not present in canonical "
                "repository after inbox mirror")
