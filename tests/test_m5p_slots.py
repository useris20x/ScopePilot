"""M5P scheduler slot tests — D-139 F3+F8 (AC-S1, AC-S2).

Planning architect/critic rounds are ORDINARY scheduler attempts
(D-43): scheduler.reserve must claim BOTH an account slot and a global
worker slot atomically (AC-S1), and a quarantined planning attempt
keeps — or has restored by the scheduler's own reconcile/restore
paths — both holds while the child's fate is ambiguous (AC-S2). There
is no planner-local slot bookkeeping: the requirement is re-derived
from the durable task row (the planner's 'plan-' task-id prefix or its
sentinel milestone/outcome pair). Ordinary architect/critic contracts
keep account-slot-only semantics.

F2/F11: nothing is released unless termination is verified — these
tests pin that a stripped or ambiguous hold is never freed on a guess.

AC-S3 (correction attempt 2): cancel() returning is only a request —
a release needs inspect() reporting a terminal status, and a 'never'
probe is untrusted while an in-process runner.start is still in
flight (scheduler.track_start/start_in_flight).
"""

import json
import os
import threading
import time

import pytest

import helpers
from scopepilot import gitops, planner, scheduler
from scopepilot.db import connect, tx
from scopepilot.errors import Conflict
from scopepilot.runners import FakeRunner


def _setup(env, project="p1"):
    helpers.make_project(env, project)
    helpers.make_account(env, "arch-1", pools=("architects",),
                         grants=[(project, "architect", "fake")])
    helpers.make_account(env, "crit-1", pools=("critics",),
                         grants=[(project, "critic", "fake")])


def _plan_task(env, task_id, *, role, project_id="p1", milestone="plan",
               outcome="plan", selector=None):
    """A planner-internal role contract row, as planner._reserve_plan_task
    writes it: 'plan-' task-id prefix, sentinel milestone/outcome."""
    helpers.make_project(env, project_id)
    env.conn.execute(
        "INSERT INTO tasks (task_id, task_revision, project_id,"
        " goal_revision, milestone_revision, outcome_id, role, backend,"
        " allowed_paths, mandatory_checks, dependencies, criterion_ids,"
        " account_selector, status, created_at)"
        " VALUES (?, 1, ?, 'G1', ?, ?, ?, 'fake', '[]', '[]', '[]',"
        " '[]', ?, 'eligible', ?)",
        (task_id, project_id, milestone, outcome, role,
         json.dumps(selector or helpers.exact("arch-1")),
         str(env.clock.now())))
    return env.conn.execute(
        "SELECT * FROM tasks WHERE task_id=? AND task_revision=1",
        (task_id,)).fetchone()


def _reserve(env, task, **kw):
    with tx(env.conn):
        return scheduler.reserve(env.conn, task, now=env.clock.now(),
                                 runner_name="fake", **kw)


def _worker_slot(env, attempt_id):
    return env.conn.execute(
        "SELECT ordinal FROM worker_slots WHERE attempt_id=?",
        (attempt_id,)).fetchone()


def _free_worker_slots(env):
    return env.conn.execute(
        "SELECT COUNT(*) FROM worker_slots WHERE attempt_id IS NULL"
    ).fetchone()[0]


def _launch(env, attempt):
    return scheduler.launch(env.conn, env.runner, attempt,
                            now=env.clock.now())


# --- AC-S1: atomic account + worker slot reservation ----------------------

def test_ac_s1_architect_plan_reserve_claims_both_slots(env):
    """AC-S1: reserving a plan-architect task binds an account slot AND
    a global worker slot to the same attempt, atomically."""
    _setup(env)
    task = _plan_task(env, "plan-architect", role="architect")
    attempt, reason = _reserve(env, task)
    assert attempt is not None and reason is None
    aid = attempt["attempt_id"]
    acct = env.conn.execute(
        "SELECT ordinal FROM account_slots WHERE attempt_id=?",
        (aid,)).fetchone()
    assert acct is not None
    assert _worker_slot(env, aid) is not None
    assert _free_worker_slots(env) == 1
    assert helpers.task_row(env, "plan-architect")["status"] == "reserved"
    intent = env.conn.execute(
        "SELECT status FROM dispatch_intents WHERE attempt_id=?",
        (aid,)).fetchone()
    assert intent[0] == "pending"


def test_ac_s1_critic_plan_reserve_claims_both_slots(env):
    """AC-S1: the plan-critic round gets the same dual hold."""
    _setup(env)
    task = _plan_task(env, "plan-critic", role="critic",
                      selector=helpers.exact("crit-1"))
    attempt, _ = _reserve(env, task)
    assert attempt is not None
    assert helpers.free_account_slots(env, "crit-1") == 0
    assert _worker_slot(env, attempt["attempt_id"]) is not None
    assert _free_worker_slots(env) == 1


def test_ac_s1_namespaced_plan_id_claims_both_slots(env):
    """AC-S1 + AC-P1 compatibility: project-namespaced planning ids
    keep the 'plan-' prefix, so the worker-slot claim still fires."""
    _setup(env)
    task = _plan_task(env, "plan-p1-critic", role="critic",
                      selector=helpers.exact("crit-1"))
    attempt, _ = _reserve(env, task)
    assert attempt is not None
    assert _worker_slot(env, attempt["attempt_id"]) is not None
    assert _free_worker_slots(env) == 1


def test_ac_s1_sentinel_marker_claims_worker_slot(env):
    """AC-S1: a task carrying only the sentinel milestone/outcome pair
    (no 'plan-' id) is still treated as planner-internal."""
    _setup(env)
    task = _plan_task(env, "internal-9", role="architect",
                      milestone="plan", outcome="plan")
    attempt, _ = _reserve(env, task)
    assert attempt is not None
    assert _worker_slot(env, attempt["attempt_id"]) is not None


def test_ac_s1_worker_slots_full_aborts_reservation_atomically(env):
    """AC-S1: an exhausted global worker pool aborts the WHOLE
    reservation inside reserve's transaction — no attempt row, no
    account slot held, the task claim rolled back."""
    _setup(env)
    for i in range(2):
        env.conn.execute(
            "INSERT INTO attempts (attempt_id, project_id, task_id,"
            " task_revision, role, backend, state, created_at,"
            " updated_at) VALUES (?, 'p1', ?, 1, 'worker', 'fake',"
            " 'running', '0', '0')", (f"w{i}", f"t{i}"))
        env.conn.execute(
            "UPDATE worker_slots SET attempt_id=? WHERE ordinal=?",
            (f"w{i}", i))
    assert _free_worker_slots(env) == 0
    task = _plan_task(env, "plan-architect", role="architect")
    with pytest.raises(Conflict, match="worker-slots-full"):
        _reserve(env, task)
    assert helpers.free_account_slots(env, "arch-1") == 1
    assert env.conn.execute(
        "SELECT COUNT(*) FROM attempts WHERE task_id='plan-architect'"
    ).fetchone()[0] == 0
    assert helpers.task_row(env, "plan-architect")["status"] == "eligible"


def test_ac_s1_ordinary_critic_task_keeps_account_slot_only(env):
    """Preserved role semantics (D-139): an ordinary critic contract
    (autopilot review id + real milestone/outcome) still draws only an
    account slot — no global worker slot."""
    _setup(env)
    task = _plan_task(env, "critic-T-1-r1-aa01", role="critic",
                      milestone="M1", outcome="O1",
                      selector=helpers.exact("crit-1"))
    attempt, _ = _reserve(env, task)
    assert attempt is not None
    assert _worker_slot(env, attempt["attempt_id"]) is None
    assert _free_worker_slots(env) == 2
    assert helpers.free_account_slots(env, "crit-1") == 0


def test_ac_s1_ordinary_worker_task_still_claims_worker_slot(env):
    """Regression pin: implementation workers keep their existing
    worker-slot claim — nothing about the D-139 path weakens it."""
    _setup(env)
    helpers.make_account(env, "w-1", pools=("workers",),
                         grants=[("p1", "worker", "fake")])
    helpers.make_task(env, "t1", selector=helpers.exact("w-1"),
                      role="worker")
    task = helpers.task_row(env, "t1")
    attempt, _ = _reserve(env, task)
    assert attempt is not None
    assert _worker_slot(env, attempt["attempt_id"]) is not None
    assert _free_worker_slots(env) == 1


def test_ac_s1_launch_holds_both_slots(env):
    """AC-S1 integration: scheduler.launch through FakeRunner leaves the
    running planning attempt holding both slot rows."""
    _setup(env)
    task = _plan_task(env, "plan-architect", role="architect")
    attempt, _ = _reserve(env, task)
    handle = _launch(env, attempt)
    assert handle == f"fake-{attempt['attempt_id']}"
    att = helpers.attempt_row(env, attempt["attempt_id"])
    assert att["state"] == "running"
    assert _worker_slot(env, att["attempt_id"]) is not None
    assert helpers.free_account_slots(env, "arch-1") == 0
    intent = env.conn.execute(
        "SELECT status FROM dispatch_intents WHERE attempt_id=?",
        (att["attempt_id"],)).fetchone()
    assert intent[0] == "launched"
    assert helpers.task_row(env, "plan-architect")["status"] \
        == "in_progress"


def test_ac_s1_launch_declined_when_worker_slot_stripped(env):
    """F8/fail-closed: if the worker hold was stripped between reserve
    and launch, scheduler.launch refuses the spawn — _slots_intact now
    covers planning attempts, so nothing runs on a partial hold."""
    _setup(env)
    task = _plan_task(env, "plan-architect", role="architect")
    attempt, _ = _reserve(env, task)
    env.conn.execute(
        "UPDATE worker_slots SET attempt_id=NULL WHERE attempt_id=?",
        (attempt["attempt_id"],))
    handle = _launch(env, attempt)
    assert handle is None
    att = helpers.attempt_row(env, attempt["attempt_id"])
    assert att["state"] == "reserved"
    assert env.runner.probe(attempt["attempt_id"]) != "launched"


# --- AC-S2: quarantine keeps/restores both holds ---------------------------

def test_ac_s2_quarantined_reserved_plan_attempt_keeps_both_slots(env):
    """AC-S2: stop_attempt on a reserved planning attempt quarantines
    it — both holds stay until evidence resolves the child."""
    _setup(env)
    task = _plan_task(env, "plan-architect", role="architect")
    attempt, _ = _reserve(env, task)
    scheduler.stop_attempt(env.conn, attempt["attempt_id"],
                           now=env.clock.now())
    att = helpers.attempt_row(env, attempt["attempt_id"])
    assert att["state"] == "quarantined"
    assert helpers.free_account_slots(env, "arch-1") == 0
    assert _worker_slot(env, att["attempt_id"]) is not None
    assert _free_worker_slots(env) == 1


def test_ac_s2_pending_quarantine_restores_both_stripped_holds(env):
    """AC-S2/F8: a quarantined planning attempt whose pending intent's
    slots were stripped re-binds BOTH before the next reservation —
    scheduler._restore_pending_quarantines, no planner bookkeeping."""
    _setup(env)
    task = _plan_task(env, "plan-architect", role="architect")
    attempt, _ = _reserve(env, task)
    aid = attempt["attempt_id"]
    env.conn.execute(
        "UPDATE attempts SET state='quarantined' WHERE attempt_id=?",
        (aid,))
    scheduler.release_slots(env.conn, aid)
    assert helpers.free_account_slots(env, "arch-1") == 1
    assert _free_worker_slots(env) == 2
    # the next reservation restores the stripped holds first
    task2 = _plan_task(env, "plan-critic", role="critic",
                       selector=helpers.exact("crit-1"))
    attempt2, _ = _reserve(env, task2)
    assert attempt2 is not None
    assert helpers.free_account_slots(env, "arch-1") == 0
    assert _worker_slot(env, aid) is not None
    # both global slots are now held: the restored hold + the new one
    assert _worker_slot(env, attempt2["attempt_id"]) is not None
    assert _free_worker_slots(env) == 0
    ev = env.conn.execute(
        "SELECT payload FROM events WHERE kind='attempt.quarantine_restored'"
        " AND attempt_id=?", (aid,)).fetchone()
    assert ev is not None


def test_ac_s2_restore_skips_ordinary_critic_attempts(env):
    """Preserved semantics: a quarantined ORDINARY critic attempt (no
    plan marker) with a stripped account slot is restored — but it must
    not acquire a worker slot it never needed."""
    _setup(env)
    task = _plan_task(env, "critic-T-1-r1-bb02", role="critic",
                      milestone="M1", outcome="O1",
                      selector=helpers.exact("crit-1"))
    attempt, _ = _reserve(env, task)
    aid = attempt["attempt_id"]
    env.conn.execute(
        "UPDATE attempts SET state='quarantined' WHERE attempt_id=?",
        (aid,))
    scheduler.release_slots(env.conn, aid)
    task2 = _plan_task(env, "plan-architect", role="architect")
    attempt2, _ = _reserve(env, task2)
    assert attempt2 is not None
    # the ordinary critic re-bound its account slot only
    assert helpers.free_account_slots(env, "crit-1") == 0
    assert _worker_slot(env, aid) is None
    # the plan attempt holds its own worker slot
    assert _worker_slot(env, attempt2["attempt_id"]) is not None
    assert _free_worker_slots(env) == 1


def test_ac_s2_launched_quarantine_restored_on_next_reserve(env):
    """AC-S2: a LAUNCHED (intent 'launched') quarantined planning
    attempt whose holds were stripped re-binds BOTH on the next
    reserve() — a quarantined attempt keeps its slots until evidence
    resolves it, whether or not reconcile ran first."""
    _setup(env)
    task = _plan_task(env, "plan-architect", role="architect")
    attempt, _ = _reserve(env, task)
    aid = attempt["attempt_id"]
    assert _launch(env, attempt) is not None
    env.conn.execute(
        "UPDATE attempts SET state='quarantined' WHERE attempt_id=?",
        (aid,))
    scheduler.release_slots(env.conn, aid)
    assert _free_worker_slots(env) == 2
    task2 = _plan_task(env, "plan-critic", role="critic",
                       selector=helpers.exact("crit-1"))
    attempt2, _ = _reserve(env, task2)
    assert attempt2 is not None
    att = helpers.attempt_row(env, aid)
    assert att["state"] == "quarantined"
    assert helpers.free_account_slots(env, "arch-1") == 0
    assert _worker_slot(env, aid) is not None
    assert _worker_slot(env, attempt2["attempt_id"]) is not None
    assert _free_worker_slots(env) == 0


def test_ac_s2_unknown_probe_rebinds_stripped_slots(env):
    """AC-S2 integration: a launched quarantined planning attempt whose
    holds were stripped gets BOTH re-bound by reconcile while probe
    evidence is unverifiable ('unknown')."""
    _setup(env)
    task = _plan_task(env, "plan-architect", role="architect")
    attempt, _ = _reserve(env, task)
    aid = attempt["attempt_id"]
    handle = _launch(env, attempt)
    assert handle is not None
    # crash/revoke simulation: quarantined with stripped holds
    env.conn.execute(
        "UPDATE attempts SET state='quarantined' WHERE attempt_id=?",
        (aid,))
    scheduler.release_slots(env.conn, aid)
    os.remove(env.runner.state_path)          # probe -> 'unknown'
    rep = scheduler.reconcile(env.conn, {"fake": env.runner},
                              now=env.clock.now())
    assert aid in rep["quarantined"]
    att = helpers.attempt_row(env, aid)
    assert att["state"] == "quarantined"
    assert helpers.free_account_slots(env, "arch-1") == 0
    assert _worker_slot(env, aid) is not None
    assert _free_worker_slots(env) == 1


def test_ac_s2_reattach_rebinds_stripped_worker_slot(env):
    """AC-S2/F8: a spawned-but-unclaimed planning attempt (pending
    intent, crash between runner.start and the handle claim)
    reattaches through reconcile and re-binds the stripped worker
    hold — the running attempt keeps both slots."""
    _setup(env)
    task = _plan_task(env, "plan-architect", role="architect")
    attempt, _ = _reserve(env, task)
    aid = attempt["attempt_id"]
    env.runner.start({"attempt_id": aid})     # spawned before claim
    env.conn.execute(
        "UPDATE worker_slots SET attempt_id=NULL WHERE attempt_id=?",
        (aid,))
    rep = scheduler.reconcile(env.conn, {"fake": env.runner},
                              now=env.clock.now())
    assert aid in rep["reattached"]
    att = helpers.attempt_row(env, aid)
    assert att["state"] == "running" and att["external_handle"]
    assert _worker_slot(env, aid) is not None
    assert helpers.free_account_slots(env, "arch-1") == 0


def test_ac_s2_stale_launched_attempt_released_on_verified_termination(env):
    """AC-S2 + F2/F11: a quarantined launched planning attempt is
    released only after reconcile cancel-verifies the child — then
    BOTH slots are freed."""
    _setup(env)
    task = _plan_task(env, "plan-architect", role="architect")
    attempt, _ = _reserve(env, task)
    aid = attempt["attempt_id"]
    env.runner.start({"attempt_id": aid})     # child exists
    env.conn.execute(
        "UPDATE attempts SET state='quarantined' WHERE attempt_id=?",
        (aid,))
    rep = scheduler.reconcile(env.conn, {"fake": env.runner},
                              now=env.clock.now())
    assert aid in rep["released"]
    att = helpers.attempt_row(env, aid)
    assert att["state"] == "stopped"
    assert helpers.free_account_slots(env, "arch-1") == 1
    assert _free_worker_slots(env) == 2


def test_ac_s2_unverifiable_cancel_keeps_both_slots(env):
    """F11: when cancellation cannot prove the child dead, the planning
    attempt stays quarantined holding BOTH slots — nothing is released
    on a guess."""
    _setup(env)
    task = _plan_task(env, "plan-architect", role="architect")
    attempt, _ = _reserve(env, task)
    aid = attempt["attempt_id"]
    env.runner.start({"attempt_id": aid})
    env.conn.execute(
        "UPDATE attempts SET state='quarantined' WHERE attempt_id=?",
        (aid,))

    def bad_cancel(handle):
        raise RuntimeError("cannot verify termination")
    env.runner.cancel = bad_cancel
    rep = scheduler.reconcile(env.conn, {"fake": env.runner},
                              now=env.clock.now())
    assert aid in rep["quarantined"]
    assert helpers.attempt_row(env, aid)["state"] == "quarantined"
    assert helpers.free_account_slots(env, "arch-1") == 0
    assert _worker_slot(env, aid) is not None
    assert _free_worker_slots(env) == 1


def test_ac_s2_launch_workspace_quarantine_release_end_to_end(env,
                                                            tmp_path):
    """AC-S1+AC-S2 end-to-end with a disposable canonical repo: the
    planning attempt launches into its isolated worktree holding both
    slots; a quarantined strip re-binds; verified termination frees
    both."""
    _setup(env)
    canon = gitops.init_canonical(os.path.join(env.data_dir, "repos"),
                                  "p1")
    seed = str(tmp_path / "seed")
    gitops.git("clone", canon, seed)
    with open(os.path.join(seed, "README.md"), "w") as f:
        f.write("x\n")
    gitops.git("add", "-A", cwd=seed)
    gitops.git("-c", "user.email=t@t", "-c", "user.name=t",
               "commit", "-m", "seed", cwd=seed)
    gitops.git("fetch", seed, "HEAD:refs/heads/staging", cwd=canon)
    task = _plan_task(env, "plan-architect", role="architect")
    attempt, _ = _reserve(env, task)
    aid = attempt["attempt_id"]
    handle = _launch(env, attempt)
    assert handle == f"fake-{aid}"
    # the real per-attempt worktree + attempt-bound push inbox exist
    assert os.path.isdir(os.path.join(env.data_dir, "workdirs", aid))
    assert os.path.isdir(os.path.join(env.data_dir, "inbox",
                                      f"{aid}.git"))
    att = helpers.attempt_row(env, aid)
    assert att["state"] == "running"
    assert _worker_slot(env, aid) is not None
    assert helpers.free_account_slots(env, "arch-1") == 0
    # ambiguous fate -> quarantined; strip the worker hold and let
    # reconcile cancel-verify before ANY release
    env.conn.execute(
        "UPDATE attempts SET state='quarantined' WHERE attempt_id=?",
        (aid,))
    env.conn.execute(
        "UPDATE worker_slots SET attempt_id=NULL WHERE attempt_id=?",
        (aid,))
    rep = scheduler.reconcile(env.conn, {"fake": env.runner},
                              now=env.clock.now())
    assert aid in rep["released"]
    att = helpers.attempt_row(env, aid)
    assert att["state"] == "stopped"
    assert helpers.free_account_slots(env, "arch-1") == 1
    assert _free_worker_slots(env) == 2


def test_ac_s2_handoff_stripped_hold_rebound_by_stop_attempt(env):
    """AC-S2: stop_attempt's quarantine path itself re-binds holds a
    revoke/handoff stripped — a planning attempt never stays
    quarantined without both slots."""
    _setup(env)
    task = _plan_task(env, "plan-architect", role="architect")
    attempt, _ = _reserve(env, task)
    aid = attempt["attempt_id"]
    scheduler.release_slots(env.conn, aid)
    scheduler.stop_attempt(env.conn, aid, now=env.clock.now())
    att = helpers.attempt_row(env, aid)
    assert att["state"] == "quarantined"
    assert helpers.free_account_slots(env, "arch-1") == 0
    assert _worker_slot(env, aid) is not None


# --- AC-S3: verified termination + in-flight start evidence (F2/F11) ----

class _UncooperativeRunner(FakeRunner):
    """AC-S3/F11 double: cancel() returns 'success' but only sends the
    request — inspect() keeps reporting the child alive until told
    otherwise (LocalRunner.cancel's bare-SIGTERM semantics)."""

    def __init__(self, state_path):
        super().__init__(state_path)
        self._dead = set()

    def cancel(self, handle):
        pass                                # request sent, not verified

    def inspect(self, handle):
        h = self._load()["handles"].get(handle)
        if h is None:
            return {"status": "gone"}
        return {"status": "exited" if handle in self._dead
                else "running"}

    def kill(self, handle):
        self._dead.add(handle)


class _SpawnThenRaise(_UncooperativeRunner):
    """runner.start persists the child handle, then raises — the launch
    ack is ambiguous while a child provably exists."""

    def start(self, packet):
        super().start(packet)
        raise RuntimeError("spawned, then lost the ack")


class _SpawnThenRaiseVerified(FakeRunner):
    """Same ambiguous ack, but the runner can prove termination:
    FakeRunner.cancel marks the handle 'cancelled' (terminal)."""

    def start(self, packet):
        super().start(packet)
        raise RuntimeError("spawned, then lost the ack")


class _BlockingStartRunner(FakeRunner):
    """runner.start parks inside the call until released — a spawn in
    flight in another thread, as a timed-out planner start leaves one."""

    def __init__(self, state_path):
        super().__init__(state_path)
        self.entered = threading.Event()
        self.release = threading.Event()

    def start(self, packet):
        self.entered.set()
        assert self.release.wait(30), "test never released the spawn"
        return super().start(packet)


def test_ac_s3_reconcile_unverified_cancel_quarantines_keeps_holds(env):
    """AC-S3/F11: reconcile's launched+stale branch must NOT release on
    a cancel() that merely returned — inspect still reports the child
    running, so both holds stay until termination is verified."""
    _setup(env)
    runner = _UncooperativeRunner(str(env.tmp_path / "runner.json"))
    task = _plan_task(env, "plan-architect", role="architect")
    attempt, _ = _reserve(env, task)
    aid = attempt["attempt_id"]
    runner.start({"attempt_id": aid})               # live child
    env.conn.execute(
        "UPDATE attempts SET state='quarantined' WHERE attempt_id=?",
        (aid,))
    rep = scheduler.reconcile(env.conn, {"fake": runner},
                              now=env.clock.now())
    assert aid in rep["quarantined"] and aid not in rep["released"]
    att = helpers.attempt_row(env, aid)
    assert att["state"] == "quarantined"
    assert helpers.free_account_slots(env, "arch-1") == 0
    assert _worker_slot(env, aid) is not None
    assert _free_worker_slots(env) == 1
    # the child provably dies later: the next reconcile releases
    runner.kill(f"fake-{aid}")
    rep = scheduler.reconcile(env.conn, {"fake": runner},
                              now=env.clock.now())
    assert aid in rep["released"]
    att = helpers.attempt_row(env, aid)
    assert att["state"] == "stopped"
    assert helpers.free_account_slots(env, "arch-1") == 1
    assert _free_worker_slots(env) == 2


def test_ac_s3_start_error_unverified_cancel_quarantines(env):
    """AC-S3/F11: runner.start raised after the spawn — probe proves a
    child exists but cancel() cannot prove it dead, so launch fails
    closed into quarantine with BOTH holds."""
    _setup(env)
    runner = _SpawnThenRaise(str(env.tmp_path / "runner.json"))
    task = _plan_task(env, "plan-architect", role="architect")
    attempt, _ = _reserve(env, task)
    aid = attempt["attempt_id"]
    handle = scheduler.launch(env.conn, runner, attempt,
                              now=env.clock.now())
    assert handle is None
    att = helpers.attempt_row(env, aid)
    assert att["state"] == "quarantined"
    assert helpers.free_account_slots(env, "arch-1") == 0
    assert _worker_slot(env, aid) is not None
    # verified-dead evidence resolves the quarantine on the next pass
    runner.kill(runner.handle_for(aid))
    rep = scheduler.reconcile(env.conn, {"fake": runner},
                              now=env.clock.now())
    assert aid in rep["released"]
    assert helpers.free_account_slots(env, "arch-1") == 1
    assert _free_worker_slots(env) == 2


def test_ac_s3_start_error_verified_cancel_fails_fast(env):
    """AC-S3 preserved: a post-spawn start error whose child IS verified
    dead keeps the fast _fail_launch cleanup — attempt 'failed', both
    slots freed, task recycled."""
    _setup(env)
    runner = _SpawnThenRaiseVerified(str(env.tmp_path / "runner.json"))
    task = _plan_task(env, "plan-architect", role="architect")
    attempt, _ = _reserve(env, task)
    aid = attempt["attempt_id"]
    handle = scheduler.launch(env.conn, runner, attempt,
                              now=env.clock.now())
    assert handle is None
    att = helpers.attempt_row(env, aid)
    assert att["state"] == "failed"
    assert helpers.free_account_slots(env, "arch-1") == 1
    assert _free_worker_slots(env) == 2
    assert helpers.task_row(env, "plan-architect")["status"] \
        == "eligible"


def test_ac_s3_orphan_unverified_cancel_keeps_holds(env):
    """AC-S3/F11: the child spawned but the claim was superseded
    (stop raced the launch); _resolve_orphan must not release when
    cancel() returned but the child still runs — it quarantines with
    BOTH holds."""
    _setup(env)
    runner = _UncooperativeRunner(str(env.tmp_path / "runner.json"))
    task = _plan_task(env, "plan-architect", role="architect")
    attempt, _ = _reserve(env, task)
    aid = attempt["attempt_id"]

    def racing_start(packet):
        h = FakeRunner.start(runner, packet)
        # stop/handoff races between the spawn and the fenced claim:
        # quarantines the attempt, so the claim is declined
        scheduler.stop_attempt(env.conn, aid, now=env.clock.now())
        return h
    runner.start = racing_start
    handle = scheduler.launch(env.conn, runner, attempt,
                              now=env.clock.now())
    assert handle is None
    att = helpers.attempt_row(env, aid)
    assert att["state"] == "quarantined"
    assert helpers.free_account_slots(env, "arch-1") == 0
    assert _worker_slot(env, aid) is not None
    assert _free_worker_slots(env) == 1


def test_ac_s3_orphan_verified_cancel_releases(env):
    """AC-S3 preserved: the superseded-claim orphan whose cancel IS
    verified is released — the old FakeRunner cancel-marked-cancelled
    path still cleans up."""
    _setup(env)
    task = _plan_task(env, "plan-architect", role="architect")
    attempt, _ = _reserve(env, task)
    aid = attempt["attempt_id"]

    def racing_start(packet):
        h = FakeRunner.start(env.runner, packet)
        scheduler.stop_attempt(env.conn, aid, now=env.clock.now())
        return h
    env.runner.start = racing_start
    handle = scheduler.launch(env.conn, env.runner, attempt,
                              now=env.clock.now())
    assert handle is None
    att = helpers.attempt_row(env, aid)
    assert att["state"] == "stopped"
    assert env.runner.inspect(f"fake-{aid}")["status"] == "cancelled"
    assert helpers.free_account_slots(env, "arch-1") == 1
    assert _free_worker_slots(env) == 2


def test_ac_s3_inflight_probe_never_quarantines_keeps_holds(env):
    """AC-S3/F2: probe says 'never' but an in-process start for the
    attempt is still in flight — reconcile must not trust it. Both
    holds survive; once the spawn call is finished, 'never' is real
    evidence again and the reservation is released."""
    _setup(env)
    task = _plan_task(env, "plan-architect", role="architect")
    attempt, _ = _reserve(env, task)
    aid = attempt["attempt_id"]
    env.runner._save({"handles": {}})           # probe -> 'never'
    with scheduler.track_start(aid):
        assert scheduler.start_in_flight(aid)
        rep = scheduler.reconcile(env.conn, {"fake": env.runner},
                                  now=env.clock.now())
        assert aid in rep["quarantined"]
        assert aid not in rep["released"]
        att = helpers.attempt_row(env, aid)
        assert att["state"] == "quarantined"
        assert helpers.free_account_slots(env, "arch-1") == 0
        assert _worker_slot(env, aid) is not None
    assert not scheduler.start_in_flight(aid)
    rep = scheduler.reconcile(env.conn, {"fake": env.runner},
                              now=env.clock.now())
    assert aid in rep["released"]
    assert helpers.free_account_slots(env, "arch-1") == 1
    assert _free_worker_slots(env) == 2


def test_ac_s3_probe_never_stale_guard_cleared_after_sample(env):
    """AC-S3/F2: probe sampled 'never' while the start guard was held,
    then the spawn landed and the guard cleared BEFORE the decision —
    the marker is bound to the sample, so the stale 'never' is never
    released on; the landed child reattaches with BOTH slots."""
    _setup(env)
    task = _plan_task(env, "plan-architect", role="architect")
    attempt, _ = _reserve(env, task)
    aid = attempt["attempt_id"]
    env.runner._save({"handles": {}})           # probe -> 'never'
    guard = scheduler.track_start(aid)
    guard.__enter__()

    def stale_probe(_):
        env.runner.start({"attempt_id": aid})   # spawn lands mid-probe
        guard.__exit__(None, None, None)
        return "never"
    env.runner.probe = stale_probe
    rep = scheduler.reconcile(env.conn, {"fake": env.runner},
                              now=env.clock.now())
    assert aid not in rep["released"]
    att = helpers.attempt_row(env, aid)
    # the landed child is stronger evidence than the stale 'never':
    # the still-authorized attempt reattaches, both holds intact
    assert aid in rep["reattached"]
    assert att["state"] == "running"
    assert helpers.free_account_slots(env, "arch-1") == 0
    assert _worker_slot(env, aid) is not None


def test_ac_s3_probe_never_stale_spawn_inside_probe_window(env):
    """AC-S3/F2: an entire start begins and finishes inside the probe
    call — the flag edges are clear but a live handle exists at
    decision time, so the stale 'never' is treated as 'launched': the
    still-authorized attempt reattaches, both holds survive."""
    _setup(env)
    task = _plan_task(env, "plan-architect", role="architect")
    attempt, _ = _reserve(env, task)
    aid = attempt["attempt_id"]
    env.runner._save({"handles": {}})

    def stale_probe(_):
        with scheduler.track_start(aid):
            env.runner.start({"attempt_id": aid})
        return "never"
    env.runner.probe = stale_probe
    rep = scheduler.reconcile(env.conn, {"fake": env.runner},
                              now=env.clock.now())
    assert aid not in rep["released"]
    assert aid in rep["reattached"]
    att = helpers.attempt_row(env, aid)
    assert att["state"] == "running"
    assert helpers.free_account_slots(env, "arch-1") == 0
    assert _worker_slot(env, aid) is not None


def test_ac_s3_track_start_nested_wraps_do_not_clear_each_other(env):
    """AC-S3 API contract: track_start is counted — the planner's inner
    wrap and launch()'s own wrap of the same attempt keep the flag set
    until BOTH spawn calls have finished."""
    aid = "nested-start"
    with scheduler.track_start(aid):
        with scheduler.track_start(aid):
            assert scheduler.start_in_flight(aid)
        assert scheduler.start_in_flight(aid)
    assert not scheduler.start_in_flight(aid)


def test_ac_s3_inflight_launch_thread_reconciled_before_spawn(env):
    """AC-S3/F2 integration: launch() runs its runner.start on a second
    thread (planner-style detached start) while reconcile probes
    'never' BEFORE the spawn lands — the in-flight marker keeps BOTH
    holds; when the spawn completes, the superseded claim is
    cancel-verified, never left untracked."""
    _setup(env)
    runner = _BlockingStartRunner(str(env.tmp_path / "runner.json"))
    runner._save({"handles": {}})               # probe -> 'never'
    task = _plan_task(env, "plan-architect", role="architect")
    attempt, _ = _reserve(env, task)
    aid = attempt["attempt_id"]
    done = []

    def do_launch():
        conn2 = connect(env.data_dir)           # thread-owned conn
        try:
            done.append(scheduler.launch(
                conn2, runner, attempt, now=env.clock.now()))
        finally:
            conn2.close()

    t = threading.Thread(target=do_launch, daemon=True)
    t.start()
    try:
        assert runner.entered.wait(10), "spawn never entered"
        assert scheduler.start_in_flight(aid)
        # concurrent reconcile mid-spawn: 'never' is not evidence
        rep = scheduler.reconcile(env.conn, {"fake": runner},
                                  now=env.clock.now())
        assert aid in rep["quarantined"]
        assert aid not in rep["released"]
        att = helpers.attempt_row(env, aid)
        assert att["state"] == "quarantined"
        assert helpers.free_account_slots(env, "arch-1") == 0
        assert _worker_slot(env, aid) is not None
    finally:
        runner.release.set()
        t.join(15)
    assert not t.is_alive(), "launch thread hung"
    assert not scheduler.start_in_flight(aid)
    # the late spawn landed; reconcile's quarantine had superseded the
    # claim, so _resolve_orphan cancel-verified the child dead (fake
    # 'cancelled' is terminal) and resolved the attempt — no child was
    # released untracked
    assert runner.probe(aid) == "launched"
    assert done == [None]
    att = helpers.attempt_row(env, aid)
    assert att["state"] == "stopped"
    assert runner.inspect(runner.handle_for(aid))["status"] \
        == "cancelled"
    assert helpers.free_account_slots(env, "arch-1") == 1
    assert _free_worker_slots(env) == 2


# --- D-146: fence-before-probe interleavings -------------------------------
#
# The stale-probe protocol is a two-party interlock, tested
# deterministically for BOTH orderings:
#   A. reconcile's fence bump commits BEFORE the start's pre-spawn
#      authority check -> the start sees the bump, aborts and removes
#      its launch intent; the corroborated 'never' then releases.
#   B. the start's durable intent exists BEFORE reconcile probes ->
#      reconcile sees the intent, treats 'never' as 'unknown' and
#      quarantines with BOTH holds.
# Either the start sees the bump and aborts, or reconcile sees the
# intent and quarantines — there is no interleaving that releases
# under ambiguity.


class _GatedProbeRunner(FakeRunner):
    """D-146 double: probe() parks inside the call until released.
    reconcile commits its reconciling mark (the attempt-fence bump)
    BEFORE probe() is even entered, so probe_entered is exact evidence
    the bump is durable while the launch below still runs."""

    def __init__(self, state_path):
        super().__init__(state_path)
        self.probe_entered = threading.Event()
        self.probe_release = threading.Event()

    def probe(self, attempt_id):
        self.probe_entered.set()
        assert self.probe_release.wait(30), "test never released probe"
        return super().probe(attempt_id)


def test_ac_s3_reconcile_fence_bump_aborts_racing_launch(env):
    """D-146 ordering A (reconcile first): the fence bump commits before
    the probe is sampled, so a launch whose pre-spawn authority check
    runs inside the probe window sees the bumped fence, aborts, removes
    its launch intent and never spawns — the corroborated 'never' then
    releases the reservation cleanly."""
    _setup(env)
    runner = _GatedProbeRunner(str(env.tmp_path / "runner.json"))
    runner._save({"handles": {}})               # probe -> 'never'
    task = _plan_task(env, "plan-architect", role="architect")
    attempt, _ = _reserve(env, task)
    aid = attempt["attempt_id"]
    report_box = {}

    def do_reconcile():
        conn2 = connect(env.data_dir)           # thread-owned conn
        try:
            report_box["r"] = scheduler.reconcile(
                conn2, {"fake": runner}, now=env.clock.now())
        finally:
            conn2.close()

    t = threading.Thread(target=do_reconcile, daemon=True)
    t.start()
    try:
        assert runner.probe_entered.wait(10), "reconcile never probed"
        # the reconciling mark is already durable: the attempt's fence
        # no longer matches the task's active fence
        att = helpers.attempt_row(env, aid)
        task_row = helpers.task_row(env, "plan-architect")
        assert att["state"] == "reserved"
        assert att["fence"] != task_row["active_fence"]
        # this start's authority re-check sees the bump, aborts and
        # removes its intent — no spawn may reach the runner
        assert scheduler.launch(env.conn, runner, attempt,
                                now=env.clock.now()) is None
        assert not scheduler._launch_intent_exists(env.conn, aid)
        assert runner.handle_for(aid) is None
    finally:
        runner.probe_release.set()
        t.join(15)
    assert not t.is_alive(), "reconcile thread hung"
    rep = report_box["r"]
    assert aid in rep["released"]
    assert aid not in rep["quarantined"]
    att = helpers.attempt_row(env, aid)
    assert att["state"] == "abandoned"
    assert helpers.free_account_slots(env, "arch-1") == 1
    assert _free_worker_slots(env) == 2


def test_ac_s3_launch_intent_residue_quarantines_probe_never(env):
    """D-146 ordering B (start first): a durable scheduler-side launch
    intent surviving without a handle — residue of a coordinator killed
    mid-launch — is 'unknown' evidence even when the runner reports
    'never': reconcile quarantines and keeps BOTH holds; once the
    residue is discharged, the corroborated 'never' releases."""
    _setup(env)
    task = _plan_task(env, "plan-architect", role="architect")
    attempt, _ = _reserve(env, task)
    aid = attempt["attempt_id"]
    env.runner._save({"handles": {}})           # probe -> 'never'
    assert env.runner.probe(aid) == "never"
    scheduler._write_launch_intent(env.conn, aid)
    rep = scheduler.reconcile(env.conn, {"fake": env.runner},
                              now=env.clock.now())
    assert aid in rep["quarantined"]
    assert aid not in rep["released"]
    att = helpers.attempt_row(env, aid)
    assert att["state"] == "quarantined"
    # the reconciling mark persists: a quarantined attempt holds no
    # submission authority
    assert att["fence"] != helpers.task_row(
        env, "plan-architect")["active_fence"]
    assert helpers.free_account_slots(env, "arch-1") == 0
    assert _worker_slot(env, aid) is not None
    # residue discharged: 'never' is corroborated and releases
    scheduler._clear_launch_intent(env.conn, aid)
    rep = scheduler.reconcile(env.conn, {"fake": env.runner},
                              now=env.clock.now())
    assert aid in rep["released"]
    assert helpers.free_account_slots(env, "arch-1") == 1
    assert _free_worker_slots(env) == 2


def test_ac_s3_runner_intent_residue_quarantines_probe(env):
    """D-146 coordination with the runner intent implementation: the
    runner's own durable start-intent — residue of a coordinator killed
    inside runner.start — already makes probe() report 'unknown', so
    reconcile quarantines and keeps BOTH holds until the residue is
    discharged and 'never' is real evidence."""
    _setup(env)
    task = _plan_task(env, "plan-architect", role="architect")
    attempt, _ = _reserve(env, task)
    aid = attempt["attempt_id"]
    env.runner._save({"handles": {}})
    env.runner._intents.write(aid, "fake")
    assert env.runner.probe(aid) == "unknown"
    rep = scheduler.reconcile(env.conn, {"fake": env.runner},
                              now=env.clock.now())
    assert aid in rep["quarantined"]
    assert aid not in rep["released"]
    assert helpers.free_account_slots(env, "arch-1") == 0
    assert _worker_slot(env, aid) is not None
    env.runner._intents.clear(aid)
    rep = scheduler.reconcile(env.conn, {"fake": env.runner},
                              now=env.clock.now())
    assert aid in rep["released"]
    assert helpers.free_account_slots(env, "arch-1") == 1
    assert _free_worker_slots(env) == 2


def test_ac_s3_reattach_restores_pre_bump_fence(env):
    """D-146: reconcile's fence bump is its own reconciling mark, not
    supersession — a 'launched' reattach must restore the pre-bump
    fence so submission authority returns exactly as authorized."""
    _setup(env)
    task = _plan_task(env, "plan-architect", role="architect")
    attempt, _ = _reserve(env, task)
    aid = attempt["attempt_id"]
    env.runner.start({"attempt_id": aid})       # durable handle lands
    rep = scheduler.reconcile(env.conn, {"fake": env.runner},
                              now=env.clock.now())
    assert aid in rep["reattached"]
    att = helpers.attempt_row(env, aid)
    assert att["state"] == "running"
    assert att["external_handle"] is not None
    assert att["fence"] == helpers.task_row(
        env, "plan-architect")["active_fence"]
    assert helpers.free_account_slots(env, "arch-1") == 0
    assert _worker_slot(env, aid) is not None


def test_ac_s3_reconcile_mark_survives_simulated_crash(env):
    """D-146: the reconciling mark is durable — a coordinator killed
    between the bump and the probe leaves the attempt's fence orphaned
    from the task's active fence, so the NEXT pass can never reattach
    it as still-authorized: a 'launched' probe goes down the
    cancel-verify path, never the reattach path."""
    _setup(env)
    task = _plan_task(env, "plan-architect", role="architect")
    attempt, _ = _reserve(env, task)
    aid = attempt["attempt_id"]
    # simulate the crashed mark exactly as reconcile's first tx writes
    # it: a fresh fence on the attempt, the task's active fence left
    with tx(env.conn):
        cur = env.conn.execute(
            "INSERT INTO fences (attempt_id, created_at) VALUES (?, '')",
            (aid,))
        env.conn.execute(
            "UPDATE attempts SET fence=? WHERE attempt_id=?",
            (cur.lastrowid, aid))
    env.runner.start({"attempt_id": aid})       # a child provably ran
    rep = scheduler.reconcile(env.conn, {"fake": env.runner},
                              now=env.clock.now())
    # orphaned mark => stale => never reattach; the fake runner's
    # cancel IS verified, so the superseded child is released dead
    assert aid not in rep["reattached"]
    assert aid in rep["released"]
    att = helpers.attempt_row(env, aid)
    assert att["state"] == "stopped"
    assert helpers.free_account_slots(env, "arch-1") == 1
    assert _free_worker_slots(env) == 2


# --- D-146 AC-S3: timed-out _PlanRunner.start and the durable launch ------
# intent contract: never discharge on an outer timeout — only a verified
# start or a proven never clears it.


def _timed_out_wrapper(env, runner, cap=0.05, **kw):
    """A _PlanRunner whose bound is already nearly gone: the inner
    start is abandoned on a detached thread before it can finish."""
    return planner._PlanRunner(
        runner, "plan this", clock=env.clock,
        deadline=env.clock.now() + cap, cap_seconds=cap,
        result_file="scopepilot-plan.json",
        data_dir=env.data_dir, **kw)


def test_ac_s3_outer_timeout_keeps_launch_intent_and_both_holds(
        env, monkeypatch):
    """D-146/AC-S3 ordering, timed-out wrapper: _PlanRunner.start raises
    its bound while the inner spawn is still in flight. scheduler.launch
    must NOT clear the durable launch intent on that outer return — a
    foreign coordinator (no access to this process's start registry)
    reads durable 'unknown' evidence and keeps BOTH slots until the
    outcome lands."""
    _setup(env)
    task = _plan_task(env, "plan-architect", role="architect")
    attempt, _ = _reserve(env, task)
    aid = attempt["attempt_id"]
    env.runner._save({"handles": {}})           # bare probe -> 'never'
    entered = threading.Event()
    proceed = threading.Event()
    orig = env.runner.start

    def delayed(packet):
        entered.set()
        assert proceed.wait(15)
        return orig(packet)
    env.runner.start = delayed
    wrapped = _timed_out_wrapper(env, env.runner)
    try:
        assert scheduler.launch(env.conn, wrapped, attempt,
                                now=env.clock.now()) is None
        assert entered.wait(5)
        att = helpers.attempt_row(env, aid)
        assert att["state"] == "quarantined"
        # the outer timeout did NOT discharge the durable scheduler
        # intent — 'unknown' residue, never 'never'
        assert scheduler._launch_intent_exists(env.conn, aid)
        assert env.runner._intents.exists(aid)  # planted pre-thread
        # foreign coordinator: the in-process start registry is
        # invisible across a real restart — durable evidence only
        monkeypatch.setattr(scheduler, "_start_activity",
                            lambda _: (0, 0))
        rep = scheduler.reconcile(env.conn, {"fake": env.runner},
                                  now=env.clock.now())
        assert aid not in rep["released"]
        assert helpers.attempt_row(env, aid)["state"] == "quarantined"
        assert helpers.free_account_slots(env, "arch-1") == 0
        assert _worker_slot(env, aid) is not None
        assert _free_worker_slots(env) == 1
    finally:
        proceed.set()


def test_ac_s3_reaper_discharges_intent_on_proven_never(env):
    """D-146/AC-S3: the abandoned start's outcome is durable once its
    thread finishes — for a proven non-spawn the reaper discharges the
    scheduler launch intent, the corroborated 'never' is real evidence
    again, and reconcile releases BOTH holds."""
    _setup(env)
    task = _plan_task(env, "plan-architect", role="architect")
    attempt, _ = _reserve(env, task)
    aid = attempt["attempt_id"]
    env.runner._save({"handles": {}})
    entered = threading.Event()
    proceed = threading.Event()
    orig = env.runner.start

    def delayed_fail(packet):
        entered.set()
        assert proceed.wait(15)
        env.runner.fail_next_start()            # proven non-spawn
        return orig(packet)
    env.runner.start = delayed_fail
    wrapped = _timed_out_wrapper(env, env.runner)
    try:
        assert scheduler.launch(env.conn, wrapped, attempt,
                                now=env.clock.now()) is None
        assert entered.wait(5)
        # residue survives while the inner start can still spawn
        assert scheduler._launch_intent_exists(env.conn, aid)
        assert helpers.attempt_row(env, aid)["state"] == "quarantined"
        assert _worker_slot(env, aid) is not None
    finally:
        proceed.set()
    # the start finishes with a proven non-spawn: the reaper
    # discharges the launch intent — only a verified outcome may
    deadline = time.monotonic() + 10
    while (scheduler._launch_intent_exists(env.conn, aid)
           and time.monotonic() < deadline):
        time.sleep(0.02)
    assert not scheduler._launch_intent_exists(env.conn, aid)
    rep = scheduler.reconcile(env.conn, {"fake": env.runner},
                              now=env.clock.now())
    assert aid in rep["released"]
    att = helpers.attempt_row(env, aid)
    assert att["state"] == "stopped"
    assert helpers.free_account_slots(env, "arch-1") == 1
    assert _free_worker_slots(env) == 2


def test_ac_s3_verified_late_spawn_discharges_intent(env):
    """D-146/AC-S3: the timed-out wrapper's inner spawn LANDS — the
    reaper claims the late handle, cancel-verifies the child so it
    cannot run untracked, and discharges the scheduler launch intent
    (a verified start clears it). The superseded reservation is then
    released on verified termination, both slots freed."""
    _setup(env)
    task = _plan_task(env, "plan-architect", role="architect")
    attempt, _ = _reserve(env, task)
    aid = attempt["attempt_id"]
    env.runner._save({"handles": {}})
    entered = threading.Event()
    proceed = threading.Event()
    orig = env.runner.start

    def delayed(packet):
        entered.set()
        assert proceed.wait(15)
        return orig(packet)
    env.runner.start = delayed
    wrapped = _timed_out_wrapper(env, env.runner)
    try:
        assert scheduler.launch(env.conn, wrapped, attempt,
                                now=env.clock.now()) is None
        assert entered.wait(5)
        assert scheduler._launch_intent_exists(env.conn, aid)
    finally:
        proceed.set()
    # the late spawn lands; the reaper claims and cancel-verifies it
    # (fake 'cancelled' is terminal) and discharges the intent
    deadline = time.monotonic() + 10
    while (scheduler._launch_intent_exists(env.conn, aid)
           and time.monotonic() < deadline):
        time.sleep(0.02)
    assert not scheduler._launch_intent_exists(env.conn, aid)
    handle = env.runner.handle_for(aid)
    assert handle is not None
    assert env.runner.inspect(handle)["status"] == "cancelled"
    rep = scheduler.reconcile(env.conn, {"fake": env.runner},
                              now=env.clock.now())
    assert aid in rep["released"]
    assert helpers.free_account_slots(env, "arch-1") == 1
    assert _free_worker_slots(env) == 2


def test_ac_s3_verified_start_discharges_intent_on_return(env):
    """D-146 ordering, other side: a wrapped start that finishes inside
    its bound is a verified start — launch discharges the intent on
    return and the running attempt keeps BOTH holds."""
    _setup(env)
    task = _plan_task(env, "plan-architect", role="architect")
    attempt, _ = _reserve(env, task)
    aid = attempt["attempt_id"]
    wrapped = planner._PlanRunner(
        env.runner, "plan this", clock=env.clock,
        deadline=env.clock.now() + 30, cap_seconds=30,
        result_file="scopepilot-plan.json",
        data_dir=env.data_dir)
    handle = scheduler.launch(env.conn, wrapped, attempt,
                              now=env.clock.now())
    assert handle == f"fake-{aid}"
    assert not scheduler._launch_intent_exists(env.conn, aid)
    att = helpers.attempt_row(env, aid)
    assert att["state"] == "running"
    assert helpers.free_account_slots(env, "arch-1") == 0
    assert _worker_slot(env, aid) is not None


def test_ac_s3_unscheduled_detached_start_keeps_durable_cover(
        env, monkeypatch):
    """D-146/AC-S3, the gap the outer-thread planting closes: the bound
    fires while the detached start thread has not run AT ALL — under a
    body-level intent plant there is no durable cover and a foreign
    probe answers 'never' (release under a spawn that can still land).
    The wrapper plants the runner intent AND the in-flight
    registration in the calling thread BEFORE the thread exists, so
    durable 'unknown' cover holds for the whole window."""
    _setup(env)
    task = _plan_task(env, "plan-architect", role="architect")
    attempt, _ = _reserve(env, task)
    aid = attempt["attempt_id"]
    env.runner._save({"handles": {}})           # bare probe -> 'never'

    class _NeverScheduled:
        def __init__(self, target=None, args=(), daemon=None, **kw):
            self._target = target
            self._args = args
        def start(self):
            pass                            # scheduled, never runs
        def join(self, timeout=None):
            return                          # the bound fires at once
        def is_alive(self):
            return True

    monkeypatch.setattr(planner.threading, "Thread", _NeverScheduled)
    wrapped = _timed_out_wrapper(env, env.runner)
    try:
        assert scheduler.launch(env.conn, wrapped, attempt,
                                now=env.clock.now()) is None
        # the intent was planted BEFORE the thread existed — durable
        # 'unknown' cover with no reliance on scheduling
        assert env.runner._intents.exists(aid)
        assert env.runner.probe(aid) == "unknown"
        assert scheduler._launch_intent_exists(env.conn, aid)
        # foreign coordinator: durable evidence only
        monkeypatch.setattr(scheduler, "_start_activity",
                            lambda _: (0, 0))
        rep = scheduler.reconcile(env.conn, {"fake": env.runner},
                                  now=env.clock.now())
        assert aid not in rep["released"]
        assert helpers.free_account_slots(env, "arch-1") == 0
        assert _worker_slot(env, aid) is not None
    finally:
        # the never-run body leaks its outer-thread registration —
        # clean the process-local registry entry for this attempt
        with scheduler._start_lock:
            scheduler._starts_in_flight.pop(aid, None)
