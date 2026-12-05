"""M3-DEMO: autopilot end-to-end demo + kill -9 crash recovery (AC-4).

AC-4.1: an approved task contract reaches refs/heads/staging driven by
autopilot.tick calls alone — dispatch, collect, submit, mandatory check
execution, critic task queue+dispatch, verdict, integration — with
change-only alerts across the ticks and an idempotent idle tick.

AC-4.2: a real `python3 -m scopepilot.autopilot` subprocess daemon is
SIGKILLed mid-run (SIGSTOP first so the crash state is deterministic:
worker output uncollected, a publish intent pending with its refs
already landed). The stale autopilot.pid survives the kill while the OS
releases the flock; a restarted daemon reacquires it, reconciles and
reaches the same staged end state with no duplicate attempt, submission
or promotion.

AC-4.3: the mid-launch crash window directly — an attempt committed as
'reserved' whose backend handle already exists (probe 'launched') is
reattached on restart instead of relaunched, and a pending promotion
whose marker+target refs landed before the kill reconciles to 'applied'.
"""

import gc
import io
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from scopepilot import alerts, contracts, gitops, scheduler, verifier
from scopepilot.autopilot import tick
from scopepilot.db import tx
from scopepilot.policy import load_policy
from scopepilot.runners import FakeRunner
from helpers import (attempt_row, make_account, make_project, make_repo,
                     pool, push_candidate, task_row)

pytestmark = pytest.mark.integration


@pytest.fixture(autouse=True, scope="module")
def _gc_cleanup():
    yield
    gc.collect()


ROOT = Path(__file__).resolve().parents[1]
GRANT = ("p1", "worker", "fake")
CGRANT = ("p1", "critic", "fake")
ZERO = "0" * 40
CANDIDATE_FILES = {"src/x.py": "VALUE = 7\n"}
CHECK_ARGV = ["python3", "-c", "import src.x; assert src.x.VALUE == 7"]
DAEMON = [sys.executable, "-m", "scopepilot.autopilot"]


def do_tick(env, policy=None):
    return tick(env.conn, "p1", {"fake": env.runner}, now=env.clock.now(),
                policy=policy or load_policy())


def report_for(att, **over):
    doc = {
        "schema_version": 1,
        "project_id": "p1",
        "task_id": att["task_id"],
        "task_revision": f"{att['task_id']}-r{att['task_revision']}",
        "attempt_id": att["attempt_id"],
        "candidate_sha": "c" * 40,
        "changed_files": [{"path": "src/x.py", "change": "modified"}],
        "ac_map": [{"criterion_id": "AC-1", "code": ["src/x.py"],
                    "tests": ["tests/test_x.py"]}],
        "checks": [{"spec": "x-works@1", "exit_status": 0,
                    "status": "pass"}],
        "risks": [],
    }
    doc.update(over)
    return doc


def verdict_for(task_id, rev, sha, **over):
    doc = {
        "schema_version": 1,
        "review_job_id": f"R-{task_id}",
        "gate": "task",
        "project_id": "p1",
        "subject_revision": f"{task_id}-r{rev}",
        "criteria_revision": f"{task_id}-r{rev}",
        "candidate_sha": sha,
        "verdict": "PASS",
        "criterion_evidence": {"AC-1": ["cr-x"]},
        "findings": [],
        "assumptions": [],
    }
    doc.update(over)
    return doc


def _finish(runner, handle, output):
    """The seam where a real backend hands text to the coordinator:
    outcome 'completed' with output on the persisted handle."""
    state = runner._load()
    state["handles"][handle].update(status="finished", output=output)
    runner._save(state)


def _approved_task(env, task_id, *, base_sha, checks=("x-works@1",)):
    """A proposed task contract, approved via the plan gate."""
    make_project(env, "p1")
    contracts.add_task(
        env.conn, task_id=task_id, task_revision=1, project_id="p1",
        goal_revision="G1", milestone_revision="M1", outcome_id="O1",
        role="worker", backend="fake", account_selector=pool("workers"),
        base_sha=base_sha, allowed_paths=list(CANDIDATE_FILES),
        mandatory_checks=list(checks), criterion_ids=["AC-1"],
        now=env.clock.now())
    contracts.approve_plan(env.conn, "p1", milestone_revision="M1",
                           now=env.clock.now())
    assert task_row(env, task_id)["status"] == "eligible"


def _seed_pending_promotion(env, canon, new_sha, intent_id="pub-kill9"):
    """The publish() crash window: intent persisted 'pending', then the
    marker+target refs landed in canonical before SIGKILL hit."""
    marker = f"refs/scopepilot/promotions/{intent_id}"
    env.conn.execute(
        "INSERT INTO promotions (intent_id, project_id,"
        " milestone_revision, target_ref, expected_old, new_sha,"
        " marker_ref, status, created_at) VALUES (?,?,?,?,?,?,?,"
        " 'pending', ?)",
        (intent_id, "p1", "M1", "refs/heads/accepted", ZERO, new_sha,
         marker, str(env.clock.now())))
    gitops.git("update-ref", "refs/heads/accepted", new_sha, cwd=canon)
    gitops.git("update-ref", marker, new_sha, cwd=canon)


def _cli_env():
    e = dict(os.environ)
    e["PYTHONPATH"] = str(ROOT) + os.pathsep + e.get("PYTHONPATH", "")
    return e


def _wait_for(desc, pred, proc=None, timeout=30.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc is not None and proc.poll() is not None:
            _, err = proc.communicate()
            raise AssertionError(
                f"daemon exited rc={proc.returncode} waiting for {desc}:"
                f" {err}")
        v = pred()
        if v:
            return v
        time.sleep(0.05)
    raise AssertionError(f"timed out waiting for {desc}")


def _count(env, sql):
    return env.conn.execute(sql).fetchone()[0]


# ---------------------------------------------------------------- AC-4.1

def test_ac4_task_contract_reaches_staging_via_tick_alone(env):
    canon, base, seed = make_repo(env.tmp_path)
    make_account(env, "acc-a", pools=("workers",), grants=(GRANT,))
    make_account(env, "c1", pools=("critics",), grants=(CGRANT,))
    verifier.define_check(env.conn, project_id="p1", check_id="x-works",
                          argv=CHECK_ARGV, now=env.clock.now())
    alerts._LAST_DIGESTS.clear()
    _approved_task(env, "t1", base_sha=base)
    policy = load_policy()

    alert_state, stream = {}, io.StringIO()

    def emit():
        return alerts.emit_if_changed(env.conn, "p1",
                                      now=env.clock.now(), stream=stream,
                                      state=alert_state)

    line = emit()
    assert line is not None and "t1:eligible" in line

    # tick 1: dispatch the worker attempt
    r1 = do_tick(env, policy)
    (att_id,) = r1.dispatched["launched"]
    att = attempt_row(env, att_id)
    assert att["state"] == "running" and att["account_id"] == "acc-a"
    line = emit()
    assert line is not None and "t1:in_progress" in line

    # worker pushes the candidate and finishes with a bound report
    sha = push_candidate(seed, att_id, CANDIDATE_FILES, base=base)
    _finish(env.runner, att["external_handle"],
            json.dumps(report_for(att, candidate_sha=sha)))

    # tick 2: collect -> submit -> verify (mandatory check in a throwaway
    # worktree) -> queue + dispatch the critic task
    r2 = do_tick(env, policy)
    assert r2.collected == [{"attempt_id": att_id, "task_id": "t1",
                           "role": "worker", "candidate_sha": sha}]
    assert r2.submitted == [f"sub-{att_id}"]
    assert r2.verified == [{"attempt_id": att_id, "task_id": "t1",
                            "problems": [],
                            "check_results": r2.verified[0]["check_results"]}]
    (result_id,) = r2.verified[0]["check_results"]
    chk = env.conn.execute(
        "SELECT * FROM check_results WHERE result_id=?",
        (result_id,)).fetchone()
    assert chk["check_id"] == "x-works" and chk["exit_status"] == 0
    assert chk["sha"] == sha
    critic_id = f"critic-t1-r1-{att_id}"
    assert r2.critics_queued == [critic_id]
    assert task_row(env, "t1")["status"] == "verified"
    (catt_id,) = r2.dispatched["launched"]
    catt = attempt_row(env, catt_id)
    assert catt["role"] == "critic" and catt["account_id"] == "c1"
    line = emit()
    assert line is not None and "t1:verified" in line

    # tick 3: critic verdict -> approved -> staged integration
    _finish(env.runner, catt["external_handle"],
            json.dumps(verdict_for(
                "t1", 1, sha,
                criterion_evidence={"AC-1": [result_id]})))
    r3 = do_tick(env, policy)
    assert len(r3.verdicts_recorded) == 1
    assert r3.integrated == [{"task_id": "t1", "task_revision": 1,
                              "staging_sha": sha}]
    assert task_row(env, "t1")["status"] == "staged"
    assert gitops.git("rev-parse", "refs/heads/staging", cwd=canon) == sha
    line = emit()
    assert line is not None and "t1:staged" in line

    # tick 4: completely idle — no rows change and no alert is emitted
    counts = {t: _count(env, f"SELECT COUNT(*) FROM {t}")
              for t in ("attempts", "submissions", "verdicts",
                        "promotions", "tasks", "events")}
    r4 = do_tick(env, policy)
    assert r4.idle and not r4.did_work
    assert emit() is None and stream.getvalue().count("\n") == 4
    assert {t: _count(env, f"SELECT COUNT(*) FROM {t}")
            for t in counts} == counts


# ---------------------------------------------------------------- AC-4.2

def test_ac4_subprocess_daemon_kill9_mid_run_and_restart_no_duplicates(env):
    canon, base, seed = make_repo(env.tmp_path)
    runner = FakeRunner(os.path.join(env.data_dir, "fake-runner.json"))
    make_account(env, "acc-a", pools=("workers",), grants=(GRANT,))
    make_account(env, "c1", pools=("critics",), grants=(CGRANT,))
    verifier.define_check(env.conn, project_id="p1", check_id="x-works",
                          argv=CHECK_ARGV, now=env.clock.now())
    _approved_task(env, "t1", base_sha=base)
    pid_file = os.path.join(env.data_dir, "autopilot.pid")
    argv = DAEMON + ["--data-dir", env.data_dir, "--project", "p1",
                     "--interval", "0.1"]

    proc = subprocess.Popen(argv, env=_cli_env(), stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE)
    try:
        att = _wait_for(
            "daemon to lock pid and dispatch the worker attempt",
            lambda: env.conn.execute(
                "SELECT * FROM attempts WHERE task_id='t1'"
                " AND state='running' AND external_handle IS NOT NULL"
            ).fetchone(), proc=proc)
        assert os.path.exists(pid_file)
        handle = att["external_handle"]
        assert runner.inspect(handle)["status"] == "running"

        # freeze the daemon so the kill -9 lands on a deterministic
        # mid-run state: finished worker output not yet collected and a
        # publish intent pending whose refs already landed in canonical
        proc.send_signal(signal.SIGSTOP)
        sha = push_candidate(seed, att["attempt_id"], CANDIDATE_FILES,
                             base=base)
        _finish(runner, handle,
                json.dumps(report_for(att, candidate_sha=sha)))
        # D-99: a SIGSTOPped daemon can hold the SQLite write lock past
        # the busy timeout — it must die (releasing the lock on exit)
        # before the pending-promotion seed writes to the db. The seed
        # still lands before the restart, preserving the crash window.
        proc.send_signal(signal.SIGKILL)
        assert proc.wait(timeout=15) == -signal.SIGKILL
        proc.communicate()
        # SIGKILL skipped the finally: the stale pid file is left behind,
        # but the kernel released the flock on fd close
        assert os.path.exists(pid_file)
        _seed_pending_promotion(env, canon, base)
    finally:
        if proc.poll() is None:
            proc.send_signal(signal.SIGKILL)
            proc.wait(timeout=15)

    proc2 = subprocess.Popen(argv, env=_cli_env(), stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE)
    try:
        # the restarted daemon reacquires the lock despite the stale file
        _wait_for("restarted daemon to reacquire the stale pid lock",
                  lambda: os.path.exists(pid_file)
                  and Path(pid_file).read_text().strip()
                  == str(proc2.pid), proc=proc2)
        catt = _wait_for(
            "critic attempt dispatched by the restarted daemon",
            lambda: env.conn.execute(
                "SELECT * FROM attempts WHERE role='critic'"
                " AND state='running' AND external_handle IS NOT NULL"
            ).fetchone(), proc=proc2)
        result_id = env.conn.execute(
            "SELECT result_id FROM check_results WHERE sha=?"
            " ORDER BY ran_at DESC LIMIT 1", (sha,)).fetchone()[0]
        _finish(runner, catt["external_handle"],
                json.dumps(verdict_for(
                    "t1", 1, sha,
                    criterion_evidence={"AC-1": [result_id]})))
        _wait_for("task staged after restart",
                  lambda: task_row(env, "t1")["status"] == "staged",
                  proc=proc2)
    finally:
        if proc2.poll() is None:
            proc2.send_signal(signal.SIGTERM)
        _, err = proc2.communicate(timeout=30)
    assert proc2.returncode == 0, err
    assert not os.path.exists(pid_file)   # clean SIGTERM removes the lock

    # same end state as the uninterrupted run
    assert gitops.git("rev-parse", "refs/heads/staging", cwd=canon) == sha
    assert task_row(env, "t1")["status"] == "staged"
    # no duplicates anywhere
    assert _count(env, "SELECT COUNT(*) FROM attempts WHERE task_id='t1'"
                  " AND role='worker'") == 1
    assert _count(env, "SELECT COUNT(*) FROM attempts WHERE task_id LIKE"
                  " 'critic-t1-%'") == 1
    assert _count(env, "SELECT COUNT(*) FROM submissions") == 1
    promos = env.conn.execute("SELECT * FROM promotions").fetchall()
    assert len(promos) == 1 and promos[0]["status"] == "applied"
    # the daemon emitted change-only alerts across the run
    assert _count(env, "SELECT COUNT(*) FROM events WHERE"
                  " kind='alert.state_changed'") >= 1


# ---------------------------------------------------------------- AC-4.3

def test_ac4_kill9_with_orphaned_reserved_attempt_and_pending_promotion(
        env):
    """Simulated kill -9 mid-launch/mid-publish: the reserved attempt row
    committed but the launch bookkeeping never did, while the backend
    handle exists (probe 'launched'); a publish intent is pending with
    its refs already in canonical. A fresh daemon process reconciles
    both without duplicating anything."""
    canon, base, seed = make_repo(env.tmp_path)
    runner = FakeRunner(os.path.join(env.data_dir, "fake-runner.json"))
    make_account(env, "acc-a", pools=("workers",), grants=(GRANT,))
    make_account(env, "c1", pools=("critics",), grants=(CGRANT,))
    _approved_task(env, "t1", base_sha=base)

    # crash window: reserve committed, runner.start succeeded, the
    # running/dispatch-intent update did not. The daemon subprocess ticks
    # at real time, so seed the reservation at real time — a FakeClock
    # deadline is already past the D-46 overdue check's 2x cap.
    task = task_row(env, "t1")
    with tx(env.conn):
        att, _ = scheduler.reserve(env.conn, task, now=time.time())
    att_id = att["attempt_id"]
    runner.start({"attempt_id": att_id,
                  "packet_digest": att["packet_digest"]})
    assert attempt_row(env, att_id)["state"] == "reserved"
    assert runner.probe(att_id) == "launched"
    _seed_pending_promotion(env, canon, base)

    # the stale pid file a SIGKILLed daemon would leave behind
    pid_file = os.path.join(env.data_dir, "autopilot.pid")
    Path(pid_file).write_text("1\n")

    proc = subprocess.run(
        DAEMON + ["--data-dir", env.data_dir, "--project", "p1",
                  "--once"],
        env=_cli_env(), capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    assert not os.path.exists(pid_file)

    # the orphaned reserved attempt was reattached, not relaunched
    att = attempt_row(env, att_id)
    assert att["state"] == "running"
    assert att["external_handle"] == runner.handle_for(att_id)
    di = env.conn.execute(
        "SELECT status FROM dispatch_intents WHERE attempt_id=?",
        (att_id,)).fetchone()
    assert di["status"] == "launched"
    ev = env.conn.execute(
        "SELECT payload FROM events WHERE kind='attempt.reconciled'"
        " AND attempt_id=?", (att_id,)).fetchone()
    assert json.loads(ev["payload"])["probe"] == "launched"
    # no duplicate attempt: the reserved task was not re-dispatched
    assert _count(env, "SELECT COUNT(*) FROM attempts"
                  " WHERE task_id='t1'") == 1
    # pending promotion resolved by observing canonical — no duplicate
    promos = env.conn.execute("SELECT * FROM promotions").fetchall()
    assert len(promos) == 1 and promos[0]["status"] == "applied"
