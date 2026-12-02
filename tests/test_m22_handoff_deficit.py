"""M22 D-233 handoff capacity-deficit regressions.

A handoff successor is attached directly by the operator, so attach is a
reservation boundary just like scheduler.reserve(): it must re-check hidden
pre-cgroup local workers before spending apparently spare account capacity,
and it must refuse every account carrying an active durable capacity deficit.
"""

import hashlib
import json
import os
import signal
import subprocess
import time

import pytest

from scopepilot import handoff, scheduler
from scopepilot.db import connect, tx
from scopepilot.errors import Conflict
from scopepilot.runners import LocalRunner, _owned_pid, _proc_identity

from helpers import (attempt_row, exact, free_account_slots, make_account,
                     make_task, task_row)


def _proof(path, pid, nonce="legacy-scan-proof"):
    proof = {"pid": pid, "nonce": nonce, "complete": True, "members": {}}
    path.write_text(json.dumps(proof))
    return hashlib.sha256(nonce.encode()).hexdigest()


def _legacy_row(attempt_id, pid, identity, pgid, proof_path, nonce_hash):
    return {
        "attempt_id": attempt_id,
        "pid": pid,
        "proc_identity": list(identity),
        "pgid": pgid,
        "sid": pgid,
        "exit_proof_path": str(proof_path),
        "exit_proof_nonce_sha256": nonce_hash,
        "tree_members": {},
        "tree_exit_proof": "supervisor-empty-v1",
        "status": "cancelled",
    }


def _write_local_state(env, rows):
    runner = LocalRunner(os.path.join(env.data_dir, "local-runner.json"))
    state = runner._load()
    state["handles"].update(rows)
    runner._save(state)
    return runner


def _wait_pid_gone(pid, identity, timeout=5):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if _owned_pid(pid, identity) == "gone":
            return
        time.sleep(0.02)
    raise AssertionError(f"pid {pid} did not exit")


def _kill_verified(pid, identity):
    if pid and identity and _owned_pid(pid, identity) == "ours":
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


def _seed_stopped_legacy(env, attempt_id="legacy-att",
                         account_id="acct-handoff-deficit", *, capacity=2):
    """A terminal-in-db pre-cgroup local attempt with launched intent."""
    task_id = f"task-{attempt_id}"
    handle = f"local-{attempt_id}"
    make_account(env, account_id, capacity=capacity, grants=[
        ("p1", "worker", "local"),
        ("p1", "worker", "ao"),
    ])
    make_task(env, task_id, selector=exact(account_id), backend="local")
    env.conn.execute(
        "UPDATE tasks SET status='closed' WHERE task_id=?", (task_id,))
    now = str(env.clock.now())
    cur = env.conn.execute(
        "INSERT INTO fences (attempt_id, created_at) VALUES (?, ?)",
        (attempt_id, now))
    env.conn.execute(
        "UPDATE tasks SET active_fence=? WHERE task_id=?",
        (cur.lastrowid, task_id))
    env.conn.execute(
        "INSERT INTO attempts (attempt_id, project_id, task_id, task_revision,"
        " role, backend, account_id, state, packet_digest, fence,"
        " external_handle, runner, created_at, updated_at)"
        " VALUES (?, 'p1', ?, 1, 'worker', 'local', ?, 'stopped', 'digest',"
        " ?, ?, 'local', ?, ?)",
        (attempt_id, task_id, account_id, cur.lastrowid, handle, now, now))
    env.conn.execute(
        "INSERT INTO dispatch_intents (intent_id, attempt_id, packet_digest,"
        " status, created_at) VALUES (?, ?, 'digest', 'launched', ?)",
        (f"di-{attempt_id}", attempt_id, now))
    return attempt_id, task_id, handle


def _seed_running_successor(env, attempt_id, account_id, *, slot_ordinal=0,
                            worker_ordinal=0):
    """A running successor holding account/worker capacity."""
    task_id = f"task-{attempt_id}"
    make_task(env, task_id, selector=exact(account_id), backend="local")
    env.conn.execute(
        "UPDATE tasks SET status='in_progress' WHERE task_id=?", (task_id,))
    now = str(env.clock.now())
    env.conn.execute(
        "INSERT INTO attempts (attempt_id, project_id, task_id, task_revision,"
        " role, backend, account_id, state, fence, external_handle, runner,"
        " created_at, updated_at)"
        " VALUES (?, 'p1', ?, 1, 'worker', 'local', ?, 'running', 999,"
        " ?, 'local', ?, ?)",
        (attempt_id, task_id, account_id, f"local-{attempt_id}", now, now))
    env.conn.execute(
        "UPDATE account_slots SET attempt_id=?"
        " WHERE account_id=? AND ordinal=?",
        (attempt_id, account_id, slot_ordinal))
    env.conn.execute(
        "UPDATE worker_slots SET attempt_id=? WHERE ordinal=?",
        (attempt_id, worker_ordinal))
    return attempt_id, task_id, f"local-{attempt_id}"


def _seed_queued_handoff(env, account_id, attempt_id="handoff-successor",
                         *, backend="ao"):
    """A queued handoff successor whose fence is current and ready to attach."""
    task_id = f"task-{attempt_id}"
    make_task(env, task_id, selector=exact(account_id), backend=backend)
    now = str(env.clock.now())
    cur = env.conn.execute(
        "INSERT INTO fences (attempt_id, created_at) VALUES (?, ?)",
        (attempt_id, now))
    env.conn.execute(
        "UPDATE tasks SET active_fence=? WHERE task_id=?",
        (cur.lastrowid, task_id))
    env.conn.execute(
        "INSERT INTO attempts (attempt_id, project_id, task_id, task_revision,"
        " role, backend, state, fence, created_at, updated_at)"
        " VALUES (?, 'p1', ?, 1, 'worker', ?, 'queued', ?, ?, ?)",
        (attempt_id, task_id, backend, cur.lastrowid, now, now))
    return attempt_id, task_id


def _worker_slot_holder(env, ordinal):
    row = env.conn.execute(
        "SELECT attempt_id FROM worker_slots WHERE ordinal=?",
        (ordinal,)).fetchone()
    return row[0] if row else None


def _account_slot_holders(env, account_id):
    return [row[0] for row in env.conn.execute(
        "SELECT attempt_id FROM account_slots WHERE account_id=?"
        " ORDER BY ordinal", (account_id,)).fetchall()]


def _attach(env, attempt_id, account_id):
    return handoff.attach(
        env.conn, attempt_id=attempt_id, external_session="ao-session-1",
        account_id=account_id, now=env.clock.now())


@pytest.mark.unit
def test_ac_hd1_unit_active_deficit_blocks_attach_despite_spare_slot(env):
    """AC-HD1/D-233: an active durable account capacity deficit refuses a
    handoff attach even when a multi-slot account still has a NULL spare
    slot; the running successor and the queued handoff stay undisturbed."""
    scheduler.ensure_worker_slots(env.conn, 4)
    account_id = "acct-hd1"
    legacy, _, _ = _seed_stopped_legacy(
        env, "legacy-hd1", account_id, capacity=2)
    successor, _, _ = _seed_running_successor(
        env, "successor-hd1", account_id)
    queued, queued_task = _seed_queued_handoff(env, account_id, "handoff-hd1")

    env.conn.execute(
        "UPDATE attempts SET state='quarantined' WHERE attempt_id=?",
        (legacy,))
    with tx(env.conn):
        scheduler._record_capacity_deficit(
            env.conn, attempt_row(env, legacy),
            reason="legacy-live-identity-slot-occupied", now=env.clock.now())
    assert free_account_slots(env, account_id) == 1

    with pytest.raises(Conflict, match="capacity-deficit"):
        _attach(env, queued, account_id)

    assert attempt_row(env, queued)["state"] == "queued"
    assert attempt_row(env, queued)["account_id"] is None
    assert task_row(env, queued_task)["status"] == "eligible"
    assert attempt_row(env, successor)["state"] == "running"
    assert _account_slot_holders(env, account_id) == [successor, None]
    assert _worker_slot_holder(env, 0) == successor
    assert _worker_slot_holder(env, 1) is None
    assert free_account_slots(env, account_id) == 1
    assert scheduler.account_capacity_deficits(env.conn, account_id)
    assert env.conn.execute(
        "SELECT COUNT(*) FROM events WHERE kind='attempt.attached'"
        " AND attempt_id=?", (queued,)).fetchone()[0] == 0


@pytest.mark.unit
def test_ac_hd2_unit_attach_recovers_before_deficit_check(env, monkeypatch):
    """AC-HD2/D-233: attach orders its capacity gates as recovery scan,
    then durable deficit check, so a first post-restart attach cannot test
    stale deficit state."""
    account_id = "acct-hd4"
    make_account(env, account_id, grants=[("p1", "worker", "ao")])
    queued, _ = _seed_queued_handoff(env, account_id, "handoff-hd4")
    calls = []
    real_recovery = handoff._recover_legacy_local_attempts
    real_has_deficit = handoff._has_account_capacity_deficit

    def recovery(conn, **kwargs):
        calls.append("recover")
        return real_recovery(conn, **kwargs)

    def has_deficit(conn, account):
        calls.append("deficit")
        return real_has_deficit(conn, account)

    monkeypatch.setattr(
        handoff, "_recover_legacy_local_attempts", recovery)
    monkeypatch.setattr(
        handoff, "_has_account_capacity_deficit", has_deficit)

    _attach(env, queued, account_id)

    assert calls == ["recover", "deficit"]
    assert attempt_row(env, queued)["state"] == "running"


@pytest.mark.integration
def test_ac_hd3_integration_first_attach_recovers_hidden_legacy_before_capacity(
        env, tmp_path):
    """AC-HD3/D-233 first-recovery regression: with no prior reserve or
    reconcile, attach itself re-checks a stopped launched legacy row. The
    live hidden worker consumes the apparently spare capacity inside the
    attach transaction, so the new handoff reservation cannot pass and the
    running successor is not touched."""
    scheduler.ensure_worker_slots(env.conn, 4)
    account_id = "acct-hd2"
    legacy, _, legacy_handle = _seed_stopped_legacy(
        env, "legacy-hd2", account_id, capacity=2)
    successor, _, successor_handle = _seed_running_successor(
        env, "successor-hd2", account_id)
    queued, _ = _seed_queued_handoff(env, account_id, "handoff-hd2")
    legacy_proc = subprocess.Popen(["sleep", "30"], start_new_session=True)
    successor_proc = subprocess.Popen(["sleep", "30"], start_new_session=True)
    legacy_identity = _proc_identity(legacy_proc.pid)
    successor_identity = _proc_identity(successor_proc.pid)
    try:
        proof_path = tmp_path / "proof-legacy-hd2.json"
        nonce_hash = _proof(proof_path, legacy_proc.pid)
        rows = {
            legacy_handle: _legacy_row(
                legacy, legacy_proc.pid, legacy_identity,
                os.getpgid(legacy_proc.pid), proof_path, nonce_hash),
            successor_handle: {
                "attempt_id": successor,
                "pid": successor_proc.pid,
                "proc_identity": list(successor_identity),
                "pgid": os.getpgid(successor_proc.pid),
                "status": "running",
            },
        }
        runner = _write_local_state(env, rows)
        assert free_account_slots(env, account_id) == 1

        env.conn.close()
        env.conn = connect(env.data_dir)
        with pytest.raises(Conflict) as excinfo:
            _attach(env, queued, account_id)
        assert str(excinfo.value) in {"capacity-full", "capacity-deficit"}

        assert attempt_row(env, queued)["state"] == "queued"
        assert attempt_row(env, queued)["account_id"] is None
        assert free_account_slots(env, account_id) == 1
        assert attempt_row(env, successor)["state"] == "running"
        assert successor_proc.poll() is None
        assert env.conn.execute(
            "SELECT COUNT(*) FROM events WHERE kind='attempt.attached'"
            " AND attempt_id=?", (queued,)).fetchone()[0] == 0

        report = scheduler.reconcile(
            env.conn, {"local": runner}, now=env.clock.now(), project_id="p1")
        assert legacy in report["legacy_quarantined"]
        assert attempt_row(env, legacy)["state"] == "quarantined"
        assert _account_slot_holders(env, account_id) == [successor, legacy]
        assert attempt_row(env, successor)["state"] == "running"
        assert successor_proc.poll() is None
    finally:
        _kill_verified(legacy_proc.pid, legacy_identity)
        _kill_verified(successor_proc.pid, successor_identity)
        legacy_proc.wait(timeout=5)
        successor_proc.wait(timeout=5)


@pytest.mark.integration
def test_ac_hd4_integration_attach_allowed_after_safe_resolution_clears_deficit(
        env, tmp_path):
    """AC-HD4/D-233: real recovery materializes the deficit while every
    slot is successor-held. While the legacy process is live, explicit
    resolution and handoff attach both fail closed. After one successor
    finishes, verified legacy process death, resolution and deficit
    clearance, the same handoff successor may attach; the surviving
    successor remains undisturbed throughout."""
    scheduler.ensure_worker_slots(env.conn, 4)
    account_id = "acct-hd3"
    legacy, _, legacy_handle = _seed_stopped_legacy(
        env, "legacy-hd3", account_id, capacity=2)
    successor, _, successor_handle = _seed_running_successor(
        env, "successor-hd3", account_id, slot_ordinal=0, worker_ordinal=0)
    finished, _, finished_handle = _seed_running_successor(
        env, "finished-hd3", account_id, slot_ordinal=1, worker_ordinal=1)
    queued, _ = _seed_queued_handoff(env, account_id, "handoff-hd3")
    legacy_proc = subprocess.Popen(["sleep", "30"], start_new_session=True)
    successor_proc = subprocess.Popen(["sleep", "30"], start_new_session=True)
    finished_proc = subprocess.Popen(["sleep", "30"], start_new_session=True)
    legacy_identity = _proc_identity(legacy_proc.pid)
    successor_identity = _proc_identity(successor_proc.pid)
    finished_identity = _proc_identity(finished_proc.pid)
    try:
        proof_path = tmp_path / "proof-legacy-hd3.json"
        nonce_hash = _proof(proof_path, legacy_proc.pid)

        def successor_row(attempt_id, proc, identity):
            return {
                "attempt_id": attempt_id,
                "pid": proc.pid,
                "proc_identity": list(identity),
                "pgid": os.getpgid(proc.pid),
                "status": "running",
            }

        runner = _write_local_state(env, {
            legacy_handle: _legacy_row(
                legacy, legacy_proc.pid, legacy_identity,
                os.getpgid(legacy_proc.pid), proof_path, nonce_hash),
            successor_handle: successor_row(
                successor, successor_proc, successor_identity),
            finished_handle: successor_row(
                finished, finished_proc, finished_identity),
        })
        assert free_account_slots(env, account_id) == 0

        report = scheduler.reconcile(
            env.conn, {"local": runner}, now=env.clock.now(), project_id="p1")
        assert legacy in report["legacy_quarantined"]
        assert attempt_row(env, legacy)["state"] == "quarantined"
        assert len(scheduler.account_capacity_deficits(
            env.conn, account_id)) == 1
        assert _account_slot_holders(env, account_id) == [successor, finished]

        with pytest.raises(Conflict, match="capacity-deficit"):
            _attach(env, queued, account_id)
        with pytest.raises(Conflict, match="still live"):
            scheduler.resolve_legacy_quarantine(
                env.conn, legacy, runners={"local": runner},
                now=env.clock.now())
        assert scheduler.account_capacity_deficits(env.conn, account_id)
        assert attempt_row(env, queued)["state"] == "queued"
        assert attempt_row(env, successor)["state"] == "running"
        assert successor_proc.poll() is None

        _kill_verified(finished_proc.pid, finished_identity)
        finished_proc.wait(timeout=5)
        with tx(env.conn):
            env.conn.execute(
                "UPDATE attempts SET state='stopped' WHERE attempt_id=?",
                (finished,))
            scheduler.release_slots(env.conn, finished)
        assert _account_slot_holders(env, account_id) == [successor, legacy]
        assert len(scheduler.account_capacity_deficits(
            env.conn, account_id)) == 1

        _kill_verified(legacy_proc.pid, legacy_identity)
        legacy_proc.wait(timeout=5)
        _wait_pid_gone(legacy_proc.pid, legacy_identity)
        resolved = scheduler.resolve_legacy_quarantine(
            env.conn, legacy, runners={"local": runner}, now=env.clock.now())
        assert resolved["deficit_cleared"] is True
        assert scheduler.account_capacity_deficits(env.conn, account_id) == []

        _attach(env, queued, account_id)

        assert attempt_row(env, queued)["state"] == "running"
        assert attempt_row(env, queued)["account_id"] == account_id
        assert attempt_row(env, queued)["external_handle"] == "ao-session-1"
        assert _account_slot_holders(env, account_id) == [successor, queued]
        assert _worker_slot_holder(env, 0) == successor
        assert _worker_slot_holder(env, 1) == queued
        assert attempt_row(env, successor)["state"] == "running"
        assert successor_proc.poll() is None
    finally:
        _kill_verified(legacy_proc.pid, legacy_identity)
        _kill_verified(successor_proc.pid, successor_identity)
        _kill_verified(finished_proc.pid, finished_identity)
        legacy_proc.wait(timeout=5)
        successor_proc.wait(timeout=5)
        finished_proc.wait(timeout=5)
