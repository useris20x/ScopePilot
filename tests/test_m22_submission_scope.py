"""M22-SUBMISSION-SCOPE (D-228): fail-closed local submission lifetime.

Covers:
- AC-SUB1: submit_candidate releases slots for a local attempt ONLY on proven
  scope termination; live/ambiguous scopes, missing/unsettled evidence, and
  idempotent retries keep slots held.
- AC-SUB2: stop_attempt on the SAME submitted/verified/approved (or post-verify
  completed/failed) local attempt kills the scope and proves cgroup/unit death
  BEFORE releasing slots while preserving submitted receipt, SHA, gate verdict,
  fence, and task status (plus idempotency and real bwrap + systemd scope).
- AC-SUB3: scope ambiguity, cancel failure, and direct release_slots fail
  closed and hold both slots across coordinator restarts / reconcile while
  preserving D-58 AO guards.
- AC-SUB4: transactional races across concurrent submit/stop/reconcile
  connections, orphaned mid-reconcile fence marks, and wiped runner state.
- AC-SUB5: D-228 legacy ECHILD / no-scope fail-closed enforcement (no release
  bypass on pre-submit or post-submit stop/reconcile/start-error/orphan),
  AC-L1 explicit legacy-unproven handling, live/ambiguous quarantine, and
  preserved modern scoped submission stop + D-58 AO guards.
"""

import hashlib
import inspect
import json
import os
import shlex
import shutil
import signal
import sqlite3
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from scopepilot import accounts, gates, gitops, promotion, scheduler, verifier
from scopepilot.cli import main as cli_main
from scopepilot.db import connect, tx
from scopepilot.errors import Conflict, FenceError
import scopepilot.runners as runners
from scopepilot.runners import (
    FakeRunner,
    LocalRunner,
    _ProcTable,
    _owned_pid,
    _proc_identity,
)

from helpers import (
    attempt_row,
    exact,
    free_account_slots,
    make_account,
    make_repo,
    make_task,
    push_candidate,
    task_row,
)
from test_m25_shadow import cutover_project_live, write_empty_teamrun_ledger

_BWRAP = shutil.which("bwrap")
_SYSTEMD_RUN = shutil.which("systemd-run")
_SYSTEMCTL = shutil.which("systemctl")
_WORKER_PYTHON = (
    "/usr/bin/python3"
    if os.path.exists("/usr/bin/python3")
    else sys.executable
)
CANARY_CHECK = [
    "python3",
    "-c",
    "import canary; assert canary.add(2,3)==5 and canary.add(-1,1)==0",
]


def _assert_host_supports_scopes_and_bwrap():
    assert _BWRAP, "host must provide bwrap"
    assert _SYSTEMD_RUN, "host must provide systemd-run"
    assert _SYSTEMCTL, "host must provide systemctl"
    assert os.path.exists("/sys/fs/cgroup/cgroup.controllers"), (
        "host must run cgroup v2"
    )
    probe = subprocess.run(
        [
            _SYSTEMD_RUN,
            "--user",
            "--scope",
            "--quiet",
            "--unit",
            f"sp-att-subprobe-{os.getpid()}",
            "--",
            "/bin/true",
        ],
        capture_output=True,
        text=True,
        timeout=10,
    )
    if probe.returncode != 0:
        pytest.skip("systemd-run --user --scope unavailable")


def _wait_for(path, timeout=15.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if os.path.exists(path):
            return
        time.sleep(0.02)
    raise AssertionError(f"timed out waiting for {path}")


def _wait_int_file(path, timeout=15.0):
    _wait_for(path, timeout=timeout)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            text = open(path).read().strip()
            if text:
                return int(text)
        except (OSError, ValueError):
            pass
        time.sleep(0.02)
    raise AssertionError(f"timed out reading int from {path}")


def _wait_for_candidate(canon, inbox, ref, timeout=20.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        res = subprocess.run(
            [
                "git",
                "-C",
                str(canon),
                "-c",
                "core.hooksPath=/dev/null",
                "fetch",
                "--no-tags",
                str(inbox),
                f"+{ref}:{ref}",
            ],
            capture_output=True,
            text=True,
        )
        if res.returncode == 0:
            rev = subprocess.run(
                [
                    "git",
                    "-C",
                    str(canon),
                    "-c",
                    "core.hooksPath=/dev/null",
                    "rev-parse",
                    "--verify",
                    ref,
                ],
                capture_output=True,
                text=True,
            )
            if rev.returncode == 0:
                return rev.stdout.strip()
        time.sleep(0.03)
    raise AssertionError(f"candidate ref {ref} did not arrive in {timeout}s")


def _read_cgroup_pids(cg_fs):
    if not cg_fs or not os.path.isdir(cg_fs):
        return []
    try:
        with open(os.path.join(cg_fs, "cgroup.procs")) as f:
            return sorted(
                int(line) for line in f.read().splitlines() if line.strip()
            )
    except OSError:
        return []


def _systemd_show_unit(unit):
    if not unit:
        return {}
    res = subprocess.run(
        [
            "systemctl",
            "--user",
            "show",
            unit,
            "--property=LoadState,ActiveState,SubState,ControlGroup,InvocationID",
        ],
        capture_output=True,
        text=True,
        timeout=5,
    )
    out = {}
    for line in res.stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k] = v
    return out


def _read_slots_ro(db_path, attempt_id):
    uri = f"file:{os.path.abspath(db_path)}?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        att = conn.execute(
            "SELECT state FROM attempts WHERE attempt_id=?", (attempt_id,)
        ).fetchone()
        acct_held = conn.execute(
            "SELECT COUNT(*) FROM account_slots WHERE attempt_id=?",
            (attempt_id,),
        ).fetchone()[0]
        worker_held = conn.execute(
            "SELECT COUNT(*) FROM worker_slots WHERE attempt_id=?",
            (attempt_id,),
        ).fetchone()[0]
        worker_free = conn.execute(
            "SELECT COUNT(*) FROM worker_slots WHERE attempt_id IS NULL"
        ).fetchone()[0]
        return {
            "state": att["state"] if att else None,
            "acct_held": acct_held,
            "worker_held": worker_held,
            "slots_released": (acct_held == 0 and worker_held == 0),
            "worker_slots_free": worker_free,
        }
    finally:
        conn.close()


def _cleanup_scope(unit, cg_fs=None, pids=()):
    if cg_fs and os.path.isdir(cg_fs):
        try:
            with open(os.path.join(cg_fs, "cgroup.kill"), "w") as f:
                f.write("1\n")
        except OSError:
            pass
    if unit:
        try:
            subprocess.run(
                ["systemctl", "--user", "kill", "--signal=SIGKILL", unit],
                capture_output=True,
                timeout=5,
            )
        except Exception:
            pass
    for pid, ident in pids:
        if pid and ident and _owned_pid(pid, ident) == "ours":
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass


def _canonical(env, project_id="p1", suffix="sub-scope"):
    canon = gitops.init_canonical(
        os.path.join(env.data_dir, "repos"), project_id
    )
    seed = str(env.tmp_path / f"seed-{suffix}")
    gitops.git("clone", canon, seed)
    with open(os.path.join(seed, "README.md"), "w") as f:
        f.write("base\n")
    gitops.git("add", "-A", cwd=seed)
    gitops.git(
        "-c", "user.email=t@t", "-c", "user.name=t",
        "commit", "-m", "seed", cwd=seed,
    )
    head = gitops.git("rev-parse", "HEAD", cwd=seed)
    gitops.git("fetch", seed, "HEAD:refs/heads/staging", cwd=canon)
    return canon, head, seed


def _local_account(env, account_id, launcher, *, ro_paths=(), rw_paths=()):
    accounts.enroll(
        env.conn, account_id=account_id, provider="prov", harness="har",
        alias=account_id, owner="owner", capacity=1,
        sandbox_ro_paths=list(ro_paths), sandbox_rw_paths=list(rw_paths),
        now=env.clock.now(),
    )
    accounts.verify(
        env.conn, account_id, assurance="provider-verified",
        verification_type="canary", now=env.clock.now(),
    )
    accounts.grant(env.conn, account_id, "p1", "worker", "local")
    env.conn.execute(
        "UPDATE accounts SET launcher=? WHERE account_id=?",
        (launcher, account_id),
    )


def _push_good_to_inbox(env, seed, head, attempt_id):
    inbox = os.path.join(env.data_dir, "inbox", f"{attempt_id}.git")
    if not os.path.isdir(inbox):
        subprocess.run(
            ["git", "init", "--bare", inbox], check=True, capture_output=True
        )
    subprocess.run(
        ["git", "-C", seed, "checkout", "-B", f"br-{attempt_id}", head],
        check=True, capture_output=True,
    )
    (Path(seed) / "canary.py").write_text("def add(a, b): return a + b\n")
    tests_dir = Path(seed) / "tests"
    tests_dir.mkdir(exist_ok=True)
    (tests_dir / "test_canary.py").write_text(
        "import canary\ndef test_add(): assert canary.add(2, 3) == 5\n"
    )
    subprocess.run(["git", "-C", seed, "add", "-A"], check=True, capture_output=True)
    subprocess.run(
        [
            "git", "-C", seed, "-c", "user.name=t", "-c", "user.email=t@t",
            "commit", "-m", f"cand-{attempt_id}",
        ],
        check=True, capture_output=True,
    )
    sha = subprocess.check_output(
        ["git", "-C", seed, "rev-parse", "HEAD"], text=True
    ).strip()
    subprocess.run(
        [
            "git", "-C", seed, "push", inbox,
            f"HEAD:{gitops.attempt_ref(attempt_id)}",
        ],
        check=True, capture_output=True,
    )
    return sha


def _slot_counts(env, attempt_id):
    acct = env.conn.execute(
        "SELECT COUNT(*) FROM account_slots WHERE attempt_id=?",
        (attempt_id,),
    ).fetchone()[0]
    worker = env.conn.execute(
        "SELECT COUNT(*) FROM worker_slots WHERE attempt_id=?",
        (attempt_id,),
    ).fetchone()[0]
    return acct, worker


def _seed_local_scoped_handle(env, attempt_id, *,
                              scope_exit_proof="cgroup-procs-empty-v1"):
    runner = LocalRunner(os.path.join(env.data_dir, "local-runner.json"))
    handle = f"local-{attempt_id}"
    state = runner._load()
    row = {
        "attempt_id": attempt_id,
        "pid": 99999991,
        "proc_identity": ["boot-dead", "1"],
        "pgid": 99999991,
        "scope_unit": f"sp-att-{attempt_id}.scope",
        "cgroup_path": f"/sys/fs/cgroup/user.slice/sp-att-{attempt_id}.scope",
        "status": "running",
    }
    if scope_exit_proof is not None:
        row["scope_exit_proof"] = scope_exit_proof
    state["handles"][handle] = row
    runner._save(state)
    return runner, handle


def _submission_snapshot(env, attempt_id, task_id):
    sub = env.conn.execute(
        "SELECT * FROM submissions WHERE attempt_id=?", (attempt_id,)
    ).fetchone()
    task = task_row(env, task_id)
    verdicts = env.conn.execute(
        "SELECT verdict_id, verdict, candidate_sha FROM verdicts"
        " WHERE subject_revision=? ORDER BY created_at",
        (f"{task_id}-r1",),
    ).fetchall()
    return {
        "submission_id": sub["submission_id"] if sub else None,
        "candidate_sha": sub["candidate_sha"] if sub else None,
        "report_digest": sub["report_digest"] if sub else None,
        "sub_fence": sub["fence"] if sub else None,
        "task_status": task["status"],
        "active_fence": task["active_fence"],
        "verdicts": [tuple(v) for v in verdicts],
    }


# ---------------------------------------------------------------------------
# AC-SUB1: submit_candidate holds slots while local scope is live/ambiguous
# ---------------------------------------------------------------------------

@pytest.mark.unit
def test_ac_sub1_unit_submit_live_or_ambiguous_local_holds_slots_and_idempotency(
        env, tmp_path, monkeypatch):
    """AC-SUB1 unit: submit_candidate holds slots while a local attempt's
    scope is live, unknown, gone, unbound, forged, or unsettled; idempotent
    retries return the original receipt without freeing held slots; and a
    proven dead LocalRunner scope releases slots cleanly."""
    canon, head, seed = _canonical(env, suffix="sub1-unit")
    make_account(env, "acct-live", grants=[("p1", "worker", "local")])
    make_task(env, "t-live", selector=exact("acct-live"), backend="local",
              base_sha=head)
    make_task(env, "t-next", selector=exact("acct-live"), backend="local",
              base_sha=head)

    fake_runner = FakeRunner(str(tmp_path / "fake-local.json"))
    monkeypatch.setattr(scheduler, "_observe_scope_state", lambda rec: ("live", {}))
    [att_live] = scheduler.dispatch_pass(
        env.conn, "p1", {"local": fake_runner}, now=env.clock.now()
    )["launched"]
    sha_live = _push_good_to_inbox(env, seed, head, att_live)

    # 1. Still running -> submission succeeds, slots stay held, next task waits.
    sid = scheduler.submit_candidate(
        env.conn, attempt_id=att_live, candidate_sha=sha_live,
        idempotency_key="k-live", report_digest="dig-1", now=env.clock.now(),
        runner=fake_runner,
    )
    assert sid == f"sub-{att_live}"
    assert attempt_row(env, att_live)["state"] == "submitted"
    assert _slot_counts(env, att_live) == (1, 1)
    assert free_account_slots(env, "acct-live") == 0

    # Idempotent retry never prematurely frees slots.
    sid_retry = scheduler.submit_candidate(
        env.conn, attempt_id=att_live, candidate_sha=sha_live,
        idempotency_key="k-live", report_digest="dig-1", now=env.clock.now(),
        runner=fake_runner,
    )
    assert sid_retry == sid
    assert _slot_counts(env, att_live) == (1, 1)

    with pytest.raises(Conflict, match="reused with new contents"):
        scheduler.submit_candidate(
            env.conn, attempt_id=att_live, candidate_sha="f" * 40,
            idempotency_key="k-live", report_digest="dig-1", now=env.clock.now(),
            runner=fake_runner,
        )
    with pytest.raises(FenceError, match="submitted"):
        scheduler.submit_candidate(
            env.conn, attempt_id=att_live, candidate_sha=sha_live,
            idempotency_key="k-live-2", now=env.clock.now(),
            runner=fake_runner,
        )

    blocked = scheduler.dispatch_pass(
        env.conn, "p1", {"local": fake_runner}, now=env.clock.now()
    )
    assert ("t-next", "capacity-full") in blocked["waiting"]

    # 2. Ambiguous LocalRunner cases (live, ambiguous, forged proof, unsettled intent)
    make_account(env, "acct-ambig", grants=[("p1", "worker", "local")])
    make_task(env, "t-ambig", selector=exact("acct-ambig"), backend="local",
              base_sha=head)
    with tx(env.conn):
        att_amb, reason = scheduler.reserve(
            env.conn, task_row(env, "t-ambig"), now=env.clock.now(),
            runner_name="local",
        )
    assert reason is None
    aid_amb = att_amb["attempt_id"]
    env.conn.execute(
        "UPDATE attempts SET state='running', external_handle=? WHERE attempt_id=?",
        (f"local-{aid_amb}", aid_amb),
    )
    env.conn.execute(
        "UPDATE dispatch_intents SET status='launched' WHERE attempt_id=?",
        (aid_amb,),
    )
    env.conn.execute("UPDATE tasks SET status='in_progress' WHERE task_id='t-ambig'")
    sha_amb = _push_good_to_inbox(env, seed, head, aid_amb)
    lr, handle_amb = _seed_local_scoped_handle(
        env, aid_amb, scope_exit_proof="forged-proof"
    )
    monkeypatch.setattr(
        runners, "_observe_scope_state",
        lambda rec: ("gone", {"load_state": "not-found", "active_state": "inactive"}),
    )
    monkeypatch.setattr(
        scheduler, "_observe_scope_state",
        lambda rec: ("gone", {"load_state": "not-found", "active_state": "inactive"}),
    )
    # Invalid scope_exit_proof keeps slots held even if systemd says 'gone'.
    scheduler.submit_candidate(
        env.conn, attempt_id=aid_amb, candidate_sha=sha_amb,
        idempotency_key="k-amb", now=env.clock.now(), runner=lr,
    )
    assert attempt_row(env, aid_amb)["state"] == "submitted"
    assert _slot_counts(env, aid_amb) == (1, 1)

    # 3. Cleanly proven dead LocalRunner scope releases slots on submit.
    # Free a 3rd worker slot since att_live and att_amb still hold slots.
    scheduler.ensure_worker_slots(env.conn, 3)
    make_account(env, "acct-dead", grants=[("p1", "worker", "local")])
    make_task(env, "t-dead", selector=exact("acct-dead"), backend="local",
              base_sha=head)
    with tx(env.conn):
        att_dead, reason = scheduler.reserve(
            env.conn, task_row(env, "t-dead"), now=env.clock.now(),
            runner_name="local",
        )
    assert reason is None
    aid_dead = att_dead["attempt_id"]
    env.conn.execute(
        "UPDATE attempts SET state='running', external_handle=? WHERE attempt_id=?",
        (f"local-{aid_dead}", aid_dead),
    )
    env.conn.execute(
        "UPDATE dispatch_intents SET status='launched' WHERE attempt_id=?",
        (aid_dead,),
    )
    env.conn.execute("UPDATE tasks SET status='in_progress' WHERE task_id='t-dead'")
    sha_dead = _push_good_to_inbox(env, seed, head, aid_dead)
    lr_dead, _ = _seed_local_scoped_handle(env, aid_dead)

    # First verify unsettled launch intent blocks release even on 'gone' scope.
    scheduler._write_launch_intent(env.conn, aid_dead)
    proven_unsettled, msg = scheduler._local_attempt_termination_proven(
        env.conn, attempt_row(env, aid_dead), runner=lr_dead
    )
    assert proven_unsettled is False and "unsettled" in msg

    scheduler._clear_launch_intent(env.conn, aid_dead)
    sid_dead = scheduler.submit_candidate(
        env.conn, attempt_id=aid_dead, candidate_sha=sha_dead,
        idempotency_key="k-dead", now=env.clock.now(), runner=lr_dead,
    )
    assert sid_dead == f"sub-{aid_dead}"
    assert attempt_row(env, aid_dead)["state"] == "submitted"
    assert _slot_counts(env, aid_dead) == (0, 0)
    assert free_account_slots(env, "acct-dead") == 1


# ---------------------------------------------------------------------------
# AC-SUB2: stop_attempt on submitted/approved/post-verify local attempts
# ---------------------------------------------------------------------------

@pytest.mark.unit
def test_ac_sub2_unit_stop_submitted_local_kills_and_proves_before_release_preserving_artifacts(
        env, tmp_path, monkeypatch):
    """AC-SUB2 unit: stop_attempt on a submitted/verified/approved local
    attempt kills and verifies termination BEFORE releasing slots, preserves
    submitted receipt, SHA, gate verdict, fence, and task status, is
    idempotent, and also handles failed/completed post-submit local holds."""
    if _BWRAP is None:
        monkeypatch.setenv("SCOPEPILOT_VERIFIER_SANDBOX", "off")
    canon, head, seed = _canonical(env, suffix="sub2-unit")
    canon_dir = canon

    verifier.define_check(
        env.conn, project_id="p1", check_id="pytest-canary", version=1,
        argv=CANARY_CHECK, repo_path=canon_dir, now=env.clock.now(),
    )
    make_account(env, "acct-sub2", grants=[("p1", "worker", "local")])
    make_task(
        env, "t-sub2", selector=exact("acct-sub2"), backend="local",
        base_sha=head, allowed_paths=["canary.py", "tests/test_canary.py"],
        checks=["pytest-canary@1"], criteria=["AC-add"],
    )

    events_order = []
    fake_runner = FakeRunner(str(tmp_path / "runner-sub2.json"))
    monkeypatch.setattr(
        scheduler, "_observe_scope_state",
        lambda rec: ({"running": "live", "cancelled": "gone"}.get(
            rec.get("status"), "ambiguous"), {}),
    )
    orig_cancel = fake_runner.cancel
    orig_inspect = fake_runner.inspect

    checked_release_for = set()

    def tracked_cancel(handle):
        target_id = handle[len("fake-"):] if handle.startswith("fake-") else handle
        assert _slot_counts(env, target_id) == (1, 1)
        events_order.append(("cancel", handle))
        return orig_cancel(handle)

    def tracked_inspect(handle):
        events_order.append(("inspect", handle))
        return orig_inspect(handle)

    monkeypatch.setattr(fake_runner, "cancel", tracked_cancel)
    monkeypatch.setattr(fake_runner, "inspect", tracked_inspect)

    [att_id] = scheduler.dispatch_pass(
        env.conn, "p1", {"local": fake_runner}, now=env.clock.now()
    )["launched"]
    sha = _push_good_to_inbox(env, seed, head, att_id)

    sid = scheduler.submit_candidate(
        env.conn, attempt_id=att_id, candidate_sha=sha,
        idempotency_key="k-sub2", report_digest="digest-sub2",
        now=env.clock.now(), runner=fake_runner,
    )
    assert sid == f"sub-{att_id}"
    assert _slot_counts(env, att_id) == (1, 1)

    ver = gates.verify_submission(
        env.conn, canonical_repo=canon_dir,
        workdirs_dir=os.path.join(env.data_dir, "workdirs"),
        attempt_id=att_id, now=env.clock.now(),
    )
    assert ver["problems"] == [] and len(ver["check_results"]) == 1
    assert _slot_counts(env, att_id) == (1, 1)

    vid = gates.record_verdict(
        env.conn, review_job_id="rj-sub2", gate="task", project_id="p1",
        subject_revision="t-sub2-r1", criteria_revision="1", verdict="PASS",
        candidate_sha=sha, criterion_evidence={"AC-add": ver["check_results"]},
        now=env.clock.now(),
    )
    assert vid
    snap_before = _submission_snapshot(env, att_id, "t-sub2")
    assert snap_before["task_status"] == "approved"

    orig_release = scheduler.release_slots

    def spy_release(conn, aid):
        if aid in checked_release_for:
            assert orig_inspect(f"fake-{aid}")["status"] == "cancelled"
            events_order.append(("release", aid))
        return orig_release(conn, aid)

    checked_release_for.add(att_id)
    monkeypatch.setattr(scheduler, "release_slots", spy_release)
    events_order.clear()

    scheduler.stop_attempt(
        env.conn, att_id, now=env.clock.now(), runner=fake_runner
    )
    assert events_order == [
        ("cancel", f"fake-{att_id}"),
        ("inspect", f"fake-{att_id}"),
        ("release", att_id),
    ]
    assert attempt_row(env, att_id)["state"] == "submitted"
    assert _slot_counts(env, att_id) == (0, 0)
    assert free_account_slots(env, "acct-sub2") == 1
    assert _submission_snapshot(env, att_id, "t-sub2") == snap_before

    # Idempotent repeat stop: no second cancel or release, all artifacts intact.
    events_order.clear()
    scheduler.stop_attempt(
        env.conn, att_id, now=env.clock.now(), runner=fake_runner
    )
    assert [e for e in events_order if e[0] != "inspect"] == []
    assert attempt_row(env, att_id)["state"] == "submitted"
    assert _submission_snapshot(env, att_id, "t-sub2") == snap_before

    # Post-verify 'failed' attempt still holding slots stops cleanly without
    # altering 'failed' state, submission receipt, or recycled task status/fence.
    make_account(env, "acct-fail", grants=[("p1", "worker", "local")])
    make_task(
        env, "t-fail", selector=exact("acct-fail"), backend="local",
        base_sha=head, allowed_paths=["canary.py"],
        checks=["pytest-canary@1"], criteria=["AC-add"],
    )
    [att_fail] = scheduler.dispatch_pass(
        env.conn, "p1", {"local": fake_runner}, now=env.clock.now()
    )["launched"]
    bad_sha = push_candidate(seed, att_fail, {"canary.py": "def add(a,b): return 0\n"},
                             base=head)
    scheduler.submit_candidate(
        env.conn, attempt_id=att_fail, candidate_sha=bad_sha,
        idempotency_key="k-fail", now=env.clock.now(), runner=fake_runner,
    )
    bad_ver = gates.verify_submission(
        env.conn, canonical_repo=canon_dir,
        workdirs_dir=os.path.join(env.data_dir, "workdirs"),
        attempt_id=att_fail, now=env.clock.now(),
    )
    assert bad_ver["problems"] == ["check-failed:pytest-canary@1"]
    assert attempt_row(env, att_fail)["state"] == "failed"
    assert _slot_counts(env, att_fail) == (1, 1)
    fail_snap = _submission_snapshot(env, att_fail, "t-fail")
    assert fail_snap["task_status"] == "eligible"

    checked_release_for.add(att_fail)
    events_order.clear()
    scheduler.stop_attempt(
        env.conn, att_fail, now=env.clock.now(), runner=fake_runner
    )
    assert events_order == [
        ("cancel", f"fake-{att_fail}"),
        ("inspect", f"fake-{att_fail}"),
        ("release", att_fail),
    ]
    assert attempt_row(env, att_fail)["state"] == "failed"
    assert _slot_counts(env, att_fail) == (0, 0)
    assert _submission_snapshot(env, att_fail, "t-fail") == fail_snap
    assert attempt_row(env, att_id)["state"] == "submitted"

    # Post-submit 'completed' attempt still holding slots (e.g. runner reported
    # completion before scope drained) quarantines across reconcile while live,
    # and stops cleanly without altering 'completed' state, submission receipt,
    # fence, or task status.
    env.conn.execute("UPDATE tasks SET status='closed' WHERE task_id='t-fail'")
    make_account(env, "acct-comp", grants=[("p1", "worker", "local")])
    make_task(
        env, "t-comp", selector=exact("acct-comp"), backend="local",
        base_sha=head, allowed_paths=["canary.py", "tests/test_canary.py"],
        checks=["pytest-canary@1"], criteria=["AC-add"],
    )
    [att_comp] = scheduler.dispatch_pass(
        env.conn, "p1", {"local": fake_runner}, now=env.clock.now()
    )["launched"]
    assert attempt_row(env, att_id)["state"] == "submitted"
    assert attempt_row(env, att_fail)["state"] == "failed"
    comp_sha = _push_good_to_inbox(env, seed, head, att_comp)
    scheduler.submit_candidate(
        env.conn, attempt_id=att_comp, candidate_sha=comp_sha,
        idempotency_key="k-comp", now=env.clock.now(), runner=fake_runner,
    )
    env.conn.execute(
        "UPDATE attempts SET state='completed' WHERE attempt_id=?", (att_comp,)
    )
    assert _slot_counts(env, att_comp) == (1, 1)
    comp_snap = _submission_snapshot(env, att_comp, "t-comp")

    rep_comp = scheduler.reconcile(
        env.conn, {"local": fake_runner}, now=env.clock.now(), project_id="p1"
    )
    assert att_comp in rep_comp["quarantined"]
    assert att_id not in rep_comp["quarantined"]
    assert att_fail not in rep_comp["quarantined"]
    assert attempt_row(env, att_comp)["state"] == "quarantined"
    assert _slot_counts(env, att_comp) == (1, 1)

    checked_release_for.add(att_comp)
    events_order.clear()
    scheduler.stop_attempt(
        env.conn, att_comp, now=env.clock.now(), runner=fake_runner
    )
    assert events_order == [
        ("cancel", f"fake-{att_comp}"),
        ("inspect", f"fake-{att_comp}"),
        ("release", att_comp),
    ]
    assert attempt_row(env, att_comp)["state"] == "completed"
    assert _slot_counts(env, att_comp) == (0, 0)
    assert free_account_slots(env, "acct-comp") == 1
    assert _submission_snapshot(env, att_comp, "t-comp") == comp_snap


@pytest.mark.integration
def test_ac_sub2_integration_real_scope_live_child_submit_verify_verdict_then_stop_same_attempt(
        tmp_path, monkeypatch, capsys):
    """AC-SUB2 integration (real bwrap + real systemd transient scope):
    1. Live sandboxed worker pushes candidate and spawns a double-forked
       surviving grandchild inside sp-att-<id>.scope.
    2. attempt submit succeeds and HOLDS slots because scope is still live.
    3. submission verify and PASS gate verdict succeed while slots stay held
       and a queued successor is blocked on capacity.
    4. attempt stop on that SAME submitted/approved attempt kills the entire
       scope and proves cgroup.procs empty / unit gone BEFORE release_slots,
       while preserving submitted receipt, SHA, gate verdict, fence, and
       task status ('approved').
    5. Repeat stop is idempotent; promotion.integrate and queued task dispatch
       both succeed afterwards."""
    _assert_host_supports_scopes_and_bwrap()
    monkeypatch.delenv("SCOPEPILOT_WORKER_SANDBOX", raising=False)
    monkeypatch.delenv("SCOPEPILOT_VERIFIER_SANDBOX", raising=False)

    data = tmp_path / "data"
    seed = tmp_path / "seed"
    capsys.readouterr()

    def cli(*args):
        rc = cli_main(["--data-dir", str(data), *args])
        captured = capsys.readouterr()
        assert rc == 0, f"{args}: rc={rc}\n{captured.err}\n{captured.out}"
        return json.loads(captured.out)

    live_push_stay_code = (
        "import json, os, signal, subprocess, time\n"
        "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        "pkt = json.loads(os.environ['SCOPEPILOT_PACKET'])\n"
        "with open('canary.py', 'w') as f: f.write('def add(a, b): return a + b\\n')\n"
        "os.makedirs('tests', exist_ok=True)\n"
        "with open('tests/test_canary.py', 'w') as f:\n"
        "    f.write('import canary\\ndef test_add(): assert canary.add(2, 3) == 5\\n')\n"
        "subprocess.run(['git', 'add', 'canary.py', 'tests/test_canary.py'], check=True)\n"
        "subprocess.run(['git', '-c', 'user.name=Worker', '-c', 'user.email=w@example.invalid',\n"
        "                'commit', '-m', 'candidate'], check=True)\n"
        "subprocess.run(['git', 'push', 'origin', f\"HEAD:{pkt['candidate_ref']}\"], check=True)\n"
        "p1 = os.fork()\n"
        "if p1 == 0:\n"
        "    os.setsid()\n"
        "    p2 = os.fork()\n"
        "    if p2 == 0:\n"
        "        signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        "        with open('grandchild.pid', 'w') as f: f.write(str(os.getpid()))\n"
        "        time.sleep(300)\n"
        "        os._exit(0)\n"
        "    os._exit(0)\n"
        "os.waitpid(p1, 0)\n"
        "with open('worker.pid', 'w') as f: f.write(str(os.getpid()))\n"
        "time.sleep(300)\n"
    )
    launcher = f"{_WORKER_PYTHON} -c {shlex.quote(live_push_stay_code)}"

    cli("project", "create", "--id", "p1", "--owner", "operator",
        "--goal-rev", "G1", "--outcome", "real scope submission lifetime")
    ledger = write_empty_teamrun_ledger(
        data / "shadow-cutover-ledger.json")
    cutover_project_live(cli, "p1", ledger)
    canon = data / "repos" / "p1.git"
    subprocess.run(["git", "clone", str(canon), str(seed)], check=True, capture_output=True)
    subprocess.run(
        ["git", "-c", "user.name=Seed", "-c", "user.email=s@example.invalid",
         "commit", "--allow-empty", "-m", "base"],
        cwd=seed, check=True, capture_output=True,
    )
    base = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=seed, text=True).strip()
    subprocess.run(
        ["git", "fetch", str(seed), "HEAD:refs/heads/staging"],
        cwd=canon, check=True, capture_output=True,
    )

    cli("account", "enroll", "--id", "acct-real", "--alias", "acct-real",
        "--provider", "local", "--harness", "local", "--owner", "operator",
        "--grant", "p1:worker:local", "--launcher", launcher)
    cli("account", "verify", "--id", "acct-real", "--assurance", "operator-attested")
    cli("check", "define", "--id", "pytest-canary", "--project", "p1",
        "--argv", json.dumps(CANARY_CHECK))
    cli("task", "add", "--id", "t-main", "--project", "p1",
        "--goal-rev", "G1", "--milestone-rev", "M1", "--outcome-id", "O1",
        "--role", "worker", "--backend", "local",
        "--selector", json.dumps({"mode": "exact", "id": "acct-real"}),
        "--base-sha", base,
        "--allowed-paths", json.dumps(["canary.py", "tests/test_canary.py"]),
        "--checks", '["pytest-canary@1"]', "--criteria", '["AC-add"]')
    cli("task", "add", "--id", "t-queued", "--project", "p1",
        "--goal-rev", "G1", "--milestone-rev", "M1", "--outcome-id", "O2",
        "--role", "worker", "--backend", "local",
        "--selector", json.dumps({"mode": "exact", "id": "acct-real"}),
        "--base-sha", base,
        "--allowed-paths", json.dumps(["canary.py"]),
        "--checks", '["pytest-canary@1"]', "--criteria", '["AC-add"]')
    cli("plan", "approve", "--project", "p1", "--milestone-rev", "M1")

    db_path = str(next(data.glob("*.db")))
    runner = LocalRunner(str(data / "local-runner.json"))
    attempt_id = None
    unit = cg_fs = None
    sup_pid = sup_ident = None

    try:
        launch = cli("run", "start", "--project", "p1", "--worker-slots", "1")
        assert len(launch["launched"]) == 1
        attempt_id = launch["launched"][0]
        handle = f"local-{attempt_id}"
        row = runner._load()["handles"][handle]
        unit = row["scope_unit"]
        cg_fs = row["cgroup_path"]
        sup_pid = row["pid"]
        sup_ident = tuple(row["proc_identity"])
        assert unit == f"sp-att-{attempt_id}.scope"

        workdir = data / "workdirs" / attempt_id
        inbox = data / "inbox" / f"{attempt_id}.git"
        _wait_int_file(str(workdir / "worker.pid"))
        _wait_int_file(str(workdir / "grandchild.pid"))
        sha = _wait_for_candidate(canon, inbox, gitops.attempt_ref(attempt_id))
        assert len(_read_cgroup_pids(cg_fs)) >= 2

        # 1. Submit while scope is live -> receipt created, slots MUST remain held.
        sub = cli("attempt", "submit", "--id", attempt_id, "--candidate", sha,
                  "--idempotency-key", "sub-real-1")
        assert sub["submission_id"] == f"sub-{attempt_id}"
        slots_after_submit = _read_slots_ro(db_path, attempt_id)
        assert slots_after_submit["state"] == "submitted"
        assert slots_after_submit["slots_released"] is False
        assert slots_after_submit["acct_held"] == 1
        assert slots_after_submit["worker_held"] == 1
        assert slots_after_submit["worker_slots_free"] == 0
        assert _read_cgroup_pids(cg_fs) != []

        # 2. Verify and verdict succeed while scope is live and slots stay held.
        ver = cli("submission", "verify", "--attempt", attempt_id, "--project", "p1")
        assert ver["problems"] == [] and len(ver["check_results"]) == 1
        verdict = cli(
            "gate", "verdict", "--review-job", "rj-real", "--gate", "task",
            "--project", "p1", "--subject", "t-main-r1", "--criteria-rev", "1",
            "--verdict", "PASS", "--candidate-sha", sha,
            "--evidence", json.dumps({"AC-add": ver["check_results"]}),
        )
        assert verdict["verdict_id"]

        # Queued second task cannot steal slot while scope is live.
        blocked = cli("run", "start", "--project", "p1", "--worker-slots", "1")
        assert blocked["launched"] == []
        assert any(w[0] == "t-queued" for w in blocked["waiting"])

        conn_ro = connect(str(data))
        try:
            snap_before = {
                "sub": tuple(conn_ro.execute(
                    "SELECT submission_id, candidate_sha, fence FROM submissions"
                    " WHERE attempt_id=?", (attempt_id,)
                ).fetchone()),
                "task": tuple(conn_ro.execute(
                    "SELECT status, active_fence FROM tasks WHERE task_id='t-main'"
                ).fetchone()),
                "verdict": tuple(conn_ro.execute(
                    "SELECT verdict_id, verdict, candidate_sha FROM verdicts"
                    " WHERE verdict_id=?", (verdict["verdict_id"],)
                ).fetchone()),
            }
        finally:
            conn_ro.close()

        # 3. Stop the SAME submitted/approved attempt and prove actual scope
        # empty/gone BEFORE release_slots runs.
        orig_release = scheduler.release_slots
        release_boundary = []

        def guarded_release(conn, aid):
            if aid == attempt_id:
                cg_pids = _read_cgroup_pids(cg_fs)
                show = _systemd_show_unit(unit)
                release_boundary.append({
                    "cg_pids": cg_pids,
                    "load_state": show.get("LoadState"),
                    "active_state": show.get("ActiveState"),
                })
                assert cg_pids == [], (
                    f"slots released while cgroup.procs non-empty: {cg_pids}"
                )
            return orig_release(conn, aid)

        monkeypatch.setattr(scheduler, "release_slots", guarded_release)

        samples = []
        stop_sampling = threading.Event()

        def sampler():
            while not stop_sampling.is_set():
                cg_pids = _read_cgroup_pids(cg_fs)
                slots = _read_slots_ro(db_path, attempt_id)
                samples.append((cg_pids, slots["slots_released"]))
                stop_sampling.wait(0.01)

        th = threading.Thread(target=sampler, daemon=True)
        th.start()
        try:
            stop_out = cli("attempt", "stop", "--id", attempt_id)
            assert stop_out == {"attempt_id": attempt_id, "state": "stopped"}
        finally:
            stop_sampling.set()
            th.join(timeout=5)
            monkeypatch.setattr(scheduler, "release_slots", orig_release)

        for cg_pids, released in samples:
            if cg_pids:
                assert not released, (
                    f"slots released while cgroup.procs={cg_pids}"
                )
        assert len(release_boundary) == 1
        assert _read_cgroup_pids(cg_fs) == []
        assert _systemd_show_unit(unit).get("LoadState") in ("not-found", "loaded")
        assert runner.inspect(handle)["status"] == "exited"

        slots_after_stop = _read_slots_ro(db_path, attempt_id)
        assert slots_after_stop["state"] == "submitted"
        assert slots_after_stop["slots_released"] is True
        assert slots_after_stop["worker_slots_free"] == 1

        # 4. Idempotent repeat stop preserves everything.
        cli("attempt", "stop", "--id", attempt_id)

        conn_check = connect(str(data))
        try:
            snap_after = {
                "sub": tuple(conn_check.execute(
                    "SELECT submission_id, candidate_sha, fence FROM submissions"
                    " WHERE attempt_id=?", (attempt_id,)
                ).fetchone()),
                "task": tuple(conn_check.execute(
                    "SELECT status, active_fence FROM tasks WHERE task_id='t-main'"
                ).fetchone()),
                "verdict": tuple(conn_check.execute(
                    "SELECT verdict_id, verdict, candidate_sha FROM verdicts"
                    " WHERE verdict_id=?", (verdict["verdict_id"],)
                ).fetchone()),
            }
            assert snap_after == snap_before
            assert snap_after["task"][0] == "approved"

            # 5. Approved task integrates and freed slot runs t-queued.
            staged = promotion.integrate(
                conn_check, canon=str(canon),
                workdirs_dir=str(data / "workdirs"),
                project_id="p1", task_id="t-main", task_revision=1, now=1.0,
            )
            assert staged == sha
        finally:
            conn_check.close()

        next_launch = cli("run", "start", "--project", "p1", "--worker-slots", "1")
        assert len(next_launch["launched"]) == 1
        next_att = next_launch["launched"][0]
        assert next_att != attempt_id
        cli("attempt", "stop", "--id", next_att)
    finally:
        _cleanup_scope(unit, cg_fs, ((sup_pid, sup_ident),))


# ---------------------------------------------------------------------------
# AC-SUB3: direct release_slots guard, AO guard, and ambiguity across restart
# ---------------------------------------------------------------------------

@pytest.mark.unit
def test_ac_sub3_unit_direct_release_slots_blocked_and_ao_guard_intact(
        env, tmp_path, monkeypatch):
    """AC-SUB3 unit: direct release_slots refuses (Conflict, transactional
    rollback) on a submitted/completed/failed/running local attempt whose scope
    is live or ambiguous; D-58 AO spawn-lock guard remains atomic."""
    canon, head, seed = _canonical(env, suffix="sub3-unit")
    make_account(env, "acct-direct", grants=[("p1", "worker", "local")])
    make_task(env, "t-direct", selector=exact("acct-direct"), backend="local",
              base_sha=head)
    with tx(env.conn):
        att, reason = scheduler.reserve(
            env.conn, task_row(env, "t-direct"), now=env.clock.now(),
            runner_name="local",
        )
    assert reason is None
    aid = att["attempt_id"]
    env.conn.execute(
        "UPDATE attempts SET state='running', external_handle=? WHERE attempt_id=?",
        (f"local-{aid}", aid),
    )
    env.conn.execute(
        "UPDATE dispatch_intents SET status='launched' WHERE attempt_id=?",
        (aid,),
    )
    env.conn.execute("UPDATE tasks SET status='in_progress' WHERE task_id='t-direct'")
    sha = _push_good_to_inbox(env, seed, head, aid)
    _seed_local_scoped_handle(env, aid, scope_exit_proof=None)

    monkeypatch.setattr(
        runners, "_observe_scope_state",
        lambda rec: ("live", {"pids": [12345]}),
    )
    monkeypatch.setattr(
        scheduler, "_observe_scope_state",
        lambda rec: ("live", {"pids": [12345]}),
    )

    # Direct release_slots while running under live LocalRunner scope fails closed.
    with pytest.raises(Conflict, match="slots stay held"):
        scheduler.release_slots(env.conn, aid)
    assert _slot_counts(env, aid) == (1, 1)

    # Submit holds slots; direct release_slots rolls back enclosing transaction.
    scheduler.submit_candidate(
        env.conn, attempt_id=aid, candidate_sha=sha,
        idempotency_key="k-direct", now=env.clock.now(),
    )
    assert _slot_counts(env, aid) == (1, 1)
    with pytest.raises(Conflict, match="slots stay held"):
        with tx(env.conn):
            env.conn.execute(
                "UPDATE tasks SET status='approved' WHERE task_id='t-direct'"
            )
            scheduler.release_slots(env.conn, aid)
    assert task_row(env, "t-direct")["status"] == "in_progress"
    assert _slot_counts(env, aid) == (1, 1)

    # Direct release_slots on a quarantined post-submit attempt with NULL
    # external_handle (or local-* handle with deleted runner state and
    # runner=None) also fails closed.
    env.conn.execute(
        "UPDATE attempts SET state='quarantined', external_handle=NULL"
        " WHERE attempt_id=?", (aid,),
    )
    with pytest.raises(Conflict, match="slots stay held"):
        scheduler.release_slots(env.conn, aid)
    assert _slot_counts(env, aid) == (1, 1)

    env.conn.execute(
        "UPDATE attempts SET state='running', external_handle=?, runner='local'"
        " WHERE attempt_id=?", (f"local-{aid}", aid),
    )
    os.remove(os.path.join(env.data_dir, "local-runner.json"))
    with pytest.raises(Conflict, match="slots stay held"):
        scheduler.release_slots(env.conn, aid)
    assert _slot_counts(env, aid) == (1, 1)

    # D-58 AO guard remains intact on submit_candidate.
    make_account(env, "acct-ao", grants=[("p1", "worker", "ao")])
    make_task(env, "t-ao", selector=exact("acct-ao"), backend="ao",
              base_sha=head)
    with tx(env.conn):
        ao_att, ao_reason = scheduler.reserve(
            env.conn, task_row(env, "t-ao"), now=env.clock.now(),
            runner_name="ao",
        )
    assert ao_reason is None
    ao_id = ao_att["attempt_id"]
    env.conn.execute(
        "UPDATE attempts SET state='running', runner='ao' WHERE attempt_id=?",
        (ao_id,),
    )
    env.conn.execute(
        "INSERT INTO ao_spawn_lock (project_id, attempt_id, claimed_at)"
        " VALUES ('p1', ?, '0')",
        (ao_id,),
    )
    with pytest.raises(Conflict, match="ao resolve"):
        scheduler.submit_candidate(
            env.conn, attempt_id=ao_id, candidate_sha=head,
            idempotency_key="k-ao", now=env.clock.now(),
        )
    assert attempt_row(env, ao_id)["state"] == "running"
    assert env.conn.execute(
        "SELECT COUNT(*) FROM submissions WHERE attempt_id=?", (ao_id,)
    ).fetchone()[0] == 0


@pytest.mark.integration
def test_ac_sub3_integration_real_scope_failure_and_ambiguous_holds_slots_across_restart(
        env, tmp_path, monkeypatch, capsys):
    """AC-SUB3 integration: real transient scope where candidate is pushed,
    submitted, verified, and approved; then cancel/scope ambiguity quarantines
    the attempt and holds BOTH slots across repeated restarts/reconciles and
    even missing/corrupt local-runner.json, while preserving submitted receipt,
    SHA, gate verdict, fence, and task status. Only once the scope is actually
    killed/proven empty do slots release and state restores to 'submitted'."""
    _assert_host_supports_scopes_and_bwrap()
    monkeypatch.setenv("SCOPEPILOT_WORKER_SANDBOX", "off")
    if _BWRAP is None:
        monkeypatch.setenv("SCOPEPILOT_VERIFIER_SANDBOX", "off")

    canon, head, seed = _canonical(env, suffix="sub3-integ")
    canon_dir = canon

    tools = tmp_path / "tools-sub3"
    tools.mkdir()
    worker = tools / "worker.sh"
    worker.write_text("#!/bin/sh\necho ready > ready\nsleep 300\n")
    worker.chmod(0o755)

    _local_account(env, "acct-amb-real", str(worker), ro_paths=[str(tools)])
    verifier.define_check(
        env.conn, project_id="p1", check_id="pytest-canary", version=1,
        argv=CANARY_CHECK, repo_path=canon_dir, now=env.clock.now(),
    )
    make_task(
        env, "t-amb", selector=exact("acct-amb-real"), backend="local",
        base_sha=head, allowed_paths=["canary.py", "tests/test_canary.py"],
        checks=["pytest-canary@1"], criteria=["AC-add"],
    )
    make_task(
        env, "t-amb-next", selector=exact("acct-amb-real"), backend="local",
        base_sha=head,
    )

    runner = LocalRunner(os.path.join(env.data_dir, "local-runner.json"))
    [att_id] = scheduler.dispatch_pass(
        env.conn, "p1", {"local": runner}, now=env.clock.now()
    )["launched"]
    handle = f"local-{att_id}"
    row = runner._load()["handles"][handle]
    unit = row["scope_unit"]
    cg_fs = row["cgroup_path"]
    sup_pid = row["pid"]
    sup_ident = tuple(row["proc_identity"])
    workdir = os.path.join(env.data_dir, "workdirs", att_id)
    capsys.readouterr()

    try:
        _wait_for(os.path.join(workdir, "ready"))
        sha = _push_good_to_inbox(env, seed, head, att_id)

        # Submit, verify, verdict while real scope is live.
        scheduler.submit_candidate(
            env.conn, attempt_id=att_id, candidate_sha=sha,
            idempotency_key="k-amb-real", now=env.clock.now(),
        )
        ver = gates.verify_submission(
            env.conn, canonical_repo=canon_dir,
            workdirs_dir=os.path.join(env.data_dir, "workdirs"),
            attempt_id=att_id, now=env.clock.now(),
        )
        assert ver["problems"] == []
        vid = gates.record_verdict(
            env.conn, review_job_id="rj-amb", gate="task", project_id="p1",
            subject_revision="t-amb-r1", criteria_revision="1", verdict="PASS",
            candidate_sha=sha, criterion_evidence={"AC-add": ver["check_results"]},
            now=env.clock.now(),
        )
        assert vid
        snap = _submission_snapshot(env, att_id, "t-amb")
        assert snap["task_status"] == "approved"

        # 1. Restart reconcile directly while live -> quarantines, holds slots,
        #    preserves submitted receipt, SHA, verdict, fence, and task status.
        restarted_1 = LocalRunner(os.path.join(env.data_dir, "local-runner.json"))
        rep1 = scheduler.reconcile(
            env.conn, {"local": restarted_1}, now=env.clock.now(), project_id="p1"
        )
        assert att_id in rep1["quarantined"]
        assert att_id not in rep1["released"]
        assert attempt_row(env, att_id)["state"] == "quarantined"
        assert _slot_counts(env, att_id) == (1, 1)
        assert _submission_snapshot(env, att_id, "t-amb") == snap

        # 2. Ambiguous systemd/cgroup error across restart + stop keeps slots held.
        with monkeypatch.context() as m:
            m.setattr(LocalRunner, "scope_kill_timeout", 0.08)
            m.setattr(
                runners, "_write_cgroup_kill",
                lambda *a, **k: (_ for _ in ()).throw(PermissionError("denied")),
            )
            m.setattr(
                runners, "_systemd_kill_unit",
                lambda *a, **k: (False, "bus error"),
            )
            m.setattr(
                runners, "_systemd_show_unit",
                lambda *a, **k: {"ok": False, "error": "bus error"},
            )
            m.setattr(
                scheduler, "_observe_scope_state",
                lambda rec: ("ambiguous", {"reason": "bus error"}),
            )

            assert cli_main(
                ["--data-dir", env.data_dir, "attempt", "stop", "--id", att_id]
            ) == 0
            capsys.readouterr()
            assert attempt_row(env, att_id)["state"] == "quarantined"
            assert _slot_counts(env, att_id) == (1, 1)
            assert _submission_snapshot(env, att_id, "t-amb") == snap

            restarted_2 = LocalRunner(os.path.join(env.data_dir, "local-runner.json"))
            rep2 = scheduler.reconcile(
                env.conn, {"local": restarted_2}, now=env.clock.now(),
                project_id="p1",
            )
            assert att_id in rep2["quarantined"]
            assert att_id not in rep2["released"]
            assert attempt_row(env, att_id)["state"] == "quarantined"
            assert _slot_counts(env, att_id) == (1, 1)
            assert _submission_snapshot(env, att_id, "t-amb") == snap

            # Queued task still cannot dispatch.
            blocked = scheduler.dispatch_pass(
                env.conn, "p1", {"local": restarted_2}, now=env.clock.now()
            )
            assert blocked["launched"] == []
            assert ("t-amb-next", "capacity-full") in blocked["waiting"]

        # 3. Missing/corrupt local-runner.json also stays quarantined across restart.
        state_path = os.path.join(env.data_dir, "local-runner.json")
        saved_state = Path(state_path).read_text()
        Path(state_path).write_text("{corrupt-json")
        restarted_corrupt = LocalRunner(state_path)
        rep_corrupt = scheduler.reconcile(
            env.conn, {"local": restarted_corrupt}, now=env.clock.now(),
            project_id="p1",
        )
        assert att_id in rep_corrupt["quarantined"]
        assert att_id not in rep_corrupt["released"]
        assert attempt_row(env, att_id)["state"] == "quarantined"
        assert _slot_counts(env, att_id) == (1, 1)
        Path(state_path).write_text(saved_state)

        # 4. Now allow real stop -> scope killed & empty -> slots released and
        #    state restored to 'submitted' with all artifacts intact.
        assert cli_main(
            ["--data-dir", env.data_dir, "attempt", "stop", "--id", att_id]
        ) == 0
        capsys.readouterr()
        assert _read_cgroup_pids(cg_fs) == []
        assert attempt_row(env, att_id)["state"] == "submitted"
        assert _slot_counts(env, att_id) == (0, 0)
        assert free_account_slots(env, "acct-amb-real") == 1
        assert _submission_snapshot(env, att_id, "t-amb") == snap
        assert scheduler.status(env.conn, "p1")["legacy_warnings"] == []

        launched_next = scheduler.dispatch_pass(
            env.conn, "p1", {"local": runner}, now=env.clock.now()
        )["launched"]
        assert len(launched_next) == 1
        cli_main(["--data-dir", env.data_dir, "attempt", "stop", "--id", launched_next[0]])
        capsys.readouterr()
    finally:
        _cleanup_scope(unit, cg_fs, ((sup_pid, sup_ident),))


# ---------------------------------------------------------------------------
# AC-SUB4: transactional races & orphaned reconcile mark recovery
# ---------------------------------------------------------------------------

@pytest.mark.unit
def test_ac_sub4_unit_transactional_races_submit_stop_reconcile_and_crash_mark(
        env, tmp_path, monkeypatch):
    """AC-SUB4 unit:
    1. Concurrent stop_attempt vs submit_candidate serialize under BEGIN IMMEDIATE
       (stop-first fences out submit; submit-first holds slots until stop).
    2. Reconcile mid-probe racing stop_attempt on a quarantined submitted
       attempt detects CAS mismatch and restores/preserves submitted state.
    3. Crash mid-reconcile leaving an orphaned bumped fence mark on a
       quarantined submitted attempt unwraps cleanly on the next reconcile.
    4. Wiped runner state yielding probe='never' on a submitted attempt
       degrades to 'unknown' instead of falsely releasing slots."""
    canon, head, seed = _canonical(env, suffix="sub4-unit")
    make_account(env, "acct-race-1", grants=[("p1", "worker", "local")])
    make_account(env, "acct-race-2", grants=[("p1", "worker", "local")])
    make_task(env, "t-race-1", selector=exact("acct-race-1"), backend="local",
              base_sha=head)
    make_task(env, "t-race-2", selector=exact("acct-race-2"), backend="local",
              base_sha=head)

    fake_runner = FakeRunner(str(tmp_path / "runner-race.json"))
    [att1, att2] = scheduler.dispatch_pass(
        env.conn, "p1", {"local": fake_runner}, now=env.clock.now()
    )["launched"]
    sha1 = _push_good_to_inbox(env, seed, head, att1)
    sha2 = _push_good_to_inbox(env, seed, head, att2)

    # 1. Stop-first serializes with concurrent submit_candidate on a second connection.
    entered_cancel = threading.Event()
    release_cancel = threading.Event()
    orig_cancel = fake_runner.cancel

    def gated_cancel(handle):
        if handle == f"fake-{att1}":
            entered_cancel.set()
            assert release_cancel.wait(timeout=5.0)
        return orig_cancel(handle)

    monkeypatch.setattr(fake_runner, "cancel", gated_cancel)

    submit_exc = []
    stop_exc = []

    def run_stop():
        c = connect(env.data_dir)
        try:
            scheduler.stop_attempt(
                c, att1, now=env.clock.now(), runner=fake_runner
            )
        except Exception as e:
            stop_exc.append(e)
        finally:
            c.close()

    def run_submit():
        c = connect(env.data_dir)
        try:
            scheduler.submit_candidate(
                c, attempt_id=att1, candidate_sha=sha1,
                idempotency_key="k-race-1", now=env.clock.now(),
                runner=fake_runner,
            )
        except Exception as e:
            submit_exc.append(e)
        finally:
            c.close()

    try:
        th_stop = threading.Thread(target=run_stop)
        th_stop.start()
        assert entered_cancel.wait(timeout=5.0)
        th_submit = threading.Thread(target=run_submit)
        th_submit.start()
        time.sleep(0.05)
        assert th_submit.is_alive()  # blocked on BEGIN IMMEDIATE lock
        release_cancel.set()
        th_stop.join(timeout=5.0)
        th_submit.join(timeout=5.0)
    finally:
        monkeypatch.setattr(fake_runner, "cancel", orig_cancel)

    assert stop_exc == []
    assert len(submit_exc) == 1 and isinstance(submit_exc[0], FenceError)
    assert attempt_row(env, att1)["state"] == "stopped"
    assert _slot_counts(env, att1) == (0, 0)

    # 2. Submit-first concurrent with stop_attempt, quarantine via failed stop,
    #    then race reconcile mid-probe against stop_attempt on a second connection.
    entered_mirror = threading.Event()
    release_mirror = threading.Event()
    orig_mirror = scheduler._mirror_attempt_inbox

    def gated_mirror(conn, att, *, require_sha=None):
        if att["attempt_id"] == att2:
            entered_mirror.set()
            assert release_mirror.wait(timeout=5.0)
        return orig_mirror(conn, att, require_sha=require_sha)

    monkeypatch.setattr(scheduler, "_mirror_attempt_inbox", gated_mirror)
    sub2_out = []
    stop2_out = []

    def run_sub2():
        c = connect(env.data_dir)
        try:
            sub2_out.append(scheduler.submit_candidate(
                c, attempt_id=att2, candidate_sha=sha2,
                idempotency_key="k-race-2", now=env.clock.now(),
                runner=fake_runner,
            ))
        finally:
            c.close()

    def run_stop2():
        c = connect(env.data_dir)
        try:
            scheduler.stop_attempt(
                c, att2, now=env.clock.now(), runner=fake_runner
            )
            stop2_out.append("ok")
        finally:
            c.close()

    try:
        th_sub2 = threading.Thread(target=run_sub2)
        th_sub2.start()
        assert entered_mirror.wait(timeout=5.0)
        th_stop2 = threading.Thread(target=run_stop2)
        th_stop2.start()
        time.sleep(0.05)
        assert th_stop2.is_alive()  # serialized on BEGIN IMMEDIATE
        release_mirror.set()
        th_sub2.join(timeout=5.0)
        th_stop2.join(timeout=5.0)
    finally:
        monkeypatch.setattr(scheduler, "_mirror_attempt_inbox", orig_mirror)

    assert sub2_out == [f"sub-{att2}"]
    assert stop2_out == ["ok"]
    assert attempt_row(env, att2)["state"] == "submitted"
    assert _slot_counts(env, att2) == (0, 0)

    # Re-bind slots and live LocalRunner scope to test quarantine/reconcile races.
    snap2 = _submission_snapshot(env, att2, "t-race-2")
    lr2, _ = _seed_local_scoped_handle(env, att2)
    env.conn.execute(
        "UPDATE attempts SET external_handle=?, runner='local'"
        " WHERE attempt_id=?",
        (f"local-{att2}", att2),
    )
    scheduler._ensure_quarantined_slots(env.conn, attempt_row(env, att2))

    scope_state = {"obs": "live"}
    monkeypatch.setattr(
        runners, "_observe_scope_state",
        lambda rec: (scope_state["obs"], {}),
    )
    monkeypatch.setattr(
        scheduler, "_observe_scope_state",
        lambda rec: (scope_state["obs"], {}),
    )
    monkeypatch.setattr(LocalRunner, "scope_kill_timeout", 0.05)
    monkeypatch.setattr(
        runners, "_write_cgroup_kill",
        lambda *a, **k: (_ for _ in ()).throw(PermissionError("denied")),
    )
    monkeypatch.setattr(
        runners, "_systemd_kill_unit",
        lambda *a, **k: (False, "denied"),
    )
    scheduler.stop_attempt(env.conn, att2, now=env.clock.now(), runner=lr2)
    assert attempt_row(env, att2)["state"] == "quarantined"
    assert _slot_counts(env, att2) == (1, 1)

    # Now make scope clean, but pause reconcile mid-probe while conn2 stops att2.
    scope_state["obs"] = "gone"
    orig_probe = scheduler._probe_start_evidence
    probe_seen = threading.Event()
    conn3 = connect(env.data_dir)
    try:
        def racing_probe(conn, runner, attempt_id):
            res = orig_probe(conn, runner, attempt_id)
            if attempt_id == att2 and not probe_seen.is_set():
                probe_seen.set()
                scheduler.stop_attempt(
                    conn3, att2, now=env.clock.now(), runner=lr2
                )
            return res

        monkeypatch.setattr(scheduler, "_probe_start_evidence", racing_probe)
        rep_race = scheduler.reconcile(
            env.conn, {"local": lr2}, now=env.clock.now(), project_id="p1"
        )
    finally:
        conn3.close()
        monkeypatch.setattr(scheduler, "_probe_start_evidence", orig_probe)

    assert probe_seen.is_set()
    assert att2 not in rep_race["quarantined"]
    assert attempt_row(env, att2)["state"] == "submitted"
    assert _slot_counts(env, att2) == (0, 0)
    assert _submission_snapshot(env, att2, "t-race-2") == snap2

    # 3. Simulated crash mid-reconcile leaving an orphaned fence mark on a
    #    quarantined submitted attempt unwraps cleanly on next reconcile.
    env.conn.execute(
        "UPDATE attempts SET state='quarantined' WHERE attempt_id=?", (att2,)
    )
    scheduler._ensure_quarantined_slots(env.conn, attempt_row(env, att2))
    cur = env.conn.execute(
        "INSERT INTO fences (attempt_id, created_at) VALUES (?, '0')", (att2,)
    )
    env.conn.execute(
        "UPDATE attempts SET fence=? WHERE attempt_id=?",
        (cur.lastrowid, att2),
    )

    # First check wiped runner state (probe=='never') fails closed!
    state_path = os.path.join(env.data_dir, "local-runner.json")
    saved = Path(state_path).read_text()
    lr2._save({"handles": {}})
    rep_wiped = scheduler.reconcile(
        env.conn, {"local": lr2}, now=env.clock.now(), project_id="p1"
    )
    assert att2 in rep_wiped["quarantined"]
    assert attempt_row(env, att2)["state"] == "quarantined"
    assert attempt_row(env, att2)["fence"] == snap2["sub_fence"]
    assert _slot_counts(env, att2) == (1, 1)

    # Restore durable handle with dead scope -> next reconcile releases & preserves.
    Path(state_path).write_text(saved)
    rep_recovered = scheduler.reconcile(
        env.conn, {"local": lr2}, now=env.clock.now(), project_id="p1"
    )
    assert att2 in rep_recovered["released"]
    assert attempt_row(env, att2)["state"] == "submitted"
    assert attempt_row(env, att2)["fence"] == snap2["sub_fence"]
    assert _slot_counts(env, att2) == (0, 0)
    assert _submission_snapshot(env, att2, "t-race-2") == snap2


@pytest.mark.unit
def test_ac_sub4_unit_post_submit_fence_unwrap_and_fake_runner_fail_closed(
        env, tmp_path):
    """AC-SUB4 unit:
    1. stop_attempt directly after a mid-reconcile crash unwraps an orphaned
       fence mark back to submissions.fence even when tasks.active_fence
       already advanced (e.g. CHANGES_REQUIRED / failed verification).
    2. FakeRunner sharing data_dir/local-runner.json reconciles cleanly when
       finished, yet fails closed on malformed handle records or surviving
       start-intent residue.
    """
    canon, head, seed = _canonical(env, suffix="sub4-extra")
    make_account(env, "acct-extra", grants=[("p1", "worker", "local")])
    make_task(env, "t-extra", selector=exact("acct-extra"), backend="local",
              base_sha=head)
    shared_state = os.path.join(env.data_dir, "local-runner.json")
    fake_local = FakeRunner(shared_state)
    [att_id] = scheduler.dispatch_pass(
        env.conn, "p1", {"local": fake_local}, now=env.clock.now()
    )["launched"]
    sha = _push_good_to_inbox(env, seed, head, att_id)
    scheduler.submit_candidate(
        env.conn, attempt_id=att_id, candidate_sha=sha,
        idempotency_key="k-extra", now=env.clock.now(), runner=fake_local,
    )
    sub_fence = attempt_row(env, att_id)["fence"]

    # Simulate task fence advancing (e.g. CHANGES_REQUIRED) AND an orphaned
    # reconcile fence mark, then stop_attempt directly.
    env.conn.execute(
        "UPDATE tasks SET status='eligible' WHERE task_id='t-extra'"
    )
    scheduler._bump_task_fence(env.conn, "t-extra", 1, env.clock.now())
    task_fence_after = task_row(env, "t-extra")["active_fence"]
    assert task_fence_after != sub_fence

    env.conn.execute(
        "UPDATE attempts SET state='quarantined' WHERE attempt_id=?", (att_id,)
    )
    cur = env.conn.execute(
        "INSERT INTO fences (attempt_id, created_at) VALUES (?, '0')", (att_id,)
    )
    env.conn.execute(
        "UPDATE attempts SET fence=? WHERE attempt_id=?",
        (cur.lastrowid, att_id),
    )

    scheduler.stop_attempt(
        env.conn, att_id, now=env.clock.now(), runner=fake_local
    )
    assert attempt_row(env, att_id)["state"] == "submitted"
    assert attempt_row(env, att_id)["fence"] == sub_fence
    assert task_row(env, "t-extra")["active_fence"] == task_fence_after
    assert task_row(env, "t-extra")["status"] == "eligible"
    assert _slot_counts(env, att_id) == (0, 0)

    # Now handle status is terminal ('cancelled'): verify surviving start-intent
    # residue and malformed handle records still fail closed!
    fake_local._intents.write(att_id, "fake")
    proven_intent, msg_intent = scheduler._local_attempt_termination_proven(
        env.conn, attempt_row(env, att_id), runner=fake_local
    )
    assert proven_intent is False and "intent" in msg_intent
    fake_local._intents.clear(att_id)

    saved_state = Path(shared_state).read_text()
    Path(shared_state).write_text(json.dumps({"handles": {f"fake-{att_id}": "corrupt"}}))
    proven_bad, msg_bad = scheduler._local_attempt_termination_proven(
        env.conn, attempt_row(env, att_id), runner=fake_local, pre_inspected=True
    )
    assert proven_bad is False and "malformed" in msg_bad
    Path(shared_state).write_text(saved_state)

    # Re-quarantine with external_handle=None and wiped runner state ->
    # probe=='never' must still degrade to 'unknown' via _has_submission.
    env.conn.execute(
        "UPDATE attempts SET state='quarantined', external_handle=NULL"
        " WHERE attempt_id=?", (att_id,)
    )
    scheduler._ensure_quarantined_slots(env.conn, attempt_row(env, att_id))
    Path(shared_state).write_text(json.dumps({"handles": {}}))
    rep_null = scheduler.reconcile(
        env.conn, {"local": fake_local}, now=env.clock.now(), project_id="p1"
    )
    assert att_id in rep_null["quarantined"]
    assert att_id not in rep_null["released"]
    assert attempt_row(env, att_id)["state"] == "quarantined"
    assert _slot_counts(env, att_id) == (1, 1)

    # Restore handle & shared local-runner.json FakeRunner state -> reconcile
    # resolves cleanly without legacy warnings.
    Path(shared_state).write_text(saved_state)
    env.conn.execute(
        "UPDATE attempts SET external_handle=? WHERE attempt_id=?",
        (f"fake-{att_id}", att_id),
    )
    rep = scheduler.reconcile(
        env.conn, {"local": fake_local}, now=env.clock.now(), project_id="p1"
    )
    assert att_id in rep["released"]
    assert rep["legacy_quarantined"] == []
    assert attempt_row(env, att_id)["state"] == "submitted"
    assert _slot_counts(env, att_id) == (0, 0)


# ---------------------------------------------------------------------------
# AC-SUB5: D-228 legacy ECHILD/no-scope fail-closed & AC-L1 regressions
# ---------------------------------------------------------------------------

def _write_echild_proof(path, pid, *, nonce="echild-nonce",
                        evidence="subreaper-wait-echild-v1"):
    path.write_text(json.dumps({
        "pid": pid,
        "nonce": nonce,
        "complete": True,
        "members": {},
        "evidence": evidence,
    }))
    return hashlib.sha256(nonce.encode()).hexdigest()


def _seed_legacy_echild_attempt(
        env, tmp_path, *, attempt_id, account_id, task_id, base_sha,
        state="running", intent_status="launched", pid=99999991,
        ident=("boot-dead", "1"), pgid=99999991,
        evidence="subreaper-wait-echild-v1", handle_status="running",
        with_slots=True, task_status="in_progress", runner_col="local",
        tree_members=None, allowed_paths=None, checks=None, criteria=None):
    make_account(env, account_id, grants=[("p1", "worker", "local")])
    make_task(
        env, task_id, selector=exact(account_id), backend="local",
        base_sha=base_sha,
        allowed_paths=allowed_paths or ["canary.py", "tests/test_canary.py"],
        checks=checks or [],
        criteria=criteria or [],
    )
    if with_slots:
        with tx(env.conn):
            att, reason = scheduler.reserve(
                env.conn, task_row(env, task_id), now=env.clock.now(),
                runner_name=runner_col,
            )
        assert reason is None
        aid = att["attempt_id"]
        if attempt_id != aid:
            # Re-key reserved attempt only when caller needs an exact ID.
            env.conn.execute("PRAGMA foreign_keys=OFF")
            for tbl in ("account_slots", "worker_slots", "dispatch_intents",
                        "fences", "events"):
                env.conn.execute(
                    f"UPDATE {tbl} SET attempt_id=? WHERE attempt_id=?",
                    (attempt_id, aid),
                )
            env.conn.execute(
                "UPDATE attempts SET attempt_id=? WHERE attempt_id=?",
                (attempt_id, aid),
            )
            env.conn.execute("PRAGMA foreign_keys=ON")
            aid = attempt_id
    else:
        aid = attempt_id
        now_s = str(env.clock.now())
        cur = env.conn.execute(
            "INSERT INTO fences (attempt_id, created_at) VALUES (?, ?)",
            (aid, now_s),
        )
        fence = cur.lastrowid
        env.conn.execute(
            "UPDATE tasks SET active_fence=? WHERE task_id=?",
            (fence, task_id),
        )
        env.conn.execute(
            "INSERT INTO attempts (attempt_id, project_id, task_id,"
            " task_revision, role, backend, account_id, state, base_sha,"
            " packet_digest, fence, external_handle, runner, deadline_at,"
            " created_at, updated_at)"
            " VALUES (?, 'p1', ?, 1, 'worker', 'local', ?, ?, ?, 'digest',"
            " ?, ?, ?, ?, ?, ?)",
            (aid, task_id, account_id, state, base_sha, fence,
             f"local-{aid}", runner_col, env.clock.now() + 3600,
             now_s, now_s),
        )
        env.conn.execute(
            "INSERT INTO dispatch_intents (intent_id, attempt_id,"
            " packet_digest, status, created_at) VALUES (?, ?, 'digest',"
            " ?, ?)",
            (f"di-{aid}", aid, intent_status, now_s),
        )

    handle = f"local-{aid}"
    env.conn.execute(
        "UPDATE attempts SET state=?, external_handle=?, runner=?"
        " WHERE attempt_id=?",
        (state, handle, runner_col, aid),
    )
    env.conn.execute(
        "UPDATE dispatch_intents SET status=? WHERE attempt_id=?",
        (intent_status, aid),
    )
    env.conn.execute(
        "UPDATE tasks SET status=? WHERE task_id=?",
        (task_status, task_id),
    )

    proof_path = tmp_path / f"proof-{aid}.json"
    nonce_hash = _write_echild_proof(proof_path, pid, evidence=evidence)
    lr = LocalRunner(os.path.join(env.data_dir, "local-runner.json"))
    st = lr._load()
    st["handles"][handle] = {
        "attempt_id": aid,
        "pid": pid,
        "proc_identity": list(ident) if ident is not None else None,
        "pgid": pgid,
        "sid": pgid,
        "exit_proof_path": str(proof_path),
        "exit_proof_nonce_sha256": nonce_hash,
        "tree_members": tree_members or {},
        "tree_exit_proof": "supervisor-subreaper-echild-v1",
        "status": handle_status,
    }
    lr._save(st)
    return lr, aid, handle, proof_path


@pytest.mark.unit
def test_ac_sub5_unit_legacy_valid_echild_no_scope_never_authorizes_release(
        env, tmp_path, monkeypatch):
    """AC-SUB5 unit: D-228 allows ONLY scope cgroup.procs empty or unit gone.
    Legacy ECHILD/no-scope proofs never authorize release on stop_attempt,
    reconcile, _resolve_start_error, _resolve_orphan, or release_slots;
    explicit AC-L1 legacy-unproven handling is preserved without representing
    legacy rows as scope proof; live/ambiguous identities quarantine and
    refuse resolution; modern scoped submission stop & AO guards remain intact."""
    if _BWRAP is None:
        monkeypatch.setenv("SCOPEPILOT_VERIFIER_SANDBOX", "off")
    assert "allow_legacy_echild" not in inspect.signature(
        scheduler._local_attempt_termination_proven
    ).parameters
    assert "allow_legacy_echild" not in inspect.signature(
        scheduler._cancel_and_prove_local
    ).parameters
    scheduler_src = inspect.getsource(scheduler)
    assert "allow_legacy_echild" not in scheduler_src
    assert "_terminal_tree_death_verified" not in scheduler_src

    canon, head, seed = _canonical(env, suffix="sub5-unit")
    scheduler.ensure_worker_slots(env.conn, 12)
    verifier.define_check(
        env.conn, project_id="p1", check_id="pytest-canary", version=1,
        argv=CANARY_CHECK, repo_path=canon, now=env.clock.now(),
    )

    # 1) Pre-submission running legacy valid ECHILD (both subreaper and
    #    prelaunch-no-popen, no scope, dead PID): stop quarantines & holds
    #    slots; restart reconcile keeps quarantine & holds slots; ONLY
    #    explicit AC-L1 resolve_legacy_quarantine marks legacy-unproven & frees.
    for idx, evidence in enumerate(
            ("subreaper-wait-echild-v1", "prelaunch-no-popen-v1")):
        aid_pre = f"att-sub5-pre-{idx}"
        acct_pre = f"acct-sub5-pre-{idx}"
        task_pre = f"t-sub5-pre-{idx}"
        lr, aid_pre, handle_pre, _ = _seed_legacy_echild_attempt(
            env, tmp_path, attempt_id=aid_pre, account_id=acct_pre,
            task_id=task_pre, base_sha=head, state="running",
            evidence=evidence, handle_status="cancelled",
        )
        assert lr.inspect(handle_pre)["status"] == "exited"
        proven, msg = scheduler._local_attempt_termination_proven(
            env.conn, attempt_row(env, aid_pre), runner=lr
        )
        assert proven is False and "scope identity missing" in msg

        fence_before = task_row(env, task_pre)["active_fence"]
        scheduler.stop_attempt(env.conn, aid_pre, now=env.clock.now(), runner=lr)
        assert attempt_row(env, aid_pre)["state"] == "quarantined"
        assert _slot_counts(env, aid_pre) == (1, 1)
        assert free_account_slots(env, acct_pre) == 0
        assert task_row(env, task_pre)["active_fence"] != fence_before
        assert task_row(env, task_pre)["status"] == "in_progress"
        assert all(
            w["attempt_id"] != aid_pre
            for w in scheduler.status(env.conn, "p1")["legacy_warnings"]
        )

        with pytest.raises(Conflict, match="slots stay held"):
            scheduler.release_slots(env.conn, aid_pre)

        restarted = LocalRunner(lr.state_path)
        rep = scheduler.reconcile(
            env.conn, {"local": restarted}, now=env.clock.now(), project_id="p1"
        )
        assert aid_pre in rep["quarantined"]
        assert aid_pre not in rep["released"]
        assert rep["legacy_modern"] == []
        assert attempt_row(env, aid_pre)["state"] == "quarantined"
        assert _slot_counts(env, aid_pre) == (1, 1)

        res = scheduler.resolve_legacy_quarantine(
            env.conn, aid_pre, runners={"local": restarted}, now=env.clock.now()
        )
        assert res["classification"] == "unproven"
        assert res["state"] == "stopped"
        assert attempt_row(env, aid_pre)["state"] == "stopped"
        assert _slot_counts(env, aid_pre) == (0, 0)
        assert task_row(env, task_pre)["status"] == "eligible"
        warnings = {
            w["attempt_id"]: w["warning"]
            for w in scheduler.status(env.conn, "p1")["legacy_warnings"]
        }
        assert warnings[aid_pre] == "legacy-unproven"

    # Also verify FakeRunner handles carrying legacy exit proof without scope
    # are rejected by _local_attempt_termination_proven.
    fake_legacy = FakeRunner(str(tmp_path / "fake-legacy.json"))
    fake_legacy._save({"handles": {"fake-leg": {
        "attempt_id": "leg-fake",
        "status": "cancelled",
        "tree_exit_proof": "supervisor-subreaper-echild-v1",
    }}})
    proven_f, msg_f = scheduler._local_attempt_termination_proven(
        env.conn,
        {"attempt_id": "leg-fake", "external_handle": "fake-leg"},
        runner=fake_legacy,
    )
    assert proven_f is False and "scope identity missing" in msg_f

    # 2) Post-submission legacy valid ECHILD (no scope): submit keeps slots
    #    held; verify/verdict succeed; stop quarantines without clobbering
    #    artifacts; restart reconcile keeps quarantine & slots held; explicit
    #    AC-L1 resolve restores 'submitted' + preserves artifacts + warns.
    lr_sub, aid_sub, _, _ = _seed_legacy_echild_attempt(
        env, tmp_path, attempt_id="att-sub5-post", account_id="acct-sub5-post",
        task_id="t-sub5-post", base_sha=head, state="running",
        handle_status="cancelled", checks=["pytest-canary@1"],
        criteria=["AC-add"],
    )
    sha_sub = _push_good_to_inbox(env, seed, head, aid_sub)
    sid = scheduler.submit_candidate(
        env.conn, attempt_id=aid_sub, candidate_sha=sha_sub,
        idempotency_key="k-sub5-post", now=env.clock.now(), runner=lr_sub,
    )
    assert sid == f"sub-{aid_sub}"
    assert _slot_counts(env, aid_sub) == (1, 1)
    ver = gates.verify_submission(
        env.conn, canonical_repo=canon,
        workdirs_dir=os.path.join(env.data_dir, "workdirs"),
        attempt_id=aid_sub, now=env.clock.now(),
    )
    assert ver["problems"] == []
    gates.record_verdict(
        env.conn, review_job_id="rj-sub5", gate="task", project_id="p1",
        subject_revision="t-sub5-post-r1", criteria_revision="1",
        verdict="PASS", candidate_sha=sha_sub,
        criterion_evidence={"AC-add": ver["check_results"]},
        now=env.clock.now(),
    )
    snap_sub = _submission_snapshot(env, aid_sub, "t-sub5-post")

    scheduler.stop_attempt(env.conn, aid_sub, now=env.clock.now(), runner=lr_sub)
    assert attempt_row(env, aid_sub)["state"] == "quarantined"
    assert _slot_counts(env, aid_sub) == (1, 1)
    assert _submission_snapshot(env, aid_sub, "t-sub5-post") == snap_sub

    rep_post = scheduler.reconcile(
        env.conn, {"local": LocalRunner(lr_sub.state_path)},
        now=env.clock.now(), project_id="p1",
    )
    assert aid_sub in rep_post["quarantined"]
    assert aid_sub not in rep_post["released"]
    assert attempt_row(env, aid_sub)["state"] == "quarantined"
    assert _slot_counts(env, aid_sub) == (1, 1)
    assert _submission_snapshot(env, aid_sub, "t-sub5-post") == snap_sub

    res_post = scheduler.resolve_legacy_quarantine(
        env.conn, aid_sub, runners={"local": LocalRunner(lr_sub.state_path)},
        now=env.clock.now(),
    )
    assert res_post["classification"] == "unproven"
    assert res_post["state"] == "submitted"
    assert attempt_row(env, aid_sub)["state"] == "submitted"
    assert _slot_counts(env, aid_sub) == (0, 0)
    assert _submission_snapshot(env, aid_sub, "t-sub5-post") == snap_sub
    assert any(
        w["attempt_id"] == aid_sub and w["warning"] == "legacy-unproven"
        for w in scheduler.status(env.conn, "p1")["legacy_warnings"]
    )

    # 3) _resolve_start_error and _resolve_orphan must NOT release on legacy
    #    valid ECHILD (no scope) even though inspect() reports 'exited'.
    lr_err, aid_err, handle_err, _ = _seed_legacy_echild_attempt(
        env, tmp_path, attempt_id="att-sub5-starterr",
        account_id="acct-sub5-starterr", task_id="t-sub5-starterr",
        base_sha=head, state="reserved", intent_status="pending",
        handle_status="cancelled",
    )
    env.conn.execute(
        "UPDATE attempts SET external_handle=NULL WHERE attempt_id=?",
        (aid_err,),
    )
    scheduler._resolve_start_error(
        env.conn, lr_err, attempt_row(env, aid_err),
        RuntimeError("boom"), env.clock.now(),
    )
    assert attempt_row(env, aid_err)["state"] == "quarantined"
    assert _slot_counts(env, aid_err) == (1, 1)

    lr_orp, aid_orp, handle_orp, _ = _seed_legacy_echild_attempt(
        env, tmp_path, attempt_id="att-sub5-orphan",
        account_id="acct-sub5-orphan", task_id="t-sub5-orphan",
        base_sha=head, state="reserved", intent_status="pending",
        handle_status="cancelled",
    )
    env.conn.execute(
        "UPDATE attempts SET external_handle=NULL WHERE attempt_id=?",
        (aid_orp,),
    )
    scheduler._resolve_orphan(
        env.conn, lr_orp, attempt_row(env, aid_orp), handle_orp, env.clock.now()
    )
    assert attempt_row(env, aid_orp)["state"] == "quarantined"
    assert _slot_counts(env, aid_orp) == (1, 1)

    # 4) Live and ambiguous legacy identities (even with valid ECHILD proof):
    #    stop_attempt & reconcile quarantine and hold slots; resolve refuses!
    lr_live, aid_live, _, _ = _seed_legacy_echild_attempt(
        env, tmp_path, attempt_id="att-sub5-liveid",
        account_id="acct-sub5-liveid", task_id="t-sub5-liveid",
        base_sha=head, state="running", pid=70001, ident=("boot", "live-70001"),
        pgid=70001, handle_status="cancelled",
    )
    lr_amb, aid_amb, _, _ = _seed_legacy_echild_attempt(
        env, tmp_path, attempt_id="att-sub5-ambpgid",
        account_id="acct-sub5-ambpgid", task_id="t-sub5-ambpgid",
        base_sha=head, state="stopped", pid=99999991, ident=("boot", "dead"),
        pgid=70002, handle_status="cancelled", with_slots=False,
        task_status="closed",
    )
    with monkeypatch.context() as m:
        m.setattr(scheduler, "_read_proc_table", lambda: _ProcTable({
            70001: {"ppid": 1, "pgid": 70001, "sid": 70001, "state": "S",
                    "identity": ("boot", "live-70001")},
            70009: {"ppid": 1, "pgid": 70002, "sid": 70002, "state": "S",
                    "identity": ("boot", "other-pgid-member")},
        }))
        scheduler.stop_attempt(
            env.conn, aid_live, now=env.clock.now(), runner=lr_live
        )
        assert attempt_row(env, aid_live)["state"] == "quarantined"
        assert _slot_counts(env, aid_live) == (1, 1)

        rep_la = scheduler.reconcile(
            env.conn, {"local": LocalRunner(lr_live.state_path)},
            now=env.clock.now(), project_id="p1",
        )
        assert aid_live in rep_la["quarantined"]
        assert aid_amb in rep_la["legacy_quarantined"]
        assert aid_amb not in rep_la["legacy_unproven"]
        assert attempt_row(env, aid_live)["state"] == "quarantined"
        assert attempt_row(env, aid_amb)["state"] == "quarantined"
        assert _slot_counts(env, aid_live) == (1, 1)
        assert _slot_counts(env, aid_amb) == (1, 1)

        with pytest.raises(Conflict, match="still live"):
            scheduler.resolve_legacy_quarantine(
                env.conn, aid_live, runners={"local": lr_live},
                now=env.clock.now(),
            )
        with pytest.raises(Conflict, match="ambiguous"):
            scheduler.resolve_legacy_quarantine(
                env.conn, aid_amb, runners={"local": lr_amb},
                now=env.clock.now(),
            )

    # 5) Explicit AC-L1 legacy-unproven handling on stopped & submitted
    #    launched legacy valid ECHILD rows (no live/ambiguous identity):
    #    never represented as scope proof, never releases held slots!
    _, aid_stp_u, _, _ = _seed_legacy_echild_attempt(
        env, tmp_path, attempt_id="att-sub5-stopped-u",
        account_id="acct-sub5-stopped-u", task_id="t-sub5-stopped-u",
        base_sha=head, state="stopped", handle_status="cancelled",
        with_slots=False, task_status="closed",
    )
    lr_sub_u, aid_sub_u, _, _ = _seed_legacy_echild_attempt(
        env, tmp_path, attempt_id="att-sub5-submitted-u",
        account_id="acct-sub5-submitted-u", task_id="t-sub5-submitted-u",
        base_sha=head, state="running", handle_status="cancelled",
    )
    sha_sub_u = _push_good_to_inbox(env, seed, head, aid_sub_u)
    scheduler.submit_candidate(
        env.conn, attempt_id=aid_sub_u, candidate_sha=sha_sub_u,
        idempotency_key="k-sub5-sub-u", now=env.clock.now(), runner=lr_sub_u,
    )
    assert _slot_counts(env, aid_sub_u) == (1, 1)
    rep_u = scheduler.reconcile(
        env.conn, {"local": LocalRunner(lr_sub_u.state_path)},
        now=env.clock.now(), project_id="p1",
    )
    assert aid_stp_u in rep_u["legacy_unproven"]
    assert aid_sub_u in rep_u["legacy_unproven"]
    assert aid_stp_u not in rep_u["legacy_modern"]
    assert aid_sub_u not in rep_u["legacy_modern"]
    assert aid_sub_u not in rep_u["released"]
    assert attempt_row(env, aid_stp_u)["state"] == "stopped"
    assert attempt_row(env, aid_sub_u)["state"] == "submitted"
    assert _slot_counts(env, aid_sub_u) == (1, 1)


    # 6) Preserved modern scoped submission stop + D-58 AO spawn-lock gate.
    make_account(env, "acct-sub5-mod", grants=[("p1", "worker", "local")])
    make_task(env, "t-sub5-mod", selector=exact("acct-sub5-mod"),
              backend="local", base_sha=head)
    with tx(env.conn):
        att_m, _ = scheduler.reserve(
            env.conn, task_row(env, "t-sub5-mod"), now=env.clock.now(),
            runner_name="local",
        )
    aid_m = att_m["attempt_id"]
    env.conn.execute(
        "UPDATE attempts SET state='running', external_handle=? WHERE attempt_id=?",
        (f"local-{aid_m}", aid_m),
    )
    env.conn.execute(
        "UPDATE dispatch_intents SET status='launched' WHERE attempt_id=?",
        (aid_m,),
    )
    env.conn.execute(
        "UPDATE tasks SET status='in_progress' WHERE task_id='t-sub5-mod'"
    )
    sha_m = _push_good_to_inbox(env, seed, head, aid_m)
    lr_m, _ = _seed_local_scoped_handle(env, aid_m, scope_exit_proof=None)
    scope_m = {"obs": "live"}
    monkeypatch.setattr(
        runners, "_observe_scope_state", lambda rec: (scope_m["obs"], {})
    )
    monkeypatch.setattr(
        scheduler, "_observe_scope_state", lambda rec: (scope_m["obs"], {})
    )
    scheduler.submit_candidate(
        env.conn, attempt_id=aid_m, candidate_sha=sha_m,
        idempotency_key="k-sub5-mod", now=env.clock.now(), runner=lr_m,
    )
    assert _slot_counts(env, aid_m) == (1, 1)
    scope_m["obs"] = "gone"
    scheduler.stop_attempt(env.conn, aid_m, now=env.clock.now(), runner=lr_m)
    assert attempt_row(env, aid_m)["state"] == "submitted"
    assert _slot_counts(env, aid_m) == (0, 0)

    make_account(env, "acct-sub5-ao", grants=[("p1", "worker", "ao")])
    make_task(env, "t-sub5-ao", selector=exact("acct-sub5-ao"),
              backend="ao", base_sha=head)
    with tx(env.conn):
        ao_att, _ = scheduler.reserve(
            env.conn, task_row(env, "t-sub5-ao"), now=env.clock.now(),
            runner_name="ao",
        )
    ao_id = ao_att["attempt_id"]
    env.conn.execute(
        "UPDATE attempts SET state='running', runner='ao' WHERE attempt_id=?",
        (ao_id,),
    )
    env.conn.execute(
        "INSERT INTO ao_spawn_lock (project_id, attempt_id, claimed_at)"
        " VALUES ('p1', ?, '0')", (ao_id,),
    )
    with pytest.raises(Conflict, match="ao resolve"):
        scheduler.submit_candidate(
            env.conn, attempt_id=ao_id, candidate_sha=head,
            idempotency_key="k-sub5-ao", now=env.clock.now(),
        )


@pytest.mark.integration
def test_ac_sub5_integration_legacy_echild_and_live_ambiguous_stop_and_restart_cli(
        env, tmp_path, monkeypatch, capsys):
    """AC-SUB5 integration: real LocalRunner, real subprocesses, and real CLI
    `attempt stop`, top-level `reconcile`, `run start`, and `run status` verify:
    1. Pre-submission legacy valid ECHILD (no scope) quarantines on stop and
       stays quarantined across restart/reconcile, blocking queued work until
       explicit AC-L1 resolve_legacy_quarantine marks legacy-unproven.
    2. Real live descendant in recorded PGID (even with valid ECHILD proof and
       dead supervisor PID) and ambiguous corrupt proof both quarantine across
       stop and restart/reconcile on pre-submit and post-submit rows, keep
       receipt/SHA/verdict/fence/task status intact, refuse resolution until
       dead/non-ambiguous, and preserve explicit AC-L1 legacy-unproven status.
    3. runner=NULL on backend='local' during CLI reconcile uses LocalRunner
       (not FakeRunner), and modern scoped submission stop + AO gates still hold."""
    if _BWRAP is None:
        monkeypatch.setenv("SCOPEPILOT_VERIFIER_SANDBOX", "off")
    canon, head, seed = _canonical(env, suffix="sub5-integ")
    scheduler.ensure_worker_slots(env.conn, 10)
    verifier.define_check(
        env.conn, project_id="p1", check_id="pytest-canary", version=1,
        argv=CANARY_CHECK, repo_path=canon, now=env.clock.now(),
    )

    def cli(*args):
        rc = cli_main(["--data-dir", env.data_dir, *args])
        out = capsys.readouterr()
        assert rc == 0, f"{args}: rc={rc}\n{out.err}\n{out.out}"
        return json.loads(out.out)

    # 1) Pre-submission valid ECHILD with no scope: CLI stop -> quarantine,
    #    restart reconcile -> still quarantined, explicit AC-L1 resolve ->
    #    legacy-unproven in real CLI run status, then queued task starts.
    lr, aid_pre, _, _ = _seed_legacy_echild_attempt(
        env, tmp_path, attempt_id="att-s5i-pre", account_id="acct-s5i-pre",
        task_id="t-s5i-pre", base_sha=head, state="running",
        handle_status="cancelled", runner_col=None,
    )
    make_task(env, "t-s5i-next", selector=exact("acct-s5i-pre"),
              backend="local", base_sha=head)
    capsys.readouterr()

    stop_res = cli("attempt", "stop", "--id", aid_pre)
    assert stop_res == {"attempt_id": aid_pre, "state": "stopped"}
    assert attempt_row(env, aid_pre)["state"] == "quarantined"
    assert _slot_counts(env, aid_pre) == (1, 1)

    conn_restart = connect(env.data_dir)
    try:
        rec1 = cli("reconcile")
        assert aid_pre in rec1["quarantined"]
        assert aid_pre not in rec1["released"]
        assert attempt_row(env, aid_pre)["state"] == "quarantined"
        assert _slot_counts(env, aid_pre) == (1, 1)

        blocked = cli("run", "start", "--project", "p1")
        assert blocked["launched"] == []
        assert ["t-s5i-next", "capacity-full"] in blocked["waiting"]

        resolved = scheduler.resolve_legacy_quarantine(
            conn_restart, aid_pre,
            runners={"local": LocalRunner(lr.state_path)},
            now=env.clock.now(),
        )
        assert resolved["classification"] == "unproven"
        assert resolved["state"] == "stopped"
        assert _slot_counts(env, aid_pre) == (0, 0)

        st_out = cli("run", "status", "--project", "p1")
        assert any(
            w["attempt_id"] == aid_pre and w["warning"] == "legacy-unproven"
            for w in st_out["legacy_warnings"]
        )
    finally:
        conn_restart.close()

    # 2) Real live separate-session child in recorded PGID + valid ECHILD proof
    #    (no scope) on BOTH pre-submit and post-submit attempts + stopped row +
    #    ambiguous corrupt-proof row.
    ignore_term = (
        "import signal,time;"
        "signal.signal(signal.SIGTERM, signal.SIG_IGN);"
        "time.sleep(60)"
    )
    live_pre = subprocess.Popen(
        [sys.executable, "-c", ignore_term], start_new_session=True
    )
    live_sub = subprocess.Popen(
        [sys.executable, "-c", ignore_term], start_new_session=True
    )
    try:
        pgid_pre = os.getpgid(live_pre.pid)
        ident_pre = _proc_identity(live_pre.pid)
        pgid_sub = os.getpgid(live_sub.pid)

        live_pre_member = {
            str(live_pre.pid): {
                "ppid": 1, "pgid": pgid_pre, "sid": pgid_pre,
                "identity": list(ident_pre),
            }
        }
        _, aid_live_pre, _, _ = _seed_legacy_echild_attempt(
            env, tmp_path, attempt_id="att-s5i-livepre",
            account_id="acct-s5i-livepre", task_id="t-s5i-livepre",
            base_sha=head, state="running", pid=99999992,
            ident=("boot-dead", "2"), pgid=pgid_pre,
            handle_status="cancelled", tree_members=live_pre_member,
        )
        lr_post, aid_live_sub, _, _ = _seed_legacy_echild_attempt(
            env, tmp_path, attempt_id="att-s5i-livesub",
            account_id="acct-s5i-livesub", task_id="t-s5i-livesub",
            base_sha=head, state="running", pid=99999993,
            ident=("boot-dead", "3"), pgid=pgid_sub,
            handle_status="cancelled", checks=["pytest-canary@1"],
            criteria=["AC-add"],
        )
        sha_live_sub = _push_good_to_inbox(env, seed, head, aid_live_sub)
        cli("attempt", "submit", "--id", aid_live_sub,
            "--candidate", sha_live_sub, "--idempotency-key", "k-s5i-sub")
        assert _slot_counts(env, aid_live_sub) == (1, 1)
        ver_live = cli("submission", "verify", "--attempt", aid_live_sub,
                       "--project", "p1")
        assert ver_live["problems"] == []
        cli("gate", "verdict", "--review-job", "rj-s5i", "--gate", "task",
            "--project", "p1", "--subject", "t-s5i-livesub-r1",
            "--criteria-rev", "1", "--verdict", "PASS",
            "--candidate-sha", sha_live_sub,
            "--evidence", json.dumps({"AC-add": ver_live["check_results"]}))
        snap_live_sub = _submission_snapshot(env, aid_live_sub, "t-s5i-livesub")

        _, aid_stopped_echild, _, _ = _seed_legacy_echild_attempt(
            env, tmp_path, attempt_id="att-s5i-stpu",
            account_id="acct-s5i-stpu", task_id="t-s5i-stpu",
            base_sha=head, state="stopped", handle_status="cancelled",
            with_slots=False, task_status="closed",
        )
        _, aid_amb_corrupt, _, proof_corrupt = _seed_legacy_echild_attempt(
            env, tmp_path, attempt_id="att-s5i-ambcor",
            account_id="acct-s5i-ambcor", task_id="t-s5i-ambcor",
            base_sha=head, state="stopped", handle_status="cancelled",
            with_slots=False, task_status="closed",
        )
        proof_corrupt.write_text("{corrupt-echild-json")

        # Stop pre-submit and post-submit legacy attempts -> both quarantine.
        cli("attempt", "stop", "--id", aid_live_pre)
        cli("attempt", "stop", "--id", aid_live_sub)
        assert attempt_row(env, aid_live_pre)["state"] == "quarantined"
        assert attempt_row(env, aid_live_sub)["state"] == "quarantined"
        assert _slot_counts(env, aid_live_pre) == (1, 1)
        assert _slot_counts(env, aid_live_sub) == (1, 1)
        assert _submission_snapshot(env, aid_live_sub, "t-s5i-livesub") == snap_live_sub

        # Restart reconcile via real CLI: keeps pre/post quarantined, quarantines
        # corrupt ambiguous row, and marks clean stopped ECHILD as legacy-unproven
        # (never legacy_modern, never released).
        rec2 = cli("reconcile")
        assert aid_live_pre in rec2["quarantined"]
        assert aid_live_sub in rec2["quarantined"]
        assert aid_amb_corrupt in rec2["legacy_quarantined"]
        assert aid_stopped_echild in rec2["legacy_unproven"]
        assert rec2["legacy_modern"] == []
        assert aid_live_pre not in rec2["released"]
        assert aid_live_sub not in rec2["released"]
        assert _slot_counts(env, aid_live_pre) == (1, 1)
        assert _slot_counts(env, aid_live_sub) == (1, 1)
        assert _slot_counts(env, aid_amb_corrupt) == (1, 1)
        assert _submission_snapshot(env, aid_live_sub, "t-s5i-livesub") == snap_live_sub

        # Live/ambiguous identities refuse resolution while alive/corrupt.
        restarted_lr = LocalRunner(lr_post.state_path)
        with pytest.raises(Conflict, match="still live"):
            scheduler.resolve_legacy_quarantine(
                env.conn, aid_live_pre, runners={"local": restarted_lr},
                now=env.clock.now(),
            )
        with pytest.raises(Conflict, match="ambiguous"):
            scheduler.resolve_legacy_quarantine(
                env.conn, aid_live_sub, runners={"local": restarted_lr},
                now=env.clock.now(),
            )
        with pytest.raises(Conflict, match="ambiguous"):
            scheduler.resolve_legacy_quarantine(
                env.conn, aid_amb_corrupt, runners={"local": restarted_lr},
                now=env.clock.now(),
            )

        # After live child exits, explicit AC-L1 resolution restores 'submitted',
        # preserves submission/verdict/fence/task status, records legacy-unproven,
        # and integration still succeeds.
        live_sub.kill()
        live_sub.wait(timeout=5)
        res_live_sub = scheduler.resolve_legacy_quarantine(
            env.conn, aid_live_sub, runners={"local": restarted_lr},
            now=env.clock.now(),
        )
        assert res_live_sub["classification"] == "unproven"
        assert res_live_sub["state"] == "submitted"
        assert _slot_counts(env, aid_live_sub) == (0, 0)
        assert _submission_snapshot(env, aid_live_sub, "t-s5i-livesub") == snap_live_sub
        staged = promotion.integrate(
            env.conn, canon=canon,
            workdirs_dir=os.path.join(env.data_dir, "workdirs"),
            project_id="p1", task_id="t-s5i-livesub", task_revision=1, now=1.0,
        )
        assert staged == sha_live_sub

        st_final = cli("run", "status", "--project", "p1")
        warn_map = {w["attempt_id"]: w["warning"]
                    for w in st_final["legacy_warnings"]}
        assert warn_map[aid_stopped_echild] == "legacy-unproven"
        assert warn_map[aid_live_sub] == "legacy-unproven"
        assert warn_map[aid_amb_corrupt] == "legacy-ambiguous-evidence-quarantined"
    finally:
        for proc in (live_pre, live_sub):
            try:
                proc.kill()
            except ProcessLookupError:
                pass
            proc.wait(timeout=5)
