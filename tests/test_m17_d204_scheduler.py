"""M17/D-204 scheduler trust-boundary corrections."""

import json
import os
import shutil
import stat
import time

import pytest

from scopepilot import accounts, gitops, scheduler
from scopepilot.cli import main as cli_main
from scopepilot.db import tx
from scopepilot.runners import FakeRunner, LocalRunner

from helpers import (attempt_row, exact, free_account_slots, make_account,
                     make_task, task_row)

BWRAP = shutil.which("bwrap")
requires_bwrap = pytest.mark.skipif(
    BWRAP is None, reason="real bwrap integration requires bwrap")


def _canonical(env, project_id="p1"):
    canon = gitops.init_canonical(os.path.join(env.data_dir, "repos"),
                                  project_id)
    seed = str(env.tmp_path / "seed-d204")
    gitops.git("clone", canon, seed)
    with open(os.path.join(seed, "README.md"), "w") as f:
        f.write("base\n")
    gitops.git("add", "-A", cwd=seed)
    gitops.git("-c", "user.email=t@t", "-c", "user.name=t",
               "commit", "-m", "seed", cwd=seed)
    head = gitops.git("rev-parse", "HEAD", cwd=seed)
    gitops.git("fetch", seed, "HEAD:refs/heads/staging", cwd=canon)
    return canon, head


def _commit_candidate(workdir, name="candidate.txt"):
    with open(os.path.join(workdir, name), "w") as f:
        f.write("candidate\n")
    gitops.git("add", "-A", cwd=workdir)
    gitops.git("-c", "user.email=t@t", "-c", "user.name=t",
               "commit", "-m", "candidate", cwd=workdir)
    return gitops.git("rev-parse", "HEAD", cwd=workdir)


def _local_account(env, account_id, launcher, *, rw_paths=()):
    accounts.enroll(env.conn, account_id=account_id, provider="prov",
                    harness="har", alias=account_id, owner="owner",
                    capacity=1, sandbox_rw_paths=list(rw_paths),
                    now=env.clock.now())
    accounts.verify(env.conn, account_id, assurance="provider-verified",
                    verification_type="canary", now=env.clock.now())
    accounts.grant(env.conn, account_id, "p1", "worker", "local")
    env.conn.execute(
        "UPDATE accounts SET launcher=? WHERE account_id=?",
        (launcher, account_id))


@pytest.mark.unit
def test_ac_h1_unit_mirror_command_is_canonical_hookless_fetch(
        env, monkeypatch):
    """AC-H1: the coordinator mirror runs in canonical, passes the exact
    hookless fetch form, and never uses the worker inbox as cwd/GIT_DIR."""
    inbox = os.path.join(env.data_dir, "inbox", "att-unit.git")
    canon = os.path.join(env.data_dir, "repos", "p1.git")
    os.makedirs(inbox)
    os.makedirs(canon)
    calls = []

    def fake_git(*args, cwd=None, _stdin=None):
        calls.append((args, cwd))
        return ""

    monkeypatch.setattr(gitops, "git", fake_git)
    scheduler._mirror_attempt_inbox(
        env.conn, {"attempt_id": "att-unit", "project_id": "p1"})

    refspec = ("+refs/scopepilot/attempts/att-unit/*:"
               "refs/scopepilot/attempts/att-unit/*")
    assert calls == [((
        "-C", canon, "-c", "core.hooksPath=/dev/null",
        "fetch", "--no-tags", inbox, refspec), None)]
    assert calls[0][1] != inbox
    assert "--git-dir" not in calls[0][0]


@pytest.mark.integration
def test_ac_h1_integration_hostile_inbox_hooks_never_run_and_candidate_lands(
        env, tmp_path):
    """AC-H1 integration: plant worker-controlled hook executables in the
    inbox, mirror a real candidate through submit_candidate, and prove no
    hook marker appears while the candidate reaches canonical."""
    canon, head = _canonical(env)
    make_account(env, "acct-hooks", grants=[("p1", "worker", "fake")])
    make_task(env, "t1", selector=exact("acct-hooks"), backend="fake",
              base_sha=head)
    out = scheduler.dispatch_pass(env.conn, "p1", {"fake": env.runner},
                                  now=env.clock.now())
    [attempt_id] = out["launched"]
    workdir = os.path.join(env.data_dir, "workdirs", attempt_id)
    inbox = os.path.join(env.data_dir, "inbox", f"{attempt_id}.git")
    sha = _commit_candidate(workdir)
    ref = f"refs/scopepilot/attempts/{attempt_id}/candidate"

    # Simulate the sandboxed worker boundary: the ref exists only in the
    # inbox. Hooks are planted afterwards so this setup itself cannot run
    # them; the assertion below covers the coordinator mirror.
    os.remove(os.path.join(inbox, "hooks", "pre-receive"))
    gitops.git("-c", "core.hooksPath=/dev/null", "push", inbox,
               f"HEAD:{ref}", cwd=workdir)
    assert gitops.rev_parse_or_none(canon, ref) is None

    marker = tmp_path / "hook-executed"
    hook_body = f"#!/bin/sh\necho hooked >> {marker}\n"
    for name in (
            "pre-push", "post-update", "reference-transaction",
            "pre-receive", "update", "post-receive", "post-checkout",
            "post-merge", "pre-auto-gc", "pre-fetch", "post-fetch"):
        hook = os.path.join(inbox, "hooks", name)
        with open(hook, "w") as f:
            f.write(hook_body)
        os.chmod(hook, stat.S_IRWXU)
    # The destination-side reference-transaction hook is real and would
    # run on this fetch if the mandated hooksPath suppression were lost.
    canonical_rt = os.path.join(canon, "hooks", "reference-transaction")
    with open(canonical_rt, "w") as f:
        f.write(hook_body)
    os.chmod(canonical_rt, stat.S_IRWXU)

    scheduler.submit_candidate(
        env.conn, attempt_id=attempt_id, candidate_sha=sha,
        idempotency_key="d204-hooks", now=env.clock.now())

    assert not marker.exists()
    assert gitops.git("rev-parse", ref, cwd=canon) == sha
    assert gitops.git("cat-file", "-e", f"{sha}:candidate.txt",
                      cwd=canon) == ""


@pytest.mark.integration
def test_ac_h2_integration_host_prereceive_bridge_accepts_existing_object_refs(
        env):
    """AC-H2 compatibility: the host pre-receive bridge still mirrors a
    first push and a second ref naming an object the inbox already has —
    the no-new-objects case must not fall back to git inside the inbox."""
    canon, head = _canonical(env)
    make_account(env, "acct-bridge", grants=[("p1", "worker", "fake")])
    make_task(env, "t1", selector=exact("acct-bridge"), backend="fake",
              base_sha=head)
    out = scheduler.dispatch_pass(env.conn, "p1", {"fake": env.runner},
                                  now=env.clock.now())
    [attempt_id] = out["launched"]
    workdir = os.path.join(env.data_dir, "workdirs", attempt_id)
    sha = _commit_candidate(workdir)
    prefix = f"refs/scopepilot/attempts/{attempt_id}"

    gitops.git("push", "origin", f"HEAD:{prefix}/candidate", cwd=workdir)
    gitops.git("push", "origin", f"HEAD:{prefix}/checkpoint", cwd=workdir)

    assert gitops.git("rev-parse", f"{prefix}/candidate", cwd=canon) == sha
    assert gitops.git("rev-parse", f"{prefix}/checkpoint", cwd=canon) == sha


@pytest.mark.unit
def test_ac_s1_unit_local_cancel_observes_slots_before_release(env, monkeypatch):
    """AC-S1 ordering: LocalRunner.cancel runs while the attempt still
    owns both reservation slot rows; only afterwards may stop release them."""
    make_account(env, "acct-stop-order",
                 grants=[("p1", "worker", "local")])
    make_task(env, "t1", selector=exact("acct-stop-order"), backend="local")
    with tx(env.conn):
        att, reason = scheduler.reserve(
            env.conn, task_row(env, "t1"), now=env.clock.now(),
            runner_name="local")
    assert reason is None
    attempt_id = att["attempt_id"]
    env.conn.execute(
        "UPDATE attempts SET state='running', external_handle=?"
        " WHERE attempt_id=?", ("local-handle", attempt_id))
    seen = []

    class OrderedRunner(FakeRunner):
        def __init__(self):
            super().__init__(os.path.join(env.data_dir, "ordered-runner.json"))
            self.dead = False
            self._save({"handles": {"local-handle": {
                "attempt_id": attempt_id, "scope_unit": f"sp-att-{attempt_id}.scope",
                "status": "running",
            }}})

        def _slots_bound(self):
            account_bound = env.conn.execute(
                "SELECT 1 FROM account_slots WHERE attempt_id=?",
                (attempt_id,)).fetchone()
            worker_bound = env.conn.execute(
                "SELECT 1 FROM worker_slots WHERE attempt_id=?",
                (attempt_id,)).fetchone()
            assert account_bound is not None
            assert worker_bound is not None

        def cancel(self, handle):
            seen.append(("cancel", handle))
            self._slots_bound()
            self.dead = True
            super().cancel(handle)

        def inspect(self, handle):
            seen.append(("inspect", handle))
            self._slots_bound()
            return {"status": "exited" if self.dead else "running"}

    runner = OrderedRunner()
    observations = []

    def observe_scope(record):
        runner._slots_bound()
        assert record["attempt_id"] == attempt_id
        state = "gone" if runner.dead else "live"
        observations.append(state)
        return state, {}

    monkeypatch.setattr(scheduler, "_observe_scope_state", observe_scope)
    scheduler.stop_attempt(env.conn, attempt_id, now=env.clock.now(),
                           runner=runner)

    assert seen == [("cancel", "local-handle"),
                    ("inspect", "local-handle"),
                    ("inspect", "local-handle")]
    assert observations and all(state == "gone" for state in observations)
    assert attempt_row(env, attempt_id)["state"] == "stopped"
    assert free_account_slots(env, "acct-stop-order") == 1
    assert env.conn.execute(
        "SELECT COUNT(*) FROM worker_slots WHERE attempt_id IS NULL"
    ).fetchone()[0] == 2


@pytest.mark.unit
def test_ac_s1_unit_cancel_failure_quarantines_without_release(env):
    """AC-S1 fail-closed path: a local cancel error is ambiguous, so the
    attempt is quarantined and both reservation slots stay bound."""
    make_account(env, "acct-stop-fail",
                 grants=[("p1", "worker", "local")])
    make_task(env, "t1", selector=exact("acct-stop-fail"), backend="local")
    with tx(env.conn):
        att, reason = scheduler.reserve(
            env.conn, task_row(env, "t1"), now=env.clock.now(),
            runner_name="local")
    assert reason is None
    attempt_id = att["attempt_id"]
    env.conn.execute(
        "UPDATE attempts SET state='running', external_handle=?"
        " WHERE attempt_id=?", ("local-handle", attempt_id))
    seen = []

    class FailingRunner:
        def cancel(self, handle):
            seen.append(handle)
            raise RuntimeError("cancel io failed")

    scheduler.stop_attempt(env.conn, attempt_id, now=env.clock.now(),
                           runner=FailingRunner())

    assert seen == ["local-handle"]
    assert attempt_row(env, attempt_id)["state"] == "quarantined"
    assert env.conn.execute(
        "SELECT COUNT(*) FROM account_slots WHERE attempt_id=?",
        (attempt_id,)).fetchone()[0] == 1
    assert env.conn.execute(
        "SELECT COUNT(*) FROM worker_slots WHERE attempt_id=?",
        (attempt_id,)).fetchone()[0] == 1
    assert task_row(env, "t1")["status"] == "reserved"


def _quarantined_slot_counts(env, attempt_id):
    return (env.conn.execute(
        "SELECT COUNT(*) FROM account_slots WHERE attempt_id=?",
        (attempt_id,)).fetchone()[0], env.conn.execute(
        "SELECT COUNT(*) FROM worker_slots WHERE attempt_id=?",
        (attempt_id,)).fetchone()[0])


@pytest.mark.unit
def test_ac_s1_unit_absent_handle_quarantines_without_cancel(env):
    """AC-S1 regression: a local attempt with no bound handle has no
    cancellation proof at all; stop must not release its slots."""
    make_account(env, "acct-stop-nohandle",
                 grants=[("p1", "worker", "local")])
    make_task(env, "t1", selector=exact("acct-stop-nohandle"),
              backend="local")
    with tx(env.conn):
        att, reason = scheduler.reserve(
            env.conn, task_row(env, "t1"), now=env.clock.now(),
            runner_name="local")
    assert reason is None
    attempt_id = att["attempt_id"]
    env.conn.execute(
        "UPDATE attempts SET state='waiting_decision', external_handle=NULL"
        " WHERE attempt_id=?", (attempt_id,))

    class MustNotCancel:
        def cancel(self, handle):
            raise AssertionError("no handle exists to cancel")

    scheduler.stop_attempt(env.conn, attempt_id, now=env.clock.now(),
                           runner=MustNotCancel())

    assert attempt_row(env, attempt_id)["state"] == "quarantined"
    assert _quarantined_slot_counts(env, attempt_id) == (1, 1)


@pytest.mark.unit
def test_ac_s1_unit_missing_runner_quarantines_without_release(env):
    """AC-S1 regression: without a usable local runner there is no way
    to prove cancellation, so the reservation stays quarantined."""
    make_account(env, "acct-stop-norunner",
                 grants=[("p1", "worker", "local")])
    make_task(env, "t1", selector=exact("acct-stop-norunner"),
              backend="local")
    with tx(env.conn):
        att, reason = scheduler.reserve(
            env.conn, task_row(env, "t1"), now=env.clock.now(),
            runner_name="local")
    assert reason is None
    attempt_id = att["attempt_id"]
    env.conn.execute(
        "UPDATE attempts SET state='running', external_handle=?"
        " WHERE attempt_id=?", ("local-handle", attempt_id))

    scheduler.stop_attempt(env.conn, attempt_id, now=env.clock.now(),
                           runner=object())

    assert attempt_row(env, attempt_id)["state"] == "quarantined"
    assert _quarantined_slot_counts(env, attempt_id) == (1, 1)


@pytest.mark.unit
def test_ac_s1_unit_gone_runner_record_is_not_death_evidence(env):
    """AC-S1 regression: inspect()='gone' means the runner lost or never
    had the handle record; it is ambiguity, never proof the worker died."""
    make_account(env, "acct-stop-gone",
                 grants=[("p1", "worker", "local")])
    make_task(env, "t1", selector=exact("acct-stop-gone"), backend="local")
    with tx(env.conn):
        att, reason = scheduler.reserve(
            env.conn, task_row(env, "t1"), now=env.clock.now(),
            runner_name="local")
    assert reason is None
    attempt_id = att["attempt_id"]
    env.conn.execute(
        "UPDATE attempts SET state='running', external_handle=?"
        " WHERE attempt_id=?", ("local-missing", attempt_id))
    seen = []

    class MissingRecordRunner:
        def cancel(self, handle):
            seen.append(handle)

        def inspect(self, handle):
            return {"status": "gone"}

    scheduler.stop_attempt(env.conn, attempt_id, now=env.clock.now(),
                           runner=MissingRecordRunner())

    assert seen == ["local-missing"]
    assert attempt_row(env, attempt_id)["state"] == "quarantined"
    assert _quarantined_slot_counts(env, attempt_id) == (1, 1)


@pytest.mark.unit
def test_ac_s1_unit_cancel_proof_timeout_quarantines_without_release(
        env, monkeypatch):
    """AC-S1 bound: a worker that never reaches terminal evidence inside
    the bounded proof window keeps its quarantined reservation."""
    monkeypatch.setattr(scheduler, "_LOCAL_STOP_TIMEOUT_S", 0.05)
    monkeypatch.setattr(scheduler, "_LOCAL_STOP_POLL_S", 0.005)
    make_account(env, "acct-stop-timeout",
                 grants=[("p1", "worker", "local")])
    make_task(env, "t1", selector=exact("acct-stop-timeout"),
              backend="local")
    with tx(env.conn):
        att, reason = scheduler.reserve(
            env.conn, task_row(env, "t1"), now=env.clock.now(),
            runner_name="local")
    assert reason is None
    attempt_id = att["attempt_id"]
    env.conn.execute(
        "UPDATE attempts SET state='running', external_handle=?"
        " WHERE attempt_id=?", ("local-hanging", attempt_id))

    class HangingRunner:
        def cancel(self, handle):
            pass

        def inspect(self, handle):
            return {"status": "running"}

    started = time.monotonic()
    scheduler.stop_attempt(env.conn, attempt_id, now=env.clock.now(),
                           runner=HangingRunner())

    assert time.monotonic() - started < 1.0
    assert attempt_row(env, attempt_id)["state"] == "quarantined"
    assert _quarantined_slot_counts(env, attempt_id) == (1, 1)


@pytest.mark.integration
@requires_bwrap
def test_ac_s1_integration_attempt_stop_kills_real_local_worker(
        env, tmp_path, capsys):
    """AC-S1 integration: dispatch a real sandboxed local worker, stop the
    attempt through the CLI, and prove the worker and supervisor are dead
    while the reservation slots have been released."""
    canon, head = _canonical(env)
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    worker = evidence / "worker.sh"
    worker.write_text(
        "#!/bin/sh\n"
        f"echo started > {evidence}/worker-started\n"
        "i=0\n"
        f"while :; do i=$((i+1)); echo $i >> {evidence}/heartbeat;"
        " sleep 0.1; done\n")
    worker.chmod(0o755)
    _local_account(env, "acct-stop-real", str(worker),
                   rw_paths=[str(evidence)])
    make_task(env, "t1", selector=exact("acct-stop-real"), backend="local",
              base_sha=head)
    runner = LocalRunner(os.path.join(env.data_dir, "local-runner.json"))

    out = scheduler.dispatch_pass(env.conn, "p1", {"local": runner},
                                  now=env.clock.now())
    [attempt_id] = out["launched"]
    handle = f"local-{attempt_id}"
    started = evidence / "worker-started"
    deadline = time.monotonic() + 10
    while not started.exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    assert started.exists(), "worker did not start"
    assert runner.inspect(handle)["status"] == "running"
    heartbeat = evidence / "heartbeat"
    assert heartbeat.exists() and heartbeat.read_text().strip()

    rc = cli_main(["--data-dir", env.data_dir, "attempt", "stop",
                   "--id", attempt_id])
    assert rc == 0
    capsys.readouterr()

    # No post-release polling: the CLI return is the release boundary, so
    # trustworthy supervisor death evidence must already be visible here.
    assert runner.inspect(handle)["status"] == "exited"
    assert attempt_row(env, attempt_id)["state"] == "stopped"
    assert free_account_slots(env, "acct-stop-real") == 1
    assert env.conn.execute(
        "SELECT COUNT(*) FROM worker_slots WHERE attempt_id IS NULL"
    ).fetchone()[0] == 2

    before = len(heartbeat.read_text().splitlines())
    time.sleep(0.45)
    after = len(heartbeat.read_text().splitlines())
    assert after == before, "worker heartbeat continued after attempt stop"


@pytest.mark.unit
def test_ac_c1_unit_invalid_present_cwd_rejected_before_runner_start(
        env, tmp_path, monkeypatch):
    """AC-C1: scheduler-side validation rejects a present invalid cwd
    before runner.start and leaves no scheduler launch-intent file."""
    make_account(env, "acct-bad-cwd-unit",
                 grants=[("p1", "worker", "local")])
    make_task(env, "t1", selector=exact("acct-bad-cwd-unit"),
              backend="local")
    with tx(env.conn):
        att, reason = scheduler.reserve(
            env.conn, task_row(env, "t1"), now=env.clock.now(),
            runner_name="local")
    assert reason is None
    attempt_id = att["attempt_id"]
    monkeypatch.setattr(scheduler, "_attempt_workspace",
                        lambda conn, attempt: str(tmp_path / "missing"))

    class SpyRunner:
        def start(self, packet):
            raise AssertionError("runner.start must not be invoked")

    assert scheduler.launch(env.conn, SpyRunner(), att,
                            now=env.clock.now()) is None
    assert attempt_row(env, attempt_id)["state"] == "failed"
    assert not os.path.exists(
        os.path.join(env.data_dir, "launch-intents", f"{attempt_id}.json"))


@pytest.mark.integration
def test_ac_c1_integration_invalid_present_cwd_cli_dispatch_clears_intents(
        env, tmp_path, monkeypatch, capsys):
    """AC-C1 integration: a present invalid cwd crossing the scheduler/CLI
    dispatch boundary is rejected before spawn, no launcher marker appears,
    and both scheduler and runner start-intent residue are cleared."""
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    worker = evidence / "worker.sh"
    worker.write_text(
        "#!/bin/sh\n"
        f"echo ran > {evidence}/ran\n")
    worker.chmod(0o755)
    _local_account(env, "acct-bad-cwd", str(worker))
    make_task(env, "t1", selector=exact("acct-bad-cwd"), backend="local")
    missing = str(tmp_path / "missing-cwd")
    monkeypatch.setattr(scheduler, "_attempt_workspace",
                        lambda conn, attempt: missing)

    rc = cli_main(["--data-dir", env.data_dir, "run", "start",
                   "--project", "p1"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)

    assert out["launched"] == []
    assert ["t1", "launch-failed"] in out["waiting"]
    att = env.conn.execute(
        "SELECT * FROM attempts WHERE task_id='t1'").fetchone()
    assert att is not None
    attempt_id = att["attempt_id"]
    assert att["state"] == "failed"
    assert att["external_handle"] is None
    assert not (evidence / "ran").exists()
    assert not os.path.exists(
        os.path.join(env.data_dir, "launch-intents", f"{attempt_id}.json"))
    assert not os.path.exists(
        os.path.join(env.data_dir, "local-runner.json.intents",
                     f"{attempt_id}.json"))
    intent = env.conn.execute(
        "SELECT status FROM dispatch_intents WHERE attempt_id=?",
        (attempt_id,)).fetchone()
    assert intent["status"] == "abandoned"
    assert task_row(env, "t1")["status"] == "eligible"
