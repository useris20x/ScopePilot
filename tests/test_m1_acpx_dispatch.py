"""M1 integration regression: scheduler dispatch → AcpxRunner with a fake
``acpx`` process harness.

Before the fix, ``scheduler.launch`` sent a packet without ``account_id``,
an absolute ``cwd`` or a ``prompt``, so ``AcpxRunner.start`` refused every
enrolled acpx task and the coordinator could never start one. These tests
pin the launch contract end to end: the selected account, the isolated
per-attempt workspace as absolute ``--cwd``, the bound contract fields in
prompt/wire packet, push-namespace isolation, fencing/launch race safety,
ambiguous-start quarantine and fail-closed behavior.
"""
import json
import os
import subprocess

import pytest

from scopepilot import gitops, scheduler
from scopepilot.db import connect, tx
from scopepilot.runners import AcpxRunner, FakeRunner, _pid_alive
from helpers import (attempt_row, exact, free_account_slots, make_account,
                     make_task, task_row)
from test_acpx_runner import (FAKE_ENV, metas, wait_status,
                              write_fake_acpx)

pytestmark = pytest.mark.integration

GRANT_ACPX = ("p1", "worker", "acpx")
GRANT_FAKE = ("p1", "worker", "fake")


def _canon(env, project_id="p1"):
    """Canonical repo under the coordinator data dir, mirroring cli.py's
    <data>/repos/<project>.git convention, with one seeded commit on
    staging. Returns (canon_path, head_sha)."""
    repos = os.path.join(env.data_dir, "repos")
    canon = gitops.init_canonical(repos, project_id)
    seed = str(env.tmp_path / f"seed-{project_id}")
    gitops.git("clone", canon, seed)
    with open(os.path.join(seed, "README.md"), "w") as f:
        f.write("x\n")
    gitops.git("add", "-A", cwd=seed)
    gitops.git("-c", "user.email=t@t", "-c", "user.name=t",
               "commit", "-m", "seed", cwd=seed)
    head = gitops.git("rev-parse", "HEAD", cwd=seed)
    # coordinator-side ref write (update hook only gates pushes)
    gitops.git("fetch", seed, "HEAD:refs/heads/staging", cwd=canon)
    return canon, head


def _acpx(env, capture, cls=AcpxRunner, **fake_kw):
    """AcpxRunner on the cli.py profile-dir convention with a fake acpx
    binary that records argv/env/cwd/HOME into ``capture``."""
    fake = write_fake_acpx(env.tmp_path / "bin" / "acpx", **fake_kw)
    return cls(os.path.join(env.data_dir, "profiles", "acpx"),
               acpx_path=fake,
               extra_env={"ACPX_FAKE_CAPTURE": str(capture)},
               env_allowlist=FAKE_ENV)


def _only_attempt(env):
    return env.conn.execute("SELECT * FROM attempts").fetchone()


def _wire_packet(capture):
    [env_file] = capture.glob("*.prompt.env")
    return json.loads(next(
        l for l in env_file.read_text().splitlines()
        if l.startswith("SCOPEPILOT_PACKET=")).split("=", 1)[1])


def test_dispatch_launches_acpx_attempt(env, tmp_path):
    """End to end: eligible acpx task → reserve → packet → running child
    with the bound account, per-attempt absolute cwd, the approved task
    instruction in the prompt and the deadline in the bound packet."""
    canon, head = _canon(env)
    make_account(env, "acct-m1", grants=[GRANT_ACPX])
    make_task(env, "t1", selector=exact("acct-m1"), backend="acpx",
              base_sha=head, allowed_paths=["src/"], checks=["pytest"],
              criteria=["C-1", "C-2"])
    env.conn.execute(
        "UPDATE projects SET outcome='ship the working slice',"
        " policy='{\"attempt_seconds_limit\": 600}'"
        " WHERE project_id='p1'")
    capture = tmp_path / "capture"
    capture.mkdir()
    runner = _acpx(env, capture)

    out = scheduler.dispatch_pass(env.conn, "p1", {"acpx": runner},
                                  now=env.clock.now())
    [attempt_id] = out["launched"]
    att = attempt_row(env, attempt_id)
    assert att["account_id"] == "acct-m1"         # selector-bound account
    assert att["state"] == "running"
    assert att["runner"] == "acpx"
    assert att["external_handle"] == f"acpx-{attempt_id}"
    assert att["deadline_at"] == env.clock.now() + 600
    assert task_row(env, "t1")["status"] == "in_progress"

    # the spawned child got the pinned agent, the attempt session and the
    # isolated per-attempt clone as its absolute working directory
    wait_status(runner, att["external_handle"])
    [meta] = metas(capture, "prompt")
    assert meta["agent"] == "opencode"
    assert meta["session"] == f"sp-acct-m1-{attempt_id}"
    workdir = os.path.realpath(
        os.path.join(env.data_dir, "workdirs", attempt_id))
    assert meta["cwd_opt"] == workdir == meta["pwd"]
    assert os.path.isabs(meta["cwd_opt"])
    assert os.path.isdir(os.path.join(workdir, ".git"))
    assert meta["home"] == os.path.join(
        env.data_dir, "profiles", "acpx", "acct-m1", "home")
    assert runner.collect(att["external_handle"])["outcome"] == \
        "completed"

    # wire packet = the verified immutable packet plus launch-time fields
    wire = _wire_packet(capture)
    assert wire["attempt_id"] == attempt_id
    assert wire["account_id"] == "acct-m1"
    assert wire["task_id"] == "t1" and wire["task_revision"] == 1
    assert wire["project_id"] == "p1"
    assert wire["goal_revision"] == "G1"
    assert wire["milestone_revision"] == "M1"
    assert wire["outcome_id"] == "O1"
    assert wire["outcome"] == "ship the working slice"
    assert wire["criterion_ids"] == ["C-1", "C-2"]
    assert wire["fence"] == att["fence"]
    assert wire["base_sha"] == head
    assert wire["allowed_paths"] == ["src/"]
    assert wire["mandatory_checks"] == ["pytest"]
    assert wire["deadline_at"] == att["deadline_at"]
    assert wire["cwd"] == workdir
    assert wire["candidate_ref"] == \
        f"refs/scopepilot/attempts/{attempt_id}/candidate"
    assert wire["packet_digest"] == att["packet_digest"]

    # the prompt actually delivers the approved task instruction (F1)
    prompt = next(capture.glob("*.prompt.txt")).read_text()
    assert "t1 r1" in prompt
    assert "ship the working slice" in prompt       # outcome text
    assert "C-1" in prompt and "C-2" in prompt      # criteria
    assert "src/" in prompt and "pytest" in prompt  # scope + checks
    assert wire["candidate_ref"] in prompt          # publish instruction
    assert str(att["deadline_at"]) in prompt        # deadline


def test_attempt_clone_push_bound_to_own_namespace(env, tmp_path):
    """§7.2/F2: pushes from the attempt clone may only land in this
    attempt's ref namespace — a cross-attempt candidate ref and a
    coordinator-owned ref are both refused, while the attempt's own
    candidate is mirrored into canonical for verification."""
    canon, head = _canon(env)
    make_account(env, "acct-m1", grants=[GRANT_ACPX])
    make_task(env, "t1", selector=exact("acct-m1"), backend="acpx",
              base_sha=head)
    capture = tmp_path / "capture"
    capture.mkdir()
    runner = _acpx(env, capture)

    out = scheduler.dispatch_pass(env.conn, "p1", {"acpx": runner},
                                  now=env.clock.now())
    [attempt_id] = out["launched"]
    wait_status(runner, f"acpx-{attempt_id}")
    workdir = os.path.join(env.data_dir, "workdirs", attempt_id)

    push_url = gitops.git("remote", "get-url", "--push", "origin",
                          cwd=workdir)
    inbox = os.path.join(env.data_dir, "inbox", f"{attempt_id}.git")
    assert os.path.realpath(push_url) == os.path.realpath(inbox)

    # another attempt's namespace → refused by the bound inbox hook
    with pytest.raises(subprocess.CalledProcessError):
        gitops.git("push", "origin",
                   f"HEAD:{gitops.ATTEMPT_REF_PREFIX}other-attempt/candidate",
                   cwd=workdir)
    # coordinator-owned refs → refused
    with pytest.raises(subprocess.CalledProcessError):
        gitops.git("push", "origin", "HEAD:refs/heads/staging",
                   cwd=workdir)
    # own candidate ref → accepted and mirrored into canonical
    own_ref = f"{gitops.ATTEMPT_REF_PREFIX}{attempt_id}/candidate"
    gitops.git("push", "origin", f"HEAD:{own_ref}", cwd=workdir)
    assert gitops.git("rev-parse", own_ref, cwd=canon) == head
    assert gitops.has_commit(canon, head)


@pytest.mark.parametrize("field,value", [
    ("allowed_paths", ["elsewhere/"]),
    ("mandatory_checks", ["pytest", "ruff"]),
    ("criterion_ids", ["C-9"]),
])
def test_contract_drift_aborts_launch(env, tmp_path, field, value):
    """§6.4/F6: contract data changed between reserve and launch no
    longer digests to the persisted intent — the runner is never called
    and the reservation is abandoned cleanly."""
    make_account(env, "acc-a", grants=[GRANT_FAKE])
    make_task(env, "t1", selector=exact("acc-a"), allowed_paths=["src/"])
    with tx(env.conn):
        att, _ = scheduler.reserve(env.conn, task_row(env, "t1"),
                                   now=env.clock.now())
    env.conn.execute(
        f"UPDATE tasks SET {field}=? WHERE task_id='t1'",
        (json.dumps(value),))

    class SpyRunner(FakeRunner):
        def start(self, packet):
            self.calls.append(packet)
            return super().start(packet)

    spy = SpyRunner(str(tmp_path / "spy.json"))
    spy.calls = []
    assert scheduler.launch(env.conn, spy, att, now=env.clock.now()) is None

    assert spy.calls == []                      # runner never invoked
    att = attempt_row(env, att["attempt_id"])
    assert att["state"] == "failed"
    assert free_account_slots(env, "acc-a") == 1
    assert task_row(env, "t1")["status"] == "eligible"
    intent = env.conn.execute("SELECT * FROM dispatch_intents").fetchone()
    assert intent["status"] == "abandoned"
    ev = env.conn.execute(
        "SELECT * FROM events WHERE kind='attempt.launch_failed'"
    ).fetchone()
    assert "digest" in ev["payload"]


def test_stop_before_spawn_no_launch_and_quarantine_resolves(env):
    """F3/F4: a reservation stopped before the spawn must never reach
    runner.start. The stop quarantines (slots held) until probe evidence
    proves no child exists, then reconcile releases it."""
    make_account(env, "acc-a", grants=[GRANT_FAKE])
    make_task(env, "t1", selector=exact("acc-a"))
    with tx(env.conn):
        att, _ = scheduler.reserve(env.conn, task_row(env, "t1"),
                                   now=env.clock.now())
    scheduler.stop_attempt(env.conn, att["attempt_id"],
                           now=env.clock.now())
    att = attempt_row(env, att["attempt_id"])
    assert att["state"] == "quarantined"        # not stopped: launch may race
    assert free_account_slots(env, "acc-a") == 0   # slot held

    class SpyRunner(FakeRunner):
        def start(self, packet):
            self.calls.append(packet)
            return super().start(packet)

    spy = SpyRunner(str(env.tmp_path / "spy.json"))
    spy.calls = []
    assert scheduler.launch(env.conn, spy, att, now=env.clock.now()) is None
    assert spy.calls == []                      # fenced attempt never spawned
    assert attempt_row(env, att["attempt_id"])["state"] == "quarantined"

    # once the runner proves nothing ever launched, reconcile releases
    spy._save({"handles": {}})                  # runner evidence store exists
    report = scheduler.reconcile(env.conn, {"fake": spy},
                                 now=env.clock.now())
    assert report["released"] == [att["attempt_id"]]
    att = attempt_row(env, att["attempt_id"])
    assert att["state"] == "stopped"
    assert free_account_slots(env, "acc-a") == 1


def test_stop_during_spawn_cancels_child(env, tmp_path):
    """F3: stop racing between the pre-spawn check and the spawn must not
    resurrect the attempt as running; the spawned child is verified
    terminated before its slots are reusable."""
    _canon(env)
    make_account(env, "acct-m1", grants=[GRANT_ACPX])
    make_task(env, "t1", selector=exact("acct-m1"), backend="acpx")
    capture = tmp_path / "capture"
    capture.mkdir()
    conn2 = connect(env.data_dir)

    class StoppingRunner(AcpxRunner):
        def start(self, packet):
            scheduler.stop_attempt(conn2, packet["attempt_id"],
                                   now=env.clock.now())
            return super().start(
                dict(packet, prompt=packet["prompt"] + " SCENARIO=sleep"))

    runner = _acpx(env, capture, cls=StoppingRunner)
    out = scheduler.dispatch_pass(env.conn, "p1", {"acpx": runner},
                                  now=env.clock.now())
    assert out["launched"] == []

    att = _only_attempt(env)
    assert att["state"] == "stopped"            # resolved, not resurrected
    assert att["external_handle"] is None       # never claimed as running
    assert task_row(env, "t1")["status"] == "eligible"
    assert free_account_slots(env, "acct-m1") == 1
    # the spawned child really is dead (verified termination, not assumed)
    assert not _pid_alive(runner._procs[f"acpx-{att['attempt_id']}"].pid)
    ev = env.conn.execute(
        "SELECT * FROM events WHERE kind='attempt.launch_superseded'"
    ).fetchone()
    assert ev is not None and "child_terminated" in ev["payload"]


def test_spawn_ack_error_terminates_child(env, tmp_path):
    """F4: an error after the child spawned and the handle persisted →
    probe 'launched' → the coordinator cancels the child (verified) and
    only then releases the reservation."""
    _canon(env)
    make_account(env, "acct-m1", grants=[GRANT_ACPX])
    make_task(env, "t1", selector=exact("acct-m1"), backend="acpx")
    capture = tmp_path / "capture"
    capture.mkdir()

    class AckLostRunner(AcpxRunner):
        def start(self, packet):
            handle = super().start(
                dict(packet, prompt=packet["prompt"] + " SCENARIO=sleep"))
            raise RuntimeError(f"ack lost for {handle}")

    runner = _acpx(env, capture, cls=AckLostRunner)
    out = scheduler.dispatch_pass(env.conn, "p1", {"acpx": runner},
                                  now=env.clock.now())
    assert out["launched"] == []

    att = _only_attempt(env)
    handle = f"acpx-{att['attempt_id']}"
    pid = runner._procs[handle].pid
    assert att["state"] == "failed"             # child provably dead → failed
    assert free_account_slots(env, "acct-m1") == 1
    assert task_row(env, "t1")["status"] == "eligible"
    assert not _pid_alive(pid)                  # termination was verified
    ev = env.conn.execute(
        "SELECT * FROM events WHERE kind='attempt.launch_failed'"
    ).fetchone()
    assert "ack lost" in ev["payload"]


def test_unresolvable_start_error_quarantines_with_live_child(env,
                                                              tmp_path):
    """F4/§7.1: runner.start fails after the spawn without persisting a
    handle — probe cannot prove the child's fate, so the attempt is
    quarantined and its slots stay held while the child is alive."""
    _canon(env)
    make_account(env, "acct-m1", grants=[GRANT_ACPX])
    make_task(env, "t1", selector=exact("acct-m1"), backend="acpx")
    capture = tmp_path / "capture"
    capture.mkdir()

    class PersistFailRunner(AcpxRunner):
        def start(self, packet):
            self._save = lambda state: (_ for _ in ()).throw(
                RuntimeError("persist failed"))
            return super().start(
                dict(packet, prompt=packet["prompt"] + " SCENARIO=sleep"))

    runner = _acpx(env, capture, cls=PersistFailRunner)
    try:
        out = scheduler.dispatch_pass(env.conn, "p1", {"acpx": runner},
                                      now=env.clock.now())
        assert out["launched"] == []
        att = _only_attempt(env)
        handle = f"acpx-{att['attempt_id']}"
        pid = runner._procs[handle].pid
        assert _pid_alive(pid)                  # child actually survives
        assert att["state"] == "quarantined"    # → ambiguous: held, not freed
        assert att["external_handle"] is None
        assert free_account_slots(env, "acct-m1") == 0
        assert task_row(env, "t1")["status"] == "reserved"
        ev = env.conn.execute(
            "SELECT * FROM events"
            " WHERE kind='attempt.launch_quarantined'").fetchone()
        assert "persist failed" in ev["payload"]

        # restart path: still no evidence → the slot is NOT reclaimed
        conn2 = connect(env.data_dir)
        report = scheduler.reconcile(conn2, {"acpx": runner},
                                     now=env.clock.now())
        assert report["released"] == []
        assert free_account_slots(env, "acct-m1") == 0
    finally:
        for proc in runner._procs.values():
            if proc.poll() is None:
                proc.kill()
                proc.wait()


def test_dispatch_fail_closed_without_workspace(env, tmp_path):
    """No canonical repo → no isolated workspace to hand the runner →
    acpx refuses the packet. With no runner evidence the attempt is
    quarantined (slots held) rather than released under ambiguity, and no
    process is ever spawned."""
    make_account(env, "acct-m1", grants=[GRANT_ACPX])
    make_task(env, "t1", selector=exact("acct-m1"), backend="acpx")
    capture = tmp_path / "capture"
    capture.mkdir()
    runner = _acpx(env, capture)

    out = scheduler.dispatch_pass(env.conn, "p1", {"acpx": runner},
                                  now=env.clock.now())
    assert out["launched"] == []
    att = _only_attempt(env)
    assert att["state"] == "quarantined"
    assert att["external_handle"] is None
    assert task_row(env, "t1")["status"] == "reserved"
    assert free_account_slots(env, "acct-m1") == 0   # held pending evidence
    ev = env.conn.execute(
        "SELECT * FROM events WHERE kind='attempt.launch_quarantined'"
    ).fetchone()
    assert "missing required isolation fields" in ev["payload"]
    assert "cwd" in ev["payload"]
    # the packet never reached a process
    assert not list(capture.glob("*.prompt.meta"))

    # once the runner can prove no child ever existed, reconcile frees it
    runner._save({"handles": {}})               # evidence store now exists
    report = scheduler.reconcile(env.conn, {"acpx": runner},
                                 now=env.clock.now())
    assert report["released"] == [att["attempt_id"]]
    assert attempt_row(env, att["attempt_id"])["state"] == "stopped"
    assert free_account_slots(env, "acct-m1") == 1
    assert task_row(env, "t1")["status"] == "eligible"


def test_dispatch_fail_closed_on_adapter_refusal(env, tmp_path):
    """A complete packet (workspace present) is still refused when the
    adapter rejects launch — version pin mismatch fails closed: no
    process spawns and probe evidence resolves the reservation."""
    _canon(env)
    make_account(env, "acct-m1", grants=[GRANT_ACPX])
    make_task(env, "t1", selector=exact("acct-m1"), backend="acpx")
    capture = tmp_path / "capture"
    capture.mkdir()
    runner = _acpx(env, capture, version="9.9.9")

    out = scheduler.dispatch_pass(env.conn, "p1", {"acpx": runner},
                                  now=env.clock.now())
    assert out["launched"] == []
    att = _only_attempt(env)
    assert att["state"] == "quarantined"        # probe 'unknown': held
    assert free_account_slots(env, "acct-m1") == 0
    ev = env.conn.execute(
        "SELECT * FROM events WHERE kind='attempt.launch_quarantined'"
    ).fetchone()
    assert "version mismatch" in ev["payload"]
    assert not list(capture.glob("*.prompt.meta"))

    # runner's evidence store proves no launch → reservation released
    runner._save({"handles": {}})
    report = scheduler.reconcile(env.conn, {"acpx": runner},
                                 now=env.clock.now())
    assert report["released"] == [att["attempt_id"]]
    assert attempt_row(env, att["attempt_id"])["state"] == "stopped"
    assert task_row(env, "t1")["status"] == "eligible"
