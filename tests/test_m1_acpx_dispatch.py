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

from scopepilot import gitops, scheduler, verifier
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
    assert meta["home"] == os.path.realpath(
        os.path.join(env.data_dir, "inbox", f"{attempt_id}.git", "home"))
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

    # INTEG-F2: BOTH origin URLs point at the per-attempt inbox — the
    # clone never exposes or even spells the canonical repo path
    inbox = os.path.join(env.data_dir, "inbox", f"{attempt_id}.git")
    push_url = gitops.git("remote", "get-url", "--push", "origin",
                          cwd=workdir)
    fetch_url = gitops.git("remote", "get-url", "origin", cwd=workdir)
    assert os.path.realpath(push_url) == os.path.realpath(inbox)
    assert os.path.realpath(fetch_url) == os.path.realpath(inbox)
    all_urls = gitops.git("remote", "-v", cwd=workdir)
    assert os.path.realpath(canon) not in all_urls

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


def _sot_with_task(tmp_path, task_id="t1",
                   body="# Task t1\nImplement the approved slice.\n"):
    """A source-of-truth checkout carrying an approved task packet."""
    sot = tmp_path / "sot"
    packet = sot / "docs" / "tasks" / f"{task_id}.md"
    packet.parent.mkdir(parents=True)
    packet.write_text(body)
    return str(sot)


def test_contract_binds_task_spec_checks_and_journey(env, tmp_path):
    """INTEG-F1/A3: the digest-bound contract carries task-specific
    approved context — the task packet from the project's declared
    sot_path, the milestone journey, and every mandatory check resolved
    to its approved argv/expected_exit — all observable in the wire
    packet and the prompt."""
    canon, head = _canon(env)
    sot = _sot_with_task(tmp_path)
    verifier.define_check(env.conn, project_id="p1", check_id="pytest",
                          version=1, argv=["python3", "-m", "pytest", "-q"])
    make_account(env, "acct-m1", grants=[GRANT_ACPX])
    make_task(env, "t1", selector=exact("acct-m1"), backend="acpx",
              base_sha=head, checks=["pytest"])
    env.conn.execute(
        "UPDATE projects SET outcome='ship it',"
        " journey='milestone journey text', sot_path=?"
        " WHERE project_id='p1'", (sot,))
    capture = tmp_path / "capture"
    capture.mkdir()
    runner = _acpx(env, capture)

    out = scheduler.dispatch_pass(env.conn, "p1", {"acpx": runner},
                                  now=env.clock.now())
    [attempt_id] = out["launched"]
    wait_status(runner, f"acpx-{attempt_id}")

    wire = _wire_packet(capture)
    assert wire["task_spec"] == "# Task t1\nImplement the approved slice.\n"
    assert wire["journey"] == "milestone journey text"
    assert wire["check_specs"] == [
        {"check_id": "pytest", "version": 1,
         "argv": ["python3", "-m", "pytest", "-q"], "expected_exit": 0}]

    prompt = next(capture.glob("*.prompt.txt")).read_text()
    assert "Implement the approved slice." in prompt   # task-spec prose
    assert "milestone journey text" in prompt
    assert "python3" in prompt                        # concrete argv
    assert "pytest" in prompt


def test_contract_binds_task_spec_from_canonical(env, tmp_path):
    """INTEG-F1: with no sot_path the approved task packet is read from
    the canonical repo at the task's base_sha — the same commit the
    worker is based on, never a floating checkout."""
    canon, _ = _canon(env)
    seed = str(tmp_path / "seed2")
    gitops.git("clone", canon, seed)
    spec = os.path.join(seed, "docs", "tasks", "t1.md")
    os.makedirs(os.path.dirname(spec))
    with open(spec, "w") as f:
        f.write("# Task t1\nCanonical-sourced approved work.\n")
    gitops.git("add", "-A", cwd=seed)
    gitops.git("-c", "user.email=t@t", "-c", "user.name=t",
               "commit", "-m", "spec", cwd=seed)
    head = gitops.git("rev-parse", "HEAD", cwd=seed)
    gitops.git("fetch", seed, "HEAD:refs/heads/staging", cwd=canon)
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
    wire = _wire_packet(capture)
    # git show output is stripped at the pipe boundary
    assert wire["task_spec"] == \
        "# Task t1\nCanonical-sourced approved work."
    prompt = next(capture.glob("*.prompt.txt")).read_text()
    assert "Canonical-sourced approved work." in prompt


def test_task_spec_drift_aborts_launch(env, tmp_path):
    """INTEG-F1 fail closed: the sot_path task packet changed between
    reserve and launch no longer digests to the persisted intent —
    the runner is never called."""
    _canon(env)
    sot = _sot_with_task(tmp_path, body="# Task t1\nversion one\n")
    make_account(env, "acc-a", grants=[GRANT_FAKE])
    make_task(env, "t1", selector=exact("acc-a"))
    env.conn.execute(
        "UPDATE projects SET sot_path=? WHERE project_id='p1'", (sot,))
    with tx(env.conn):
        att, _ = scheduler.reserve(env.conn, task_row(env, "t1"),
                                   now=env.clock.now())
    # drift the approved instruction source after reservation
    (tmp_path / "sot" / "docs" / "tasks" / "t1.md").write_text(
        "# Task t1\nversion two — different instructions\n")

    class SpyRunner(FakeRunner):
        def start(self, packet):
            self.calls.append(packet)
            return super().start(packet)

    spy = SpyRunner(str(tmp_path / "spy.json"))
    spy.calls = []
    assert scheduler.launch(env.conn, spy, att, now=env.clock.now()) is None
    assert spy.calls == []
    att = attempt_row(env, att["attempt_id"])
    assert att["state"] == "failed"
    assert task_row(env, "t1")["status"] == "eligible"


def test_check_definition_drift_aborts_launch(env, tmp_path):
    """INTEG-F1 fail closed: redefining a mandatory check's argv after
    reservation invalidates the packet digest the same way task-field
    drift does."""
    _canon(env)
    verifier.define_check(env.conn, project_id="p1", check_id="pytest",
                          version=1, argv=["pytest", "-q"])
    make_account(env, "acc-a", grants=[GRANT_FAKE])
    make_task(env, "t1", selector=exact("acc-a"), checks=["pytest"])
    with tx(env.conn):
        att, _ = scheduler.reserve(env.conn, task_row(env, "t1"),
                                   now=env.clock.now())
    # the approved executable spec drifts after the digest was bound
    verifier.define_check(env.conn, project_id="p1", check_id="pytest",
                          version=1, argv=["pytest", "-x", "-q"])

    class SpyRunner(FakeRunner):
        def start(self, packet):
            self.calls.append(packet)
            return super().start(packet)

    spy = SpyRunner(str(tmp_path / "spy.json"))
    spy.calls = []
    assert scheduler.launch(env.conn, spy, att, now=env.clock.now()) is None
    assert spy.calls == []
    assert attempt_row(env, att["attempt_id"])["state"] == "failed"


def test_default_attempt_deadline_and_missing_deadline_refusal(
        env, tmp_path):
    """INTEG-F5: a project without attempt_seconds_limit still gets the
    mandatory default deadline, and a reservation that somehow lost its
    deadline can never reach a runner."""
    make_account(env, "acc-a", grants=[GRANT_FAKE])
    make_task(env, "t1", selector=exact("acc-a"))     # policy stays {}
    with tx(env.conn):
        att, _ = scheduler.reserve(env.conn, task_row(env, "t1"),
                                   now=env.clock.now())
    assert att["deadline_at"] == \
        env.clock.now() + scheduler.DEFAULT_ATTEMPT_SECONDS_LIMIT

    env.conn.execute(
        "UPDATE attempts SET deadline_at=NULL WHERE attempt_id=?",
        (att["attempt_id"],))
    assert scheduler.launch(
        env.conn, env.runner, attempt_row(env, att["attempt_id"]),
        now=env.clock.now()) is None
    att = attempt_row(env, att["attempt_id"])
    assert att["state"] == "failed"
    ev = env.conn.execute(
        "SELECT * FROM events WHERE kind='attempt.launch_failed'"
    ).fetchone()
    assert "deadline_at" in ev["payload"]


def test_nonpositive_attempt_limit_fails_closed(env):
    """INTEG-F5: a non-positive attempt_seconds_limit is a contract
    violation — reservation refuses instead of scheduling unbounded."""
    make_account(env, "acc-a", grants=[GRANT_FAKE])
    make_task(env, "t1", selector=exact("acc-a"))
    env.conn.execute(
        "UPDATE projects SET policy='{\"attempt_seconds_limit\": 0}'"
        " WHERE project_id='p1'")
    with tx(env.conn):
        with pytest.raises(RuntimeError, match="positive"):
            scheduler.reserve(env.conn, task_row(env, "t1"),
                              now=env.clock.now())


def test_repeated_stop_on_quarantined_keeps_slots(env):
    """INTEG-F7: stopping an already-quarantined attempt must not
    re-release its slots or clobber its state — the child fate is still
    ambiguous, so the reservation and the task stay held."""
    make_account(env, "acc-a", grants=[GRANT_FAKE])
    make_task(env, "t1", selector=exact("acc-a"))
    with tx(env.conn):
        att, _ = scheduler.reserve(env.conn, task_row(env, "t1"),
                                   now=env.clock.now())
    scheduler.stop_attempt(env.conn, att["attempt_id"],
                           now=env.clock.now())
    assert attempt_row(env, att["attempt_id"])["state"] == "quarantined"
    # repeated stops — including a request for a different final state —
    # keep the hold
    for final_state in ("stopped", "failed", "stopped"):
        scheduler.stop_attempt(env.conn, att["attempt_id"],
                               now=env.clock.now(), final_state=final_state)
        assert attempt_row(env, att["attempt_id"])["state"] == \
            "quarantined"
        assert free_account_slots(env, "acc-a") == 0
        assert task_row(env, "t1")["status"] == "reserved"

    # evidence the child never launched resolves the hold — once
    env.runner._save({"handles": {}})
    report = scheduler.reconcile(env.conn, {"fake": env.runner},
                                 now=env.clock.now())
    assert report["released"] == [att["attempt_id"]]
    assert attempt_row(env, att["attempt_id"])["state"] == "stopped"
    assert free_account_slots(env, "acc-a") == 1
    assert task_row(env, "t1")["status"] == "eligible"
    # a stop on the now-terminal attempt is a no-op, not a clobber
    scheduler.stop_attempt(env.conn, att["attempt_id"],
                           now=env.clock.now(), final_state="failed")
    assert attempt_row(env, att["attempt_id"])["state"] == "stopped"


def test_orphan_cleanup_keeps_successor_reserved(env):
    """INTEG-F8: cleaning up a superseded attempt must never reset a
    task whose successor attempt is already live — the task stays
    reserved, not recycled to eligible."""
    make_account(env, "acc-a", grants=[GRANT_FAKE])
    make_task(env, "t1", selector=exact("acc-a"))
    with tx(env.conn):
        att, _ = scheduler.reserve(env.conn, task_row(env, "t1"),
                                   now=env.clock.now())
    # a successor attempt (e.g. already launched by handoff) claims the
    # revision — running with a handle so reconcile leaves it alone
    succ = "succ0000000001"
    env.conn.execute(
        "INSERT INTO attempts (attempt_id, project_id, task_id,"
        " task_revision, role, backend, account_id, state, base_sha,"
        " external_handle, created_at, updated_at) SELECT ?, project_id,"
        " task_id, task_revision, role, backend, account_id, 'running',"
        " base_sha, 'fake-succ', created_at, updated_at FROM attempts"
        " WHERE attempt_id=?",
        (succ, att["attempt_id"]))
    # the old attempt's fence is bumped (handoff/stop semantics) so its
    # cleanup path treats it as stale
    scheduler._bump_task_fence(env.conn, att["task_id"],
                             att["task_revision"], env.clock.now())
    env.runner._save({"handles": {}})          # probe → 'never' for att
    report = scheduler.reconcile(env.conn, {"fake": env.runner},
                                 now=env.clock.now())
    assert att["attempt_id"] in report["released"]
    # the successor's claim survives: not recycled to 'eligible'
    assert task_row(env, "t1")["status"] == "reserved"
    # and cleanup of the successor releases it properly
    env.conn.execute(
        "UPDATE attempts SET state='stopped' WHERE attempt_id=?", (succ,))
    env.conn.execute(
        "UPDATE dispatch_intents SET status='abandoned'"
        " WHERE attempt_id=?", (att["attempt_id"],))


def test_pending_intent_stop_restored_by_reserve(env):
    """INTEG-F3: if handoff/revoke clears the slots of an attempt whose
    dispatch intent is still pending (launch fate ambiguous), the very
    next reserve() restores the quarantine hold before any account
    selection — a normal running attempt is untouched."""
    make_account(env, "acc-a", grants=[GRANT_FAKE])
    make_task(env, "t1", selector=exact("acc-a"))
    make_task(env, "t2", selector=exact("acc-a"))
    with tx(env.conn):
        att, _ = scheduler.reserve(env.conn, task_row(env, "t1"),
                                   now=env.clock.now())
    # simulate handoff: attempt stopped + slots released while the
    # launch intent is still pending
    env.conn.execute(
        "UPDATE attempts SET state='stopped' WHERE attempt_id=?",
        (att["attempt_id"],))
    scheduler.release_slots(env.conn, att["attempt_id"])
    assert free_account_slots(env, "acc-a") == 1

    # the next reserve restores the hold: no slot is free for t2
    with tx(env.conn):
        att2, reason = scheduler.reserve(env.conn, task_row(env, "t2"),
                                         now=env.clock.now())
    assert att2 is None and reason == "capacity-full"
    att = attempt_row(env, att["attempt_id"])
    assert att["state"] == "quarantined"
    assert free_account_slots(env, "acc-a") == 0

    # reconcile with never-evidence resolves it, recycling t1 only
    env.runner._save({"handles": {}})
    report = scheduler.reconcile(env.conn, {"fake": env.runner},
                                 now=env.clock.now())
    assert report["released"] == [att["attempt_id"]]
    assert free_account_slots(env, "acc-a") == 1
    assert task_row(env, "t1")["status"] == "eligible"


def test_reconcile_never_reattaches_stale_launched(env):
    """INTEG-F3: a stopped attempt with a pending intent whose runner
    reports 'launched' must NOT be resurrected as running — the child is
    verified terminated before the reservation is released."""
    make_account(env, "acc-a", grants=[GRANT_FAKE])
    make_task(env, "t1", selector=exact("acc-a"))
    with tx(env.conn):
        att, _ = scheduler.reserve(env.conn, task_row(env, "t1"),
                                   now=env.clock.now())
    # a child landed but the attempt was raced to 'stopped' with the
    # intent still pending (handoff path)
    env.runner.start({"attempt_id": att["attempt_id"],
                      "packet_digest": att["packet_digest"]})
    env.conn.execute(
        "UPDATE attempts SET state='stopped', external_handle=NULL"
        " WHERE attempt_id=?", (att["attempt_id"],))

    report = scheduler.reconcile(env.conn, {"fake": env.runner},
                               now=env.clock.now())
    assert report["released"] == [att["attempt_id"]]
    assert report["reattached"] == []               # never resurrected
    att = attempt_row(env, att["attempt_id"])
    assert att["state"] == "stopped"
    assert free_account_slots(env, "acc-a") == 1
    # the child was verified terminated, not merely assumed
    assert env.runner.inspect(f"fake-{att['attempt_id']}")["status"] == \
        "cancelled"
    intent = env.conn.execute(
        "SELECT * FROM dispatch_intents WHERE attempt_id=?",
        (att["attempt_id"],)).fetchone()
    assert intent["status"] == "abandoned"


def test_probe_unknown_unpersisted_handle_holds_slot(env, tmp_path):
    """INTEG-F4: handles.json exists but the attempt's handle record was
    never persisted while its attempt dir survives → probe 'unknown' →
    reconcile quarantines and keeps the slots held."""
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

    # the persist of THIS attempt's handle is lost (other records may
    # remain); its attempt dir still proves something ran
    state = runner._load()
    del state["handles"][f"acpx-{attempt_id}"]
    runner._save(state)
    assert runner.probe(attempt_id) == "unknown"

    # the attempt is already quarantined (ambiguous fate); reconcile
    # must hold the slots, not release on 'unknown'
    env.conn.execute(
        "UPDATE attempts SET state='quarantined', external_handle=NULL"
        " WHERE attempt_id=?", (attempt_id,))
    report = scheduler.reconcile(env.conn, {"acpx": runner},
                               now=env.clock.now())
    assert report["released"] == []
    assert attempt_id in report["quarantined"]
    assert attempt_row(env, attempt_id)["state"] == "quarantined"
    assert free_account_slots(env, "acct-m1") == 0
    assert task_row(env, "t1")["status"] == "in_progress"


def test_host_prereceive_mirror_failure_rejects_push(env, tmp_path):
    """INTEG-F9: on the host the inbox's pre-receive mirrors into
    canonical BEFORE accepting — a canonical write failure rejects the
    push itself (nothing lands in the inbox)."""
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
    inbox = os.path.join(env.data_dir, "inbox", f"{attempt_id}.git")

    # canonical mirror fails → the push itself is rejected
    hook = os.path.join(canon, "hooks", "update")
    with open(hook, "w") as f:
        f.write("#!/bin/sh\nexit 1\n")
    os.chmod(hook, 0o700)
    own_ref = f"{gitops.ATTEMPT_REF_PREFIX}{attempt_id}/candidate"
    with pytest.raises(subprocess.CalledProcessError):
        gitops.git("push", "origin", f"HEAD:{own_ref}", cwd=workdir)
    assert gitops.rev_parse_or_none(inbox, own_ref) is None


def test_submit_candidate_mirrors_sandboxed_inbox(env, tmp_path):
    """INTEG-F9: inside the D-12 sandbox canonical is unmounted, so a
    worker push lands only in the attempt's inbox — submit_candidate
    mirrors it into canonical and records the receipt."""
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
    inbox = os.path.join(env.data_dir, "inbox", f"{attempt_id}.git")

    # a sandboxed push lands in the inbox only (fetch into the inbox
    # bypasses receive hooks, as in-sandbox pushes do when canonical is
    # unmounted)
    own_ref = f"{gitops.ATTEMPT_REF_PREFIX}{attempt_id}/candidate"
    gitops.git("fetch", workdir, f"HEAD:{own_ref}", cwd=inbox)
    assert gitops.rev_parse_or_none(canon, own_ref) is None

    sub = scheduler.submit_candidate(
        env.conn, attempt_id=attempt_id, candidate_sha=head,
        idempotency_key="k-mirror", now=env.clock.now())
    assert sub == f"sub-{attempt_id}"
    assert gitops.git("rev-parse", own_ref, cwd=canon) == head
    assert gitops.has_commit(canon, head)


def test_submit_candidate_fails_closed_when_canonical_lacks_sha(
        env, tmp_path):
    """INTEG-F9 fail closed: a canonical repo exists but the candidate
    is absent after mirroring → no receipt is recorded."""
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

    with pytest.raises(RuntimeError, match="not present in canonical"):
        scheduler.submit_candidate(
            env.conn, attempt_id=attempt_id, candidate_sha="f" * 40,
            idempotency_key="k-miss", now=env.clock.now())
    assert env.conn.execute(
        "SELECT COUNT(*) FROM submissions").fetchone()[0] == 0
    # the attempt keeps its authority — the failure cost no state
    assert attempt_row(env, attempt_id)["state"] == "running"


def test_reconcile_mirrors_sandboxed_inbox_refs(env, tmp_path):
    """INTEG-F9: reconcile also mirrors pending inbox refs so a
    restarted coordinator republishes sandboxed pushes into canonical."""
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
    inbox = os.path.join(env.data_dir, "inbox", f"{attempt_id}.git")
    own_ref = f"{gitops.ATTEMPT_REF_PREFIX}{attempt_id}/candidate"
    gitops.git("fetch", workdir, f"HEAD:{own_ref}", cwd=inbox)

    # a quarantined attempt is a reconcile row; mirroring runs per row
    env.conn.execute(
        "UPDATE attempts SET state='quarantined', external_handle=NULL"
        " WHERE attempt_id=?", (attempt_id,))
    report = scheduler.reconcile(env.conn, {"acpx": runner},
                               now=env.clock.now())
    assert report["mirror_errors"] == []
    assert gitops.git("rev-parse", own_ref, cwd=canon) == head
