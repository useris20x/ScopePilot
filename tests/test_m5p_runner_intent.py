"""D-143 AC-S3: durable runner start-intent.

Every runner persists an fsynced attempt-id start-intent BEFORE any
possible spawn and removes it only once the durable handle exists or
non-spawn is proven. probe() may answer 'never' only when neither an
intent nor a handle exists; an intent without a handle is 'unknown' —
the residue of a coordinator killed between intent and handle, which a
restart must never read as 'never launched' (a false 'never' frees the
reservation's slots under a possibly-live child).

Restart is simulated the way the rest of the suite does it: a fresh
runner instance over the same on-disk state. Crash points are simulated
by gated/monkeypatched internals (blocked _save, SystemExit at the
spawn boundary) — the pre-spawn cleanup paths must not treat a
mid-start death as a proven non-spawn.
"""
import errno
import json
import os
import shutil
import subprocess
import sys
import threading
import time

import pytest

import helpers
from scopepilot import runners, scheduler
from scopepilot.db import tx
from scopepilot.runners import AcpxRunner, FakeRunner, LocalRunner

from test_acpx_runner import (FAKE_ENV, make_packet, make_runner,
                              require_sandbox, wait_status,
                              write_fake_acpx)


@pytest.fixture
def fake_acpx(tmp_path):
    return write_fake_acpx(tmp_path / "bin" / "acpx")


@pytest.fixture
def capture(tmp_path):
    d = tmp_path / "capture"
    d.mkdir()
    return d


# ---------- FakeRunner ---------------------------------------------------

@pytest.mark.unit
def test_ac_s3_fake_probe_never_needs_store_and_no_intent(tmp_path):
    """AC-S3: 'never' requires BOTH an existing evidence store and no
    surviving start-intent — a missing store, or an intent without a
    handle, is 'unknown'."""
    runner = FakeRunner(str(tmp_path / "runner.json"))
    assert runner.probe("att-1") == "unknown"      # no store at all
    runner._save({"handles": {}})                  # store exists now
    assert runner.probe("att-1") == "never"
    runner._intents.write("att-1", "fake")
    assert runner.probe("att-1") == "unknown"      # intent, no handle


@pytest.mark.unit
def test_ac_s3_fake_start_writes_intent_then_clears_it(tmp_path):
    """AC-S3: the intent is visible to probe() inside start() —
    between the durable intent and the durable handle — and discharged
    once the handle is durable."""
    runner = FakeRunner(str(tmp_path / "runner.json"))
    seen = {}
    real_save = runner._save

    def gated(state):
        seen["intent_mid_start"] = runner._intents.exists("att-1")
        seen["probe_mid_start"] = runner.probe("att-1")
        return real_save(state)

    runner._save = gated
    handle = runner.start({"attempt_id": "att-1"})
    assert handle == "fake-att-1"
    assert seen["intent_mid_start"] is True
    # mid-start the probe could already see the intent — never 'never'
    assert seen["probe_mid_start"] == "unknown"
    assert not runner._intents.exists("att-1")
    assert runner.probe("att-1") == "launched"
    # the handle outranks even a stale intent file that survived its
    # discharge — probe checks the durable handle first
    runner._intents.write("att-1", "fake")
    assert runner.probe("att-1") == "launched"


@pytest.mark.unit
def test_ac_s3_fake_intent_without_handle_survives_restart(tmp_path):
    """AC-S3 restart: a coordinator killed after the durable intent but
    before the durable handle leaves 'unknown' evidence for the
    reconstructed runner — never 'never'."""
    runner = FakeRunner(str(tmp_path / "runner.json"))
    runner.start({"attempt_id": "att-0"})          # populate the store
    runner._intents.write("att-x", "fake")         # <- died mid-start

    r2 = FakeRunner(str(tmp_path / "runner.json"))  # restart
    assert r2.probe("att-x") == "unknown"
    assert r2.probe("att-0") == "launched"
    assert r2.probe("att-9") == "never"


@pytest.mark.unit
def test_ac_s3_probe_rechecks_handle_after_intent_discharge(tmp_path):
    """AC-S3 probe snapshot: a start authorized before the fence may
    durably publish its handle and discharge a pre-existing intent
    BETWEEN the probe's handle read and intent read. Sampling handles
    first and intent second would report a false 'never'; the probe
    must detect the intent transition and re-sample the handle."""
    for cls, tag in ((FakeRunner, "fake"), (LocalRunner, "local")):
        runner = cls(str(tmp_path / f"{tag}.json"))
        runner._save({"handles": {}})
        runner._intents.write("race", tag)
        real_load = runner._load

        def publish_mid_sample(cls=cls, tag=tag,
                             runner=runner, real_load=real_load):
            snapshot = real_load()
            runner._save({"handles": {
                f"{tag}-race": {"attempt_id": "race"}}})
            runner._intents.clear("race")
            return snapshot

        runner._load = publish_mid_sample
        # the handle landed durably — 'launched' is the only honest
        # answer; the invariant is it can never read 'never'
        assert runner.probe("race") == "launched"


@pytest.mark.unit
def test_ac_s3_probe_intent_arriving_mid_sample_is_unknown(tmp_path):
    """AC-S3 probe snapshot, opposite direction: a start that writes
    its durable intent DURING the probe's handle read must not report
    'never' — the second intent sample catches it as 'unknown'."""
    runner = FakeRunner(str(tmp_path / "runner.json"))
    runner._save({"handles": {}})
    real_load = runner._load

    def intent_mid_sample():
        snapshot = real_load()
        runner._intents.write("att-1", "fake")
        return snapshot

    runner._load = intent_mid_sample
    assert runner.probe("att-1") == "unknown"


@pytest.mark.unit
def test_ac_s3_fake_prespawn_failure_discharges_intent(tmp_path):
    """AC-S3: a start that provably never spawned clears its intent —
    probe may then honestly answer 'never'."""
    runner = FakeRunner(str(tmp_path / "runner.json"))
    runner.start({"attempt_id": "att-0"})
    runner.fail_next_start()
    with pytest.raises(RuntimeError, match="injected start failure"):
        runner.start({"attempt_id": "att-1"})
    assert not runner._intents.exists("att-1")
    assert runner.probe("att-1") == "never"


@pytest.mark.unit
def test_ac_s3_fake_probe_during_inflight_start_is_never_never(tmp_path):
    """AC-S3 race honesty: a probe running while another thread's
    start() sits between intent and handle observes 'unknown', then
    'launched' once the durable handle lands."""
    class Gated(FakeRunner):
        def __init__(self, state_path):
            super().__init__(state_path)
            self.inside = threading.Event()
            self.release = threading.Event()

        def _save(self, state):
            self.inside.set()
            assert self.release.wait(30)
            return super()._save(state)

    runner = Gated(str(tmp_path / "runner.json"))
    result = {}
    t = threading.Thread(
        target=lambda: result.setdefault(
            "handle", runner.start({"attempt_id": "att-1"})),
        daemon=True)
    t.start()
    assert runner.inside.wait(30)
    # parked after the durable intent, before the durable handle
    assert runner.probe("att-1") == "unknown"
    runner.release.set()
    t.join(30)
    assert result["handle"] == "fake-att-1"
    assert runner.probe("att-1") == "launched"
    assert not runner._intents.exists("att-1")


# ---------- LocalRunner --------------------------------------------------

@pytest.mark.unit
def test_ac_s3_local_start_clears_intent_and_probes_launched(tmp_path):
    runner = LocalRunner(str(tmp_path / "local.json"))
    handle = runner.start(helpers.make_local_packet(
        tmp_path, attempt_id="att-1", launcher="sleep 30"))
    try:
        assert handle == "local-att-1"
        assert not runner._intents.exists("att-1")
        assert runner.probe("att-1") == "launched"
        assert runner.inspect(handle)["status"] == "running"
    finally:
        runner.cancel(handle)
    deadline = time.monotonic() + 10
    while (time.monotonic() < deadline
           and runner.inspect(handle)["status"] == "running"):
        time.sleep(0.05)
    assert runner.inspect(handle)["status"] == "exited"


@pytest.mark.unit
def test_ac_s3_local_prespawn_failure_discharges_intent(tmp_path):
    """AC-S3: a refusal before the spawn (no launcher) clears the
    intent — probe may then honestly answer 'never'."""
    runner = LocalRunner(str(tmp_path / "local.json"))
    runner._save({"handles": {}})          # store exists for 'never'
    with pytest.raises(RuntimeError, match="no launcher"):
        runner.start(helpers.make_local_packet(
            tmp_path, attempt_id="att-1", launcher="   "))
    assert not runner._intents.exists("att-1")
    assert runner.probe("att-1") == "never"


@pytest.mark.unit
def test_ac_s3_local_exec_failure_proves_non_spawn(tmp_path):
    """AC-S3: a Popen exec failure provably leaves no child — the
    intent is discharged and probe answers 'never'."""
    runner = LocalRunner(str(tmp_path / "local.json"))
    runner._save({"handles": {}})
    with pytest.raises(FileNotFoundError):
        runner.start(helpers.make_local_packet(
            tmp_path, attempt_id="att-1",
            launcher="no-such-binary-ac-s3-xyz"))
    assert not runner._intents.exists("att-1")
    assert runner.probe("att-1") == "never"


@pytest.mark.unit
def test_ac_s3_local_spawn_then_handle_failure_keeps_intent(
        tmp_path, monkeypatch):
    """AC-S3 crash point: the child spawned but the durable handle
    write failed — the intent survives, so a reconstructed runner
    probes 'unknown' and the reservation is held instead of freed
    under a live child."""
    spawned = []
    real_popen = subprocess.Popen

    def spy(*a, **k):
        proc = real_popen(*a, **k)
        spawned.append(proc)
        return proc

    monkeypatch.setattr(subprocess, "Popen", spy)
    runner = LocalRunner(str(tmp_path / "local.json"))
    runner._save({"handles": {}})

    def boom(state):
        raise RuntimeError("handle persist failed")

    runner._save = boom                    # die right after the spawn
    try:
        with pytest.raises(RuntimeError, match="persist failed"):
            runner.start(helpers.make_local_packet(
                tmp_path, attempt_id="att-1", launcher="sleep 30"))
        assert spawned, "the child really spawned"
        assert runner._intents.exists("att-1")
        # the intent even records the orphan's pid for follow-up
        # verification tooling
        rec = json.loads(
            open(runner._intents._path("att-1")).read())
        assert rec["pid"] == spawned[0].pid
        # restart: the reconstructed runner reads the same residue
        r2 = LocalRunner(str(tmp_path / "local.json"))
        assert r2.probe("att-1") == "unknown"
        assert spawned[0].poll() is None   # and the child is still alive
    finally:
        for proc in spawned:
            if proc.poll() is None:
                proc.kill()
                proc.wait()


@pytest.mark.unit
def test_ac_s3_local_intent_without_handle_survives_restart(tmp_path):
    runner = LocalRunner(str(tmp_path / "local.json"))
    runner._save({"handles": {}})
    runner._intents.write("att-x", "local", extra={"pid": 424242})
    r2 = LocalRunner(str(tmp_path / "local.json"))
    assert r2.probe("att-x") == "unknown"
    assert r2.probe("att-y") == "never"


@pytest.mark.unit
def test_ac_s3_local_ambiguous_spawn_exception_preserves_intent(
        tmp_path, monkeypatch):
    """AC-S3: a NON-OSError raised by Popen cannot prove no child was
    spawned (a wrapped/patched Popen may raise after fork) — the
    durable intent survives, probe answers 'unknown', and a
    reconstructed runner agrees."""
    runner = LocalRunner(str(tmp_path / "local.json"))
    runner._save({"handles": {}})
    packet = helpers.make_local_packet(
        tmp_path, attempt_id="att-1", launcher="sleep 30")

    def ambiguous(*args, **kwargs):
        raise RuntimeError("spawn outcome unknown")

    monkeypatch.setattr(subprocess, "Popen", ambiguous)
    with pytest.raises(RuntimeError, match="spawn outcome unknown"):
        runner.start(packet)
    assert runner._intents.exists("att-1")
    assert runner.probe("att-1") == "unknown"
    r2 = LocalRunner(str(tmp_path / "local.json"))     # restart
    assert r2.probe("att-1") == "unknown"


@pytest.mark.unit
def test_ac_s3_local_spawn_oserror_proves_non_spawn(
        tmp_path, monkeypatch):
    """AC-S3: Popen's documented spawn-failure class — OSError from
    fork/exec failure — provably leaves no child, so the intent is
    discharged and probe may honestly answer 'never'."""
    runner = LocalRunner(str(tmp_path / "local.json"))
    runner._save({"handles": {}})
    packet = helpers.make_local_packet(
        tmp_path, attempt_id="att-1", launcher="sleep 30")

    def no_spawn(*args, **kwargs):
        raise OSError(errno.EAGAIN, "resource temporarily unavailable")

    monkeypatch.setattr(subprocess, "Popen", no_spawn)
    with pytest.raises(OSError):
        runner.start(packet)
    assert not runner._intents.exists("att-1")
    assert runner.probe("att-1") == "never"


@pytest.mark.unit
def test_ac_s3_intent_write_fsyncs_directory_chain(
        tmp_path, monkeypatch):
    """AC-S3 directory-creation durability: writing an intent into a
    freshly created intents dir fsyncs EVERY ancestor that gained an
    entry — an fsynced file inside an undurable directory can still
    vanish with it on crash."""
    runner = LocalRunner(str(tmp_path / "deep" / "nested" / "local.json"))
    synced = []
    real_fsync = os.fsync

    def spy(fd):
        if os.path.isdir(f"/proc/self/fd/{fd}"):
            synced.append(os.path.realpath(f"/proc/self/fd/{fd}"))
        return real_fsync(fd)

    monkeypatch.setattr("scopepilot.runners.os.fsync", spy)
    runner._intents.write("att-1", "local")
    intents_dir = os.path.realpath(runner._intents.dir)
    # the file's own dir is fsynced after the rename, and each ancestor
    # that gained a directory entry is fsynced by _makedirs_durable
    for d in (intents_dir, os.path.dirname(intents_dir),
              str(tmp_path / "deep"), str(tmp_path)):
        assert os.path.realpath(d) in synced


@pytest.mark.unit
def test_ac_s3_fsync_dir_failure_propagates(tmp_path):
    """AC-S3 fail-closed: _fsync_dir never swallows — a directory that
    cannot be opened/synced makes the durability claim false, so the
    error must reach the caller instead of being dropped."""
    with pytest.raises(OSError):
        runners._fsync_dir(str(tmp_path / "no-such-dir"))


@pytest.mark.unit
def test_ac_s3_intent_update_on_missing_file_stays_durable(tmp_path):
    """AC-S3: update() must never create an unf synced new entry — a
    missing intent file falls back to the durable write path."""
    runner = LocalRunner(str(tmp_path / "local.json"))
    runner._intents.update("att-1", "local", extra={"pid": 123})
    assert runner._intents.exists("att-1")
    runner._save({"handles": {}})
    assert runner.probe("att-1") == "unknown"


@pytest.mark.unit
def test_ac_s3_intent_dir_fsync_failure_blocks_start(
        tmp_path, monkeypatch):
    """AC-S3 fail-closed ordering: if the start-intent cannot be made
    durable (directory fsync fails), start() raises BEFORE any spawn —
    a spawn under an undurable intent could orphan a child no probe
    could ever see."""
    runner = LocalRunner(str(tmp_path / "local.json"))
    spawned = []
    real_popen = subprocess.Popen

    def spy(*a, **k):
        spawned.append(real_popen(*a, **k))
        return spawned[-1]

    monkeypatch.setattr(subprocess, "Popen", spy)

    def boom(path):
        raise OSError("dir fsync failed")

    monkeypatch.setattr(runners, "_fsync_dir", boom)
    with pytest.raises(OSError, match="dir fsync failed"):
        runner.start(helpers.make_local_packet(
            tmp_path, attempt_id="att-1", launcher="sleep 30"))
    assert not spawned                           # spawn never attempted
    assert runner.probe("att-1") == "unknown"


@pytest.mark.unit
def test_ac_s3_handle_save_fsync_failure_fails_closed(
        tmp_path, monkeypatch):
    """AC-S3 fail-closed ordering: a directory-fsync failure while the
    durable handle is saved propagates out of start() — the caller is
    told the launch is unresolved rather than trusting a record a
    crash could silently drop. The intent is preserved and probe()
    never reports 'never' while a child may live."""
    state_path = str(tmp_path / "local.json")
    runner = LocalRunner(state_path)
    os.makedirs(runner._intents.dir)   # isolate the failure to _save
    packet = helpers.make_local_packet(
        tmp_path, attempt_id="att-1", launcher="sleep 30")
    spawned = []
    real_popen = subprocess.Popen

    def spy(*a, **k):
        spawned.append(real_popen(*a, **k))
        return spawned[-1]

    monkeypatch.setattr(subprocess, "Popen", spy)
    state_dir = os.path.realpath(tmp_path)
    real_fsd = runners._fsync_dir

    def fail_state_dir(path):
        if os.path.realpath(path) == state_dir:
            raise OSError("dir fsync failed")
        return real_fsd(path)

    monkeypatch.setattr(runners, "_fsync_dir", fail_state_dir)
    try:
        with pytest.raises(OSError, match="dir fsync failed"):
            runner.start(packet)
        assert spawned                           # child really spawned
        assert runner._intents.exists("att-1")   # intent preserved
        # evidence is never 'never' while a child may live — the
        # re-written handle record reads 'launched' on disk
        assert LocalRunner(state_path).probe("att-1") != "never"
    finally:
        for proc in spawned:
            if proc.poll() is None:
                proc.kill()
                proc.wait()


# ---------- AcpxRunner: residue semantics (no sandbox needed) ------------

def _acpx(profile_dir):
    return AcpxRunner(str(profile_dir), acpx_path="/nonexistent-acpx",
                      env_allowlist=FAKE_ENV)


@pytest.mark.unit
def test_ac_s3_acpx_probe_unknown_for_launch_intent(tmp_path):
    """AC-S3: a surviving 'launching' intent without a handle is
    'unknown', never 'never' — even after reconstruction."""
    profile = tmp_path / "profiles"
    runner = _acpx(profile)
    runner._save({"handles": {}})          # store exists for 'never'
    attempt_dir = profile / "acct-a" / "attempts" / "att-1"
    attempt_dir.mkdir(parents=True)
    runner._write_durable(str(attempt_dir / "launching"),
                          json.dumps({"attempt_id": "att-1"}))
    r2 = _acpx(profile)                    # restart
    assert r2.probe("att-1") == "unknown"
    assert r2.probe("att-2") == "never"


@pytest.mark.unit
def test_ac_s3_acpx_handle_outranks_stale_intent(tmp_path):
    """AC-S3 ordering: probe checks the handle first — a 'launching'
    file that survived its discharge cannot mask a durable handle."""
    profile = tmp_path / "profiles"
    runner = _acpx(profile)
    runner._save({"handles": {
        "acpx-att-1": {"attempt_id": "att-1", "status": "running",
                       "pid": 1, "session": "s", "cwd": "/",
                       "account_id": "acct-a"}}})
    attempt_dir = profile / "acct-a" / "attempts" / "att-1"
    attempt_dir.mkdir(parents=True)
    (attempt_dir / "launching").write_text("{}")
    assert runner.probe("att-1") == "launched"


@pytest.mark.unit
def test_ac_s3_acpx_bare_attempt_dir_is_ambiguous(tmp_path):
    """AC-S3: even a bare attempt dir (crash before the intent file was
    written) is ambiguous evidence — 'unknown', not 'never'."""
    profile = tmp_path / "profiles"
    runner = _acpx(profile)
    runner._save({"handles": {}})
    (profile / "acct-a" / "attempts" / "att-1").mkdir(parents=True)
    assert runner.probe("att-1") == "unknown"


@pytest.mark.unit
def test_ac_s3_acpx_probe_rechecks_handle_after_residue_removed(
        tmp_path, monkeypatch):
    """AC-S3 probe snapshot: an acpx start may publish its durable
    handle and remove the attempt dir between the probe's handle read
    and residue glob — the probe must re-sample the handle before it
    can ever answer 'never'."""
    profile = tmp_path / "profiles"
    runner = _acpx(profile)
    runner._save({"handles": {}})
    attempt_dir = profile / "acct-a" / "attempts" / "att-1"
    attempt_dir.mkdir(parents=True)
    runner._write_durable(str(attempt_dir / "launching"),
                          json.dumps({"attempt_id": "att-1"}))
    real_load = runner._load

    def publish_mid_sample():
        snapshot = real_load()
        runner._save({"handles": {
            "acpx-att-1": {"attempt_id": "att-1",
                           "status": "running"}}})
        shutil.rmtree(str(attempt_dir), ignore_errors=True)
        return snapshot

    monkeypatch.setattr(runner, "_load", publish_mid_sample)
    assert runner.probe("att-1") == "launched"


@pytest.mark.unit
def test_ac_s3_acpx_probe_residue_arriving_mid_sample_is_unknown(
        tmp_path, monkeypatch):
    """AC-S3 probe snapshot, opposite direction: an attempt dir that
    appears DURING the probe's handle read must not report 'never' —
    the second residue sample catches it as 'unknown'."""
    profile = tmp_path / "profiles"
    runner = _acpx(profile)
    runner._save({"handles": {}})
    real_load = runner._load

    def residue_mid_sample():
        snapshot = real_load()
        (profile / "acct-a" / "attempts" / "att-1").mkdir(
            parents=True, exist_ok=True)
        return snapshot

    monkeypatch.setattr(runner, "_load", residue_mid_sample)
    assert runner.probe("att-1") == "unknown"


@pytest.mark.integration
def test_ac_s3_acpx_ambiguous_spawn_exception_preserves_intent(
        tmp_path, fake_acpx, capture, monkeypatch):
    """AC-S3: a NON-OSError raised at the supervisor spawn cannot prove
    no supervisor was spawned — the durable intent and attempt dir
    survive, so probe() answers 'unknown', never 'never', across a
    reconstructed runner."""
    require_sandbox()
    runner = make_runner(tmp_path, fake_acpx, capture)
    packet = make_packet(tmp_path, prompt="work SCENARIO=done")
    real_popen = subprocess.Popen

    def ambiguous(argv, *a, **k):
        if list(argv[:2]) == [sys.executable, "-c"]:
            raise RuntimeError("spawn outcome unknown")
        return real_popen(argv, *a, **k)

    monkeypatch.setattr(subprocess, "Popen", ambiguous)
    with pytest.raises(RuntimeError, match="spawn outcome unknown"):
        runner.start(packet)
    attempt_dir = os.path.join(
        str(tmp_path / "profiles"), "acct-a", "attempts", "att-1")
    assert os.path.exists(os.path.join(attempt_dir, "launching"))
    r2 = make_runner(tmp_path, fake_acpx, capture)
    r2._save({"handles": {}})
    assert r2.probe("att-1") == "unknown"
    assert r2.probe("att-2") == "never"


@pytest.mark.integration
def test_ac_s3_acpx_spawn_oserror_proves_non_spawn(
        tmp_path, fake_acpx, capture, monkeypatch):
    """AC-S3: an OSError at the supervisor spawn (fork/exec failure)
    provably leaves no supervisor — the residue is dropped so probe
    may honestly answer 'never'."""
    require_sandbox()
    runner = make_runner(tmp_path, fake_acpx, capture)
    packet = make_packet(tmp_path, prompt="work SCENARIO=done")
    real_popen = subprocess.Popen

    def no_spawn(argv, *a, **k):
        if list(argv[:2]) == [sys.executable, "-c"]:
            raise FileNotFoundError("exec failed")
        return real_popen(argv, *a, **k)

    monkeypatch.setattr(subprocess, "Popen", no_spawn)
    with pytest.raises(FileNotFoundError):
        runner.start(packet)
    attempt_dir = os.path.join(
        str(tmp_path / "profiles"), "acct-a", "attempts", "att-1")
    assert not os.path.exists(attempt_dir)
    runner._save({"handles": {}})          # store exists for 'never'
    assert runner.probe("att-1") == "never"


# ---------- AcpxRunner through the real sandboxed start ------------------

@pytest.mark.integration
def test_ac_s3_acpx_intent_is_durable_before_spawn(
        tmp_path, fake_acpx, capture, monkeypatch):
    """AC-S3 ordering, observed at the spawn boundary: the fsynced
    'launching' intent must already exist when the supervisor is
    spawned, and is discharged once the durable handle exists."""
    require_sandbox()
    runner = make_runner(tmp_path, fake_acpx, capture)
    packet = make_packet(tmp_path, prompt="work SCENARIO=done")
    attempt_dir = os.path.join(
        str(tmp_path / "profiles"), "acct-a", "attempts", "att-1")
    seen = {}
    real_popen = subprocess.Popen

    def spy(argv, *a, **k):
        if list(argv[:2]) == [sys.executable, "-c"]:
            seen["intent_at_spawn"] = os.path.exists(
                os.path.join(attempt_dir, "launching"))
        return real_popen(argv, *a, **k)

    monkeypatch.setattr(subprocess, "Popen", spy)
    handle = runner.start(packet)
    wait_status(runner, handle)
    assert seen["intent_at_spawn"] is True       # intent preceded spawn
    # discharged once the handle is durable — no stale intent remains
    assert not os.path.exists(
        os.path.join(attempt_dir, "launching"))
    assert runner.probe("att-1") == "launched"


@pytest.mark.integration
def test_ac_s3_acpx_crash_between_intent_and_spawn_keeps_unknown(
        tmp_path, fake_acpx, capture, monkeypatch):
    """AC-S3 crash point, simulated restart: the coordinator dies at
    the supervisor spawn itself (a BaseException — the pre-spawn
    cleanup never runs). The fsynced intent survives and the
    reconstructed runner probes 'unknown': held, never released on a
    false 'never'."""
    require_sandbox()
    runner = make_runner(tmp_path, fake_acpx, capture)
    packet = make_packet(tmp_path, prompt="work SCENARIO=done")
    real_popen = subprocess.Popen

    def die(argv, *a, **k):
        if list(argv[:2]) == [sys.executable, "-c"]:
            raise SystemExit(137)                # SIGKILL window
        return real_popen(argv, *a, **k)

    monkeypatch.setattr(subprocess, "Popen", die)
    with pytest.raises(SystemExit):
        runner.start(packet)
    attempt_dir = os.path.join(
        str(tmp_path / "profiles"), "acct-a", "attempts", "att-1")
    assert os.path.exists(os.path.join(attempt_dir, "launching"))
    r2 = make_runner(tmp_path, fake_acpx, capture)
    r2._save({"handles": {}})                    # store exists for 'never'
    assert r2.probe("att-1") == "unknown"
    assert r2.probe("att-2") == "never"


@pytest.mark.integration
def test_ac_s3_acpx_crash_between_spawn_and_handle_keeps_unknown(
        tmp_path, fake_acpx, capture):
    """AC-S3 crash point: the supervisor spawned but the coordinator
    died before handles.json — intent + attempt-dir residue survive
    and the reconstructed runner probes 'unknown' while the child may
    still be alive (the reservation must be held)."""
    require_sandbox()
    runner = make_runner(tmp_path, fake_acpx, capture,
                         extra_env={"ACPX_FAKE_SLEEP": "30"})
    runner.start(make_packet(tmp_path, attempt="att-0", prompt="work"))
    wait_status(runner, "acpx-att-0")

    def boom(state):
        raise RuntimeError("persist failed")

    runner._save = boom                          # die right after spawn
    try:
        with pytest.raises(RuntimeError, match="persist failed"):
            runner.start(make_packet(tmp_path, attempt="att-1",
                                     prompt="x SCENARIO=sleep"))
        attempt_dir = os.path.join(
            str(tmp_path / "profiles"), "acct-a", "attempts", "att-1")
        assert os.path.exists(
            os.path.join(attempt_dir, "launching"))
        r2 = make_runner(tmp_path, fake_acpx, capture)
        assert r2.probe("att-1") == "unknown"
        assert r2.probe("att-0") == "launched"
        assert r2.probe("att-9") == "never"
    finally:
        for proc in runner._procs.values():
            if proc.poll() is None:
                proc.kill()
                proc.wait()


# ---------- scheduler integration: intent across a restart ---------------

def _setup_worker(env):
    helpers.make_project(env, "p1")
    helpers.make_account(env, "w-1", grants=[("p1", "worker", "fake")])
    helpers.make_task(env, "t1", selector=helpers.exact("w-1"),
                      backend="fake")
    return helpers.task_row(env, "t1")


def _reserve(env, task):
    with tx(env.conn):
        attempt, reason = scheduler.reserve(
            env.conn, task, now=env.clock.now(), runner_name="fake")
    assert attempt is not None, reason
    return attempt


def _free_worker_slots(env):
    return env.conn.execute(
        "SELECT COUNT(*) FROM worker_slots WHERE attempt_id IS NULL"
    ).fetchone()[0]


@pytest.mark.integration
def test_ac_s3_reconcile_holds_surviving_intent(env):
    """AC-S3 end-to-end: a reservation whose runner start died between
    the durable intent and the durable handle (simulated restart)
    reconciles as quarantined with BOTH holds — never released on a
    false 'never'. Once the residue is honestly discharged the
    evidence resolves it."""
    task = _setup_worker(env)
    attempt = _reserve(env, task)
    aid = attempt["attempt_id"]
    env.runner._save({"handles": {}})       # runner was alive once
    env.runner._intents.write(aid, "fake")  # <- died mid-start here

    rep = scheduler.reconcile(env.conn, {"fake": env.runner},
                              now=env.clock.now())
    att = helpers.attempt_row(env, aid)
    assert att["state"] == "quarantined"
    assert aid in rep["quarantined"]
    assert aid not in rep["released"]
    assert helpers.free_account_slots(env, "w-1") == 0
    assert _free_worker_slots(env) == 1

    # the intent is discharged only by real evidence — here the
    # operator proves non-spawn and clears it; probe may then honestly
    # answer 'never' and reconcile releases the reservation
    env.runner._intents.clear(aid)
    rep = scheduler.reconcile(env.conn, {"fake": env.runner},
                              now=env.clock.now())
    assert aid in rep["released"]
    att = helpers.attempt_row(env, aid)
    assert att["state"] == "stopped"
    assert helpers.free_account_slots(env, "w-1") == 1
    assert _free_worker_slots(env) == 2


@pytest.mark.integration
def test_ac_s3_reconcile_reattaches_durable_handle(env):
    """AC-S3 end-to-end: an intent discharged by a durable handle
    leaves clean evidence — reconcile reattaches the attempt and both
    holds stay bound."""
    task = _setup_worker(env)
    attempt = _reserve(env, task)
    aid = attempt["attempt_id"]
    env.runner.start({"attempt_id": aid})
    assert not env.runner._intents.exists(aid)

    rep = scheduler.reconcile(env.conn, {"fake": env.runner},
                              now=env.clock.now())
    assert aid in rep["reattached"]
    att = helpers.attempt_row(env, aid)
    assert att["state"] == "running"
    assert helpers.free_account_slots(env, "w-1") == 0
    assert _free_worker_slots(env) == 1
