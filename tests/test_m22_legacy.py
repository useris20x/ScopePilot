"""M22 AC-L1/AC-C3: recovery of pre-cgroup local worker rows."""

import hashlib
import inspect
import json
import os
import shlex
import signal
import stat
import subprocess
import time

import pytest

from scopepilot import accounts, gitops, handoff, scheduler
from scopepilot.cli import main as cli_main
from scopepilot.db import tx
from scopepilot.errors import Conflict
from scopepilot.runners import (LocalRunner, _ProcTable, _owned_pid,
                                _proc_identity, _read_process_info)

from helpers import (attempt_row, exact, free_account_slots, make_account,
                     make_task, pool, task_row)


def _wait_for(path, timeout=10):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if os.path.exists(path):
            return
        time.sleep(0.02)
    raise AssertionError(f"timed out waiting for {path}")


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


def _proof(path, pid, nonce="legacy-scan-proof", evidence=None):
    proof = {"pid": pid, "nonce": nonce, "complete": True, "members": {}}
    if evidence is not None:
        proof["evidence"] = evidence
    path.write_text(json.dumps(proof))
    return hashlib.sha256(nonce.encode()).hexdigest()


def _legacy_row(attempt_id, pid, identity, pgid, proof_path, nonce_hash,
                members=None):
    return {
        "attempt_id": attempt_id, "pid": pid,
        "proc_identity": list(identity) if identity else None,
        "pgid": pgid, "sid": pgid,
        "exit_proof_path": str(proof_path),
        "exit_proof_nonce_sha256": nonce_hash,
        "tree_members": members or {},
        "tree_exit_proof": "supervisor-empty-v1",
        "status": "cancelled",
    }


def _member(pid):
    info = _read_process_info(pid)
    return {"ppid": info["ppid"], "pgid": info["pgid"],
            "sid": info["sid"], "identity": list(info["identity"])}


def _write_local_state(env, handle, row):
    runner = LocalRunner(os.path.join(env.data_dir, "local-runner.json"))
    state = runner._load()
    state["handles"][handle] = row
    runner._save(state)
    return runner


def _seed_terminal_attempt(env, attempt_id="att-legacy", account_id="acct-legacy",
                           task_id=None, backend="local", runner="local",
                           external_handle=None, task_status="in_progress"):
    task_id = task_id or f"task-{attempt_id}"
    external_handle = external_handle or f"local-{attempt_id}"
    make_account(env, account_id,
                 grants=[("p1", "worker", backend)], capacity=1)
    make_task(env, task_id, selector=exact(account_id), backend=backend)
    env.conn.execute(
        "UPDATE tasks SET status=? WHERE task_id=?", (task_status, task_id))
    cur = env.conn.execute(
        "INSERT INTO fences (attempt_id, created_at) VALUES (?, ?)",
        (attempt_id, str(env.clock.now())))
    fence = cur.lastrowid
    env.conn.execute(
        "UPDATE tasks SET active_fence=? WHERE task_id=?", (fence, task_id))
    env.conn.execute(
        "INSERT INTO attempts (attempt_id, project_id, task_id, task_revision,"
        " role, backend, account_id, state, base_sha, packet_digest, fence,"
        " external_handle, runner, deadline_at, created_at, updated_at)"
        " VALUES (?, 'p1', ?, 1, 'worker', ?, ?, 'stopped', NULL, 'digest',"
        " ?, ?, ?, ?, ?, ?)",
        (attempt_id, task_id, backend, account_id, fence, external_handle,
         runner, env.clock.now() + 3600, str(env.clock.now()),
         str(env.clock.now())))
    env.conn.execute(
        "INSERT INTO dispatch_intents (intent_id, attempt_id, packet_digest,"
        " status, created_at) VALUES (?, ?, 'digest', 'launched', ?)",
        (f"di-{attempt_id}", attempt_id, str(env.clock.now())))
    return attempt_id, task_id, external_handle


def _seed_dead_legacy(env, tmp_path, attempt_id="att-legacy",
                      account_id="acct-legacy"):
    aid, task_id, handle = _seed_terminal_attempt(
        env, attempt_id, account_id)
    proof_path = tmp_path / f"proof-{aid}.json"
    nonce_hash = _proof(proof_path, 99999999)
    row = _legacy_row(aid, 99999999, ("boot", "missing"), 99999999,
                      proof_path, nonce_hash)
    runner = _write_local_state(env, handle, row)
    return runner, aid, task_id, handle


def _scan_row(row):
    return scheduler._scan_legacy_identity_evidence(
        [{"source": "handle:test", "record": row}])


def _runner_with_row(tmp_path, attempt_id, row):
    state_path = tmp_path / f"local-state-{attempt_id}.json"
    state_path.write_text(json.dumps(
        {"handles": {f"local-{attempt_id}": row}}))
    return LocalRunner(str(state_path))


def _classify_row(tmp_path, attempt_id, row):
    runner = _runner_with_row(tmp_path, attempt_id, row)
    return scheduler._classify_legacy_local_attempt(
        runner, {"attempt_id": attempt_id,
                 "external_handle": f"local-{attempt_id}"})


@pytest.mark.unit
def test_ac_l1_unit_scope_identity_is_attempt_bound():
    """AC-L1: only a D-228 unit/cgroup identity bound to this attempt is
    modern scope evidence; labels and other attempts' scopes are not."""
    attempt_id = "abc123def456"
    assert scheduler._scope_identity_present(
        {"scope_unit": f"sp-att-{attempt_id}.scope"}, attempt_id)
    assert scheduler._scope_identity_present(
        {"cgroup_path": "/sys/fs/cgroup/user.slice/"
         f"sp-att-{attempt_id}.scope"}, attempt_id)
    assert scheduler._scope_identity_present(
        {"cgroup_path": "/user.slice/user-1000.slice/"
         f"sp-att-{attempt_id}.scope"}, attempt_id)
    assert scheduler._scope_identity_present(
        {"scope": {"unit": f"sp-att-{attempt_id}"}}, attempt_id)
    assert not scheduler._scope_identity_present(
        {"scope_unit": "sp-att-other.scope"}, attempt_id)
    assert not scheduler._scope_identity_present(
        {"scope_proof": True}, attempt_id)
    assert not scheduler._scope_identity_present(
        {"cgroup_path": "/sys/fs/cgroup/user.slice/other.scope"},
        attempt_id)
    assert not scheduler._scope_identity_present(
        {"cgroup_path": f"/tmp/sp-att-{attempt_id}.scope"}, attempt_id)


def _scoped_process_row(attempt_id, **extra):
    row = {"attempt_id": attempt_id, "pid": 99999999,
           "proc_identity": ["boot", "missing"], "pgid": 99999999,
           "scope_unit": f"sp-att-{attempt_id}.scope",
           "cgroup_path": "/sys/fs/cgroup/user.slice/"
                          f"sp-att-{attempt_id}.scope"}
    row.update(extra)
    return row


@pytest.mark.unit
def test_ac_l1_unit_scope_name_without_proof_is_rechecked(
        tmp_path, monkeypatch):
    """AC-L1 regression: a bound scope name alone is not termination
    proof. The classifier must consult the D-228 scope observer; when
    that scope is live the row is live even with no legacy PID match."""
    attempt_id = "scopeunitlive"
    row = _scoped_process_row(attempt_id)
    called = []
    monkeypatch.setattr(
        scheduler, "_observe_scope_state",
        lambda rec: (called.append(rec["scope_unit"]),
                     ("live", {"pids": [4321]}))[1])

    scan = _classify_row(tmp_path, attempt_id, row)

    assert called == [f"sp-att-{attempt_id}.scope"]
    assert scan["classification"] == "live"
    assert any("scope cgroup is live" in item for item in scan["live"])


@pytest.mark.unit
def test_ac_l1_unit_scope_gone_without_inflight_launcher_is_modern(
        tmp_path, monkeypatch):
    """AC-L1: once launch evidence is complete, the D-228 kernel/systemd
    empty-or-gone observation is the scope termination proof even when no
    persisted cancellation proof was written."""
    attempt_id = "scopeunitgone"
    row = _scoped_process_row(attempt_id)
    monkeypatch.setattr(
        scheduler, "_observe_scope_state",
        lambda rec: ("gone", {"load_state": "not-found",
                              "active_state": "inactive"}))

    scan = _classify_row(tmp_path, attempt_id, row)

    assert scan["classification"] == "modern"
    assert scan["live"] == []
    assert scan["ambiguous"] == []


@pytest.mark.unit
def test_ac_l1_unit_ambiguous_scope_proof_fails_closed(
        tmp_path, monkeypatch):
    """AC-L1/AC-C3 regression: an unrecognized proof label is corrupt or
    ambiguous evidence, never modern termination proof, even when the
    scope currently looks gone."""
    attempt_id = "scopebadproof"
    row = _scoped_process_row(
        attempt_id, scope_exit_proof="scan-empty-legacy",
        tree_exit_proof="scan-empty-legacy")
    monkeypatch.setattr(
        scheduler, "_observe_scope_state",
        lambda rec: ("gone", {"load_state": "not-found",
                              "active_state": "inactive"}))

    scan = _classify_row(tmp_path, attempt_id, row)

    assert scan["classification"] == "ambiguous"
    assert any("invalid scope proof" in item
               for item in scan["ambiguous"])


@pytest.mark.unit
def test_ac_l1_unit_scope_death_does_not_hide_live_recorded_identity(
        tmp_path, monkeypatch):
    """AC-L1/AC-C3: even a valid scope proof does not erase contradictory
    live recorded PID/start identity evidence; live identity wins and the
    attempt must be quarantined."""
    attempt_id = "scopeliveident"
    row = _scoped_process_row(
        attempt_id, pid=300, proc_identity=["boot", "same-start"],
        pgid=300, scope_exit_proof="systemd-unit-gone-v1",
        tree_exit_proof="systemd-unit-gone-v1")
    monkeypatch.setattr(
        scheduler, "_observe_scope_state",
        lambda rec: ("gone", {"load_state": "not-found",
                              "active_state": "inactive"}))
    monkeypatch.setattr(scheduler, "_read_proc_table", lambda: _ProcTable({
        300: {"ppid": 1, "pgid": 300, "sid": 300, "state": "S",
              "identity": ("boot", "same-start")}}))

    scan = _classify_row(tmp_path, attempt_id, row)

    assert scan["classification"] == "live"
    assert any("pid 300" in item for item in scan["live"])


@pytest.mark.unit
def test_ac_l1_unit_start_completing_during_scan_makes_evidence_stale(
        tmp_path, monkeypatch):
    """AC-L1 concurrency regression: a launcher that begins and finishes
    inside the scan leaves no residue at either edge, but the completion
    count changes. That instability vetoes disappearance proof and fails
    closed instead of producing a false modern classification."""
    attempt_id = "scopestartrace"
    row = _scoped_process_row(
        attempt_id, scope_exit_proof="systemd-unit-gone-v1",
        tree_exit_proof="systemd-unit-gone-v1")
    monkeypatch.setattr(
        scheduler, "_observe_scope_state",
        lambda rec: ("gone", {"load_state": "not-found",
                              "active_state": "inactive"}))
    samples = iter([(0, 0), (1, 0)])
    monkeypatch.setattr(scheduler, "_start_activity",
                        lambda attempt: next(samples))

    scan = _classify_row(tmp_path, attempt_id, row)

    assert scan["classification"] == "ambiguous"
    assert any("launch evidence changed" in item
               for item in scan["ambiguous"])


@pytest.mark.unit
def test_ac_l1_unit_unbound_scope_material_is_never_modern(
        tmp_path, monkeypatch):
    """AC-L1: another attempt's unit or a malformed scope label cannot
    make the row modern. Unbound scope-shaped evidence is ambiguity."""
    attempt_id = "scopeunbound"
    row = _scoped_process_row(attempt_id,
                              scope_unit="sp-att-other.scope")
    monkeypatch.setattr(
        scheduler, "_observe_scope_state",
        lambda rec: (_ for _ in ()).throw(
            AssertionError("unbound scope must not be observed")))

    scan = _classify_row(tmp_path, attempt_id, row)

    assert scan["classification"] == "ambiguous"
    assert any("unbound or malformed scope identity" in item
               for item in scan["ambiguous"])


@pytest.mark.unit
def test_ac_l1_unit_launch_completion_ambiguity_settled_vs_unsettled_and_changing(
        env, tmp_path, monkeypatch):
    """AC-L1 regression (D-231): a stable settled scheduler launch intent
    (sample[0] is True, unchanged across scan edges) is accepted by
    _launch_intent_releasable and does not re-quarantine a proven modern
    attempt; unsettled, malformed, and changing intents still fail closed."""
    settled = (True, 111, 222)
    settled_rewritten = (True, 333, 444)
    unsettled = (False, 111, 222)
    quiet = (0, 0)

    def sample(sched, runner_sample=None, activity=quiet):
        return {"runner": runner_sample, "scheduler": sched,
                "activity": activity}

    assert scheduler._launch_completion_ambiguity(
        env.conn, [], "att-x", sample(settled), sample(settled)) == []
    assert scheduler._launch_completion_ambiguity(
        None, [], "att-x", sample(settled), sample(settled)) == []

    unsettled_reasons = scheduler._launch_completion_ambiguity(
        env.conn, [], "att-x", sample(unsettled), sample(unsettled))
    assert any("unsettled" in r for r in unsettled_reasons)

    malformed_reasons = scheduler._launch_completion_ambiguity(
        env.conn, [], "att-x",
        sample(scheduler._LAUNCH_INTENT_ERROR),
        sample(scheduler._LAUNCH_INTENT_ERROR))
    assert any("malformed" in r for r in malformed_reasons)

    for before_sched, after_sched in (
        (None, settled),
        (unsettled, settled),
        (settled, settled_rewritten),
        (settled, None),
    ):
        changed = scheduler._launch_completion_ambiguity(
            env.conn, [], "att-x",
            sample(before_sched), sample(after_sched))
        assert any("launch evidence changed" in r for r in changed), (
            before_sched, after_sched, changed)

    attempt_id = "scopesettled"
    row = _scoped_process_row(
        attempt_id, scope_exit_proof="systemd-unit-gone-v1",
        tree_exit_proof="systemd-unit-gone-v1")
    runner = _runner_with_row(tmp_path, attempt_id, row)
    scheduler._write_launch_intent(env.conn, attempt_id)
    scheduler._settle_launch_intent(env.conn, attempt_id)
    monkeypatch.setattr(
        scheduler, "_observe_scope_state",
        lambda rec: ("gone", {"load_state": "not-found",
                              "active_state": "inactive"}))

    scan = scheduler._classify_legacy_local_attempt(
        runner, {"attempt_id": attempt_id,
                 "external_handle": f"local-{attempt_id}"},
        conn=env.conn)

    assert scan["classification"] == "modern"
    assert scan["live"] == []
    assert scan["ambiguous"] == []


@pytest.mark.unit
def test_ac_l1_unit_scoped_missing_exit_proof_vs_legacy_missing_exit_proof(
        tmp_path, monkeypatch):
    """AC-L1/AC-C3 regression: D-228 cgroup.kill terminates the supervisor
    before it writes exit_proof_path, so a missing legacy exit-proof file
    is expected on a bound scoped handle (validated by scope observer),
    whereas malformed proof files and missing legacy proof files on
    pre-cgroup handles still fail closed."""
    monkeypatch.setattr(
        scheduler, "_observe_scope_state",
        lambda rec: ("gone", {"load_state": "not-found",
                              "active_state": "inactive"}))

    missing_proof = tmp_path / "never-written-proof.json"
    scoped_row = _scoped_process_row(
        "scopedmissing",
        exit_proof_path=str(missing_proof),
        exit_proof_nonce_sha256="deadbeef",
        scope_exit_proof="systemd-unit-gone-v1",
        tree_exit_proof="systemd-unit-gone-v1")
    scoped_scan = _classify_row(tmp_path, "scopedmissing", scoped_row)
    assert scoped_scan["classification"] == "modern"
    assert scoped_scan["ambiguous"] == []

    corrupt_proof = tmp_path / "corrupt-proof.json"
    corrupt_proof.write_text("{not-json")
    corrupt_row = _scoped_process_row(
        "scopedcorrupt",
        exit_proof_path=str(corrupt_proof),
        exit_proof_nonce_sha256="deadbeef",
        scope_exit_proof="systemd-unit-gone-v1",
        tree_exit_proof="systemd-unit-gone-v1")
    corrupt_scan = _classify_row(tmp_path, "scopedcorrupt", corrupt_row)
    assert corrupt_scan["classification"] == "ambiguous"
    assert any("exit-proof-malformed-json" in item
               for item in corrupt_scan["ambiguous"])

    legacy_row = {
        "attempt_id": "legacymissing", "pid": 99999999,
        "proc_identity": ["boot", "missing"], "pgid": 99999999,
        "exit_proof_path": str(missing_proof),
        "exit_proof_nonce_sha256": "deadbeef",
        "tree_members": {}, "status": "cancelled",
    }
    legacy_scan = _classify_row(tmp_path, "legacymissing", legacy_row)
    assert legacy_scan["classification"] == "ambiguous"
    assert any("exit-proof-missing" in item
               for item in legacy_scan["ambiguous"])


@pytest.mark.unit
def test_ac_c3_unit_legacy_scan_proof_is_not_authoritative(monkeypatch):
    """AC-C3: an unversioned empty-tree proof cannot override live
    recorded identity evidence. The scan artifact is diagnostic only."""
    child = {"ppid": 1, "pgid": 300, "sid": 300,
             "identity": ("boot", "child-start")}
    row = {
        "pid": 300, "proc_identity": ["boot", "root-start"],
        "pgid": 300,
        "exit_proof_path": "proof.json",
        "exit_proof_nonce_sha256": "x",
        "tree_exit_proof": "supervisor-empty-v1",
        "tree_members": {"301": {**child, "identity": list(child["identity"])}},
    }
    monkeypatch.setattr(scheduler, "_read_proc_table", lambda: _ProcTable({
        301: {"ppid": 1, "pgid": 300, "sid": 300, "state": "S",
              "identity": ("boot", "child-start")}}))

    scan = _scan_row(row)

    assert scan["classification"] == "live"
    assert any("pid 301" in item for item in scan["live"])


@pytest.mark.unit
def test_ac_l1_unit_reused_pid_start_time_is_not_live(monkeypatch):
    """AC-L1: numeric PID reuse is not live identity. A current process
    at the recorded PID with a different boot/start identity is evidence
    that the original process is gone, not a match."""
    row = {"pid": 300, "proc_identity": ["boot", "old-start"],
           "pgid": 300, "tree_members": {}}
    monkeypatch.setattr(scheduler, "_read_proc_table", lambda: _ProcTable({
        300: {"ppid": 1, "pgid": 456, "sid": 456, "state": "S",
              "identity": ("boot", "new-start")}}))

    scan = _scan_row(row)

    assert scan["classification"] == "unproven"
    assert scan["live"] == []


@pytest.mark.unit
def test_ac_l1_unit_pgid_liveness_without_identity_is_ambiguous(
        monkeypatch):
    """AC-L1: a recorded PGID occupied only by an unrecognized process
    can be either a surviving descendant or group reuse; it fails closed."""
    row = {"pid": 300, "proc_identity": ["boot", "old-start"],
           "pgid": 300, "tree_members": {}}
    monkeypatch.setattr(scheduler, "_read_proc_table", lambda: _ProcTable({
        456: {"ppid": 1, "pgid": 300, "sid": 300, "state": "S",
              "identity": ("boot", "other-start")}}))

    scan = _scan_row(row)

    assert scan["classification"] == "ambiguous"
    assert any("pgid 300" in item for item in scan["ambiguous"])


@pytest.mark.unit
def test_ac_l1_unit_incomplete_proc_scan_fails_closed(monkeypatch):
    """AC-L1: incomplete /proc evidence is ambiguity, never a clean
    negative scan."""
    row = {"pid": 99999999, "proc_identity": ["boot", "missing"],
           "pgid": 99999999, "tree_members": {}}
    monkeypatch.setattr(
        scheduler, "_read_proc_table",
        lambda: _ProcTable({}, errors=["pid 123: unreadable"]))

    scan = _scan_row(row)

    assert scan["classification"] == "ambiguous"
    assert any("/proc scan incomplete" in item
               for item in scan["ambiguous"])


@pytest.mark.integration
def test_ac_l1_integration_before_reserve_live_identity_reholds_slots(
        env, tmp_path):
    """AC-L1: reserve() itself re-checks the terminal legacy row before
    selecting capacity. The live recorded process quarantines it and the
    new task cannot reuse the released account slot."""
    aid, task_id, handle = _seed_terminal_attempt(env)
    proc = subprocess.Popen(["sleep", "30"], start_new_session=True)
    try:
        ident = _proc_identity(proc.pid)
        pgid = os.getpgid(proc.pid)
        proof_path = tmp_path / "proof-live.json"
        nonce_hash = _proof(proof_path, proc.pid)
        row = _legacy_row(aid, proc.pid, ident, pgid, proof_path,
                          nonce_hash)
        _write_local_state(env, handle, row)
        make_task(env, "task-successor", selector=exact("acct-legacy"),
                  backend="local")

        out = scheduler.dispatch_pass(
            env.conn, "p1",
            {"local": LocalRunner(os.path.join(env.data_dir,
                                               "local-runner.json"))},
            now=env.clock.now())

        assert out["launched"] == []
        assert ("task-successor", "capacity-full") in out["waiting"]
        assert attempt_row(env, aid)["state"] == "quarantined"
        assert env.conn.execute(
            "SELECT COUNT(*) FROM account_slots WHERE attempt_id=?",
            (aid,)).fetchone()[0] == 1
        assert env.conn.execute(
            "SELECT COUNT(*) FROM worker_slots WHERE attempt_id=?",
            (aid,)).fetchone()[0] == 1
        assert free_account_slots(env, "acct-legacy") == 0
        assert out["legacy_warnings"][0]["warning"] == (
            "legacy-live-identity-quarantined")
    finally:
        try:
            proc.kill()
        except ProcessLookupError:
            pass
        proc.wait(timeout=5)


@pytest.mark.integration
def test_ac_l1_integration_valid_scope_proof_row_is_not_legacy_recovered(
        env, tmp_path, monkeypatch):
    """AC-L1/AC-C3: a stopped row with bound scope identity and a valid
    cgroup termination proof is modern recovery territory. Recovery must
    still revalidate the scope through the runner interface rather than
    treating the mere unit label as proof."""
    runner, aid, _, _ = _seed_dead_legacy(env, tmp_path,
                                          attempt_id="att-modern",
                                          account_id="acct-modern")
    handle = f"local-{aid}"
    state = runner._load()
    state["handles"][handle].update({
        "scope_unit": f"sp-att-{aid}.scope",
        "cgroup_path": "/sys/fs/cgroup/user.slice/"
                       f"sp-att-{aid}.scope",
        "scope_exit_proof": "systemd-unit-gone-v1",
        "tree_exit_proof": "systemd-unit-gone-v1"})
    runner._save(state)
    observed = []
    real_observe = scheduler._observe_scope_state

    def observing(rec):
        observed.append(dict(rec))
        return real_observe(rec)

    monkeypatch.setattr(scheduler, "_observe_scope_state", observing)

    report = scheduler.reconcile(
        env.conn, {"local": runner}, now=env.clock.now(), project_id="p1")

    assert observed and observed[0]["scope_unit"] == f"sp-att-{aid}.scope"
    assert aid in report["legacy_modern"]
    assert aid not in report["legacy_unproven"]
    assert attempt_row(env, aid)["state"] == "stopped"
    assert env.conn.execute(
        "SELECT COUNT(*) FROM events WHERE attempt_id=? AND kind LIKE"
        " 'attempt.legacy%'", (aid,)).fetchone()[0] == 0


@pytest.mark.integration
def test_ac_l1_integration_scope_name_without_proof_live_scope_holds_slots(
        env, tmp_path, monkeypatch):
    """AC-L1 regression: a scope name is not termination proof. When the
    recorded scope has no valid proof and the scope is live, startup
    recovery quarantines the terminal row and re-holds its slots."""
    runner, aid, _, _ = _seed_dead_legacy(
        env, tmp_path, attempt_id="att-scope-live",
        account_id="acct-scope-live")
    handle = f"local-{aid}"
    state = runner._load()
    row = state["handles"][handle]
    row.update({"scope_unit": f"sp-att-{aid}.scope",
                "cgroup_path": "/sys/fs/cgroup/user.slice/"
                               f"sp-att-{aid}.scope"})
    row.pop("tree_exit_proof", None)
    runner._save(state)
    monkeypatch.setattr(
        scheduler, "_observe_scope_state",
        lambda rec: ("live", {"pids": [4321], "populated": True}))

    report = scheduler.reconcile(
        env.conn, {"local": runner}, now=env.clock.now(), project_id="p1")

    assert aid in report["legacy_quarantined"]
    assert aid not in report["legacy_modern"]
    assert aid not in report["legacy_unproven"]
    assert attempt_row(env, aid)["state"] == "quarantined"
    assert env.conn.execute(
        "SELECT COUNT(*) FROM account_slots WHERE attempt_id=?",
        (aid,)).fetchone()[0] == 1
    assert env.conn.execute(
        "SELECT COUNT(*) FROM worker_slots WHERE attempt_id=?",
        (aid,)).fetchone()[0] == 1


@pytest.mark.integration
def test_ac_l1_integration_scope_proof_does_not_hide_live_identity(
        env, tmp_path, monkeypatch):
    """AC-L1/AC-C3 regression: even a syntactically valid scope proof is
    not authority over contradictory recorded identity evidence. A live
    PID with the recorded boot/start identity quarantines the row and its
    slots are held again."""
    runner, aid, _, _ = _seed_dead_legacy(
        env, tmp_path, attempt_id="att-scope-live-pid",
        account_id="acct-scope-live-pid")
    handle = f"local-{aid}"
    proc = subprocess.Popen(["sleep", "30"], start_new_session=True)
    try:
        ident = _proc_identity(proc.pid)
        pgid = os.getpgid(proc.pid)
        state = runner._load()
        state["handles"][handle].update({
            "pid": proc.pid, "proc_identity": list(ident), "pgid": pgid,
            "scope_unit": f"sp-att-{aid}.scope",
            "cgroup_path": "/sys/fs/cgroup/user.slice/"
                           f"sp-att-{aid}.scope",
            "scope_exit_proof": "systemd-unit-gone-v1",
            "tree_exit_proof": "systemd-unit-gone-v1"})
        runner._save(state)
        monkeypatch.setattr(
            scheduler, "_observe_scope_state",
            lambda rec: ("gone", {"load_state": "not-found",
                                  "active_state": "inactive"}))

        report = scheduler.reconcile(
            env.conn, {"local": runner}, now=env.clock.now(),
            project_id="p1")

        assert aid in report["legacy_quarantined"]
        assert aid not in report["legacy_modern"]
        assert attempt_row(env, aid)["state"] == "quarantined"
        assert env.conn.execute(
            "SELECT COUNT(*) FROM account_slots WHERE attempt_id=?",
            (aid,)).fetchone()[0] == 1
        assert env.conn.execute(
            "SELECT COUNT(*) FROM worker_slots WHERE attempt_id=?",
            (aid,)).fetchone()[0] == 1
    finally:
        try:
            proc.kill()
        except ProcessLookupError:
            pass
        proc.wait(timeout=5)


@pytest.mark.integration
def test_ac_l1_integration_ambiguous_scope_proof_fails_closed_and_holds(
        env, tmp_path, monkeypatch):
    """AC-L1 regression: a scope-shaped row carrying a legacy scan proof
    label has ambiguous proof, not modern proof. Even with a gone scope
    observation it is quarantined and capacity is re-held."""
    runner, aid, _, _ = _seed_dead_legacy(
        env, tmp_path, attempt_id="att-scope-bad-proof",
        account_id="acct-scope-bad-proof")
    handle = f"local-{aid}"
    state = runner._load()
    state["handles"][handle].update({
        "scope_unit": f"sp-att-{aid}.scope",
        "cgroup_path": "/sys/fs/cgroup/user.slice/"
                       f"sp-att-{aid}.scope",
        "scope_exit_proof": "scan-empty-legacy",
        "tree_exit_proof": "scan-empty-legacy"})
    runner._save(state)
    monkeypatch.setattr(
        scheduler, "_observe_scope_state",
        lambda rec: ("gone", {"load_state": "not-found",
                              "active_state": "inactive"}))

    report = scheduler.reconcile(
        env.conn, {"local": runner}, now=env.clock.now(), project_id="p1")

    assert aid in report["legacy_quarantined"]
    assert aid not in report["legacy_modern"]
    assert attempt_row(env, aid)["state"] == "quarantined"
    assert env.conn.execute(
        "SELECT COUNT(*) FROM account_slots WHERE attempt_id=?",
        (aid,)).fetchone()[0] == 1
    assert env.conn.execute(
        "SELECT COUNT(*) FROM worker_slots WHERE attempt_id=?",
        (aid,)).fetchone()[0] == 1


@pytest.mark.integration
def test_ac_l1_integration_launch_intent_created_during_scan_fails_closed(
        env, tmp_path, monkeypatch):
    """AC-L1 concurrency regression: disappearance proof is evaluated over
    a bounded evidence window. If a scheduler launch intent appears while
    the scope is being observed, recovery treats the scan as stale and
    quarantines instead of classifying the row modern."""
    runner, aid, _, _ = _seed_dead_legacy(
        env, tmp_path, attempt_id="att-scope-race",
        account_id="acct-scope-race")
    handle = f"local-{aid}"
    state = runner._load()
    state["handles"][handle].update({
        "scope_unit": f"sp-att-{aid}.scope",
        "cgroup_path": "/sys/fs/cgroup/user.slice/"
                       f"sp-att-{aid}.scope",
        "scope_exit_proof": "systemd-unit-gone-v1",
        "tree_exit_proof": "systemd-unit-gone-v1"})
    runner._save(state)
    real_write = scheduler._write_launch_intent

    def create_intent_while_observing(rec):
        real_write(env.conn, aid)
        return ("gone", {"load_state": "not-found",
                         "active_state": "inactive"})

    monkeypatch.setattr(scheduler, "_observe_scope_state",
                        create_intent_while_observing)

    report = scheduler.reconcile(
        env.conn, {"local": runner}, now=env.clock.now(), project_id="p1")

    assert aid in report["legacy_quarantined"]
    assert aid not in report["legacy_modern"]
    assert attempt_row(env, aid)["state"] == "quarantined"
    assert env.conn.execute(
        "SELECT COUNT(*) FROM account_slots WHERE attempt_id=?",
        (aid,)).fetchone()[0] == 1


@pytest.mark.integration
def test_ac_l1_integration_incomplete_exit_proof_fails_closed(
        env, tmp_path):
    """AC-L1 incomplete-evidence regression: a torn or partial scan-proof
    artifact is not merely unproven; it is ambiguous evidence, so the row
    is quarantined and slots remain held."""
    aid, _, handle = _seed_terminal_attempt(
        env, attempt_id="att-incomplete-proof",
        account_id="acct-incomplete-proof")
    proof_path = tmp_path / "proof-incomplete.json"
    proof_path.write_text(json.dumps({
        "pid": 99999999, "nonce": "legacy-scan-proof", "complete": False,
        "members": {}}))
    nonce_hash = hashlib.sha256(b"legacy-scan-proof").hexdigest()
    row = _legacy_row(aid, 99999999, ("boot", "missing"), 99999999,
                      proof_path, nonce_hash)
    runner = _write_local_state(env, handle, row)

    report = scheduler.reconcile(
        env.conn, {"local": runner}, now=env.clock.now(), project_id="p1")

    assert aid in report["legacy_quarantined"]
    assert aid not in report["legacy_unproven"]
    assert attempt_row(env, aid)["state"] == "quarantined"
    assert env.conn.execute(
        "SELECT COUNT(*) FROM account_slots WHERE attempt_id=?",
        (aid,)).fetchone()[0] == 1


@pytest.mark.integration
def test_ac_l1_integration_inflight_launcher_vetoes_scope_disappearance(
        env, tmp_path, monkeypatch):
    """AC-L1/AC-C3 regression: an empty/gone scope observation is not
    termination proof while start-intent residue means a launcher can
    still create that scope. The evidence fails closed and slots stay
    held."""
    runner, aid, _, _ = _seed_dead_legacy(
        env, tmp_path, attempt_id="att-inflight-scope",
        account_id="acct-inflight-scope")
    handle = f"local-{aid}"
    state = runner._load()
    row = state["handles"][handle]
    row.update({"scope_unit": f"sp-att-{aid}.scope",
                "cgroup_path": "/sys/fs/cgroup/user.slice/"
                               f"sp-att-{aid}.scope",
                "scope_exit_proof": "systemd-unit-gone-v1",
                "tree_exit_proof": "systemd-unit-gone-v1"})
    runner._save(state)
    intents = runner.state_path + ".intents"
    os.makedirs(intents, exist_ok=True)
    with open(os.path.join(intents, f"{aid}.json"), "w") as f:
        json.dump({"attempt_id": aid, "kind": "local",
                   "scope_unit": f"sp-att-{aid}.scope"}, f)
    monkeypatch.setattr(
        scheduler, "_observe_scope_state",
        lambda rec: ("gone", {"load_state": "not-found",
                              "active_state": "inactive"}))

    report = scheduler.reconcile(
        env.conn, {"local": runner}, now=env.clock.now(), project_id="p1")

    assert aid in report["legacy_quarantined"]
    assert aid not in report["legacy_modern"]
    assert attempt_row(env, aid)["state"] == "quarantined"
    assert env.conn.execute(
        "SELECT COUNT(*) FROM account_slots WHERE attempt_id=?",
        (aid,)).fetchone()[0] == 1


@pytest.mark.integration
def test_ac_l1_integration_unproven_dead_row_warns_through_cli_status(
        env, tmp_path, capsys):
    """AC-L1: with no live recorded identity and no ambiguity the row is
    explicitly marked legacy-unproven, surfaced by the real CLI status
    path, and the durable mark is not duplicated on later scans."""
    runner, aid, _, _ = _seed_dead_legacy(env, tmp_path)

    rc = cli_main(["--data-dir", env.data_dir, "run", "start",
                   "--project", "p1"])
    assert rc == 0
    startup = json.loads(capsys.readouterr().out)
    assert startup["legacy_warnings"][0]["warning"] == "legacy-unproven"

    rc = cli_main(["--data-dir", env.data_dir, "run", "status",
                   "--project", "p1"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)

    assert [w["warning"] for w in out["legacy_warnings"]] == [
        "legacy-unproven"]
    row = [a for a in out["attempts"] if a["attempt_id"] == aid][0]
    assert row["state"] == "stopped"
    assert row["legacy_warning"] == "legacy-unproven"
    assert row["legacy_unproven"] is True

    scheduler.reconcile(env.conn, {"local": runner}, now=env.clock.now(),
                        project_id="p1")
    assert env.conn.execute(
        "SELECT COUNT(*) FROM events WHERE attempt_id=? AND kind=?",
        (aid, scheduler._LEGACY_UNPROVEN_EVENT)).fetchone()[0] == 1


@pytest.mark.integration
def test_ac_l1_integration_malformed_runner_state_fails_closed(env):
    """AC-L1: incomplete or torn runner evidence cannot be read as a
    negative scan; it quarantines rather than emitting legacy-unproven."""
    aid, _, handle = _seed_terminal_attempt(env)
    path = os.path.join(env.data_dir, "local-runner.json")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write('{"handles": {')

    report = scheduler.reconcile(
        env.conn, {"local": LocalRunner(path)}, now=env.clock.now(),
        project_id="p1")

    assert aid in report["legacy_quarantined"]
    assert aid not in report["legacy_unproven"]
    assert attempt_row(env, aid)["state"] == "quarantined"
    assert env.conn.execute(
        "SELECT COUNT(*) FROM events WHERE attempt_id=? AND kind=?",
        (aid, scheduler._LEGACY_UNPROVEN_EVENT)).fetchone()[0] == 0


def _seed_running_successor(env, attempt_id, account_id, task_id, *,
                            slot_ordinal=0, worker_ordinal=0):
    now = str(env.clock.now())
    env.conn.execute(
        "INSERT INTO attempts (attempt_id, project_id, task_id,"
        " task_revision, role, backend, account_id, state, fence,"
        " external_handle, runner, created_at, updated_at)"
        " VALUES (?, 'p1', ?, 1, 'worker', 'local', ?, 'running', 999,"
        " ?, 'local', ?, ?)",
        (attempt_id, task_id, account_id, f"local-{attempt_id}", now, now))
    env.conn.execute(
        "UPDATE account_slots SET attempt_id=?"
        " WHERE account_id=? AND ordinal=?",
        (attempt_id, account_id, slot_ordinal))
    if worker_ordinal is not None:
        env.conn.execute(
            "UPDATE worker_slots SET attempt_id=? WHERE ordinal=?",
            (attempt_id, worker_ordinal))


class _LaunchStubRunner:
    name = "local"

    def __init__(self, state_path):
        self.state_path = state_path
        self.started = []

    def start(self, packet):
        self.started.append(packet["attempt_id"])
        return f"local-{packet['attempt_id']}"

    def handle_for(self, attempt_id):
        return None


@pytest.mark.integration
def test_ac_l1_integration_occupied_successor_slots_are_not_clobbered(
        env, tmp_path):
    """AC-L1 / D-233 M22-F2: when a live legacy attempt cannot regain its
    account slot because a successor holds it, the running successor is
    never killed or stripped, the account carries a durable capacity
    deficit, and no new reservation on that account succeeds until the
    legacy attempt is resolved and the deficit is cleared."""
    aid, _, handle = _seed_terminal_attempt(env)
    proc = subprocess.Popen(["sleep", "30"], start_new_session=True)
    succ_proc = subprocess.Popen(["sleep", "30"], start_new_session=True)
    successor = "att-successor"
    try:
        ident = _proc_identity(proc.pid)
        pgid = os.getpgid(proc.pid)
        succ_ident = _proc_identity(succ_proc.pid)
        proof_path = tmp_path / "proof-successor.json"
        nonce_hash = _proof(proof_path, proc.pid)
        runner = _write_local_state(env, handle, _legacy_row(
            aid, proc.pid, ident, pgid, proof_path, nonce_hash))
        state = runner._load()
        state["handles"][f"local-{successor}"] = {
            "attempt_id": successor,
            "pid": succ_proc.pid,
            "proc_identity": list(succ_ident),
            "pgid": os.getpgid(succ_proc.pid),
            "status": "running",
        }
        runner._save(state)
        _seed_running_successor(env, successor, "acct-legacy", "task-successor")

        report = scheduler.reconcile(
            env.conn, {"local": runner}, now=env.clock.now(), project_id="p1")

        assert aid in report["legacy_quarantined"]
        assert attempt_row(env, aid)["state"] == "quarantined"
        assert attempt_row(env, successor)["state"] == "running"
        assert _owned_pid(succ_proc.pid, succ_ident) == "ours"
        assert env.conn.execute(
            "SELECT attempt_id FROM account_slots WHERE account_id=?",
            ("acct-legacy",)).fetchone()[0] == successor
        assert env.conn.execute(
            "SELECT attempt_id FROM worker_slots WHERE ordinal=0"
        ).fetchone()[0] == successor
        assert env.conn.execute(
            "SELECT COUNT(*) FROM account_slots WHERE attempt_id=?",
            (aid,)).fetchone()[0] == 0

        assert any(d["account_id"] == "acct-legacy" and d["attempt_id"] == aid
                   for d in report["legacy_capacity_deficits"])
        deficits = scheduler.account_capacity_deficits(
            env.conn, "acct-legacy", project_id="p1")
        assert len(deficits) == 1
        assert deficits[0]["attempt_id"] == aid
        assert deficits[0]["slot_holders"] == [successor]
        assert scheduler.status(env.conn, "p1")["capacity_deficits"] == deficits
        assert env.conn.execute(
            "SELECT COUNT(*) FROM events WHERE attempt_id=? AND kind=?",
            (aid, scheduler._CAPACITY_DEFICIT_EVENT)).fetchone()[0] == 1

        make_task(env, "task-after-deficit", selector=exact("acct-legacy"),
                  backend="local")
        stub = _LaunchStubRunner(runner.state_path)

        out_while_succ = scheduler.dispatch_pass(
            env.conn, "p1", {"local": stub}, now=env.clock.now())
        assert out_while_succ["launched"] == []
        assert ("task-after-deficit", "capacity-deficit") in (
            out_while_succ["waiting"])
        assert task_row(env, "task-after-deficit")["status"] == "eligible"
        assert stub.started == []
        assert _owned_pid(succ_proc.pid, succ_ident) == "ours"

        # Successor completes normally without being killed; legacy attempt
        # re-claims the freed slot, while the deficit stays active until
        # legacy resolution.
        succ_proc.kill()
        succ_proc.wait(timeout=5)
        with tx(env.conn):
            env.conn.execute(
                "UPDATE attempts SET state='stopped', updated_at=?"
                " WHERE attempt_id=?",
                (str(env.clock.now()), successor))
            scheduler.release_slots(env.conn, successor)

        assert free_account_slots(env, "acct-legacy") == 0
        assert env.conn.execute(
            "SELECT attempt_id FROM account_slots WHERE account_id=?",
            ("acct-legacy",)).fetchone()[0] == aid
        assert len(scheduler.account_capacity_deficits(
            env.conn, "acct-legacy")) == 1

        out_after_succ = scheduler.dispatch_pass(
            env.conn, "p1", {"local": stub}, now=env.clock.now())
        assert out_after_succ["launched"] == []
        assert ("task-after-deficit", "capacity-deficit") in (
            out_after_succ["waiting"])

        with pytest.raises(Conflict, match="still live"):
            scheduler.resolve_legacy_quarantine(
                env.conn, aid, runners={"local": runner},
                now=env.clock.now())
        assert attempt_row(env, aid)["state"] == "quarantined"
        assert len(scheduler.account_capacity_deficits(
            env.conn, "acct-legacy")) == 1

        proc.kill()
        proc.wait(timeout=5)
        _wait_pid_gone(proc.pid, ident)

        # AC-C3: automatic reconcile still never releases a legacy quarantine
        # or clears its capacity deficit without explicit resolution.
        rep2 = scheduler.reconcile(
            env.conn, {"local": runner}, now=env.clock.now(), project_id="p1")
        assert aid not in rep2["released"]
        assert attempt_row(env, aid)["state"] == "quarantined"
        assert len(rep2["capacity_deficits"]) == 1
        out_before_resolve = scheduler.dispatch_pass(
            env.conn, "p1", {"local": stub}, now=env.clock.now())
        assert out_before_resolve["launched"] == []
        assert ("task-after-deficit", "capacity-deficit") in (
            out_before_resolve["waiting"])

        resolved = scheduler.resolve_legacy_quarantine(
            env.conn, aid, runners={"local": runner}, now=env.clock.now())
        assert resolved["state"] == "stopped"
        assert resolved["classification"] == "unproven"
        assert resolved["deficit_cleared"] is True
        assert attempt_row(env, aid)["state"] == "stopped"
        assert free_account_slots(env, "acct-legacy") == 1
        assert scheduler.account_capacity_deficits(
            env.conn, "acct-legacy") == []
        status_resolved = scheduler.status(env.conn, "p1")
        assert status_resolved["capacity_deficits"] == []
        assert [w["warning"] for w in status_resolved["legacy_warnings"]] == [
            "legacy-unproven"]

        rep3 = scheduler.reconcile(
            env.conn, {"local": runner}, now=env.clock.now(), project_id="p1")
        assert aid in rep3["legacy_unproven"]
        assert aid not in rep3["legacy_quarantined"]
        assert attempt_row(env, aid)["state"] == "stopped"
        assert env.conn.execute(
            "SELECT COUNT(*) FROM events WHERE attempt_id=? AND kind=?",
            (aid, scheduler._LEGACY_UNPROVEN_EVENT)).fetchone()[0] == 1

        out_resolved = scheduler.dispatch_pass(
            env.conn, "p1", {"local": stub}, now=env.clock.now())
        assert len(out_resolved["launched"]) == 1
        assert attempt_row(
            env, out_resolved["launched"][0])["task_id"] == "task-after-deficit"
    finally:
        for p in (proc, succ_proc):
            try:
                p.kill()
            except ProcessLookupError:
                pass
            p.wait(timeout=5)


@pytest.mark.integration
def test_ac_c3_integration_fake_runner_terminal_rows_are_unchanged(env):
    """AC-C3 regression guard: the legacy LocalRunner scan does not
    classify or alter ordinary FakeRunner terminal attempts."""
    make_account(env, "acct-fake", grants=[("p1", "worker", "fake")])
    make_task(env, "task-fake", selector=exact("acct-fake"), backend="fake")
    out = scheduler.dispatch_pass(env.conn, "p1", {"fake": env.runner},
                                  now=env.clock.now())
    aid = out["launched"][0]
    scheduler.stop_attempt(env.conn, aid, now=env.clock.now(),
                           runner=env.runner)
    assert attempt_row(env, aid)["state"] == "stopped"

    report = scheduler.reconcile(env.conn, {"fake": env.runner},
                                 now=env.clock.now(), project_id="p1")
    status = scheduler.status(env.conn, "p1")

    assert report["legacy_quarantined"] == []
    assert report["legacy_unproven"] == []
    assert report["legacy_modern"] == []
    assert attempt_row(env, aid)["state"] == "stopped"
    assert status["legacy_warnings"] == []


@pytest.mark.integration
def test_ac_l1_integration_stopped_modern_with_settled_intent_allows_successor(
        env, tmp_path, monkeypatch):
    """AC-L1/D-231 integration: a stopped modern scoped attempt with a
    stable settled scheduler launch intent and no legacy exit_proof_path
    file is classified modern (not re-quarantined) so a queued successor
    can reuse the account slot; an unsettled intent still quarantines and
    blocks capacity."""
    aid_ok, _, handle_ok = _seed_terminal_attempt(
        env, attempt_id="att-mod-settled", account_id="acct-mod-settled",
        task_id="task-mod-prev", task_status="closed")
    row_ok = _scoped_process_row(
        aid_ok,
        exit_proof_path=str(tmp_path / "missing-scoped-exit.json"),
        exit_proof_nonce_sha256="abc",
        scope_exit_proof="systemd-unit-gone-v1",
        tree_exit_proof="systemd-unit-gone-v1",
        status="cancelled")
    runner = _write_local_state(env, handle_ok, row_ok)
    scheduler._write_launch_intent(env.conn, aid_ok)
    scheduler._settle_launch_intent(env.conn, aid_ok)
    make_task(env, "task-mod-next", selector=exact("acct-mod-settled"),
              backend="local")

    monkeypatch.setattr(
        scheduler, "_observe_scope_state",
        lambda rec: ("gone", {"load_state": "not-found",
                              "active_state": "inactive"}))

    class ReuseStubRunner:
        name = "local"

        def __init__(self, state_path):
            self.state_path = state_path

        def start(self, packet):
            return f"local-{packet['attempt_id']}"

        def handle_for(self, attempt_id):
            return None

    stub = ReuseStubRunner(runner.state_path)
    out = scheduler.dispatch_pass(
        env.conn, "p1", {"local": stub}, now=env.clock.now())

    assert len(out["launched"]) == 1
    assert attempt_row(env, out["launched"][0])["task_id"] == "task-mod-next"
    assert attempt_row(env, aid_ok)["state"] == "stopped"
    assert env.conn.execute(
        "SELECT COUNT(*) FROM events WHERE attempt_id=? AND kind LIKE"
        " 'attempt.legacy%'", (aid_ok,)).fetchone()[0] == 0

    aid_bad, _, handle_bad = _seed_terminal_attempt(
        env, attempt_id="att-mod-unsettled", account_id="acct-mod-unsettled",
        task_id="task-bad-prev", task_status="closed")
    row_bad = _scoped_process_row(
        aid_bad,
        scope_exit_proof="systemd-unit-gone-v1",
        tree_exit_proof="systemd-unit-gone-v1",
        status="cancelled")
    _write_local_state(env, handle_bad, row_bad)
    scheduler._write_launch_intent(env.conn, aid_bad)
    make_task(env, "task-bad-next", selector=exact("acct-mod-unsettled"),
              backend="local")

    out_bad = scheduler.dispatch_pass(
        env.conn, "p1", {"local": stub}, now=env.clock.now())

    assert out_bad["launched"] == []
    assert ("task-bad-next", "capacity-full") in out_bad["waiting"]
    assert attempt_row(env, aid_bad)["state"] == "quarantined"
    assert env.conn.execute(
        "SELECT COUNT(*) FROM account_slots WHERE attempt_id=?",
        (aid_bad,)).fetchone()[0] == 1


def _canonical(env, project_id="p1"):
    canon = gitops.init_canonical(os.path.join(env.data_dir, "repos"),
                                  project_id)
    seed = str(env.tmp_path / "seed-m22-legacy")
    gitops.git("clone", canon, seed)
    with open(os.path.join(seed, "README.md"), "w") as f:
        f.write("base\n")
    gitops.git("add", "-A", cwd=seed)
    gitops.git("-c", "user.email=t@t", "-c", "user.name=t",
               "commit", "-m", "seed", cwd=seed)
    head = gitops.git("rev-parse", "HEAD", cwd=seed)
    gitops.git("fetch", seed, "HEAD:refs/heads/staging", cwd=canon)
    return canon, head


def _local_account(env, account_id, launcher):
    accounts.enroll(env.conn, account_id=account_id, provider="prov",
                    harness="har", alias=account_id, owner="owner",
                    capacity=1, sandbox_ro_paths=[], sandbox_rw_paths=[],
                    now=env.clock.now())
    accounts.verify(env.conn, account_id, assurance="provider-verified",
                    verification_type="canary", now=env.clock.now())
    accounts.grant(env.conn, account_id, "p1", "worker", "local")
    env.conn.execute(
        "UPDATE accounts SET launcher=? WHERE account_id=?",
        (launcher, account_id))


def _write_group_tree_launcher(path):
    path.write_text(
        "#!/bin/sh\n"
        "echo $$ > launcher.pid\n"
        "sleep 300 &\n"
        "echo $! > child.pid\n"
        "wait\n")
    path.chmod(stat.S_IRWXU)


def _start_group_tree_attempt(env, tmp_path, monkeypatch, account_id):
    monkeypatch.setenv("SCOPEPILOT_WORKER_SANDBOX", "off")
    _, head = _canonical(env)
    tools = tmp_path / f"tools-{account_id}"
    tools.mkdir()
    launcher = tools / "group-tree-launcher.sh"
    _write_group_tree_launcher(launcher)
    _local_account(env, account_id, shlex.quote(str(launcher)))
    make_task(env, f"t-{account_id}", selector=exact(account_id),
              backend="local", base_sha=head)
    runner = LocalRunner(os.path.join(env.data_dir, "local-runner.json"))
    out = scheduler.dispatch_pass(env.conn, "p1", {"local": runner},
                                  now=env.clock.now())
    assert out["launched"], out
    attempt_id = out["launched"][0]
    handle = f"local-{attempt_id}"
    workdir = os.path.join(env.data_dir, "workdirs", attempt_id)
    _wait_for(os.path.join(workdir, "launcher.pid"))
    _wait_for(os.path.join(workdir, "child.pid"))
    row = runner._load()["handles"][handle]
    return runner, attempt_id, handle, row, workdir


def _pid_file(path):
    with open(path) as f:
        return int(f.read().strip())


@pytest.mark.integration
def test_ac_c3_l1_integration_startup_live_descendant_quarantines_and_holds(
        env, tmp_path, monkeypatch, capsys):
    """AC-C3/AC-L1 end-to-end restart: a stopped launched legacy row with
    released slots and an unversioned scan proof is re-checked by the real
    `run start` startup path. Its live descendant's recorded identity and
    PGID make recovery quarantine the attempt and re-hold both slots."""
    account_id = "acct-startup-legacy"
    (runner, attempt_id, handle, row, workdir) = \
        _start_group_tree_attempt(env, tmp_path, monkeypatch, account_id)
    supervisor_pid = row["pid"]
    supervisor_ident = tuple(row["proc_identity"])
    launcher_pid = _pid_file(os.path.join(workdir, "launcher.pid"))
    child_pid = _pid_file(os.path.join(workdir, "child.pid"))
    launcher_ident = _proc_identity(launcher_pid)
    child_ident = _proc_identity(child_pid)
    try:
        assert _owned_pid(launcher_pid, launcher_ident) == "ours"
        assert _owned_pid(child_pid, child_ident) == "ours"
        proof_path = tmp_path / "legacy-startup-proof.json"
        nonce_hash = _proof(proof_path, supervisor_pid)
        members = {
            str(supervisor_pid): _member(supervisor_pid),
            str(launcher_pid): _member(launcher_pid),
            str(child_pid): _member(child_pid),
        }
        legacy = _legacy_row(
            attempt_id, supervisor_pid, supervisor_ident, row["pgid"],
            proof_path, nonce_hash, members=members)
        state = runner._load()
        state["handles"][handle] = legacy
        runner._save(state)
        _kill_verified(supervisor_pid, supervisor_ident)
        _wait_pid_gone(supervisor_pid, supervisor_ident)
        assert _owned_pid(child_pid, child_ident) == "ours"

        with tx(env.conn):
            env.conn.execute(
                "UPDATE attempts SET state='stopped' WHERE attempt_id=?",
                (attempt_id,))
            scheduler.release_slots(env.conn, attempt_id)
        assert free_account_slots(env, account_id) == 1

        rc = cli_main(["--data-dir", env.data_dir, "run", "start",
                       "--project", "p1"])
        assert rc == 0
        startup = json.loads(capsys.readouterr().out)

        assert attempt_row(env, attempt_id)["state"] == "quarantined"
        assert env.conn.execute(
            "SELECT COUNT(*) FROM account_slots WHERE attempt_id=?",
            (attempt_id,)).fetchone()[0] == 1
        assert env.conn.execute(
            "SELECT COUNT(*) FROM worker_slots WHERE attempt_id=?",
            (attempt_id,)).fetchone()[0] == 1
        assert task_row(env, f"t-{account_id}")["status"] == "in_progress"
        assert startup["launched"] == []
        assert startup["legacy_warnings"][0]["warning"] == (
            "legacy-live-identity-quarantined")
        assert _owned_pid(child_pid, child_ident) == "ours"
    finally:
        _kill_verified(child_pid, child_ident)
        _kill_verified(launcher_pid, launcher_ident)
        _kill_verified(supervisor_pid, supervisor_ident)


@pytest.mark.unit
def test_ac_c3_unit_exit_proof_member_identities_are_rechecked(
        tmp_path, monkeypatch):
    """AC-C3: scan-proof files are evidence input, not authority. A
    recorded member inside the proof is re-checked and live identity
    still quarantines despite the file claiming an empty tree."""
    proof_path = tmp_path / "proof-with-member.json"
    proof_path.write_text(json.dumps({
        "pid": 900001, "nonce": "n", "complete": True,
        "members": {"900002": {
            "ppid": 1, "pgid": 900001, "sid": 900001,
            "identity": ["boot", "child-start"]}}}))
    state_path = tmp_path / "local-runner.json"
    state_path.write_text(json.dumps({"handles": {"local-a": {
        "attempt_id": "a", "pid": 900001,
        "proc_identity": ["boot", "root-start"], "pgid": 900001,
        "exit_proof_path": str(proof_path),
        "exit_proof_nonce_sha256": hashlib.sha256(b"n").hexdigest(),
        "tree_members": {}}}}))
    monkeypatch.setattr(scheduler, "_read_proc_table", lambda: _ProcTable({
        900002: {"ppid": 1, "pgid": 900001, "sid": 900001, "state": "S",
                 "identity": ("boot", "child-start")}}))

    scan = scheduler._classify_legacy_local_attempt(
        LocalRunner(str(state_path)), {"attempt_id": "a",
                                       "external_handle": "local-a"})

    assert scan["classification"] == "live"
    assert any("pid 900002" in item for item in scan["live"])


@pytest.mark.integration
def test_ac_l1_integration_released_submitted_terminal_row_is_scanned(
        env, tmp_path):
    """AC-L1: 'released' is not limited to the stopped label. A terminal
    submitted attempt whose slots were released is still in the legacy
    startup/reconcile scan."""
    runner, aid, _, _ = _seed_dead_legacy(env, tmp_path,
                                          attempt_id="att-submitted",
                                          account_id="acct-submitted")
    env.conn.execute("UPDATE attempts SET state='submitted'"
                     " WHERE attempt_id=?", (aid,))

    report = scheduler.reconcile(
        env.conn, {"local": runner}, now=env.clock.now(), project_id="p1")

    assert aid in report["legacy_unproven"]
    assert attempt_row(env, aid)["state"] == "submitted"


@pytest.mark.integration
def test_ac_l1_integration_handle_without_process_evidence_fails_closed(env):
    """AC-L1: a launched handle with no PID/PGID/tree identity at all is
    incomplete evidence and therefore ambiguity, not a negative scan."""
    aid, _, handle = _seed_terminal_attempt(env)
    _write_local_state(env, handle, {"attempt_id": aid})

    report = scheduler.reconcile(
        env.conn,
        {"local": LocalRunner(os.path.join(env.data_dir,
                                           "local-runner.json"))},
        now=env.clock.now(), project_id="p1")

    assert aid in report["legacy_quarantined"]
    assert aid not in report["legacy_unproven"]
    assert attempt_row(env, aid)["state"] == "quarantined"


@pytest.mark.integration
def test_ac_c3_integration_legacy_quarantine_is_never_probe_released(
        env, tmp_path):
    """AC-C3/AC-L1: once legacy recovery quarantines a pre-scope row,
    later reconcile passes must not release it through the ordinary
    probe/cancel path — even a well-formed pre-cgroup empty-tree proof is
    not the D-228 cgroup termination proof."""
    aid, _, handle = _seed_terminal_attempt(env, attempt_id="att-held",
                                            account_id="acct-held")
    proc = subprocess.Popen(["sleep", "30"], start_new_session=True)
    try:
        ident = _proc_identity(proc.pid)
        pgid = os.getpgid(proc.pid)
        proof_path = tmp_path / "proof-echild-pre-scope.json"
        nonce_hash = _proof(proof_path, proc.pid,
                            evidence="subreaper-wait-echild-v1")
        _write_local_state(env, handle, _legacy_row(
            aid, proc.pid, ident, pgid, proof_path, nonce_hash))
        runner = LocalRunner(os.path.join(env.data_dir, "local-runner.json"))

        first = scheduler.reconcile(env.conn, {"local": runner},
                                    now=env.clock.now(), project_id="p1")
        assert aid in first["legacy_quarantined"]
        assert attempt_row(env, aid)["state"] == "quarantined"

        proc.kill()
        proc.wait(timeout=5)
        _wait_pid_gone(proc.pid, ident)
        second = scheduler.reconcile(env.conn, {"local": runner},
                                     now=env.clock.now(), project_id="p1")

        assert aid not in second["released"]
        assert attempt_row(env, aid)["state"] == "quarantined"
        assert env.conn.execute(
            "SELECT COUNT(*) FROM account_slots WHERE attempt_id=?",
            (aid,)).fetchone()[0] == 1
        assert env.conn.execute(
            "SELECT COUNT(*) FROM worker_slots WHERE attempt_id=?",
            (aid,)).fetchone()[0] == 1
    finally:
        try:
            proc.kill()
        except ProcessLookupError:
            pass
        proc.wait(timeout=5)


@pytest.mark.unit
def test_ac_l1_unit_capacity_deficit_blocks_multi_slot_account_until_resolved(
        env, tmp_path):
    """AC-L1 / D-233 M22-F2 unit: even on an account with capacity=2 where
    both successors later finish and leave one slot NULL in account_slots,
    the active deficit blocks new reservations until the legacy attempt is
    resolved and the deficit is cleared."""
    make_account(env, "acct-cap2", grants=[("p1", "worker", "local")],
                 capacity=2)
    make_task(env, "task-cap2-old", selector=exact("acct-cap2"),
              backend="local")
    env.conn.execute(
        "UPDATE tasks SET status='in_progress' WHERE task_id='task-cap2-old'")
    aid = "att-cap2-legacy"
    now = str(env.clock.now())
    env.conn.execute(
        "INSERT INTO attempts (attempt_id, project_id, task_id, task_revision,"
        " role, backend, account_id, state, base_sha, packet_digest, fence,"
        " external_handle, runner, deadline_at, created_at, updated_at)"
        " VALUES (?, 'p1', 'task-cap2-old', 1, 'worker', 'local',"
        " 'acct-cap2', 'stopped', NULL, 'digest', 1, ?, 'local', ?, ?, ?)",
        (aid, f"local-{aid}", env.clock.now() + 3600, now, now))
    env.conn.execute(
        "INSERT INTO dispatch_intents (intent_id, attempt_id, packet_digest,"
        " status, created_at) VALUES (?, ?, 'digest', 'launched', ?)",
        (f"di-{aid}", aid, now))

    proc = subprocess.Popen(["sleep", "30"], start_new_session=True)
    try:
        ident = _proc_identity(proc.pid)
        pgid = os.getpgid(proc.pid)
        proof_path = tmp_path / "proof-cap2.json"
        nonce_hash = _proof(proof_path, proc.pid)
        runner = _write_local_state(env, f"local-{aid}", _legacy_row(
            aid, proc.pid, ident, pgid, proof_path, nonce_hash))
        _seed_running_successor(env, "succ-0", "acct-cap2", "t-s0",
                                slot_ordinal=0, worker_ordinal=0)
        _seed_running_successor(env, "succ-1", "acct-cap2", "t-s1",
                                slot_ordinal=1, worker_ordinal=1)

        report = scheduler.reconcile(
            env.conn, {"local": runner}, now=env.clock.now(), project_id="p1")
        assert aid in report["legacy_quarantined"]
        assert len(scheduler.account_capacity_deficits(env.conn, "acct-cap2")) == 1

        # Both successors finish -> aid takes slot 0, slot 1 is free (NULL).
        with tx(env.conn):
            for s in ("succ-0", "succ-1"):
                env.conn.execute(
                    "UPDATE attempts SET state='stopped' WHERE attempt_id=?",
                    (s,))
                scheduler.release_slots(env.conn, s)

        assert free_account_slots(env, "acct-cap2") == 1
        assert len(scheduler.account_capacity_deficits(env.conn, "acct-cap2")) == 1

        make_task(env, "task-cap2-new", selector=exact("acct-cap2"),
                  backend="local")
        with tx(env.conn):
            att, reason = scheduler.reserve(
                env.conn, task_row(env, "task-cap2-new"), now=env.clock.now())
        assert att is None
        assert reason == "capacity-deficit"
        assert task_row(env, "task-cap2-new")["status"] == "eligible"

        proc.kill()
        proc.wait(timeout=5)
        scheduler.resolve_legacy_quarantine(
            env.conn, aid, runners={"local": runner}, now=env.clock.now())

        with tx(env.conn):
            att2, reason2 = scheduler.reserve(
                env.conn, task_row(env, "task-cap2-new"), now=env.clock.now())
        assert att2 is not None
        assert reason2 is None
        assert att2["account_id"] == "acct-cap2"
    finally:
        try:
            proc.kill()
        except ProcessLookupError:
            pass
        proc.wait(timeout=5)


@pytest.mark.unit
def test_ac_l1_unit_reserve_path_detects_occupied_successor_deficit_directly(
        env, tmp_path):
    """AC-L1 / D-233 M22-F2 unit: even without a prior reconcile() call,
    reserve() -> _restore_pending_quarantines() detects the live legacy
    attempt, refuses to clobber the running successor, records the deficit,
    and rejects new reservations with capacity-deficit."""
    aid, _, handle = _seed_terminal_attempt(
        env, attempt_id="att-direct-res", account_id="acct-direct-res")
    proc = subprocess.Popen(["sleep", "30"], start_new_session=True)
    successor = "succ-direct"
    try:
        ident = _proc_identity(proc.pid)
        pgid = os.getpgid(proc.pid)
        proof_path = tmp_path / "proof-direct.json"
        nonce_hash = _proof(proof_path, proc.pid)
        _write_local_state(env, handle, _legacy_row(
            aid, proc.pid, ident, pgid, proof_path, nonce_hash))
        _seed_running_successor(env, successor, "acct-direct-res",
                                "task-succ-direct")
        make_task(env, "task-direct-new", selector=exact("acct-direct-res"),
                  backend="local")

        with tx(env.conn):
            att, reason = scheduler.reserve(
                env.conn, task_row(env, "task-direct-new"),
                now=env.clock.now())

        assert att is None
        assert reason == "capacity-deficit"
        assert attempt_row(env, aid)["state"] == "quarantined"
        assert attempt_row(env, successor)["state"] == "running"
        assert env.conn.execute(
            "SELECT attempt_id FROM account_slots WHERE account_id=?",
            ("acct-direct-res",)).fetchone()[0] == successor
        deficits = scheduler.account_capacity_deficits(
            env.conn, "acct-direct-res")
        assert len(deficits) == 1
        assert deficits[0]["attempt_id"] == aid
    finally:
        try:
            proc.kill()
        except ProcessLookupError:
            pass
        proc.wait(timeout=5)


@pytest.mark.unit
def test_ac_l1_unit_pool_selector_avoids_deficit_account_and_blocks_when_alone(
        env):
    """AC-L1 / D-233 M22-F2 unit: pool selection skips an account carrying
    an active capacity deficit (even if it has a free slot on capacity=2)
    in favor of a healthy pool member, and fails with capacity-deficit if
    no non-deficit member is available."""
    make_account(env, "acct-a-deficit", pools=["w"],
                 grants=[("p1", "worker", "local")], capacity=2)
    make_account(env, "acct-b-healthy", pools=["w"],
                 grants=[("p1", "worker", "local")], capacity=1)
    now = str(env.clock.now())
    env.conn.execute(
        "INSERT INTO attempts (attempt_id, project_id, task_id, task_revision,"
        " role, backend, account_id, state, created_at, updated_at)"
        " VALUES ('att-leg-pool', 'p1', 't-leg', 1, 'worker', 'local',"
        " 'acct-a-deficit', 'quarantined', ?, ?)", (now, now))
    with tx(env.conn):
        scheduler._record_capacity_deficit(
            env.conn, attempt_row(env, "att-leg-pool"),
            reason="legacy-live-identity-slot-occupied", now=env.clock.now())

    make_task(env, "t-pool-1", selector=pool("w"), backend="local")
    make_task(env, "t-pool-2", selector=pool("w"), backend="local")
    with tx(env.conn):
        a1, r1 = scheduler.reserve(
            env.conn, task_row(env, "t-pool-1"), now=env.clock.now())
        a2, r2 = scheduler.reserve(
            env.conn, task_row(env, "t-pool-2"), now=env.clock.now())

    assert a1 is not None and r1 is None
    assert a1["account_id"] == "acct-b-healthy"
    assert a2 is None
    assert r2 == "capacity-deficit"


@pytest.mark.unit
def test_ac_l1_unit_multiple_deficits_on_same_account_require_all_resolved(
        env, tmp_path):
    """AC-L1 / D-233 M22-F2 unit: two live legacy quarantined attempts on
    the same account each record a deficit; resolving only one keeps the
    account blocked until both are resolved and cleared."""
    aid1, _, h1 = _seed_terminal_attempt(
        env, attempt_id="att-multi-1", account_id="acct-multi")
    now = str(env.clock.now())
    make_task(env, "task-att-multi-2", selector=exact("acct-multi"),
              backend="local")
    env.conn.execute(
        "UPDATE tasks SET status='in_progress' WHERE task_id='task-att-multi-2'")
    aid2 = "att-multi-2"
    h2 = f"local-{aid2}"
    env.conn.execute(
        "INSERT INTO attempts (attempt_id, project_id, task_id, task_revision,"
        " role, backend, account_id, state, base_sha, packet_digest, fence,"
        " external_handle, runner, deadline_at, created_at, updated_at)"
        " VALUES (?, 'p1', 'task-att-multi-2', 1, 'worker', 'local',"
        " 'acct-multi', 'stopped', NULL, 'digest', 2, ?, 'local', ?, ?, ?)",
        (aid2, h2, env.clock.now() + 3600, now, now))
    env.conn.execute(
        "INSERT INTO dispatch_intents (intent_id, attempt_id, packet_digest,"
        " status, created_at) VALUES (?, ?, 'digest', 'launched', ?)",
        (f"di-{aid2}", aid2, now))

    p1 = subprocess.Popen(["sleep", "30"], start_new_session=True)
    p2 = subprocess.Popen(["sleep", "30"], start_new_session=True)
    try:
        id1, pg1 = _proc_identity(p1.pid), os.getpgid(p1.pid)
        id2, pg2 = _proc_identity(p2.pid), os.getpgid(p2.pid)
        pf1 = tmp_path / "proof-m1.json"
        pf2 = tmp_path / "proof-m2.json"
        runner = _write_local_state(
            env, h1, _legacy_row(aid1, p1.pid, id1, pg1, pf1, _proof(pf1, p1.pid)))
        state = runner._load()
        state["handles"][h2] = _legacy_row(
            aid2, p2.pid, id2, pg2, pf2, _proof(pf2, p2.pid))
        runner._save(state)
        _seed_running_successor(env, "succ-multi", "acct-multi", "t-succ-m")

        rep = scheduler.reconcile(
            env.conn, {"local": runner}, now=env.clock.now(), project_id="p1")
        assert set(rep["legacy_quarantined"]) == {aid1, aid2}
        assert {d["attempt_id"] for d in scheduler.account_capacity_deficits(
            env.conn, "acct-multi")} == {aid1, aid2}

        with tx(env.conn):
            env.conn.execute(
                "UPDATE attempts SET state='stopped' WHERE attempt_id='succ-multi'")
            scheduler.release_slots(env.conn, "succ-multi")

        p1.kill()
        p1.wait(timeout=5)
        scheduler.resolve_legacy_quarantine(
            env.conn, aid1, runners={"local": runner}, now=env.clock.now())

        # aid2 now re-claims the freed slot and its deficit remains active.
        assert env.conn.execute(
            "SELECT attempt_id FROM account_slots WHERE account_id='acct-multi'"
        ).fetchone()[0] == aid2
        assert [d["attempt_id"] for d in scheduler.account_capacity_deficits(
            env.conn, "acct-multi")] == [aid2]

        make_task(env, "task-multi-next", selector=exact("acct-multi"),
                  backend="local")
        with tx(env.conn):
            att, reason = scheduler.reserve(
                env.conn, task_row(env, "task-multi-next"), now=env.clock.now())
        assert att is None
        assert reason == "capacity-deficit"

        p2.kill()
        p2.wait(timeout=5)
        scheduler.resolve_legacy_quarantine(
            env.conn, aid2, runners={"local": runner}, now=env.clock.now())
        assert scheduler.account_capacity_deficits(env.conn, "acct-multi") == []

        with tx(env.conn):
            att_ok, reason_ok = scheduler.reserve(
                env.conn, task_row(env, "task-multi-next"), now=env.clock.now())
        assert att_ok is not None
        assert reason_ok is None
    finally:
        for p in (p1, p2):
            try:
                p.kill()
            except ProcessLookupError:
                pass
            p.wait(timeout=5)


@pytest.mark.unit
def test_ac_l1_unit_deficit_clear_and_resolution_fail_closed_guards(
        env, tmp_path):
    """AC-L1 / D-228 / D-233 M22-F2 unit: clearing a deficit refuses while
    the attempt is quarantined or its process is live; manual state edits
    without clearing keep blocking and re-quarantine on live evidence;
    ambiguous quarantines cannot be bypassed with confirm_ambiguous and
    can only resolve after evidence becomes non-ambiguous."""
    aid, _, handle = _seed_terminal_attempt(
        env, attempt_id="att-guard", account_id="acct-guard")
    proc = subprocess.Popen(["sleep", "30"], start_new_session=True)
    try:
        ident = _proc_identity(proc.pid)
        pgid = os.getpgid(proc.pid)
        proof_path = tmp_path / "proof-guard.json"
        runner = _write_local_state(env, handle, _legacy_row(
            aid, proc.pid, ident, pgid, proof_path, _proof(proof_path, proc.pid)))
        _seed_running_successor(env, "succ-guard", "acct-guard", "t-succ-g")
        scheduler.reconcile(
            env.conn, {"local": runner}, now=env.clock.now(), project_id="p1")

        # 1) Cannot clear deficit while attempt is still quarantined.
        with pytest.raises(Conflict, match="quarantined"):
            scheduler.clear_account_capacity_deficit(
                env.conn, "acct-guard", attempt_id=aid,
                runners={"local": runner}, now=env.clock.now())

        # Free successor slot so only deficit/live-process guards protect it.
        with tx(env.conn):
            env.conn.execute(
                "UPDATE attempts SET state='stopped' WHERE attempt_id='succ-guard'")
            scheduler.release_slots(env.conn, "succ-guard")

        # 2) Even if state is forced to 'stopped' while proc is still live,
        # clear refuses AND reserve() re-quarantines and keeps deficit.
        env.conn.execute(
            "UPDATE attempts SET state='stopped' WHERE attempt_id=?", (aid,))
        with pytest.raises(Conflict, match="still live"):
            scheduler.clear_account_capacity_deficit(
                env.conn, "acct-guard", attempt_id=aid,
                runners={"local": runner}, now=env.clock.now())

        make_task(env, "task-guard-next", selector=exact("acct-guard"),
                  backend="local")
        with tx(env.conn):
            att, reason = scheduler.reserve(
                env.conn, task_row(env, "task-guard-next"), now=env.clock.now())
        assert att is None and reason == "capacity-deficit"
        assert attempt_row(env, aid)["state"] == "quarantined"

        # 3) Kill proc and force state='stopped' WITHOUT clearing deficit:
        # reserve() still refuses until deficit is explicitly cleared, and
        # clearing leaves the stopped legacy row marked legacy-unproven.
        proc.kill()
        proc.wait(timeout=5)
        _wait_pid_gone(proc.pid, ident)
        with tx(env.conn):
            env.conn.execute(
                "UPDATE attempts SET state='stopped' WHERE attempt_id=?",
                (aid,))
            scheduler.release_slots(env.conn, aid)
        with tx(env.conn):
            att2, reason2 = scheduler.reserve(
                env.conn, task_row(env, "task-guard-next"), now=env.clock.now())
        assert att2 is None and reason2 == "capacity-deficit"

        cleared = scheduler.clear_account_capacity_deficit(
            env.conn, "acct-guard", attempt_id=aid,
            runners={"local": runner}, now=env.clock.now())
        assert cleared["cleared"] == [aid]
        assert scheduler.account_capacity_deficits(env.conn, "acct-guard") == []
        assert any(w["attempt_id"] == aid and w["warning"] == "legacy-unproven"
                   for w in scheduler.status(env.conn, "p1")["legacy_warnings"])

        # 4) Ambiguous quarantine (corrupt exit proof) cannot be confirmed or
        # cleared while ambiguous; only non-ambiguous evidence allows release.
        aid_amb, _, h_amb = _seed_terminal_attempt(
            env, attempt_id="att-amb-guard", account_id="acct-amb-guard")
        bad_proof = tmp_path / "bad-proof.json"
        bad_proof.write_text("{broken")
        runner_amb = _write_local_state(env, h_amb, _legacy_row(
            aid_amb, 99999999, ("boot", "missing"), 99999999,
            bad_proof, "deadbeef"))
        _seed_running_successor(env, "succ-amb", "acct-amb-guard", "t-succ-a")
        scheduler.reconcile(
            env.conn, {"local": runner_amb}, now=env.clock.now(),
            project_id="p1")
        assert len(scheduler.account_capacity_deficits(
            env.conn, "acct-amb-guard")) == 1

        with pytest.raises(Conflict, match="ambiguous"):
            scheduler.resolve_legacy_quarantine(
                env.conn, aid_amb, runners={"local": runner_amb},
                now=env.clock.now())
        with pytest.raises(TypeError):
            scheduler.resolve_legacy_quarantine(
                env.conn, aid_amb, runners={"local": runner_amb},
                now=env.clock.now(), confirm_ambiguous=True)
        with tx(env.conn):
            env.conn.execute(
                "UPDATE attempts SET state='stopped' WHERE attempt_id='succ-amb'")
            scheduler.release_slots(env.conn, "succ-amb")

        # Even with a forged legacy_resolved confirm_ambiguous event and
        # forced stopped state, recovery re-quarantines and retains deficit.
        with tx(env.conn):
            env.conn.execute(
                "UPDATE attempts SET state='stopped' WHERE attempt_id=?",
                (aid_amb,))
            env.conn.execute(
                "INSERT INTO events (project_id, attempt_id, kind, actor,"
                " payload, created_at) VALUES ('p1', ?, ?, 'operator', ?, ?)",
                (aid_amb, scheduler._LEGACY_RESOLVED_EVENT,
                 json.dumps({"classification": "ambiguous",
                             "confirm_ambiguous": True}),
                 str(env.clock.now())))
        with pytest.raises(Conflict, match="ambiguous"):
            scheduler.clear_account_capacity_deficit(
                env.conn, "acct-amb-guard", attempt_id=aid_amb,
                runners={"local": runner_amb}, now=env.clock.now())

        rep_amb = scheduler.reconcile(
            env.conn, {"local": runner_amb}, now=env.clock.now(),
            project_id="p1")
        assert aid_amb in rep_amb["legacy_quarantined"]
        assert attempt_row(env, aid_amb)["state"] == "quarantined"
        make_task(env, "task-amb-next", selector=exact("acct-amb-guard"),
                  backend="local")
        with tx(env.conn):
            att_amb, reason_amb = scheduler.reserve(
                env.conn, task_row(env, "task-amb-next"), now=env.clock.now())
        assert att_amb is None and reason_amb == "capacity-deficit"

        # Once the exit proof is valid and non-ambiguous (no live recorded
        # identity -> unproven), authorized resolution succeeds and keeps the
        # AC-L1 legacy-unproven warning across restarts.
        state_amb = runner_amb._load()
        state_amb["handles"][h_amb]["exit_proof_nonce_sha256"] = _proof(
            bad_proof, 99999999)
        runner_amb._save(state_amb)
        res_amb = scheduler.resolve_legacy_quarantine(
            env.conn, aid_amb, runners={"local": runner_amb},
            now=env.clock.now())
        assert res_amb["state"] == "stopped"
        assert res_amb["classification"] == "unproven"
        assert res_amb["deficit_cleared"] is True
        assert any(w["attempt_id"] == aid_amb and w["warning"] == "legacy-unproven"
                   for w in scheduler.status(env.conn, "p1")["legacy_warnings"])

        rep_amb2 = scheduler.reconcile(
            env.conn, {"local": runner_amb}, now=env.clock.now(),
            project_id="p1")
        assert aid_amb in rep_amb2["legacy_unproven"]
        assert aid_amb not in rep_amb2["legacy_quarantined"]
        assert attempt_row(env, aid_amb)["state"] == "stopped"
        assert env.conn.execute(
            "SELECT COUNT(*) FROM events WHERE attempt_id=? AND kind=?",
            (aid_amb, scheduler._LEGACY_UNPROVEN_EVENT)).fetchone()[0] == 1
        with tx(env.conn):
            att_amb_ok, reason_amb_ok = scheduler.reserve(
                env.conn, task_row(env, "task-amb-next"), now=env.clock.now())
        assert att_amb_ok is not None and reason_amb_ok is None

        # 5) Same-task successor fence and in_progress status are preserved
        # when an earlier legacy attempt on that task is resolved.
        aid_same, task_same, h_same = _seed_terminal_attempt(
            env, attempt_id="att-same-task-leg", account_id="acct-same-task")
        make_account(env, "acct-same-other",
                     grants=[("p1", "worker", "local")])
        proof_same = tmp_path / "proof-same.json"
        runner_same = _write_local_state(env, h_same, _legacy_row(
            aid_same, 99999999, ("boot", "missing"), 99999999,
            proof_same, _proof(proof_same, 99999999)))
        env.conn.execute(
            "UPDATE attempts SET state='quarantined' WHERE attempt_id=?",
            (aid_same,))
        env.conn.execute(
            "UPDATE tasks SET active_fence=999, status='in_progress'"
            " WHERE task_id=?", (task_same,))
        _seed_running_successor(env, "succ-same", "acct-same-other", task_same,
                                worker_ordinal=1)
        scheduler.resolve_legacy_quarantine(
            env.conn, aid_same, runners={"local": runner_same},
            now=env.clock.now())
        assert task_row(env, task_same)["active_fence"] == 999
        assert task_row(env, task_same)["status"] == "in_progress"
        assert attempt_row(env, "succ-same")["state"] == "running"
    finally:
        try:
            proc.kill()
        except ProcessLookupError:
            pass
        proc.wait(timeout=5)


@pytest.mark.integration
def test_ac_l1_integration_cli_start_status_simulate_and_handoff_blocked_by_deficit(
        env, tmp_path, monkeypatch, capsys):
    """AC-L1 / D-233 M22-F2 end-to-end boundary: real CLI `run start` and
    `run status`, `simulate_pass`, and `handoff.attach` all observe the
    account capacity deficit created by a live legacy worker whose slot a
    live LocalRunner successor holds; successor stays alive, handoff cannot
    steal the freed slot after successor stop, and only explicit resolution
    after process death restores dispatch."""
    monkeypatch.setenv("SCOPEPILOT_WORKER_SANDBOX", "off")
    account_id = "acct-cli-deficit"
    runner, aid, handle, row, workdir = _start_group_tree_attempt(
        env, tmp_path, monkeypatch, account_id)
    supervisor_pid = row["pid"]
    supervisor_ident = tuple(row["proc_identity"])
    launcher_pid = _pid_file(os.path.join(workdir, "launcher.pid"))
    child_pid = _pid_file(os.path.join(workdir, "child.pid"))
    launcher_ident = _proc_identity(launcher_pid)
    child_ident = _proc_identity(child_pid)
    succ_proc = subprocess.Popen(["sleep", "30"], start_new_session=True)
    succ_ident = _proc_identity(succ_proc.pid)
    try:
        proof_path = tmp_path / "proof-cli-deficit.json"
        nonce_hash = _proof(proof_path, supervisor_pid)
        members = {
            str(supervisor_pid): _member(supervisor_pid),
            str(launcher_pid): _member(launcher_pid),
            str(child_pid): _member(child_pid),
        }
        state = runner._load()
        state["handles"][handle] = _legacy_row(
            aid, supervisor_pid, supervisor_ident, row["pgid"],
            proof_path, nonce_hash, members=members)
        successor = "att-cli-succ"
        state["handles"][f"local-{successor}"] = {
            "attempt_id": successor,
            "pid": succ_proc.pid,
            "proc_identity": list(succ_ident),
            "pgid": os.getpgid(succ_proc.pid),
            "status": "running",
        }
        runner._save(state)
        _kill_verified(supervisor_pid, supervisor_ident)
        _wait_pid_gone(supervisor_pid, supervisor_ident)
        assert _owned_pid(child_pid, child_ident) == "ours"

        with tx(env.conn):
            env.conn.execute(
                "UPDATE attempts SET state='stopped' WHERE attempt_id=?",
                (aid,))
            env.conn.execute(
                "UPDATE tasks SET status='closed' WHERE task_id=?",
                (f"t-{account_id}",))
            scheduler.release_slots(env.conn, aid)
            make_task(env, "task-cli-succ", selector=exact(account_id),
                      backend="local")
            env.conn.execute(
                "UPDATE tasks SET status='in_progress'"
                " WHERE task_id='task-cli-succ'")
            _seed_running_successor(env, successor, account_id, "task-cli-succ")

        make_task(env, "task-cli-next", selector=exact(account_id),
                  backend="local", base_sha=task_row(env, f"t-{account_id}")["base_sha"])

        rc = cli_main(["--data-dir", env.data_dir, "run", "start",
                       "--project", "p1"])
        assert rc == 0
        start_out = json.loads(capsys.readouterr().out)
        assert start_out["launched"] == []
        assert ("task-cli-next", "capacity-deficit") in [
            tuple(w) for w in start_out["waiting"]]
        assert len(start_out["capacity_deficits"]) == 1
        assert start_out["capacity_deficits"][0]["attempt_id"] == aid
        assert _owned_pid(succ_proc.pid, succ_ident) == "ours"
        assert attempt_row(env, successor)["state"] == "running"

        sim = scheduler.simulate_pass(
            env.conn, {"local": runner}, now=env.clock.now())
        assert sim["p1"]["decisions"][0]["outcome"] == "wait"
        assert sim["p1"]["decisions"][0]["wait_reason"] == "capacity-deficit"

        rc = cli_main(["--data-dir", env.data_dir, "run", "status",
                       "--project", "p1"])
        assert rc == 0
        status_out = json.loads(capsys.readouterr().out)
        assert len(status_out["capacity_deficits"]) == 1
        assert status_out["capacity_deficits"][0]["slot_holders"] == [successor]

        # When successor finishes and releases slots, handoff.attach cannot
        # steal the slot on account_id because release_slots re-binds aid.
        succ_proc.kill()
        succ_proc.wait(timeout=5)
        with tx(env.conn):
            env.conn.execute(
                "UPDATE attempts SET state='stopped' WHERE attempt_id=?",
                (successor,))
            scheduler.release_slots(env.conn, successor)

        make_account(env, f"{account_id}-ao",
                     grants=[("p1", "worker", "ao")])
        accounts.grant(env.conn, account_id, "p1", "worker", "ao")
        make_task(env, "task-handoff-probe", selector=exact(account_id),
                  backend="ao")
        with tx(env.conn):
            env.conn.execute(
                "INSERT INTO fences (attempt_id, created_at) VALUES ('ho-src', ?)",
                (str(env.clock.now()),))
            ho_fence = env.conn.execute(
                "SELECT last_insert_rowid()").fetchone()[0]
            env.conn.execute(
                "UPDATE tasks SET active_fence=? WHERE task_id='task-handoff-probe'",
                (ho_fence,))
            env.conn.execute(
                "INSERT INTO attempts (attempt_id, project_id, task_id,"
                " task_revision, role, backend, state, fence,"
                " created_at, updated_at)"
                " VALUES ('ho-queued', 'p1', 'task-handoff-probe', 1,"
                " 'worker', 'ao', 'queued', ?, ?, ?)",
                (ho_fence, str(env.clock.now()), str(env.clock.now())))
        with pytest.raises(Conflict, match=r"capacity-(?:full|deficit)"):
            handoff.attach(
                env.conn, attempt_id="ho-queued", external_session="ao-s1",
                account_id=account_id, now=env.clock.now())
        env.conn.execute("DELETE FROM attempts WHERE attempt_id='ho-queued'")
        env.conn.execute(
            "UPDATE tasks SET status='closed' WHERE task_id='task-handoff-probe'")

        _kill_verified(child_pid, child_ident)
        _kill_verified(launcher_pid, launcher_ident)
        _wait_pid_gone(child_pid, child_ident)
        _wait_pid_gone(launcher_pid, launcher_ident)

        resolved_cli = scheduler.resolve_legacy_quarantine(
            env.conn, aid, runners={"local": runner}, now=env.clock.now())
        assert resolved_cli["classification"] == "unproven"
        assert any(
            w["attempt_id"] == aid and w["warning"] == "legacy-unproven"
            for w in scheduler.status(env.conn, "p1")["legacy_warnings"])

        rc = cli_main(["--data-dir", env.data_dir, "run", "start",
                       "--project", "p1"])
        assert rc == 0
        final_out = json.loads(capsys.readouterr().out)
        assert len(final_out["launched"]) == 1
        launched_att = final_out["launched"][0]
        assert attempt_row(env, launched_att)["task_id"] == "task-cli-next"
        launched_handle = attempt_row(env, launched_att)["external_handle"]
        try:
            runner.cancel(launched_handle)
        except Exception:
            pass
    finally:
        try:
            succ_proc.kill()
        except ProcessLookupError:
            pass
        succ_proc.wait(timeout=5)
        _kill_verified(child_pid, child_ident)
        _kill_verified(launcher_pid, launcher_ident)
        _kill_verified(supervisor_pid, supervisor_ident)


@pytest.mark.unit
def test_ac_l1_unit_ambiguous_legacy_hold_cannot_be_confirmed_or_cleared(
        env, tmp_path, monkeypatch):
    """D-228 / AC-L1 unit: ambiguity always quarantines and retains
    capacity. confirm_ambiguous is completely absent, persistent
    confirmation events cannot bypass recovery, and ambiguous rows are
    never conflated with legacy-unproven or dead."""
    for fn in (scheduler.resolve_legacy_quarantine,
               scheduler.clear_account_capacity_deficit,
               scheduler._assert_legacy_resolvable):
        assert "confirm_ambiguous" not in inspect.signature(fn).parameters
    assert not hasattr(scheduler, "_confirmed_ambiguous_resolution")

    # Case 1: incomplete /proc scan is ambiguous even with dead PID.
    aid1, _, h1 = _seed_terminal_attempt(
        env, attempt_id="att-amb-proc", account_id="acct-amb-1")
    p1_proof = tmp_path / "proof-amb-1.json"
    r1 = _write_local_state(env, h1, _legacy_row(
        aid1, 99999999, ("boot", "missing"), 99999999,
        p1_proof, _proof(p1_proof, 99999999)))
    _seed_running_successor(env, "succ-amb-1", "acct-amb-1", "t-succ-a1",
                            worker_ordinal=0)

    monkeypatch.setattr(
        scheduler, "_read_proc_table",
        lambda: _ProcTable({}, errors=["pid 1: permission denied"]))
    rep1 = scheduler.reconcile(
        env.conn, {"local": r1}, now=env.clock.now(), project_id="p1")
    assert aid1 in rep1["legacy_quarantined"]
    assert aid1 not in rep1["legacy_unproven"]
    assert attempt_row(env, aid1)["state"] == "quarantined"
    assert len(scheduler.account_capacity_deficits(env.conn, "acct-amb-1")) == 1
    assert env.conn.execute(
        "SELECT COUNT(*) FROM events WHERE attempt_id=? AND kind=?",
        (aid1, scheduler._LEGACY_UNPROVEN_EVENT)).fetchone()[0] == 0

    with pytest.raises(Conflict, match="ambiguous"):
        scheduler.resolve_legacy_quarantine(
            env.conn, aid1, runners={"local": r1}, now=env.clock.now())
    with pytest.raises(TypeError):
        scheduler.resolve_legacy_quarantine(
            env.conn, aid1, runners={"local": r1}, now=env.clock.now(),
            confirm_ambiguous=True)
    with pytest.raises(TypeError):
        scheduler.clear_account_capacity_deficit(
            env.conn, "acct-amb-1", attempt_id=aid1, runners={"local": r1},
            now=env.clock.now(), confirm_ambiguous=True)

    # Forged confirm_ambiguous resolution event + forced 'stopped' still fails
    # closed on clear_account_capacity_deficit and re-quarantines on recovery.
    with tx(env.conn):
        env.conn.execute(
            "UPDATE attempts SET state='stopped' WHERE attempt_id=?", (aid1,))
        env.conn.execute(
            "INSERT INTO events (project_id, attempt_id, kind, actor,"
            " payload, created_at) VALUES ('p1', ?, ?, 'operator', ?, ?)",
            (aid1, scheduler._LEGACY_RESOLVED_EVENT,
             json.dumps({"classification": "ambiguous",
                         "confirm_ambiguous": True}),
             str(env.clock.now())))
    with pytest.raises(Conflict, match="ambiguous"):
        scheduler.clear_account_capacity_deficit(
            env.conn, "acct-amb-1", attempt_id=aid1, runners={"local": r1},
            now=env.clock.now())

    rep_forged = scheduler.reconcile(
        env.conn, {"local": r1}, now=env.clock.now(), project_id="p1")
    assert aid1 in rep_forged["legacy_quarantined"]
    assert attempt_row(env, aid1)["state"] == "quarantined"
    assert len(scheduler.account_capacity_deficits(env.conn, "acct-amb-1")) == 1

    # Case 2: unrecognized PGID member and runner start-intent residue are both
    # ambiguous and cannot be released until evidence clears.
    aid2, _, h2 = _seed_terminal_attempt(
        env, attempt_id="att-amb-pgid", account_id="acct-amb-2")
    p2_proof = tmp_path / "proof-amb-2.json"
    _write_local_state(env, h2, _legacy_row(
        aid2, 99999999, ("boot", "missing"), 424242,
        p2_proof, _proof(p2_proof, 99999999)))
    monkeypatch.setattr(
        scheduler, "_read_proc_table",
        lambda: _ProcTable({
            77777: {"ppid": 1, "pgid": 424242, "sid": 424242, "state": "S",
                    "identity": ("boot", "other-start")}}))
    rep2 = scheduler.reconcile(
        env.conn, {"local": r1}, now=env.clock.now(), project_id="p1")
    assert aid2 in rep2["legacy_quarantined"]
    assert env.conn.execute(
        "SELECT COUNT(*) FROM events WHERE attempt_id=? AND kind=?",
        (aid2, scheduler._LEGACY_UNPROVEN_EVENT)).fetchone()[0] == 0
    with pytest.raises(Conflict, match="ambiguous"):
        scheduler.resolve_legacy_quarantine(
            env.conn, aid2, runners={"local": r1}, now=env.clock.now())

    # Once /proc scan is clean (aid1) and PGID is empty (aid2), resolution
    # succeeds as 'unproven' and marks legacy-unproven under AC-L1.
    monkeypatch.setattr(scheduler, "_read_proc_table", lambda: _ProcTable({}))
    with tx(env.conn):
        env.conn.execute(
            "UPDATE attempts SET state='stopped' WHERE attempt_id='succ-amb-1'")
        scheduler.release_slots(env.conn, "succ-amb-1")
    res1 = scheduler.resolve_legacy_quarantine(
        env.conn, aid1, runners={"local": r1}, now=env.clock.now())
    res2 = scheduler.resolve_legacy_quarantine(
        env.conn, aid2, runners={"local": r1}, now=env.clock.now())
    assert res1["classification"] == "unproven" and res1["deficit_cleared"]
    assert res2["classification"] == "unproven"
    assert scheduler.account_capacity_deficits(env.conn, "acct-amb-1") == []
    warnings = {w["attempt_id"]: w["warning"]
                for w in scheduler.status(env.conn, "p1")["legacy_warnings"]}
    assert warnings[aid1] == "legacy-unproven"
    assert warnings[aid2] == "legacy-unproven"


@pytest.mark.integration
def test_ac_l1_integration_ambiguous_restart_retains_deficit_until_non_ambiguous_resolution(
        env, tmp_path, monkeypatch, capsys):
    """D-228 / D-233 / AC-L1 integration: an ambiguous legacy attempt with
    an occupied successor holds a deficit across restarts and refused release
    attempts; successor keeps running undisturbed and rebinds on completion;
    authorized resolution works only once evidence becomes non-ambiguous,
    preserving legacy-unproven status for the stopped pre-cgroup row."""
    monkeypatch.setenv("SCOPEPILOT_WORKER_SANDBOX", "off")
    _, head = _canonical(env)
    tools = tmp_path / "tools-amb-restart"
    tools.mkdir()
    launcher = tools / "launcher.sh"
    launcher.write_text("#!/bin/sh\nexit 0\n")
    launcher.chmod(stat.S_IRWXU)
    account_id = "acct-amb-restart"
    _local_account(env, account_id, shlex.quote(str(launcher)))
    make_task(env, "task-amb-old", selector=exact(account_id),
              backend="local", base_sha=head)
    env.conn.execute(
        "UPDATE tasks SET status='closed' WHERE task_id='task-amb-old'")
    aid = "att-amb-restart"
    now = str(env.clock.now())
    env.conn.execute(
        "INSERT INTO fences (attempt_id, created_at) VALUES (?, ?)",
        (aid, now))
    fence = env.conn.execute("SELECT last_insert_rowid()").fetchone()[0]
    env.conn.execute(
        "INSERT INTO attempts (attempt_id, project_id, task_id, task_revision,"
        " role, backend, account_id, state, base_sha, packet_digest, fence,"
        " external_handle, runner, deadline_at, created_at, updated_at)"
        " VALUES (?, 'p1', 'task-amb-old', 1, 'worker', 'local', ?,"
        " 'stopped', ?, 'digest', ?, ?, 'local', ?, ?, ?)",
        (aid, account_id, head, fence, f"local-{aid}",
         env.clock.now() + 3600, now, now))
    env.conn.execute(
        "INSERT INTO dispatch_intents (intent_id, attempt_id, packet_digest,"
        " status, created_at) VALUES (?, ?, 'digest', 'launched', ?)",
        (f"di-{aid}", aid, now))

    torn_proof = tmp_path / "torn-amb-restart.json"
    torn_proof.write_text("{truncated")
    runner = _write_local_state(env, f"local-{aid}", _legacy_row(
        aid, 99999999, ("boot", "missing"), 99999999,
        torn_proof, "deadbeef"))

    succ_proc = subprocess.Popen(["sleep", "30"], start_new_session=True)
    succ_ident = _proc_identity(succ_proc.pid)
    successor = "att-amb-succ"
    try:
        state = runner._load()
        state["handles"][f"local-{successor}"] = {
            "attempt_id": successor, "pid": succ_proc.pid,
            "proc_identity": list(succ_ident),
            "pgid": os.getpgid(succ_proc.pid), "status": "running",
        }
        runner._save(state)
        make_task(env, "task-amb-succ", selector=exact(account_id),
                  backend="local", base_sha=head)
        env.conn.execute(
            "UPDATE tasks SET status='in_progress' WHERE task_id='task-amb-succ'")
        _seed_running_successor(env, successor, account_id, "task-amb-succ")
        make_task(env, "task-amb-after", selector=exact(account_id),
                  backend="local", base_sha=head)

        # First startup/restart: quarantines aid as ambiguous, leaves successor
        # untouched, records deficit, blocks new dispatch.
        rc = cli_main(["--data-dir", env.data_dir, "run", "start",
                       "--project", "p1"])
        assert rc == 0
        out1 = json.loads(capsys.readouterr().out)
        assert out1["launched"] == []
        assert ("task-amb-after", "capacity-deficit") in [
            tuple(w) for w in out1["waiting"]]
        assert attempt_row(env, aid)["state"] == "quarantined"
        assert attempt_row(env, successor)["state"] == "running"
        assert _owned_pid(succ_proc.pid, succ_ident) == "ours"
        assert len(out1["capacity_deficits"]) == 1
        assert env.conn.execute(
            "SELECT COUNT(*) FROM events WHERE attempt_id=? AND kind=?",
            (aid, scheduler._LEGACY_UNPROVEN_EVENT)).fetchone()[0] == 0

        # Attempted release fails while ambiguous; simulate_pass sees block.
        with pytest.raises(Conflict, match="ambiguous"):
            scheduler.resolve_legacy_quarantine(
                env.conn, aid, runners={"local": runner}, now=env.clock.now())
        sim = scheduler.simulate_pass(
            env.conn, {"local": runner}, now=env.clock.now())
        assert sim["p1"]["decisions"][0]["wait_reason"] == "capacity-deficit"

        # Successor stops normally; aid rebinds freed slot but stays
        # quarantined with active deficit across another restart reconcile.
        succ_proc.kill()
        succ_proc.wait(timeout=5)
        with tx(env.conn):
            env.conn.execute(
                "UPDATE attempts SET state='stopped', updated_at=?"
                " WHERE attempt_id=?", (str(env.clock.now()), successor))
            scheduler.release_slots(env.conn, successor)
        assert env.conn.execute(
            "SELECT attempt_id FROM account_slots WHERE account_id=?",
            (account_id,)).fetchone()[0] == aid
        rep_restart = scheduler.reconcile(
            env.conn, {"local": runner}, now=env.clock.now(), project_id="p1")
        assert aid not in rep_restart["released"]
        assert attempt_row(env, aid)["state"] == "quarantined"
        assert len(rep_restart["capacity_deficits"]) == 1

        # Evidence becomes non-ambiguous (valid exit proof, no live identity).
        state = runner._load()
        state["handles"][f"local-{aid}"]["exit_proof_nonce_sha256"] = _proof(
            torn_proof, 99999999)
        runner._save(state)
        resolved = scheduler.resolve_legacy_quarantine(
            env.conn, aid, runners={"local": runner}, now=env.clock.now())
        assert resolved["state"] == "stopped"
        assert resolved["classification"] == "unproven"
        assert resolved["deficit_cleared"] is True

        # CLI status immediately surfaces AC-L1 legacy-unproven; restart keeps
        # aid stopped + unproven (not quarantined, no duplicate event) and
        # allows task-amb-after to launch.
        rc = cli_main(["--data-dir", env.data_dir, "run", "status",
                       "--project", "p1"])
        assert rc == 0
        st = json.loads(capsys.readouterr().out)
        assert st["capacity_deficits"] == []
        assert [w["warning"] for w in st["legacy_warnings"]] == [
            "legacy-unproven"]

        rc = cli_main(["--data-dir", env.data_dir, "run", "start",
                       "--project", "p1"])
        assert rc == 0
        out2 = json.loads(capsys.readouterr().out)
        assert len(out2["launched"]) == 1
        assert attempt_row(env, aid)["state"] == "stopped"
        assert env.conn.execute(
            "SELECT COUNT(*) FROM events WHERE attempt_id=? AND kind=?",
            (aid, scheduler._LEGACY_UNPROVEN_EVENT)).fetchone()[0] == 1
        launched_handle = attempt_row(
            env, out2["launched"][0])["external_handle"]
        try:
            runner.cancel(launched_handle)
        except Exception:
            pass
    finally:
        try:
            succ_proc.kill()
        except ProcessLookupError:
            pass
        succ_proc.wait(timeout=5)


@pytest.mark.integration
def test_ac_l1_integration_ambiguous_modern_scope_resolution_and_restart(
        env, tmp_path, monkeypatch):
    """D-228 / AC-L1 integration: a scoped local attempt transiently
    quarantined with ambiguous scope/launch evidence while a successor holds
    capacity cannot be released while ambiguous; once scope death is observed
    cleanly ('modern'), authorized resolution clears the deficit without
    marking legacy-unproven."""
    aid, _, handle = _seed_terminal_attempt(
        env, attempt_id="att-mod-amb", account_id="acct-mod-amb")
    row = _scoped_process_row(
        aid, scope_exit_proof="systemd-unit-gone-v1",
        tree_exit_proof="systemd-unit-gone-v1")
    runner = _write_local_state(env, handle, row)
    scheduler._write_launch_intent(env.conn, aid)
    _seed_running_successor(env, "succ-mod-amb", "acct-mod-amb", "t-succ-m")

    scope_state = {"obs": "ambiguous"}
    monkeypatch.setattr(
        scheduler, "_observe_scope_state",
        lambda rec: (scope_state["obs"], {"reason": "transient"}))

    rep = scheduler.reconcile(
        env.conn, {"local": runner}, now=env.clock.now(), project_id="p1")
    assert aid in rep["legacy_quarantined"]
    assert attempt_row(env, aid)["state"] == "quarantined"
    assert len(scheduler.account_capacity_deficits(
        env.conn, "acct-mod-amb")) == 1

    with pytest.raises(Conflict, match="ambiguous"):
        scheduler.resolve_legacy_quarantine(
            env.conn, aid, runners={"local": runner}, now=env.clock.now())

    with tx(env.conn):
        env.conn.execute(
            "UPDATE attempts SET state='stopped' WHERE attempt_id='succ-mod-amb'")
        scheduler.release_slots(env.conn, "succ-mod-amb")

    # Still blocked while launch intent is unsettled and scope is ambiguous.
    make_task(env, "task-mod-amb-next", selector=exact("acct-mod-amb"),
              backend="local")
    stub = _LaunchStubRunner(runner.state_path)
    wait_out = scheduler.dispatch_pass(
        env.conn, "p1", {"local": stub}, now=env.clock.now())
    assert ("task-mod-amb-next", "capacity-deficit") in wait_out["waiting"]

    # Evidence becomes non-ambiguous modern: launch intent settled + scope gone.
    scheduler._settle_launch_intent(env.conn, aid)
    scope_state["obs"] = "gone"
    resolved = scheduler.resolve_legacy_quarantine(
        env.conn, aid, runners={"local": runner}, now=env.clock.now())
    assert resolved["state"] == "stopped"
    assert resolved["classification"] == "modern"
    assert resolved["deficit_cleared"] is True
    assert env.conn.execute(
        "SELECT COUNT(*) FROM events WHERE attempt_id=? AND kind=?",
        (aid, scheduler._LEGACY_UNPROVEN_EVENT)).fetchone()[0] == 0

    rep2 = scheduler.reconcile(
        env.conn, {"local": runner}, now=env.clock.now(), project_id="p1")
    assert aid in rep2["legacy_modern"]
    assert aid not in rep2["legacy_quarantined"]
    assert scheduler.status(env.conn, "p1")["legacy_warnings"] == []

    ok_out = scheduler.dispatch_pass(
        env.conn, "p1", {"local": stub}, now=env.clock.now())
    assert len(ok_out["launched"]) == 1


@pytest.mark.unit
def test_ac_l1_unit_deficit_clear_rebind_and_rollback_races(
        env, tmp_path, monkeypatch):
    """D-233 M22-F2 race & rollback unit tests:
    1) Resolving one deficit attempt holding slot 0 atomically rebinds a
       second waiting quarantined deficit attempt on the same account without
       clearing the second attempt's deficit.
    2) Multi-attempt clear_account_capacity_deficit rolls back all-or-nothing
       when any attempt fails verification.
    3) Nested transaction savepoint rollback preserves outer tx on Conflict.
    4) reserve() worker-slots-full rollback restores pre-reserve state cleanly.
    5) simulate_pass() on in-memory snapshot before reconcile() reads the real
       runner/intent files rather than falsely seeing unavailable paths."""
    # 1) Rebind race during resolve_legacy_quarantine across two deficits.
    make_account(env, "acct-race", grants=[("p1", "worker", "local")],
                 capacity=1)
    now = str(env.clock.now())
    for idx, aid in enumerate(("att-race-1", "att-race-2"), start=1):
        make_task(env, f"t-race-{idx}", selector=exact("acct-race"),
                  backend="local")
        env.conn.execute(
            "UPDATE tasks SET status='closed' WHERE task_id=?",
            (f"t-race-{idx}",))
        env.conn.execute(
            "INSERT INTO attempts (attempt_id, project_id, task_id,"
            " task_revision, role, backend, account_id, state, fence,"
            " external_handle, runner, created_at, updated_at)"
            " VALUES (?, 'p1', ?, 1, 'worker', 'local', 'acct-race',"
            " 'stopped', ?, ?, 'local', ?, ?)",
            (aid, f"t-race-{idx}", idx, f"local-{aid}", now, now))
        env.conn.execute(
            "INSERT INTO dispatch_intents (intent_id, attempt_id,"
            " packet_digest, status, created_at)"
            " VALUES (?, ?, 'digest', 'launched', ?)",
            (f"di-{aid}", aid, now))

    p1 = subprocess.Popen(["sleep", "30"], start_new_session=True)
    p2 = subprocess.Popen(["sleep", "30"], start_new_session=True)
    try:
        id1, pg1 = _proc_identity(p1.pid), os.getpgid(p1.pid)
        id2, pg2 = _proc_identity(p2.pid), os.getpgid(p2.pid)
        pf1 = tmp_path / "proof-r1.json"
        pf2 = tmp_path / "proof-r2.json"
        runner = _write_local_state(env, "local-att-race-1", _legacy_row(
            "att-race-1", p1.pid, id1, pg1, pf1, _proof(pf1, p1.pid)))
        st = runner._load()
        st["handles"]["local-att-race-2"] = _legacy_row(
            "att-race-2", p2.pid, id2, pg2, pf2, _proof(pf2, p2.pid))
        runner._save(st)

        # att-race-1 claims slot 0; att-race-2 gets deficit. Give att-race-1
        # an explicit deficit row too (as if both had been blocked by a
        # predecessor and att-race-1 rebound earlier).
        scheduler.reconcile(
            env.conn, {"local": runner}, now=env.clock.now(), project_id="p1")
        with tx(env.conn):
            scheduler._record_capacity_deficit(
                env.conn, attempt_row(env, "att-race-1"),
                reason="legacy-live-identity-slot-occupied", now=env.clock.now())
        assert env.conn.execute(
            "SELECT attempt_id FROM account_slots WHERE account_id='acct-race'"
        ).fetchone()[0] == "att-race-1"

        # 2) All-or-nothing rollback on clear_account_capacity_deficit:
        # kill p1 and manually stop att-race-1, while att-race-2 stays
        # quarantined -> clearing account-wide must fail and clear neither.
        p1.kill()
        p1.wait(timeout=5)
        _wait_pid_gone(p1.pid, id1)

        # 3) Savepoint rollback inside an outer transaction preserves outer work
        # and rolls back partial writes when a nested call raises mid-flight.
        orig_release = scheduler.release_slots

        def boom_release(conn, aid):
            raise Conflict("injected-release-error")

        with tx(env.conn):
            env.conn.execute(
                "INSERT INTO events (project_id, kind, actor, payload,"
                " created_at) VALUES ('p1', 'test.marker', 't', '{}', ?)",
                (now,))
            with pytest.raises(Conflict, match="quarantined"):
                scheduler.clear_account_capacity_deficit(
                    env.conn, "acct-race", runners={"local": runner},
                    now=env.clock.now())
            with pytest.raises(Conflict, match="still live"):
                scheduler.resolve_legacy_quarantine(
                    env.conn, "att-race-2", runners={"local": runner},
                    now=env.clock.now())
            monkeypatch.setattr(scheduler, "release_slots", boom_release)
            try:
                with pytest.raises(Conflict, match="injected-release-error"):
                    scheduler.resolve_legacy_quarantine(
                        env.conn, "att-race-1", runners={"local": runner},
                        now=env.clock.now())
            finally:
                monkeypatch.setattr(scheduler, "release_slots", orig_release)
        assert env.conn.execute(
            "SELECT COUNT(*) FROM events WHERE kind='test.marker'"
        ).fetchone()[0] == 1
        assert attempt_row(env, "att-race-1")["state"] == "quarantined"
        assert {d["attempt_id"] for d in scheduler.account_capacity_deficits(
            env.conn, "acct-race")} == {"att-race-1", "att-race-2"}

        # Resolving att-race-1 atomically frees slot 0, rebinds att-race-2,
        # clears ONLY att-race-1's deficit, and keeps acct-race blocked.
        res1 = scheduler.resolve_legacy_quarantine(
            env.conn, "att-race-1", runners={"local": runner},
            now=env.clock.now())
        assert res1["deficit_cleared"] is True
        assert env.conn.execute(
            "SELECT attempt_id FROM account_slots WHERE account_id='acct-race'"
        ).fetchone()[0] == "att-race-2"
        assert [d["attempt_id"] for d in scheduler.account_capacity_deficits(
            env.conn, "acct-race")] == ["att-race-2"]

        make_task(env, "t-race-new", selector=exact("acct-race"),
                  backend="local")
        with tx(env.conn):
            att_blk, r_blk = scheduler.reserve(
                env.conn, task_row(env, "t-race-new"), now=env.clock.now())
        assert att_blk is None and r_blk == "capacity-deficit"

        # 4) reserve() worker-slots-full rollback cleanly rolls back legacy
        # quarantine/deficit mutations inside the same tx, leaving recovery
        # intact for the next call once worker slots free.
        aid_wf, _, h_wf = _seed_terminal_attempt(
            env, attempt_id="att-wfull-leg", account_id="acct-wfull-leg")
        pf_wf = tmp_path / "proof-wfull.json"
        pf_wf.write_text("{bad")
        st_wf = runner._load()
        st_wf["handles"][h_wf] = _legacy_row(
            aid_wf, 99999999, ("boot", "missing"), 99999999,
            pf_wf, "deadbeef")
        runner._save(st_wf)
        env.conn.execute(
            "INSERT INTO attempts (attempt_id, project_id, task_id,"
            " task_revision, role, backend, account_id, state, fence,"
            " external_handle, runner, created_at, updated_at)"
            " VALUES ('succ-wf', 'p1', 't-succ-wf', 1, 'worker', 'local',"
            " 'acct-wfull-leg', 'running', 998, 'local-succ-wf', 'local', ?, ?)",
            (now, now))
        env.conn.execute(
            "UPDATE account_slots SET attempt_id='succ-wf'"
            " WHERE account_id='acct-wfull-leg' AND ordinal=0")
        for row_ws in env.conn.execute(
                "SELECT ordinal FROM worker_slots WHERE attempt_id IS NULL"
        ).fetchall():
            env.conn.execute(
                "UPDATE worker_slots SET attempt_id='succ-wf' WHERE ordinal=?",
                (row_ws["ordinal"],))
            break
        make_account(env, "acct-wfull", grants=[("p1", "worker", "local")])
        make_task(env, "t-wfull-new", selector=exact("acct-wfull"),
                  backend="local")
        with pytest.raises(Conflict, match="worker-slots-full"):
            with tx(env.conn):
                scheduler.reserve(
                    env.conn, task_row(env, "t-wfull-new"), now=env.clock.now())
        assert task_row(env, "t-wfull-new")["status"] == "eligible"
        assert attempt_row(env, aid_wf)["state"] == "stopped"
        assert scheduler.account_capacity_deficits(
            env.conn, "acct-wfull-leg") == []
        env.conn.execute(
            "UPDATE worker_slots SET attempt_id=NULL WHERE attempt_id='succ-wf'")
        p2.kill()
        p2.wait(timeout=5)
        _wait_pid_gone(p2.pid, id2)
        scheduler.resolve_legacy_quarantine(
            env.conn, "att-race-2", runners={"local": runner},
            now=env.clock.now())
        with tx(env.conn):
            att_wf_ok, r_wf_ok = scheduler.reserve(
                env.conn, task_row(env, "t-wfull-new"), now=env.clock.now())
        assert att_wf_ok is not None and r_wf_ok is None
        assert attempt_row(env, aid_wf)["state"] == "quarantined"
        assert len(scheduler.account_capacity_deficits(
            env.conn, "acct-wfull-leg")) == 1

        # 5) simulate_pass() on in-memory snapshot BEFORE reconcile() reads
        # real runner/intent files without corrupting source DB.
        scheduler.ensure_worker_slots(env.conn, 3)
        with tx(env.conn):
            env.conn.execute(
                "UPDATE tasks SET status='closed' WHERE task_id='t-race-new'")
            env.conn.execute(
                "UPDATE dispatch_intents SET status='abandoned'"
                " WHERE attempt_id=?", (att_wf_ok["attempt_id"],))
            env.conn.execute(
                "UPDATE attempts SET state='stopped' WHERE attempt_id=?",
                (att_wf_ok["attempt_id"],))
            scheduler.release_slots(env.conn, att_wf_ok["attempt_id"])
        aid_sim, _, h_sim = _seed_terminal_attempt(
            env, attempt_id="att-sim-mod", account_id="acct-sim-mod",
            task_id="t-sim-old", task_status="closed")
        _write_local_state(env, h_sim, _scoped_process_row(
            aid_sim, scope_exit_proof="systemd-unit-gone-v1",
            tree_exit_proof="systemd-unit-gone-v1"))
        scheduler._write_launch_intent(env.conn, aid_sim)
        scheduler._settle_launch_intent(env.conn, aid_sim)
        aid_sim_u, _, h_sim_u = _seed_terminal_attempt(
            env, attempt_id="att-sim-unset", account_id="acct-sim-unset",
            task_id="t-sim-uold", task_status="closed")
        _write_local_state(env, h_sim_u, _scoped_process_row(
            aid_sim_u, scope_exit_proof="systemd-unit-gone-v1",
            tree_exit_proof="systemd-unit-gone-v1"))
        scheduler._write_launch_intent(env.conn, aid_sim_u)
        make_task(env, "t-sim-next", selector=exact("acct-sim-mod"),
                  backend="local")
        make_task(env, "t-sim-unsettled", selector=exact("acct-sim-unset"),
                  backend="local")
        make_task(env, "t-sim-deficit", selector=exact("acct-wfull-leg"),
                  backend="local")
        monkeypatch.setattr(
            scheduler, "_observe_scope_state",
            lambda rec: ("gone", {"load_state": "not-found",
                                  "active_state": "inactive"}))
        sim = scheduler.simulate_pass(
            env.conn, {"local": _LaunchStubRunner(None)}, now=env.clock.now())
        dec_by_task = {d["task_id"]: d for d in sim["p1"]["decisions"]}
        assert dec_by_task["t-sim-next"]["outcome"] == "dispatch"
        assert dec_by_task["t-sim-unsettled"]["outcome"] == "wait"
        assert dec_by_task["t-sim-unsettled"]["wait_reason"] == "capacity-full"
        assert dec_by_task["t-sim-deficit"]["outcome"] == "wait"
        assert dec_by_task["t-sim-deficit"]["wait_reason"] == "capacity-deficit"
        assert attempt_row(env, aid_sim)["state"] == "stopped"
        assert attempt_row(env, aid_sim_u)["state"] == "stopped"
    finally:
        for p in (p1, p2):
            try:
                p.kill()
            except ProcessLookupError:
                pass
            p.wait(timeout=5)
