"""M22 AC-L1/AC-C3: recovery of pre-cgroup local worker rows."""

import hashlib
import json
import os
import shlex
import signal
import stat
import subprocess
import time

import pytest

from scopepilot import accounts, gitops, scheduler
from scopepilot.cli import main as cli_main
from scopepilot.db import tx
from scopepilot.runners import (LocalRunner, _ProcTable, _owned_pid,
                                _proc_identity, _read_process_info)

from helpers import (attempt_row, exact, free_account_slots, make_account,
                     make_task, task_row)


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


@pytest.mark.integration
def test_ac_l1_integration_occupied_successor_slots_are_not_clobbered(
        env, tmp_path):
    """AC-L1: quarantine never steals a live successor's slot rows. When
    capacity is already occupied the legacy hold stays pending instead of
    clobbering the successor."""
    aid, _, handle = _seed_terminal_attempt(env)
    proc = subprocess.Popen(["sleep", "30"], start_new_session=True)
    successor = "att-successor"
    try:
        ident = _proc_identity(proc.pid)
        pgid = os.getpgid(proc.pid)
        proof_path = tmp_path / "proof-successor.json"
        nonce_hash = _proof(proof_path, proc.pid)
        _write_local_state(env, handle, _legacy_row(
            aid, proc.pid, ident, pgid, proof_path, nonce_hash))
        env.conn.execute(
            "INSERT INTO attempts (attempt_id, project_id, task_id,"
            " task_revision, role, backend, account_id, state, fence,"
            " external_handle, runner, created_at, updated_at)"
            " VALUES (?, 'p1', 'task-successor', 1, 'worker', 'local',"
            " 'acct-legacy', 'running', 999, ?, 'local', ?, ?)",
            (successor, f"local-{successor}", str(env.clock.now()),
             str(env.clock.now())))
        env.conn.execute(
            "UPDATE account_slots SET attempt_id=? WHERE account_id=?",
            (successor, "acct-legacy"))
        env.conn.execute(
            "UPDATE worker_slots SET attempt_id=? WHERE ordinal=0",
            (successor,))

        report = scheduler.reconcile(
            env.conn,
            {"local": LocalRunner(os.path.join(env.data_dir,
                                               "local-runner.json"))},
            now=env.clock.now(), project_id="p1")

        assert aid in report["legacy_quarantined"]
        assert attempt_row(env, aid)["state"] == "quarantined"
        assert env.conn.execute(
            "SELECT attempt_id FROM account_slots WHERE account_id=?",
            ("acct-legacy",)).fetchone()[0] == successor
        assert env.conn.execute(
            "SELECT attempt_id FROM worker_slots WHERE ordinal=0"
        ).fetchone()[0] == successor
        assert env.conn.execute(
            "SELECT COUNT(*) FROM account_slots WHERE attempt_id=?",
            (aid,)).fetchone()[0] == 0
    finally:
        try:
            proc.kill()
        except ProcessLookupError:
            pass
        proc.wait(timeout=5)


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
