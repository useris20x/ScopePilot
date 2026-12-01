"""M19-F5: legacy process-death evidence fails closed after restart.

Pre-protocol LocalRunner rows could persist scan-derived empty-tree proofs
and terminal markers. Those artifacts are not whole-tree death evidence:
inspect/cancel/reconcile must keep or restore the reservation until a
nonce-bound, explicitly versioned ECHILD/no-Popen proof exists.
"""

import hashlib
import json
import os
import shlex
import signal
import stat
import time

import pytest

from scopepilot import accounts, gitops, scheduler
from scopepilot.cli import main as cli_main
from scopepilot.db import tx
import scopepilot.runners as runners
from scopepilot.runners import LocalRunner, _owned_pid, _proc_identity

from helpers import attempt_row, exact, free_account_slots, make_task, task_row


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


def _kill_verified_pid(pid, identity):
    if pid and identity and _owned_pid(pid, identity) == "ours":
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


def _write_proof(path, pid, nonce, evidence=None):
    proof = {"pid": pid, "nonce": nonce, "complete": True, "members": {}}
    if evidence is not None:
        proof["evidence"] = evidence
    path.write_text(json.dumps(proof))
    return hashlib.sha256(nonce.encode()).hexdigest()


def _legacy_cancelled_row(pid, identity, proof_path, nonce_hash):
    return {
        "attempt_id": "att-legacy", "pid": pid,
        "proc_identity": list(identity), "pgid": pid, "sid": pid,
        "exit_proof_path": str(proof_path),
        "exit_proof_nonce_sha256": nonce_hash,
        "tree_members": {},
        "tree_exit_proof": "supervisor-empty-v1",
        "status": "cancelled",
    }


@pytest.mark.unit
def test_m19_f5_unit_unversioned_scan_proof_is_not_death_evidence(tmp_path):
    """M19-F5/T4: the exact pre-protocol proof shape — valid pid and nonce,
    empty members, but no evidence version — is ambiguous even when the
    recorded root is gone. inspect and cancel both fail closed."""
    runner = LocalRunner(str(tmp_path / "local.json"))
    proof_path = tmp_path / "proof.json"
    nonce = "legacy-proof-nonce"
    nonce_hash = _write_proof(proof_path, 99999999, nonce)
    row = {
        "attempt_id": "att-legacy", "pid": 99999999,
        "proc_identity": ["boot", "missing"],
        "exit_proof_path": str(proof_path),
        "exit_proof_nonce_sha256": nonce_hash,
        "status": "running",
    }
    runner._save({"handles": {"local-att-legacy": row}})

    assert runner.inspect("local-att-legacy")["status"] == "unknown"
    with pytest.raises(RuntimeError, match="termination unverified"):
        runner.cancel("local-att-legacy")

    persisted = runner._load()["handles"]["local-att-legacy"]
    assert persisted["status"] == "unknown"
    assert persisted["termination_unknown"] is True
    assert runner.collect("local-att-legacy")["outcome"] == "unknown"


@pytest.mark.unit
@pytest.mark.parametrize("marker", [
    "supervisor-empty-v1",
    "supervisor-contained-empty-scan-v1",
])
def test_m19_f5_unit_legacy_terminal_markers_are_revalidated(
        tmp_path, marker):
    """M19-F5/T4: a persisted already-cancelled handle and its scan-based
    terminal marker are labels, not evidence. They cannot terminalise the
    row after a restart merely because the numeric root pid is absent."""
    runner = LocalRunner(str(tmp_path / "local.json"))
    proof_path = tmp_path / "proof.json"
    nonce = "legacy-proof-nonce"
    nonce_hash = _write_proof(proof_path, 99999999, nonce)
    row = _legacy_cancelled_row(
        99999999, ("boot", "missing"), proof_path, nonce_hash)
    row["tree_exit_proof"] = marker
    runner._save({"handles": {"local-att-legacy": row}})

    assert runner.inspect("local-att-legacy")["status"] == "unknown"
    assert runner.collect("local-att-legacy")["outcome"] == "unknown"
    with pytest.raises(RuntimeError, match="termination unverified"):
        runner.cancel("local-att-legacy")

    persisted = runner._load()["handles"]["local-att-legacy"]
    assert persisted["status"] == "unknown"
    assert persisted["termination_unknown"] is True
    assert runner.inspect("local-att-legacy")["status"] == "unknown"


@pytest.mark.unit
@pytest.mark.parametrize("marker", [
    "supervisor-empty-v1",
    "supervisor-contained-empty-scan-v1",
])
def test_m19_f5_unit_scan_dead_tree_plus_legacy_marker_is_not_terminal(
        tmp_path, marker):
    """M19-F5/T4: the vulnerable _tree_status shape itself — recorded
    members that all look dead plus a legacy scan terminal marker — is not
    authoritative without the versioned supervisor proof."""
    runner = LocalRunner(str(tmp_path / "local.json"))
    row = {
        "attempt_id": "att-legacy", "pid": 99999999,
        "proc_identity": ["boot", "missing"],
        "tree_members": {"99999999": {
            "ppid": 1, "pgid": 99999999, "sid": 99999999,
            "identity": ["boot", "missing"]}},
        "tree_exit_proof": marker,
        "status": "cancelling",
    }
    runner._save({"handles": {"local-att-legacy": row}})

    assert runner.inspect("local-att-legacy")["status"] == "unknown"
    assert runner.collect("local-att-legacy")["outcome"] == "unknown"


@pytest.mark.unit
@pytest.mark.parametrize("evidence", [
    "subreaper-wait-echild-v1",
    "prelaunch-no-popen-v1",
])
def test_m19_f5_unit_versioned_echild_or_no_popen_proof_still_terminal(
        tmp_path, evidence):
    """M19-F5/T4: the modern proof protocol remains authoritative. A
    persisted already-cancelled row is terminal only when its proof is
    nonce/pid-bound, explicitly versioned, empty, and the root is gone."""
    runner = LocalRunner(str(tmp_path / "local.json"))
    proof_path = tmp_path / "proof.json"
    nonce = "modern-proof-nonce"
    nonce_hash = _write_proof(
        proof_path, 99999999, nonce, evidence=evidence)
    row = _legacy_cancelled_row(
        99999999, ("boot", "missing"), proof_path, nonce_hash)
    row["tree_exit_proof"] = "supervisor-subreaper-echild-v1"
    row["cancel_path"] = str(tmp_path / "cancel")
    row["launch_authorized"] = True
    runner._save({"handles": {"local-att-modern": row}})

    assert runner.inspect("local-att-modern")["status"] == "exited"
    runner.cancel("local-att-modern")       # valid modern terminal row: no-op
    assert runner.collect("local-att-modern")["outcome"] == "completed"


@pytest.mark.unit
def test_m19_f5_unit_probe_with_legacy_handle_remains_launch_evidence(
        tmp_path):
    """M19-F5/AC-S3 restart probe: a durable legacy handle still proves a
    launch may have happened. probe() therefore answers 'launched' — never
    'never' — while death evidence remains ambiguous."""
    runner = LocalRunner(str(tmp_path / "local.json"))
    proof_path = tmp_path / "proof.json"
    nonce = "legacy-proof-nonce"
    nonce_hash = _write_proof(proof_path, 99999999, nonce)
    row = _legacy_cancelled_row(
        99999999, ("boot", "missing"), proof_path, nonce_hash)
    runner._save({"handles": {"local-att-legacy": row}})

    assert runner.probe("att-legacy") == "launched"
    assert runner.inspect("local-att-legacy")["status"] == "unknown"


def _canonical(env, project_id="p1"):
    canon = gitops.init_canonical(os.path.join(env.data_dir, "repos"),
                                  project_id)
    seed = str(env.tmp_path / "seed-m19-f5")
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


def _write_tree_launcher(path):
    path.write_text(
        "#!/bin/sh\n"
        "echo $$ > launcher.pid\n"
        "/usr/bin/setsid sleep 300 &\n"
        "echo $! > child.pid\n"
        "wait\n")
    path.chmod(stat.S_IRWXU)


def _start_tree_attempt(env, tmp_path, monkeypatch, account_id):
    monkeypatch.setenv("SCOPEPILOT_WORKER_SANDBOX", "off")
    _, head = _canonical(env)
    tools = tmp_path / f"tools-{account_id}"
    tools.mkdir()
    launcher = tools / "tree-launcher.sh"
    _write_tree_launcher(launcher)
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


def _tree_pids(workdir):
    launcher_pid = _pid_file(os.path.join(workdir, "launcher.pid"))
    child_pid = _pid_file(os.path.join(workdir, "child.pid"))
    assert os.getsid(child_pid) == child_pid
    return (launcher_pid, _proc_identity(launcher_pid),
            child_pid, _proc_identity(child_pid))


def _cleanup_tree(supervisor_pid, supervisor_ident, launcher_pid,
                  launcher_ident, child_pid, child_ident):
    _kill_verified_pid(child_pid, child_ident)
    _kill_verified_pid(launcher_pid, launcher_ident)
    _kill_verified_pid(supervisor_pid, supervisor_ident)


def _persist_legacy_evidence_and_kill_root(runner, handle, tmp_path, tag):
    state = runner._load()
    modern = state["handles"][handle]
    pid = modern["pid"]
    ident = tuple(modern["proc_identity"])
    nonce = f"legacy-scan-proof-{tag}"
    proof_path = tmp_path / f"legacy-proof-{tag}.json"
    nonce_hash = _write_proof(proof_path, pid, nonce)
    state["handles"][handle] = {
        "attempt_id": modern["attempt_id"], "pid": pid,
        "proc_identity": list(modern["proc_identity"]),
        "pgid": modern.get("pgid"), "sid": modern.get("sid"),
        "exit_proof_path": str(proof_path),
        "exit_proof_nonce_sha256": nonce_hash,
        "tree_members": {},
        "tree_exit_proof": "supervisor-empty-v1",
        "status": "cancelled",
    }
    runner._save(state)
    _kill_verified_pid(pid, ident)
    _wait_pid_gone(pid, ident)
    return pid, ident


def _assert_slots_held(env, attempt_id, task_id):
    assert attempt_row(env, attempt_id)["state"] == "quarantined"
    assert env.conn.execute(
        "SELECT COUNT(*) FROM account_slots WHERE attempt_id=?",
        (attempt_id,)).fetchone()[0] == 1
    assert env.conn.execute(
        "SELECT COUNT(*) FROM worker_slots WHERE attempt_id=?",
        (attempt_id,)).fetchone()[0] == 1
    assert task_row(env, task_id)["status"] in ("reserved", "in_progress")


@pytest.mark.integration
def test_m19_f5_integration_cli_stop_legacy_cancelled_handle_holds_slots(
        env, tmp_path, monkeypatch, capsys):
    """M19-F5/AC-S2 CLI restart path: a real worker tree survives after
    its supervisor root is killed, while the persisted row carries the
    vulnerable already-cancelled marker and unversioned empty proof. CLI
    stop must quarantine and retain both slots; the survivor is still live,
    proving why the legacy proof cannot release them."""
    account_id = "acct-f5-cli"
    (runner, attempt_id, handle, row, workdir) = _start_tree_attempt(
        env, tmp_path, monkeypatch, account_id)
    supervisor_pid = row["pid"]
    supervisor_ident = tuple(row["proc_identity"])
    launcher_pid = launcher_ident = child_pid = child_ident = None
    try:
        (launcher_pid, launcher_ident,
         child_pid, child_ident) = _tree_pids(workdir)
        _persist_legacy_evidence_and_kill_root(
            runner, handle, tmp_path, "cli")
        assert _owned_pid(child_pid, child_ident) == "ours"
        assert _owned_pid(launcher_pid, launcher_ident) == "ours"

        rc = cli_main(["--data-dir", env.data_dir, "attempt", "stop",
                       "--id", attempt_id])
        assert rc == 0
        capsys.readouterr()

        restarted = LocalRunner(os.path.join(env.data_dir, "local-runner.json"))
        assert restarted.inspect(handle)["status"] == "unknown"
        assert restarted.collect(handle)["outcome"] == "unknown"
        assert restarted.probe(attempt_id) == "launched"
        assert _owned_pid(child_pid, child_ident) == "ours"
        _assert_slots_held(env, attempt_id, f"t-{account_id}")
        assert free_account_slots(env, row_account_id(env, attempt_id)) == 0
    finally:
        _cleanup_tree(supervisor_pid, supervisor_ident, launcher_pid,
                      launcher_ident, child_pid, child_ident)


def row_account_id(env, attempt_id):
    return attempt_row(env, attempt_id)["account_id"]


@pytest.mark.integration
def test_m19_f5_integration_reconcile_restores_slots_on_legacy_evidence(
        env, tmp_path, monkeypatch):
    """M19-F5/AC-S2 scheduler restart path: reconcile sees the durable
    legacy handle, cannot obtain trustworthy death evidence, and re-binds
    account/worker slots that were stripped while the child fate was
    ambiguous. The real separate survivor remains live during the check."""
    account_id = "acct-f5-reconcile"
    (runner, attempt_id, handle, row, workdir) = _start_tree_attempt(
        env, tmp_path, monkeypatch, account_id)
    supervisor_pid = row["pid"]
    supervisor_ident = tuple(row["proc_identity"])
    launcher_pid = launcher_ident = child_pid = child_ident = None
    try:
        (launcher_pid, launcher_ident,
         child_pid, child_ident) = _tree_pids(workdir)
        _persist_legacy_evidence_and_kill_root(
            runner, handle, tmp_path, "reconcile")
        assert _owned_pid(child_pid, child_ident) == "ours"

        with tx(env.conn):
            env.conn.execute(
                "UPDATE attempts SET state='quarantined', external_handle=NULL"
                " WHERE attempt_id=?", (attempt_id,))
            scheduler.release_slots(env.conn, attempt_id)
        assert free_account_slots(env, row_account_id(env, attempt_id)) == 1
        assert env.conn.execute(
            "SELECT COUNT(*) FROM worker_slots WHERE attempt_id IS NULL"
        ).fetchone()[0] == 2

        restarted = LocalRunner(os.path.join(env.data_dir, "local-runner.json"))
        report = scheduler.reconcile(
            env.conn, {"local": restarted}, now=env.clock.now(),
            project_id="p1")

        assert attempt_id in report["quarantined"]
        assert attempt_id not in report["released"]
        assert restarted.inspect(handle)["status"] == "unknown"
        assert _owned_pid(child_pid, child_ident) == "ours"
        _assert_slots_held(env, attempt_id, f"t-{account_id}")
    finally:
        _cleanup_tree(supervisor_pid, supervisor_ident, launcher_pid,
                      launcher_ident, child_pid, child_ident)


@pytest.mark.integration
def test_m19_f5_integration_modern_protocol_cancel_still_releases(
        env, tmp_path, monkeypatch, capsys):
    """M19-F5/AC-C2 regression guard: modern D-228 cgroup scope containment
    kills the supervisor, launcher, and sleep child via cgroup.kill, persists
    the cgroup scope termination proof marker, verifies death, and releases
    the reservation."""
    account_id = "acct-f5-modern"
    (runner, attempt_id, handle, row, workdir) = _start_tree_attempt(
        env, tmp_path, monkeypatch, account_id)
    supervisor_pid = row["pid"]
    supervisor_ident = tuple(row["proc_identity"])
    launcher_pid = launcher_ident = child_pid = child_ident = None
    try:
        (launcher_pid, launcher_ident,
         child_pid, child_ident) = _tree_pids(workdir)

        rc = cli_main(["--data-dir", env.data_dir, "attempt", "stop",
                       "--id", attempt_id])
        assert rc == 0
        capsys.readouterr()

        restarted = LocalRunner(os.path.join(env.data_dir, "local-runner.json"))
        persisted = restarted._load()["handles"][handle]
        assert persisted["scope_exit_proof"] in runners._SCOPE_PROOFS
        assert persisted["tree_exit_proof"] == persisted["scope_exit_proof"]
        obs, _ = runners._observe_scope_state(persisted)
        assert obs in ("empty", "gone")
        assert restarted.inspect(handle)["status"] == "exited"
        assert _owned_pid(supervisor_pid, supervisor_ident) != "ours"
        assert _owned_pid(launcher_pid, launcher_ident) != "ours"
        assert _owned_pid(child_pid, child_ident) != "ours"
        assert attempt_row(env, attempt_id)["state"] == "stopped"
        assert free_account_slots(env, row_account_id(env, attempt_id)) == 1
    finally:
        _cleanup_tree(supervisor_pid, supervisor_ident, launcher_pid,
                      launcher_ident, child_pid, child_ident)
