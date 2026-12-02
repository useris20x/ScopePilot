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
import shutil
import signal
import stat
import subprocess
import time

import pytest

from scopepilot import accounts, gitops, scheduler
from scopepilot.cli import main as cli_main
from scopepilot.db import tx
import scopepilot.runners as runners
from scopepilot.runners import LocalRunner, _owned_pid, _proc_identity

from helpers import attempt_row, exact, free_account_slots, make_task, task_row

BWRAP = shutil.which("bwrap")
requires_bwrap = pytest.mark.skipif(
    BWRAP is None, reason="real bwrap integration requires bwrap")


def _wait_for(path, timeout=10, poll=0.01):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if os.path.exists(path):
            return
        time.sleep(poll)
    raise AssertionError(f"timed out waiting for {path}")


def _read_int_file(path, timeout=10, poll=0.01):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if os.path.exists(path):
            try:
                with open(path) as f:
                    raw = f.read().strip()
                if raw:
                    val = int(raw)
                    if val > 0:
                        return val
            except (OSError, ValueError):
                pass
        time.sleep(poll)
    raise AssertionError(f"timed out waiting for integer in {path}")


def _proc_stat_entry(pid):
    try:
        with open(f"/proc/{pid}/stat") as f:
            parts = f.read().rsplit(")", 1)[1].split()
        return {"ppid": int(parts[1]), "state": parts[0]}
    except (OSError, IndexError, ValueError):
        return None


def _proc_nspids(pid):
    try:
        with open(f"/proc/{pid}/status") as f:
            for line in f:
                if line.startswith("NSpid:"):
                    return tuple(int(tok) for tok in line.split()[1:]
                                 if tok.isdigit())
    except OSError:
        pass
    return ()


def _proc_pid_ns(pid):
    try:
        return os.readlink(f"/proc/{pid}/ns/pid")
    except OSError:
        return None


def _has_ancestor(pid, ancestor_pid, stat_cache):
    cur = pid
    seen = set()
    while isinstance(cur, int) and cur > 1 and cur not in seen:
        if cur == ancestor_pid:
            return True
        seen.add(cur)
        st = stat_cache.get(cur)
        if st is None:
            st = _proc_stat_entry(cur)
            if st is None:
                return False
            stat_cache[cur] = st
        cur = st["ppid"]
    return cur == ancestor_pid


def _resolve_scope_ns_pids(row, expected_ns_pids, *, expect_child_ns,
                           timeout=5.0):
    """Map namespace (or host) PIDs to host PIDs inside the attempt's verified
    cgroup scope and supervisor lineage using kernel cgroup.procs, NSpid,
    and /proc/<pid>/ns/pid observations."""
    supervisor_pid = row["pid"]
    supervisor_ident = tuple(row["proc_identity"])
    cg_fs = row.get("cgroup_path")
    expected_inode = row.get("cgroup_inode")
    assert cg_fs, f"handle missing cgroup_path: {row}"
    self_nspids = _proc_nspids(os.getpid())
    self_pid_ns = _proc_pid_ns(os.getpid())
    assert self_nspids and self_pid_ns
    expected = list(expected_ns_pids)

    deadline = time.monotonic() + timeout
    last_diag = None
    while True:
        assert _owned_pid(supervisor_pid, supervisor_ident) == "ours", (
            f"supervisor {supervisor_pid} not alive while resolving {expected}")
        cg = runners._read_cgroup_dir_state(
            cg_fs, expected_inode=expected_inode)
        assert cg.get("exists") is True and not cg.get("error") and not cg.get(
            "inode_mismatch"), f"untrusted cgroup state for {cg_fs}: {cg}"
        stat_cache = {}
        live_info = {}
        for hpid in cg["pids"]:
            st = _proc_stat_entry(hpid)
            if st is None or st["state"] == "Z":
                continue
            stat_cache[hpid] = st
            nsp = _proc_nspids(hpid)
            pns = _proc_pid_ns(hpid)
            if not nsp or nsp[0] != hpid or pns is None:
                continue
            if _has_ancestor(hpid, supervisor_pid, stat_cache):
                live_info[hpid] = {
                    "ppid": st["ppid"], "nspids": nsp, "pid_ns": pns}
        last_diag = {"cg_pids": cg["pids"], "live_info": live_info}

        if expect_child_ns:
            expected_depth = len(self_nspids) + 1
            ns_inits = [
                p for p, inf in live_info.items()
                if inf["pid_ns"] != self_pid_ns
                and len(inf["nspids"]) == expected_depth
                and inf["nspids"][-1] == 1
            ]
            assert len(ns_inits) <= 1, (
                f"ambiguous child PID namespace inits in {cg_fs}: {ns_inits}")
            if len(ns_inits) == 1:
                ns_init_pid = ns_inits[0]
                worker_pid_ns = live_info[ns_init_pid]["pid_ns"]
                mapping = {}
                ok = True
                for ns_pid in expected:
                    matches = [
                        p for p, inf in live_info.items()
                        if inf["pid_ns"] == worker_pid_ns
                        and len(inf["nspids"]) == expected_depth
                        and inf["nspids"][-1] == ns_pid
                    ]
                    assert len(matches) <= 1, (
                        f"duplicate ns_pid {ns_pid} in {worker_pid_ns}: "
                        f"{matches}")
                    if not matches:
                        ok = False
                        break
                    mapping[ns_pid] = matches[0]
                if ok:
                    scope_pids = {}
                    for hpid in live_info:
                        ident = _proc_identity(hpid)
                        if ident is not None:
                            scope_pids[hpid] = ident
                    ns_init_ident = scope_pids.get(ns_init_pid)
                    if ns_init_ident is not None and all(
                            mapping[ns_pid] in scope_pids
                            for ns_pid in expected):
                        return {
                            "ns_init_pid": ns_init_pid,
                            "ns_init_ident": ns_init_ident,
                            "worker_pid_ns": worker_pid_ns,
                            "mapping": mapping,
                            "scope_pids": scope_pids,
                        }
        else:
            expected_depth = len(self_nspids)
            mapping = {}
            ok = True
            for ns_pid in expected:
                matches = [
                    p for p, inf in live_info.items()
                    if inf["pid_ns"] == self_pid_ns
                    and len(inf["nspids"]) == expected_depth
                    and inf["nspids"][-1] == ns_pid
                ]
                assert len(matches) <= 1, (
                    f"duplicate host pid {ns_pid} in {cg_fs}: {matches}")
                if not matches:
                    ok = False
                    break
                mapping[ns_pid] = matches[0]
            if ok:
                scope_pids = {}
                for hpid in live_info:
                    ident = _proc_identity(hpid)
                    if ident is not None:
                        scope_pids[hpid] = ident
                if all(mapping[ns_pid] in scope_pids for ns_pid in expected):
                    return {
                        "ns_init_pid": None,
                        "ns_init_ident": None,
                        "worker_pid_ns": self_pid_ns,
                        "mapping": mapping,
                        "scope_pids": scope_pids,
                    }

        if time.monotonic() >= deadline:
            raise AssertionError(
                f"failed to resolve ns pids {expected} "
                f"(expect_child_ns={expect_child_ns}) in {cg_fs}: {last_diag}")
        time.sleep(0.02)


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


def _local_account(env, account_id, launcher, *, ro_paths=(), rw_paths=()):
    accounts.enroll(env.conn, account_id=account_id, provider="prov",
                    harness="har", alias=account_id, owner="owner",
                    capacity=1, sandbox_ro_paths=list(ro_paths),
                    sandbox_rw_paths=list(rw_paths), now=env.clock.now())
    accounts.verify(env.conn, account_id, assurance="provider-verified",
                    verification_type="canary", now=env.clock.now())
    accounts.grant(env.conn, account_id, "p1", "worker", "local")
    env.conn.execute(
        "UPDATE accounts SET launcher=? WHERE account_id=?",
        (launcher, account_id))


def _write_tree_launcher(path):
    path.write_text(
        "#!/bin/sh\n"
        "printf '%s\\n' \"$$\" > launcher.pid.tmp"
        " && mv launcher.pid.tmp launcher.pid\n"
        "/usr/bin/setsid /bin/sh -c"
        " 'printf \"%s\\n\" \"$$\" > child.pid.tmp"
        " && mv child.pid.tmp child.pid"
        " && exec sleep 300' &\n"
        "wait\n")
    path.chmod(stat.S_IRWXU)


def _start_tree_attempt(env, tmp_path, monkeypatch, account_id, *,
                        sandbox=False):
    if sandbox:
        monkeypatch.delenv("SCOPEPILOT_WORKER_SANDBOX", raising=False)
    else:
        monkeypatch.setenv("SCOPEPILOT_WORKER_SANDBOX", "off")
    _, head = _canonical(env)
    tools = tmp_path / f"tools-{account_id}"
    tools.mkdir()
    launcher = tools / "tree-launcher.sh"
    _write_tree_launcher(launcher)
    _local_account(env, account_id, shlex.quote(str(launcher)),
                   ro_paths=[str(tools)] if sandbox else ())
    make_task(env, f"t-{account_id}", selector=exact(account_id),
              backend="local", base_sha=head)
    runner = LocalRunner(os.path.join(env.data_dir, "local-runner.json"))
    out = scheduler.dispatch_pass(env.conn, "p1", {"local": runner},
                                  now=env.clock.now())
    assert out["launched"], out
    attempt_id = out["launched"][0]
    handle = f"local-{attempt_id}"
    workdir = os.path.join(env.data_dir, "workdirs", attempt_id)
    row = runner._load()["handles"][handle]
    try:
        _read_int_file(os.path.join(workdir, "launcher.pid"))
        _read_int_file(os.path.join(workdir, "child.pid"))
    except Exception:
        _cleanup_scope(row.get("scope_unit"), row.get("cgroup_path"))
        raise
    return runner, attempt_id, handle, row, workdir


def _pid_file(path):
    return _read_int_file(path)


def _tree_pids(workdir, *, row=None, expect_child_ns=False):
    launcher_ns_pid = _pid_file(os.path.join(workdir, "launcher.pid"))
    child_ns_pid = _pid_file(os.path.join(workdir, "child.pid"))
    if row is not None:
        resolved = _resolve_scope_ns_pids(
            row, [launcher_ns_pid, child_ns_pid],
            expect_child_ns=expect_child_ns)
        launcher_pid = resolved["mapping"][launcher_ns_pid]
        child_pid = resolved["mapping"][child_ns_pid]
        launcher_ident = resolved["scope_pids"][launcher_pid]
        child_ident = resolved["scope_pids"][child_pid]
    else:
        assert not expect_child_ns
        launcher_pid = launcher_ns_pid
        child_pid = child_ns_pid
        launcher_ident = _proc_identity(launcher_pid)
        child_ident = _proc_identity(child_pid)
    assert os.getsid(child_pid) == child_pid
    return (launcher_pid, launcher_ident, child_pid, child_ident)


def _cleanup_scope(unit, cg_fs=None):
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
                capture_output=True, timeout=5)
        except Exception:
            pass


def _cleanup_tree(supervisor_pid, supervisor_ident, launcher_pid,
                  launcher_ident, child_pid, child_ident, *,
                  unit=None, cg_fs=None, extra_pids=()):
    _cleanup_scope(unit, cg_fs)
    _kill_verified_pid(child_pid, child_ident)
    _kill_verified_pid(launcher_pid, launcher_ident)
    for pid, ident in extra_pids:
        _kill_verified_pid(pid, ident)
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
    unit = row.get("scope_unit")
    cg_fs = row.get("cgroup_path")
    launcher_pid = launcher_ident = child_pid = child_ident = None
    try:
        (launcher_pid, launcher_ident,
         child_pid, child_ident) = _tree_pids(workdir, row=row)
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
                      launcher_ident, child_pid, child_ident,
                      unit=unit, cg_fs=cg_fs)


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
    unit = row.get("scope_unit")
    cg_fs = row.get("cgroup_path")
    launcher_pid = launcher_ident = child_pid = child_ident = None
    try:
        (launcher_pid, launcher_ident,
         child_pid, child_ident) = _tree_pids(workdir, row=row)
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
                      launcher_ident, child_pid, child_ident,
                      unit=unit, cg_fs=cg_fs)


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
    unit = row.get("scope_unit")
    cg_fs = row.get("cgroup_path")
    launcher_pid = launcher_ident = child_pid = child_ident = None
    try:
        (launcher_pid, launcher_ident,
         child_pid, child_ident) = _tree_pids(workdir, row=row)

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
                      launcher_ident, child_pid, child_ident,
                      unit=unit, cg_fs=cg_fs)


@pytest.mark.integration
@requires_bwrap
def test_m19_f5_integration_real_bwrap_modern_protocol_cancel_releases(
        env, tmp_path, monkeypatch, capsys):
    """M19-F5/AC-C2 + M22-NS real-bwrap integration: inside `--unshare-pid`,
    namespace launcher and setsid child PIDs map via cgroup.procs + NSpid to
    host PIDs, and modern D-228 cgroup scope containment kills the whole
    tree and releases slots."""
    account_id = "acct-f5-bwrap"
    (runner, attempt_id, handle, row, workdir) = _start_tree_attempt(
        env, tmp_path, monkeypatch, account_id, sandbox=True)
    supervisor_pid = row["pid"]
    supervisor_ident = tuple(row["proc_identity"])
    unit = row.get("scope_unit")
    cg_fs = row.get("cgroup_path")
    launcher_pid = launcher_ident = child_pid = child_ident = None
    extra_pids = ()
    try:
        launcher_ns_pid = _pid_file(os.path.join(workdir, "launcher.pid"))
        child_ns_pid = _pid_file(os.path.join(workdir, "child.pid"))
        resolved = _resolve_scope_ns_pids(
            row, [launcher_ns_pid, child_ns_pid], expect_child_ns=True)
        extra_pids = tuple(resolved["scope_pids"].items())
        (launcher_pid, launcher_ident,
         child_pid, child_ident) = _tree_pids(
            workdir, row=row, expect_child_ns=True)
        assert launcher_pid != launcher_ns_pid
        assert child_pid != child_ns_pid
        assert os.getsid(child_pid) == child_pid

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
        assert persisted["tree_members"][str(supervisor_pid)][
            "identity"] == list(supervisor_ident)
        assert persisted["tree_members"][str(launcher_pid)][
            "identity"] == list(launcher_ident)
        assert persisted["tree_members"][str(child_pid)][
            "identity"] == list(child_ident)
        for spid, sident in extra_pids:
            assert _owned_pid(spid, sident) != "ours"
        assert _owned_pid(supervisor_pid, supervisor_ident) != "ours"
        assert _owned_pid(launcher_pid, launcher_ident) != "ours"
        assert _owned_pid(child_pid, child_ident) != "ours"
        assert attempt_row(env, attempt_id)["state"] == "stopped"
        assert free_account_slots(env, row_account_id(env, attempt_id)) == 1
    finally:
        _cleanup_tree(supervisor_pid, supervisor_ident, launcher_pid,
                      launcher_ident, child_pid, child_ident,
                      unit=unit, cg_fs=cg_fs, extra_pids=extra_pids)
