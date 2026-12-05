"""M15/AC-P1: `scopepilot readiness --production [--project P]` — the
named production gate. Unit tests per check plus CLI integration on a
tmp data dir: all checks pass (exit 0) and each failure exits 1. The
gate is read-only — it must not append events or write state."""

import hashlib
import json
import os
import shutil
import stat

import pytest

import helpers
from scopepilot import (accounts, ao_adapter, cli, promotion, readiness,
                        scheduler)
from scopepilot.clock import FakeClock
from scopepilot.db import DB_NAME, connect, migrate
from scopepilot.errors import ScopePilotError

BWRAP = shutil.which("bwrap")


def _check(results, name):
    return next(c for c in results if c["name"] == name)


def _fresh_backup(data_dir, now=None, name="snap-20261201T0000"):
    """A real promotion.backup output under <data_dir>/backups/<name>,
    with its completion-manifest mtime pinned 1h before ``now`` (real
    time when omitted) so the gate sees a deterministic age. The backup
    source is the tested data dir; unrelated sources no longer satisfy
    D-200/F4."""
    import time
    source = data_dir
    if not os.path.exists(os.path.join(source, DB_NAME)):
        conn = connect(source)
        try:
            migrate(conn, FakeClock())
        finally:
            conn.close()
    bdir = os.path.join(data_dir, "backups", name)
    promotion.backup(source, bdir)
    path = os.path.join(bdir, promotion.BACKUP_MANIFEST_NAME)
    t = (now if now is not None else time.time()) - 3600
    os.utime(path, (t, t))
    return path


def _make_db(path, mode=0o600):
    with open(path, "wb") as f:
        f.write(b"x")
    os.chmod(path, mode)


def _wal_only_data_dir(tmp_path):
    """A scopepilot data dir whose committed state lives ONLY in the
    WAL: db + -wal copied while the source connection is still open,
    -shm deliberately NOT copied — the same shape as a live data dir
    (or a crash mid-checkpoint) snapshotted mid-write. Under D-198 the
    production gate must FAIL CLOSED here: an immutable read would see
    the stale main file, and WAL recovery would write sidecars. The
    fixture still provisions a fully valid state (2 worker slots,
    project p1, account w1 with a p1 worker grant) so every NON-db
    check can pass."""
    src = tmp_path / "srcdata"
    conn = connect(str(src))
    try:
        migrate(conn, FakeClock())
        scheduler.ensure_worker_slots(conn, 2)
        conn.execute(
            "INSERT INTO projects (project_id, owner, goal_revision,"
            " created_at) VALUES ('p1', 'o', 'G1', 't')")
        accounts.enroll(conn, account_id="w1", provider="claude",
                        harness="claude-code", alias="w1", owner="t",
                        now=1.0)
        accounts.verify(conn, "w1", assurance="provider-verified",
                        verification_type="canary", now=1.0)
        accounts.grant(conn, "w1", "p1", "worker", "local")
        data = tmp_path / "data"
        data.mkdir()
        # Back up the source before snapshotting db+WAL. The copied data dir
        # is the same database lineage, but its live sidecars still make
        # identity validation fail closed rather than read a stale image.
        promotion.backup(str(src), str(data / "backups" / "snap-live"))
        db = os.path.join(str(src), DB_NAME)
        wal = db + "-wal"
        assert os.path.exists(wal), "fixture needs uncommitted-to-db WAL"
        for suffix in ("", "-wal"):
            shutil.copyfile(db + suffix, data / (DB_NAME + suffix))
        os.chmod(data, 0o700)
        for suffix in ("", "-wal"):
            os.chmod(data / (DB_NAME + suffix), 0o600)
        return data
    finally:
        conn.close()


def _checkpointed_data_dir(tmp_path):
    """A scopepilot data dir with NO sqlite sidecars: connect +
    migrate + 2 worker slots, then the last connection close folds the
    WAL into scopepilot.db and removes -wal/-shm — the state a stopped
    coordinator leaves, and the only state the gate's immutable
    read-only open is correct against (D-198)."""
    data = tmp_path / "data"
    conn = connect(str(data))
    try:
        migrate(conn, FakeClock())
        scheduler.ensure_worker_slots(conn, 2)
    finally:
        conn.close()
    assert not os.path.exists(data / (DB_NAME + "-wal"))
    assert not os.path.exists(data / (DB_NAME + "-shm"))
    return data


def _dir_snapshot(root):
    """{relpath: (mode, mtime_ns, sha256)} for every file plus dir
    modes — proves a run wrote nothing, byte or mode, anywhere."""
    snap = {}
    for dirpath, dirs, files in os.walk(root):
        for name in dirs + files:
            p = os.path.join(dirpath, name)
            rel = os.path.relpath(p, root)
            if os.path.isdir(p):
                snap[rel + "/"] = (stat.S_IMODE(os.stat(p).st_mode),
                                   None, None)
            else:
                st = os.stat(p)
                with open(p, "rb") as f:
                    snap[rel] = (stat.S_IMODE(st.st_mode), st.st_mtime_ns,
                                 hashlib.sha256(f.read()).hexdigest())
    return snap


# ------------------------------------------------------------------
# unit: data_dir_private
# ------------------------------------------------------------------

@pytest.mark.unit
def test_data_dir_private_pass(tmp_path):
    d = tmp_path / "data"
    d.mkdir()
    os.chmod(d, 0o700)
    _make_db(d / DB_NAME)
    r = readiness._prod_data_dir_private(str(d))
    assert r["status"] == "pass", r
    assert "0700" in r["reason"]


@pytest.mark.unit
@pytest.mark.parametrize("dir_mode,db_mode,want", [
    (0o755, 0o600, "fail"),      # group/other can traverse
    (0o700, 0o644, "fail"),      # world-readable db
    (0o700, 0o640, "fail"),      # group-readable db
    (0o750, 0o600, "fail"),
    (0o700, 0o600, "pass"),
])
def test_data_dir_private_modes(tmp_path, dir_mode, db_mode, want):
    d = tmp_path / "data"
    d.mkdir()
    os.chmod(d, dir_mode)
    _make_db(d / DB_NAME, db_mode)
    r = readiness._prod_data_dir_private(str(d))
    assert r["status"] == want, r


@pytest.mark.unit
def test_data_dir_private_missing_db(tmp_path):
    d = tmp_path / "data"
    d.mkdir()
    os.chmod(d, 0o700)
    r = readiness._prod_data_dir_private(str(d))
    assert r["status"] == "fail"
    assert "db-missing" in r["reason"]


@pytest.mark.unit
def test_data_dir_private_wal_sidecar_mode(tmp_path):
    """A private db with a loose -wal sidecar still fails: the sidecar
    carries the same rows."""
    d = tmp_path / "data"
    d.mkdir()
    os.chmod(d, 0o700)
    _make_db(d / DB_NAME)
    _make_db(d / (DB_NAME + "-wal"), 0o644)
    r = readiness._prod_data_dir_private(str(d))
    assert r["status"] == "fail"


# ------------------------------------------------------------------
# unit: backup_recent
# ------------------------------------------------------------------

@pytest.mark.unit
def test_backup_recent_pass_and_stale(tmp_path):
    data = tmp_path / "state" / "prod"
    data.mkdir(parents=True)
    now = 1_800_000_000.0
    path = _fresh_backup(str(data), now)
    r = readiness._prod_backup_recent(str(data), now)
    assert r["status"] == "pass", r
    # older than 24h -> fail
    os.utime(path, (now - 90000, now - 90000))
    r = readiness._prod_backup_recent(str(data), now)
    assert r["status"] == "fail"
    assert "exceeds" in r["reason"]


@pytest.mark.unit
def test_backup_recent_missing(tmp_path):
    data = tmp_path / "state" / "prod"
    data.mkdir(parents=True)
    r = readiness._prod_backup_recent(str(data), 1_800_000_000.0)
    assert r["status"] == "fail"
    assert "no scopepilot.db backup" in r["reason"]


@pytest.mark.unit
def test_backup_recent_future_mtime_fails(tmp_path):
    """A backup 'from the future' is never fresh — fail closed."""
    data = tmp_path / "state" / "prod"
    data.mkdir(parents=True)
    now = 1_800_000_000.0
    path = _fresh_backup(str(data), now)
    os.utime(path, (now + 3600, now + 3600))
    r = readiness._prod_backup_recent(str(data), now)
    assert r["status"] == "fail"
    assert "future" in r["reason"]


@pytest.mark.unit
def test_backup_recent_missing_manifest_fails(tmp_path):
    """D-200/F1: a fresh scopepilot.db without the completion manifest
    is only backup-shaped debris, never evidence of a completed backup."""
    data = tmp_path / "state" / "prod"
    data.mkdir(parents=True)
    now = 1_800_000_000.0
    manifest = _fresh_backup(str(data), now)
    os.unlink(manifest)
    r = readiness._prod_backup_recent(str(data), now)
    assert r["status"] == "fail"
    assert "no valid completed backup" in r["reason"]
    assert "manifest-missing" in r["reason"]


@pytest.mark.unit
def test_backup_recent_fresh_invalid_db_fails_quick_check(tmp_path):
    """D-200/F1: even a fresh manifest whose digest exactly matches the
    invalid DB cannot count — the backed-up DB itself must pass the
    read-only PRAGMA quick_check."""
    data = tmp_path / "state" / "prod"
    data.mkdir(parents=True)
    now = 1_800_000_000.0
    manifest = _fresh_backup(str(data), now)
    bdir = os.path.dirname(manifest)
    with open(os.path.join(bdir, DB_NAME), "wb") as f:
        f.write(b"not a sqlite database")
    with open(manifest) as f:
        source_identity = json.load(f)["source_identity"]
    promotion._write_backup_manifest(bdir, source_identity)
    os.utime(manifest, (now - 60, now - 60))
    r = readiness._prod_backup_recent(str(data), now)
    assert r["status"] == "fail"
    assert "no valid completed backup" in r["reason"]
    assert "quick_check" in r["reason"]


@pytest.mark.unit
def test_backup_recent_only_data_dir_backups_count(tmp_path):
    """Unrelated backups cannot pass the check: a fresh scopepilot.db
    under <parent>/backups, or a differently-named file under
    <data_dir>/backups, is not a scopepilot backup of this data dir."""
    data = tmp_path / "state" / "prod"
    data.mkdir(parents=True)
    now = 1_800_000_000.0
    # fresh backup in the PARENT's backups dir — wrong location
    parent_bdir = tmp_path / "state" / "backups" / "snap-x"
    parent_bdir.mkdir(parents=True)
    p = parent_bdir / DB_NAME
    p.write_bytes(b"backup")
    os.utime(p, (now - 60, now - 60))
    r = readiness._prod_backup_recent(str(data), now)
    assert r["status"] == "fail"
    # a non-db-named file inside <data_dir>/backups does not count
    bdir = data / "backups" / "snap-y"
    bdir.mkdir(parents=True)
    other = bdir / "other.db"
    other.write_bytes(b"backup")
    os.utime(other, (now - 60, now - 60))
    r = readiness._prod_backup_recent(str(data), now)
    assert r["status"] == "fail"


@pytest.mark.unit
def test_backup_recent_newest_wins(tmp_path):
    """Selection is by mtime, not dir name or walk order: a fresh
    backup passes even beside stale ones, and on failure the reported
    path is the newest (max-mtime) backup."""
    data = tmp_path / "state" / "prod"
    data.mkdir(parents=True)
    now = 1_800_000_000.0
    stale = _fresh_backup(str(data), now, name="zzz-stale")
    os.utime(stale, (now - 300000, now - 300000))
    fresh = _fresh_backup(str(data), now, name="aaa-fresh-name")
    os.utime(fresh, (now - 100, now - 100))
    r = readiness._prod_backup_recent(str(data), now)
    assert r["status"] == "pass", r
    assert fresh in r["reason"]          # max mtime wins over stale
    # age the fresh one too; it is still the newest -> fail cites it
    os.utime(fresh, (now - 250000, now - 250000))
    r = readiness._prod_backup_recent(str(data), now)
    assert r["status"] == "fail"
    assert fresh in r["reason"]


# ------------------------------------------------------------------
# unit: worker_slots
# ------------------------------------------------------------------

@pytest.mark.unit
def test_worker_slots(env):
    """env fixture pre-configures 2 slots -> pass; zero rows -> fail."""
    r = readiness._prod_worker_slots(env.conn)
    assert r["status"] == "pass"
    assert "worker_slots=2" in r["reason"]
    env.conn.execute("DELETE FROM worker_slots")
    r = readiness._prod_worker_slots(env.conn)
    assert r["status"] == "fail"


# ------------------------------------------------------------------
# unit: accounts
# ------------------------------------------------------------------

@pytest.mark.unit
def test_accounts_no_accounts(env):
    r = readiness._prod_accounts(env.conn, "p1", env.clock.now())
    assert r["status"] == "fail"


@pytest.mark.unit
def test_accounts_eligible(env):
    helpers.make_project(env, "p1")
    helpers.make_account(env, "w1", grants=[("p1", "worker", "local")])
    r = readiness._prod_accounts(env.conn, "p1", env.clock.now())
    assert r["status"] == "pass", r
    assert "w1" in r["reason"]
    # no --project: any worker grant counts
    r = readiness._prod_accounts(env.conn, None, env.clock.now())
    assert r["status"] == "pass"


@pytest.mark.unit
def test_accounts_wrong_project(env):
    helpers.make_project(env, "p1")
    helpers.make_account(env, "w1", grants=[("p1", "worker", "local")])
    r = readiness._prod_accounts(env.conn, "other", env.clock.now())
    assert r["status"] == "fail"


@pytest.mark.unit
def test_accounts_disabled_and_unhealthy(env):
    helpers.make_project(env, "p1")
    helpers.make_account(env, "w1", grants=[("p1", "worker", "local")])
    accounts.set_enabled(env.conn, "w1", False, now=env.clock.now())
    assert readiness._prod_accounts(
        env.conn, "p1", env.clock.now())["status"] == "fail"
    accounts.set_enabled(env.conn, "w1", True, now=env.clock.now())
    accounts.set_health(env.conn, "w1", "expired", now=env.clock.now())
    assert readiness._prod_accounts(
        env.conn, "p1", env.clock.now())["status"] == "fail"
    # cooldown in the future is unhealthy; expired cooldown is fine
    now = env.clock.now()
    accounts.set_health(env.conn, "w1", "cooldown",
                        cooldown_until=now + 60, now=now)
    assert readiness._prod_accounts(
        env.conn, "p1", now)["status"] == "fail"
    accounts.set_health(env.conn, "w1", "cooldown",
                        cooldown_until=now - 60, now=now)
    assert readiness._prod_accounts(
        env.conn, "p1", now)["status"] == "pass"


@pytest.mark.unit
def test_accounts_lifecycle_must_be_active(env):
    """An enrolled-but-never-verified account cannot dispatch."""
    helpers.make_project(env, "p1")
    accounts.enroll(env.conn, account_id="w0", provider="claude",
                    harness="claude-code", alias="w0", owner="test",
                    now=env.clock.now())
    accounts.grant(env.conn, "w0", "p1", "worker", "local")
    r = readiness._prod_accounts(env.conn, "p1", env.clock.now())
    assert r["status"] == "fail"


@pytest.mark.unit
def test_accounts_fake_backend_never_counts(env):
    """A 'fake' backend grant is a test double, not a production
    worker."""
    helpers.make_project(env, "p1")
    helpers.make_account(env, "w1", grants=[("p1", "worker", "fake")])
    r = readiness._prod_accounts(env.conn, "p1", env.clock.now())
    assert r["status"] == "fail"


# ------------------------------------------------------------------
# unit: project_mode (informational)
# ------------------------------------------------------------------

@pytest.mark.unit
def test_project_mode_info(env):
    helpers.make_project(env, "p1")
    r = readiness._prod_project_mode(env.conn, "p1")
    assert r["status"] == "info"
    assert "mode=live" in r["reason"]       # default policy -> live
    env.conn.execute(
        "UPDATE projects SET policy=? WHERE project_id='p1'",
        (json.dumps({"mode": "shadow"}),))
    r = readiness._prod_project_mode(env.conn, "p1")
    assert r["status"] == "info"
    assert "mode=shadow" in r["reason"]


@pytest.mark.unit
def test_project_mode_skipped(env):
    assert readiness._prod_project_mode(env.conn, None)["status"] \
        == "skipped"
    assert readiness._prod_project_mode(
        env.conn, "missing")["status"] == "skipped"


# ------------------------------------------------------------------
# unit: ao_adapter
# ------------------------------------------------------------------

def _ao_pre_exec():
    e = ScopePilotError("ao binary not found")
    e.pre_exec = True
    return e


def _ao_seam(monkeypatch, *, listed=("p1",), list_payload=None,
             list_error=None, get_error=None, get_ids=None, config=None):
    """Monkeypatch ao_adapter.run_ao with a strict fake for the two
    read-only project list/get calls the readiness gate uses."""
    calls = []

    def run(args, **kwargs):
        args = [str(a) for a in args]
        calls.append(args)
        if args == ["project", "list", "--json"]:
            if list_error is not None:
                raise list_error
            if list_payload is not None:
                return list_payload
            return {"projects": [
                {"id": pid, "name": pid, "kind": "single_repo",
                 "sessionPrefix": pid} for pid in listed]}
        if (len(args) == 4 and args[:2] == ["project", "get"]
                and args[3] == "--json"):
            if get_error is not None:
                raise get_error
            pid = args[2]
            return {"project": {
                "id": (get_ids or {}).get(pid, pid),
                "config": config or {}}}
        raise AssertionError(f"unexpected ao argv: {args!r}")

    monkeypatch.setattr(ao_adapter, "run_ao", run)
    return calls


def _ao_enable_state(data_dir, project_id):
    """Create the saved-state marker status() needs and return a live
    config carrying the packaged rules marker."""
    state_dir = os.path.join(data_dir, "ao-adapter")
    os.makedirs(state_dir, exist_ok=True)
    with open(os.path.join(state_dir, project_id + ".json"), "w") as f:
        f.write("{}")
    return {"orchestratorRules": ao_adapter._rules_marker()}


@pytest.mark.unit
def test_ao_adapter_skipped_without_project(env):
    assert readiness._prod_ao_adapter(env.data_dir, None)[
        "status"] == "skipped"


@pytest.mark.unit
def test_ao_adapter_absent_project_skipped(env, monkeypatch):
    calls = _ao_seam(monkeypatch, listed=("other",))
    r = readiness._prod_ao_adapter(env.data_dir, "p1")
    assert r["status"] == "skipped"
    assert r["reason"] == "ao-project-absent"
    assert calls == [["project", "list", "--json"]]


@pytest.mark.unit
def test_ao_adapter_present_and_enabled_passes(env, monkeypatch):
    config = _ao_enable_state(env.data_dir, "p1")
    _ao_seam(monkeypatch, listed=("p1",), config=config)
    r = readiness._prod_ao_adapter(env.data_dir, "p1")
    assert r["status"] == "pass", r
    assert r["reason"] == "ao-adapter-enabled"


@pytest.mark.unit
def test_ao_adapter_get_mismatched_id_fails(env, monkeypatch):
    _ao_seam(monkeypatch, listed=("p1",), get_ids={"p1": "other"})
    r = readiness._prod_ao_adapter(env.data_dir, "p1")
    assert r["status"] == "fail"
    assert "unexpected data" in r["reason"]


@pytest.mark.unit
def test_ao_adapter_get_not_found_error_never_skips(env, monkeypatch):
    """A listed project whose get fails with not-found text is a probe
    failure, never absence: error text is not evidence (D-199)."""
    err = ScopePilotError(
        "ao command failed (rc=1): ao project get p1 --json\n"
        "Unknown project (PROJECT_NOT_FOUND) [request x/1]")
    _ao_seam(monkeypatch, listed=("p1",), get_error=err)
    r = readiness._prod_ao_adapter(env.data_dir, "p1")
    assert r["status"] == "fail"
    assert "ao-probe-failed" in r["reason"]


@pytest.mark.unit
def test_ao_adapter_not_found_id_present_never_skips(env, monkeypatch):
    """Even an id containing the not-found token follows list
    membership, never error/name text."""
    pid = "project-not-found"
    config = _ao_enable_state(env.data_dir, pid)
    _ao_seam(monkeypatch, listed=(pid,), config=config)
    r = readiness._prod_ao_adapter(env.data_dir, pid)
    assert r["status"] == "pass", r


@pytest.mark.unit
def test_ao_adapter_list_failure_fails(env, monkeypatch):
    _ao_seam(monkeypatch,
             list_error=ScopePilotError("ao daemon unreachable"))
    r = readiness._prod_ao_adapter(env.data_dir, "p1")
    assert r["status"] == "fail"
    assert "ao-probe-failed" in r["reason"]


@pytest.mark.unit
def test_ao_adapter_list_not_found_error_fails(env, monkeypatch):
    """A failed list carrying project-not-found text still fails:
    absence comes only from a successful valid list."""
    err = ScopePilotError(
        "ao command failed (rc=1): ao project list --json\n"
        "Unknown project (PROJECT_NOT_FOUND) [request x/1]")
    _ao_seam(monkeypatch, list_error=err)
    r = readiness._prod_ao_adapter(env.data_dir, "p1")
    assert r["status"] == "fail"


@pytest.mark.unit
def test_ao_adapter_unavailable_fails(env, monkeypatch):
    """D-198: a pre-exec list failure (no ao binary) means existence
    cannot be determined — fail, never skip."""
    _ao_seam(monkeypatch, list_error=_ao_pre_exec())
    r = readiness._prod_ao_adapter(env.data_dir, "p1")
    assert r["status"] == "fail"
    assert "unavailable" in r["reason"]
    assert "cannot determine" in r["reason"]


@pytest.mark.unit
@pytest.mark.parametrize("payload", [
    [],
    {},
    {"projects": {}},
    {"projects": [{}]},
    {"projects": [{"id": "bad id"}]},
    {"projects": [], "meta": {}},
    {"projects": [{"id": "p1"}, {"id": 7}]},
])
def test_ao_adapter_malformed_list_fails(env, monkeypatch, payload):
    _ao_seam(monkeypatch, list_payload=payload)
    r = readiness._prod_ao_adapter(env.data_dir, "p1")
    assert r["status"] == "fail", payload
    assert r["reason"] == "ao-project-list-malformed"


@pytest.mark.unit
def test_ao_adapter_invalid_project_id_fails_before_list(
        env, monkeypatch):
    calls = _ao_seam(monkeypatch)
    r = readiness._prod_ao_adapter(env.data_dir, "bad id")
    assert r["status"] == "fail"
    assert calls == []


@pytest.mark.unit
@pytest.mark.parametrize("word,want", [
    ("enabled", "pass"),
    ("disabled", "fail"),
    ("drifted", "fail"),
])
def test_ao_adapter_status_mapping(env, monkeypatch, word, want):
    _ao_seam(monkeypatch, listed=("p1",))
    monkeypatch.setattr(ao_adapter, "status",
                        lambda d, p: word)
    r = readiness._prod_ao_adapter(env.data_dir, "p1")
    assert r["status"] == want, r


@pytest.mark.unit
def test_ao_adapter_status_error_fails(env, monkeypatch):
    _ao_seam(monkeypatch, listed=("p1",))
    def boom(d, p):
        raise ScopePilotError("read-back failed")
    monkeypatch.setattr(ao_adapter, "status", boom)
    r = readiness._prod_ao_adapter(env.data_dir, "p1")
    assert r["status"] == "fail"


# ------------------------------------------------------------------
# unit: verifier_sandbox (probe classification; real bwrap below)
# ------------------------------------------------------------------

def _fake_tcp(script):
    """script(prefix_argv) -> rc|None for _tcp_probe."""
    def probe(prefix_argv, port, timeout_s=15):
        return script(prefix_argv)
    return probe


@pytest.mark.unit
def test_verifier_sandbox_probe_logic(monkeypatch):
    monkeypatch.setattr(readiness.shutil, "which",
                        lambda b: {"bwrap": "/usr/bin/bwrap",
                           "slirp4netns": "/usr/bin/slirp4netns",
                           "unshare": "/usr/bin/unshare"}.get(b))

    def iso_blocked(prefix, port, timeout_s=15):
        return 42 if "--unshare-net" in prefix else 0
    monkeypatch.setattr(readiness, "_tcp_probe", iso_blocked)
    r = readiness._prod_verifier_sandbox()
    assert r["status"] == "pass", r

    def iso_open(prefix, port, timeout_s=15):
        return 0
    monkeypatch.setattr(readiness, "_tcp_probe", iso_open)
    r = readiness._prod_verifier_sandbox()
    assert r["status"] == "fail"
    assert "reachable" in r["reason"]

    def probe_dead(prefix, port, timeout_s=15):
        return None if "--unshare-net" in prefix else 0
    monkeypatch.setattr(readiness, "_tcp_probe", probe_dead)
    r = readiness._prod_verifier_sandbox()
    assert r["status"] == "fail"
    assert "inconclusive" in r["reason"]

    def control_dead(prefix, port, timeout_s=15):
        return 1 if not prefix else 0
    monkeypatch.setattr(readiness, "_tcp_probe", control_dead)
    r = readiness._prod_verifier_sandbox()
    assert r["status"] == "fail"
    assert "control-unreachable" in r["reason"]

    def shared_dead(prefix, port, timeout_s=15):
        if not prefix:
            return 0
        return 1 if "--unshare-net" not in prefix else 42
    monkeypatch.setattr(readiness, "_tcp_probe", shared_dead)
    r = readiness._prod_verifier_sandbox()
    assert r["status"] == "fail"
    assert "shared-net" in r["reason"]


@pytest.mark.unit
def test_verifier_sandbox_bwrap_missing(monkeypatch):
    monkeypatch.setattr(readiness.shutil, "which", lambda b: None)
    r = readiness._prod_verifier_sandbox()
    assert r["status"] == "fail"
    assert "bwrap-not-found" in r["reason"]


@pytest.mark.unit
@pytest.mark.parametrize("value", ["off", "OFF", " off "])
def test_verifier_sandbox_env_off_fails(monkeypatch, value):
    """SCOPEPILOT_VERIFIER_SANDBOX=off means the live verifier execs
    checks unsandboxed — the independent bwrap probe passing is
    irrelevant, so the gate fails before probing."""
    monkeypatch.setenv("SCOPEPILOT_VERIFIER_SANDBOX", value)
    probed = []
    monkeypatch.setattr(readiness, "_tcp_probe",
                        lambda *a, **k: probed.append(1) or 0)
    r = readiness._prod_verifier_sandbox()
    assert r["status"] == "fail"
    assert "SCOPEPILOT_VERIFIER_SANDBOX=off" in r["reason"]
    assert probed == []          # fails before any probe runs


@pytest.mark.unit
def test_verifier_sandbox_env_invalid_fails(monkeypatch):
    """An unknown mode makes verifier.run_check raise — production
    checks cannot run, so the gate fails closed."""
    monkeypatch.setenv("SCOPEPILOT_VERIFIER_SANDBOX", "bogus")
    r = readiness._prod_verifier_sandbox()
    assert r["status"] == "fail"
    assert "invalid" in r["reason"]


@pytest.mark.unit
def test_verifier_sandbox_env_bwrap_probes(monkeypatch):
    """Explicit 'bwrap' (and unset) keep the probe path."""
    monkeypatch.setenv("SCOPEPILOT_VERIFIER_SANDBOX", "bwrap")
    monkeypatch.setattr(readiness.shutil, "which",
                        lambda b: {"bwrap": "/usr/bin/bwrap",
                           "slirp4netns": "/usr/bin/slirp4netns",
                           "unshare": "/usr/bin/unshare"}.get(b))
    monkeypatch.setattr(readiness, "_tcp_probe",
                        lambda prefix, port, timeout_s=15:
                        42 if "--unshare-net" in prefix else 0)
    r = readiness._prod_verifier_sandbox()
    assert r["status"] == "pass", r
    monkeypatch.delenv("SCOPEPILOT_VERIFIER_SANDBOX")
    r = readiness._prod_verifier_sandbox()
    assert r["status"] == "pass", r


@pytest.mark.unit
def test_bwrap_prefix_flags():
    argv = readiness._bwrap_prefix("/usr/bin/bwrap", isolated=True)
    assert "--unshare-net" in argv
    assert argv[argv.index("--ro-bind") + 1] == "/"
    assert "--tmpfs" in argv and "/tmp" in argv
    argv = readiness._bwrap_prefix("/usr/bin/bwrap", isolated=False)
    assert "--unshare-net" not in argv


@pytest.fixture(scope="module")
def userns_ok():
    if BWRAP is None:
        pytest.skip("bwrap not installed")
    import subprocess
    r = subprocess.run(
        [BWRAP, "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc",
         "--tmpfs", "/tmp", "--unshare-net", "--die-with-parent",
         "--new-session", "--", "/bin/true"],
        capture_output=True, text=True, timeout=30)
    if r.returncode != 0:
        pytest.skip("bwrap sandbox unavailable: " + (r.stderr or "").strip())


@pytest.mark.integration
def test_verifier_sandbox_real_bwrap(userns_ok):
    """The real probe: under bwrap --unshare-net the loopback connect
    must fail while host and shared-net controls succeed."""
    r = readiness._prod_verifier_sandbox(timeout_s=30)
    assert r["status"] == "pass", r


@pytest.mark.unit
def test_worker_network_fails_on_shared_optout(env, monkeypatch):
    helpers.make_project(env, "p1")
    monkeypatch.setattr(
        readiness.shutil, "which",
        lambda b: {"bwrap": "/usr/bin/bwrap",
                   "slirp4netns": "/usr/bin/slirp4netns",
                   "unshare": "/usr/bin/unshare"}.get(b))
    assert readiness._prod_worker_network(env.conn, "p1")["status"] == "pass"
    env.conn.execute(
        "UPDATE projects SET policy=? WHERE project_id='p1'",
        (json.dumps({"worker_network_isolation": "shared"}),))
    r = readiness._prod_worker_network(env.conn, "p1")
    assert r["status"] == "fail" and "shared host network" in r["reason"]


@pytest.mark.unit
def test_worker_network_requires_slirp(env, monkeypatch):
    helpers.make_project(env, "p1")
    monkeypatch.setattr(
        readiness.shutil, "which",
        lambda b: None if b == "slirp4netns" else "/usr/bin/" + b)
    r = readiness._prod_worker_network(env.conn, "p1")
    assert r["status"] == "fail" and r["reason"] == "slirp4netns-not-found"


# ------------------------------------------------------------------
# unit: run_production_readiness shape + read-only + fail-closed
# ------------------------------------------------------------------

@pytest.mark.unit
def test_run_production_readiness_shape_and_readonly(env, monkeypatch):
    helpers.make_project(env, "p1")
    helpers.make_account(env, "w1", grants=[("p1", "worker", "local")])
    _fresh_backup(env.data_dir, env.clock.now())
    os.chmod(env.data_dir, 0o700)
    db = os.path.join(env.data_dir, DB_NAME)
    for suffix in ("", "-wal", "-shm"):
        p = db + suffix
        if os.path.exists(p):
            os.chmod(p, 0o600)
    # hermetic probes: sandbox net probe stubbed, AO project absent
    monkeypatch.setattr(readiness, "_tcp_probe",
                        lambda prefix, port, timeout_s=15:
                        42 if "--unshare-net" in prefix else 0)
    monkeypatch.setattr(readiness.shutil, "which",
                        lambda b: {"bwrap": "/usr/bin/bwrap",
                           "slirp4netns": "/usr/bin/slirp4netns",
                           "unshare": "/usr/bin/unshare"}.get(b))

    _ao_seam(monkeypatch, listed=())

    before = env.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    results = readiness.run_production_readiness(
        env.conn, env.data_dir, project_id="p1", now=env.clock.now())
    after = env.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]

    assert [c["name"] for c in results] == [
        "verifier_sandbox", "worker_network", "data_dir_private",
        "backup_recent", "worker_slots", "accounts", "project_mode",
        "ao_adapter"]
    assert all(set(c) == {"name", "status", "reason"} for c in results)
    assert _check(results, "verifier_sandbox")["status"] == "pass"
    assert _check(results, "data_dir_private")["status"] == "pass"
    assert _check(results, "backup_recent")["status"] == "pass"
    assert _check(results, "worker_slots")["status"] == "pass"
    assert _check(results, "accounts")["status"] == "pass"
    assert _check(results, "project_mode")["status"] == "info"
    assert _check(results, "ao_adapter")["status"] == "skipped"
    assert before == after  # no events appended


@pytest.mark.unit
def test_run_production_readiness_check_error_fails_closed(
        env, monkeypatch):
    """A check that raises is recorded fail, never aborts the gate."""
    def boom(data_dir):
        raise RuntimeError("kaboom")
    monkeypatch.setattr(readiness, "_prod_data_dir_private", boom)
    results = readiness.run_production_readiness(
        env.conn, env.data_dir, now=env.clock.now())
    r = _check(results, "data_dir_private")
    assert r["status"] == "fail"
    assert "check-error" in r["reason"]
    assert len(results) == 8


# ------------------------------------------------------------------
# integration: CLI on a tmp data dir
# ------------------------------------------------------------------

def _cli_provision(env, monkeypatch):
    """Provision env's data dir so every production check passes;
    sandbox probe and AO lookup are stubbed hermetically."""
    helpers.make_project(env, "p1")
    helpers.make_account(env, "w1", grants=[("p1", "worker", "local")])
    # cli.main uses a real Clock — pin the backup to real recent time
    _fresh_backup(env.data_dir)
    # WAL sidecars exist while env.conn is open; chmod whatever is there
    db = os.path.join(env.data_dir, DB_NAME)
    for suffix in ("", "-wal", "-shm"):
        p = db + suffix
        if os.path.exists(p):
            os.chmod(p, 0o600)
    os.chmod(env.data_dir, 0o700)
    monkeypatch.setattr(readiness, "_tcp_probe",
                        lambda prefix, port, timeout_s=15:
                        42 if "--unshare-net" in prefix else 0)
    monkeypatch.setattr(readiness.shutil, "which",
                        lambda b: {"bwrap": "/usr/bin/bwrap",
                           "slirp4netns": "/usr/bin/slirp4netns",
                           "unshare": "/usr/bin/unshare"}.get(b))

    _ao_seam(monkeypatch, listed=())


def _cli_run(env, capsys, *extra):
    # D-198: the gate fails closed while -wal/-shm sidecars exist.
    # Closing the last connection checkpoints the WAL and removes them
    # — the state a stopped coordinator leaves. close() is idempotent,
    # so tests that already quiesced env.conn are unaffected.
    env.conn.close()
    rc = cli.main(["--data-dir", env.data_dir, "readiness",
                   "--production", *extra])
    out = capsys.readouterr().out
    return rc, json.loads(out)


@pytest.mark.integration
def test_cli_production_all_pass(env, monkeypatch, capsys):
    _cli_provision(env, monkeypatch)
    rc, out = _cli_run(env, capsys, "--project", "p1")
    assert rc == 0, out
    assert [c["name"] for c in out] == [
        "verifier_sandbox", "worker_network", "data_dir_private",
        "backup_recent", "worker_slots", "accounts", "project_mode",
        "ao_adapter"]
    fails = [c for c in out if c["status"] == "fail"]
    assert fails == []
    assert _check(out, "project_mode")["status"] == "info"
    assert _check(out, "ao_adapter")["status"] == "skipped"


@pytest.mark.integration
def test_cli_production_no_project(env, monkeypatch, capsys):
    """Without --project the per-project checks skip, not fail."""
    _cli_provision(env, monkeypatch)
    rc, out = _cli_run(env, capsys)
    assert rc == 0, out
    assert _check(out, "project_mode")["status"] == "skipped"
    assert _check(out, "ao_adapter")["status"] == "skipped"
    # accounts still counts any-project worker grants
    assert _check(out, "accounts")["status"] == "pass"


@pytest.mark.integration
@pytest.mark.parametrize("break_it,want", [
    ("slots", "worker_slots"),
    ("account", "accounts"),
    ("backup", "backup_recent"),
    ("dbmode", "data_dir_private"),
    ("dirmode", "data_dir_private"),
    ("sandbox", "verifier_sandbox"),
    ("workernet", "worker_network"),
    ("ao", "ao_adapter"),
])
def test_cli_production_each_failure(env, monkeypatch, capsys,
                                     break_it, want):
    _cli_provision(env, monkeypatch)
    if break_it == "slots":
        env.conn.execute("DELETE FROM worker_slots")
    elif break_it == "account":
        accounts.set_enabled(env.conn, "w1", False,
                             now=env.clock.now())
    elif break_it == "backup":
        # age the only backup past 24h
        bdir = os.path.join(env.data_dir, "backups")
        for dirpath, _d, files in os.walk(bdir):
            if promotion.BACKUP_MANIFEST_NAME in files:
                os.utime(os.path.join(
                    dirpath, promotion.BACKUP_MANIFEST_NAME),
                    (1_000_000_000, 1_000_000_000))
    elif break_it == "dbmode":
        os.chmod(os.path.join(env.data_dir, DB_NAME), 0o644)
    elif break_it == "dirmode":
        os.chmod(env.data_dir, 0o755)
    elif break_it == "sandbox":
        monkeypatch.setattr(readiness, "_tcp_probe",
                            lambda prefix, port, timeout_s=15: 0)
    elif break_it == "workernet":
        env.conn.execute(
            "UPDATE projects SET policy=? WHERE project_id='p1'",
            (json.dumps({"worker_network_isolation": "shared"}),))
    elif break_it == "ao":
        _ao_seam(monkeypatch, listed=("p1",))  # get config {} -> disabled
    rc, out = _cli_run(env, capsys, "--project", "p1")
    assert rc == 1, out
    assert _check(out, want)["status"] == "fail"


@pytest.mark.integration
def test_cli_production_readonly_no_writes(env, monkeypatch, capsys):
    """The gate writes NOTHING: the data dir's file list, bytes, modes
    and mtimes are all unchanged (D-198 — no temp copies, no sqlite
    sidecars, no events) — and it never runs connect(), so a loose
    data dir is NOT silently repaired to 0700 before the check reads
    it."""
    _cli_provision(env, monkeypatch)
    before = env.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    tables_before = {r[0] for r in env.conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table'")}
    env.conn.close()          # checkpoint: sidecars gone before gate
    snap_before = _dir_snapshot(env.data_dir)
    rc, _out = _cli_run(env, capsys, "--project", "p1")
    assert rc == 0
    assert _dir_snapshot(env.data_dir) == snap_before
    # reopen only AFTER the snapshot assertion: connect() would create
    # fresh -wal/-shm sidecars
    env.conn = connect(env.data_dir)
    after = env.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    tables_after = {r[0] for r in env.conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table'")}
    assert before == after
    assert tables_before == tables_after


@pytest.mark.integration
def test_cli_production_does_not_repair_dir_mode(env, monkeypatch,
                                                 capsys):
    """connect() chmods the data dir to 0700; the gate must observe the
    real mode instead — a 0755 dir stays 0755 and fails the check."""
    _cli_provision(env, monkeypatch)
    os.chmod(env.data_dir, 0o755)
    rc, out = _cli_run(env, capsys, "--project", "p1")
    assert rc == 1
    assert _check(out, "data_dir_private")["status"] == "fail"
    assert stat.S_IMODE(os.stat(env.data_dir).st_mode) == 0o755


@pytest.mark.integration
def test_cli_production_missing_db_fails_closed(monkeypatch, capsys,
                                                tmp_path):
    """No db file -> db checks fail, fs checks still report; and the
    gate must not CREATE scopepilot.db (connect() would have)."""
    empty = tmp_path / "empty"
    empty.mkdir()
    os.chmod(empty, 0o700)
    monkeypatch.setattr(readiness, "_tcp_probe",
                        lambda prefix, port, timeout_s=15:
                        42 if "--unshare-net" in prefix else 0)
    monkeypatch.setattr(readiness.shutil, "which",
                        lambda b: {"bwrap": "/usr/bin/bwrap",
                           "slirp4netns": "/usr/bin/slirp4netns",
                           "unshare": "/usr/bin/unshare"}.get(b))
    _ao_seam(monkeypatch, listed=())
    rc = cli.main(["--data-dir", str(empty), "readiness",
                   "--production"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 1
    assert _check(out, "data_dir_private")["status"] == "fail"
    assert _check(out, "worker_slots")["reason"] == "db-missing"
    assert _check(out, "accounts")["reason"] == "db-missing"
    assert not os.path.exists(empty / DB_NAME)


# ------------------------------------------------------------------
# D-198 WAL regression: sidecars fail closed, checkpointed db reads
# ------------------------------------------------------------------

@pytest.mark.unit
def test_open_ro_checkpointed_db_readonly(tmp_path):
    """No sidecars -> mode=ro&immutable=1: committed rows read back
    and the data dir's file list, bytes, modes and mtimes are
    untouched — no -shm/-wal is ever created, no temp copy exists."""
    data = _checkpointed_data_dir(tmp_path)
    root = str(data)
    before = _dir_snapshot(root)
    conn, err = readiness._open_ro(root)
    assert err is None and conn is not None
    try:
        assert conn.execute(
            "SELECT COUNT(*) FROM worker_slots").fetchone()[0] == 2
    finally:
        conn.close()
    assert _dir_snapshot(root) == before
    assert not os.path.exists(os.path.join(root, DB_NAME + "-shm"))
    assert not os.path.exists(os.path.join(root, DB_NAME + "-wal"))


@pytest.mark.unit
@pytest.mark.parametrize("sidecar", ["-wal", "-shm", "-journal"])
def test_open_ro_any_sidecar_fails_closed(tmp_path, sidecar):
    """ANY sqlite sidecar means a no-write correct read cannot be
    guaranteed — immutable would read a stale main file — so the open
    fails closed with 'stop the coordinator first' and writes nothing,
    even for an empty sidecar file."""
    data = _checkpointed_data_dir(tmp_path)
    root = str(data)
    open(os.path.join(root, DB_NAME + sidecar), "wb").close()
    before = _dir_snapshot(root)
    conn, err = readiness._open_ro(root)
    assert conn is None
    assert "stop the coordinator" in err
    assert _dir_snapshot(root) == before


@pytest.mark.unit
def test_open_ro_live_wal_fails_closed_no_stale_read(tmp_path):
    """Regression (D-198): db + committed -wal, no -shm — the shape a
    live data dir (or a crash mid-checkpoint) has. immutable=1 would
    silently read the STALE main file — committed WAL frames invisible
    — so the gate must fail closed, never report health from stale
    state, and must not create the missing -shm."""
    data = _wal_only_data_dir(tmp_path)
    root = str(data)
    before = _dir_snapshot(root)
    conn, err = readiness._open_ro(root)
    assert conn is None
    assert "stop the coordinator" in err
    assert _dir_snapshot(root) == before
    assert not os.path.exists(os.path.join(root, DB_NAME + "-shm"))


@pytest.mark.unit
def test_open_ro_missing_db(tmp_path):
    data = tmp_path / "empty"
    data.mkdir()
    conn, err = readiness._open_ro(str(data))
    assert conn is None
    assert err == "db-missing"


@pytest.mark.unit
def test_production_gate_wal_created_between_check_and_read_fails(
        tmp_path, monkeypatch):
    """D-200/F3 deterministic race hook: the pre-open snapshot sees no
    sidecars, then the sqlite connect hook creates scopepilot.db-wal before
    the immutable read. The post-read snapshot must reject every DB-derived
    result with 'coordinator active, rerun' instead of trusting the read."""
    data = _checkpointed_data_dir(tmp_path)
    root = str(data)
    monkeypatch.setattr(readiness, "_tcp_probe",
                        lambda prefix, port, timeout_s=15:
                        42 if "--unshare-net" in prefix else 0)
    monkeypatch.setattr(readiness.shutil, "which",
                        lambda b: {"bwrap": "/usr/bin/bwrap",
                           "slirp4netns": "/usr/bin/slirp4netns",
                           "unshare": "/usr/bin/unshare"}.get(b))
    _ao_seam(monkeypatch, listed=())
    real_connect = readiness.sqlite3.connect
    created = []

    def connect_creating_wal(*args, **kwargs):
        if not created:
            created.append(True)
            with open(os.path.join(root, DB_NAME + "-wal"), "wb") as f:
                f.write(b"raced wal")
        return real_connect(*args, **kwargs)

    monkeypatch.setattr(readiness.sqlite3, "connect", connect_creating_wal)
    results = readiness.run_production_gate(
        root, project_id="p1", now=1_800_000_000.0)

    assert created
    assert os.path.exists(os.path.join(root, DB_NAME + "-wal"))
    for name in ("backup_recent", "worker_slots", "accounts", "project_mode"):
        r = _check(results, name)
        assert r["status"] == "fail"
        assert r["reason"] == ("db-changed-during-read: coordinator active, "
                               "rerun")


@pytest.mark.integration
def test_cli_production_wal_sidecar_fails_closed(tmp_path, monkeypatch,
                                                 capsys):
    """End-to-end (D-198): a data dir with db + committed -wal and no
    -shm fails the db-backed checks closed — 'stop the coordinator
    first' — never a falsely-healthy read of the stale main file;
    every non-db check still reports; and the run writes nothing."""
    data = str(_wal_only_data_dir(tmp_path))
    monkeypatch.setattr(readiness, "_tcp_probe",
                        lambda prefix, port, timeout_s=15:
                        42 if "--unshare-net" in prefix else 0)
    monkeypatch.setattr(readiness.shutil, "which",
                        lambda b: {"bwrap": "/usr/bin/bwrap",
                           "slirp4netns": "/usr/bin/slirp4netns",
                           "unshare": "/usr/bin/unshare"}.get(b))

    _ao_seam(monkeypatch, listed=())

    before = _dir_snapshot(data)
    rc = cli.main(["--data-dir", data, "readiness", "--production",
                   "--project", "p1"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 1, out
    for name in ("worker_slots", "accounts", "project_mode"):
        r = _check(out, name)
        assert r["status"] == "fail", r
        assert "stop the coordinator" in r["reason"]
    # Independent non-db checks are unaffected. backup_recent is now
    # source-identity-bound, so it too fails closed rather than reading the
    # current database through a stale immutable image.
    assert _check(out, "data_dir_private")["status"] == "pass"
    backup = _check(out, "backup_recent")
    assert backup["status"] == "fail"
    assert "source-db-sidecar-present" in backup["reason"]
    assert _check(out, "verifier_sandbox")["status"] == "pass"
    assert _check(out, "ao_adapter")["status"] == "skipped"
    assert _dir_snapshot(data) == before
    assert not os.path.exists(os.path.join(data, DB_NAME + "-shm"))
