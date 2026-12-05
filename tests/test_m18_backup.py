"""M18/D-200 F1/F4: backup completion manifests, validation and source binding.

A backup is evidence only when promotion.backup's completion manifest —
written after every payload file — exactly matches the DB + repos bytes,
read-only PRAGMA quick_check accepts the backed-up database, and the
persistent source identity carried by the database matches the current
source when one is supplied.
"""

import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import threading
import time

import pytest

from scopepilot import promotion, readiness
from scopepilot.clock import FakeClock
from scopepilot.db import DB_NAME, connect, migrate
from scopepilot.errors import ScopePilotError


def _source_data_dir(path, *, with_repos=False, marker="payload"):
    conn = connect(str(path))
    try:
        migrate(conn, FakeClock())
    finally:
        conn.close()
    if with_repos:
        repo = path / "repos" / "canon.git"
        (repo / "objects" / "ab").mkdir(parents=True)
        (repo / "config").write_text("[core]\n\tbare = true\n")
        (repo / "objects" / "ab" / "object").write_bytes(
            marker.encode() + b"\n")
    return path


def _sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _manifest(dest):
    with open(os.path.join(str(dest), promotion.BACKUP_MANIFEST_NAME)) as f:
        return json.load(f)


@pytest.mark.integration
def test_backup_writes_valid_manifest_matching_every_payload_file(tmp_path):
    """An actual backup passes validation, and its manifest exactly lists
    the DB and every repos payload file with size + sha256."""
    src = _source_data_dir(tmp_path / "src", with_repos=True)
    dest = tmp_path / "backup"
    promotion.backup(str(src), str(dest))

    ok, reason, completed = promotion.validate_backup(str(dest))
    assert (ok, reason) == (True, "ok")
    assert completed == pytest.approx(os.stat(
        dest / promotion.BACKUP_MANIFEST_NAME).st_mtime)

    manifest = _manifest(dest)
    assert manifest["format"] == "scopepilot-backup"
    assert manifest["version"] == 1
    conn = connect(str(src))
    try:
        source_identity, err = promotion._read_backup_identity_conn(conn)
    finally:
        conn.close()
    assert err is None
    assert manifest["source_identity"] == source_identity
    expected = {
        DB_NAME,
        "repos/canon.git/config",
        "repos/canon.git/objects/ab/object",
    }
    assert set(manifest["files"]) == expected
    for rel in sorted(expected):
        payload = dest / rel
        entry = manifest["files"][rel]
        assert entry == {"sha256": _sha256(payload),
                         "size": payload.stat().st_size}
    assert not os.path.exists(dest / (DB_NAME + "-wal"))
    assert not os.path.exists(dest / (DB_NAME + "-shm"))
    assert not os.path.exists(dest / (DB_NAME + "-journal"))


@pytest.mark.unit
def test_validate_backup_missing_manifest_fails(tmp_path):
    src = _source_data_dir(tmp_path / "src")
    dest = tmp_path / "backup"
    promotion.backup(str(src), str(dest))
    os.unlink(dest / promotion.BACKUP_MANIFEST_NAME)
    ok, reason, completed = promotion.validate_backup(str(dest))
    assert not ok
    assert reason == "manifest-missing"
    assert completed is None


@pytest.mark.unit
def test_validate_backup_invalid_db_with_matching_manifest_fails(tmp_path):
    """A fresh manifest is not enough: even when its digest exactly matches
    the invalid scopepilot.db, quick_check rejects the backup."""
    src = _source_data_dir(tmp_path / "src")
    dest = tmp_path / "backup"
    promotion.backup(str(src), str(dest))
    source_identity = _manifest(dest)["source_identity"]
    (dest / DB_NAME).write_bytes(b"not a sqlite database")
    promotion._write_backup_manifest(str(dest), source_identity)

    ok, reason, _completed = promotion.validate_backup(str(dest))
    assert not ok
    assert reason.startswith("quick_check")
    assert not os.path.exists(dest / (DB_NAME + "-wal"))
    assert not os.path.exists(dest / (DB_NAME + "-shm"))


@pytest.mark.unit
def test_validate_backup_manifest_identity_must_match_backup_db(tmp_path):
    """The manifest cannot borrow another source's identity: it must be the
    persistent identity carried inside the digest-verified backed-up DB."""
    src = _source_data_dir(tmp_path / "src")
    dest = tmp_path / "backup"
    promotion.backup(str(src), str(dest))
    manifest = _manifest(dest)
    manifest["source_identity"] = "123e4567-e89b-42d3-a456-426614174000"
    with open(dest / promotion.BACKUP_MANIFEST_NAME, "w") as f:
        json.dump(manifest, f)

    ok, reason, _completed = promotion.validate_backup(str(dest))

    assert not ok
    assert reason == "backup-identity-mismatch"


@pytest.mark.unit
def test_validate_backup_payload_digest_mismatch_fails(tmp_path):
    src = _source_data_dir(tmp_path / "src", with_repos=True)
    dest = tmp_path / "backup"
    promotion.backup(str(src), str(dest))
    with open(dest / "repos" / "canon.git" / "config", "a") as f:
        f.write("tampered = true\n")
    ok, reason, _completed = promotion.validate_backup(str(dest))
    assert not ok
    assert "manifest-" in reason and "mismatch" in reason


@pytest.mark.unit
def test_validate_backup_missing_payload_file_fails(tmp_path):
    """Interrupted/incomplete copy shape: the manifest names a file that is
    absent from the destination, so the backup cannot count."""
    src = _source_data_dir(tmp_path / "src", with_repos=True)
    dest = tmp_path / "backup"
    promotion.backup(str(src), str(dest))
    os.unlink(dest / "repos" / "canon.git" / "objects" / "ab" / "object")
    ok, reason, _completed = promotion.validate_backup(str(dest))
    assert not ok
    assert "manifest-payload-mismatch" in reason
    assert "missing=" in reason


@pytest.mark.unit
def test_validate_backup_unexpected_payload_file_fails(tmp_path):
    """Reused-destination debris inside repos is not silently ignored: the
    manifest must account for every payload file exactly."""
    src = _source_data_dir(tmp_path / "src", with_repos=True)
    dest = tmp_path / "backup"
    promotion.backup(str(src), str(dest))
    (dest / "repos" / "canon.git" / "stale-object").write_text("stale")
    ok, reason, _completed = promotion.validate_backup(str(dest))
    assert not ok
    assert "manifest-payload-mismatch" in reason
    assert "unexpected=" in reason


@pytest.mark.unit
def test_failed_completion_on_reused_destination_invalidates_backup(
        tmp_path, monkeypatch):
    """Once payload mutation starts on a reused destination, a crash/failure
    before the completion manifest cannot leave the previous manifest behind
    to certify the mutated payload."""
    src1 = _source_data_dir(tmp_path / "src1", with_repos=True,
                            marker="old")
    src2 = _source_data_dir(tmp_path / "src2", with_repos=True,
                            marker="new")
    dest = tmp_path / "backup"
    promotion.backup(str(src1), str(dest))
    assert promotion.validate_backup(str(dest))[0]

    def fail_manifest(_dest, _source_identity):
        raise RuntimeError("simulated completion crash")

    monkeypatch.setattr(promotion, "_write_backup_manifest", fail_manifest)
    with pytest.raises(RuntimeError, match="completion crash"):
        promotion.backup(str(src2), str(dest))
    assert not os.path.exists(dest / promotion.BACKUP_MANIFEST_NAME)
    ok, reason, _completed = promotion.validate_backup(str(dest))
    assert not ok
    assert reason == "manifest-missing"


@pytest.mark.unit
def test_copy_failure_before_mutation_preserves_prior_valid_backup(
        tmp_path, monkeypatch):
    """Staging failures happen before the old manifest is invalidated, so a
    reused destination still proves the last completed backup rather than
    turning partial new output into evidence."""
    src1 = _source_data_dir(tmp_path / "src1", with_repos=True,
                            marker="old")
    src2 = _source_data_dir(tmp_path / "src2", with_repos=True,
                            marker="new")
    dest = tmp_path / "backup"
    promotion.backup(str(src1), str(dest))

    def fail_copytree(*_args, **_kwargs):
        raise RuntimeError("simulated copy failure")

    monkeypatch.setattr(promotion.shutil, "copytree", fail_copytree)
    with pytest.raises(RuntimeError, match="copy failure"):
        promotion.backup(str(src2), str(dest))
    ok, reason, _completed = promotion.validate_backup(str(dest))
    assert (ok, reason) == (True, "ok")


@pytest.mark.unit
def test_reused_destination_does_not_retain_removed_repos(tmp_path):
    """A second backup of a source without repos replaces the old payload:
    stale repos files from the previous backup cannot survive silently."""
    src1 = _source_data_dir(tmp_path / "src1", with_repos=True)
    src2 = _source_data_dir(tmp_path / "src2", with_repos=False)
    dest = tmp_path / "backup"
    promotion.backup(str(src1), str(dest))
    assert (dest / "repos" / "canon.git" / "config").exists()

    promotion.backup(str(src2), str(dest))
    ok, reason, _completed = promotion.validate_backup(str(dest))
    assert (ok, reason) == (True, "ok")
    assert not os.path.exists(dest / "repos")
    assert set(_manifest(dest)["files"]) == {DB_NAME}


@pytest.mark.unit
@pytest.mark.parametrize("transform,reason", [
    (lambda m: m.update(format="other"), "manifest-invalid-shape"),
    (lambda m: m.update(version=2), "manifest-invalid-shape"),
    (lambda m: m.update(source_identity="not-a-uuid"),
     "manifest-invalid-shape"),
    (lambda m: m["files"].pop(DB_NAME), "manifest-missing-db-entry"),
    (lambda m: m["files"][DB_NAME].update(size=-1),
     "manifest-invalid-file-entry"),
    (lambda m: m["files"].update({"../escape":
                                  m["files"][DB_NAME]}),
     "manifest-invalid-path"),
])
def test_validate_backup_malformed_manifest_fails_closed(
        tmp_path, transform, reason):
    src = _source_data_dir(tmp_path / "src")
    dest = tmp_path / "backup"
    promotion.backup(str(src), str(dest))
    manifest = _manifest(dest)
    transform(manifest)
    with open(dest / promotion.BACKUP_MANIFEST_NAME, "w") as f:
        json.dump(manifest, f)
    ok, got, _completed = promotion.validate_backup(str(dest))
    assert not ok
    assert got == reason


@pytest.mark.integration
def test_backup_recent_rejects_unrelated_backup_source(tmp_path):
    """D-200/F4: a complete, valid backup of another data dir is not evidence
    for this one — both databases have persistent identities and they differ."""
    current = _source_data_dir(tmp_path / "current")
    unrelated = _source_data_dir(tmp_path / "unrelated")
    # Allocate the current source identity with its own legitimate backup,
    # kept outside its backups root so only the unrelated backup is a candidate.
    promotion.backup(str(current), str(tmp_path / "current-outside"))
    promotion.backup(str(unrelated),
                     str(current / "backups" / "unrelated-snapshot"))

    result = readiness._prod_backup_recent(str(current), time.time())

    assert result["status"] == "fail"
    assert "source-identity-mismatch" in result["reason"]


@pytest.mark.integration
def test_backup_recent_fails_closed_when_source_identity_absent(tmp_path):
    """D-200/F4: an identity-less current source cannot be bound to any
    backup, even a structurally valid one, so readiness fails closed."""
    current = _source_data_dir(tmp_path / "current")
    unrelated = _source_data_dir(tmp_path / "unrelated")
    promotion.backup(str(unrelated),
                     str(current / "backups" / "unbound-snapshot"))

    result = readiness._prod_backup_recent(str(current), time.time())

    assert result["status"] == "fail"
    assert "source-identity-absent" in result["reason"]


@pytest.mark.integration
def test_backup_recent_accepts_matching_source_after_database_change(tmp_path):
    """D-200/F4: the identity is persistent data, not a mutable-content hash:
    ordinary database writes after a legitimate backup do not invalidate it."""
    current = _source_data_dir(tmp_path / "current")
    promotion.backup(str(current), str(current / "backups" / "snapshot"))
    conn = connect(str(current))
    try:
        conn.execute(
            "INSERT INTO events (project_id, attempt_id, kind, actor,"
            " payload, created_at) VALUES (NULL, NULL, 'test.ordinary-change',"
            " 'test', '{}', '1')")
    finally:
        conn.close()

    result = readiness._prod_backup_recent(str(current), time.time())

    assert result["status"] == "pass", result


@pytest.mark.integration
def test_concurrent_first_backups_allocate_single_source_identity(tmp_path):
    """Concurrent first backups cannot fork the persistent identity: SQLite's
    writer serialization makes the losing allocation re-read the winner."""
    src = _source_data_dir(tmp_path / "src")
    errors = []

    def one_backup(index):
        try:
            promotion.backup(str(src), str(tmp_path / f"backup-{index}"))
        except Exception as e:  # collected so the assertion reports all failures
            errors.append(e)

    threads = [threading.Thread(target=one_backup, args=(i,))
               for i in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert errors == []
    identities = {_manifest(tmp_path / f"backup-{i}")["source_identity"]
                  for i in range(4)}
    assert len(identities) == 1
    conn = connect(str(src))
    try:
        rows = conn.execute(
            "SELECT COUNT(*) FROM events WHERE kind=?",
            (promotion.BACKUP_IDENTITY_KIND,)).fetchone()[0]
    finally:
        conn.close()
    assert rows == 1


@pytest.mark.integration
def test_backup_identity_survives_restore_lineage(tmp_path):
    """Restoring the DB preserves the same logical coordinator-state lineage,
    so the restored source validates against its backup without any writes."""
    current = _source_data_dir(tmp_path / "current")
    dest = tmp_path / "backup"
    restored = tmp_path / "restored"
    promotion.backup(str(current), str(dest))
    promotion.restore(str(dest), str(restored))
    restored_db = restored / DB_NAME
    before = (sorted(os.listdir(restored)), os.lstat(restored_db).st_ino,
              os.lstat(restored_db).st_size,
              os.lstat(restored_db).st_mtime_ns, _sha256(restored_db))

    ok, reason, _completed = promotion.validate_backup(
        str(dest), source_data_dir=str(restored))

    after = (sorted(os.listdir(restored)), os.lstat(restored_db).st_ino,
             os.lstat(restored_db).st_size,
             os.lstat(restored_db).st_mtime_ns, _sha256(restored_db))
    assert (ok, reason) == (True, "ok")
    assert after == before


@pytest.mark.integration
def test_cli_restore_into_empty_dir_preserves_source_rows(tmp_path):
    """Regression for the live-release restore probe: the CLI must not
    pre-connect/migrate the target and leave an empty WAL that masks the
    copied backup database."""
    src = _source_data_dir(tmp_path / "src")
    conn = connect(str(src))
    try:
        conn.execute(
            "INSERT INTO projects (project_id, owner, goal_revision,"
            " created_at) VALUES ('p1','owner','G1','1')")
        conn.commit()
    finally:
        conn.close()
    dest = tmp_path / "backup"
    promotion.backup(str(src), str(dest))
    restored = tmp_path / "restored"

    proc = subprocess.run(
        [sys.executable, "-m", "scopepilot", "--data-dir", str(restored),
         "restore", "--from", str(dest)],
        text=True, capture_output=True, timeout=60)
    assert proc.returncode == 0, proc.stderr

    check = sqlite3.connect(restored / DB_NAME)
    try:
        row = check.execute(
            "SELECT project_id, owner, goal_revision FROM projects").fetchall()
    finally:
        check.close()
    assert row == [("p1", "owner", "G1")]


@pytest.mark.unit
def test_restore_refuses_invalid_backup_before_touching_target(tmp_path):
    bad = tmp_path / "bad-backup"
    bad.mkdir()
    target = tmp_path / "target"
    with pytest.raises(ScopePilotError, match="refusing to restore"):
        promotion.restore(str(bad), str(target))
    assert not target.exists()


@pytest.mark.integration
def test_cli_restore_new_data_dir_is_private(tmp_path):
    src = _source_data_dir(tmp_path / "src-private")
    dest = tmp_path / "backup-private"
    promotion.backup(str(src), str(dest))
    restored = tmp_path / "restored-private"
    proc = subprocess.run(
        [sys.executable, "-m", "scopepilot", "--data-dir", str(restored),
         "restore", "--from", str(dest)],
        text=True, capture_output=True, timeout=60)
    assert proc.returncode == 0, proc.stderr
    assert (restored.stat().st_mode & 0o777) == 0o700
    assert ((restored / DB_NAME).stat().st_mode & 0o777) == 0o600
