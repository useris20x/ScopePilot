"""M18/D-200 F1: backup completion manifests and validation.

A backup is evidence only when promotion.backup's completion manifest —
written after every payload file — exactly matches the DB + repos bytes and
read-only PRAGMA quick_check accepts the backed-up database.
"""

import hashlib
import json
import os

import pytest

from scopepilot import promotion
from scopepilot.clock import FakeClock
from scopepilot.db import DB_NAME, connect, migrate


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
    (dest / DB_NAME).write_bytes(b"not a sqlite database")
    promotion._write_backup_manifest(str(dest))

    ok, reason, _completed = promotion.validate_backup(str(dest))
    assert not ok
    assert reason.startswith("quick_check")
    assert not os.path.exists(dest / (DB_NAME + "-wal"))
    assert not os.path.exists(dest / (DB_NAME + "-shm"))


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

    def fail_manifest(_dest):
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
