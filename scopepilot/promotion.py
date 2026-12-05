import hashlib
import json
import os
import shutil
import sqlite3
import stat
import subprocess
import tempfile
import time
import urllib.parse
import uuid

from . import gitops
from .db import DB_NAME, record_event, tx
from .errors import Conflict, NotFound, ScopePilotError

ZERO = "0" * 40


def integrate(conn, *, canon, workdirs_dir, project_id, task_id,
              task_revision, staging_ref="refs/heads/staging", now=None):
    """Serially merge an approved candidate into the milestone staging ref.
    A merge conflict or failed check holds this integration only — other
    work stays eligible (§7.2)."""
    task = conn.execute(
        "SELECT * FROM tasks WHERE task_id=? AND task_revision=?"
        " AND project_id=?", (task_id, task_revision, project_id)).fetchone()
    if task is None or task["status"] != "approved":
        raise Conflict(f"task {task_id}-r{task_revision} not approved")
    sub = conn.execute(
        "SELECT s.candidate_sha FROM submissions s JOIN attempts a"
        " ON s.attempt_id=a.attempt_id WHERE a.task_id=?"
        " AND a.task_revision=? ORDER BY s.created_at DESC LIMIT 1",
        (task_id, task_revision)).fetchone()
    if sub is None:
        raise Conflict("no submission to integrate")
    candidate = sub["candidate_sha"]
    expected = _head(canon, staging_ref)
    os.makedirs(workdirs_dir, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=workdirs_dir) as td:
        wt = os.path.join(td, "wt")
        if expected != ZERO:
            gitops.git("worktree", "add", "--detach", wt, expected, cwd=canon)
        else:
            gitops.git("worktree", "add", "--detach", wt, candidate, cwd=canon)
        try:
            if expected != ZERO:
                if gitops.is_ancestor(canon, expected, candidate):
                    merged = candidate               # fast-forward
                else:
                    proc = subprocess.run(
                        ["git", "merge", "--no-edit", candidate], cwd=wt,
                        capture_output=True, text=True)
                    if proc.returncode != 0:
                        record_event(conn, "integration.conflict",
                                     "coordinator", project_id=project_id,
                                     payload=json.dumps(
                                         {"task_id": task_id,
                                          "candidate": candidate}), now=now)
                        raise Conflict(
                            f"merge conflict integrating {task_id}")
                    merged = gitops.git("rev-parse", "HEAD", cwd=wt)
            else:
                merged = candidate
        finally:
            gitops.git("worktree", "remove", "--force", wt, cwd=canon)
    _update_ref(canon, [(staging_ref, merged, expected)])
    with tx(conn):
        conn.execute(
            "UPDATE tasks SET status='staged' WHERE task_id=?"
            " AND task_revision=?", (task_id, task_revision))
        record_event(conn, "integration.staged", "coordinator",
                     project_id=project_id,
                     payload=json.dumps({"task_id": task_id,
                                         "staging_sha": merged}), now=now)
    return merged


def publish(conn, *, canon, project_id, milestone_revision,
            accepted_ref="refs/heads/accepted", now=None):
    """CAS promotion of staging head → accepted, plus a unique marker ref in
    the same git transaction. The intent is persisted first so a crash can
    be reconciled (§7.2 step 5)."""
    staging_sha = _head(canon, "refs/heads/staging")
    if staging_sha == ZERO:
        raise Conflict("staging is empty")
    expected = _head(canon, accepted_ref)
    intent_id = f"pub-{uuid.uuid4().hex[:8]}"
    marker_ref = f"refs/scopepilot/promotions/{intent_id}"
    with tx(conn):
        conn.execute(
            "INSERT INTO promotions (intent_id, project_id,"
            " milestone_revision, target_ref, expected_old, new_sha,"
            " marker_ref, status, created_at) VALUES (?,?,?,?,?,?,?,"
            " 'pending', ?)",
            (intent_id, project_id, milestone_revision, accepted_ref,
             expected, staging_sha, marker_ref, str(now)))
    try:
        _update_ref(canon, [(accepted_ref, staging_sha, expected),
                            (marker_ref, staging_sha, ZERO)])
    except subprocess.CalledProcessError:
        with tx(conn):
            conn.execute(
                "UPDATE promotions SET status='failed', resolved_at=?"
                " WHERE intent_id=?", (str(now), intent_id))
        raise Conflict("stale compare-and-swap: accepted ref moved")
    with tx(conn):
        conn.execute(
            "UPDATE promotions SET status='applied', resolved_at=?"
            " WHERE intent_id=?", (str(now), intent_id))
        conn.execute(
            "UPDATE tasks SET status='delivered' WHERE project_id=?"
            " AND status='staged'", (project_id,))
        record_event(conn, "promotion.applied", "coordinator",
                     project_id=project_id,
                     payload=json.dumps({"intent_id": intent_id,
                                         "new_sha": staging_sha}), now=now)
    return intent_id


def reconcile_promotions(conn, *, canon, now=None):
    """Post-crash: pending intents are resolved by observing the canonical
    repo — marker + head prove application (§7.2)."""
    report = {"applied": [], "unapplied": [], "held": []}
    for p in conn.execute(
            "SELECT * FROM promotions WHERE status='pending'").fetchall():
        marker = gitops.rev_parse_or_none(canon, p["marker_ref"])
        head = _head(canon, p["target_ref"])
        if marker and head == p["new_sha"]:
            status = "applied"
        elif head == p["expected_old"] and not marker:
            status = "unapplied"
        else:
            status = "held"
        with tx(conn):
            conn.execute(
                "UPDATE promotions SET status=?, resolved_at=?"
                " WHERE intent_id=?", (status, str(now), p["intent_id"]))
            if status == "applied":
                conn.execute(
                    "UPDATE tasks SET status='delivered' WHERE project_id=?"
                    " AND status='staged'", (p["project_id"],))
            record_event(conn, "promotion.reconciled", "coordinator",
                         project_id=p["project_id"],
                         payload=json.dumps({"intent_id": p["intent_id"],
                                             "result": status}), now=now)
        report[status].append(p["intent_id"])
    return report


BACKUP_MANIFEST_NAME = "backup-manifest.json"
BACKUP_IDENTITY_KIND = "backup.source_identity"
_BACKUP_FORMAT = "scopepilot-backup"
_BACKUP_VERSION = 1
_BACKUP_MANIFEST_MAX_BYTES = 64 * 1024 * 1024


def _object_without_duplicates(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate key")
        obj[key] = value
    return obj


def _valid_source_identity(value):
    if not isinstance(value, str):
        return False
    try:
        return str(uuid.UUID(value)) == value
    except (AttributeError, TypeError, ValueError):
        return False


def _identity_from_payload(payload):
    if not isinstance(payload, str):
        return None
    try:
        data = json.loads(
            payload, object_pairs_hook=_object_without_duplicates)
    except (json.JSONDecodeError, UnicodeDecodeError, ValueError):
        return None
    if not isinstance(data, dict) or set(data) != {"identity"}:
        return None
    identity = data["identity"]
    return identity if _valid_source_identity(identity) else None


def _read_backup_identity_conn(conn):
    """Read the one persistent source-identity event without writing.

    The identity is data, not a digest of mutable state: once backup code has
    allocated it, ordinary database changes leave it untouched, while the
    SQLite backup/restore payload carries it with the rest of coordinator
    state. Zero, malformed or duplicate identity rows are ambiguous and fail
    closed."""
    try:
        if conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table'"
                " AND name='events'").fetchone() is None:
            return None, "identity-schema-missing"
        rows = conn.execute(
            "SELECT payload FROM events WHERE kind=? ORDER BY event_id",
            (BACKUP_IDENTITY_KIND,)).fetchall()
    except sqlite3.Error:
        return None, "identity-unreadable"
    if not rows:
        return None, "identity-absent"
    if len(rows) != 1:
        return None, "identity-ambiguous"
    identity = _identity_from_payload(rows[0][0])
    if identity is None:
        return None, "identity-invalid"
    return identity, None


def _ensure_backup_source_identity(conn):
    """Return the source's persistent identity, allocating it on first backup.

    Backup creation is allowed to write this one audit record; validation
    never is. The transaction re-reads under SQLite's writer serialization so
    concurrent first backups cannot allocate two identities."""
    identity, err = _read_backup_identity_conn(conn)
    if err is None:
        return identity
    if err != "identity-absent":
        raise ScopePilotError("backup-source-" + err)
    with tx(conn):
        identity, err = _read_backup_identity_conn(conn)
        if err is None:
            return identity
        if err != "identity-absent":
            raise ScopePilotError("backup-source-" + err)
        identity = str(uuid.uuid4())
        payload = json.dumps({"identity": identity}, sort_keys=True,
                             separators=(",", ":"))
        record_event(conn, BACKUP_IDENTITY_KIND, "backup",
                     payload=payload, now=time.time())
    return identity


def _connect_read_only(db_path):
    uri = ("file:" + urllib.parse.quote(os.path.abspath(db_path))
           + "?mode=ro&immutable=1")
    return sqlite3.connect(uri, uri=True)


def _db_sidecar_present(db_path):
    return any(os.path.lexists(db_path + suffix)
               for suffix in ("-wal", "-shm", "-journal"))


def _read_backup_identity_path(db_path):
    """Read identity from a quiescent DB file with no writes, or fail closed."""
    if not os.path.isfile(db_path):
        return None, "db-missing"
    if _db_sidecar_present(db_path):
        return None, "db-sidecar-present"
    try:
        before = os.lstat(db_path)
    except OSError:
        return None, "db-unreadable"
    conn = None
    try:
        conn = _connect_read_only(db_path)
        identity, err = _read_backup_identity_conn(conn)
    except (OSError, sqlite3.Error):
        identity, err = None, "db-unreadable"
    finally:
        if conn is not None:
            conn.close()
    try:
        after = os.lstat(db_path)
    except OSError:
        return None, "db-unreadable"
    if _db_sidecar_present(db_path):
        return None, "db-sidecar-present"
    if (before.st_ino, before.st_size, before.st_mtime_ns) != (
            after.st_ino, after.st_size, after.st_mtime_ns):
        return None, "db-changed-during-read"
    return identity, err


def _conn_main_path(conn):
    try:
        row = conn.execute("PRAGMA database_list").fetchone()
    except sqlite3.Error:
        return None
    if row is None:
        return None
    try:
        path = row["file"]
    except (TypeError, KeyError, IndexError):
        try:
            path = row[2]
        except (TypeError, IndexError):
            return None
    return os.path.abspath(path) if path else ""


def _read_source_identity(data_dir, conn=None):
    db_path = os.path.abspath(os.path.join(data_dir, DB_NAME))
    if conn is None:
        return _read_backup_identity_path(db_path)
    if _conn_main_path(conn) != db_path:
        return None, "db-connection-mismatch"
    return _read_backup_identity_conn(conn)


def _remove_path(path):
    if os.path.isdir(path) and not os.path.islink(path):
        shutil.rmtree(path)
    else:
        os.unlink(path)


def _remove_if_exists(path):
    if os.path.lexists(path):
        _remove_path(path)


def _fsync_dir(path):
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _walk_error(error):
    raise error


def _regular_file(path):
    try:
        st = os.lstat(path)
    except OSError as e:
        raise ScopePilotError("backup-payload-unreadable") from e
    if not stat.S_ISREG(st.st_mode):
        raise ScopePilotError("backup-payload-not-regular")
    return st


def _backup_payload_files(dest_dir):
    """Regular files making up the restore payload, keyed by slash-separated
    path relative to the backup root. Only the DB and the repos tree are
    payload; the completion manifest and backup staging files are not."""
    files = {}
    db_path = os.path.join(dest_dir, DB_NAME)
    if not os.path.lexists(db_path):
        raise ScopePilotError("backup-db-missing")
    _regular_file(db_path)
    files[DB_NAME] = db_path
    repos = os.path.join(dest_dir, "repos")
    if os.path.lexists(repos):
        try:
            rst = os.lstat(repos)
        except OSError as e:
            raise ScopePilotError("backup-repos-unreadable") from e
        if not stat.S_ISDIR(rst.st_mode):
            raise ScopePilotError("backup-repos-not-directory")
        for dirpath, dirnames, filenames in os.walk(
                repos, onerror=_walk_error):
            kept = []
            for name in sorted(dirnames):
                path = os.path.join(dirpath, name)
                try:
                    st = os.lstat(path)
                except OSError as e:
                    raise ScopePilotError("backup-payload-unreadable") from e
                if not stat.S_ISDIR(st.st_mode):
                    raise ScopePilotError("backup-payload-not-regular")
                kept.append(name)
            dirnames[:] = kept
            for name in sorted(filenames):
                path = os.path.join(dirpath, name)
                _regular_file(path)
                rel = os.path.relpath(path, dest_dir).replace(os.sep, "/")
                files[rel] = path
    return files


def _sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _write_backup_manifest(dest_dir, source_identity):
    if not _valid_source_identity(source_identity):
        raise ScopePilotError("backup-source-identity-invalid")
    entries = {}
    for rel, path in sorted(_backup_payload_files(dest_dir).items()):
        st = _regular_file(path)
        entries[rel] = {"sha256": _sha256_file(path), "size": st.st_size}
    manifest = {"format": _BACKUP_FORMAT, "version": _BACKUP_VERSION,
                "source_identity": source_identity, "files": entries}
    raw = (json.dumps(manifest, sort_keys=True, separators=(",", ":"))
           + "\n")
    tmp = os.path.join(dest_dir, "." + BACKUP_MANIFEST_NAME + ".tmp")
    final = os.path.join(dest_dir, BACKUP_MANIFEST_NAME)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, final)
    _fsync_dir(dest_dir)


def backup(data_dir, dest_dir):
    """Copy DB + repos and write a digest manifest only after every payload
    file is in place. Staging happens before the old completion manifest is
    invalidated, so a failed copy leaves an existing valid backup intact;
    once payload mutation starts, a crash or failure leaves no manifest and
    the reused destination cannot pass as a completed backup."""
    from .db import connect
    os.makedirs(dest_dir, exist_ok=True)
    db_tmp = os.path.join(dest_dir, "." + DB_NAME + ".tmp")
    repos_tmp = os.path.join(dest_dir, ".repos.tmp")
    manifest_tmp = os.path.join(
        dest_dir, "." + BACKUP_MANIFEST_NAME + ".tmp")
    for path in (db_tmp, repos_tmp, manifest_tmp):
        _remove_if_exists(path)

    try:
        conn = connect(data_dir)
        try:
            source_identity = _ensure_backup_source_identity(conn)
            out = sqlite3.connect(db_tmp)
            try:
                conn.backup(out)
            finally:
                out.close()
        finally:
            conn.close()
        src = os.path.join(data_dir, "repos")
        have_repos = os.path.isdir(src)
        if have_repos:
            shutil.copytree(src, repos_tmp)
    except Exception:
        for path in (db_tmp, repos_tmp, manifest_tmp):
            _remove_if_exists(path)
        raise

    manifest = os.path.join(dest_dir, BACKUP_MANIFEST_NAME)
    _remove_if_exists(manifest)      # invalidate before payload mutation
    try:
        os.replace(db_tmp, os.path.join(dest_dir, DB_NAME))
        dst = os.path.join(dest_dir, "repos")
        _remove_if_exists(dst)
        if have_repos:
            os.replace(repos_tmp, dst)
        _write_backup_manifest(dest_dir, source_identity)
    finally:
        for path in (db_tmp, repos_tmp, manifest_tmp):
            _remove_if_exists(path)


def _valid_manifest_rel(path):
    if not isinstance(path, str) or not path or path.startswith("/"):
        return False
    parts = path.split("/")
    return all(part not in ("", ".", "..") for part in parts)


def _valid_sha256(value):
    if not isinstance(value, str) or len(value) != 64 \
            or value != value.lower():
        return False
    try:
        int(value, 16)
    except ValueError:
        return False
    return True


def _quick_check_and_identity_read_only(db_path):
    conn = _connect_read_only(db_path)
    try:
        rows = conn.execute("PRAGMA quick_check").fetchall()
        quick_ok = len(rows) == 1 and rows[0][0] == "ok"
        identity, identity_error = _read_backup_identity_conn(conn)
    finally:
        conn.close()
    return quick_ok, identity, identity_error


def _quick_check_read_only(db_path):
    quick_ok, _identity, _error = _quick_check_and_identity_read_only(db_path)
    return quick_ok


def validate_backup(dest_dir, source_data_dir=None, *, source_conn=None):
    """-> (ok, reason, completed_mtime). A backup is evidence only when its
    completion manifest is present, strictly shaped, exactly matches every
    payload file's bytes, and the payload DB passes read-only quick_check.
    The manifest's persistent source identity must also be the identity stored
    in the backed-up DB. When ``source_data_dir`` is given, that current source
    is read without writes (through ``source_conn`` when supplied, otherwise a
    sidecar-free immutable file open) and absence or mismatch fails closed.
    Every ambiguity is invalid — never treated as a partial success."""
    manifest_path = os.path.join(dest_dir, BACKUP_MANIFEST_NAME)
    try:
        mst = os.lstat(manifest_path)
    except FileNotFoundError:
        return False, "manifest-missing", None
    except OSError:
        return False, "manifest-unreadable", None
    if not stat.S_ISREG(mst.st_mode):
        return False, "manifest-not-regular", None
    if mst.st_size > _BACKUP_MANIFEST_MAX_BYTES:
        return False, "manifest-too-large", None
    try:
        with open(manifest_path, "rb") as f:
            raw = f.read(_BACKUP_MANIFEST_MAX_BYTES + 1)
    except OSError:
        return False, "manifest-unreadable", None
    if len(raw) > _BACKUP_MANIFEST_MAX_BYTES:
        return False, "manifest-too-large", None
    try:
        manifest = json.loads(
            raw, object_pairs_hook=_object_without_duplicates)
    except (json.JSONDecodeError, UnicodeDecodeError, ValueError):
        return False, "manifest-invalid-json", None
    if (not isinstance(manifest, dict)
            or set(manifest) != {"format", "version", "source_identity",
                                 "files"}
            or manifest["format"] != _BACKUP_FORMAT
            or manifest["version"] != _BACKUP_VERSION
            or not _valid_source_identity(manifest["source_identity"])
            or not isinstance(manifest["files"], dict)):
        return False, "manifest-invalid-shape", None
    expected = manifest["files"]
    if DB_NAME not in expected:
        return False, "manifest-missing-db-entry", None
    for rel, entry in expected.items():
        if not _valid_manifest_rel(rel) or rel == BACKUP_MANIFEST_NAME:
            return False, "manifest-invalid-path", None
        if (not isinstance(entry, dict) or set(entry) != {"sha256", "size"}
                or not _valid_sha256(entry["sha256"])
                or not isinstance(entry["size"], int)
                or isinstance(entry["size"], bool)
                or entry["size"] < 0):
            return False, "manifest-invalid-file-entry", None
    try:
        actual = _backup_payload_files(dest_dir)
    except (OSError, ScopePilotError) as e:
        reason = str(e) if isinstance(e, ScopePilotError) \
            else "backup-payload-unreadable"
        return False, reason, None
    missing = sorted(set(expected) - set(actual))
    unexpected = sorted(set(actual) - set(expected))
    if missing or unexpected:
        detail = []
        if missing:
            detail.append("missing=" + ",".join(missing[:3]))
        if unexpected:
            detail.append("unexpected=" + ",".join(unexpected[:3]))
        return False, "manifest-payload-mismatch " + " ".join(detail), None
    for rel, path in sorted(actual.items()):
        entry = expected[rel]
        try:
            st = _regular_file(path)
            if st.st_size != entry["size"]:
                return False, f"manifest-size-mismatch {rel}", None
            if _sha256_file(path) != entry["sha256"]:
                return False, f"manifest-digest-mismatch {rel}", None
        except (OSError, ScopePilotError):
            return False, f"backup-payload-unreadable {rel}", None
    db_path = actual[DB_NAME]
    if _db_sidecar_present(db_path):
        return False, "backup-db-sidecar-present", None
    try:
        before = os.lstat(db_path)
        quick_ok, backup_identity, identity_error = \
            _quick_check_and_identity_read_only(db_path)
        after = os.lstat(db_path)
    except (OSError, sqlite3.Error):
        return False, "quick_check-error", None
    if _db_sidecar_present(db_path):
        return False, "backup-db-sidecar-present", None
    if (before.st_ino, before.st_size, before.st_mtime_ns) != (
            after.st_ino, after.st_size, after.st_mtime_ns):
        return False, "backup-db-changed-during-check", None
    if not quick_ok:
        return False, "quick_check-failed", None
    if identity_error:
        return False, "backup-" + identity_error, None
    if backup_identity != manifest["source_identity"]:
        return False, "backup-identity-mismatch", None
    if source_data_dir is not None:
        current_identity, source_error = _read_source_identity(
            source_data_dir, source_conn)
        if source_error:
            return False, "source-" + source_error, None
        if current_identity != manifest["source_identity"]:
            return False, "source-identity-mismatch", None
    return True, "ok", mst.st_mtime


def restore(backup_dir, data_dir):
    """Restore a completed backup into ``data_dir``.

    The copy is atomic and any stale SQLite sidecars are removed: restoring
    main.db beside an old WAL would let that unrelated WAL mask the backup.
    The caller must have stopped every coordinator using ``data_dir`` first;
    SQLite cannot make replacement of a live database safe.
    """
    ok, reason, _completed = validate_backup(backup_dir)
    if not ok:
        raise ScopePilotError(f"refusing to restore invalid backup: {reason}")
    os.makedirs(data_dir, mode=0o700, exist_ok=True)
    os.chmod(data_dir, 0o700)
    db_target = os.path.join(data_dir, DB_NAME)
    sidecars = [db_target + suffix for suffix in ("-wal", "-shm", "-journal")]
    for path in sidecars:
        _remove_if_exists(path)
    fd, tmp = tempfile.mkstemp(dir=data_dir, prefix=".restore-",
                               suffix=".db")
    try:
        with os.fdopen(fd, "wb") as out, open(
                os.path.join(backup_dir, DB_NAME), "rb") as src_file:
            shutil.copyfileobj(src_file, out)
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp, db_target)
        dirfd = os.open(data_dir, os.O_RDONLY)
        try:
            os.fsync(dirfd)
        finally:
            os.close(dirfd)
    finally:
        _remove_if_exists(tmp)
    for path in sidecars:
        _remove_if_exists(path)
    src = os.path.join(backup_dir, "repos")
    if os.path.isdir(src):
        dst = os.path.join(data_dir, "repos")
        if os.path.exists(dst):
            shutil.rmtree(dst)
        shutil.copytree(src, dst)


def _head(repo, ref):
    try:
        return gitops.git("rev-parse", ref, cwd=repo)
    except subprocess.CalledProcessError:
        return ZERO


def _update_ref(repo, updates):
    """update-ref --stdin: 'update <ref> <new> <old>' per line, atomic."""
    stdin = "".join(f"update {ref} {new} {old}\n"
                    for ref, new, old in updates)
    gitops.git("update-ref", "--stdin", cwd=repo, _stdin=stdin)
