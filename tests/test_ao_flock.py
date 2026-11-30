import os
import fcntl
import subprocess
import sys

import pytest

from scopepilot import ao_agent, db
from scopepilot.errors import Conflict, ScopePilotError


def _process(fd=None, close=False):
    code = 'import os,time; ' + (f'os.close({fd}); ' if close else '') + 'time.sleep(60)'
    return subprocess.Popen([sys.executable, '-c', code],
                            pass_fds=(() if fd is None else (fd,)))


def _row(path, owner, child=None):
    ns = ao_agent._pid_ns_link('self')
    st = os.stat(path)
    return {'flock_path': str(path), 'flock_dev': st.st_dev, 'flock_ino': st.st_ino, 'owner_pid': owner.pid,
            'owner_start': ao_agent._proc_start(owner.pid), 'owner_pid_ns': ns,
            'spawn_pid': child.pid if child else None,
            'spawn_start': ao_agent._proc_start(child.pid) if child else None,
            'spawn_pid_ns': ns if child else None}


def _stop(p):
    if p.poll() is None:
        p.kill()
    p.wait()


def test_flock_child_survives_owner_then_both_dead(tmp_path):
    conn = db.connect(str(tmp_path))
    fd, path = ao_agent._acquire_spawn_flock(conn, 'project')
    owner = _process(fd)
    child = _process(fd)
    row = _row(path, owner, child)
    os.close(fd)
    try:
        _stop(owner)
        with pytest.raises(Conflict, match='flight'):
            ao_agent._check_resolve_lock(row, 'a', 0)
        _stop(child)
        ao_agent._check_resolve_lock(row, 'a', 0)
    finally:
        _stop(owner)
        _stop(child)
        conn.close()


def test_child_closes_fd_but_identity_retains_lock(tmp_path):
    conn = db.connect(str(tmp_path))
    fd, path = ao_agent._acquire_spawn_flock(conn, 'project')
    owner = _process(fd)
    # Synchronize on EOF after child explicitly closes the inherited lock fd.
    child = subprocess.Popen([sys.executable, '-c',
        'import os,sys,time; os.close(int(sys.argv[1])); print("closed",flush=True); time.sleep(60)', str(fd)],
        pass_fds=(fd,), stdout=subprocess.PIPE, text=True)
    assert child.stdout.readline().strip() == 'closed'
    row = _row(path, owner, child)
    os.close(fd)
    try:
        _stop(owner)
        with pytest.raises(Conflict, match='spawn child in flight'):
            ao_agent._check_resolve_lock(row, 'a', 0)
        _stop(child)
        ao_agent._check_resolve_lock(row, 'a', 0)
    finally:
        _stop(owner)
        _stop(child)
        child.stdout.close()
        conn.close()


def test_owner_alive_even_after_closing_fd(tmp_path):
    conn = db.connect(str(tmp_path))
    fd, path = ao_agent._acquire_spawn_flock(conn, 'project')
    owner = _process()
    row = _row(path, owner)
    os.close(fd)
    try:
        with pytest.raises(Conflict, match='coordinator in flight'):
            ao_agent._check_resolve_lock(row, 'a', 0)
        _stop(owner)
        ao_agent._check_resolve_lock(row, 'a', 0)
    finally:
        _stop(owner)
        conn.close()


def test_unknown_filesystem_refused(tmp_path, monkeypatch):
    conn = db.connect(str(tmp_path))
    monkeypatch.setattr(ao_agent, '_FLOCK_FILESYSTEMS', set())
    with pytest.raises(ScopePilotError, match='filesystem.*flock'):
        ao_agent._acquire_spawn_flock(conn, 'project')
    conn.close()


def test_migration_refuses_pre_merge_m9_numbering(tmp_path):
    """AC-I5: a database recorded under the pre-merge M9 numbering —
    the ao_spawn_lock lineage at versions 6-11, no reports table — is
    refused by migrate() with a clear error and NO write: the legacy
    lock row survives untouched and no M6 version is misrecorded."""
    conn = db.connect(str(tmp_path))
    conn.execute('CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)')

    def apply(version, recorded=None):
        stmts = db.MIGRATIONS[version]
        if isinstance(stmts, str):
            stmts = stmts.split(';')
        for stmt in stmts:
            if stmt.strip():
                conn.execute(stmt)
        conn.execute('INSERT INTO schema_migrations VALUES (?, ?)',
                     (recorded if recorded is not None else version, ''))

    for version in range(1, 6):
        apply(version)
    # the old M9 ao lineage was recorded at 6-11; its SQL now sits at
    # the combined lineage's 10-15 unchanged
    for version in range(10, 16):
        apply(version, recorded=version - 4)
    conn.execute("INSERT INTO ao_spawn_lock (project_id, attempt_id,"
                 " claimed_at) VALUES ('p', 'a', '1')")
    recorded = [r[0] for r in conn.execute(
        'SELECT version FROM schema_migrations')]
    assert recorded == list(range(1, 12))

    with pytest.raises(ScopePilotError, match='pre-merge M9'):
        db.migrate(conn)
    # fail closed, no data change: the legacy lock row and the recorded
    # versions are exactly as they were
    row = conn.execute('SELECT * FROM ao_spawn_lock').fetchone()
    assert (row['project_id'], row['attempt_id'],
            row['claimed_at'], row['flock_path']) == ('p', 'a', '1', None)
    assert [r[0] for r in conn.execute(
        'SELECT version FROM schema_migrations')] == recorded
    assert conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table'"
        " AND name='reports'").fetchone() is None
    conn.close()


def test_run_ao_child_inherits_flock_after_coordinator_death(tmp_path):
    import json
    import signal
    import time

    script = tmp_path / 'ao-stub'
    script.write_text('#!/usr/bin/env python3\nimport pathlib,sys,time\npathlib.Path(sys.argv[1]).write_text("ready")\nwhile not pathlib.Path(sys.argv[2]).exists(): time.sleep(.01)\n')
    script.chmod(0o755)
    record = tmp_path / 'identity.json'
    ready = tmp_path / 'ready'
    release = tmp_path / 'release'
    coordinator_code = '''
import json, os, sys
from scopepilot import ao_agent, db
conn = db.connect(sys.argv[1])
fd, path = ao_agent._acquire_spawn_flock(conn, 'p')
st = os.fstat(fd)
ns = ao_agent._pid_ns_link('self')
def register(pid):
    row = dict(flock_path=path, flock_dev=st.st_dev, flock_ino=st.st_ino,
               owner_pid=os.getpid(), owner_start=ao_agent._proc_start(os.getpid()),
               owner_pid_ns=ns, spawn_pid=pid, spawn_start=ao_agent._proc_start(pid), spawn_pid_ns=ns)
    with open(sys.argv[2], 'w') as f:
        json.dump(row, f)
ao_agent.run_ao([sys.argv[3], sys.argv[5]], ao_bin=sys.argv[4], on_spawn=register, lock_fd=fd)
'''
    owner = subprocess.Popen([sys.executable, '-c', coordinator_code, str(tmp_path),
                              str(record), str(ready), str(script), str(release)])
    child_pid = None
    probe_fd = None
    try:
        deadline = time.monotonic() + 10
        while not ready.exists() and time.monotonic() < deadline:
            assert owner.poll() is None
            time.sleep(.01)
        assert ready.exists()
        row = json.loads(record.read_text())
        child_pid = row['spawn_pid']
        _stop(owner)
        os.kill(child_pid, 0)
        probe_fd = os.open(tmp_path / 'locks' / 'p.spawn.lock', os.O_RDWR)
        with pytest.raises(BlockingIOError):
            fcntl.flock(probe_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        release.touch()
        deadline = time.monotonic() + 10
        while True:
            try:
                fcntl.flock(probe_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                assert time.monotonic() < deadline, 'child did not release flock'
                time.sleep(.01)
    finally:
        if probe_fd is not None:
            os.close(probe_fd)
        _stop(owner)
        if child_pid:
            try:
                os.kill(child_pid, signal.SIGKILL)
            except ProcessLookupError:
                pass


def test_replaced_flock_file_fails_closed(tmp_path):
    conn = db.connect(str(tmp_path))
    fd, path = ao_agent._acquire_spawn_flock(conn, 'project')
    owner = _process()
    row = _row(path, owner)
    try:
        _stop(owner)
        os.unlink(path)
        with open(path, 'w'):
            pass
        os.close(fd)
        fd = None
        with pytest.raises(Conflict, match='file identity'):
            ao_agent._check_resolve_lock(row, 'a', 0)
    finally:
        if fd is not None:
            os.close(fd)
        _stop(owner)
        conn.close()


def test_unknown_recorded_identity_fails_closed(tmp_path):
    conn = db.connect(str(tmp_path))
    fd, path = ao_agent._acquire_spawn_flock(conn, 'project')
    owner = _process()
    row = _row(path, owner)
    os.close(fd)
    try:
        _stop(owner)
        row['owner_start'] = None
        with pytest.raises(Conflict, match='identity is unknown'):
            ao_agent._check_resolve_lock(row, 'a', 0)
    finally:
        _stop(owner)
        conn.close()


@pytest.mark.parametrize('magic', [0x6969, 0x65735546, 0x12345678])
def test_nfs_fuse_and_unknown_magic_refused(tmp_path, monkeypatch, magic):
    import ctypes

    class Libc:
        @staticmethod
        def statfs(_path, buf):
            ctypes.cast(buf, ctypes.POINTER(ctypes.c_long))[0] = magic
            return 0

    monkeypatch.setattr(ao_agent.ctypes, 'CDLL', lambda *_a, **_kw: Libc())
    with pytest.raises(ScopePilotError, match='filesystem.*flock'):
        ao_agent._check_flock_filesystem(str(tmp_path))


def test_live_pid_with_different_proc_mapping_never_declared_dead(monkeypatch):
    # Simulates an ancestor procfs entry mapping our namespace PID to a
    # different process: recovery must use kill's caller-namespace numbering.
    pid = os.getpid()
    ns = ao_agent._pid_ns_link('self')
    import builtins
    import io
    real_open = builtins.open
    def misleading_open(path, *args, **kwargs):
        if path == f'/proc/{pid}/stat':
            return io.StringIO(f'{pid} (other) S ' + '0 ' * 19 + '999999999')
        return real_open(path, *args, **kwargs)
    monkeypatch.setattr(builtins, 'open', misleading_open)
    assert ao_agent._identity_alive(pid, '1', ns)


def test_project_lock_path_and_unsafe_names(tmp_path):
    conn = db.connect(str(tmp_path))
    fd, path = ao_agent._acquire_spawn_flock(conn, 'project')
    os.close(fd)
    assert path == str(tmp_path / 'locks' / 'project.spawn.lock')
    for name in ('../escape', '/absolute', '.', '..', ''):
        with pytest.raises(ScopePilotError, match='filename'):
            ao_agent._acquire_spawn_flock(conn, name)
    conn.close()


def test_live_identity_with_real_ancestor_procfs():
    import shutil
    if not shutil.which('unshare'):
        pytest.skip('unshare unavailable')
    code = '''
import os
from scopepilot import ao_agent
pid = os.getpid()
proc_pid = int(open('/proc/self/stat').read().split(' ', 1)[0])
assert pid != proc_pid, (pid, proc_pid)
ns = ao_agent._pid_ns_link('self')
assert ao_agent._identity_alive(pid, '0', ns)
'''
    proc = subprocess.run(['unshare', '--user', '--map-root-user', '--pid',
                           '--fork', sys.executable, '-c', code],
                          capture_output=True, text=True)
    if proc.returncode and 'Operation not permitted' in proc.stderr:
        pytest.skip('nested PID namespace unavailable')
    assert proc.returncode == 0, proc.stderr
