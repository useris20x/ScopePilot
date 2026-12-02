"""M9K merge tests: combined M6+M9 schema lineage and CLI wiring.

- AC-I1: MIGRATIONS keeps the M6 line at versions 1-9 byte-identical
  and carries the M9 ao_spawn_lock lineage (its v6-v11) renumbered to
  v10-v15 with unchanged SQL; SCHEMA_V16 is additive and the target is 1..16.
- AC-I2: `run start` passes policy=policy.load_policy(args.policy)
  into dispatch_pass and the result still carries ao_unaccounted —
  exercised here through the real CLI against the fake `ao`.
- AC-I4: a fresh database migrates to v16, and a database built by the
  M6 line's migrate() at v9 upgrades to v16 with its rows intact.
- AC-I5: a database recorded under the pre-merge M9 numbering
  (ao_spawn_lock present, max recorded version <= 11, reports table
  absent) makes migrate() fail with a clear error and no write.
"""
import json
import subprocess
import sys
import types
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).parent.parent))

import helpers
import test_ao_agent as tao
from scopepilot import db
from scopepilot.clock import FakeClock
from scopepilot.db import connect, migrate
from scopepilot.errors import ScopePilotError

REPO_ROOT = Path(__file__).resolve().parent.parent


def _m6_db():
    """AC-T1: load M6's own db.py as it stood at the accepted merge
    base (50ca060 — the M6 line ending at v9) so the v9 fixture is
    built by the real M6 migrate(), never a replay of the merged
    MIGRATIONS dict. The module is self-contained (stdlib imports
    only), so it execs standalone."""
    src = subprocess.run(
        ["git", "show", "50ca060:scopepilot/db.py"],
        capture_output=True, text=True, cwd=str(REPO_ROOT),
        check=True).stdout
    mod = types.ModuleType("scopepilot_db_m6")
    mod.__file__ = "<50ca060:scopepilot/db.py>"
    exec(compile(src, mod.__file__, "exec"), mod.__dict__)
    return mod


def _apply_schema(conn, versions):
    """Replay recorded schema versions exactly the way migrate()
    executes them — strings split on ';', lists iterated because
    trigger bodies contain semicolons — and record each version."""
    for version in versions:
        stmts = db.MIGRATIONS[version]
        if isinstance(stmts, str):
            stmts = stmts.split(";")
        for stmt in stmts:
            if stmt.strip():
                conn.execute(stmt)
        conn.execute(
            "INSERT INTO schema_migrations (version, applied_at)"
            " VALUES (?, '')", (version,))


def _schema_table(conn):
    conn.execute(
        "CREATE TABLE IF NOT EXISTS schema_migrations"
        " (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)")


def _tables(conn):
    return {r[0] for r in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table'")}


def _versions(conn):
    return [r[0] for r in conn.execute(
        "SELECT version FROM schema_migrations")]


def run_cli(data_dir, *argv):
    """Real `python3 -m scopepilot` in a subprocess; AO_BIN/AO_FAKE_STATE
    come through os.environ (the fake_ao fixture's monkeypatch)."""
    import os
    env = dict(os.environ)
    pp = env.get("PYTHONPATH")
    env["PYTHONPATH"] = str(REPO_ROOT) + (os.pathsep + pp if pp else "")
    return subprocess.run(
        [sys.executable, "-m", "scopepilot",
         "--data-dir", str(data_dir), *argv],
        capture_output=True, text=True, env=env, cwd=str(REPO_ROOT),
        timeout=60)


@pytest.fixture
def fake_ao(tmp_path, monkeypatch):
    """The test_ao_agent fake `ao`: an argv-recording executable on
    AO_BIN backed by a JSON state file — here with one rogue live
    session the detect tick must report as unaccounted."""
    tao._AO_PROJECT_REPOS.clear()
    script = tmp_path / "fake-ao"
    script.write_text(tao.FAKE_AO_SCRIPT)
    script.chmod(0o755)
    state_path = tmp_path / "ao_state.json"
    log = tmp_path / "ao_calls.log"
    state = {
        "log": str(log), "session_id": "sess-abc123",
        "sessions": [],
        "supported": [{"id": "claude-code", "label": "Claude Code",
                       "authStatus": "authorized"}],
        "accounts": [dict(a) for a in tao.FAKE_ACCOUNTS],
        "projects": {},
        "live_sessions": [
            {"id": "sess-rogue", "projectId": "p1", "role": "worker",
             "status": "working", "harness": "claude-code",
             "branch": "scopepilot/att-other/deadbeef0000",
             "name": "rogue", "prs": [], "isTerminated": False,
             "provisionState": "ready"}],
    }
    state_path.write_text(json.dumps(state))
    monkeypatch.setenv("AO_BIN", str(script))
    monkeypatch.setenv("AO_FAKE_STATE", str(state_path))
    return tao.FakeAo(str(script), state_path, log)


@pytest.mark.unit
def test_ac_i1_migrations_keys_1_to_16_combined_lineage():
    """AC-I1: versions 1-9 are the M6 line; the ao_spawn_lock lineage
    sits at 10-15."""
    assert sorted(db.MIGRATIONS) == list(range(1, 17))
    # M6-line migrations keep their versions:
    assert "spend_limit_usd" in db.MIGRATIONS[6]
    assert "last_attempt_at" in db.MIGRATIONS[7]
    assert "CREATE TABLE reports" in db.MIGRATIONS[8]
    assert isinstance(db.MIGRATIONS[9], list)  # holds + triggers
    assert "CREATE TABLE holds" in db.MIGRATIONS[9][0]
    # M9-line ao_spawn_lock SQL renumbered v6-v11 -> v10-v15 unchanged:
    assert "CREATE TABLE ao_spawn_lock" in db.MIGRATIONS[10]
    assert "spawn_stale" in db.MIGRATIONS[11]
    assert "boot_id" in db.MIGRATIONS[12]
    assert "created_at" in db.MIGRATIONS[13]
    assert "observed_boot_id" in db.MIGRATIONS[14]
    assert "flock_ino" in db.MIGRATIONS[15]
    assert "CREATE TABLE lessons" in db.MIGRATIONS[16]


@pytest.mark.unit
def test_ac_i4_fresh_database_migrates_to_v16(tmp_path):
    """AC-I4 (fresh): an empty data dir migrates 1..16 in one pass and
    both lineages' tables exist."""
    conn = connect(str(tmp_path / "data"))
    assert migrate(conn, FakeClock()) == list(range(1, 17))
    assert migrate(conn, FakeClock()) == []  # idempotent
    assert _versions(conn) == list(range(1, 17))
    tables = _tables(conn)
    # M6-line tables:
    for t in ("notifications", "reports", "holds"):
        assert t in tables
    # M9-line table with its full column set:
    cols = {r[1] for r in conn.execute(
        "PRAGMA table_info(ao_spawn_lock)")}
    for c in ("project_id", "attempt_id", "claimed_at", "owner_pid",
              "spawn_stale", "owner_pid_ns", "boot_id", "created_at",
              "observed_boot_id", "flock_path", "flock_dev",
              "flock_ino"):
        assert c in cols
    conn.close()


@pytest.mark.unit
def test_ac_i4_m6_v9_database_upgrades_rows_intact(tmp_path):
    """AC-I4/AC-T1 (upgrade): a database the M6 line's OWN migrate()
    brought to v9 — _bind_legacy_holds and all — upgrades to v16,
    appending the ao lineage and SCHEMA_V16, with its rows intact."""
    conn = connect(str(tmp_path / "data"))
    m6db = _m6_db()
    # the genuine M6 migrate() builds the v9 fixture (AC-T1): versions
    # 1-9 as the accepted M6 line applied them
    assert m6db.migrate(conn, FakeClock()) == list(range(1, 10))
    # representative live rows under the M6 schema — a project, a v8
    # report row and a v9 hold row
    conn.execute(
        "INSERT INTO projects (project_id, owner, goal_revision,"
        " created_at) VALUES ('p1', 'o', 'G1', 't0')")
    conn.execute(
        "INSERT INTO reports (project_id, milestone_revision,"
        " report_key, notification_id, text, created_at)"
        " VALUES ('p1', 'M1', 'k1', 'n1', 'report body', 't0')")
    conn.execute(
        "INSERT INTO tasks (task_id, task_revision, project_id,"
        " goal_revision, milestone_revision, outcome_id, role, backend,"
        " account_selector, status, created_at)"
        " VALUES ('t1', 1, 'p1', 'G1', 'M1', 'O1', 'worker', 'fake',"
        " '{}', 'waiting', 't0')")
    conn.execute(
        "INSERT INTO holds (project_id, task_id, task_revision,"
        " revision_id, generation, created_at)"
        " VALUES ('p1', 't1', 1, 't1:1', 1, 't0')")
    assert _versions(conn) == list(range(1, 10))

    assert migrate(conn, FakeClock()) == [10, 11, 12, 13, 14, 15, 16]
    assert _versions(conn) == list(range(1, 17))
    assert "ao_spawn_lock" in _tables(conn)
    # rows intact
    assert conn.execute(
        "SELECT COUNT(*) FROM projects WHERE project_id='p1'"
    ).fetchone()[0] == 1
    assert conn.execute(
        "SELECT text FROM reports WHERE report_key='k1'"
    ).fetchone()[0] == "report body"
    assert conn.execute(
        "SELECT revision_id FROM holds WHERE task_id='t1'"
    ).fetchone()[0] == "t1:1"
    assert migrate(conn, FakeClock()) == []  # still idempotent
    conn.close()


@pytest.mark.unit
def test_ac_i5_old_m9_numbering_refused_without_write(tmp_path):
    """AC-I5: a pre-merge M9 database — ao_spawn_lock present, max
    recorded version <= 11, no reports table — makes migrate() raise a
    clear error and writes nothing."""
    conn = connect(str(tmp_path / "data"))
    _schema_table(conn)
    # shared v1-v5, then the old M9 v6-v11 SQL (now MIGRATIONS[10..15])
    _apply_schema(conn, range(1, 6))
    _apply_schema(conn, range(10, 16))
    # re-record under the old numbering: the ao lineage was 6-11 there
    conn.execute("DELETE FROM schema_migrations WHERE version >= 10")
    conn.executemany(
        "INSERT INTO schema_migrations (version, applied_at)"
        " VALUES (?, '')", [(v,) for v in range(6, 12)])
    assert _versions(conn) == list(range(1, 12))
    assert "ao_spawn_lock" in _tables(conn)
    assert "reports" not in _tables(conn)

    with pytest.raises(ScopePilotError, match="pre-merge M9"):
        migrate(conn, FakeClock())
    # no write: recorded versions untouched, no M6 tables created
    assert _versions(conn) == list(range(1, 12))
    assert "reports" not in _tables(conn)
    assert "holds" not in _tables(conn)
    conn.close()


@pytest.mark.integration
def test_ac_i2_cli_run_start_passes_policy_and_reports_ao_unaccounted(
        env, fake_ao, tmp_path):
    """AC-I2: the real CLI `run start --policy FILE` loads the policy
    into dispatch_pass — the routed model is pinned into the task
    selector by reserve() — and the result still carries
    ao_unaccounted, filled by the fake `ao session ls` detect tick."""
    # An ao-backend attempt makes the post-dispatch detect tick scan p1
    # through the fake `ao`; the task is closed so dispatch ignores it.
    tao.make_account(env, "a1", grants=[("p1", "worker", "ao")])
    tao.make_ao_task(env, "tao1", "a1")
    tao.insert_ao_attempt(env, "att-ao1", task_id="tao1",
                        state="stopped", account_id="a1")
    env.conn.execute(
        "UPDATE tasks SET status='closed' WHERE task_id='tao1'")
    # An eligible fake-backend task that dispatch_pass will launch.
    helpers.make_account(env, "afake",
                         grants=[("p1", "worker", "fake")])
    helpers.make_task(env, "t1", selector=helpers.exact("afake"),
                      backend="fake")
    # A policy routing workers to a declared free model.
    policy_path = tmp_path / "policy.toml"
    policy_path.write_text(
        'spend_limit_usd = 0\n\n'
        '[roles]\n'
        'pm = { mode = "pool", name = "pms" }\n'
        'architect = { mode = "pool", name = "architects" }\n'
        'worker = { mode = "pool", name = "workers",'
        ' model = "swe-2-high" }\n'
        'critic = { mode = "pool", name = "critics" }\n\n'
        '[tiers]\n'
        'A = "critics-a"\nB = "critics"\nC = "none"\n\n'
        '[models]\n'
        '"swe-2-high" = { paid = false }\n')

    r = run_cli(env.data_dir, "run", "start", "--project", "p1",
                "--policy", str(policy_path))
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout)
    # the fake-backend task launched through the real dispatch path
    assert len(out["launched"]) == 1
    att_id = out["launched"][0]
    # policy reached dispatch_pass: the routed model was pinned into
    # the durable selector at reserve time (D-43/F7)
    sel = json.loads(helpers.task_row(env, "t1")["account_selector"])
    assert sel["model"] == "swe-2-high"
    # ... and the ao detect tick still ran, reporting the rogue session
    assert "ao_unaccounted" in out
    assert out["ao_unaccounted"]["p1"]["unaccounted"] == ["sess-rogue"]
    # the fake `ao` binary really answered a session listing
    assert any(c[:2] == ["session", "ls"] for c in fake_ao.calls())
    att = helpers.attempt_row(env, att_id)
    assert att["state"] == "running"
    assert att["backend"] == "fake"
