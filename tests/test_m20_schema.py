"""M20 schema preparation: additive v16 columns and lessons table."""
import pytest

from test_m9k_migrations import _apply_schema, _m6_db, _schema_table

from scopepilot import db
from scopepilot.clock import FakeClock
from scopepilot.db import connect, migrate
from scopepilot.errors import ScopePilotError


def _columns(conn, table):
    return {
        row[1]: {"type": row[2], "notnull": row[3],
                 "default": row[4], "pk": row[5]}
        for row in conn.execute(f"PRAGMA table_info({table})")
    }


def _versions(conn):
    return [row[0] for row in conn.execute(
        "SELECT version FROM schema_migrations ORDER BY version")]


def _assert_nullable(column, sql_type):
    assert column["type"] == sql_type
    assert column["notnull"] == 0
    assert column["default"] is None
    assert column["pk"] == 0


@pytest.mark.unit
def test_ac_1_fresh_real_sqlite_migrations_are_idempotent_and_m20_shape(
        tmp_path):
    """AC-1: versions 1..16 apply once to a real sqlite database; the
    second pass is a no-op and the additive M20 shape is exact."""
    assert sorted(db.MIGRATIONS) == list(range(1, 17))
    conn = connect(str(tmp_path / "data"))
    try:
        assert migrate(conn, FakeClock()) == list(range(1, 17))
        assert migrate(conn, FakeClock()) == []
        assert _versions(conn) == list(range(1, 17))

        threats = _columns(conn, "tasks")["threats"]
        assert threats == {"type": "TEXT", "notnull": 1,
                           "default": "'[]'", "pk": 0}

        report_json = _columns(conn, "submissions")["report_json"]
        _assert_nullable(report_json, "TEXT")

        attempts = _columns(conn, "attempts")
        for name, sql_type in (
                ("ended_at", "REAL"), ("exit_code", "INTEGER"),
                ("exit_signal", "TEXT"), ("wall_seconds", "REAL"),
                ("last_output_at", "REAL"), ("log_bytes", "INTEGER"),
                ("account_selector", "TEXT")):
            _assert_nullable(attempts[name], sql_type)

        lessons = _columns(conn, "lessons")
        assert lessons["lesson_id"] == {"type": "INTEGER", "notnull": 0,
                                        "default": None, "pk": 1}
        assert lessons["text"] == {"type": "TEXT", "notnull": 1,
                                   "default": None, "pk": 0}
        assert lessons["paths"] == {"type": "TEXT", "notnull": 1,
                                    "default": "'[]'", "pk": 0}
        assert lessons["tags"] == {"type": "TEXT", "notnull": 1,
                                   "default": "'[]'", "pk": 0}
        _assert_nullable(lessons["source"], "TEXT")
        assert lessons["created_at"] == {"type": "REAL", "notnull": 1,
                                         "default": None, "pk": 0}
        sql = conn.execute(
            "SELECT sql FROM sqlite_master WHERE type='table'"
            " AND name='lessons'").fetchone()[0]
        assert "AUTOINCREMENT" in sql
    finally:
        conn.close()


@pytest.mark.unit
def test_ac_2_m6_v9_upgrades_through_v16_with_rows_intact(tmp_path):
    """AC-2: the genuine M6 v9 lineage upgrades through v16 without
    losing rows; existing tasks gain the additive threats default."""
    conn = connect(str(tmp_path / "data"))
    try:
        m6db = _m6_db()
        assert m6db.migrate(conn, FakeClock()) == list(range(1, 10))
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

        assert migrate(conn, FakeClock()) == [10, 11, 12, 13, 14, 15, 16]
        assert migrate(conn, FakeClock()) == []
        assert _versions(conn) == list(range(1, 17))
        assert conn.execute(
            "SELECT text FROM reports WHERE report_key='k1'"
        ).fetchone()[0] == "report body"
        task = conn.execute(
            "SELECT status, threats FROM tasks WHERE task_id='t1'"
        ).fetchone()
        assert (task["status"], task["threats"]) == ("waiting", "[]")
    finally:
        conn.close()


@pytest.mark.unit
def test_ac_2_pre_merge_m9_refusal_still_writes_nothing(tmp_path):
    """AC-2: the pre-merge M9 numbering is still refused before any
    write, so v16 and the M6 tables are not partially applied."""
    conn = connect(str(tmp_path / "data"))
    try:
        _schema_table(conn)
        _apply_schema(conn, range(1, 6))
        _apply_schema(conn, range(10, 16))
        conn.execute("DELETE FROM schema_migrations WHERE version >= 10")
        conn.executemany(
            "INSERT INTO schema_migrations (version, applied_at)"
            " VALUES (?, '')", [(version,) for version in range(6, 12)])
        conn.execute(
            "INSERT INTO ao_spawn_lock (project_id, attempt_id, claimed_at)"
            " VALUES ('p1', 'a1', 't0')")
        before_versions = _versions(conn)
        before_objects = [tuple(row) for row in conn.execute(
            "SELECT type, name, sql FROM sqlite_master ORDER BY type, name"
        )]

        with pytest.raises(ScopePilotError, match="pre-merge M9"):
            migrate(conn, FakeClock())

        assert _versions(conn) == before_versions
        assert [tuple(row) for row in conn.execute(
            "SELECT type, name, sql FROM sqlite_master ORDER BY type, name"
        )] == before_objects
        assert tuple(conn.execute(
            "SELECT project_id, attempt_id, claimed_at FROM ao_spawn_lock"
        ).fetchone()) == ("p1", "a1", "t0")
    finally:
        conn.close()
