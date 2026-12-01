"""M20-L1LIB: reusable lessons store (AC-1/AC-2)."""

import json
import sqlite3

import pytest

from scopepilot.clock import FakeClock
from scopepilot.db import connect, migrate
from scopepilot.lessons import add_lesson, lessons_for_paths, list_lessons


@pytest.fixture
def conn(tmp_path):
    connection = connect(str(tmp_path / "data"))
    migrate(connection, FakeClock())
    try:
        yield connection
    finally:
        connection.close()


def _lesson_count(conn):
    return conn.execute("SELECT COUNT(*) FROM lessons").fetchone()[0]


def _lesson_events(conn):
    return conn.execute(
        "SELECT * FROM events WHERE kind='lesson.added'"
        " ORDER BY event_id").fetchall()


@pytest.mark.unit
def test_ac_l1_insert_list_round_trip_persists_source_tags_and_paths(conn):
    lesson_id = add_lesson(
        conn, "Keep verifier evidence outside the repo",
        paths=(" scopepilot/verifier.py ", "tests/test_i4_trusted_checks.py"),
        tags=(" verifier ", "evidence"), source="m20-review", now=101.25)

    rows = list_lessons(conn)
    assert rows == [{
        "lesson_id": lesson_id,
        "text": "Keep verifier evidence outside the repo",
        "paths": ["scopepilot/verifier.py",
                  "tests/test_i4_trusted_checks.py"],
        "tags": ["verifier", "evidence"],
        "source": "m20-review",
        "created_at": 101.25,
    }]

    raw = conn.execute(
        "SELECT text, paths, tags, source, created_at FROM lessons"
        " WHERE lesson_id=?", (lesson_id,)).fetchone()
    assert json.loads(raw["paths"]) == [
        "scopepilot/verifier.py", "tests/test_i4_trusted_checks.py"]
    assert json.loads(raw["tags"]) == ["verifier", "evidence"]
    assert raw["source"] == "m20-review"
    assert raw["created_at"] == 101.25


@pytest.mark.unit
@pytest.mark.parametrize("text", ["", " \t\n", None, 7])
def test_ac_l1_validation_rejects_empty_or_nonstring_text(conn, text):
    with pytest.raises(ValueError, match="lesson text"):
        add_lesson(conn, text, now=1.0)
    assert _lesson_count(conn) == 0
    assert _lesson_events(conn) == []


@pytest.mark.unit
@pytest.mark.parametrize("field", ["paths", "tags"])
@pytest.mark.parametrize("bad", [
    "scopepilot",
    ["ok", ""],
    ["ok", "   "],
    ["ok", 7],
    [None],
])
def test_ac_l1_validation_normalizes_only_nonempty_string_lists(
        conn, field, bad):
    with pytest.raises(ValueError, match=field):
        add_lesson(conn, "valid lesson", now=1.0, **{field: bad})
    assert _lesson_count(conn) == 0
    assert _lesson_events(conn) == []


@pytest.mark.unit
def test_ac_l1_row_and_lesson_added_event_share_one_transaction(conn):
    first = add_lesson(conn, "first", now=10.0)
    events = _lesson_events(conn)
    assert _lesson_count(conn) == 1
    assert len(events) == 1
    assert json.loads(events[0]["payload"]) == {"lesson_id": first}
    assert events[0]["actor"] == "coordinator"

    conn.execute(
        "CREATE TRIGGER fail_lesson_added BEFORE INSERT ON events"
        " WHEN NEW.kind='lesson.added' BEGIN"
        " SELECT RAISE(ABORT, 'forced lesson event failure'); END")
    with pytest.raises(sqlite3.IntegrityError, match="forced lesson"):
        add_lesson(conn, "must roll back", now=11.0)

    assert _lesson_count(conn) == 1
    assert len(_lesson_events(conn)) == 1
    assert conn.execute(
        "SELECT COUNT(*) FROM lessons WHERE text='must roll back'"
    ).fetchone()[0] == 0


@pytest.mark.unit
def test_ac_l1_list_lessons_orders_created_at_then_lesson_id_desc(conn):
    older = add_lesson(conn, "older", now=10.0)
    tied_first = add_lesson(conn, "tied first", now=20.0)
    tied_second = add_lesson(conn, "tied second", now=20.0)
    oldest = add_lesson(conn, "oldest", now=5.0)

    assert [row["lesson_id"] for row in list_lessons(conn)] == [
        tied_second, tied_first, older, oldest]


@pytest.mark.unit
def test_ac_l1_global_lessons_match_every_task(conn):
    global_id = add_lesson(conn, "global", paths=(), now=1.0)
    add_lesson(conn, "path only", paths=("other",), now=2.0)

    assert [row["lesson_id"] for row in lessons_for_paths(conn, [])] == [
        global_id]
    assert [row["lesson_id"] for row in lessons_for_paths(
        conn, ["scopepilot/lessons.py"])] == [global_id]


@pytest.mark.unit
def test_ac_l1_path_boundary_matching_and_nonmatching_exclusions(conn):
    parent = add_lesson(conn, "parent", paths=("scopepilot",), now=10.0)
    exact = add_lesson(
        conn, "exact", paths=("scopepilot/lessons.py",), now=20.0)
    multi = add_lesson(conn, "multi", paths=("docs", "scopepilot"),
                       now=30.0)
    add_lesson(conn, "stored child", paths=("scopepilot/lessons.py/x",),
               now=40.0)
    add_lesson(conn, "textual prefix", paths=("scope",), now=50.0)
    add_lesson(conn, "unrelated", paths=("tests",), now=60.0)

    assert [row["lesson_id"] for row in lessons_for_paths(
        conn, ["scopepilot/lessons.py"])] == [multi, exact, parent]
    assert [row["lesson_id"] for row in lessons_for_paths(
        conn, ["scopepilot"])] == [multi, parent]


@pytest.mark.unit
def test_ac_l1_matching_is_deterministic_newest_first_and_capped(conn):
    ids = [add_lesson(conn, f"lesson {i}", now=100.0) for i in range(25)]

    rows = lessons_for_paths(conn, ["any/path.py"])
    assert len(rows) == 20
    assert [row["lesson_id"] for row in rows] == list(reversed(ids))[:20]
    assert [row["lesson_id"] for row in lessons_for_paths(
        conn, ["any/path.py"], limit=3)] == list(reversed(ids))[:3]
    assert lessons_for_paths(conn, ["any/path.py"], limit=0) == []


@pytest.mark.integration
def test_ac_l1_integration_real_sqlite_store_survives_reopen(tmp_path):
    data_dir = str(tmp_path / "data")
    first = connect(data_dir)
    try:
        migrate(first, FakeClock())
        global_id = add_lesson(first, "global", now=1.0, source="seed")
        path_id = add_lesson(first, "path", paths=("scopepilot",),
                             tags=("db",), now=2.0)
    finally:
        first.close()

    reopened = connect(data_dir)
    try:
        rows = list_lessons(reopened)
        assert [row["lesson_id"] for row in rows] == [path_id, global_id]
        assert rows[0]["tags"] == ["db"]
        assert rows[1]["source"] == "seed"
        assert [row["lesson_id"] for row in lessons_for_paths(
            reopened, ["scopepilot/lessons.py"])] == [path_id, global_id]
    finally:
        reopened.close()
