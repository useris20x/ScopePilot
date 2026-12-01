"""Reusable lessons store.

Lessons are project-independent pieces of operating knowledge. A lesson
with no stored paths is global; otherwise it applies when one of its
stored paths is the same as, or a path-boundary parent of, an owned path.
"""

import json as _json
import time as _time

from . import db as _db

__all__ = ["add_lesson", "list_lessons", "lessons_for_paths"]


def _nonempty_text(text):
    if not isinstance(text, str) or not text.strip():
        raise ValueError("lesson text must be a non-empty string")
    return text


def _string_list(values, field):
    if values is None:
        return []
    if isinstance(values, (str, bytes)):
        raise ValueError(f"{field} must be an iterable of non-empty strings")
    try:
        items = list(values)
    except TypeError as e:
        raise ValueError(
            f"{field} must be an iterable of non-empty strings") from e
    normalized = []
    for item in items:
        if not isinstance(item, str) or not item.strip():
            raise ValueError(f"{field} entries must be non-empty strings")
        normalized.append(item.strip())
    return normalized


def _created_at(now):
    return _time.time() if now is None else float(now)


def _decode(row):
    return {
        "lesson_id": row["lesson_id"],
        "text": row["text"],
        "paths": _json.loads(row["paths"]),
        "tags": _json.loads(row["tags"]),
        "source": row["source"],
        "created_at": row["created_at"],
    }


def _path_matches(lesson_path, owned_path):
    return owned_path == lesson_path or owned_path.startswith(
        lesson_path + "/")


def add_lesson(conn, text, *, paths=(), tags=(), source=None, now=None):
    """Insert one lesson and its ``lesson.added`` event atomically.

    Returns the assigned integer lesson id. Text must be a non-empty
    string; paths and tags are normalized to lists of trimmed, non-empty
    strings.
    """
    text = _nonempty_text(text)
    path_list = _string_list(paths, "paths")
    tag_list = _string_list(tags, "tags")
    created = _created_at(now)
    with _db.tx(conn):
        cur = conn.execute(
            "INSERT INTO lessons (text, paths, tags, source, created_at)"
            " VALUES (?, ?, ?, ?, ?)",
            (text, _json.dumps(path_list), _json.dumps(tag_list), source,
             created),
        )
        lesson_id = int(cur.lastrowid)
        _db.record_event(
            conn, "lesson.added", "coordinator",
            payload=_json.dumps({"lesson_id": lesson_id}),
            now=str(created))
    return lesson_id


def list_lessons(conn):
    """Return every lesson, newest first, with JSON fields decoded."""
    rows = conn.execute(
        "SELECT lesson_id, text, paths, tags, source, created_at"
        " FROM lessons ORDER BY created_at DESC, lesson_id DESC"
    ).fetchall()
    return [_decode(row) for row in rows]


def lessons_for_paths(conn, owned_paths, *, limit=20):
    """Return lessons applicable to ``owned_paths``, newest first.

    Global lessons (no paths) always apply. A path lesson applies when any
    stored path equals an owned path or is its parent at a '/' boundary.
    """
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 0:
        raise ValueError("limit must be a non-negative integer")
    owned = _string_list(owned_paths, "owned_paths")
    if limit == 0:
        return []
    selected = []
    for lesson in list_lessons(conn):
        applies = not lesson["paths"] or any(
            _path_matches(lesson_path, owned_path)
            for lesson_path in lesson["paths"]
            for owned_path in owned)
        if applies:
            selected.append(lesson)
            if len(selected) >= limit:
                break
    return selected
