import os
import sqlite3
import threading

import pytest

from scopepilot import gitops, project_create
from scopepilot.cli import main
from scopepilot.db import connect, migrate
from scopepilot.errors import Conflict, ScopePilotError


def _make_source_repo(root):
    source = root / "source-repo"
    gitops.git("init", "-q", "-b", "main", str(source))
    (source / "README.md").write_text("adopted project\n")
    gitops.git("add", "-A", cwd=source)
    gitops.git("-c", "user.email=t@t", "-c", "user.name=t",
               "commit", "-q", "-m", "seed", cwd=source)
    head = gitops.git("rev-parse", "HEAD", cwd=source)
    return source, head


def _create_args(data_dir, project_id, *extra):
    return ["--data-dir", str(data_dir), "project", "create",
            "--id", project_id, "--owner", "owner", "--goal-rev", "G1",
            *extra]


def _project_count(conn, project_id):
    return conn.execute(
        "SELECT COUNT(*) FROM projects WHERE project_id=?",
        (project_id,)).fetchone()[0]


@pytest.mark.unit
def test_ac_d204_existing_canonical_is_not_claimed_or_cleaned(tmp_path):
    """AC-D204-1 unit: losing the exclusive canonical claim is a clean
    conflict and never removes pre-existing repository data."""
    data = tmp_path / "data"
    conn = connect(str(data))
    migrate(conn)
    canonical = data / "repos" / "race.git"
    canonical.mkdir(parents=True)
    sentinel = canonical / "pre-existing-objects"
    sentinel.write_text("foreign data\n")

    with pytest.raises(Conflict, match="canonical repo exists"):
        project_create.create_project(
            conn, str(data), project_id="race", owner="owner",
            goal_revision="G1", now=0)

    assert sentinel.read_text() == "foreign data\n"
    assert _project_count(conn, "race") == 0
    assert not (data / "sot" / "race").exists()


@pytest.mark.unit
def test_ac_d204_failure_removes_only_objects_created_by_invocation(tmp_path):
    """AC-D204-2 unit: failure removes the canonical directory claimed by
    this invocation while a pre-existing source-of-truth directory is left
    untouched."""
    data = tmp_path / "data"
    conn = connect(str(data))
    migrate(conn)
    foreign_sot = data / "sot" / "race"
    foreign_sot.mkdir(parents=True)
    sentinel = foreign_sot / "keep.txt"
    sentinel.write_text("not created by project create\n")

    with pytest.raises(Conflict, match="source-of-truth dir exists"):
        project_create.create_project(
            conn, str(data), project_id="race", owner="owner",
            goal_revision="G1", now=0)

    assert sentinel.read_text() == "not created by project create\n"
    assert not (data / "repos" / "race.git").exists()
    assert _project_count(conn, "race") == 0


@pytest.mark.unit
def test_ac_d204_insert_failure_cleans_claimed_canonical_and_materialized_sot(
        tmp_path):
    """AC-D204-2 unit: when the final project-row insert loses a race, both
    objects this invocation created (the claimed canonical and materialized
    skeleton) are removed."""
    class InsertFails:
        def __init__(self, wrapped):
            self.wrapped = wrapped

        def execute(self, sql, params=()):
            if sql.startswith("INSERT INTO projects"):
                raise sqlite3.IntegrityError("concurrent project row")
            return self.wrapped.execute(sql, params)

    data = tmp_path / "data"
    conn = connect(str(data))
    migrate(conn)

    with pytest.raises(sqlite3.IntegrityError,
                       match="concurrent project row"):
        project_create.create_project(
            InsertFails(conn), str(data), project_id="race", owner="owner",
            goal_revision="G1", now=0)

    assert not (data / "repos" / "race.git").exists()
    assert not (data / "sot" / "race").exists()
    assert _project_count(conn, "race") == 0


@pytest.mark.unit
def test_ac_d204_invalid_adoption_ref_is_clean_failure_with_cleanup(tmp_path):
    """AC-D204-3/AC-R1 unit: a missing adoption ref is reported as a
    ScopePilot error and leaves neither a canonical repo nor a skeleton."""
    data = tmp_path / "data"
    conn = connect(str(data))
    migrate(conn)
    source, _ = _make_source_repo(tmp_path)

    with pytest.raises(ScopePilotError, match="cannot adopt .* missing-branch"):
        project_create.create_project(
            conn, str(data), project_id="race", owner="owner",
            goal_revision="G1", from_repo=str(source), ref="missing-branch",
            now=0)

    assert not (data / "repos" / "race.git").exists()
    assert list((data / "repos").iterdir()) == []
    assert not (data / "sot" / "race").exists()
    assert _project_count(conn, "race") == 0


@pytest.mark.integration
def test_ac_d204_concurrent_creates_preserve_winner_repo_and_project_row(
        tmp_path, monkeypatch, capsys):
    """AC-D204-1 integration: with the winner deterministically paused just
    after mkdir claims the canonical path, the loser fails without cleanup;
    the winner's original directory, fetched staging ref and project row survive."""
    data = tmp_path / "data"
    source, head = _make_source_repo(tmp_path)
    conn = connect(str(data))
    migrate(conn)
    conn.close()

    canonical = data / "repos" / "race.git"
    real_git = gitops.git
    entered_git_init = threading.Event()
    release_winner = threading.Event()
    block_lock = threading.Lock()
    blocked_once = False
    claim_identity = {}

    def controlled_git(*args, cwd=None, _stdin=None):
        nonlocal blocked_once
        should_block = False
        if (len(args) >= 5 and args[:4] == ("init", "--bare", "-b", "staging")
                and os.fspath(args[4]) == str(canonical)):
            with block_lock:
                if not blocked_once:
                    blocked_once = True
                    should_block = True
        if should_block:
            st = os.lstat(canonical)
            claim_identity["id"] = (st.st_dev, st.st_ino)
            entered_git_init.set()
            if not release_winner.wait(5):
                raise RuntimeError("test did not release the winner")
        return real_git(*args, cwd=cwd, _stdin=_stdin)

    monkeypatch.setattr(gitops, "git", controlled_git)

    results = {}

    def invoke(key):
        try:
            results[key] = main(_create_args(
                data, "race", "--from-repo", str(source)))
        except BaseException as e:
            results[key] = e

    first = threading.Thread(target=invoke, args=("winner",), daemon=True)
    second = threading.Thread(target=invoke, args=("loser",), daemon=True)
    first.start()
    try:
        assert entered_git_init.wait(5), "winner did not claim the canonical path"
        second.start()
        second.join(5)
    finally:
        release_winner.set()
    first.join(5)

    assert not first.is_alive()
    assert not second.is_alive()
    for key in ("winner", "loser"):
        if isinstance(results.get(key), BaseException):
            raise results[key]
    assert results["winner"] == 0
    assert results["loser"] == 2
    assert "canonical repo exists" in capsys.readouterr().err

    st = os.lstat(canonical)
    assert (st.st_dev, st.st_ino) == claim_identity["id"]
    assert real_git("rev-parse", "refs/heads/staging", cwd=canonical) == head
    assert (canonical / "hooks" / "update").read_text() == gitops.UPDATE_HOOK
    assert [p.name for p in (data / "repos").iterdir()] == ["race.git"]
    assert [p.name for p in (data / "sot").iterdir()] == ["race"]

    conn = connect(str(data))
    rows = conn.execute(
        "SELECT base_sha FROM projects WHERE project_id='race'").fetchall()
    assert len(rows) == 1
    assert rows[0]["base_sha"] == head
