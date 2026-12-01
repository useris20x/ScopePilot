"""M19 AC-S3/AC-S4: adoption claim concurrency and invalid-cwd dispatch."""

import contextlib
import json
import os
import threading
import time

import pytest

from scopepilot import accounts, gitops, project_create, scheduler
from scopepilot.cli import main as cli_main
from scopepilot.db import connect, migrate, tx
from scopepilot.errors import Conflict
from scopepilot.runners import LocalRunner

from helpers import attempt_row, exact, make_account, make_task, task_row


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


def _patch_present_none_cwd(monkeypatch):
    real_launch_packet = scheduler._launch_packet

    def packet_with_present_none_cwd(conn, attempt):
        packet = real_launch_packet(conn, attempt)
        packet["cwd"] = None
        return packet

    monkeypatch.setattr(
        scheduler, "_launch_packet", packet_with_present_none_cwd)


def _patch_vanishing_cwd(monkeypatch, cwd):
    real_launch_packet = scheduler._launch_packet

    def packet_with_vanishing_cwd(conn, attempt):
        packet = real_launch_packet(conn, attempt)
        packet["cwd"] = os.fspath(cwd)
        return packet

    real_track_start = scheduler.track_start

    @contextlib.contextmanager
    def remove_before_runner_start(attempt_id):
        cwd.rmdir()
        with real_track_start(attempt_id):
            yield

    monkeypatch.setattr(
        scheduler, "_launch_packet", packet_with_vanishing_cwd)
    monkeypatch.setattr(scheduler, "track_start", remove_before_runner_start)


def _local_account(env, account_id, launcher, *, rw_paths=()):
    accounts.enroll(env.conn, account_id=account_id, provider="prov",
                    harness="har", alias=account_id, owner="owner",
                    capacity=1, sandbox_rw_paths=list(rw_paths),
                    now=env.clock.now())
    accounts.verify(env.conn, account_id, assurance="provider-verified",
                    verification_type="canary", now=env.clock.now())
    accounts.grant(env.conn, account_id, "p1", "worker", "local")
    env.conn.execute(
        "UPDATE accounts SET launcher=? WHERE account_id=?",
        (launcher, account_id))


@pytest.mark.unit
def test_ac_s3_unit_from_repo_existing_canonical_claim_preserves_foreign_repo(
        tmp_path):
    """AC-S3 unit: losing the exclusive canonical mkdir is a conflict;
    nothing in the pre-existing repo is treated as loser cleanup."""
    data = tmp_path / "data"
    conn = connect(str(data))
    migrate(conn)
    source, _ = _make_source_repo(tmp_path)
    canonical = data / "repos" / "race.git"
    canonical.mkdir(parents=True)
    sentinel = canonical / "pre-existing-objects"
    sentinel.write_text("foreign data\n")

    with pytest.raises(Conflict, match="canonical repo exists"):
        project_create.create_project(
            conn, str(data), project_id="race", owner="owner",
            goal_revision="G1", from_repo=str(source), now=0)

    assert sentinel.read_text() == "foreign data\n"
    assert _project_count(conn, "race") == 0
    assert not (data / "sot" / "race").exists()


@pytest.mark.unit
def test_ac_s3_unit_sot_claim_conflict_preserves_foreign_tree(tmp_path):
    """AC-S3 unit: the source-of-truth path is also claimed before create;
    a foreign tree at that path is preserved while the claimed canonical
    created by this invocation is cleaned up."""
    data = tmp_path / "data"
    conn = connect(str(data))
    migrate(conn)
    source, _ = _make_source_repo(tmp_path)
    foreign_sot = tmp_path / "shared-sot"
    foreign_sot.mkdir()
    sentinel = foreign_sot / "keep.txt"
    sentinel.write_text("not created by project create\n")

    with pytest.raises(Conflict, match="source-of-truth dir exists"):
        project_create.create_project(
            conn, str(data), project_id="race-sot", owner="owner",
            goal_revision="G1", sot_dir=str(foreign_sot),
            from_repo=str(source), now=0)

    assert sentinel.read_text() == "not created by project create\n"
    assert not (data / "repos" / "race-sot.git").exists()
    assert _project_count(conn, "race-sot") == 0


@pytest.mark.integration
def test_ac_s3_integration_concurrent_from_repo_create_preserves_winner(
        tmp_path, monkeypatch, capsys):
    """AC-S3 integration: with the winner paused immediately after its
    exclusive canonical mkdir, the loser conflicts without cleanup; the
    winner's directory identity, staging ref and project row survive."""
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
            results[key] = cli_main(_create_args(
                data, "race", "--from-repo", str(source)))
        except BaseException as e:
            results[key] = e

    first = threading.Thread(target=invoke, args=("winner",), daemon=True)
    second = threading.Thread(target=invoke, args=("loser",), daemon=True)
    first.start()
    try:
        assert entered_git_init.wait(5), "winner did not claim canonical"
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


@pytest.mark.integration
def test_ac_s3_integration_concurrent_shared_sot_loser_cleans_only_own_tree(
        tmp_path, monkeypatch, capsys):
    """AC-S3 integration: distinct project IDs cannot use a shared explicit
    source-of-truth path to race cleanup. The loser keeps none of its own
    canonical tree and never disturbs the winner's claimed skeleton."""
    data = tmp_path / "data"
    source, _ = _make_source_repo(tmp_path)
    shared_sot = tmp_path / "shared-sot"
    conn = connect(str(data))
    migrate(conn)
    conn.close()

    real_materialize = project_create.template.materialize
    entered_materialize = threading.Event()
    release_winner = threading.Event()
    block_lock = threading.Lock()
    blocked_once = False

    def controlled_materialize(dest, project_id, template_dir=None):
        nonlocal blocked_once
        should_block = False
        if project_id == "winner":
            with block_lock:
                if not blocked_once:
                    blocked_once = True
                    should_block = True
        if should_block:
            assert os.path.isdir(shared_sot)
            entered_materialize.set()
            if not release_winner.wait(5):
                raise RuntimeError("test did not release the winner")
        return real_materialize(dest, project_id, template_dir)

    monkeypatch.setattr(project_create.template, "materialize",
                        controlled_materialize)
    results = {}

    def invoke(project_id):
        try:
            results[project_id] = cli_main(_create_args(
                data, project_id, "--from-repo", str(source),
                "--sot-dir", str(shared_sot)))
        except BaseException as e:
            results[project_id] = e

    first = threading.Thread(target=invoke, args=("winner",), daemon=True)
    second = threading.Thread(target=invoke, args=("loser",), daemon=True)
    first.start()
    try:
        assert entered_materialize.wait(5), "winner did not claim the sot"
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
    assert "source-of-truth dir exists" in capsys.readouterr().err
    assert (shared_sot / "project.json").exists()
    assert (data / "repos" / "winner.git").exists()
    assert not (data / "repos" / "loser.git").exists()

    conn = connect(str(data))
    assert _project_count(conn, "winner") == 1
    assert _project_count(conn, "loser") == 0


@pytest.mark.unit
def test_ac_s4_unit_invalid_present_cwd_rejected_before_runner_start(
        env, monkeypatch):
    """AC-S4 unit: scheduler-side key-present null cwd validation fires
    before runner.start and leaves no scheduler launch-intent residue."""
    make_account(env, "acct-bad-cwd-unit",
                 grants=[("p1", "worker", "local")])
    make_task(env, "t1", selector=exact("acct-bad-cwd-unit"),
              backend="local")
    with tx(env.conn):
        att, reason = scheduler.reserve(
            env.conn, task_row(env, "t1"), now=env.clock.now(),
            runner_name="local")
    assert reason is None
    attempt_id = att["attempt_id"]
    _patch_present_none_cwd(monkeypatch)

    class SpyRunner:
        def start(self, packet):
            raise AssertionError("runner.start must not be invoked")

    assert scheduler.launch(env.conn, SpyRunner(), att,
                            now=env.clock.now()) is None
    assert attempt_row(env, attempt_id)["state"] == "failed"
    assert not os.path.exists(
        os.path.join(env.data_dir, "launch-intents", f"{attempt_id}.json"))
    intent = env.conn.execute(
        "SELECT status FROM dispatch_intents WHERE attempt_id=?",
        (attempt_id,)).fetchone()
    assert intent["status"] == "abandoned"


@pytest.mark.integration
def test_ac_s4_integration_invalid_present_cwd_cli_real_localrunner_no_spawn(
        env, tmp_path, monkeypatch, capsys):
    """AC-S4 integration: CLI dispatch reaches the real LocalRunner with a
    present cwd that has become invalid after scheduler authorization; both
    scheduler and runner intents are cleared, no handle/marker is created,
    and the reservation is recycled."""
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    worker = evidence / "worker.sh"
    worker.write_text(
        "#!/bin/sh\n"
        f"echo ran > {evidence}/ran\n")
    worker.chmod(0o755)
    _local_account(env, "acct-bad-cwd", str(worker),
                   rw_paths=[str(evidence)])
    make_task(env, "t1", selector=exact("acct-bad-cwd"), backend="local")
    vanishing = tmp_path / "vanishing-cwd"
    vanishing.mkdir()
    _patch_vanishing_cwd(monkeypatch, vanishing)
    start_calls = []
    real_start = LocalRunner.start

    def observed_real_start(self, packet):
        start_calls.append(packet.get("attempt_id"))
        return real_start(self, packet)

    monkeypatch.setattr(LocalRunner, "start", observed_real_start)
    runner_state = os.path.join(env.data_dir, "local-runner.json")
    # An existing empty store makes probe('never') durable evidence;
    # a missing store is ambiguous.
    LocalRunner(runner_state)._save({"handles": {}})

    rc = cli_main(["--data-dir", env.data_dir, "run", "start",
                   "--project", "p1"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)

    assert out["launched"] == []
    assert ["t1", "launch-failed"] in out["waiting"]
    assert len(start_calls) == 1
    att = env.conn.execute(
        "SELECT * FROM attempts WHERE task_id='t1'").fetchone()
    assert att is not None
    attempt_id = att["attempt_id"]
    assert start_calls == [attempt_id]
    assert att["state"] == "failed"
    assert att["external_handle"] is None

    deadline = time.monotonic() + 0.5
    while time.monotonic() < deadline and not (evidence / "ran").exists():
        time.sleep(0.01)
    assert not (evidence / "ran").exists()
    assert not os.path.exists(
        os.path.join(env.data_dir, "launch-intents", f"{attempt_id}.json"))
    assert not os.path.exists(os.path.join(
        runner_state + ".intents", f"{attempt_id}.json"))
    runner = LocalRunner(runner_state)
    assert runner.handle_for(attempt_id) is None
    assert all(h.get("attempt_id") != attempt_id
               for h in runner._load()["handles"].values())

    intent = env.conn.execute(
        "SELECT status FROM dispatch_intents WHERE attempt_id=?",
        (attempt_id,)).fetchone()
    assert intent["status"] == "abandoned"
    assert task_row(env, "t1")["status"] == "eligible"
    event = env.conn.execute(
        "SELECT payload FROM events WHERE kind='attempt.launch_failed'"
        " AND attempt_id=?", (attempt_id,)).fetchone()
    assert event is not None
    assert "cwd is not a directory" in json.loads(event["payload"])["error"]
