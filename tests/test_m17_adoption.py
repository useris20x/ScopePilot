import json
import os

import pytest

from scopepilot import accounts, contracts, gitops
from scopepilot.cli import main
from scopepilot.db import connect, migrate

from helpers import exact
from test_m25_shadow import cutover_project_live, write_empty_teamrun_ledger


def _make_source_repo(root):
    source = root / "source-repo"
    gitops.git("init", "-q", "-b", "main", str(source))
    for name, text in {
            "README.md": "adopted project\n",
            "src/seeded.py": "VALUE = 'seeded-at-base'\n",
            "docs/01-goal-and-brief.md": "approved adopted brief\n",
    }.items():
        path = source / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    gitops.git("add", "-A", cwd=source)
    gitops.git("-c", "user.email=t@t", "-c", "user.name=t",
               "commit", "-q", "-m", "seed", cwd=source)
    head = gitops.git("rev-parse", "HEAD", cwd=source)
    return source, head


def _create_args(data_dir, project_id, *extra):
    return ["--data-dir", str(data_dir), "project", "create",
            "--id", project_id, "--owner", "owner", "--goal-rev", "G1",
            *extra]


def _json_out(capsys):
    return json.loads(capsys.readouterr().out)


@pytest.mark.unit
def test_ac_r1_existing_databases_gain_project_base_sha(env):
    """AC-R1 persistence: upgrading an existing v15 database adds the
    project base_sha column used by adoption."""
    env.conn.execute("ALTER TABLE projects DROP COLUMN base_sha")
    assert "base_sha" not in {
        r[1] for r in env.conn.execute("PRAGMA table_info(projects)")}
    assert migrate(env.conn, env.clock) == []
    assert "base_sha" in {
        r[1] for r in env.conn.execute("PRAGMA table_info(projects)")}


@pytest.mark.unit
def test_ac_r1_task_defaults_base_sha_from_project(env):
    """AC-R1 unit: an omitted task base_sha is bound to the adopting
    project's recorded base; an explicit task base still wins."""
    env.conn.execute(
        "INSERT INTO projects (project_id, owner, goal_revision, base_sha,"
        " created_at) VALUES ('p1', 'owner', 'G1', ?, '0')",
        ("a" * 40,))
    contracts.add_task(
        env.conn, task_id="t-default", task_revision=1, project_id="p1",
        goal_revision="G1", milestone_revision="M1", outcome_id="O1",
        role="worker", backend="fake", account_selector=exact("w1"),
        allowed_paths=[], mandatory_checks=[], dependencies=[],
        criterion_ids=[], now=env.clock.now())
    contracts.add_task(
        env.conn, task_id="t-explicit", task_revision=1, project_id="p1",
        goal_revision="G1", milestone_revision="M1", outcome_id="O1",
        role="worker", backend="fake", account_selector=exact("w1"),
        base_sha="b" * 40, allowed_paths=[], mandatory_checks=[],
        dependencies=[], criterion_ids=[], now=env.clock.now())

    rows = dict(env.conn.execute(
        "SELECT task_id, base_sha FROM tasks ORDER BY task_id"))
    assert rows["t-default"] == "a" * 40
    assert rows["t-explicit"] == "b" * 40


@pytest.mark.integration
def test_ac_r1_project_create_fetches_explicit_ref(tmp_path, capsys):
    """AC-R1: --ref selects the source ref fetched into canonical
    refs/heads/staging and recorded as the project base."""
    data = tmp_path / "data"
    source, main_head = _make_source_repo(tmp_path)
    gitops.git("checkout", "-q", "-b", "feature", cwd=source)
    (source / "feature.txt").write_text("feature ref\n")
    gitops.git("add", "-A", cwd=source)
    gitops.git("-c", "user.email=t@t", "-c", "user.name=t",
               "commit", "-q", "-m", "feature", cwd=source)
    feature_head = gitops.git("rev-parse", "HEAD", cwd=source)
    gitops.git("checkout", "-q", "main", cwd=source)
    assert feature_head != main_head

    assert main(_create_args(data, "adopt-ref", "--from-repo", str(source),
                             "--ref", "feature")) == 0
    out = _json_out(capsys)
    canon = data / "repos" / "adopt-ref.git"
    assert out["base_sha"] == feature_head
    assert gitops.git("rev-parse", "refs/heads/staging", cwd=canon) == \
        feature_head

    conn = connect(str(data))
    row = conn.execute(
        "SELECT base_sha FROM projects WHERE project_id='adopt-ref'").fetchone()
    assert row["base_sha"] == feature_head


@pytest.mark.integration
def test_ac_r1_seed_repo_reaches_fake_runner_workdir_at_recorded_sha(
        tmp_path, capsys):
    """AC-R1 integration: seed tmp repo -> project adoption -> omitted
    task base -> dispatch; the FakeRunner attempt workdir contains the
    seeded files checked out at the recorded SHA."""
    data = tmp_path / "data"
    source, head = _make_source_repo(tmp_path)

    assert main(_create_args(data, "adopt", "--from-repo", str(source))) == 0
    out = _json_out(capsys)
    canon = data / "repos" / "adopt.git"
    assert out["base_sha"] == head
    assert gitops.git("rev-parse", "refs/heads/staging", cwd=canon) == head

    def cli(*args):
        rc = main(["--data-dir", str(data), *args])
        captured = capsys.readouterr()
        assert rc == 0, f"{args}: rc={rc}\n{captured.err}\n{captured.out}"
        return json.loads(captured.out)

    ledger = write_empty_teamrun_ledger(
        tmp_path / "shadow-cutover-ledger.json")
    cutover_project_live(cli, "adopt", ledger)

    conn = connect(str(data))
    accounts.enroll(conn, account_id="w1", provider="test", harness="fake",
                    alias="w1", owner="owner", now=0)
    accounts.verify(conn, "w1", assurance="operator-attested",
                    verification_type="manual", now=0)
    accounts.grant(conn, "w1", "adopt", "worker", "fake")

    selector = json.dumps(exact("w1"))
    assert main(["--data-dir", str(data), "task", "add", "--id", "t1",
                 "--project", "adopt", "--goal-rev", "G1",
                 "--milestone-rev", "M1", "--outcome-id", "O1",
                 "--role", "worker", "--backend", "fake",
                 "--selector", selector]) == 0
    _json_out(capsys)
    task = conn.execute(
        "SELECT base_sha FROM tasks WHERE task_id='t1'").fetchone()
    assert task["base_sha"] == head

    (source / "src" / "later.py").write_text("LATER = True\n")
    gitops.git("add", "-A", cwd=source)
    gitops.git("-c", "user.email=t@t", "-c", "user.name=t",
               "commit", "-q", "-m", "later staging work", cwd=source)
    later_head = gitops.git("rev-parse", "HEAD", cwd=source)
    gitops.git("fetch", str(source), "HEAD:refs/heads/staging", cwd=canon)
    assert gitops.git("rev-parse", "refs/heads/staging", cwd=canon) == \
        later_head
    assert later_head != head

    assert main(["--data-dir", str(data), "plan", "approve",
                 "--project", "adopt", "--milestone-rev", "M1"]) == 0
    _json_out(capsys)
    assert main(["--data-dir", str(data), "run", "start",
                 "--project", "adopt"]) == 0
    started = _json_out(capsys)
    assert len(started["launched"]) == 1
    attempt_id = started["launched"][0]

    workdir = data / "workdirs" / attempt_id
    assert (workdir / "README.md").read_text() == "adopted project\n"
    assert (workdir / "src" / "seeded.py").read_text() == \
        "VALUE = 'seeded-at-base'\n"
    assert not (workdir / "src" / "later.py").exists()
    assert gitops.git("rev-parse", "HEAD", cwd=workdir) == head
    assert gitops.git("status", "--porcelain", cwd=workdir) == ""

    attempt = conn.execute(
        "SELECT base_sha, state FROM attempts WHERE attempt_id=?",
        (attempt_id,)).fetchone()
    assert attempt["base_sha"] == head
    assert attempt["state"] == "running"


@pytest.mark.integration
@pytest.mark.parametrize("failure", ["non-git", "missing-ref"])
def test_ac_r1_project_create_failure_leaves_no_project_or_canonical(
        tmp_path, capsys, failure):
    """AC-R1 failure atomicity: a non-git PATH or missing REF is refused
    before adoption becomes visible — no project row, canonical repo, or
    materialized project skeleton remains."""
    data = tmp_path / "data"
    if failure == "non-git":
        source = tmp_path / "not-a-repo"
        source.mkdir()
        ref = "HEAD"
    else:
        source, _ = _make_source_repo(tmp_path)
        ref = "missing-branch"

    assert main(_create_args(data, "bad-adopt", "--from-repo", str(source),
                             "--ref", ref)) == 2
    err = capsys.readouterr().err
    assert "error:" in err

    conn = connect(str(data))
    assert conn.execute(
        "SELECT COUNT(*) FROM projects WHERE project_id='bad-adopt'").fetchone()[0] == 0
    assert not (data / "repos" / "bad-adopt.git").exists()
    assert not (data / "sot" / "bad-adopt").exists()
