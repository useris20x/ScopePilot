"""M8A-IMPORT: AC-I1/AC-I2 team-run ledger import.

AC-I1: `scopepilot import team-run LEDGER --project P` maps a team-run
ledger's teams/tasks onto contracts (milestones, roles, owns, deps,
checks, tier, status), reads prompt paths only, and is idempotent with
revisions for changed tasks. AC-I2: the source file is opened
read-only (bytes and mtime unchanged), and malformed JSON or an unknown
schema_version fails closed inside one db.tx() — no partial import.
Ledgers are synthetic and carry no secrets or real prompt content.
"""

import json
import os

import pytest

from scopepilot import cli, teamrun_import, verifier
from scopepilot.errors import Conflict, NotFound
from helpers import make_project

CHECK_ARGV = ["python3", "-m", "pytest", "tests/", "-q"]
PROMPT_SENTINEL = "PROMPT-BODY-MUST-NEVER-BE-STORED"


def _task(**kw):
    t = {"kind": "worker", "team": "M1", "agent": "devin",
         "model": "swe-2-high", "workspace": "/tmp/tr-ws",
         "owns": ["src/a.py"], "depends": [], "tier": "B",
         "required_checks": [CHECK_ARGV],
         "prompt_file": "/tmp/tr-ws/tasks/T/prompt.md",
         "status": "pending",
         "created": "2026-11-30T00:00:00+0000",
         "attempts": [], "reviews": []}
    t.update(kw)
    return t


def _ledger(tmp_path, tasks, *, schema_version=2, name="ledger.json"):
    doc = {"schema_version": schema_version,
           "contract": {"goal": "synthetic goal", "non_goals": [],
                        "constraints": [],
                        "required_checks": [CHECK_ARGV]},
           "limits": {"max_workers": 4, "max_attempts": 2,
                      "timeout": 3600, "lead_timeout": 14400},
           "tasks": tasks, "verifications": [], "events": [],
           "account_usage": {}, "review_issues": {}, "critiques": [],
           "checkpoints": []}
    path = tmp_path / name
    path.write_text(json.dumps(doc))
    return str(path)


def _snapshot(conn, table):
    return sorted(tuple(r) for r in conn.execute(
        f"SELECT * FROM {table}").fetchall())


def _latest(conn, task_id, project_id="p1"):
    return conn.execute(
        "SELECT * FROM tasks WHERE task_id=? AND project_id=?"
        " ORDER BY task_revision DESC LIMIT 1",
        (task_id, project_id)).fetchone()


@pytest.mark.unit
def test_ac_i1_import_maps_teams_and_task_fields(env):
    make_project(env, "p1")
    tasks = {
        "M1": _task(kind="lead", team="M1", agent="codex",
                    model="gpt-6.1-terra", owns=[], tier=None,
                    status="running"),
        "M1-code": _task(team="M1", owns=["src/a.py", "src/b.py"],
                         status="accepted", tier="B"),
        "M1-critic": _task(kind="critic", team="M1", owns=[],
                           review_of="M1-code", status="needs_review",
                           tier="A"),
        "M2": _task(kind="lead", team="M2", status="closed"),
        "M2-fix": _task(team="M2", depends=["M1-code"],
                        status="pending", tier="C"),
    }
    out = teamrun_import.import_ledger(
        env.conn, _ledger(env.tmp_path, tasks), project_id="p1",
        now=env.clock.now())

    assert sorted(out["milestones"]) == ["M1", "M2"]
    assert sorted(out["imported"]) == sorted(tasks)
    lead = _latest(env.conn, "M1")
    assert lead["role"] == "pm" and lead["milestone_revision"] == "M1"
    assert lead["status"] == "in_progress"  # running -> in_progress
    code = _latest(env.conn, "M1-code")
    assert code["role"] == "worker" and code["risk"] == "B"
    assert code["status"] == "delivered"  # accepted -> delivered
    assert json.loads(code["allowed_paths"]) == ["src/a.py", "src/b.py"]
    critic = _latest(env.conn, "M1-critic")
    assert critic["role"] == "critic" and critic["risk"] == "A"
    assert critic["status"] == "verified"  # needs_review -> verified
    # review_of folds into the validated dependency edge.
    assert json.loads(critic["dependencies"]) == ["M1-code"]
    fix = _latest(env.conn, "M2-fix")
    assert fix["risk"] == "C" and fix["status"] == "proposed"
    assert json.loads(fix["dependencies"]) == ["M1-code"]
    # required_checks argv became a pinned check definition.
    checks = json.loads(code["mandatory_checks"])
    assert len(checks) == 1
    check_id, _, ver = checks[0].rpartition("@")
    assert check_id.startswith("teamrun-check-") and ver == "1"
    row = env.conn.execute(
        "SELECT argv FROM check_definitions WHERE check_id=?"
        " AND version=1 AND project_id='p1'", (check_id,)).fetchone()
    assert row is not None and json.loads(row["argv"]) == CHECK_ARGV


@pytest.mark.unit
def test_ac_1_team_run_statuses_map_and_invented_refuses(env):
    make_project(env, "p1")
    cases = {"pending": "proposed", "running": "in_progress",
             "needs_review": "verified", "accepted": "delivered",
             "closed": "closed", "rejected": "deferred",
             "failed": "deferred", "abandoned": "deferred",
             "timed_out": "deferred", "quota": "deferred",
             "interrupted": "deferred"}
    tasks = {f"T-{s}": _task(status=s) for s in cases}
    teamrun_import.import_ledger(
        env.conn, _ledger(env.tmp_path, tasks), project_id="p1",
        now=env.clock.now())
    for tr, sp in cases.items():
        assert _latest(env.conn, f"T-{tr}")["status"] == sp

    invented = _ledger(env.tmp_path, {"T-invented": _task(status="invented")},
                       name="invented.json")
    with pytest.raises(Conflict, match="unknown task status"):
        teamrun_import.import_ledger(
            env.conn, invented, project_id="p1", now=env.clock.now())


@pytest.mark.unit
def test_ac_i1_second_import_preserves_contracts_records_event(env):
    make_project(env, "p1")
    ledger = _ledger(env.tmp_path, {
        "M1": _task(kind="lead"), "M1-a": _task(status="accepted"),
        "M1-b": _task(depends=["M1-a"])})
    teamrun_import.import_ledger(
        env.conn, ledger, project_id="p1", now=env.clock.now())
    before = {t: _snapshot(env.conn, t)
              for t in ("tasks", "check_definitions", "events")}
    out = teamrun_import.import_ledger(
        env.conn, ledger, project_id="p1", now=env.clock.now())
    assert out["unchanged"] == ["M1", "M1-a", "M1-b"]
    assert out["imported"] == [] and out["revised"] == []
    for t in ("tasks", "check_definitions"):
        assert _snapshot(env.conn, t) == before[t]
    events = _snapshot(env.conn, "events")
    assert events[:-1] == before["events"]
    assert env.conn.execute(
        "SELECT kind FROM events ORDER BY event_id DESC LIMIT 1"
    ).fetchone()[0] == teamrun_import.MANIFEST_EVENT


@pytest.mark.unit
def test_ac_i1_changed_ledger_revises_only_changed_tasks(env):
    make_project(env, "p1")
    tasks = {"M1": _task(kind="lead"), "M1-a": _task(status="pending"),
             "M1-b": _task(status="pending")}
    path = _ledger(env.tmp_path, tasks)
    teamrun_import.import_ledger(
        env.conn, path, project_id="p1", now=env.clock.now())

    tasks["M1-a"]["status"] = "accepted"
    tasks["M1-a"]["owns"] = ["src/a.py", "src/new.py"]
    path = _ledger(env.tmp_path, tasks)
    out = teamrun_import.import_ledger(
        env.conn, path, project_id="p1", now=env.clock.now())

    assert out["revised"] == ["M1-a"]
    assert out["unchanged"] == ["M1", "M1-b"]
    rev = _latest(env.conn, "M1-a")
    assert rev["task_revision"] == 2
    assert rev["status"] == "delivered"
    assert json.loads(rev["allowed_paths"]) == ["src/a.py", "src/new.py"]
    assert _latest(env.conn, "M1-b")["task_revision"] == 1


@pytest.mark.unit
def test_ac_i1_check_id_binds_project_and_command():
    """check_definitions keys globally on (check_id, version): the id
    must carry the project so the same argv in p2 cannot replace p1's
    row, and the command so different argv never share an id."""
    p1 = teamrun_import._check_id("p1", CHECK_ARGV)
    assert p1 == teamrun_import._check_id("p1", CHECK_ARGV)
    others = {teamrun_import._check_id("p2", CHECK_ARGV),
              teamrun_import._check_id("p1", ["other", "cmd"])}
    assert p1 not in others and len(others) == 2


@pytest.mark.unit
def test_ac_i1_foreign_check_definition_fails_closed(env):
    """A row under the importer's computed id that it did not write —
    another project's or a different argv — is never overwritten."""
    make_project(env, "p1")
    cid = teamrun_import._check_id("p1", CHECK_ARGV)
    ledger = _ledger(env.tmp_path, {"T-a": _task()})
    for owner, argv in (("other-project", ["foreign", "argv"]),
                        ("p1", ["mutated", "argv"])):
        env.conn.execute(
            "INSERT OR REPLACE INTO check_definitions (check_id,"
            " version, project_id, argv, created_at)"
            " VALUES (?, 1, ?, ?, '')",
            (cid, owner, json.dumps(argv)))
        with pytest.raises(Conflict, match="foreign definition"):
            teamrun_import.import_ledger(
                env.conn, ledger, project_id="p1", now=env.clock.now())
    row = env.conn.execute(
        "SELECT project_id, argv FROM check_definitions"
        " WHERE check_id=?", (cid,)).fetchone()
    assert row["project_id"] == "p1"
    assert json.loads(row["argv"]) == ["mutated", "argv"]
    assert env.conn.execute(
        "SELECT COUNT(*) FROM tasks").fetchone()[0] == 0


@pytest.mark.integration
def test_ac_i1_two_projects_same_argv_keep_both_definitions(env):
    """AC-I1 regression: importing the same required check into p1 and
    p2 must leave both definitions usable (previously p2's import
    silently INSERT OR REPLACEd p1's row)."""
    make_project(env, "p1")
    make_project(env, "p2")
    # tasks keys globally on (task_id, revision), so the second project
    # gets a distinct task id carrying the same required check argv.
    ledgers = {
        "p1": _ledger(env.tmp_path, {"T-a": _task()}, name="p1.json"),
        "p2": _ledger(env.tmp_path, {"T-b": _task()}, name="p2.json"),
    }
    for pid in ("p1", "p2"):
        teamrun_import.import_ledger(
            env.conn, ledgers[pid], project_id=pid, now=env.clock.now())
    rows = env.conn.execute(
        "SELECT check_id, project_id, argv FROM check_definitions"
        " ORDER BY project_id").fetchall()
    assert [r["project_id"] for r in rows] == ["p1", "p2"]
    assert rows[0]["check_id"] != rows[1]["check_id"]
    for r in rows:
        assert json.loads(r["argv"]) == CHECK_ARGV
    for pid, tid in (("p1", "T-a"), ("p2", "T-b")):
        spec = json.loads(
            _latest(env.conn, tid, pid)["mandatory_checks"])[0]
        chk = verifier.get_check(env.conn, spec, pid)
        assert chk["project_id"] == pid
        assert json.loads(chk["argv"]) == CHECK_ARGV
    # Re-importing keeps both check definitions and records each import.
    for pid, tid in (("p1", "T-a"), ("p2", "T-b")):
        out = teamrun_import.import_ledger(
            env.conn, ledgers[pid], project_id=pid, now=env.clock.now())
        assert out["unchanged"] == [tid] and out["checks_defined"] == []
    assert env.conn.execute(
        "SELECT COUNT(*) FROM check_definitions").fetchone()[0] == 2


@pytest.mark.unit
def test_ac_n1_shared_task_id_preserves_project_checks(env):
    """AC-N1 permits shared ledger IDs while keeping checks project-bound."""
    make_project(env, "p1")
    make_project(env, "p2")
    teamrun_import.import_ledger(
        env.conn, _ledger(env.tmp_path, {"T-a": _task()}),
        project_id="p1", now=env.clock.now())
    teamrun_import.import_ledger(
        env.conn, _ledger(env.tmp_path, {"T-a": _task()}, name="p2.json"),
        project_id="p2", now=env.clock.now())
    rows = env.conn.execute(
        "SELECT task_id, project_id, mandatory_checks FROM tasks"
        " WHERE project_id IN ('p1', 'p2') ORDER BY project_id").fetchall()
    assert len(rows) == 2
    assert rows[0]["task_id"] != rows[1]["task_id"]
    for row in rows:
        spec = json.loads(row["mandatory_checks"])[0]
        check = verifier.get_check(env.conn, spec, row["project_id"])
        assert check["project_id"] == row["project_id"]
        assert json.loads(check["argv"]) == CHECK_ARGV


@pytest.mark.integration
def test_ac_i1_import_never_overwrites_unrelated_definition(env):
    make_project(env, "p1")
    verifier.define_check(
        env.conn, project_id="p1", check_id="pre-existing", version=3,
        argv=["precious", "check"], now=env.clock.now())
    before = tuple(env.conn.execute(
        "SELECT * FROM check_definitions"
        " WHERE check_id='pre-existing'").fetchone())
    teamrun_import.import_ledger(
        env.conn, _ledger(env.tmp_path, {"T-a": _task()}),
        project_id="p1", now=env.clock.now())
    assert tuple(env.conn.execute(
        "SELECT * FROM check_definitions"
        " WHERE check_id='pre-existing'").fetchone()) == before


@pytest.mark.unit
def test_ac_i1_prompt_content_never_read_or_stored(env):
    make_project(env, "p1")
    prompt = env.tmp_path / "prompt.md"
    prompt.write_text(PROMPT_SENTINEL)
    os.chmod(prompt, 0)  # unreadable: any read fails loudly
    tasks = {
        "T-unreadable": _task(prompt_file=str(prompt)),
        "T-missing": _task(prompt_file=str(env.tmp_path / "absent.md")),
    }
    out = teamrun_import.import_ledger(
        env.conn, _ledger(env.tmp_path, tasks), project_id="p1",
        now=env.clock.now())
    assert sorted(out["imported"]) == ["T-missing", "T-unreadable"]
    # The path is kept in the manifest; the contents nowhere.
    payload = env.conn.execute(
        "SELECT payload FROM events WHERE kind='teamrun.import'"
    ).fetchone()["payload"]
    assert str(prompt) in payload
    assert PROMPT_SENTINEL not in payload
    for r in env.conn.execute("SELECT * FROM tasks"):
        assert PROMPT_SENTINEL not in json.dumps(dict(r))


@pytest.mark.unit
def test_ac_i1_unknown_field_values_fail_closed(env):
    make_project(env, "p1")
    for bad in ({"status": "bogus"}, {"tier": "Z"}, {"kind": "pm"},
                {"owns": "src/a.py"}, {"depends": 7},
                {"required_checks": [["ok"], []]},
                {"review_of": 42}):
        ledger = _ledger(env.tmp_path, {"T-x": _task(**bad)})
        with pytest.raises(Conflict):
            teamrun_import.import_ledger(
                env.conn, ledger, project_id="p1", now=env.clock.now())
    assert env.conn.execute("SELECT COUNT(*) FROM tasks").fetchone()[0] == 0


@pytest.mark.unit
def test_ac_i1_bad_dependencies_roll_back(env):
    make_project(env, "p1")
    # dep on a task that exists nowhere -> validate_dependencies refuses
    ledger = _ledger(env.tmp_path, {
        "T-a": _task(depends=["ghost-task"])})
    with pytest.raises(Conflict):
        teamrun_import.import_ledger(
            env.conn, ledger, project_id="p1", now=env.clock.now())
    # in-ledger cycle -> fail closed
    ledger = _ledger(env.tmp_path, {
        "T-a": _task(depends=["T-b"]), "T-b": _task(depends=["T-a"])})
    with pytest.raises(Conflict):
        teamrun_import.import_ledger(
            env.conn, ledger, project_id="p1", now=env.clock.now())
    for table in ("tasks", "check_definitions", "events"):
        assert env.conn.execute(
            f"SELECT COUNT(*) FROM {table}").fetchone()[0] == 0


@pytest.mark.unit
def test_ac_i2_source_bytes_and_mtime_unchanged(env):
    make_project(env, "p1")
    path = _ledger(env.tmp_path, {"M1": _task(kind="lead"),
                                  "M1-a": _task(status="accepted")})
    before_bytes = open(path, "rb").read()
    before_stat = os.stat(path)
    teamrun_import.import_ledger(
        env.conn, path, project_id="p1", now=env.clock.now())
    teamrun_import.import_ledger(
        env.conn, path, project_id="p1", now=env.clock.now())
    after_stat = os.stat(path)
    assert open(path, "rb").read() == before_bytes
    assert after_stat.st_mtime_ns == before_stat.st_mtime_ns
    # also unchanged on the failure path
    bad = env.tmp_path / "bad-ledger.json"
    bad.write_text("{not json")
    bad_bytes, bad_mtime = bad.read_bytes(), os.stat(bad).st_mtime_ns
    with pytest.raises(Conflict):
        teamrun_import.import_ledger(
            env.conn, str(bad), project_id="p1", now=env.clock.now())
    assert bad.read_bytes() == bad_bytes
    assert os.stat(bad).st_mtime_ns == bad_mtime


@pytest.mark.unit
def test_ac_i2_malformed_and_schema_fail_closed(env):
    make_project(env, "p1")
    bad = env.tmp_path / "malformed.json"
    bad.write_text("{not valid json")
    with pytest.raises(Conflict):
        teamrun_import.import_ledger(
            env.conn, str(bad), project_id="p1", now=env.clock.now())
    for version in (1, 3, 99, "2", None):
        ledger = _ledger(env.tmp_path, {"T-a": _task()},
                         schema_version=version)
        with pytest.raises(Conflict):
            teamrun_import.import_ledger(
                env.conn, ledger, project_id="p1", now=env.clock.now())
    for table in ("tasks", "check_definitions", "events"):
        assert env.conn.execute(
            f"SELECT COUNT(*) FROM {table}").fetchone()[0] == 0


@pytest.mark.unit
def test_ac_i2_missing_project_fails(env):
    ledger = _ledger(env.tmp_path, {"T-a": _task()})
    with pytest.raises(NotFound):
        teamrun_import.import_ledger(
            env.conn, ledger, project_id="nope", now=env.clock.now())
    assert env.conn.execute("SELECT COUNT(*) FROM tasks").fetchone()[0] == 0


@pytest.mark.integration
def test_ac_i1_cli_import_end_to_end(env, capsys):
    make_project(env, "p1")
    ledger = _ledger(env.tmp_path, {
        "M1": _task(kind="lead", status="running"),
        "M1-code": _task(status="accepted", tier="A"),
        "M1-critic": _task(kind="critic", review_of="M1-code",
                           status="needs_review", tier="B")})
    rc = cli.main(["--data-dir", env.data_dir, "import", "team-run",
                   ledger, "--project", "p1"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["milestones"] == ["M1"]
    assert len(out["imported"]) == 3
    rows = {r["task_id"]: r for r in env.conn.execute(
        "SELECT * FROM tasks WHERE project_id='p1'")}
    assert rows["M1"]["role"] == "pm"
    assert rows["M1-code"]["status"] == "delivered"
    assert rows["M1-critic"]["status"] == "verified"
    # A second CLI import records a fresh import without new task revisions.
    events_before = env.conn.execute(
        "SELECT COUNT(*) FROM events").fetchone()[0]
    rc = cli.main(["--data-dir", env.data_dir, "import", "team-run",
                   ledger, "--project", "p1"])
    capsys.readouterr()
    assert rc == 0
    assert env.conn.execute(
        "SELECT COUNT(*) FROM events").fetchone()[0] == events_before + 1


@pytest.mark.integration
def test_ac_1_cli_imports_quota_interrupted_and_preserves_ledger(env, capsys):
    make_project(env, "p1")
    ledger = _ledger(env.tmp_path, {
        "T-quota": _task(status="quota"),
        "T-interrupted": _task(status="interrupted")},
        name="quota-interrupted.json")
    before_bytes = open(ledger, "rb").read()
    before_mtime = os.stat(ledger).st_mtime_ns

    rc = cli.main(["--data-dir", env.data_dir, "import", "team-run",
                   ledger, "--project", "p1"])

    assert rc == 0
    capsys.readouterr()
    rows = {r["task_id"]: r["status"] for r in env.conn.execute(
        "SELECT task_id, status FROM tasks WHERE project_id='p1'")}
    assert rows == {"T-quota": "deferred", "T-interrupted": "deferred"}
    assert open(ledger, "rb").read() == before_bytes
    assert os.stat(ledger).st_mtime_ns == before_mtime


@pytest.mark.integration
def test_ac_i2_cli_failure_is_atomic(env, capsys):
    make_project(env, "p1")
    bad = env.tmp_path / "bad.json"
    bad.write_text(json.dumps({"schema_version": 77, "tasks": {}}))
    rc = cli.main(["--data-dir", env.data_dir, "import", "team-run",
                   str(bad), "--project", "p1"])
    assert rc == 2
    assert "error:" in capsys.readouterr().err
    assert env.conn.execute(
        "SELECT COUNT(*) FROM tasks").fetchone()[0] == 0
    assert env.conn.execute(
        "SELECT COUNT(*) FROM events").fetchone()[0] == 0
