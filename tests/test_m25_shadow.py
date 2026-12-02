"""M25 AC-S1: newly created projects start in shadow mode.

The only production entry point tested here is ``project create``: it must
store ``{"mode": "shadow"}`` so a new project is observe-only until the
existing compare/freshness/cap/unmap cutover gates approve live dispatch.
"""

import json

import pytest

from scopepilot import cutover, project_create
from scopepilot.cli import main as cli_main
from scopepilot.db import connect, migrate
from scopepilot.errors import Conflict
from scopepilot.policy import project_mode

APPROVAL = "M25 AC-S1 test cutover"


def write_teamrun_ledger(path, tasks=None):
    """Write a minimal schema-v2 team-run ledger fixture."""
    path.parent.mkdir(parents=True, exist_ok=True)
    doc = {
        "schema_version": 2,
        "contract": {"goal": "synthetic goal", "non_goals": [],
                     "constraints": [], "required_checks": []},
        "limits": {"max_workers": 4, "max_attempts": 2,
                   "timeout": 3600, "lead_timeout": 14400},
        "tasks": tasks or {},
        "verifications": [],
        "events": [],
        "account_usage": {},
        "review_issues": {},
        "critiques": [],
        "checkpoints": [],
    }
    path.write_text(json.dumps(doc))
    return str(path)


def write_empty_teamrun_ledger(path):
    return write_teamrun_ledger(path, {})


def cutover_project_live(cli, project_id, ledger_path, *, approval=APPROVAL):
    """Drive the real follow -> compare -> cutover gate through a CLI-like
    callable and assert each boundary accepts its input."""
    follow = cli("shadow", "follow", project_id,
                 "--ledger", str(ledger_path), "--once")
    assert follow["project_id"] == project_id
    assert len(follow["cycles"]) == 1
    compare = cli("shadow", "compare", project_id,
                  "--ledger", str(ledger_path))
    assert compare["project_id"] == project_id
    out = cli("cutover", project_id, "--approval", approval)
    assert out["project_id"] == project_id
    assert out["mode"] == "live"
    return out


def _teamrun_pending_worker():
    return {
        "kind": "worker", "team": "M-shadow", "agent": "devin",
        "model": "swe-2-high", "workspace": "/tmp/tr-ws",
        "owns": ["src/a.py"], "depends": [], "tier": "B",
        "required_checks": [],
        "prompt_file": "/tmp/tr-ws/tasks/tw-shadow/prompt.md",
        "status": "pending", "created": "2026-12-02T09:00:00+0200",
        "attempts": [], "reviews": [],
    }


def _mode(data, project_id):
    conn = connect(str(data))
    try:
        row = conn.execute(
            "SELECT policy FROM projects WHERE project_id=?",
            (project_id,)).fetchone()
        return project_mode(row["policy"]) if row else None
    finally:
        conn.close()


@pytest.mark.unit
def test_ac_s1_unit_project_create_stores_shadow_and_approval_alone_cannot_cut_over(
        tmp_path):
    """AC-S1 unit: create persists exactly the shadow mode document, and the
    existing gate still refuses approval text that has no compare evidence."""
    data = tmp_path / "data"
    conn = connect(str(data))
    migrate(conn)
    try:
        project_create.create_project(
            conn, str(data), project_id="shadow-created", owner="owner",
            goal_revision="G1", now=0)
        row = conn.execute(
            "SELECT policy FROM projects WHERE project_id='shadow-created'"
        ).fetchone()
        assert json.loads(row["policy"]) == {"mode": "shadow"}
        assert project_mode(row["policy"]) == "shadow"

        with pytest.raises(Conflict) as refused:
            cutover.cutover(conn, "shadow-created", approval=APPROVAL, now=1.0)
        assert getattr(refused.value, "gate", None) == "compare-report"
        row = conn.execute(
            "SELECT policy FROM projects WHERE project_id='shadow-created'"
        ).fetchone()
        assert project_mode(row["policy"]) == "shadow"
        assert conn.execute(
            "SELECT COUNT(*) FROM events WHERE kind='cutover.approved'"
            " AND project_id='shadow-created'").fetchone()[0] == 0
        assert conn.execute(
            "SELECT COUNT(*) FROM events WHERE kind='cutover.refused'"
            " AND project_id='shadow-created'").fetchone()[0] == 1
    finally:
        conn.close()


@pytest.mark.integration
def test_ac_s1_cli_create_shadow_follow_once_run_start_then_real_cutover(
        tmp_path, capsys):
    """AC-S1 CLI integration: a created project accepts ``shadow follow
    --once``; that observation creates no live dispatch and ``run start``
    launches nothing. Approval alone is not enough: the unchanged compare
    gate must accept evidence before the project can become live."""
    data = tmp_path / "data"
    ledger = write_teamrun_ledger(
        tmp_path / "teamrun-ledger.json", {"tw-shadow": _teamrun_pending_worker()})

    def run_cli(*args):
        rc = cli_main(["--data-dir", str(data), *args])
        captured = capsys.readouterr()
        return rc, captured.out, captured.err

    def cli(*args):
        rc, out, err = run_cli(*args)
        assert rc == 0, f"{args}: rc={rc}\n{err}\n{out}"
        return json.loads(out)

    created = cli("project", "create", "--id", "shadow-p", "--owner", "owner",
                  "--goal-rev", "G1")
    assert created["project_id"] == "shadow-p"
    assert _mode(data, "shadow-p") == "shadow"

    cli("account", "enroll", "--id", "acct-shadow", "--alias", "acct-shadow",
        "--provider", "test", "--harness", "fake", "--owner", "owner",
        "--grant", "shadow-p:worker:fake", "--pool", "workers",
        "--teamrun-agent", "devin")
    cli("account", "verify", "--id", "acct-shadow",
        "--assurance", "provider-verified")

    follow = cli("shadow", "follow", "shadow-p", "--ledger", ledger, "--once")
    assert len(follow["cycles"]) == 1
    assert follow["cycles"][0]["imported"] == ["tw-shadow"]
    decision = follow["cycles"][0]["shadow"][0]
    assert decision["outcome"] == "dispatch"
    assert decision["account_id"] == "acct-shadow"
    assert _mode(data, "shadow-p") == "shadow"

    conn = connect(str(data))
    try:
        assert conn.execute(
            "SELECT status FROM tasks WHERE task_id='tw-shadow'"
        ).fetchone()[0] == "proposed"
        assert conn.execute("SELECT COUNT(*) FROM attempts").fetchone()[0] == 0
        assert conn.execute(
            "SELECT COUNT(*) FROM account_slots WHERE attempt_id IS NOT NULL"
        ).fetchone()[0] == 0
        assert conn.execute(
            "SELECT COUNT(*) FROM worker_slots").fetchone()[0] == 0
        assert conn.execute(
            "SELECT COUNT(*) FROM events WHERE kind='dispatch.authorized'"
        ).fetchone()[0] == 0
    finally:
        conn.close()

    started = cli("run", "start", "--project", "shadow-p", "--worker-slots", "1")
    assert started["launched"] == []
    conn = connect(str(data))
    try:
        assert conn.execute("SELECT COUNT(*) FROM attempts").fetchone()[0] == 0
    finally:
        conn.close()

    rc, _out, err = run_cli("cutover", "shadow-p")
    assert rc == 2
    assert "cutover requires --approval" in err
    assert _mode(data, "shadow-p") == "shadow"

    rc, _out, err = run_cli("cutover", "shadow-p", "--approval", APPROVAL)
    assert rc == 2
    assert "compare-report" in err
    assert _mode(data, "shadow-p") == "shadow"

    compare = cli("shadow", "compare", "shadow-p", "--ledger", ledger)
    assert compare["totals"]["tasks"] == 1
    assert compare["totals"]["matched"] == 1
    assert compare["mismatches"] == []
    approved = cli("cutover", "shadow-p", "--approval", APPROVAL)
    assert approved["mode"] == "live"
    assert approved["approval"] == APPROVAL
    assert _mode(data, "shadow-p") == "live"
