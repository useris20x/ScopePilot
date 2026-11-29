"""M5M-INTEG: two projects share a worker account pool (AC-6).

These scenarios use the real database transactions, dispatcher and FakeRunner.
"""

import pytest

from scopepilot import cli, scheduler
from scopepilot.db import tx
from scopepilot.policy import load_policy
from helpers import attempt_row, make_account, make_project, make_task, pool

pytestmark = pytest.mark.integration

BASE = """
spend_limit_usd = 0

[roles]
worker = { mode = "pool", name = "workers" }
critic = { mode = "pool", name = "critics" }

[tiers]
A = "critics"
B = "critics"
C = "none"

[models]
"backend-default" = { paid = false }
paid-1 = { paid = true }
"""


def _policy(tmp_path, projects):
    path = tmp_path / "policy-m5-integration.toml"
    path.write_text(BASE + projects)
    return load_policy(path)


def _finish_and_requeue(conn, attempt_id):
    with tx(conn):
        conn.execute(
            "UPDATE attempts SET state='completed' WHERE attempt_id=?",
            (attempt_id,))
        scheduler.release_slots(conn, attempt_id)
        conn.execute(
            "UPDATE tasks SET status='eligible' WHERE task_id=("
            " SELECT task_id FROM attempts WHERE attempt_id=?)",
            (attempt_id,))


def _live_workers(conn, project_id):
    return conn.execute(
        "SELECT COUNT(*) FROM attempts WHERE project_id=? AND role='worker'"
        " AND state IN ('reserved','running','waiting_decision',"
        " 'cancelling','quarantined')",
        (project_id,)).fetchone()[0]


def _set_limit(env, project_id, usd):
    """Set the owner-facing projects.spend_limit_usd (M6 AC-1) via the
    real `project set-spend-limit` CLI path."""
    assert cli.main(["--data-dir", env.data_dir, "project",
                     "set-spend-limit", "--project", project_id,
                     "--usd", str(usd)]) == 0


def test_ac6_shared_single_slot_fairness_priority_and_spend(env):
    """AC-6: one shared account slot gives priority-weighted service
    without starving either project, then refuses a project at its
    recorded spend limit while the other continues."""
    scheduler.ensure_worker_slots(env.conn, 2)
    policy = _policy(env.tmp_path, """
[projects.zz-pri]
priority = 3
spend_limit_usd = 100

[projects.zz-pri.caps]
workers = 1

[projects.aa-pri]
priority = 1
spend_limit_usd = 100

[projects.aa-pri.caps]
workers = 1
""")
    for pid in ("zz-pri", "aa-pri"):
        make_project(env, pid)
        make_task(
            env, f"task-{pid}",
            selector={**pool("workers"), "model": "paid-1", "est_usd": 1},
            project_id=pid)
    make_account(
        env, "shared", pools=("workers",),
        grants=(("zz-pri", "worker", "fake"),
                ("aa-pri", "worker", "fake")),
        capacity=1)
    assert env.conn.execute(
        "SELECT COUNT(*) FROM account_slots").fetchone()[0] == 1
    # M6 AC-1: the owner-facing DB limit defaults to 0 and would refuse
    # every paid dispatch — raise each project's above the scenario's
    # peak recorded+projected total (zz-pri is filled to 100 then +1)
    # so the M5 policy cap (100) stays the only binding gate and the
    # fill-up refusal raises no owner question.
    for pid in ("zz-pri", "aa-pri"):
        _set_limit(env, pid, 200)

    winners = []
    for round_no in range(12):
        reports = scheduler.dispatch_pass_all(
            env.conn, {"fake": env.runner}, now=env.clock.now(),
            policy=policy)
        won = [pid for pid in ("zz-pri", "aa-pri")
               if reports[pid]["launched"]]
        assert len(won) == 1, f"round {round_no}: {reports}"
        winners.append(won[0])
        assert env.conn.execute(
            "SELECT COUNT(*) FROM account_slots"
            " WHERE attempt_id IS NOT NULL").fetchone()[0] == 1
        assert _live_workers(env.conn, "zz-pri") <= 1
        assert _live_workers(env.conn, "aa-pri") <= 1
        _finish_and_requeue(env.conn, reports[won[0]]["launched"][0])

    assert winners[0] == "zz-pri"
    assert winners.count("zz-pri") == 9
    assert winners.count("aa-pri") == 3
    assert "aa-pri" in winners

    spent_hi = env.conn.execute(
        "SELECT COALESCE(SUM(units), 0) FROM usage_records"
        " WHERE project_id='zz-pri' AND kind='usd'").fetchone()[0]
    env.conn.execute(
        "INSERT INTO usage_records (record_id, account_id, attempt_id,"
        " project_id, kind, units, recorded_at)"
        " VALUES ('fill-zz-pri-to-limit','shared',NULL,'zz-pri','usd',?,?)",
        (100 - spent_hi, env.clock.now()))
    assert env.conn.execute(
        "SELECT SUM(units) FROM usage_records"
        " WHERE project_id='zz-pri' AND kind='usd'").fetchone()[0] == 100

    reports = scheduler.dispatch_pass_all(
        env.conn, {"fake": env.runner}, now=env.clock.now(), policy=policy)
    assert reports["zz-pri"]["launched"] == []
    assert ("task-zz-pri", "spend-refused") in reports["zz-pri"]["waiting"]
    assert len(reports["aa-pri"]["launched"]) == 1
    assert attempt_row(env, reports["aa-pri"]["launched"][0])["project_id"] \
        == "aa-pri"


def test_ac6_project_caps_block_extra_concurrent_launches(env):
    """AC-6: per-project worker caps stop extra launches even when the
    shared account pool and global worker slots have spare capacity."""
    scheduler.ensure_worker_slots(env.conn, 3)
    policy = _policy(env.tmp_path, """
[projects.zz-pri]
priority = 3

[projects.zz-pri.caps]
workers = 1

[projects.aa-pri]
priority = 1

[projects.aa-pri.caps]
workers = 1
""")
    for pid in ("zz-pri", "aa-pri"):
        make_project(env, pid)
        for i in range(2):
            make_task(env, f"task-{pid}-{i}", selector=pool("workers"),
                      project_id=pid)
    make_account(
        env, "shared", pools=("workers",),
        grants=(("zz-pri", "worker", "fake"),
                ("aa-pri", "worker", "fake")),
        capacity=3)

    reports = scheduler.dispatch_pass_all(
        env.conn, {"fake": env.runner}, now=env.clock.now(), policy=policy)
    assert len(reports["zz-pri"]["launched"]) == 1
    assert len(reports["aa-pri"]["launched"]) == 1
    assert _live_workers(env.conn, "zz-pri") == 1
    assert _live_workers(env.conn, "aa-pri") == 1
    assert ("task-zz-pri-1", "cap-workers") in reports["zz-pri"]["waiting"]
    assert ("task-aa-pri-1", "cap-workers") in reports["aa-pri"]["waiting"]
