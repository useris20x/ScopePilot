"""M6C-SPEND-F1 (D-92): the real `run start` CLI entry applies the
spend gates — a paid dispatch under the packaged default policy and
an unconfigured owner limit (projects.spend_limit_usd defaults to 0)
is refused, escalated to a durable spend_over_limit owner question,
and never reaches the runner. Previously the entry called
dispatch_pass without a policy, bypassing both the M5 policy cap and
the owner-facing DB limit, so the paid task launched silently.
"""

import json
import os

import pytest

from scopepilot import cli
from helpers import make_account, make_task, pool, task_row

pytestmark = pytest.mark.integration

WGRANT = lambda pid: ((pid, "worker", "fake"),)


def _run_start(env, project="p1"):
    assert cli.main(["--data-dir", env.data_dir, "run", "start",
                     "--project", project]) == 0


def _spend_questions(conn, project_id="p1"):
    return conn.execute(
        "SELECT * FROM decisions WHERE project_id=? AND"
        " decision_class='spend_over_limit' AND status='open'"
        " ORDER BY created_at", (project_id,)).fetchall()


def _outbox(env):
    path = os.path.join(env.data_dir, "outbox", "owner.jsonl")
    if not os.path.exists(path):
        return []
    return [json.loads(l) for l in open(path) if l.strip()]


def test_run_start_paid_dispatch_refused_and_escalated(env, capsys):
    """AC-1/M6C-SPEND-F1: a worker task whose selector pins a paid model
    with a positive estimate is refused by `run start` — both spend
    limits are 0 — and the refusal is recorded as one durable
    spend_over_limit owner question with a delivered notification.
    The paid launch never reaches the fake runner."""
    make_account(env, "a1", pools=("workers",), grants=WGRANT("p1"),
                 capacity=2)
    make_task(env, "t-paid",
              selector={**pool("workers"),
                        "model": "swe-2-high-lightning",
                        "est_usd": 6}, project_id="p1")

    _run_start(env)
    res = json.loads(capsys.readouterr().out)
    assert res["launched"] == []
    assert res["waiting"] == [["t-paid", "spend-refused"]]
    assert task_row(env, "t-paid")["status"] == "eligible"

    # no launch: no attempt row, no runner evidence on disk
    assert env.conn.execute(
        "SELECT COUNT(*) FROM attempts").fetchone()[0] == 0
    assert not os.path.exists(
        os.path.join(env.data_dir, "fake-runner.json"))

    # durable owner escalation: one question + delivered notification
    (q,) = _spend_questions(env.conn)
    assert json.loads(q["affected_tasks"]) == ["t-paid"]
    assert q["authority_ref"].startswith("spend-over-limit:")
    (n,) = env.conn.execute(
        "SELECT * FROM notifications ORDER BY rowid").fetchall()
    assert n["status"] == "delivered"
    payload = json.loads(n["payload"])
    assert payload["question_id"] == q["question_id"]
    assert payload["class"] == "spend_over_limit"
    assert payload["projected_spend_usd"] == 6
    assert payload["limit_usd"] == 0
    (line,) = _outbox(env)
    assert line["question_id"] == q["question_id"]

    # the question surfaces through the owner-facing CLI
    assert cli.main(["--data-dir", env.data_dir, "owner", "questions",
                     "--project", "p1"]) == 0
    listed = json.loads(capsys.readouterr().out)
    assert [r["question_id"] for r in listed] == [q["question_id"]]

    # a second pass deduplicates the durable question, still no launch
    _run_start(env)
    res2 = json.loads(capsys.readouterr().out)
    assert res2["launched"] == []
    assert len(_spend_questions(env.conn)) == 1


def test_run_start_free_dispatch_still_launches(env, capsys):
    """The fix gates spend, not dispatch: a task with no paid estimate
    still launches through the same entry under the same zero limits."""
    make_account(env, "a1", pools=("workers",), grants=WGRANT("p1"),
                 capacity=2)
    make_task(env, "t-free", selector=pool("workers"), project_id="p1")

    _run_start(env)
    res = json.loads(capsys.readouterr().out)
    (att,) = res["launched"]
    assert att
    assert _spend_questions(env.conn) == []
