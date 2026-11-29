"""M6C-SPEND-F1 (D-92) + M6C-CLI/F1 (D-96): the real `run start` CLI
entry applies BOTH spend gates — the M5 policy cap AND the
independent owner-facing projects.spend_limit_usd column — and
forwards the configured --policy file to dispatch_pass.

Previously the entry called dispatch_pass without a policy, so the
paid task launched silently. These tests use the real cli.main entry
with a FakeRunner backend and distinguish the two caps: each test
arranges one cap to admit the estimate and the other to refuse it,
so neither cap can mask the failure of the other. The launch test
under an explicit --policy file is the guard that fails if the CLI
stops forwarding the configured policy (the scheduler's packaged
fallback would refuse it).
"""

import json
import os

import pytest

from scopepilot import cli
from helpers import make_account, make_task, pool, task_row

pytestmark = pytest.mark.integration

WGRANT = lambda pid: ((pid, "worker", "fake"),)


def _write_policy(tmp_path, spend_limit):
    """A strict-valid policy file whose global cap differs from the
    packaged default (0), declaring the paid model used below."""
    path = tmp_path / "policy.toml"
    path.write_text(
        f"spend_limit_usd = {spend_limit}\n\n"
        "[roles]\n"
        'worker = { mode = "pool", name = "workers" }\n\n'
        "[tiers]\n"
        'A = "critics-a"\nB = "critics"\nC = "none"\n\n'
        "[models]\n"
        '"backend-default" = { paid = false }\n'
        '"swe-2-high-lightning" = { paid = true }\n')
    return str(path)


def _run_start(env, project="p1", policy_path=None):
    argv = ["--data-dir", env.data_dir, "run", "start",
            "--project", project]
    if policy_path is not None:
        argv += ["--policy", policy_path]
    assert cli.main(argv) == 0


def _set_owner_limit(env, usd, project="p1"):
    """The real CLI path to projects.spend_limit_usd."""
    assert cli.main(["--data-dir", env.data_dir, "project",
                     "set-spend-limit", "--project", project,
                     "--usd", str(usd)]) == 0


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


def _paid_task(env):
    make_account(env, "a1", pools=("workers",), grants=WGRANT("p1"),
                 capacity=2)
    make_task(env, "t-paid",
              selector={**pool("workers"),
                        "model": "swe-2-high-lightning",
                        "est_usd": 6}, project_id="p1")


def test_run_start_paid_dispatch_refused_and_escalated(env, capsys):
    """AC-1/M6C-SPEND-F1: a worker task whose selector pins a paid model
    with a positive estimate is refused by `run start` — both spend
    limits are 0 — and the refusal is recorded as one durable
    spend_over_limit owner question with a delivered notification.
    The paid launch never reaches the fake runner."""
    _paid_task(env)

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


def test_run_start_owner_cap_binds_beside_configured_policy(
        env, capsys, tmp_path):
    """M6C-CLI/F1: the owner-facing projects.spend_limit_usd is an
    independent second gate. The configured policy cap ADMITS the
    estimate (10 >= 6) so only the owner limit (5) can refuse — a
    launch here would prove the owner cap is not applied. The
    refusal still escalates with limit_usd naming the DB limit."""
    policy_path = _write_policy(tmp_path, spend_limit=10)
    _paid_task(env)
    _set_owner_limit(env, 5)
    capsys.readouterr()

    _run_start(env, policy_path=policy_path)
    res = json.loads(capsys.readouterr().out)
    assert res["launched"] == []
    assert res["waiting"] == [["t-paid", "spend-refused"]]
    assert env.conn.execute(
        "SELECT COUNT(*) FROM attempts").fetchone()[0] == 0

    (q,) = _spend_questions(env.conn)
    (n,) = env.conn.execute(
        "SELECT * FROM notifications ORDER BY rowid").fetchall()
    payload = json.loads(n["payload"])
    assert payload["question_id"] == q["question_id"]
    assert payload["projected_spend_usd"] == 6
    assert payload["limit_usd"] == 5


def test_run_start_policy_cap_binds_beside_owner_cap(
        env, capsys, tmp_path):
    """M6C-CLI/F1: the policy cap is independent of the owner limit.
    The owner limit (100) ADMITS the estimate so only the configured
    policy cap (2) can refuse — a launch here would prove the policy
    cap is not applied. A policy-only refusal stays internal: the
    owner limit was never breached, so no question or notification
    is recorded."""
    policy_path = _write_policy(tmp_path, spend_limit=2)
    _paid_task(env)
    _set_owner_limit(env, 100)
    capsys.readouterr()

    _run_start(env, policy_path=policy_path)
    res = json.loads(capsys.readouterr().out)
    assert res["launched"] == []
    assert res["waiting"] == [["t-paid", "spend-refused"]]
    assert env.conn.execute(
        "SELECT COUNT(*) FROM attempts").fetchone()[0] == 0
    assert _spend_questions(env.conn) == []
    assert env.conn.execute(
        "SELECT COUNT(*) FROM notifications").fetchone()[0] == 0


def test_run_start_configured_policy_authorizes_paid_launch(
        env, capsys, tmp_path):
    """M6C-CLI/F1: `run start` forwards the configured --policy file.
    Its cap (10) and the owner limit (10) both admit est 6, so the
    paid task LAUNCHES — the packaged default (cap 0) would refuse
    it, which is exactly what happens if the CLI stops passing the
    file. The reserved charge and authorized-model audit are
    recorded with the launch."""
    policy_path = _write_policy(tmp_path, spend_limit=10)
    _paid_task(env)
    _set_owner_limit(env, 10)
    capsys.readouterr()

    _run_start(env, policy_path=policy_path)
    res = json.loads(capsys.readouterr().out)
    (att,) = res["launched"]
    assert att
    assert _spend_questions(env.conn) == []

    # the projected charge commits with the reservation
    assert env.conn.execute(
        "SELECT units FROM usage_records WHERE project_id='p1'"
        " AND kind='usd'").fetchone()[0] == 6
    ev = env.conn.execute(
        "SELECT payload FROM events WHERE kind='dispatch.authorized'"
        " AND attempt_id=?", (att,)).fetchone()
    assert json.loads(ev["payload"])["model"] == "swe-2-high-lightning"


def test_run_start_ignoring_configured_policy_refuses(
        env, capsys, tmp_path, monkeypatch):
    """Failing-before for the launch test, encoded safely: simulate
    the pre-fix entry that dispatched without the configured file —
    the scheduler's packaged fallback (cap 0) then refuses the same
    dispatch the configured policy authorizes, and the owner limit
    (10) is unbreached so no escalation is recorded."""
    real_load = cli.policy.load_policy
    monkeypatch.setattr(cli.policy, "load_policy",
                        lambda path=None: real_load())
    policy_path = _write_policy(tmp_path, spend_limit=10)
    _paid_task(env)
    _set_owner_limit(env, 10)
    capsys.readouterr()

    _run_start(env, policy_path=policy_path)
    res = json.loads(capsys.readouterr().out)
    assert res["launched"] == []
    assert res["waiting"] == [["t-paid", "spend-refused"]]
    assert _spend_questions(env.conn) == []
