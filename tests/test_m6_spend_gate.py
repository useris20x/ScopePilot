"""M6C-F1: the real scheduler spend-refusal path escalates a genuine
over-limit refusal to a durable, deduplicated spend_over_limit owner
question, and `project set-spend-limit` configures the owner-facing
limit the dispatch gate enforces.

Two independent limits apply (correction: neither may be loosened by
the other):

- The POLICY limit ([models] classifications + global/[projects.<id>]
  spend_limit_usd in the policy file) is the M5 operator cap and keeps
  its exact fail-closed semantics. A positive DB limit above it can
  never authorize what the policy cap refuses.
- The DB limit (projects.spend_limit_usd, set via `project
  set-spend-limit`) is the owner-facing AC-1 limit. It is enforced
  literally: the column default is 0, so any paid spend asks, and an
  explicit `--usd 0` enforces zero. It can only tighten the gate, and
  a refusal escalates to the owner only when recorded + projected USD
  exceeds THIS limit — consistent with decisions.ask, which routes a
  spend_over_limit ask to the owner under the same comparison.

- An over-DB-limit refusal commits one owner question per (task,
  exceeded evidence) inside the reservation transaction; delivery
  happens after commit, so no external IO runs under the write lock.
- Repeated ticks/passes, serialized concurrent passes and owner
  answers never re-ask identical evidence — and answering never
  authorizes spend; only an explicit limit change unblocks.
- Refusals that are not about spend over the owner limit — an
  undeclared model, a reserved-name or paid-default classification, a
  paid estimate that cannot bound the launch, or spend refused only
  by the policy cap — raise no owner question.
"""

import json
import os
import sys
from concurrent.futures import ThreadPoolExecutor

import pytest

from scopepilot import autopilot, cli, decisions, notify, scheduler
from scopepilot.db import connect
from scopepilot.policy import load_policy
from helpers import (make_account, make_task, pool, task_row)

pytestmark = pytest.mark.integration

WGRANT = lambda pid: ((pid, "worker", "fake"),)

BASE = """
spend_limit_usd = 10

[roles]
worker = { mode = "pool", name = "workers", model = "paid-1", est_usd = 6 }
critic = { mode = "pool", name = "critics" }

[tiers]
A = "critics"
B = "critics"
C = "none"

[models]
"backend-default" = { paid = false }
free-1 = { paid = false }
paid-1 = { paid = true }
"""

# Same catalog without routed model/est: selector drives the cost.
NO_ROUTE = """
spend_limit_usd = 10

[roles]
worker = { mode = "pool", name = "workers" }
critic = { mode = "pool", name = "critics" }

[tiers]
A = "critics"
B = "critics"
C = "none"

[models]
"backend-default" = { paid = false }
free-1 = { paid = false }
paid-1 = { paid = true }
"""


def _load(env, text):
    p = env.tmp_path / "policy.toml"
    p.write_text(text)
    return load_policy(p)


def _dispatch(env, policy, conn=None):
    return scheduler.dispatch_pass_all(
        conn or env.conn, {"fake": env.runner}, now=env.clock.now(),
        policy=policy)


def _questions(env, project_id="p1"):
    return env.conn.execute(
        "SELECT * FROM decisions WHERE project_id=? AND"
        " decision_class='spend_over_limit' AND status='open'"
        " ORDER BY created_at", (project_id,)).fetchall()


def _all_spend_decisions(env):
    return env.conn.execute(
        "SELECT * FROM decisions WHERE decision_class='spend_over_limit'"
        " ORDER BY created_at").fetchall()


def _notifications(env):
    return env.conn.execute(
        "SELECT * FROM notifications ORDER BY rowid").fetchall()


def _outbox(env):
    path = os.path.join(env.data_dir, "outbox", "owner.jsonl")
    if not os.path.exists(path):
        return []
    return [json.loads(l) for l in open(path) if l.strip()]


def _set_limit(env, project_id, usd):
    assert cli.main(["--data-dir", env.data_dir, "project",
                     "set-spend-limit", "--project", project_id,
                     "--usd", str(usd)]) == 0


def test_cli_limit_gates_dispatch_and_escalates(env, capsys):
    """The CLI limit configures the owner-facing gate: a dispatch under
    the policy limit but over the DB limit is refused, and the refusal
    raises one durable owner question delivered to the default outbox
    sink. Raising the limit through the same CLI is the explicit
    authority that unblocks the dispatch."""
    policy = _load(env, BASE)                    # policy limit 10, est 6
    make_account(env, "a1", pools=("workers",), grants=WGRANT("p1"),
                 capacity=2)
    make_task(env, "t-paid", selector=pool("workers"), project_id="p1")
    _set_limit(env, "p1", 5)
    capsys.readouterr()

    res = _dispatch(env, policy)
    assert res["p1"]["launched"] == []
    assert res["p1"]["waiting"] == [("t-paid", "spend-refused")]
    assert task_row(env, "t-paid")["status"] == "eligible"

    (q,) = _questions(env)
    assert json.loads(q["affected_tasks"]) == ["t-paid"]
    assert q["authority_ref"].startswith("spend-over-limit:")
    (n,) = _notifications(env)
    assert n["status"] == "delivered"
    payload = json.loads(n["payload"])
    assert payload["question_id"] == q["question_id"]
    assert payload["class"] == "spend_over_limit"
    assert payload["limit_usd"] == 5
    assert payload["projected_spend_usd"] == 6
    (line,) = _outbox(env)
    assert line["question_id"] == q["question_id"]

    assert cli.main(["--data-dir", env.data_dir, "owner", "questions",
                     "--project", "p1"]) == 0
    listed = json.loads(capsys.readouterr().out)
    assert [r["question_id"] for r in listed] == [q["question_id"]]

    _set_limit(env, "p1", 20)
    res2 = _dispatch(env, policy)
    (att,) = res2["p1"]["launched"]
    assert att


def test_default_zero_db_limit_refuses_paid_and_asks(env):
    """AC-1/correction: the DB limit default is a literal 0 — a paid
    dispatch under a positive POLICY limit is still refused at the
    owner limit and asks, because projects.spend_limit_usd was never
    raised. 'DB 0 means unset' is rejected."""
    policy = _load(env, BASE)                    # policy 10, est 6, DB 0
    make_account(env, "a1", pools=("workers",), grants=WGRANT("p1"),
                 capacity=2)
    make_task(env, "t-paid", selector=pool("workers"), project_id="p1")

    res = _dispatch(env, policy)
    assert res["p1"]["launched"] == []
    assert res["p1"]["waiting"] == [("t-paid", "spend-refused")]
    (q,) = _questions(env)
    payload = json.loads(_notifications(env)[0]["payload"])
    assert payload["question_id"] == q["question_id"]
    assert payload["limit_usd"] == 0
    assert payload["projected_spend_usd"] == 6


def test_explicit_zero_limit_enforces_zero(env):
    """Correction: `project set-spend-limit --usd 0` is a real zero —
    after an owner raises the limit and then resets it to zero, the
    next paid dispatch is refused and asks again under the new
    (limit 0) evidence."""
    policy = _load(env, BASE)                    # policy 10, est 6
    make_account(env, "a1", pools=("workers",), grants=WGRANT("p1"),
                 capacity=2)
    make_task(env, "t-paid", selector=pool("workers"), project_id="p1")
    _set_limit(env, "p1", 20)
    res = _dispatch(env, policy)
    assert len(res["p1"]["launched"]) == 1

    make_task(env, "t-paid-2", selector=pool("workers"),
              project_id="p1")
    _set_limit(env, "p1", 0)
    res2 = _dispatch(env, policy)
    assert res2["p1"]["launched"] == []
    assert res2["p1"]["waiting"] == [("t-paid-2", "spend-refused")]
    # recorded 6 + projected 6 = 12 over the owner's zero limit
    (q,) = _questions(env)
    payload = json.loads(_notifications(env)[0]["payload"])
    assert payload["question_id"] == q["question_id"]
    assert payload["limit_usd"] == 0
    assert payload["projected_spend_usd"] == 12


def test_db_limit_above_policy_does_not_loosen(env):
    """Correction: a positive DB limit above a lower independent M5
    policy cap must not silently loosen it. Spend refused only by the
    policy cap raises NO owner question — that matches decisions.ask,
    which would auto-default the same numbers (12 <= owner limit 20),
    so an open question would be inconsistent."""
    policy = _load(env, BASE.replace("est_usd = 6", "est_usd = 12"))
    make_account(env, "a1", pools=("workers",), grants=WGRANT("p1"),
                 capacity=2)
    make_task(env, "t-paid", selector=pool("workers"), project_id="p1")
    _set_limit(env, "p1", 20)

    for _ in range(2):
        res = _dispatch(env, policy)
        assert res["p1"]["launched"] == []
        assert res["p1"]["waiting"] == [("t-paid", "spend-refused")]
    assert _all_spend_decisions(env) == []
    assert _notifications(env) == []
    assert _outbox(env) == []


def test_under_exact_over_db_limit(env):
    """Boundary totals against the owner limit: under launches, a
    cumulative total exactly equal to the limit still launches (`>`,
    matching decisions.ask's routing), and one cent over refuses and
    escalates."""
    policy = _load(env, NO_ROUTE)
    make_account(env, "a1", pools=("workers",), grants=WGRANT("p1"),
                 capacity=3)
    scheduler.ensure_worker_slots(env.conn, 3)
    # tasks dispatch in task_id order: t-a charges 4 (under), t-b
    # brings the cumulative total to exactly the limit (still allowed
    # — the comparison is strict `>`), t-c pushes one cent over.
    make_task(env, "t-a",
              selector={**pool("workers"), "model": "paid-1",
                        "est_usd": 4}, project_id="p1")
    make_task(env, "t-b",
              selector={**pool("workers"), "model": "paid-1",
                        "est_usd": 6}, project_id="p1")
    make_task(env, "t-c",
              selector={**pool("workers"), "model": "paid-1",
                        "est_usd": 0.01}, project_id="p1")
    _set_limit(env, "p1", 10)

    res = _dispatch(env, policy)
    assert len(res["p1"]["launched"]) == 2
    assert res["p1"]["waiting"] == [("t-c", "spend-refused")]
    (q,) = _questions(env)
    payload = json.loads(_notifications(env)[0]["payload"])
    assert payload["limit_usd"] == 10
    assert payload["projected_spend_usd"] == pytest.approx(10.01)


def test_cumulative_projected_spend_escalates_per_task(env):
    """Each reservation charges its projected USD at reserve, so later
    tasks see the cumulative total; each refused task raises its own
    deduplicated owner question."""
    policy = _load(env, BASE)                    # policy 10, est 6
    make_account(env, "a1", pools=("workers",), grants=WGRANT("p1"),
                 capacity=4)
    scheduler.ensure_worker_slots(env.conn, 4)
    for tid in ("t-a", "t-b", "t-c"):
        make_task(env, tid, selector=pool("workers"), project_id="p1")
    _set_limit(env, "p1", 10)

    res = _dispatch(env, policy)
    # t-a launches and charges 6; t-b and t-c each see 6+6=12 > 10 and
    # are refused — one question per refused task.
    assert len(res["p1"]["launched"]) == 1
    assert sorted(res["p1"]["waiting"]) == [
        ("t-b", "spend-refused"), ("t-c", "spend-refused")]
    questions = _questions(env)
    assert {json.loads(q["affected_tasks"])[0] for q in questions} == \
        {"t-b", "t-c"}
    assert len(_notifications(env)) == 2
    assert {c["question_id"] for c in _outbox(env)} == \
        {q["question_id"] for q in questions}


def test_repeated_passes_and_tick_dedupe_question(env):
    """The question is durable and deduplicated: repeated dispatch
    passes and the real autopilot tick — which itself retries pending
    notifications — record and deliver it exactly once."""
    policy = _load(env, BASE)
    make_account(env, "a1", pools=("workers",), grants=WGRANT("p1"),
                 capacity=2)
    make_task(env, "t-paid", selector=pool("workers"), project_id="p1")
    _set_limit(env, "p1", 5)

    _dispatch(env, policy)
    _dispatch(env, policy)
    autopilot.tick(env.conn, "p1", {"fake": env.runner},
                   now=env.clock.now(), policy=policy)
    autopilot.tick(env.conn, "p1", {"fake": env.runner},
                   now=env.clock.now(), policy=policy)

    assert len(_questions(env)) == 1
    notes = _notifications(env)
    assert len(notes) == 1 and notes[0]["status"] == "delivered"
    assert len(_outbox(env)) == 1


def test_non_overlimit_refusals_raise_no_question(env):
    """Refusals without an approvable amount stay coordinator refusals:
    an undeclared model and a paid model with no positive estimate are
    not spend-over-limit decisions for the owner — even at the default
    DB limit 0, where nothing is over the owner limit at all."""
    policy = _load(env, NO_ROUTE)
    make_account(env, "a1", pools=("workers",), grants=WGRANT("p1"),
                 capacity=2)
    make_task(env, "t-unknown",
              selector={**pool("workers"), "model": "never-listed"},
              project_id="p1")
    make_task(env, "t-unbounded",
              selector={**pool("workers"), "model": "paid-1"},
              project_id="p1")

    res = _dispatch(env, policy)
    assert res["p1"]["launched"] == []
    assert sorted(res["p1"]["waiting"]) == [
        ("t-unbounded", "spend-refused"), ("t-unknown", "spend-refused")]
    assert _all_spend_decisions(env) == []
    assert _notifications(env) == []
    assert _outbox(env) == []


def test_paid_default_classification_escalates_nothing(env):
    """A paid 'backend-default' classification is unauthorizable, not
    over-limit — refused unconditionally, no owner question."""
    policy = _load(env, NO_ROUTE.replace(
        '"backend-default" = { paid = false }',
        '"backend-default" = { paid = true }'))
    make_account(env, "a1", pools=("workers",), grants=WGRANT("p1"),
                 capacity=2)
    make_task(env, "t-default", selector=pool("workers"),
              project_id="p1")

    res = _dispatch(env, policy)
    assert res["p1"]["waiting"] == [("t-default", "spend-refused")]
    assert _all_spend_decisions(env) == []
    assert _notifications(env) == []


def test_free_model_recorded_spend_over_limit_escalates(env):
    """Recorded USD over the (default zero) owner limit refuses even a
    free dispatch — that IS genuine spend over the owner limit and
    reaches the owner once."""
    policy = _load(env, NO_ROUTE)
    make_account(env, "a1", pools=("workers",), grants=WGRANT("p1"),
                 capacity=2)
    env.conn.execute(
        "INSERT INTO usage_records (record_id, account_id, attempt_id,"
        " project_id, kind, units, recorded_at) VALUES"
        " ('u1','a1',NULL,'p1','usd',5,0)")
    make_task(env, "t-free", selector=pool("workers"), project_id="p1")

    res = _dispatch(env, policy)
    assert res["p1"]["waiting"] == [("t-free", "spend-refused")]
    (q,) = _questions(env)
    payload = json.loads(_notifications(env)[0]["payload"])
    assert payload["projected_spend_usd"] == 5
    assert payload["limit_usd"] == 0
    assert payload["question_id"] == q["question_id"]


def test_two_projects_independent_limits(env, capsys):
    """Per-project DB limits gate independently: p1 refused over its
    owner limit 5 escalates scoped to p1; p2 launches since 6 is under
    both its owner limit 20 and the policy cap 10."""
    policy = _load(env, BASE)                    # policy 10, est 6
    make_account(env, "a1", pools=("workers",), grants=WGRANT("p1"),
                 capacity=1)
    make_account(env, "a2", pools=("workers",), grants=WGRANT("p2"),
                 capacity=1)
    make_task(env, "t1", selector=pool("workers"), project_id="p1")
    make_task(env, "t2", selector=pool("workers"), project_id="p2")
    _set_limit(env, "p1", 5)
    _set_limit(env, "p2", 20)
    capsys.readouterr()

    res = _dispatch(env, policy)
    assert res["p1"]["launched"] == []
    assert res["p1"]["waiting"] == [("t1", "spend-refused")]
    assert len(res["p2"]["launched"]) == 1

    (q,) = _questions(env, "p1")
    assert _questions(env, "p2") == []
    assert cli.main(["--data-dir", env.data_dir, "owner", "questions",
                     "--project", "p2"]) == 0
    assert json.loads(capsys.readouterr().out) == []
    assert cli.main(["--data-dir", env.data_dir, "owner", "questions",
                     "--project", "p1"]) == 0
    listed = json.loads(capsys.readouterr().out)
    assert [r["question_id"] for r in listed] == [q["question_id"]]


def test_owner_answer_does_not_authorize_spend(env, capsys):
    """Answering the owner question never authorizes spend: the next
    pass still refuses, identical evidence raises no second question,
    and only an explicit set-spend-limit unblocks the dispatch."""
    policy = _load(env, BASE)
    make_account(env, "a1", pools=("workers",), grants=WGRANT("p1"),
                 capacity=2)
    make_task(env, "t-paid", selector=pool("workers"), project_id="p1")
    _set_limit(env, "p1", 5)

    res = _dispatch(env, policy)
    assert res["p1"]["waiting"] == [("t-paid", "spend-refused")]
    (q,) = _questions(env)
    decisions.answer(env.conn, q["question_id"], text="approved",
                     answered_by="owner", now=env.clock.now())

    res2 = _dispatch(env, policy)
    assert res2["p1"]["launched"] == []
    assert res2["p1"]["waiting"] == [("t-paid", "spend-refused")]
    assert len(_all_spend_decisions(env)) == 1

    _set_limit(env, "p1", 20)
    capsys.readouterr()
    res3 = _dispatch(env, policy)
    assert len(res3["p1"]["launched"]) == 1


def test_answer_leaves_unrelated_waiting_task(env):
    """Answering the spend question resumes only its own affected
    task: an unrelated task held 'waiting' by a different open owner
    question is untouched."""
    policy = _load(env, BASE)
    make_account(env, "a1", pools=("workers",), grants=WGRANT("p1"),
                 capacity=2)
    make_task(env, "t-held", selector=pool("workers"), project_id="p1")
    make_task(env, "t-paid", selector=pool("workers"), project_id="p1")
    decisions.ask(env.conn, project_id="p1",
                  decision_class="design_flaw", owner="owner",
                  affected_tasks=("t-held",), now=env.clock.now())
    assert task_row(env, "t-held")["status"] == "waiting"
    _set_limit(env, "p1", 5)

    res = _dispatch(env, policy)
    assert res["p1"]["waiting"] == [("t-paid", "spend-refused")]
    (q,) = _questions(env)
    decisions.answer(env.conn, q["question_id"], text="hold",
                     answered_by="owner", now=env.clock.now())
    # the spend answer cannot resume the design-held task
    assert task_row(env, "t-held")["status"] == "waiting"


def test_spend_answer_keeps_independently_waiting_revision(env):
    """M6C-SPEND-F4 (D-99): a spend question's single subject is the
    refused dispatch — it binds no revision. r1 of the same task was
    already waiting under no open hold, so answering the spend
    question must leave it waiting instead of releasing a revision
    the question never held; the refused current revision r2 stays
    eligible for the next pass."""
    policy = _load(env, BASE)
    make_account(env, "a1", pools=("workers",), grants=WGRANT("p1"),
                 capacity=2)
    make_task(env, "t", selector=pool("workers"), project_id="p1")
    env.conn.execute(
        "UPDATE tasks SET status='waiting' WHERE task_id='t'"
        " AND task_revision=1")
    env.conn.execute(
        "INSERT INTO tasks (task_id, task_revision, project_id,"
        " goal_revision, milestone_revision, outcome_id, role, backend,"
        " base_sha, allowed_paths, mandatory_checks, dependencies,"
        " criterion_ids, account_selector, status, created_at)"
        " VALUES ('t', 2, 'p1', 'G1', 'M1', 'O1', 'worker', 'fake',"
        " NULL, '[]', '[]', '[]', '[]', ?, 'eligible', '0')",
        (json.dumps(pool("workers")),))
    _set_limit(env, "p1", 5)

    res = _dispatch(env, policy)
    assert res["p1"]["waiting"] == [("t", "spend-refused")]
    (q,) = _questions(env)
    # D-99: exactly one fixed subject — the refused dispatch itself,
    # recorded as a single scalar id, never a revision set
    payload = json.loads(env.conn.execute(
        "SELECT payload FROM events WHERE kind='decision.asked'"
        " AND json_extract(payload,'$.question_id')=?",
        (q["question_id"],)).fetchone()["payload"])
    assert payload["subject"]["kind"] == "dispatch"
    assert isinstance(payload["subject"]["id"], str)
    decisions.answer(env.conn, q["question_id"], text="ok",
                     answered_by="owner", now=env.clock.now())
    assert dict(env.conn.execute(
        "SELECT task_revision, status FROM tasks WHERE task_id='t'")
        .fetchall()) == {1: 'waiting', 2: 'eligible'}
    assert env.conn.execute(
        "SELECT status FROM decisions WHERE question_id=?",
        (q["question_id"],)).fetchone()[0] == "answered"


def test_consumed_binding_never_rearms_on_later_wait(env):
    """D-105/D-106: a design-flaw question's release authority is
    consumed by the hold generation it released. r1 is bound,
    released, then superseded by r2 and waits again under a later,
    unrelated wait — the historical answered binding must not release
    it: neither the spend answer (whose subject is its dispatch) nor
    an unbound legacy answer re-arms it, and the spend-refused current
    revision r2 stays eligible for the next pass."""
    policy = _load(env, BASE)
    make_account(env, "a1", pools=("workers",), grants=WGRANT("p1"),
                 capacity=2)
    make_task(env, "t", selector=pool("workers"), project_id="p1")
    q = decisions.ask(env.conn, project_id="p1",
                      decision_class="design_flaw", owner="o",
                      affected_tasks=["t"], now=env.clock.now())
    decisions.answer(env.conn, q, text="ok", answered_by="owner",
                     now=env.clock.now())
    assert dict(env.conn.execute(
        "SELECT task_revision, status FROM tasks WHERE task_id='t'")
        .fetchall()) == {1: 'eligible'}
    # r2 supersedes the released r1; a later, unrelated wait parks the
    # superseded r1 — bound to nothing, and r2 is the paid dispatch the
    # gate refuses
    env.conn.execute(
        "INSERT INTO tasks (task_id, task_revision, project_id,"
        " goal_revision, milestone_revision, outcome_id, role, backend,"
        " base_sha, allowed_paths, mandatory_checks, dependencies,"
        " criterion_ids, account_selector, status, created_at)"
        " VALUES ('t', 2, 'p1', 'G1', 'M1', 'O1', 'worker', 'fake',"
        " NULL, '[]', '[]', '[]', '[]', ?, 'eligible', '0')",
        (json.dumps(pool("workers")),))
    env.conn.execute(
        "UPDATE tasks SET status='waiting' WHERE task_id='t'"
        " AND task_revision=1")
    _set_limit(env, "p1", 5)
    res = _dispatch(env, policy)
    assert res["p1"]["waiting"] == [("t", "spend-refused")]
    (sq,) = _questions(env)
    decisions.answer(env.conn, sq["question_id"], text="ok",
                     answered_by="owner", now=env.clock.now())
    revs = dict(env.conn.execute(
        "SELECT task_revision, status FROM tasks WHERE task_id='t'")
        .fetchall())
    assert revs == {1: 'waiting', 2: 'eligible'}
    # an unbound legacy answer does not re-arm the spent binding
    env.conn.execute(
        "INSERT INTO decisions (question_id, project_id,"
        " decision_class, owner, affected_tasks, status, created_at)"
        " VALUES ('Q-legacy', 'p1', 'design_flaw', 'o', '[\"t\"]',"
        " 'open', '1')")
    decisions.answer(env.conn, 'Q-legacy', text='ok',
                     answered_by='owner', now=env.clock.now())
    revs = dict(env.conn.execute(
        "SELECT task_revision, status FROM tasks WHERE task_id='t'")
        .fetchall())
    assert revs == {1: 'waiting', 2: 'eligible'}


def test_notification_retry_after_sink_failure(env):
    """A failing command sink leaves the question pending with its
    error recorded; once the sink recovers, the next retry delivers
    it — the notification is never lost."""
    calls = env.tmp_path / "calls.jsonl"
    flag = env.tmp_path / "ok"
    script = env.tmp_path / "sink.py"
    script.write_text(
        "import json, pathlib, sys\n"
        f"if not pathlib.Path({str(flag)!r}).exists():\n"
        "    sys.exit(1)\n"
        f"pathlib.Path({str(calls)!r}).open('a').write(sys.stdin.read())\n")
    policy = _load(env, BASE)
    make_account(env, "a1", pools=("workers",), grants=WGRANT("p1"),
                 capacity=2)
    make_task(env, "t-paid", selector=pool("workers"), project_id="p1")
    env.conn.execute(
        "UPDATE projects SET policy=? WHERE project_id='p1'",
        (json.dumps({"notification_command":
                     [sys.executable, str(script)],
                     "notification_timeout_s": 30}),))
    _set_limit(env, "p1", 5)

    res = _dispatch(env, policy)
    assert res["p1"]["waiting"] == [("t-paid", "spend-refused")]
    (q,) = _questions(env)
    (n,) = _notifications(env)
    assert n["status"] == "pending" and n["last_error"]
    assert not calls.exists()

    flag.touch()
    notify.retry(env.conn, now=env.clock.now())
    (n2,) = _notifications(env)
    assert n2["status"] == "delivered" and n2["attempts"] == 2
    assert json.loads(calls.read_text().splitlines()[0])[
        "question_id"] == q["question_id"]


def test_concurrent_passes_raise_one_question(env):
    """Two serialized dispatch passes on separate connections observe
    the same refusal but commit exactly one deduplicated question."""
    policy = _load(env, BASE)
    make_account(env, "a1", pools=("workers",), grants=WGRANT("p1"),
                 capacity=2)
    make_task(env, "t-paid", selector=pool("workers"), project_id="p1")
    _set_limit(env, "p1", 5)

    def run(_):
        conn = connect(env.data_dir)
        return scheduler.dispatch_pass_all(
            conn, {"fake": env.runner}, now=env.clock.now(),
            policy=policy)

    with ThreadPoolExecutor(max_workers=2) as ex:
        results = list(ex.map(run, range(2)))

    for res in results:
        assert res["p1"]["launched"] == []
        assert res["p1"]["waiting"] == [("t-paid", "spend-refused")]
    assert len(_questions(env)) == 1
    assert len(_notifications(env)) == 1
    assert len(_outbox(env)) == 1


def test_dispatch_without_policy_enforces_both_limits(env):
    """M6C-SPEND/F1 (D-92): a policy=None dispatch — the public
    no-policy entry — must not bypass the spend gates. It enforces the
    packaged default policy (the same default `run start` and the
    autopilot document) plus the owner-facing DB limit: a declared
    paid model over the default zero limits is refused and escalates;
    a model-less task still launches under the declared free
    'backend-default' classification."""
    make_account(env, "a1", pools=("workers",), grants=WGRANT("p1"),
                 capacity=3)
    scheduler.ensure_worker_slots(env.conn, 3)
    make_task(env, "t-free", selector=pool("workers"), project_id="p1")
    make_task(env, "t-paid",
              selector={**pool("workers"),
                        "model": "swe-2-high-lightning",
                        "est_usd": 6}, project_id="p1")

    res = scheduler.dispatch_pass(
        env.conn, "p1", {"fake": env.runner}, now=env.clock.now())
    assert len(res["launched"]) == 1
    assert res["waiting"] == [("t-paid", "spend-refused")]
    assert task_row(env, "t-paid")["status"] == "eligible"
    (q,) = _questions(env)
    payload = json.loads(_notifications(env)[0]["payload"])
    assert payload["question_id"] == q["question_id"]
    assert payload["class"] == "spend_over_limit"
    assert payload["limit_usd"] == 0
    assert payload["projected_spend_usd"] == 6


def test_invalid_estimate_refused_without_aborting_pass(env):
    """M6C-SPEND/F3 (D-92): a malformed selector est_usd fails closed
    as 'spend-refused' — it cannot escape the dispatch pass as an
    exception, block an unrelated project's dispatch, or raise an
    owner question (there is no approvable amount)."""
    policy = _load(env, NO_ROUTE)
    make_account(env, "a1", pools=("workers",), grants=WGRANT("p1"),
                 capacity=1)
    make_account(env, "a2", pools=("w2",), grants=WGRANT("p2"),
                 capacity=1)
    make_task(env, "t-bad",
              selector={**pool("workers"), "model": "paid-1",
                        "est_usd": "six"}, project_id="p1")
    make_task(env, "t-bool",
              selector={**pool("workers"), "model": "paid-1",
                        "est_usd": True}, project_id="p1")
    make_task(env, "t-good", selector=pool("w2"), project_id="p2")

    res = _dispatch(env, policy)
    assert sorted(res["p1"]["waiting"]) == [
        ("t-bad", "spend-refused"), ("t-bool", "spend-refused")]
    assert task_row(env, "t-bad")["status"] == "eligible"
    assert task_row(env, "t-bool")["status"] == "eligible"
    assert len(res["p2"]["launched"]) == 1
    assert _all_spend_decisions(env) == []
    assert _notifications(env) == []


def test_overlapping_questions_answer_design_first_releases(env):
    """M6C-SPEND/F2 (D-92): a scheduler spend question is bound to the
    revisions it actually holds — none, since the refusal leaves the
    task eligible — so an overlapping bound owner question answered
    first releases its own held revisions normally, and the later
    spend answer strands nothing."""
    policy = _load(env, BASE)
    make_account(env, "a1", pools=("workers",), grants=WGRANT("p1"),
                 capacity=2)
    make_task(env, "t-paid", selector=pool("workers"), project_id="p1")
    _set_limit(env, "p1", 5)

    res = _dispatch(env, policy)
    assert res["p1"]["waiting"] == [("t-paid", "spend-refused")]
    (q_spend,) = _questions(env)
    # a second owner question parks the same task (joint custody)
    q_design = decisions.ask(
        env.conn, project_id="p1", decision_class="design_flaw",
        owner="owner", affected_tasks=("t-paid",), now=env.clock.now())
    assert task_row(env, "t-paid")["status"] == "waiting"

    # answering the design question first must release the revision it
    # held — the unbound spend question must not read as holding it
    decisions.answer(env.conn, q_design, text="fixed",
                     answered_by="owner", now=env.clock.now())
    assert task_row(env, "t-paid")["status"] == "eligible"
    decisions.answer(env.conn, q_spend["question_id"], text="ok",
                     answered_by="owner", now=env.clock.now())
    assert task_row(env, "t-paid")["status"] == "eligible"


def test_overlapping_questions_answer_spend_first_no_release(env):
    """M6C-SPEND/F2 (D-92): the mirrored order — answering the spend
    question first releases nothing it never held (the task stays
    parked under the still-open design question), and the design
    answer then releases it. No order strands or prematurely frees a
    revision."""
    policy = _load(env, BASE)
    make_account(env, "a1", pools=("workers",), grants=WGRANT("p1"),
                 capacity=2)
    make_task(env, "t-paid", selector=pool("workers"), project_id="p1")
    _set_limit(env, "p1", 5)

    res = _dispatch(env, policy)
    assert res["p1"]["waiting"] == [("t-paid", "spend-refused")]
    (q_spend,) = _questions(env)
    q_design = decisions.ask(
        env.conn, project_id="p1", decision_class="design_flaw",
        owner="owner", affected_tasks=("t-paid",), now=env.clock.now())
    assert task_row(env, "t-paid")["status"] == "waiting"

    decisions.answer(env.conn, q_spend["question_id"], text="ok",
                     answered_by="owner", now=env.clock.now())
    # the design hold survives — the spend answer cannot free it early
    assert task_row(env, "t-paid")["status"] == "waiting"
    decisions.answer(env.conn, q_design, text="fixed",
                     answered_by="owner", now=env.clock.now())
    assert task_row(env, "t-paid")["status"] == "eligible"
