import pytest

from scopepilot import decisions, scheduler
from scopepilot.db import connect, migrate
from scopepilot.clock import FakeClock
from scopepilot.errors import Conflict
from helpers import (attempt_row, exact, free_account_slots, make_account,
                     make_task, task_row)

pytestmark = pytest.mark.unit

GRANT = ("p1", "worker", "fake")


def _running_attempt(env):
    out = scheduler.dispatch_pass(env.conn, "p1", {"fake": env.runner},
                                  now=env.clock.now())
    return out["launched"][0]


def test_u3_decision_pause_releases_slot_and_resumes(env):
    """Hold the slot until termination is proven; resume on the answer."""
    make_account(env, "acc-a", grants=[GRANT], capacity=1)
    make_task(env, "t1", selector=exact("acc-a"))
    make_task(env, "t2", selector=exact("acc-a"))
    att = _running_attempt(env)

    qid = decisions.ask(env.conn, project_id="p1", decision_class="design_flaw",
                        owner="boss", affected_tasks=["t1"],
                        now=env.clock.now())
    assert attempt_row(env, att)["state"] == "quarantined"
    assert task_row(env, "t1")["status"] == "waiting"
    assert free_account_slots(env, "acc-a") == 0

    reconciled = scheduler.reconcile(env.conn, {"fake": env.runner},
                                     now=env.clock.now(), project_id="p1")
    assert att in reconciled["released"]
    assert attempt_row(env, att)["state"] == "stopped"
    assert task_row(env, "t1")["status"] == "waiting"
    assert free_account_slots(env, "acc-a") == 1

    # t2 (independent) can now take the same account — anti-stall
    out = scheduler.dispatch_pass(env.conn, "p1", {"fake": env.runner},
                                  now=env.clock.now())
    assert len(out["launched"]) == 1
    assert attempt_row(env, out["launched"][0])["task_id"] == "t2"

    # old fence fails on late submission
    from scopepilot.errors import FenceError
    with pytest.raises(FenceError):
        scheduler.submit_candidate(
            env.conn, attempt_id=att, candidate_sha="0" * 40,
            idempotency_key="late", now=env.clock.now())

    decisions.answer(env.conn, qid, text="keep single-user scope",
                     answered_by="boss", now=env.clock.now())
    assert task_row(env, "t1")["status"] == "eligible"


def test_u3_deadline_default_persists_across_restart(env):
    make_account(env, "acc-a", grants=[GRANT])
    make_task(env, "t1", selector=exact("acc-a"))
    qid = decisions.ask(
        env.conn, project_id="p1", decision_class="technical", owner="arch",
        deadline=env.clock.now() + 30, default_action="use-sqlite",
        default_authorized=True, affected_tasks=["t1"], now=env.clock.now())
    env.conn.close()

    conn2 = connect(env.data_dir)
    clock2 = FakeClock(env.clock.now() + 31)
    applied = decisions.apply_due_defaults(conn2, now=clock2.now())
    assert applied == []
    q = conn2.execute("SELECT * FROM decisions WHERE question_id=?",
                      (qid,)).fetchone()
    assert q["status"] == "defaulted"
    assert q["answer"] == "use-sqlite"
    assert q["answered_by"] == "coordinator"
    # late answers cannot reopen a resolved decision
    with pytest.raises(Conflict):
        decisions.answer(conn2, qid, text="too late", answered_by="boss",
                         now=clock2.now())


def test_u3_unauthorized_default_never_fires(env):
    make_account(env, "acc-a", grants=[GRANT])
    make_task(env, "t1", selector=exact("acc-a"))
    decisions.ask(env.conn, project_id="p1", decision_class="design_flaw",
                  owner="boss", deadline=env.clock.now() + 30,
                  default_action="ship-it", default_authorized=False,
                  affected_tasks=["t1"], now=env.clock.now())
    env.clock.advance(31)
    assert decisions.apply_due_defaults(env.conn, now=env.clock.now()) == []
    assert task_row(env, "t1")["status"] == "waiting"   # still held


def test_u3_review_retry_allowance_exhausts(env):
    """One fresh retry for an inconclusive review; the second is rejected."""
    make_account(env, "acc-a", grants=[GRANT])
    make_task(env, "t1", selector=exact("acc-a"), criteria=["AC-1"])
    att = _running_attempt(env)
    scheduler.submit_candidate(env.conn, attempt_id=att,
                               candidate_sha="0" * 40,
                               idempotency_key="s1", now=env.clock.now())
    env.conn.execute("UPDATE tasks SET status='verified' WHERE task_id='t1'")
    kwargs = dict(review_job_id="R", gate="task", project_id="p1",
                  subject_revision="t1-r1", criteria_revision="1",
                  candidate_sha="0" * 40, now=env.clock.now())
    from scopepilot import gates
    gates.record_verdict(env.conn, verdict="INCONCLUSIVE", **kwargs)
    with pytest.raises(Conflict, match="allowance exhausted"):
        gates.record_verdict(env.conn, verdict="INCONCLUSIVE", **kwargs)
