"""M5M-FAIR: F3 fair-share pools are keyed by the underlying account —
an exact selector on account A and a named pool containing A contend
for the same acct:A key, and service is charged on the account the
grant actually drew from. F12: scheduler.reconcile runs the overdue
deadline check before returning (D-46).

Every scenario drives the real DB, scheduler and a FakeRunner over real
transactions; nothing in scheduler.py is stubbed.
"""

import json

import pytest

from scopepilot import scheduler
from scopepilot.db import tx
from scopepilot.policy import load_policy
from helpers import (attempt_row, exact, make_account, make_task, pool,
                     task_row)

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
free-1 = { paid = false }
paid-1 = { paid = true }
"""


def _load(tmp_path, text):
    p = tmp_path / "policy-fair.toml"
    p.write_text(text)
    return load_policy(p)


def _complete_and_recycle(conn, att_id):
    """Resolve a running attempt and return its task to 'eligible', so
    the same task offers work again next dispatch round."""
    with tx(conn):
        conn.execute(
            "UPDATE attempts SET state='completed' WHERE attempt_id=?",
            (att_id,))
        scheduler.release_slots(conn, att_id)
        conn.execute(
            "UPDATE tasks SET status='eligible' WHERE task_id=("
            " SELECT task_id FROM attempts WHERE attempt_id=?)",
            (att_id,))


def _fair_rows(env):
    return {(r["project_id"], r["pool"]): r["seconds"]
            for r in env.conn.execute(
                "SELECT project_id, pool, seconds"
                " FROM fair_share_service")}


# ------------------------------------------------------------------- F3


def test_f3_exact_and_named_pool_contend_for_same_account(env):
    """F3: an exact selector on account A and a named pool containing A
    contend for the same acct:A key. Two equal-priority projects share
    the account's single slot — the pool member is a critic account so
    the worker-slot pool is NOT the shared resource — and over repeated
    sequential dispatch rounds both projects win service (no lexical
    sweep) with fair_share_service accruing on acct:A for BOTH."""
    policy = _load(env.tmp_path, BASE)
    make_account(env, "acctA", pools=("shared",),
                 grants=(("pa", "worker", "fake"),
                         ("pb", "critic", "fake")),
                 capacity=1)
    # pa demands acct:acctA exactly; pb demands it through the named
    # pool's membership. Roles differ, so 'worker' is demanded by pa
    # alone and cannot arbitrate the tie — only acct:acctA is contended.
    make_task(env, "t-pa", selector=exact("acctA"), project_id="pa")
    make_task(env, "t-pb", selector=pool("shared"), project_id="pb",
              role="critic")

    winners = []
    for i in range(6):
        res = scheduler.dispatch_pass_all(
            env.conn, {"fake": env.runner}, now=env.clock.now(),
            policy=policy)
        won = [pid for pid in ("pa", "pb") if res[pid]["launched"]]
        assert len(won) == 1, f"round {i}: {res}"
        winners.append(won[0])
        _complete_and_recycle(env.conn, res[won[0]]["launched"][0])

    # equal weights: strict alternation, the lexical-first project does
    # not sweep every round the way zero-service ties would let it
    assert winners == ["pa", "pb", "pa", "pb", "pa", "pb"]
    assert _fair_rows(env) == {
        ("pa", "acct:acctA"): 3.0, ("pb", "acct:acctA"): 3.0}


def test_f3_service_charged_on_granted_account_only(env):
    """F3: service is charged on the account the grant ACTUALLY drew
    from, not every member a named pool demanded. Both projects demand
    the same pool {acctA, acctB} (both keys contended), but pa's grant
    can only land on acctB and pb's only on acctA — each accrues exactly
    its granted acct:<id>."""
    policy = _load(env.tmp_path, BASE)
    make_account(env, "acctA", pools=("shared",),
                 grants=(("pb", "critic", "fake"),))
    make_account(env, "acctB", pools=("shared",),
                 grants=(("pa", "critic", "fake"),))
    make_task(env, "t-pa1", selector=pool("shared"), project_id="pa",
              role="critic")
    make_task(env, "t-pa2", selector=pool("shared"), project_id="pa",
              role="critic")
    make_task(env, "t-pb", selector=pool("shared"), project_id="pb",
              role="critic")

    res = scheduler.dispatch_pass_all(
        env.conn, {"fake": env.runner}, now=env.clock.now(),
        policy=policy)
    # pa's first task wins the lexical tie and draws acctB (its only
    # eligible member); pa's second task keeps demanding both members,
    # so pb's grant — which draws acctA — is still contended
    (att_a,) = res["pa"]["launched"]
    (att_b,) = res["pb"]["launched"]
    assert attempt_row(env, att_a)["account_id"] == "acctB"
    assert attempt_row(env, att_b)["account_id"] == "acctA"
    # charged where the grant drew — no acct:acctA row for pa, no
    # acct:acctB row for pb, no acct-pool aggregate rows
    assert _fair_rows(env) == {
        ("pa", "acct:acctB"): 1.0, ("pb", "acct:acctA"): 1.0}


# ------------------------------------------------------------------ F12


def test_f12_direct_reconcile_extends_lapsed_deadline_once(env):
    """F12/D-46: a direct scheduler.reconcile runs the overdue check
    before returning — a reserved attempt reattached on runner evidence
    whose authorized deadline lapsed during the outage is extended ONCE
    inside reconcile (bounded 2x cap), and a second reconcile does not
    double-apply."""
    make_account(env, "acctA", grants=(("p1", "worker", "fake"),),
                 capacity=1)
    make_task(env, "t0", selector=exact("acctA"), project_id="p1")
    with tx(env.conn):
        att, reason = scheduler.reserve(
            env.conn, task_row(env, "t0"), now=env.clock.now())
    assert att is not None, reason
    env.runner.start({"attempt_id": att["attempt_id"]})

    now = env.clock.now()
    # deadline lapsed by 1s: created=now-20, deadline=now-1 (duration 19)
    env.conn.execute(
        "UPDATE attempts SET created_at=?, deadline_at=?, updated_at=?"
        " WHERE attempt_id=?",
        (now - 20, now - 1, now, att["attempt_id"]))
    env.conn.commit()

    rep = scheduler.reconcile(env.conn, {"fake": env.runner}, now=now)
    assert rep["reattached"] == [att["attempt_id"]]
    assert len(rep["defaults_applied"]) == 1
    dec = env.conn.execute(
        "SELECT authority_ref, answer FROM decisions WHERE question_id=?",
        (rep["defaults_applied"][0],)).fetchone()
    assert dict(dec) == {"authority_ref": "deadline-extend:t0",
                         "answer": "extend"}
    att2 = attempt_row(env, att["attempt_id"])
    assert att2["state"] == "running"
    # bounded extension: min(now + 19, created + 2*19) = now + 18
    assert float(att2["deadline_at"]) == now + 18
    # the enforcement is durable evidence: one decision + one event
    assert env.conn.execute(
        "SELECT COUNT(*) FROM events WHERE kind='decision.defaulted'"
        " AND payload LIKE ?", (f"%{att['attempt_id']}%",)
    ).fetchone()[0] == 1

    # a second reconcile neither re-resolves nor double-applies
    rep2 = scheduler.reconcile(env.conn, {"fake": env.runner}, now=now)
    assert rep2["reattached"] == []
    assert rep2["defaults_applied"] == []
    assert float(attempt_row(env, att["attempt_id"])
                 ["deadline_at"]) == now + 18
    assert env.conn.execute(
        "SELECT COUNT(*) FROM decisions"
        " WHERE authority_ref LIKE 'deadline-%:t0%'").fetchone()[0] == 1


def test_f12_direct_reconcile_past_cap_closes(env):
    """F12/D-46 second half: when the lapsed deadline is already past
    the bounded extension cap (created + 2*duration <= now), reconcile
    reattaches on runner evidence and then closes and quarantines the
    attempt inside the same call — no silent renewal."""
    make_account(env, "acctA", grants=(("p1", "worker", "fake"),),
                 capacity=1)
    make_task(env, "t0", selector=exact("acctA"), project_id="p1")
    with tx(env.conn):
        att, reason = scheduler.reserve(
            env.conn, task_row(env, "t0"), now=env.clock.now())
    assert att is not None, reason
    env.runner.start({"attempt_id": att["attempt_id"]})

    now = env.clock.now()
    # duration 5s ended 15s ago; cap created+2*5 = now-10 < now
    env.conn.execute(
        "UPDATE attempts SET created_at=?, deadline_at=?, updated_at=?"
        " WHERE attempt_id=?",
        (now - 20, now - 15, now, att["attempt_id"]))
    env.conn.commit()

    rep = scheduler.reconcile(env.conn, {"fake": env.runner}, now=now)
    assert rep["reattached"] == [att["attempt_id"]]
    assert len(rep["defaults_applied"]) == 1
    dec = env.conn.execute(
        "SELECT authority_ref, answer FROM decisions WHERE question_id=?",
        (rep["defaults_applied"][0],)).fetchone()
    assert dict(dec) == {"authority_ref":
                         f"deadline-close:t0:{att['attempt_id']}",
                         "answer": "close"}
    att2 = attempt_row(env, att["attempt_id"])
    assert att2["state"] == "quarantined"
    assert float(att2["deadline_at"]) == now - 15   # never rewritten
    assert task_row(env, "t0")["status"] == "closed"

    rep2 = scheduler.reconcile(env.conn, {"fake": env.runner}, now=now)
    assert rep2["defaults_applied"] == []
    assert env.conn.execute(
        "SELECT COUNT(*) FROM decisions"
        " WHERE authority_ref LIKE 'deadline-%:t0%'").fetchone()[0] == 1


# ---------------------------------------------------------------- F13
# Focused unit-level regression coverage of the F3/F12 semantics: the
# account-keyed pool expansion, the drawn-set construction and
# reconcile's defaults_applied surface — each of these fails if the
# F3/F12 code is removed. (This module's default mark is integration;
# the unit tests opt out per-test, as in test_m5_spend.py.)


@pytest.mark.unit
def test_unit_task_pools_named_pool_expands_to_member_accounts(env):
    """F3 unit slice: a mode=='pool' selector expands to acct:<member>
    for EVERY member of the named pool — no acct-pool: key remains —
    while an exact selector still maps to its acct:<id>."""
    make_account(env, "acctA", pools=("shared",))
    make_account(env, "acctB", pools=("shared", "other"))
    make_account(env, "acctC", pools=("other",))
    pool_task = {"role": "worker",
                 "account_selector": json.dumps(pool("shared"))}
    got = scheduler._task_pools(env.conn, pool_task)
    assert got == {"worker", "acct:acctA", "acct:acctB"}
    assert not any(key.startswith("acct-pool:") for key in got)
    exact_task = {"role": "critic",
                  "account_selector": json.dumps(exact("acctC"))}
    assert scheduler._task_pools(env.conn, exact_task) == {"acct:acctC"}


@pytest.mark.unit
def test_unit_drawn_pools_charges_granted_account_only():
    """F3 unit slice: the charge set is the granted acct:<id> (plus
    'worker' for worker roles), never every demanded pool member — a
    grant that drew account B can never accrue acct:A."""
    worker_task = {"role": "worker"}
    assert scheduler._drawn_pools(
        worker_task, {"account_id": "acctB"}) == {
        "acct:acctB", "worker"}
    critic_task = {"role": "critic"}
    assert scheduler._drawn_pools(
        critic_task, {"account_id": "acctB"}) == {"acct:acctB"}
    # a grant bound to no account charges no account pool at all
    assert scheduler._drawn_pools(
        critic_task, {"account_id": None}) == set()


def test_reconcile_now_none_skips_enforcement_then_idempotent(env):
    """F12 integration slice: reconcile's report carries
    defaults_applied; with now=None it is empty and no enforcement
    runs (deadline left untouched, no decision rows); with a clock it
    applies once and a second reconcile does not double-apply."""
    make_account(env, "acctA", grants=(("p1", "worker", "fake"),),
                 capacity=1)
    make_task(env, "t0", selector=exact("acctA"), project_id="p1")
    with tx(env.conn):
        att, reason = scheduler.reserve(
            env.conn, task_row(env, "t0"), now=env.clock.now())
    assert att is not None, reason
    env.runner.start({"attempt_id": att["attempt_id"]})
    now = env.clock.now()
    # deadline lapsed by 1s (duration 19)
    env.conn.execute(
        "UPDATE attempts SET created_at=?, deadline_at=? "
        "WHERE attempt_id=?", (now - 20, now - 1, att["attempt_id"]))
    env.conn.commit()

    rep = scheduler.reconcile(env.conn, {"fake": env.runner}, now=None)
    assert rep["reattached"] == [att["attempt_id"]]
    assert rep["defaults_applied"] == []
    assert float(attempt_row(env, att["attempt_id"])
                 ["deadline_at"]) == now - 1
    assert env.conn.execute(
        "SELECT COUNT(*) FROM decisions").fetchone()[0] == 0

    rep2 = scheduler.reconcile(env.conn, {"fake": env.runner}, now=now)
    assert len(rep2["defaults_applied"]) == 1
    rep3 = scheduler.reconcile(env.conn, {"fake": env.runner}, now=now)
    assert rep3["defaults_applied"] == []
    assert env.conn.execute(
        "SELECT COUNT(*) FROM decisions"
        " WHERE authority_ref LIKE 'deadline-%:t0%'").fetchone()[0] == 1


@pytest.mark.unit
def test_unit_reconcile_defaults_gate(tmp_path, monkeypatch):
    """F12 unit slice, independent of the e2e env fixture: reconcile
    delegates deadline enforcement to decisions.apply_due_defaults ONLY
    when now is not None, reports its returned ids under
    'defaults_applied', and a repeated call delegates again (the engine
    itself is idempotent — covered by the deadline tests). Fails
    without the fix: no delegation happens and the report key is
    absent."""
    from scopepilot import decisions
    from scopepilot.db import connect, migrate

    conn = connect(str(tmp_path / "data"))
    migrate(conn)
    calls = []

    def spy(conn_, *, now=None, project_id=None):
        calls.append({"now": now, "project_id": project_id})
        return ["q-1"] if len(calls) == 1 else ["q-2"]

    monkeypatch.setattr(decisions, "apply_due_defaults", spy)

    rep = scheduler.reconcile(conn, {}, now=None)
    assert rep["defaults_applied"] == []
    assert calls == []

    rep2 = scheduler.reconcile(conn, {}, now=123.0, project_id="p1")
    assert rep2["defaults_applied"] == ["q-1"]
    assert calls == [{"now": 123.0, "project_id": "p1"}]

    rep3 = scheduler.reconcile(conn, {}, now=124.0, project_id="p1")
    assert rep3["defaults_applied"] == ["q-2"]
    assert calls[-1] == {"now": 124.0, "project_id": "p1"}
