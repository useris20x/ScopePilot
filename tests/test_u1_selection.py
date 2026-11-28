import pytest

from scopepilot import accounts, scheduler
from scopepilot.db import tx
from helpers import (attempt_row, exact, free_account_slots,
                            make_account, make_task, pool, task_row)

pytestmark = pytest.mark.unit

GRANT = ("p1", "worker", "fake")


def test_exact_selector_dispatches_named_account(env):
    make_account(env, "acc-a", grants=[GRANT])
    make_task(env, "t1", selector=exact("acc-a"))
    out = scheduler.dispatch_pass(env.conn, "p1", {"fake": env.runner},
                                  now=env.clock.now())
    assert len(out["launched"]) == 1
    att = attempt_row(env, out["launched"][0])
    assert att["account_id"] == "acc-a"
    assert att["state"] == "running"
    assert att["external_handle"] == f"fake-{att['attempt_id']}"
    assert task_row(env, "t1")["status"] == "in_progress"


def test_exact_selector_never_falls_back(env):
    make_account(env, "acc-a", grants=[GRANT])          # capacity 1
    make_account(env, "acc-b", grants=[GRANT])          # free, but not asked
    make_task(env, "t1", selector=exact("acc-a"))
    make_task(env, "t2", selector=exact("acc-a"))       # second needs acc-a
    out = scheduler.dispatch_pass(env.conn, "p1", {"fake": env.runner},
                                  now=env.clock.now())
    assert len(out["launched"]) == 1
    assert out["waiting"] == [("t2", "capacity-full")]
    assert free_account_slots(env, "acc-b") == 1        # untouched


def test_pool_selector_picks_free_member_stable_tiebreak(env):
    make_account(env, "acc-a", pools=["w"], grants=[GRANT])
    make_account(env, "acc-b", pools=["w"], grants=[GRANT])
    make_task(env, "t1", selector=pool("w"))
    make_task(env, "t2", selector=pool("w"))
    make_task(env, "t3", selector=pool("w"))
    out = scheduler.dispatch_pass(env.conn, "p1", {"fake": env.runner},
                                  now=env.clock.now())
    assert len(out["launched"]) == 2
    accounts_used = sorted(
        attempt_row(env, a)["account_id"] for a in out["launched"])
    assert accounts_used == ["acc-a", "acc-b"]
    assert out["waiting"] == [("t3", "pool-empty")]


def test_missing_grant_blocks_dispatch(env):
    make_account(env, "acc-a")                           # no grant
    make_task(env, "t1", selector=exact("acc-a"))
    out = scheduler.dispatch_pass(env.conn, "p1", {"fake": env.runner},
                                  now=env.clock.now())
    assert out["launched"] == []
    assert out["waiting"] == [("t1", "no-grant")]


def test_draining_and_revoked_are_ineligible(env):
    make_account(env, "acc-a", grants=[GRANT])
    make_account(env, "acc-b", grants=[GRANT])
    accounts.drain(env.conn, "acc-a", now=env.clock.now())
    accounts.revoke(env.conn, "acc-b", now=env.clock.now())
    make_task(env, "t1", selector=exact("acc-a"))
    make_task(env, "t2", selector=exact("acc-b"))
    out = scheduler.dispatch_pass(env.conn, "p1", {"fake": env.runner},
                                  now=env.clock.now())
    assert out["launched"] == []
    assert sorted(out["waiting"]) == [("t1", "lifecycle-draining"),
                                    ("t2", "lifecycle-revoked")]


def test_assurance_requirement_filters_pool(env):
    make_account(env, "acc-a", pools=["w"], grants=[GRANT],
                 assurance="operator-attested")
    make_account(env, "acc-b", pools=["w"], grants=[GRANT],
                 assurance="provider-verified")
    make_task(env, "t1", selector=pool("w"))
    task = task_row(env, "t1")
    with tx(env.conn):
        att, reason = scheduler.reserve(
            env.conn, task, min_assurance="provider-verified",
            now=env.clock.now())
    assert reason is None
    assert att["account_id"] == "acc-b"


def test_submission_receipt_idempotent(env):
    make_account(env, "acc-a", grants=[GRANT])
    make_task(env, "t1", selector=exact("acc-a"))
    out = scheduler.dispatch_pass(env.conn, "p1", {"fake": env.runner},
                                  now=env.clock.now())
    att_id = out["launched"][0]
    sha = "0" * 40
    s1 = scheduler.submit_candidate(
        env.conn, attempt_id=att_id, candidate_sha=sha,
        idempotency_key="k1", now=env.clock.now())
    s2 = scheduler.submit_candidate(
        env.conn, attempt_id=att_id, candidate_sha=sha,
        idempotency_key="k1", now=env.clock.now())
    assert s1 == s2
    from scopepilot.errors import Conflict
    with pytest.raises(Conflict):
        scheduler.submit_candidate(
            env.conn, attempt_id=att_id, candidate_sha="f" * 40,
            idempotency_key="k1", now=env.clock.now())
