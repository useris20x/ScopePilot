import pytest

from scopepilot import accounts, scheduler
from scopepilot.errors import FenceError
from helpers import (attempt_row, exact, free_account_slots,
                            make_account, make_task, task_row)

pytestmark = pytest.mark.integration

GRANT = ("p1", "worker", "fake")


def test_i8_rate_limit_cooldown_then_recovery(env):
    make_account(env, "acc-a", grants=[GRANT])
    accounts.set_health(env.conn, "acc-a", "cooldown",
                        cooldown_until=env.clock.now() + 60,
                        now=env.clock.now())
    make_task(env, "t1", selector=exact("acc-a"))
    out = scheduler.dispatch_pass(env.conn, "p1", {"fake": env.runner},
                                  now=env.clock.now())
    assert out["waiting"] == [("t1", "health-cooldown")]

    env.clock.advance(61)
    out = scheduler.dispatch_pass(env.conn, "p1", {"fake": env.runner},
                                  now=env.clock.now())
    assert len(out["launched"]) == 1


def test_i8_login_expiry_holds_dispatch(env):
    make_account(env, "acc-a", grants=[GRANT])
    accounts.set_health(env.conn, "acc-a", "expired", now=env.clock.now())
    make_task(env, "t1", selector=exact("acc-a"))
    out = scheduler.dispatch_pass(env.conn, "p1", {"fake": env.runner},
                                  now=env.clock.now())
    assert out["waiting"] == [("t1", "health-expired")]


def test_i8_revocation_fences_live_attempt(env):
    make_account(env, "acc-a", grants=[GRANT])
    make_task(env, "t1", selector=exact("acc-a"))
    out = scheduler.dispatch_pass(env.conn, "p1", {"fake": env.runner},
                                  now=env.clock.now())
    att_id = out["launched"][0]

    accounts.revoke(env.conn, "acc-a", now=env.clock.now())
    att = attempt_row(env, att_id)
    assert att["state"] == "stopped"
    assert att["account_id"] == "acc-a"             # no account switch
    assert free_account_slots(env, "acc-a") == 1    # slot released

    with pytest.raises(FenceError):                 # late submission rejected
        scheduler.submit_candidate(
            env.conn, attempt_id=att_id, candidate_sha="0" * 40,
            idempotency_key="k1", now=env.clock.now())

    out = scheduler.dispatch_pass(env.conn, "p1", {"fake": env.runner},
                                  now=env.clock.now())
    assert out["waiting"] == [("t1", "lifecycle-revoked")]
