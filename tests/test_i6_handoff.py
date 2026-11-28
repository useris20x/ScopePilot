import pytest

from scopepilot import handoff, scheduler
from scopepilot.errors import Conflict, FenceError
from helpers import (attempt_row, exact, free_account_slots, make_account,
                     make_task, task_row)

pytestmark = pytest.mark.integration

GRANT_FAKE = ("p1", "worker", "fake")
GRANT_AO = ("p1", "worker", "ao")


def test_i6_acpx_to_ao_handoff(env):
    """Hand off a running fake attempt to AO: old authority is fenced, the
    successor submits through the same gates, exactly once."""
    make_account(env, "acc-acpx", grants=[GRANT_FAKE])
    make_account(env, "acc-ao", grants=[GRANT_AO])
    make_task(env, "t1", selector=exact("acc-acpx"), base_sha=None)
    att = scheduler.dispatch_pass(env.conn, "p1", {"fake": env.runner},
                                  now=env.clock.now())["launched"][0]

    succ = handoff.handoff(env.conn, attempt_id=att, to_backend="ao",
                           reason="Supervisor review",
                           checkpoint_sha="c" * 40, now=env.clock.now())
    s = attempt_row(env, succ)
    assert s["state"] == "queued"
    assert s["backend"] == "ao"
    assert s["checkpoint_sha"] == "c" * 40
    assert attempt_row(env, att)["state"] == "stopped"
    assert free_account_slots(env, "acc-acpx") == 1   # released

    # stale submission on the fenced attempt is rejected
    with pytest.raises(FenceError):
        scheduler.submit_candidate(
            env.conn, attempt_id=att, candidate_sha="0" * 40,
            idempotency_key="late", now=env.clock.now())

    # operator attaches the supervised session to the successor
    handoff.attach(env.conn, attempt_id=succ,
                   external_session="ao-session-1",
                   account_id="acc-ao", now=env.clock.now())
    s = attempt_row(env, succ)
    assert s["state"] == "running"
    assert s["account_id"] == "acc-ao"
    assert free_account_slots(env, "acc-ao") == 0     # successor holds slot

    sid = scheduler.submit_candidate(
        env.conn, attempt_id=succ, candidate_sha="d" * 40,
        idempotency_key="final", now=env.clock.now())
    assert sid == f"sub-{succ}"
    assert attempt_row(env, succ)["state"] == "submitted"


def test_i6_attach_requires_matching_backend_grant(env):
    make_account(env, "acc-acpx", grants=[GRANT_FAKE])
    make_account(env, "acc-fake", grants=[GRANT_FAKE])  # no ao grant
    make_task(env, "t1", selector=exact("acc-acpx"))
    att = scheduler.dispatch_pass(env.conn, "p1", {"fake": env.runner},
                                  now=env.clock.now())["launched"][0]
    succ = handoff.handoff(env.conn, attempt_id=att, to_backend="ao",
                           reason="r", now=env.clock.now())
    with pytest.raises(Conflict, match="grant"):
        handoff.attach(env.conn, attempt_id=succ,
                       external_session="s1", account_id="acc-fake",
                       now=env.clock.now())


def test_i6_submit_before_attach_fails(env):
    """A queued successor has no submission authority until attached."""
    make_account(env, "acc-acpx", grants=[GRANT_FAKE])
    make_task(env, "t1", selector=exact("acc-acpx"))
    att = scheduler.dispatch_pass(env.conn, "p1", {"fake": env.runner},
                                  now=env.clock.now())["launched"][0]
    succ = handoff.handoff(env.conn, attempt_id=att, to_backend="ao",
                           reason="r", now=env.clock.now())
    with pytest.raises(FenceError):
        scheduler.submit_candidate(
            env.conn, attempt_id=succ, candidate_sha="0" * 40,
            idempotency_key="early", now=env.clock.now())
