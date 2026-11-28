import pytest

from scopepilot import accounts
from helpers import exact, make_account, pool

pytestmark = pytest.mark.unit

GRANT = ("p1", "worker", "fake")


def failover(env, selector, failed, *, tried, **kw):
    kw.setdefault("now", env.clock.now())
    return accounts.next_pool_member(
        env.conn, selector, failed, project_id="p1", role="worker",
        backend="fake", tried_accounts=tried, **kw)


def _claim_slot(env, account_id, attempt_id="att-x"):
    """Insert a running attempt and occupy one free slot, mirroring the
    scheduler's min-ordinal claim."""
    env.conn.execute(
        "INSERT INTO attempts (attempt_id, project_id, task_id,"
        " task_revision, role, backend, account_id, state, created_at,"
        " updated_at) VALUES (?, 'p1', 't1', 1, 'worker', 'fake', ?,"
        " 'running', '0', '0')", (attempt_id, account_id))
    env.conn.execute(
        "UPDATE account_slots SET attempt_id=? WHERE account_id=?"
        " AND ordinal=(SELECT min(ordinal) FROM account_slots"
        " WHERE account_id=? AND attempt_id IS NULL)",
        (attempt_id, account_id, account_id))


def test_tried_accounts_is_required(env):
    # D-16: omitting tried_accounts could revisit accounts across
    # repeated failover calls, so the argument has no default.
    make_account(env, "acc-a", pools=["w"], grants=[GRANT])
    with pytest.raises(TypeError):
        accounts.next_pool_member(
            env.conn, pool("w"), "acc-a", project_id="p1", role="worker",
            backend="fake", now=env.clock.now())


def test_exact_selector_never_substitutes(env):
    make_account(env, "acc-a", grants=[GRANT])
    make_account(env, "acc-b", grants=[GRANT])
    assert failover(env, exact("acc-a"), "acc-a", tried={"acc-a"}) is None
    assert failover(env, exact("acc-a"), None, tried=()) is None


def test_marches_ring_and_never_revisits_tried(env):
    # enrolled out of order on purpose: order is account_id, not insertion
    make_account(env, "acc-c", pools=["w"], grants=[GRANT])
    make_account(env, "acc-a", pools=["w"], grants=[GRANT])
    make_account(env, "acc-b", pools=["w"], grants=[GRANT])
    sel = pool("w")
    assert failover(env, sel, None, tried=()) == "acc-a"
    assert failover(env, sel, "acc-a", tried={"acc-a"}) == "acc-b"
    assert failover(env, sel, "acc-b",
                    tried={"acc-a", "acc-b"}) == "acc-c"
    assert failover(env, sel, "acc-c",
                    tried={"acc-a", "acc-b", "acc-c"}) is None
    # positional wraparound still applies: with acc-c the only tried
    # member the ring wraps to acc-a, which was never attempted
    assert failover(env, sel, "acc-c", tried={"acc-c"}) == "acc-a"


def test_load_pick_fails_over_to_earlier_member(env):
    # select_account ranks by (load, account_id): acc-a carries a running
    # attempt on capacity 2, so the pick is idle acc-z even though acc-a
    # sorts first and stays eligible.
    make_account(env, "acc-a", pools=["w"], grants=[GRANT], capacity=2)
    make_account(env, "acc-z", pools=["w"], grants=[GRANT])
    _claim_slot(env, "acc-a")
    sel = pool("w")
    picked, _ = accounts.select_account(
        env.conn, sel, project_id="p1", role="worker", backend="fake",
        now=env.clock.now())
    assert picked == "acc-z"
    # acc-z fails: the cycle wraps to the earlier, still-eligible acc-a,
    # then ends in None without ever revisiting tried acc-z
    tried, failed, seen = {picked}, picked, []
    while True:
        nxt = failover(env, sel, failed, tried=tried)
        if nxt is None:
            break
        assert nxt not in tried
        seen.append(nxt)
        tried.add(nxt)
        failed = nxt
    assert seen == ["acc-a"]


def test_repeated_failover_exhausts_pool(env):
    for aid in ("acc-a", "acc-b", "acc-c"):
        make_account(env, aid, pools=["w"], grants=[GRANT])
    sel = pool("w")
    tried, failed, seen = set(), None, []
    while True:
        nxt = failover(env, sel, failed, tried=tried)
        if nxt is None:
            break
        assert nxt not in seen  # no member is offered twice
        seen.append(nxt)
        tried.add(nxt)
        failed = nxt
    assert seen == ["acc-a", "acc-b", "acc-c"]


def test_skips_blocked_and_capped_members(env):
    make_account(env, "acc-a", pools=["w"], grants=[GRANT])
    make_account(env, "acc-b", pools=["w"], grants=[GRANT])
    make_account(env, "acc-c", pools=["w"], grants=[GRANT])
    make_account(env, "acc-d", pools=["w"], grants=[GRANT])
    accounts.set_enabled(env.conn, "acc-b", False, now=env.clock.now())
    _claim_slot(env, "acc-c")                     # capacity 1 -> capped
    assert failover(env, pool("w"), "acc-a", tried={"acc-a"}) == "acc-d"


def test_exhausted_pool_returns_none(env):
    make_account(env, "acc-a", pools=["w"], grants=[GRANT])
    make_account(env, "acc-b", pools=["w"], grants=[GRANT])
    accounts.set_enabled(env.conn, "acc-b", False, now=env.clock.now())
    assert failover(env, pool("w"), "acc-a", tried={"acc-a"}) is None
    assert failover(env, pool("zz-empty"), "acc-a", tried={"acc-a"}) is None


def test_respects_eligibility_args(env):
    make_account(env, "acc-a", pools=["w"], grants=[GRANT],
                 assurance="provider-verified")
    make_account(env, "acc-b", pools=["w"], grants=[GRANT],
                 assurance="operator-attested")
    make_account(env, "acc-c", pools=["w"], grants=[GRANT],
                 assurance="provider-verified")
    sel = pool("w")
    assert failover(env, sel, "acc-a", tried={"acc-a"}) == "acc-b"
    assert failover(env, sel, "acc-a", tried={"acc-a"},
                    min_assurance="provider-verified") == "acc-c"
    # a grant for another backend does not count
    make_account(env, "acc-e", pools=["w2"],
                 grants=[("p1", "worker", "local")])
    make_account(env, "acc-f", pools=["w2"], grants=[GRANT])
    assert failover(env, pool("w2"), "acc-d", tried={"acc-d"}) == "acc-f"
