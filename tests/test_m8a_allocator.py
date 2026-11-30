"""M8A AC-S2: scheduler.dispatch_pass_all(simulate=True) / simulate_pass.

The simulation runs the REAL M5 allocator — the same candidate
selection, static gates, contended-pool demand, weighted-fair keys,
cap/spend gates and reserve() grant — on an isolated in-memory
snapshot of the DB (_snapshot_db via sqlite's backup API), so no
statement, write or write lock ever reaches the source and a live
pass is never blocked; per-iteration tx() commits on the copy give
each later gate real virtual state, discarded whole on return.

These tests prove (a) the decisions the simulation returns are the
allocator's own — priority order, cap binding, spend refusal, slot
exhaustion — and (b) the pass is genuinely side-effect-free: a
deny-everything-but-read SQLite authorizer and a write lock held by
another connection show the source is never written or locked, no
attempt/slot/fence/intent/service/spend/event/decision rows appear,
no notification delivery, no runner start, and a following live pass
is unaffected.

Every scenario drives the real sqlite DB, FakeRunner and FakeClock;
nothing in scheduler.py is stubbed.
"""

import json
import sqlite3

import pytest

from scopepilot import db as db_mod
from scopepilot import scheduler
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

PRIORITIES = BASE + """
[projects.pa]
priority = 2

[projects.pb]
priority = 1
"""

CAPPED = BASE + """
[projects.pa]
caps = { workers = 1 }
"""

SPEND = """
spend_limit_usd = 1.0

[roles]
worker = { mode = "pool", name = "workers" }

[tiers]
A = "critics"
B = "critics"
C = "none"

[models]
paid-1 = { paid = true }
"""


def _load(tmp_path, text=BASE):
    p = tmp_path / "policy-alloc.toml"
    p.write_text(text)
    return load_policy(p)


def _sim(env, policy, pids=None):
    return scheduler.simulate_pass(
        env.conn, {"fake": env.runner}, now=env.clock.now(),
        policy=policy, project_ids=pids)


def _decisions(rep):
    """All decisions in allocator order (the 'round' each was taken
    in) — reports are keyed per project."""
    return sorted((d for pid in rep for d in rep[pid]["decisions"]),
                  key=lambda d: d["round"])


def _set_spend_limit(env, pid, usd):
    env.conn.execute(
        "UPDATE projects SET spend_limit_usd=? WHERE project_id=?",
        (usd, pid))


def _assert_no_side_effects(env, events_before):
    """The forbidden set: no claimed slots, no attempts/intents/fences,
    no usage ledger, no service ledger, no new events or questions, no
    runner activity."""
    conn = env.conn
    assert conn.execute(
        "SELECT COUNT(*) FROM attempts").fetchone()[0] == 0
    assert conn.execute(
        "SELECT COUNT(*) FROM dispatch_intents").fetchone()[0] == 0
    assert conn.execute(
        "SELECT COUNT(*) FROM fences").fetchone()[0] == 0
    assert conn.execute(
        "SELECT COUNT(*) FROM account_slots"
        " WHERE attempt_id IS NOT NULL").fetchone()[0] == 0
    assert conn.execute(
        "SELECT COUNT(*) FROM worker_slots"
        " WHERE attempt_id IS NOT NULL").fetchone()[0] == 0
    assert conn.execute(
        "SELECT COUNT(*) FROM usage_records").fetchone()[0] == 0
    assert conn.execute(
        "SELECT COUNT(*) FROM events").fetchone()[0] == events_before
    assert env.runner._load()["handles"] == {}


def _events(conn):
    return conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]


def _fair_exists(conn):
    return conn.execute(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table'"
        " AND name='fair_share_service'").fetchone()[0] == 1


# ------------------------------------------------------------------ unit


@pytest.mark.unit
def test_unit_snapshot_db_schema_pragmas_isolation(env):
    """The sim's substrate: an in-memory copy with the source's schema
    and rows, production's row_factory and enforcement pragmas — and
    writes on the copy never reach the source."""
    make_account(env, "acctA", capacity=1)
    snap = scheduler._snapshot_db(env.conn)
    try:
        assert snap.execute(
            "SELECT COUNT(*) FROM sqlite_master").fetchone()[0] == \
            env.conn.execute(
                "SELECT COUNT(*) FROM sqlite_master").fetchone()[0]
        row = snap.execute(
            "SELECT account_id, capacity FROM accounts").fetchone()
        assert row["account_id"] == "acctA" and row["capacity"] == 1
        assert snap.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        # the copy is writable and disposable — the source is not
        snap.execute(
            "INSERT INTO projects (project_id, owner, goal_revision,"
            " created_at) VALUES ('px', 'o', 'g', 't')")
        assert env.conn.execute(
            "SELECT COUNT(*) FROM projects WHERE project_id='px'"
            ).fetchone()[0] == 0
    finally:
        snap.close()


@pytest.mark.unit
def test_unit_snapshot_db_source_error_propagates():
    """A broken source fails cleanly — the sqlite error propagates
    instead of surfacing as a half-initialized simulation DB."""
    src = sqlite3.connect(":memory:")
    src.close()
    with pytest.raises(sqlite3.Error):
        scheduler._snapshot_db(src)


@pytest.mark.unit
def test_unit_sim_decision_fields():
    """The decision record carries everything an evidence layer needs:
    task identity, the evaluated selector, the authorized account/
    model/deadline, the wait reason, and the raw risk input for the
    caller's critic-tier mapping."""
    task = {"task_id": "t9", "task_revision": 3, "role": "critic",
            "risk": "A", "backend": "fake",
            "account_selector": json.dumps({"mode": "exact",
                                            "id": "a1"})}
    grant = {"attempt": {"account_id": "a1", "attempt_id": "sim1",
                         "deadline_at": 99.5},
             "reason": None, "model": "free-1", "projected": 0.25}
    d = scheduler._sim_decision("p1", task, None, round_no=2, grant=grant)
    assert d["project_id"] == "p1" and d["round"] == 2
    assert d["task_id"] == "t9" and d["task_revision"] == 3
    assert d["role"] == "critic" and d["risk"] == "A"
    assert d["selector"] == {"mode": "exact", "id": "a1"}
    assert d["outcome"] == "dispatch" and d["wait_reason"] is None
    assert d["account_id"] == "a1" and d["attempt_id"] == "sim1"
    assert d["model"] == "free-1" and d["projected_usd"] == 0.25
    assert d["deadline_at"] == 99.5 and d["priority"] == 1.0
    w = scheduler._sim_decision("p1", task, None, round_no=3,
                                wait_reason="cap-workers")
    assert w["outcome"] == "wait" and w["wait_reason"] == "cap-workers"
    assert w["account_id"] is None and w["deadline_at"] is None


# ------------------------------------------------------------- AC-S2


def test_s2_sim_allocator_priority_order_not_lexical(env):
    """Two simulated projects demanding the same single-slot account:
    the allocator's weighted-fair key runs the higher-priority project
    first (not lexical order), the virtual draw exhausts the account
    for the second, and absolutely nothing persists — not even the
    lazily-created fair-share table."""
    policy = _load(env.tmp_path, PRIORITIES)
    make_account(env, "acctA", pools=("workers",), capacity=1,
                 grants=(("pa", "worker", "fake"),
                         ("pb", "worker", "fake")))
    make_task(env, "t-a", selector=pool("workers"), project_id="pa")
    make_task(env, "t-b", selector=pool("workers"), project_id="pb")
    events0 = _events(env.conn)

    rep = _sim(env, policy)

    a = rep["pa"]["decisions"]
    b = rep["pb"]["decisions"]
    assert len(a) == 1 and len(b) == 1
    assert a[0]["task_id"] == "t-a" and a[0]["outcome"] == "dispatch"
    assert a[0]["round"] == 0 and a[0]["account_id"] == "acctA"
    assert a[0]["priority"] == 2.0
    assert a[0]["model"] == "backend-default"
    assert a[0]["deadline_at"] == env.clock.now() + 3600.0
    assert a[0]["selector"] == {"mode": "pool", "name": "workers"}
    # the real allocator's answer when the pool's only member is
    # exhausted — the same reason reserve() returns live
    assert b[0]["task_id"] == "t-b" and b[0]["outcome"] == "wait"
    assert b[0]["round"] == 1 and b[0]["wait_reason"] == "pool-empty"
    _assert_no_side_effects(env, events0)
    assert not _fair_exists(env.conn)
    assert task_row(env, "t-a")["status"] == "eligible"
    assert task_row(env, "t-b")["status"] == "eligible"


def test_s2_sim_fair_share_interleaves_virtual_service(env):
    """Equal-priority projects alternate grants: the virtual service
    committed on the snapshot drives the next iteration's fair key,
    exactly like committed service does live — and still nothing is
    recorded."""
    policy = _load(env.tmp_path, BASE)
    scheduler.ensure_worker_slots(env.conn, 4)
    make_account(env, "acctA", pools=("w",), capacity=4,
                 grants=(("pa", "worker", "fake"),
                         ("pb", "worker", "fake")))
    make_task(env, "t-a1", selector=pool("w"), project_id="pa")
    make_task(env, "t-a2", selector=pool("w"), project_id="pa")
    make_task(env, "t-b1", selector=pool("w"), project_id="pb")
    events0 = _events(env.conn)

    rep = _sim(env, policy)

    order = [(d["project_id"], d["task_id"], d["outcome"])
             for d in _decisions(rep)]
    assert order == [("pa", "t-a1", "dispatch"),
                     ("pb", "t-b1", "dispatch"),
                     ("pa", "t-a2", "dispatch")]
    _assert_no_side_effects(env, events0)
    # a second simulation starts from the same durable service (none):
    # identical decisions — the first pass left no ledger behind
    rep2 = _sim(env, policy)
    assert [d["task_id"] for d in rep2["pa"]["decisions"]] == \
        ["t-a1", "t-a2"]
    assert [d["task_id"] for d in rep2["pb"]["decisions"]] == ["t-b1"]
    _assert_no_side_effects(env, events0)


def test_s2_sim_project_cap_binds(env):
    """A per-project workers cap binds virtual draws identically to
    live: first task dispatches, the rest of the bucket parks with
    'cap-workers' — the cap can never be overrun."""
    policy = _load(env.tmp_path, CAPPED)
    make_account(env, "acctA", pools=("workers",), capacity=3,
                 grants=(("pa", "worker", "fake"),))
    make_task(env, "t1", selector=pool("workers"), project_id="pa")
    make_task(env, "t2", selector=pool("workers"), project_id="pa")
    make_task(env, "t3", selector=pool("workers"), project_id="pa")
    events0 = _events(env.conn)

    rep = _sim(env, policy)

    out = {d["task_id"]: (d["outcome"], d["wait_reason"])
           for d in rep["pa"]["decisions"]}
    assert out == {"t1": ("dispatch", None),
                   "t2": ("wait", "cap-workers"),
                   "t3": ("wait", "cap-workers")}
    _assert_no_side_effects(env, events0)


def test_s2_sim_worker_slot_pool_binds(env):
    """The global worker-slot pool binds virtual grants: two slots,
    three contenders — the third records 'worker-slots-full' while
    real worker_slots stay empty."""
    policy = _load(env.tmp_path, PRIORITIES)
    make_account(env, "acctA", pools=("w",), capacity=3,
                 grants=(("pa", "worker", "fake"),
                         ("pb", "worker", "fake")))
    make_task(env, "t-a", selector=pool("w"), project_id="pa")
    make_task(env, "t-b1", selector=pool("w"), project_id="pb")
    make_task(env, "t-b2", selector=pool("w"), project_id="pb")
    events0 = _events(env.conn)

    rep = _sim(env, policy)

    out = {(d["project_id"], d["task_id"]): (d["outcome"],
                                            d["wait_reason"])
           for d in _decisions(rep)}
    assert out[("pa", "t-a")] == ("dispatch", None)
    assert out[("pb", "t-b1")] == ("dispatch", None)
    assert out[("pb", "t-b2")] == ("wait", "worker-slots-full")
    _assert_no_side_effects(env, events0)


def test_s2_sim_spend_refused_no_ledger_no_escalation(env):
    """A paid dispatch a live pass would refuse is a 'spend-refused'
    wait — but the simulation writes no usage ledger, raises no
    escalation decision and queues no notification."""
    policy = _load(env.tmp_path)
    make_account(env, "acctA", grants=(("p1", "worker", "fake"),))
    make_task(env, "t1", selector={**exact("acctA"), "model": "paid-1",
                                   "est_usd": 1.0}, project_id="p1")
    events0 = _events(env.conn)

    rep = _sim(env, policy)

    (d,) = rep["p1"]["decisions"]
    assert d["outcome"] == "wait" and d["wait_reason"] == "spend-refused"
    _assert_no_side_effects(env, events0)
    assert env.conn.execute(
        "SELECT COUNT(*) FROM decisions").fetchone()[0] == 0
    assert env.conn.execute(
        "SELECT COUNT(*) FROM notifications").fetchone()[0] == 0


def test_s2_sim_spend_accumulates_within_round(env):
    """Virtual projected spend accrues against the same spend gate
    live uses: with room for exactly one paid dispatch the first task
    dispatches and the second is refused — serialized spend, no ledger."""
    policy = _load(env.tmp_path, SPEND)
    make_account(env, "acctA", pools=("workers",), capacity=2,
                 grants=(("p1", "worker", "fake"),))
    sel = {**pool("workers"), "model": "paid-1", "est_usd": 0.6}
    make_task(env, "t1", selector=sel, project_id="p1")
    make_task(env, "t2", selector=sel, project_id="p1")
    _set_spend_limit(env, "p1", 1.0)
    events0 = _events(env.conn)

    rep = _sim(env, policy)

    out = {d["task_id"]: (d["outcome"], d["wait_reason"])
           for d in rep["p1"]["decisions"]}
    assert out == {"t1": ("dispatch", None),
                   "t2": ("wait", "spend-refused")}
    d1 = [d for d in rep["p1"]["decisions"] if d["task_id"] == "t1"][0]
    assert d1["model"] == "paid-1" and d1["projected_usd"] == 0.6
    _assert_no_side_effects(env, events0)


def test_s2_sim_observes_live_load_and_live_pass_unaffected(env):
    """Simulation sees the durable world exactly: a real attempt
    holding the only account slot makes the simulated candidate wait
    'pool-empty'; and after the sim a live pass still dispatches
    normally (live behavior unchanged)."""
    policy = _load(env.tmp_path, BASE)
    make_account(env, "acctA", pools=("workers",), capacity=1,
                 grants=(("p1", "worker", "fake"),
                         ("p2", "worker", "fake")))
    make_task(env, "t-live", selector=pool("workers"), project_id="p1")
    make_task(env, "t-shadow", selector=pool("workers"), project_id="p2")

    live = scheduler.dispatch_pass_all(
        env.conn, {"fake": env.runner}, now=env.clock.now(),
        policy=policy)
    assert len(live["p1"]["launched"]) == 1
    att = attempt_row(env, live["p1"]["launched"][0])
    assert att["state"] == "running" and att["account_id"] == "acctA"
    events0 = _events(env.conn)

    rep = _sim(env, policy, pids=["p2"])
    (d,) = rep["p2"]["decisions"]
    assert d["task_id"] == "t-shadow"
    assert d["outcome"] == "wait" and d["wait_reason"] == "pool-empty"
    assert env.conn.execute(
        "SELECT COUNT(*) FROM events").fetchone()[0] == events0
    assert env.conn.execute(
        "SELECT COUNT(*) FROM attempts WHERE project_id='p2'"
        ).fetchone()[0] == 0

    # and a sim run BEFORE a real grant changes nothing for it either:
    # release p1's slot, simulate p2, then dispatch p2 for real
    env.conn.execute(
        "UPDATE attempts SET state='completed' WHERE attempt_id=?",
        (att["attempt_id"],))
    scheduler.release_slots(env.conn, att["attempt_id"])
    rep2 = _sim(env, policy, pids=["p2"])
    assert rep2["p2"]["decisions"][0]["outcome"] == "dispatch"
    live2 = scheduler.dispatch_pass_all(
        env.conn, {"fake": env.runner}, now=env.clock.now(),
        policy=policy)
    assert len(live2["p2"]["launched"]) == 1
    assert attempt_row(env, live2["p2"]["launched"][0])["state"] == \
        "running"


# ------------------------------------------------------- side-effect proof


_READ_OPS = frozenset({
    sqlite3.SQLITE_READ, sqlite3.SQLITE_SELECT, sqlite3.SQLITE_FUNCTION,
    sqlite3.SQLITE_PRAGMA, sqlite3.SQLITE_RECURSIVE})


def test_s2_sim_source_sees_no_write_or_transaction(env):
    """Authorizer proof: every write-class and transaction-class
    statement is DENIED on the source connection — a BEGIN IMMEDIATE,
    INSERT/UPDATE/DELETE, DDL, savepoint or attach there would raise
    sqlite3.DatabaseError and fail the pass outright — yet the sim
    still produces the allocator's real dispatch and wait decisions.
    Backup reads pages, not statements: the source sees nothing."""
    policy = _load(env.tmp_path, PRIORITIES)
    make_account(env, "acctA", pools=("workers",), capacity=1,
                 grants=(("pa", "worker", "fake"),
                         ("pb", "worker", "fake")))
    make_task(env, "t-a", selector=pool("workers"), project_id="pa")
    make_task(env, "t-b", selector=pool("workers"), project_id="pb")
    events0 = _events(env.conn)
    calls = []

    def _read_only(action, arg1, arg2, db_name, source):
        calls.append((action, arg1, arg2))
        return (sqlite3.SQLITE_OK if action in _READ_OPS
                else sqlite3.SQLITE_DENY)

    env.conn.set_authorizer(_read_only)
    try:
        rep = _sim(env, policy)
    finally:
        env.conn.set_authorizer(None)

    a = rep["pa"]["decisions"]
    b = rep["pb"]["decisions"]
    assert (a[0]["task_id"], a[0]["outcome"]) == ("t-a", "dispatch")
    assert (b[0]["task_id"], b[0]["outcome"], b[0]["wait_reason"]) == \
        ("t-b", "wait", "pool-empty")
    # nothing but reads was even attempted on the source
    denied = [c for c in calls if c[0] not in _READ_OPS]
    assert denied == []
    _assert_no_side_effects(env, events0)


def test_s2_sim_runs_while_source_write_locked(env):
    """Lock proof: a second connection exclusively holds the write
    lock (BEGIN IMMEDIATE plus an uncommitted write) while the sim
    runs — the sim needs no lock of its own, so it can never block or
    be blocked by live dispatch; its snapshot sees committed state
    only (the uncommitted write stays invisible)."""
    policy = _load(env.tmp_path, BASE)
    make_account(env, "acctA", pools=("workers",), capacity=1,
                 grants=(("pa", "worker", "fake"),))
    make_task(env, "t-a", selector=pool("workers"), project_id="pa")
    events0 = _events(env.conn)
    writer = db_mod.connect(env.data_dir)
    try:
        writer.execute("BEGIN IMMEDIATE")
        writer.execute(
            "UPDATE accounts SET health='cooldown' WHERE account_id='acctA'")
        rep = _sim(env, policy)
    finally:
        writer.execute("ROLLBACK")
        writer.close()

    (d,) = rep["pa"]["decisions"]
    assert d["task_id"] == "t-a" and d["outcome"] == "dispatch"
    assert d["account_id"] == "acctA"
    _assert_no_side_effects(env, events0)
    assert env.conn.execute(
        "SELECT health FROM accounts WHERE account_id='acctA'"
        ).fetchone()[0] == "ok"
