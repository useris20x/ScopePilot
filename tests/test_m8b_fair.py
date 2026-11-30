"""M8B AC-F1 (D-155): imported ledgers contend in allocator order.

Projects imported through team-run ledgers that contend for ONE pool
receive shadow decisions in the M5 allocator's own weighted-fair-share
order — never in project order — with no cap or spend overrun
recorded. There is no shadow allocator: the round is
scheduler.simulate_pass on an isolated snapshot, and the backend each
imported revision is decided under is derived INSIDE the pass, per
grant, through the same routed-account pick a live dispatch makes —
every still-open imported revision is re-derived on the current
snapshot before each step, so the importer's 'fake' placeholder never
enters the fair-share comparison (D-153).

Every scenario drives the real sqlite DB, FakeRunner and FakeClock;
nothing below is stubbed.
"""

import json

import pytest

from scopepilot import autopilot
from helpers import make_account, make_project, task_row
from test_m8a_shadow import (BASE, _assert_no_side_effects,
                             _import_ledger, _load, _named_runner,
                             _runners, _set_mode, _shadow_events)

pytestmark = pytest.mark.integration

PB_FIRST = BASE + """
[projects.pa]
priority = 1

[projects.pb]
priority = 2
"""

PB_FIRST_CAPPED = BASE + """
[projects.pa]
priority = 1

[projects.pb]
priority = 2
caps = { workers = 1 }
"""

_WORKER = {"kind": "worker", "team": "m1", "status": "pending",
           "agent": "devin"}


def _import_two(env):
    """Two shadow projects, one imported pending worker task each."""
    for pid, task in (("pa", "ta"), ("pb", "tb")):
        make_project(env, pid)
        _import_ledger(env, {task: dict(_WORKER)}, pid, pid + ".json")
        _set_mode(env, pid)


# ------------------------------------------------------------------- AC-F1


@pytest.mark.unit
def test_unit_f1_backend_derived_before_each_fair_comparison(env):
    """AC-F1 unit slice: _shadow_pass re-derives EVERY still-open
    imported revision's backend on the current snapshot before each
    step, so the weighted-fair key — not project order — picks the
    first grant, and a contender that loses the step is re-derived
    against the capacity the winner's virtual reservation left.

    Both imported tasks derive 'local' first (acctL is the
    least-loaded member), the higher-priority pb wins acctL's slot,
    and pa's task is then re-derived to acctX's 'acpx' grant — the
    account a live pass would grant next. All of it lands on the
    snapshot only."""
    policy = _load(env.tmp_path, PB_FIRST)
    make_account(env, "acctL", pools=("workers",), capacity=1,
                 grants=(("pa", "worker", "local"),
                         ("pb", "worker", "local")))
    make_account(env, "acctX", pools=("workers",), capacity=1,
                 grants=(("pa", "worker", "acpx"),
                         ("pb", "worker", "acpx")))
    _import_two(env)
    env.conn.commit()

    snap, rewritable = autopilot._shadow_snapshot(
        env.conn, policy, ["pa", "pb"])
    try:
        ordered = autopilot._shadow_pass(
            snap, _runners(env, "local", "acpx"), now=env.clock.now(),
            policy=policy, project_ids=["pa", "pb"],
            rewritable=rewritable)
        assert [(pid, d["task_id"], d["outcome"])
                for pid, d in ordered] == [("pb", "tb", "dispatch"),
                                           ("pa", "ta", "dispatch")]
        assert [d["round"] for _, d in ordered] == [0, 1]
        # the fair-order winner took the least-loaded member's
        # 'local' grant; the loser re-derived 'acpx' afterwards —
        # never the importer's 'fake', never a backend fixed once
        # for the whole pass
        assert ordered[0][1]["account_id"] == "acctL"
        assert ordered[0][1]["backend"] == "local"
        assert ordered[1][1]["account_id"] == "acctX"
        assert ordered[1][1]["backend"] == "acpx"
        backend = {r["task_id"]: r["backend"] for r in snap.execute(
            "SELECT task_id, backend FROM tasks")}
        assert backend == {"ta": "acpx", "tb": "local"}
    finally:
        snap.close()
    # the pass is snapshot-only: the durable rows keep the importer's
    # placeholders and nothing was reserved or recorded
    for tid in ("ta", "tb"):
        row = task_row(env, tid)
        assert row["status"] == "proposed" and row["backend"] == "fake"
    _assert_no_side_effects(env)


def test_f1_two_imported_ledgers_contend_in_fair_order(env):
    """AC-F1: two team-run ledgers imported into two shadow projects
    contending for ONE pool's account are decided in the M5
    allocator's weighted-fair order — pb's higher priority wins the
    untouched contended pools first, its fair-service charge then
    makes the LOWER-priority pa next (weighted share, not project or
    priority order), and pb's second task parks on its workers cap.
    No cap or spend overrun is recorded and nothing durable moves."""
    policy = _load(env.tmp_path, PB_FIRST_CAPPED)
    make_account(env, "acct", pools=("workers",), capacity=2,
                 grants=(("pa", "worker", "local"),
                         ("pb", "worker", "local")))
    make_project(env, "pa")
    _import_ledger(env, {"ta": dict(_WORKER)}, "pa", "pa.json")
    _set_mode(env, "pa")
    make_project(env, "pb")
    _import_ledger(env, {"tb1": dict(_WORKER), "tb2": dict(_WORKER)},
                   "pb", "pb.json")
    _set_mode(env, "pb")

    reports = autopilot.tick_all(env.conn, _runners(env, "local"),
                                 now=env.clock.now(), policy=policy)

    events = _shadow_events(env)
    assert [(e["project_id"], e["task_id"], e["round"], e["outcome"],
             e["wait_reason"]) for e in events] == [
        ("pb", "tb1", 0, "dispatch", None),
        ("pa", "ta", 1, "dispatch", None),
        ("pb", "tb2", 2, "wait", "cap-workers")]
    # both grants went to the same contended account under the
    # derived enrolled backend — evaluated under the routed selector,
    # never the importer's teamrun:* placeholder
    for ev in events[:2]:
        assert ev["account_id"] == "acct" and ev["backend"] == "local"
        assert ev["selector"] == {"mode": "pool", "name": "workers"}
    assert [d["task_id"] for d in reports["pa"].shadow] == ["ta"]
    assert [d["task_id"] for d in reports["pb"].shadow] == ["tb1", "tb2"]

    # nothing persisted: no slots, attempts, spend or fair-share
    # service, no escalation — and the durable rows keep exactly what
    # the importer wrote
    _assert_no_side_effects(env)
    assert env.conn.execute(
        "SELECT COUNT(*) FROM fair_share_service").fetchone()[0] == 0
    assert env.conn.execute(
        "SELECT COUNT(*) FROM decisions").fetchone()[0] == 0
    assert env.conn.execute(
        "SELECT COUNT(*) FROM notifications").fetchone()[0] == 0
    for tid in ("ta", "tb1", "tb2"):
        row = task_row(env, tid)
        assert row["status"] == "proposed" and row["backend"] == "fake"
        assert json.loads(row["account_selector"]) == \
            {"mode": "pool", "name": "teamrun:devin"}
