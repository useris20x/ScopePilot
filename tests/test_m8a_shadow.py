"""M8A AC-S1/AC-S2: project policy mode "shadow".

AC-S1: a project whose projects.policy JSON sets mode="shadow" is
observed, never driven — the tick records a shadow.decision event
naming the next eligible task, the routed selector, the critic tier
and the deadline action, while absolutely no slot rows, runner calls,
ref writes or spend records happen for it.

AC-S2: two shadow projects contend through the M5 allocator's own
weighted-fair-share order with no recorded cap/spend overrun — the
round IS scheduler.simulate_pass: the identical candidate
eligibility, static gates, contended-pool demand, fair-share
ordering, cap/spend gates and reserve() grant run on an isolated
in-memory snapshot of the DB, so the whole allocator is reused and
nothing persists.

Every scenario drives the real sqlite DB, FakeRunner, FakeClock and a
real git canonical repo; nothing below is stubbed.
"""

import json

import pytest

from scopepilot import autopilot, scheduler, teamrun_import
from scopepilot.policy import PolicyError, load_policy, project_mode
from helpers import (attempt_row, exact, make_account, make_project,
                     make_repo, make_task, pool, task_row)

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


def _load(tmp_path, text=BASE):
    p = tmp_path / "policy-shadow.toml"
    p.write_text(text)
    return load_policy(p)


def _set_mode(env, pid, mode="shadow", **extra):
    env.conn.execute(
        "UPDATE projects SET policy=? WHERE project_id=?",
        (json.dumps({"mode": mode, **extra}), pid))
    env.conn.commit()


def _shadow_events(env, pid=None):
    q = "SELECT project_id, payload FROM events WHERE kind='shadow.decision'"
    args = ()
    if pid:
        q += " AND project_id=?"
        args = (pid,)
    rows = env.conn.execute(q + " ORDER BY rowid", args).fetchall()
    return [dict(json.loads(r["payload"]), project_id=r["project_id"])
            for r in rows]


def _assert_no_side_effects(env):
    """AC-S1's forbidden set: no slot rows claimed, no attempts, no
    dispatch intents, no fences, no spend or usage, no runner starts."""
    assert env.conn.execute(
        "SELECT COUNT(*) FROM attempts").fetchone()[0] == 0
    assert env.conn.execute(
        "SELECT COUNT(*) FROM dispatch_intents").fetchone()[0] == 0
    assert env.conn.execute(
        "SELECT COUNT(*) FROM fences").fetchone()[0] == 0
    assert env.conn.execute(
        "SELECT COUNT(*) FROM account_slots"
        " WHERE attempt_id IS NOT NULL").fetchone()[0] == 0
    assert env.conn.execute(
        "SELECT COUNT(*) FROM worker_slots"
        " WHERE attempt_id IS NOT NULL").fetchone()[0] == 0
    assert env.conn.execute(
        "SELECT COUNT(*) FROM usage_records").fetchone()[0] == 0
    assert env.runner._load()["handles"] == {}


def _canon_refs(canon):
    from scopepilot import gitops
    return gitops.git("for-each-ref", "--format=%(refname)",
                      cwd=canon).split()


# ------------------------------------------------------------------- AC-S1


@pytest.mark.unit
def test_unit_project_mode_parsing():
    """AC-S1 unit slice: mode defaults to 'live', parses 'shadow' from
    the projects.policy JSON, and fails closed on unknown values."""
    assert project_mode(None) == "live"
    assert project_mode("{}") == "live"
    assert project_mode({"mode": "live"}) == "live"
    assert project_mode('{"mode": "shadow"}') == "shadow"
    assert project_mode({"mode": "shadow"}) == "shadow"
    with pytest.raises(PolicyError):
        project_mode('{"mode": "bogus"}')
    with pytest.raises(PolicyError):
        project_mode('{"mode": 1}')
    with pytest.raises(PolicyError):
        project_mode('["shadow"]')


@pytest.mark.unit
def test_unit_shadow_decision_record_fields(env):
    """AC-S1 unit slice: the shadow.decision payload binds the
    allocator's decision verbatim — the selector it was evaluated
    under, the authorized account/model/deadline — plus the policy
    route for the role and the critic tier mapped from risk."""
    policy = _load(env.tmp_path)
    make_task(env, "t0", selector=exact("acctA"), project_id="p1")
    decision = {"round": 3, "task_id": "t0", "task_revision": 1,
                "role": "worker", "risk": "A",
                "selector": {"mode": "exact", "id": "acctA"},
                "outcome": "dispatch", "wait_reason": None,
                "account_id": "acctA", "model": "free-1",
                "projected_usd": 0.25, "deadline_at": 99.5,
                "priority": 2.0}
    payload = autopilot._record_shadow_decision(
        env.conn, "p1", decision, policy,
        [{"question_id": "Q1", "action": "hold"}], now=env.clock.now())
    assert payload["mode"] == "shadow" and payload["round"] == 3
    assert payload["task_id"] == "t0" and payload["task_revision"] == 1
    assert payload["selector"] == {"mode": "exact", "id": "acctA"}
    assert payload["routed_selector"] == {"mode": "pool",
                                          "name": "workers"}
    assert payload["critic_tier"] == "A"
    assert payload["deadline_actions"] == [
        {"question_id": "Q1", "action": "hold"}]
    assert payload["deadline_at"] == 99.5
    row = env.conn.execute(
        "SELECT project_id, payload FROM events"
        " WHERE kind='shadow.decision'").fetchone()
    assert row["project_id"] == "p1"
    assert json.loads(row["payload"])["account_id"] == "acctA"
    # a role the policy cannot route is reported as unrouted — the
    # stored selector is never replaced by a fabrication
    unrouted = autopilot._record_shadow_decision(
        env.conn, "p1", dict(decision, role="pm"), policy, [],
        now=env.clock.now())
    assert unrouted["routed_selector"] is None
    assert unrouted["selector"] == {"mode": "exact", "id": "acctA"}


@pytest.mark.unit
def test_unit_shadow_snapshot_provisions_and_routes(env):
    """AC-S2 unit slice: the shadow snapshot is the world a live tick
    would see, on the copy only — a slotless source gets the default
    worker pool virtually, an import-written teamrun:* selector is
    replaced by the role's policy route (every revision's recorded
    agent name, provenance = the import manifest), while an explicit
    selector — including a non-import teamrun:* pool, which is an
    unrestricted pool name like any other — and a role the policy
    cannot route pass through untouched. Every source row stays
    byte-identical."""
    policy = _load(env.tmp_path)
    env.conn.execute("DELETE FROM worker_slots")
    make_task(env, "t-exp", selector=exact("acctA"), project_id="p1")
    make_task(env, "t-man", selector=pool("teamrun:manual"),
              project_id="p1")
    ledger = env.tmp_path / "ledger.json"
    ledger.write_text(json.dumps({"schema_version": 2, "tasks": {
        "t-imp": {"kind": "worker", "team": "m1", "status": "pending",
                  "agent": "agent-1"},
        "t-pm": {"kind": "lead", "team": "m1", "status": "pending",
                 "agent": "lead-1"}}}))
    teamrun_import.import_ledger(env.conn, str(ledger), project_id="p1",
                                 now=env.clock.now())
    # a re-import that changes the agent raises a new revision — both
    # recorded names are import-written
    ledger.write_text(json.dumps({"schema_version": 2, "tasks": {
        "t-imp": {"kind": "worker", "team": "m1", "status": "pending",
                  "agent": "agent-2"},
        "t-pm": {"kind": "lead", "team": "m1", "status": "pending",
                 "agent": "lead-1"}}}))
    teamrun_import.import_ledger(env.conn, str(ledger), project_id="p1",
                                 now=env.clock.now())
    env.conn.commit()

    snap = autopilot._shadow_snapshot(env.conn, policy, ["p1"])
    try:
        assert snap.execute(
            "SELECT COUNT(*) FROM worker_slots").fetchone()[0] == \
            scheduler.WORKER_SLOT_DEFAULT
        sel = {(r["task_id"], r["task_revision"]):
               json.loads(r["account_selector"])
               for r in snap.execute(
                   "SELECT task_id, task_revision, account_selector"
                   " FROM tasks")}
        assert sel[("t-imp", 1)] == {"mode": "pool", "name": "workers"}
        assert sel[("t-imp", 2)] == {"mode": "pool", "name": "workers"}
        assert sel[("t-exp", 1)] == {"mode": "exact", "id": "acctA"}
        assert sel[("t-man", 1)] == {"mode": "pool",
                                    "name": "teamrun:manual"}
        assert sel[("t-pm", 1)] == {"mode": "pool",
                                   "name": "teamrun:lead-1"}
    finally:
        snap.close()
    # the source is untouched — no slot rows appeared, no stored
    # selector moved
    assert env.conn.execute(
        "SELECT COUNT(*) FROM worker_slots").fetchone()[0] == 0
    src = {r["task_revision"]: json.loads(r["account_selector"])
           for r in env.conn.execute(
               "SELECT task_revision, account_selector FROM tasks"
               " WHERE task_id='t-imp'")}
    assert src[1] == {"mode": "pool", "name": "teamrun:agent-1"}
    assert src[2] == {"mode": "pool", "name": "teamrun:agent-2"}
    assert json.loads(task_row(env, "t-man")["account_selector"]) == \
        {"mode": "pool", "name": "teamrun:manual"}
    assert json.loads(task_row(env, "t-pm")["account_selector"]) == \
        {"mode": "pool", "name": "teamrun:lead-1"}
    assert json.loads(task_row(env, "t-exp")["account_selector"]) == \
        {"mode": "exact", "id": "acctA"}


def test_s1_shadow_tick_records_decision_no_side_effects(env):
    """AC-S1: a shadow tick records one shadow.decision naming the next
    eligible task, the routed selector, the critic tier and the
    deadline action — while no slots, runner calls, refs or spend
    happen. The task stays eligible and a second tick is advisory
    again."""
    policy = _load(env.tmp_path)
    canon, head, seed = make_repo(env.tmp_path / "repo")
    make_account(env, "acctA", pools=("workers",),
                 grants=(("p1", "worker", "fake"),))
    make_task(env, "t1", selector=pool("workers"), project_id="p1",
              base_sha=head)
    _set_mode(env, "p1")
    refs_before = _canon_refs(canon)

    report = autopilot.tick(env.conn, "p1", {"fake": env.runner},
                            now=env.clock.now(), policy=policy)

    events = _shadow_events(env, "p1")
    assert len(events) == 1
    ev = events[0]
    assert ev["task_id"] == "t1" and ev["task_revision"] == 1
    assert ev["outcome"] == "dispatch" and ev["wait_reason"] is None
    assert ev["account_id"] == "acctA"
    assert ev["selector"] == {"mode": "pool", "name": "workers"}
    assert ev["routed_selector"] == {"mode": "pool", "name": "workers"}
    assert ev["critic_tier"] == "B"          # unset risk -> default tier
    assert ev["deadline_at"] == env.clock.now() + 3600.0
    assert ev["deadline_actions"] == []
    assert ev["model"] == "backend-default"
    assert ev["priority"] == 1.0
    assert len(report.shadow) == 1 and report.shadow[0]["task_id"] == "t1"
    _assert_no_side_effects(env)
    assert task_row(env, "t1")["status"] == "eligible"
    assert _canon_refs(canon) == refs_before   # no ref writes

    # a second tick is advisory again — same evidence, still nothing
    autopilot.tick(env.conn, "p1", {"fake": env.runner},
                   now=env.clock.now(), policy=policy)
    assert len(_shadow_events(env, "p1")) == 2
    _assert_no_side_effects(env)
    assert task_row(env, "t1")["status"] == "eligible"


def test_s1_shadow_reports_due_deadline_action_without_applying(env):
    """AC-S1: an open decision past its deadline would default this
    tick — the shadow.decision reports the action but the decision row
    stays open and unanswered (nothing is applied for shadow)."""
    policy = _load(env.tmp_path)
    make_account(env, "acctA", pools=("workers",),
                 grants=(("p1", "worker", "fake"),))
    make_task(env, "t1", selector=pool("workers"), project_id="p1")
    _set_mode(env, "p1")
    now = env.clock.now()
    env.conn.execute(
        "INSERT INTO decisions (question_id, project_id, decision_class,"
        " owner, options, default_action, default_authorized, deadline,"
        " affected_tasks, status, created_at) VALUES ('Q-due', 'p1',"
        " 'technical', 'owner', '[\"hold\",\"resume\"]', 'hold', 1, ?,"
        " '[]', 'open', '1')", (now - 1,))
    env.conn.commit()

    autopilot.tick(env.conn, "p1", {"fake": env.runner},
                   now=now, policy=policy)

    events = _shadow_events(env, "p1")
    assert len(events) == 1
    assert events[0]["task_id"] == "t1"
    assert events[0]["deadline_actions"] == [
        {"question_id": "Q-due", "action": "hold"}]
    q = env.conn.execute(
        "SELECT status, answered_at FROM decisions"
        " WHERE question_id='Q-due'").fetchone()
    assert dict(q) == {"status": "open", "answered_at": None}
    _assert_no_side_effects(env)


def test_s1_shadow_idle_project_records_due_deadline(env):
    """AC-S1: a shadow project with no eligible task but a due
    decision still gets a shadow.decision carrying the deadline
    action — the record is never skipped."""
    policy = _load(env.tmp_path)
    make_task(env, "t1", selector=pool("workers"), project_id="p1")
    env.conn.execute("UPDATE tasks SET status='waiting' WHERE task_id='t1'")
    _set_mode(env, "p1")
    now = env.clock.now()
    env.conn.execute(
        "INSERT INTO decisions (question_id, project_id, decision_class,"
        " owner, options, default_action, default_authorized, deadline,"
        " affected_tasks, status, created_at) VALUES ('Q-due', 'p1',"
        " 'technical', 'owner', '[\"hold\"]', 'hold', 1, ?, '[]',"
        " 'open', '1')", (now - 1,))
    env.conn.commit()

    autopilot.tick(env.conn, "p1", {"fake": env.runner},
                   now=now, policy=policy)
    events = _shadow_events(env, "p1")
    assert len(events) == 1
    assert events[0]["outcome"] == "idle" and events[0]["task_id"] is None
    assert events[0]["deadline_actions"] == [
        {"question_id": "Q-due", "action": "hold"}]
    _assert_no_side_effects(env)


def test_s1_shadow_reports_overdue_attempt_deadline_no_enforcement(env):
    """AC-S1: a project demoted to shadow with a stale running attempt
    reports the deadline action the tick WOULD take ('extend') while
    the attempt, its deadline and the decision ledger stay untouched —
    no reconcile probe, no enforcement."""
    policy = _load(env.tmp_path)
    make_account(env, "acctA", grants=(("p1", "worker", "fake"),))
    make_task(env, "t1", selector=exact("acctA"), project_id="p1")
    _set_mode(env, "p1")
    now = env.clock.now()
    env.conn.execute(
        "INSERT INTO fences (attempt_id, created_at) VALUES ('a1', '1')")
    fence = env.conn.execute("SELECT last_insert_rowid()").fetchone()[0]
    env.conn.execute(
        "UPDATE tasks SET active_fence=? WHERE task_id='t1'", (fence,))
    env.conn.execute(
        "INSERT INTO attempts (attempt_id, project_id, task_id,"
        " task_revision, role, backend, account_id, state, fence,"
        " deadline_at, created_at, updated_at) VALUES ('a1', 'p1', 't1',"
        " 1, 'worker', 'fake', 'acctA', 'running', ?, ?, ?, ?)",
        (fence, now - 1, str(now - 20), str(now - 20)))
    env.conn.commit()

    autopilot.tick(env.conn, "p1", {"fake": env.runner},
                   now=now, policy=policy)

    events = _shadow_events(env, "p1")
    assert len(events) == 1
    assert events[0]["deadline_actions"] == [
        {"attempt_id": "a1", "task_id": "t1", "action": "extend"}]
    att = attempt_row(env, "a1")
    assert att["state"] == "running"
    assert float(att["deadline_at"]) == now - 1     # never extended
    assert env.conn.execute(
        "SELECT COUNT(*) FROM decisions"
        " WHERE authority_ref LIKE 'deadline-%'").fetchone()[0] == 0
    assert env.runner._load()["handles"] == {}      # no probe/collect


def test_s1_shadow_gates_record_wait_reasons(env):
    """AC-S1: the shadow decision records what the allocator's gates
    would decide — an account with no grant makes the next eligible
    task a 'wait', not a dispatch, still with no side effects."""
    policy = _load(env.tmp_path)
    make_account(env, "acctA", pools=("workers",))   # no grant for p1
    make_task(env, "t1", selector=pool("workers"), project_id="p1")
    _set_mode(env, "p1")

    autopilot.tick(env.conn, "p1", {"fake": env.runner},
                   now=env.clock.now(), policy=policy)
    events = _shadow_events(env, "p1")
    assert len(events) == 1
    assert events[0]["task_id"] == "t1"
    assert events[0]["outcome"] == "wait"
    assert events[0]["wait_reason"] == "pool-empty"
    assert events[0]["account_id"] is None
    _assert_no_side_effects(env)


def test_s1_live_project_unaffected_and_shadow_sees_real_load(env):
    """AC-S1/AC-S2: mixed live+shadow tick_all — the live project
    dispatches normally (attempt, slots, runner start) while the
    shadow project contending for the SAME single-slot account records
    'capacity-full': shadow observes real load but draws nothing."""
    policy = _load(env.tmp_path)
    make_account(env, "acctA", pools=("workers",), capacity=1,
                 grants=(("p1", "worker", "fake"),
                         ("p2", "worker", "fake")))
    make_task(env, "t-live", selector=pool("workers"), project_id="p1")
    make_task(env, "t-shadow", selector=pool("workers"), project_id="p2")
    _set_mode(env, "p2")

    reports = autopilot.tick_all(env.conn, {"fake": env.runner},
                                 now=env.clock.now(), policy=policy)

    # live unaffected: real dispatch through the shared allocator
    launched = reports["p1"].dispatched["launched"]
    assert len(launched) == 1
    att = attempt_row(env, launched[0])
    assert att["state"] == "running" and att["account_id"] == "acctA"
    assert task_row(env, "t-live")["status"] == "in_progress"

    # shadow: decision only, sees the slot the live grant took — the
    # same reason a live dispatch would record when the pool's only
    # member is at capacity
    events = _shadow_events(env, "p2")
    assert len(events) == 1
    assert events[0]["task_id"] == "t-shadow"
    assert events[0]["outcome"] == "wait"
    assert events[0]["wait_reason"] == "pool-empty"
    assert task_row(env, "t-shadow")["status"] == "eligible"
    # exactly the live attempt exists; nothing bound to a shadow attempt
    assert env.conn.execute(
        "SELECT COUNT(*) FROM attempts WHERE project_id='p2'"
        ).fetchone()[0] == 0
    # the shadow candidate never entered the real round's fairness
    assert env.conn.execute(
        "SELECT COUNT(*) FROM fair_share_service"
        " WHERE project_id='p2'").fetchone()[0] == 0


# ------------------------------------------------------------------- AC-S2


def test_s2_two_shadows_contend_in_allocator_priority_order(env):
    """AC-S2: two shadow projects demand the same single-slot account
    through one pool — the M5 allocator's weighted-fair order runs the
    higher-priority project first, its virtual grant on the snapshot
    exhausts the account's capacity for the lower-priority project,
    and nothing is recorded: no slots, no fair-share service, no
    spend."""
    policy = _load(env.tmp_path, PRIORITIES)
    make_account(env, "acctA", pools=("workers",), capacity=1,
                 grants=(("pa", "worker", "fake"),
                         ("pb", "worker", "fake")))
    make_task(env, "t-a", selector=pool("workers"), project_id="pa")
    make_task(env, "t-b", selector=pool("workers"), project_id="pb")
    _set_mode(env, "pa")
    _set_mode(env, "pb")

    reports = autopilot.tick_all(env.conn, {"fake": env.runner},
                                 now=env.clock.now(), policy=policy)

    events = _shadow_events(env)
    assert len(events) == 2
    # priority 2 wins the untouched contended pools first (round 0);
    # the virtual draw then leaves pb nothing but a recorded wait —
    # ordering is the allocator's, not the projects' lexical order
    first, second = events
    assert first["project_id"] == "pa" and first["round"] == 0
    assert first["task_id"] == "t-a" and first["outcome"] == "dispatch"
    assert first["account_id"] == "acctA" and first["priority"] == 2.0
    assert second["project_id"] == "pb" and second["round"] == 1
    assert second["task_id"] == "t-b" and second["outcome"] == "wait"
    # the allocator's own answer when the pool's only member is
    # exhausted — the same reason reserve() returns live
    assert second["wait_reason"] == "pool-empty"
    assert [d["task_id"] for d in reports["pa"].shadow] == ["t-a"]
    assert [d["task_id"] for d in reports["pb"].shadow] == ["t-b"]

    _assert_no_side_effects(env)
    # no real fair-share service is recorded for shadow grants
    # (dispatch_pass_all creates the table inside its own tx even with
    # no live projects — it stays empty)
    assert env.conn.execute(
        "SELECT COUNT(*) FROM fair_share_service").fetchone()[0] == 0
    assert task_row(env, "t-a")["status"] == "eligible"
    assert task_row(env, "t-b")["status"] == "eligible"


def test_s2_shadow_cap_not_overrun(env):
    """AC-S2: a shadow project's per-project workers cap binds its
    virtual draws — the first task dispatches, the second records
    'cap-workers'; no cap overrun is recorded and nothing is
    reserved."""
    policy = _load(env.tmp_path, CAPPED)
    make_account(env, "acctA", pools=("workers",), capacity=2,
                 grants=(("pa", "worker", "fake"),))
    make_task(env, "t1", selector=pool("workers"), project_id="pa")
    make_task(env, "t2", selector=pool("workers"), project_id="pa")
    _set_mode(env, "pa")

    autopilot.tick_all(env.conn, {"fake": env.runner},
                       now=env.clock.now(), policy=policy)

    events = _shadow_events(env, "pa")
    assert len(events) == 2
    assert events[0]["task_id"] == "t1"
    assert events[0]["outcome"] == "dispatch"
    assert events[1]["task_id"] == "t2"
    assert events[1]["outcome"] == "wait"
    assert events[1]["wait_reason"] == "cap-workers"
    _assert_no_side_effects(env)


def test_s2_shadow_spend_refused_no_ledger(env):
    """AC-S2: a paid dispatch a live pass would refuse is recorded as
    'spend-refused' — but shadow records nothing else: no usage
    ledger, no escalation decision row, no notification."""
    policy = _load(env.tmp_path)
    make_account(env, "acctA", grants=(("p1", "worker", "fake"),))
    make_task(env, "t1", selector={**exact("acctA"), "model": "paid-1",
                                   "est_usd": 1.0}, project_id="p1")
    _set_mode(env, "p1")

    autopilot.tick_all(env.conn, {"fake": env.runner},
                       now=env.clock.now(), policy=policy)

    events = _shadow_events(env, "p1")
    assert len(events) == 1
    assert events[0]["outcome"] == "wait"
    assert events[0]["wait_reason"] == "spend-refused"
    _assert_no_side_effects(env)
    assert env.conn.execute(
        "SELECT COUNT(*) FROM decisions").fetchone()[0] == 0
    assert env.conn.execute(
        "SELECT COUNT(*) FROM notifications"
        " WHERE kind='owner_question'").fetchone()[0] == 0


def test_s2_shadow_worker_slot_pool_not_overrun(env):
    """AC-S2: the global worker-slot pool binds shadow draws the same
    as live — two shadow projects each with a worker task over 2 free
    slots plus a third contender: two virtual dispatches, the third
    records 'worker-slots-full'; real worker_slots stay empty."""
    policy = _load(env.tmp_path, PRIORITIES)
    make_account(env, "acctA", pools=("w",), capacity=3,
                 grants=(("pa", "worker", "fake"),
                         ("pb", "worker", "fake")))
    make_task(env, "t-a", selector=pool("w"), project_id="pa")
    make_task(env, "t-b1", selector=pool("w"), project_id="pb")
    make_task(env, "t-b2", selector=pool("w"), project_id="pb")
    _set_mode(env, "pa")
    _set_mode(env, "pb")
    # pb's second task makes the account capacity fine (3) but the
    # global worker pool (2 slots) is the binding constraint
    autopilot.tick_all(env.conn, {"fake": env.runner},
                       now=env.clock.now(), policy=policy)

    events = _shadow_events(env)
    outcomes = {(e["project_id"], e["task_id"]): (e["outcome"],
                                                e["wait_reason"])
                for e in events}
    assert outcomes[("pa", "t-a")] == ("dispatch", None)
    assert outcomes[("pb", "t-b1")] == ("dispatch", None)
    assert outcomes[("pb", "t-b2")] == ("wait", "worker-slots-full")
    # allocator order: pa's higher priority first
    assert events[0]["project_id"] == "pa"
    _assert_no_side_effects(env)
    assert env.conn.execute(
        "SELECT COUNT(*) FROM worker_slots").fetchone()[0] == 2


def test_s1_imported_tasks_route_and_select_honestly(env):
    """AC-S1: imported team-run tasks are evaluated under the REAL
    policy route — the snapshot substitutes the role's routed selector
    for the artificial teamrun:* pool (a placeholder that can predict
    nothing about a live dispatch), so the recorded selector IS the
    route a live worker task would be evaluated under: with no
    enrolled account, 'pool-empty'. The durable selector keeps the
    importer's namespaced pool, and a role the policy cannot route
    keeps it on the snapshot too — no route is fabricated."""
    policy = _load(env.tmp_path)
    ledger = env.tmp_path / "ledger.json"
    ledger.write_text(json.dumps({
        "schema_version": 2,
        "tasks": {
            "tw-1": {"kind": "worker", "team": "m1", "status": "pending",
                     "tier": "A", "owns": ["src/"], "agent": "claude-1"},
            "tw-lead": {"kind": "lead", "team": "m1", "status": "pending",
                        "agent": "lead-1"},
        }}))
    make_project(env, "p1")
    teamrun_import.import_ledger(env.conn, str(ledger), project_id="p1",
                                 now=env.clock.now())
    env.conn.execute(
        "UPDATE tasks SET status='eligible' WHERE project_id='p1'")
    _set_mode(env, "p1")

    autopilot.tick(env.conn, "p1", {"fake": env.runner},
                   now=env.clock.now(), policy=policy)

    by_task = {e["task_id"]: e for e in _shadow_events(env, "p1")}
    w = by_task["tw-1"]
    assert w["outcome"] == "wait" and w["wait_reason"] == "pool-empty"
    # the evaluated selector IS the routed pool — the same dispatch
    # decision a live worker task would produce on this DB
    assert w["selector"] == {"mode": "pool", "name": "workers"}
    assert w["routed_selector"] == {"mode": "pool", "name": "workers"}
    assert w["critic_tier"] == "A"               # the ledger's tier
    lead = by_task["tw-lead"]
    assert lead["outcome"] == "wait"
    assert lead["wait_reason"] == "pool-empty"
    assert lead["selector"] == {"mode": "pool", "name": "teamrun:lead-1"}
    assert lead["role"] == "pm"
    # 'pm' is not a policy-routable role here — reported unrouted,
    # never replaced by a guess
    assert lead["routed_selector"] is None
    # the source rows never moved — the importer's artificial
    # selectors are still the durable ones
    assert json.loads(task_row(env, "tw-1")["account_selector"]) == \
        {"mode": "pool", "name": "teamrun:claude-1"}
    assert json.loads(task_row(env, "tw-lead")["account_selector"]) == \
        {"mode": "pool", "name": "teamrun:lead-1"}
    _assert_no_side_effects(env)


def test_s2_all_shadow_fresh_db_virtual_slots(env):
    """AC-S2: a database that has never run a live tick has no
    worker_slots rows at all — the shadow round provisions the default
    pool on the SNAPSHOT (exactly what a live tick would create before
    its dispatch round), so two shadow projects contending for one
    enrolled account get a virtual dispatch for the higher priority
    and a wait for the lower — while the real DB gains no slot row
    and no source write of any kind."""
    policy = _load(env.tmp_path, PRIORITIES)
    make_account(env, "acctA", pools=("workers",), capacity=1,
                 grants=(("pa", "worker", "fake"),
                         ("pb", "worker", "fake")))
    make_task(env, "t-a", selector=pool("workers"), project_id="pa")
    make_task(env, "t-b", selector=pool("workers"), project_id="pb")
    _set_mode(env, "pa")
    _set_mode(env, "pb")
    # the fresh all-shadow state: no worker pool was ever provisioned
    env.conn.execute("DELETE FROM worker_slots")
    env.conn.commit()

    reports = autopilot.tick_all(env.conn, {"fake": env.runner},
                                 now=env.clock.now(), policy=policy)

    events = _shadow_events(env)
    assert len(events) == 2
    first, second = events
    assert first["project_id"] == "pa" and first["round"] == 0
    assert first["task_id"] == "t-a" and first["outcome"] == "dispatch"
    assert first["account_id"] == "acctA" and first["priority"] == 2.0
    assert second["project_id"] == "pb" and second["round"] == 1
    assert second["task_id"] == "t-b" and second["outcome"] == "wait"
    # the account's single slot is the binding constraint — not a
    # phantom worker-slots-full from the unprovisioned source
    assert second["wait_reason"] == "pool-empty"
    assert [d["task_id"] for d in reports["pa"].shadow] == ["t-a"]
    assert [d["task_id"] for d in reports["pb"].shadow] == ["t-b"]
    _assert_no_side_effects(env)
    # provisioning was snapshot-only: the source still has NO slot rows
    assert env.conn.execute(
        "SELECT COUNT(*) FROM worker_slots").fetchone()[0] == 0
    assert task_row(env, "t-a")["status"] == "eligible"
    assert task_row(env, "t-b")["status"] == "eligible"


def test_s2_imported_task_routes_and_dispatches_on_snapshot(env):
    """AC-S2: an imported pending task made eligible is simulated under
    the real policy route — the snapshot replaces the artificial
    teamrun:* selector — so with an account enrolled in the routed
    pool it records a virtual dispatch bound to that account. An
    explicit non-import selector in the same project is preserved
    verbatim, and the stored selectors never move."""
    policy = _load(env.tmp_path)
    ledger = env.tmp_path / "ledger.json"
    ledger.write_text(json.dumps({
        "schema_version": 2,
        "tasks": {
            "tw-1": {"kind": "worker", "team": "m1", "status": "pending",
                     "agent": "claude-1"},
        }}))
    make_project(env, "p1")
    teamrun_import.import_ledger(env.conn, str(ledger), project_id="p1",
                                 now=env.clock.now())
    env.conn.execute(
        "UPDATE tasks SET status='eligible' WHERE task_id='tw-1'")
    make_account(env, "acctA", pools=("workers",),
                 grants=(("p1", "worker", "fake"),))
    make_account(env, "acctB", grants=(("p1", "worker", "fake"),))
    make_task(env, "t-exp", selector=exact("acctB"), project_id="p1")
    _set_mode(env, "p1")

    reports = autopilot.tick(env.conn, "p1", {"fake": env.runner},
                           now=env.clock.now(), policy=policy)

    events = _shadow_events(env, "p1")
    assert len(events) == 2
    first, second = events                 # task_id order in the queue
    assert first["task_id"] == "t-exp"
    assert first["outcome"] == "dispatch"
    assert first["selector"] == {"mode": "exact", "id": "acctB"}
    assert first["account_id"] == "acctB"
    assert second["task_id"] == "tw-1"
    assert second["outcome"] == "dispatch"
    # the import's teamrun:claude-1 pool was evaluated as the routed
    # 'workers' pool — the decision a live worker task would get
    assert second["selector"] == {"mode": "pool", "name": "workers"}
    assert second["routed_selector"] == {"mode": "pool",
                                         "name": "workers"}
    assert second["account_id"] == "acctA"
    assert second["model"] == "backend-default"
    assert second["deadline_at"] == env.clock.now() + 3600.0
    assert [d["task_id"] for d in reports.shadow] == ["t-exp", "tw-1"]
    # the durable rows keep exactly what the importer/operator wrote
    assert json.loads(task_row(env, "tw-1")["account_selector"]) == \
        {"mode": "pool", "name": "teamrun:claude-1"}
    assert json.loads(task_row(env, "t-exp")["account_selector"]) == \
        {"mode": "exact", "id": "acctB"}
    _assert_no_side_effects(env)


def test_s2_imported_task_missing_routed_pool_waits(env):
    """AC-S2: an imported task whose routed pool has no enrolled member
    records the allocator's real 'pool-empty' wait under the routed
    selector — never the artificial teamrun:* placeholder, never a
    fabricated account."""
    policy = _load(env.tmp_path)
    ledger = env.tmp_path / "ledger.json"
    ledger.write_text(json.dumps({
        "schema_version": 2,
        "tasks": {
            "tw-1": {"kind": "worker", "team": "m1", "status": "pending",
                     "agent": "claude-1"},
        }}))
    make_project(env, "p1")
    teamrun_import.import_ledger(env.conn, str(ledger), project_id="p1",
                                 now=env.clock.now())
    env.conn.execute(
        "UPDATE tasks SET status='eligible' WHERE task_id='tw-1'")
    _set_mode(env, "p1")
    # no account is enrolled anywhere — the routed 'workers' pool is
    # missing entirely
    autopilot.tick(env.conn, "p1", {"fake": env.runner},
                   now=env.clock.now(), policy=policy)

    (ev,) = _shadow_events(env, "p1")
    assert ev["task_id"] == "tw-1"
    assert ev["outcome"] == "wait" and ev["wait_reason"] == "pool-empty"
    assert ev["selector"] == {"mode": "pool", "name": "workers"}
    assert ev["routed_selector"] == {"mode": "pool", "name": "workers"}
    assert ev["account_id"] is None
    assert json.loads(task_row(env, "tw-1")["account_selector"]) == \
        {"mode": "pool", "name": "teamrun:claude-1"}
    _assert_no_side_effects(env)


def test_s2_nonimport_teamrun_pool_selects_own_member(env):
    """AC-S2 regression (D-146): a task explicitly configured with a
    'teamrun:manual' pool — no import manifest names it — is evaluated
    under ITS OWN selector, not the role's route: the manual pool's
    enrolled member is virtually dispatched while an imported task in
    the same tick still routes through 'workers'. Provenance is the
    manifest, never the 'teamrun:' prefix. The durable selectors stay
    byte-identical."""
    policy = _load(env.tmp_path)
    make_account(env, "acctW", pools=("workers",),
                 grants=(("p1", "worker", "fake"),))
    make_account(env, "acctM", pools=("teamrun:manual",),
                 grants=(("p1", "worker", "fake"),))
    ledger = env.tmp_path / "ledger.json"
    ledger.write_text(json.dumps({"schema_version": 2, "tasks": {
        "t-imp": {"kind": "worker", "team": "m1", "status": "pending",
                  "agent": "claude-1"}}}))
    make_project(env, "p1")
    teamrun_import.import_ledger(env.conn, str(ledger), project_id="p1",
                                 now=env.clock.now())
    env.conn.execute(
        "UPDATE tasks SET status='eligible' WHERE task_id='t-imp'")
    make_task(env, "t-man", selector=pool("teamrun:manual"),
              project_id="p1")
    _set_mode(env, "p1")

    autopilot.tick(env.conn, "p1", {"fake": env.runner},
                   now=env.clock.now(), policy=policy)

    by_task = {e["task_id"]: e for e in _shadow_events(env, "p1")}
    man = by_task["t-man"]
    assert man["outcome"] == "dispatch"
    # evaluated under the operator's own pool — the member of
    # 'teamrun:manual', not the routed 'workers' account
    assert man["selector"] == {"mode": "pool", "name": "teamrun:manual"}
    assert man["account_id"] == "acctM"
    # the route is still reported for the role — reported, not applied
    assert man["routed_selector"] == {"mode": "pool", "name": "workers"}
    imp = by_task["t-imp"]
    assert imp["outcome"] == "dispatch" and imp["account_id"] == "acctW"
    assert imp["selector"] == {"mode": "pool", "name": "workers"}
    # neither durable row moved
    assert json.loads(task_row(env, "t-man")["account_selector"]) == \
        {"mode": "pool", "name": "teamrun:manual"}
    assert json.loads(task_row(env, "t-imp")["account_selector"]) == \
        {"mode": "pool", "name": "teamrun:claude-1"}
    _assert_no_side_effects(env)
