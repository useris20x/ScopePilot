"""M8B-IDS: AC-N1 imported task-id coexistence.

AC-N1: two imported ledgers may share task ids across projects —
tasks keys globally on (task_id, task_revision), so when the bare id
is foreign-held the importer binds a deterministic project-suffixed
storage name, records it in the manifest entry's ``task_id``, keeps
dependency edges pointing at the stored rows and stays idempotent.
The shadow-compare report resolves stored ids back to the original
team-run ids; same-project collisions with unimported tasks still
fail closed.
"""

import json
import os

import pytest

from scopepilot import accounts, autopilot, shadow_compare, teamrun_import
from scopepilot.db import record_event
from scopepilot.errors import Conflict
from scopepilot.policy import load_policy
from helpers import make_project, make_task, pool, task_row

CHECK_ARGV = ["python3", "-m", "pytest", "tests/", "-q"]

POLICY = """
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
"""


def _task(**kw):
    t = {"kind": "worker", "team": "M1", "agent": "devin",
         "model": "backend-default", "workspace": "/tmp/tr-ws",
         "owns": ["src/a.py"], "depends": [], "tier": "B",
         "required_checks": [CHECK_ARGV],
         "prompt_file": "/tmp/tr-ws/tasks/T/prompt.md",
         "status": "pending",
         "created": "2026-11-30T00:00:00+0000",
         "attempts": [], "reviews": []}
    t.update(kw)
    return t


def _ledger(tmp_path, tasks, *, schema_version=2, name="ledger.json"):
    doc = {"schema_version": schema_version,
           "contract": {"goal": "synthetic goal", "non_goals": [],
                        "constraints": [],
                        "required_checks": [CHECK_ARGV]},
           "limits": {"max_workers": 4, "max_attempts": 2,
                      "timeout": 3600, "lead_timeout": 14400},
           "tasks": tasks, "verifications": [], "events": [],
           "account_usage": {}, "review_issues": {}, "critiques": [],
           "checkpoints": []}
    path = tmp_path / name
    path.write_text(json.dumps(doc))
    return str(path)


def _latest(conn, task_id, project_id):
    return conn.execute(
        "SELECT * FROM tasks WHERE task_id=? AND project_id=?"
        " ORDER BY task_revision DESC LIMIT 1",
        (task_id, project_id)).fetchone()


def _manifest(env, pid):
    """The latest teamrun.import manifest's tasks dict."""
    row = env.conn.execute(
        "SELECT payload FROM events WHERE kind='teamrun.import'"
        " AND project_id=? ORDER BY event_id DESC LIMIT 1",
        (pid,)).fetchone()
    return json.loads(row["payload"])["tasks"]


def _shadow(env, task_id, *, project_id, outcome="dispatch",
            wait_reason=None, account_id="acctA", model=None,
            selector=None):
    """Record one shadow.decision event in the shape
    autopilot._record_shadow_decision writes."""
    record_event(env.conn, "shadow.decision", "coordinator",
                 project_id=project_id, payload=json.dumps({
                     "mode": "shadow", "round": 0, "task_id": task_id,
                     "task_revision": 1, "role": "worker",
                     "selector": selector or {"mode": "pool",
                                              "name": "workers"},
                     "routed_selector": {"mode": "pool",
                                         "name": "workers"},
                     "critic_tier": "B", "outcome": outcome,
                     "wait_reason": wait_reason, "account_id": account_id,
                     "model": model, "projected_usd": 0.0,
                     "deadline_at": env.clock.now() + 3600.0,
                     "deadline_actions": [], "priority": 1.0}),
                 now=env.clock.now())


def _shadow_events(env, pid):
    return [json.loads(r["payload"]) for r in env.conn.execute(
        "SELECT payload FROM events WHERE kind='shadow.decision'"
        " AND project_id=? ORDER BY rowid", (pid,))]


def _rows(report):
    return {r["task_id"]: r for r in report["tasks"]}


def _snapshot(conn, table):
    return sorted(tuple(r) for r in conn.execute(
        f"SELECT * FROM {table}").fetchall())


# ------------------------------------------------------------------ unit


@pytest.mark.unit
def test_ac_n1_shared_task_ids_coexist_across_projects(env):
    """AC-N1: the same team-run ids import into two projects — the
    first claims the bare id, the second stores the deterministic
    project-suffixed name; both rows are full contract tasks."""
    make_project(env, "p1")
    make_project(env, "p2")
    tasks = {"shared": _task(status="accepted", owns=["src/x.py"]),
             "other": _task()}
    led1 = _ledger(env.tmp_path, tasks, name="p1.json")
    led2 = _ledger(env.tmp_path, dict(tasks), name="p2.json")

    out1 = teamrun_import.import_ledger(
        env.conn, led1, project_id="p1", now=env.clock.now())
    out2 = teamrun_import.import_ledger(
        env.conn, led2, project_id="p2", now=env.clock.now())

    # import summaries keep speaking original team-run ids
    assert sorted(out1["imported"]) == ["other", "shared"]
    assert sorted(out2["imported"]) == ["other", "shared"]
    p1 = {r["task_id"]: r for r in env.conn.execute(
        "SELECT * FROM tasks WHERE project_id='p1'")}
    p2 = {r["task_id"]: r for r in env.conn.execute(
        "SELECT * FROM tasks WHERE project_id='p2'")}
    assert sorted(p1) == ["other", "shared"]
    assert sorted(p2) == ["other--p2", "shared--p2"]
    # the stored row carries the same mapped contract state
    for bare, suffixed in (("shared", "shared--p2"),
                           ("other", "other--p2")):
        a, b = p1[bare], p2[suffixed]
        for col in ("status", "role", "milestone_revision", "risk",
                    "allowed_paths", "account_selector"):
            assert a[col] == b[col], (bare, col)
        # check pins are project-bound ids, but both pin one @1 spec
        assert len(json.loads(a["mandatory_checks"])) == 1
        assert len(json.loads(b["mandatory_checks"])) == 1
        assert json.loads(b["mandatory_checks"])[0].endswith("@1")
    assert p1["shared"]["allowed_paths"] == '["src/x.py"]'
    assert p2["shared--p2"]["allowed_paths"] == '["src/x.py"]'


@pytest.mark.unit
def test_ac_n1_first_import_claims_the_bare_name(env):
    """AC-N1: whichever project imports first keeps the bare id —
    reversing the import order reverses which side is namespaced."""
    make_project(env, "p1")
    make_project(env, "p2")
    led = _ledger(env.tmp_path, {"shared": _task()})
    teamrun_import.import_ledger(
        env.conn, led, project_id="p2", now=env.clock.now())
    teamrun_import.import_ledger(
        env.conn, led, project_id="p1", now=env.clock.now())
    assert task_row(env, "shared")["project_id"] == "p2"
    assert task_row(env, "shared--p1")["project_id"] == "p1"


@pytest.mark.unit
def test_ac_n1_dependencies_resolve_stored_names(env):
    """AC-N1: dependency edges (including a critic's review_of) are
    translated to the stored ids — the rows they reference are the
    rows this project actually holds, so validate_dependencies keeps
    working across namespacing."""
    make_project(env, "p1")
    make_project(env, "p2")
    tasks = {"base": _task(),
             "child": _task(depends=["base"]),
             "crit": _task(kind="critic", review_of="child")}
    led = _ledger(env.tmp_path, tasks)
    teamrun_import.import_ledger(
        env.conn, led, project_id="p1", now=env.clock.now())
    teamrun_import.import_ledger(
        env.conn, led, project_id="p2", now=env.clock.now())

    child = _latest(env.conn, "child--p2", "p2")
    assert json.loads(child["dependencies"]) == ["base--p2"]
    crit = _latest(env.conn, "crit--p2", "p2")
    assert json.loads(crit["dependencies"]) == ["child--p2"]


@pytest.mark.unit
def test_ac_n1_dep_on_task_absent_from_ledger_version(env):
    """AC-N1: a dep naming a team-run id bound by an earlier import —
    but absent from this ledger version — resolves through the prior
    manifest to the stored row."""
    make_project(env, "p1")
    make_project(env, "p2")
    led = _ledger(env.tmp_path, {"base": _task()})
    for pid in ("p1", "p2"):
        teamrun_import.import_ledger(
            env.conn, led, project_id=pid, now=env.clock.now())
    # ledger v2 drops 'base' and adds a task depending on its id —
    # the prior manifest's binding is what translates it
    led2 = _ledger(env.tmp_path, {"child": _task(depends=["base"])},
                   name="v2.json")
    teamrun_import.import_ledger(
        env.conn, led2, project_id="p2", now=env.clock.now())
    # 'child' is new and its bare name is free — it stores as-is —
    # while its dep resolves to the namespaced row p2 actually holds
    child = _latest(env.conn, "child", "p2")
    assert json.loads(child["dependencies"]) == ["base--p2"]


@pytest.mark.unit
def test_ac_n1_manifest_records_binding_and_reimport_idempotent(env):
    """AC-N1: the manifest entry keys the original id and binds the
    stored name; an identical re-import writes no task/check rows but
    still records its manifest — every successful import leaves one so
    consumers ordering on the last import (the cutover compare-fresh
    gate) see the re-import, never a stale one — and a changed ledger
    revises the stored row and re-binds the new revision."""
    make_project(env, "p1")
    make_project(env, "p2")
    led = _ledger(env.tmp_path, {"shared": _task()})
    teamrun_import.import_ledger(
        env.conn, led, project_id="p1", now=env.clock.now())
    teamrun_import.import_ledger(
        env.conn, led, project_id="p2", now=env.clock.now())

    entry = _manifest(env, "p2")["shared"]
    assert entry["task_id"] == "shared--p2"
    assert entry["revision"] == 1

    before = {t: _snapshot(env.conn, t)
              for t in ("tasks", "check_definitions")}
    env.clock.advance(10)
    out = teamrun_import.import_ledger(
        env.conn, led, project_id="p2", now=env.clock.now())
    assert out["unchanged"] == ["shared"] and out["imported"] == []
    assert out["revised"] == [] and out["checks_defined"] == []
    for t in before:
        assert _snapshot(env.conn, t) == before[t]
    # the identical re-import still recorded its manifest — identical
    # payload under a newer event — and provenance resolves as before
    rows = env.conn.execute(
        "SELECT payload, created_at FROM events"
        " WHERE kind='teamrun.import' AND project_id='p2'"
        " ORDER BY event_id").fetchall()
    assert len(rows) == 2
    assert json.loads(rows[1]["payload"]) == json.loads(rows[0]["payload"])
    assert float(rows[1]["created_at"]) > float(rows[0]["created_at"])
    _, latest2 = teamrun_import.imported_revisions(env.conn, "p2")
    assert latest2 == {"shared--p2": 1}

    changed = _ledger(env.tmp_path, {"shared": _task(status="accepted")},
                      name="changed.json")
    out = teamrun_import.import_ledger(
        env.conn, changed, project_id="p2", now=env.clock.now())
    assert out["revised"] == ["shared"]
    rev = _latest(env.conn, "shared--p2", "p2")
    assert rev["task_revision"] == 2 and rev["status"] == "delivered"
    entry = _manifest(env, "p2")["shared"]
    assert entry["task_id"] == "shared--p2" and entry["revision"] == 2
    # p1's bare row is untouched by p2's revision chain
    assert _latest(env.conn, "shared", "p1")["task_revision"] == 1


@pytest.mark.unit
def test_ac_n1_imported_revisions_keyed_by_stored_id(env):
    """AC-N1: imported_revisions keys the tasks-row id — the autopilot
    provenance join must find the namespaced rows, not the bare ids."""
    make_project(env, "p1")
    make_project(env, "p2")
    led = _ledger(env.tmp_path, {"shared": _task()})
    teamrun_import.import_ledger(
        env.conn, led, project_id="p1", now=env.clock.now())
    teamrun_import.import_ledger(
        env.conn, led, project_id="p2", now=env.clock.now())
    proven1, _ = teamrun_import.imported_revisions(env.conn, "p1")
    proven2, latest2 = teamrun_import.imported_revisions(env.conn, "p2")
    assert proven1 == {"shared": {1: "devin"}}
    assert proven2 == {"shared--p2": {1: "devin"}}
    assert latest2 == {"shared--p2": 1}


@pytest.mark.unit
def test_ac_n1_derived_name_falls_back_when_taken(env):
    """AC-N1: even the project-suffixed candidate can be foreign-held —
    resolution walks the numbered suffixes, never an IntegrityError."""
    make_project(env, "p1")
    make_project(env, "p2")
    teamrun_import.import_ledger(
        env.conn, _ledger(env.tmp_path, {"T": _task(), "T--p2": _task()}),
        project_id="p1", now=env.clock.now())
    teamrun_import.import_ledger(
        env.conn, _ledger(env.tmp_path, {"T": _task()}, name="p2.json"),
        project_id="p2", now=env.clock.now())
    assert task_row(env, "T--p2--2")["project_id"] == "p2"
    assert _manifest(env, "p2")["T"]["task_id"] == "T--p2--2"


@pytest.mark.unit
def test_ac_n1_same_project_unimported_collision_still_conflicts(env):
    """AC-N1: coexistence is across projects — a same-project tasks row
    the import did not create is still a fail-closed Conflict with no
    partial state."""
    make_project(env, "p1")
    make_project(env, "p2")
    make_task(env, "mine", selector=pool("ops"), project_id="p2")
    teamrun_import.import_ledger(
        env.conn, _ledger(env.tmp_path, {"mine": _task()}),
        project_id="p1", now=env.clock.now())
    with pytest.raises(Conflict, match="not created by"):
        teamrun_import.import_ledger(
            env.conn,
            _ledger(env.tmp_path, {"mine": _task()}, name="p2.json"),
            project_id="p2", now=env.clock.now())
    # nothing imported into p2; the manual row is the only p2 task
    assert [r["task_id"] for r in env.conn.execute(
        "SELECT task_id FROM tasks WHERE project_id='p2'")] == ["mine"]
    assert env.conn.execute(
        "SELECT COUNT(*) FROM check_definitions"
        " WHERE project_id='p2'").fetchone()[0] == 0


@pytest.mark.unit
def test_ac_n1_compare_exposes_original_team_run_ids(env):
    """AC-N1: shadow decisions and task rows cite the stored id, but
    the report's row keys, mismatches and markdown speak the original
    team-run ids; the stored name stays visible as scopepilot.task_id.
    """
    make_project(env, "p1")
    make_project(env, "p2")
    accounts.enroll(env.conn, account_id="acctA", provider="p",
                    harness="h", alias="acctA", owner="o",
                    teamrun_agent="devin", now=env.clock.now())
    tasks = {"shared": _task(status="pending")}
    led = _ledger(env.tmp_path, tasks)
    teamrun_import.import_ledger(
        env.conn, led, project_id="p1", now=env.clock.now())
    teamrun_import.import_ledger(
        env.conn, led, project_id="p2", now=env.clock.now())
    # the allocator's decision names the stored id
    _shadow(env, "shared--p2", project_id="p2", model="backend-default")

    report = shadow_compare.compare_project(env.conn, "p2", led)["report"]
    rows = _rows(report)
    assert sorted(rows) == ["shared"]
    row = rows["shared"]
    assert row["shadow"]["task_id"] == "shared--p2"
    assert row["scopepilot"]["task_id"] == "shared--p2"
    assert row["matched"] is True and row["mismatches"] == []
    assert report["mismatches"] == []
    # without the manifest mapping the stored id would read as a
    # coverage gap on both sides — the originals keep it aligned
    assert "shared--p2" not in \
        [m["task_id"] for m in report["mismatches"]]


@pytest.mark.unit
def test_ac_n1_compare_mismatch_lists_original_id(env):
    """AC-N1: a diverging namespaced task appears in the mismatch list
    under the ledger's own id, never the stored name."""
    make_project(env, "p1")
    make_project(env, "p2")
    tasks = {"shared": _task(
        status="accepted",
        attempts=[{"n": 1, "agent": "devin", "model": "backend-default",
                   "account": None, "status": "needs_review",
                   "started": "2026-11-29T10:00:00+0200",
                   "ended": "2026-11-29T10:20:00+0200", "exit": 0,
                   "timeout": 3600, "error_class": None}])}
    led = _ledger(env.tmp_path, tasks)
    teamrun_import.import_ledger(
        env.conn, led, project_id="p1", now=env.clock.now())
    teamrun_import.import_ledger(
        env.conn, led, project_id="p2", now=env.clock.now())
    _shadow(env, "shared--p2", project_id="p2", outcome="wait",
            wait_reason="pool-empty", account_id=None)
    report = shadow_compare.compare_project(env.conn, "p2", led)["report"]
    assert report["mismatches"] == [
        {"task_id": "shared", "codes": ["would-not-dispatch"]}]
    row = _rows(report)["shared"]
    assert row["scopepilot"]["task_id"] == "shared--p2"
    assert row["shadow"]["task_id"] == "shared--p2"


@pytest.mark.unit
def test_ac_n1_created_at_records_compare_clock(env):
    """D-168: the report stamps the compare clock as a float
    ``created_at`` — the passed clock verbatim, real wall time when
    none is given — and repeated compares on one clock stay
    byte-identical."""
    make_project(env, "p1")
    led = _ledger(env.tmp_path, {"tw-1": _task(status="pending")})
    teamrun_import.import_ledger(
        env.conn, led, project_id="p1", now=env.clock.now())

    report = shadow_compare.compare_project(
        env.conn, "p1", led, now=env.clock.now())
    assert report["report"]["created_at"] == float(env.clock.now())
    again = shadow_compare.compare_project(
        env.conn, "p1", led, now=env.clock.now())
    assert open(report["json_path"]).read() == \
        open(again["json_path"]).read()

    wall = shadow_compare.compare_project(env.conn, "p1", led)
    assert isinstance(wall["report"]["created_at"], float)


@pytest.mark.unit
def test_ac_n1_totals_counts_match_cutover_gate_counting(env):
    """D-168: ``totals.cap_spend_violations`` and ``totals.unmapped``
    are the integer counts the cutover gates' own functions compute on
    the same document — and they count under the ORIGINAL team-run
    ids, so a namespaced project's rows are still the rows the gate
    reads."""
    cutover = pytest.importorskip("scopepilot.cutover")
    make_project(env, "p1")
    make_project(env, "p2")
    tasks = {"shared": _task(status="pending"),
             "other": _task(status="pending")}
    led = _ledger(env.tmp_path, tasks)
    for pid in ("p1", "p2"):
        teamrun_import.import_ledger(
            env.conn, led, project_id=pid, now=env.clock.now())
    # 'shared' waits on a cap; 'other' dispatches to an account with
    # no enrolled teamrun_agent — events cite the stored ids
    _shadow(env, "shared--p2", project_id="p2", outcome="wait",
            wait_reason="cap-workers", account_id=None)
    _shadow(env, "other--p2", project_id="p2", outcome="dispatch",
            account_id="acctX")

    report = shadow_compare.compare_project(
        env.conn, "p2", led, now=env.clock.now())["report"]
    assert report["totals"]["cap_spend_violations"] == \
        len(cutover._cap_spend_violations(report)) == 1
    assert cutover._cap_spend_violations(report) == \
        [("shared", "cap-workers")]
    assert report["totals"]["unmapped"] == \
        len(cutover._unmapped(report)) == 1
    assert cutover._unmapped(report) == ["other"]
    # 'shared' is matched — the cap count is not a mismatch count
    assert _rows(report)["shared"]["matched"] is True


# ------------------------------------------------------------- integration


@pytest.mark.integration
def test_ac_n1_shadow_tick_records_stored_id_compare_maps_back(env):
    """AC-N1 end to end: real sqlite + FakeRunner + FakeClock — both
    projects import a shared-id ledger, run a real shadow round each,
    and each compare report lines the ledger's actuals up under the
    original team-run ids."""
    policy_path = env.tmp_path / "policy.toml"
    policy_path.write_text(POLICY)
    policy = load_policy(policy_path)
    for pid in ("p1", "p2"):
        make_project(env, pid)
        env.conn.execute(
            "UPDATE projects SET policy=? WHERE project_id=?",
            (json.dumps({"mode": "shadow"}), pid))
    env.conn.commit()
    accounts.enroll(env.conn, account_id="acctA", provider="p",
                    harness="h", alias="acctA", owner="o",
                    teamrun_agent="devin", now=env.clock.now())
    accounts.verify(env.conn, "acctA", assurance="provider-verified",
                    verification_type="canary", now=env.clock.now())
    for pid in ("p1", "p2"):
        accounts.grant(env.conn, "acctA", pid, "worker", "fake")
    accounts.add_to_pool(env.conn, "workers", "acctA")

    ledger = _ledger(env.tmp_path, {"shared": _task(status="pending")})
    teamrun_import.import_ledger(
        env.conn, ledger, project_id="p1", now=env.clock.now())
    teamrun_import.import_ledger(
        env.conn, ledger, project_id="p2", now=env.clock.now())

    # the namespaced import still routes through the manifest-keyed
    # provenance (_imported_revision_pools): the proposed imported
    # revision is promoted and decided like any imported task
    for pid in ("p1", "p2"):
        autopilot.tick(env.conn, pid, {"fake": env.runner},
                       now=env.clock.now(), policy=policy)
    (ev1,) = _shadow_events(env, "p1")
    (ev2,) = _shadow_events(env, "p2")
    assert ev1["task_id"] == "shared"
    assert ev2["task_id"] == "shared--p2"
    assert ev2["outcome"] == "dispatch" and ev2["account_id"] == "acctA"

    for pid in ("p1", "p2"):
        report = shadow_compare.compare_project(
            env.conn, pid, ledger)["report"]
        rows = _rows(report)
        assert sorted(rows) == ["shared"]
        row = rows["shared"]
        assert row["matched"] is True and row["mismatches"] == []
        assert row["shadow"]["outcome"] == "dispatch"
        assert row["teamrun_agent"] == "devin"
    assert _rows(report)["shared"]["scopepilot"]["task_id"] == \
        "shared--p2"
    # shadow mode only — nothing real was dispatched
    assert env.conn.execute(
        "SELECT COUNT(*) FROM attempts").fetchone()[0] == 0


@pytest.mark.integration
def test_ac_n1_reimport_after_both_projects_coexist(env):
    """AC-N1: a follow-on ledger revision updates only its own
    project's stored row — the sibling project's task of the same
    original id is never touched, and both re-imports stay
    idempotent."""
    make_project(env, "p1")
    make_project(env, "p2")
    tasks = {"shared": _task(status="pending"),
             "solo": _task(status="pending")}
    led = _ledger(env.tmp_path, tasks)
    for pid in ("p1", "p2"):
        teamrun_import.import_ledger(
            env.conn, led, project_id=pid, now=env.clock.now())

    tasks["shared"]["status"] = "accepted"
    led2 = _ledger(env.tmp_path, tasks, name="v2.json")
    out = teamrun_import.import_ledger(
        env.conn, led2, project_id="p2", now=env.clock.now())
    assert out["revised"] == ["shared"] and out["unchanged"] == ["solo"]
    assert _latest(env.conn, "shared--p2", "p2")["task_revision"] == 2
    assert _latest(env.conn, "shared", "p1")["task_revision"] == 1
    assert _latest(env.conn, "shared", "p1")["status"] == "proposed"
    # the new manifest still names the stored row for p2
    assert _manifest(env, "p2")["shared"]["task_id"] == "shared--p2"
    # and re-importing the unchanged v1 ledger into p1 touches no task
    # rows — only a fresh manifest event orders the gate on the import
    out = teamrun_import.import_ledger(
        env.conn, led, project_id="p1", now=env.clock.now())
    assert sorted(out["unchanged"]) == ["shared", "solo"]
    assert _latest(env.conn, "shared", "p1")["task_revision"] == 1


@pytest.mark.integration
def test_ac_g1_identical_reimport_orders_compare_fresh(env):
    """AC-G1 regression (lead repro): import -> compare -> identical
    re-import -> cutover must REFUSE 'compare-fresh'. The re-import
    records its own teamrun.import manifest, so the report written
    before it no longer postdates the LAST import; re-running the
    compare refreshes the ordering and the same cutover passes."""
    cutover = pytest.importorskip("scopepilot.cutover")
    make_project(env, "p1")
    env.conn.execute(
        "UPDATE projects SET policy=? WHERE project_id='p1'",
        (json.dumps({"mode": "shadow"}),))
    led = _ledger(env.tmp_path, {"tw-1": _task(status="pending")})
    t0 = env.clock.now()
    teamrun_import.import_ledger(
        env.conn, led, project_id="p1", now=t0)
    report = shadow_compare.compare_project(env.conn, "p1", led)
    # the report was written just after the first import...
    os.utime(report["json_path"], (t0 + 1, t0 + 1))
    # ...but the identical re-import records a NEWER manifest event
    env.clock.advance(10)
    out = teamrun_import.import_ledger(
        env.conn, led, project_id="p1", now=env.clock.now())
    assert out["unchanged"] == ["tw-1"]

    with pytest.raises(Conflict) as e:
        cutover.cutover(env.conn, "p1", approval="ok",
                        now=env.clock.now())
    assert e.value.gate == "compare-fresh"

    shadow_compare.compare_project(env.conn, "p1", led)
    out = cutover.cutover(env.conn, "p1", approval="ok",
                          now=env.clock.now())
    assert out["mode"] == "live"
