"""M8A-COMPARE: AC-C1 shadow comparison report.

AC-C1: ``shadow_compare.compare_project(conn, P, LEDGER)`` reads a
team-run ledger read-only (prompt contents never touched), compares
each task's actual agent/model, attempt count, verification and critic
outcome and wall time against the project's recorded shadow.decision
events, lists mismatches first, and writes a deterministic JSON + short
markdown report under the data dir with totals for slot use and spend.

Ledgers and shadow.decision events are synthetic; the deterministic
golden fixture asserts the complete report document byte for byte.
"""

import json
import os

import pytest

from scopepilot import accounts, autopilot, db as db_mod
from scopepilot import shadow_compare, teamrun_import
from scopepilot.db import record_event
from scopepilot.errors import Conflict, NotFound
from scopepilot.policy import load_policy
from helpers import make_account, make_project, make_task, pool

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


# ------------------------------------------------------------- fixtures


def _attempt(n=1, agent="devin", model="swe-2-high",
             started="2026-11-29T10:00:00+0200",
             ended="2026-11-29T10:20:00+0200", status="needs_review", **kw):
    a = {"n": n, "agent": agent, "model": model, "account": None,
         "status": status, "started": started, "ended": ended,
         "exit": 0, "timeout": 3600, "error_class": None}
    a.update(kw)
    return a


def _task(kind="worker", team="M1", agent="devin", model="swe-2-high",
          status="pending", attempts=(), reviews=(), **kw):
    t = {"kind": kind, "team": team, "agent": agent, "model": model,
         "workspace": "/tmp/tr-ws", "owns": ["src/a.py"], "depends": [],
         "tier": "B", "required_checks": [CHECK_ARGV],
         "prompt_file": "/tmp/tr-ws/tasks/T/prompt.md",
         "status": status, "created": "2026-11-29T09:00:00+0200",
         "attempts": list(attempts), "reviews": list(reviews)}
    t.update(kw)
    return t


def _verification(task, attempt=1, passed=True):
    return {"task": task, "attempt": attempt, "cmd": [],
            "cwd": "/tmp/tr-ws",
            "checks": [{"cmd": CHECK_ARGV, "exit": 0 if passed else 1,
                        "passed": passed}],
            "required_checks": [CHECK_ARGV], "covers_required": True,
            "passed": passed,
            "started": "2026-11-29T10:21:00+0200",
            "ended": "2026-11-29T10:21:10+0200"}


def _critique(task, attempt=1, passed=True, unresolved=(),
              critic_task="T-critic"):
    return {"task": task, "attempt": attempt, "critic_task": critic_task,
            "critic_attempt": 1, "reviewer_agent": "codex",
            "reviewer_model": "gpt-6.1-terra", "passed": passed,
            "unresolved": list(unresolved), "report": {}}


def _ledger(tmp_path, tasks, *, verifications=(), critiques=(),
            review_issues=None, schema_version=2):
    doc = {"schema_version": schema_version,
           "contract": {"goal": "synthetic goal", "non_goals": [],
                        "constraints": [], "required_checks": []},
           "limits": {"max_workers": 4, "max_attempts": 2,
                      "timeout": 3600, "lead_timeout": 14400},
           "tasks": tasks, "verifications": list(verifications),
           "events": [], "account_usage": {},
           "review_issues": review_issues or {}, "critiques": list(critiques),
           "checkpoints": []}
    path = tmp_path / "ledger.json"
    path.write_text(json.dumps(doc))
    return str(path)


def _shadow(env, task_id, *, project_id="p1", outcome="dispatch",
            wait_reason=None, account_id="acctA", model=None,
            selector=None, routed_selector=None, critic_tier="B",
            projected_usd=0.0, priority=1.0, round_no=0):
    """Record one synthetic shadow.decision event in the shape
    autopilot._record_shadow_decision writes."""
    payload = {
        "mode": "shadow", "round": round_no, "task_id": task_id,
        "task_revision": 1, "role": "worker",
        "selector": selector or {"mode": "pool", "name": "workers"},
        "routed_selector": routed_selector or {"mode": "pool",
                                               "name": "workers"},
        "critic_tier": critic_tier, "outcome": outcome,
        "wait_reason": wait_reason, "account_id": account_id,
        "model": model, "projected_usd": projected_usd,
        "deadline_at": env.clock.now() + 3600.0, "deadline_actions": [],
        "priority": priority,
    }
    record_event(env.conn, "shadow.decision", "coordinator",
                 project_id=project_id, payload=json.dumps(payload),
                 now=env.clock.now())
    return payload


def _rows(report):
    return {r["task_id"]: r for r in report["tasks"]}


# ---------------------------------------------------------------- unit


@pytest.mark.unit
def test_ac_c1_unit_parse_ts():
    assert shadow_compare._parse_ts("2026-11-29T10:00:00+0200") == \
        shadow_compare._parse_ts("2026-11-29T10:00:00+02:00")
    assert shadow_compare._parse_ts("2026-11-29T10:00:00Z") == \
        shadow_compare._parse_ts("2026-11-29T10:00:00+00:00")
    assert shadow_compare._parse_ts(None) is None
    assert shadow_compare._parse_ts("") is None
    assert shadow_compare._parse_ts("not a date") is None
    assert shadow_compare._parse_ts(123) is None


@pytest.mark.unit
def test_ac_c1_unit_latest_entry_wins():
    entries = [{"task": "T", "attempt": 1, "passed": False},
               {"task": "T", "attempt": 2, "passed": True},
               {"task": "U", "attempt": 1, "passed": True}]
    assert shadow_compare._latest(entries, "T")["attempt"] == 2
    assert shadow_compare._latest(entries, "T")["passed"] is True
    assert shadow_compare._latest(entries, "Z") is None


@pytest.mark.unit
def test_ac_c1_unit_mismatch_codes(env):
    """Unit slice: each divergence code fires only on its own evidence —
    a wait outcome only when the ledger shows real attempts, a
    dispatch gap only when the ledger task closed with no attempts."""
    actual_ran = {"status": "accepted", "attempts": 2, "agent": "devin",
                  "agents": ["devin"], "models": ["swe-2-high"]}
    actual_pending = {"status": "pending", "attempts": 0, "agent": "devin",
                      "agents": [], "models": []}
    dispatch = {"outcome": "dispatch", "account_id": "acctA",
                "model": "swe-2-high",
                "selector": {"mode": "pool", "name": "teamrun:devin"}}
    wait = {"outcome": "wait", "wait_reason": "pool-empty",
            "account_id": None,
            "selector": {"mode": "pool", "name": "teamrun:devin"}}
    assert shadow_compare._mismatches(actual_ran, dispatch, "devin") == []
    assert shadow_compare._mismatches(actual_ran, wait) == \
        ["would-not-dispatch"]
    assert shadow_compare._mismatches(actual_pending, wait) == []
    assert shadow_compare._mismatches(actual_pending, dispatch, "devin") \
        == []
    assert shadow_compare._mismatches(actual_ran, None) == \
        ["no-shadow-decision"]
    assert shadow_compare._mismatches(actual_pending, None) == []
    wrong_model = {**dispatch, "model": "other-model"}
    assert shadow_compare._mismatches(actual_ran, wrong_model, "devin") == \
        ["model-mismatch"]
    assert shadow_compare._mismatches(actual_ran, dispatch, "codex") == \
        ["agent-mismatch"]


# ------------------------------------------------------- AC-C1/F4 (D-148)


@pytest.mark.unit
def test_ac_c1_f4_unit_no_agent_from_selector_or_account_id():
    """F4/D-148: no agent is derived from a selector name or the
    account_id — only the enrolled teamrun_agent attribute is compared;
    a selected account without one is the explicit unmapped mismatch."""
    actual = {"status": "accepted", "attempts": 1, "agent": "devin",
              "agents": ["devin"], "models": []}
    shadow = {"outcome": "dispatch",
              # even an account_id that names an agent is NOT a mapping
              "account_id": "devin",
              "selector": {"mode": "pool", "name": "teamrun:devin"},
              "routed_selector": {"mode": "pool", "name": "teamrun:devin"},
              "model": None}
    assert shadow_compare._mismatches(actual, shadow, None) == ["unmapped"]
    assert shadow_compare._mismatches(actual, shadow, "devin") == []
    # unmapped is listed first among a task's codes
    closed = {"status": "accepted", "attempts": 0, "agent": None,
              "agents": [], "models": []}
    assert shadow_compare._mismatches(closed, shadow, None) == \
        ["unmapped", "dispatch-not-executed"]


@pytest.mark.unit
def test_ac_c1_f4_unit_enroll_stores_and_maps_teamrun_agent(env):
    """F4 API: accounts.enroll persists the teamrun_agent attribute and
    _teamrun_agents exposes it; accounts enrolled without one map to
    None (unmapped)."""
    accounts.enroll(env.conn, account_id="acct-mapped", provider="p",
                    harness="h", alias="acct-mapped", owner="o",
                    teamrun_agent="devin", now=env.clock.now())
    accounts.enroll(env.conn, account_id="acct-plain", provider="p",
                    harness="h", alias="acct-plain", owner="o",
                    now=env.clock.now())
    assert env.conn.execute(
        "SELECT teamrun_agent FROM accounts WHERE account_id='acct-mapped'"
    ).fetchone()["teamrun_agent"] == "devin"
    assert env.conn.execute(
        "SELECT teamrun_agent FROM accounts WHERE account_id='acct-plain'"
    ).fetchone()["teamrun_agent"] is None
    assert shadow_compare._teamrun_agents(env.conn) == \
        {"acct-mapped": "devin", "acct-plain": None}


@pytest.mark.unit
def test_ac_c1_f4_unit_migration_adds_teamrun_agent(env):
    """F4: an existing database migrates safely — the column arrives
    nullable and every pre-existing account is unmapped (NULL), its
    other data untouched."""
    conn = db_mod.connect(str(env.tmp_path / "legacy"))
    db_mod.migrate(conn, env.clock)
    # simulate the pre-F4 shape: a fully migrated DB without the column
    conn.execute("ALTER TABLE accounts DROP COLUMN teamrun_agent")
    conn.execute(
        "INSERT INTO accounts (account_id, provider, harness, alias,"
        " authorized_owner, created_at)"
        " VALUES ('legacy', 'prov', 'har', 'legacy-alias', 'o', 't')")
    cols = [r[1] for r in conn.execute("PRAGMA table_info(accounts)")]
    assert "teamrun_agent" not in cols

    assert db_mod.migrate(conn, env.clock) == []   # no version to record
    cols = [r[1] for r in conn.execute("PRAGMA table_info(accounts)")]
    assert "teamrun_agent" in cols
    row = conn.execute(
        "SELECT provider, harness, teamrun_agent FROM accounts"
        " WHERE account_id='legacy'").fetchone()
    assert (row["provider"], row["harness"], row["teamrun_agent"]) == \
        ("prov", "har", None)
    # post-migration enrollment can declare the mapping
    accounts.enroll(conn, account_id="new", provider="p", harness="h",
                    alias="new", owner="o", teamrun_agent="codex",
                    now=env.clock.now())
    assert conn.execute(
        "SELECT teamrun_agent FROM accounts WHERE account_id='new'"
    ).fetchone()["teamrun_agent"] == "codex"
    conn.close()


# ------------------------------------------------------------ report


def test_ac_c1_compares_ledger_to_shadow_decisions(env):
    """AC-C1: per task the report lines up the ledger's actual
    agent/model, attempt count, verify and critic outcome and wall
    time with the latest shadow decision; mismatches sort first."""
    make_project(env, "p1")
    # F4: acctA's enrolled teamrun_agent is what makes T-done matched
    accounts.enroll(env.conn, account_id="acctA", provider="p",
                    harness="h", alias="acctA", owner="o",
                    teamrun_agent="devin", now=env.clock.now())
    tasks = {
        "T-done": _task(status="accepted",
                        attempts=[_attempt()],
                        reviews=[{"attempt": 1, "decision": "accept",
                                  "by": "team_lead",
                                  "ts": "2026-11-29T10:30:00+0200"}]),
        "T-drift": _task(agent="codex", model="gpt-6.1-terra",
                         status="accepted",
                         attempts=[_attempt(1, agent="codex",
                                            model="gpt-6.1-terra"),
                                   _attempt(2, agent="codex",
                                            model="kimi-k3.1-pro",
                                            started="2026-11-29T11:00:00"
                                                  "+0200",
                                            ended="2026-11-29T11:05:00"
                                                 "+0200")]),
        "T-planned": _task(status="pending"),
        "T-ran-unseen": _task(agent="opencode", model="m-free",
                              status="accepted", attempts=[_attempt()]),
    }
    ledger = _ledger(
        env.tmp_path, tasks,
        verifications=[_verification("T-done"),
                       _verification("T-drift", attempt=2, passed=False)],
        critiques=[_critique("T-done"),
                   _critique("T-drift", passed=False,
                             unresolved=["F1", "F2"])],
        review_issues={"T-drift": {"F1": {"status": "open"},
                                   "F2": {"status": "open"}}})
    _shadow(env, "T-done", model="swe-2-high",
            selector={"mode": "pool", "name": "teamrun:devin"})
    _shadow(env, "T-drift", outcome="wait", wait_reason="pool-empty",
            account_id=None, model="backend-default",
            selector={"mode": "pool", "name": "teamrun:codex"})
    _shadow(env, "T-ghost")
    record_event(env.conn, "shadow.decision", "coordinator",
                 project_id="p1", payload=json.dumps(
                     {"mode": "shadow", "task_id": None,
                      "outcome": "idle", "deadline_actions": []}),
                 now=env.clock.now())

    result = shadow_compare.compare_project(env.conn, "p1", ledger)
    report = result["report"]
    rows = _rows(report)

    # mismatches listed first, deterministic task order inside groups
    assert [r["task_id"] for r in report["tasks"]] == \
        ["T-drift", "T-ghost", "T-ran-unseen", "T-done", "T-planned"]
    assert [m["task_id"] for m in report["mismatches"]] == \
        ["T-drift", "T-ghost", "T-ran-unseen"]

    done = rows["T-done"]
    assert done["matched"] is True and done["mismatches"] == []
    assert done["team"] == "M1" and done["kind"] == "worker"
    assert done["actual"]["agent"] == "devin"
    assert done["actual"]["model"] == "swe-2-high"
    assert done["actual"]["attempts"] == 1
    assert done["actual"]["wall_seconds"] == 1200.0
    assert done["actual"]["verification"]["outcome"] == "passed"
    assert done["actual"]["critic"]["outcome"] == "passed"
    assert done["actual"]["review"]["decision"] == "accept"
    assert done["shadow"]["outcome"] == "dispatch"

    drift = rows["T-drift"]
    assert drift["matched"] is False
    assert drift["mismatches"] == ["would-not-dispatch", "model-mismatch"]
    assert drift["actual"]["models"] == ["gpt-6.1-terra", "kimi-k3.1-pro"]
    assert drift["actual"]["attempts"] == 2
    assert drift["actual"]["wall_seconds"] == 1500.0
    assert drift["actual"]["verification"]["outcome"] == "failed"
    assert drift["actual"]["critic"]["outcome"] == "failed"
    assert drift["actual"]["critic"]["unresolved"] == ["F1", "F2"]
    assert drift["actual"]["critic"]["open_issues"] == 2
    assert drift["shadow"]["wait_reason"] == "pool-empty"

    assert rows["T-ghost"]["mismatches"] == ["no-ledger-task"]
    assert rows["T-ghost"]["actual"] is None
    assert rows["T-ran-unseen"]["mismatches"] == ["no-shadow-decision"]
    assert rows["T-planned"]["matched"] is True
    assert rows["T-planned"]["shadow"] is None

    totals = report["totals"]
    assert totals["tasks"] == 5
    assert totals["matched"] == 2 and totals["mismatched"] == 3
    assert totals["ledger"]["attempts"] == 4
    assert totals["ledger"]["slot_seconds"] == 3900.0
    assert totals["ledger"]["spend_usd"] is None
    assert totals["ledger"]["verified"] == 1
    assert totals["ledger"]["critic_passed"] == 1
    assert totals["ledger"]["accepted"] == 1
    assert totals["shadow"]["events"] == 4
    assert totals["shadow"]["decisions"] == 3
    assert totals["shadow"]["idle"] == 1
    assert totals["shadow"]["dispatches"] == 2
    assert totals["shadow"]["waits"] == 1


def test_ac_c1_golden_fixture_is_deterministic(env):
    """AC-C1 golden: a fixed synthetic fixture produces one exact
    report document, byte-identical across repeated compares."""
    make_project(env, "p1")
    accounts.enroll(env.conn, account_id="acctA", provider="p",
                    harness="h", alias="acctA", owner="o",
                    teamrun_agent="devin", now=env.clock.now())
    ledger = _ledger(
        env.tmp_path,
        {"T-a": _task(status="accepted",
                      attempts=[_attempt()],
                      reviews=[{"attempt": 1, "decision": "accept",
                                "by": "team_lead",
                                "ts": "2026-11-29T10:30:00+0200"}]),
         "T-b": _task(agent="codex", model="gpt-6.1-terra",
                      status="accepted",
                      attempts=[_attempt(agent="codex",
                                         model="gpt-6.1-terra")])},
        verifications=[_verification("T-a")],
        critiques=[_critique("T-b", passed=False, unresolved=["F1"])])
    _shadow(env, "T-a", model="swe-2-high",
            selector={"mode": "pool", "name": "teamrun:devin"})
    _shadow(env, "T-b", outcome="wait", wait_reason="cap-workers",
            account_id=None, model="backend-default",
            selector={"mode": "pool", "name": "teamrun:codex"},
            projected_usd=0.25)

    first = shadow_compare.compare_project(
        env.conn, "p1", ledger, now=env.clock.now())
    second = shadow_compare.compare_project(
        env.conn, "p1", ledger, now=env.clock.now())
    assert shadow_compare.render_json(first["report"]) == \
        shadow_compare.render_json(second["report"])
    assert open(first["json_path"]).read() == \
        open(second["json_path"]).read()
    assert open(first["markdown_path"]).read() == \
        open(second["markdown_path"]).read()

    report = first["report"]
    expected = {
        "report": "shadow-compare",
        "project_id": "p1",
        "created_at": env.clock.now(),
        "ledger_sha256": report["ledger_sha256"],
        "ledger_schema_version": 2,
        "totals": {
            "tasks": 2, "matched": 1, "mismatched": 1,
            # T-b's latest shadow decision waited on 'cap-workers';
            # no row carries the 'unmapped' mismatch (D-168 counts)
            "cap_spend_violations": 1, "unmapped": 0,
            "ledger": {"attempts": 2, "slot_seconds": 2400.0,
                       "untimed_attempts": 0, "spend_usd": None,
                       "verified": 1, "critic_passed": 0, "accepted": 1},
            "shadow": {"events": 2, "idle": 0, "decisions": 2,
                       "dispatches": 1, "waits": 1,
                       "projected_usd": 0.25},
            "scopepilot": {"attempts": 0, "slots_held": 0,
                           "slot_seconds": 0, "spend_usd": 0},
        },
        "mismatches": [{"task_id": "T-b",
                        "codes": ["would-not-dispatch",
                                  "model-mismatch"]}],
        "tasks": [
            {"task_id": "T-b", "team": "M1", "kind": "worker",
             "role": "worker",
             "actual": {
                 "status": "accepted", "agent": "codex",
                 "model": "gpt-6.1-terra",
                 "agents": ["codex"], "models": ["gpt-6.1-terra"],
                 "attempts": 1, "untimed_attempts": 0,
                 "wall_seconds": 1200.0,
                 "verification": {"outcome": "none"},
                 "critic": {"outcome": "failed", "attempt": 1,
                            "critic_task": "T-critic",
                            "reviewer": "codex/gpt-6.1-terra",
                            "unresolved": ["F1"], "open_issues": 0},
                 "review": None, "spend_usd": None},
             "shadow": {
                 "mode": "shadow", "round": 0, "task_id": "T-b",
                 "task_revision": 1, "role": "worker",
                 "selector": {"mode": "pool", "name": "teamrun:codex"},
                 "routed_selector": {"mode": "pool", "name": "workers"},
                 "critic_tier": "B", "outcome": "wait",
                 "wait_reason": "cap-workers", "account_id": None,
                 "model": "backend-default", "projected_usd": 0.25,
                 "deadline_at": env.clock.now() + 3600.0,
                 "deadline_actions": [], "priority": 1.0},
             "teamrun_agent": None,
             "scopepilot": None,
             "mismatches": ["would-not-dispatch", "model-mismatch"],
             "matched": False},
            {"task_id": "T-a", "team": "M1", "kind": "worker",
             "role": "worker",
             "actual": {
                 "status": "accepted", "agent": "devin",
                 "model": "swe-2-high",
                 "agents": ["devin"], "models": ["swe-2-high"],
                 "attempts": 1, "untimed_attempts": 0,
                 "wall_seconds": 1200.0,
                 "verification": {"outcome": "passed", "attempt": 1,
                                  "checks_passed": 1, "checks_total": 1,
                                  "covers_required": True},
                 "critic": {"outcome": "none", "open_issues": 0},
                 "review": {"decision": "accept", "by": "team_lead"},
                 "spend_usd": None},
             "shadow": {
                 "mode": "shadow", "round": 0, "task_id": "T-a",
                 "task_revision": 1, "role": "worker",
                 "selector": {"mode": "pool", "name": "teamrun:devin"},
                 "routed_selector": {"mode": "pool", "name": "workers"},
                 "critic_tier": "B", "outcome": "dispatch",
                 "wait_reason": None, "account_id": "acctA",
                 "model": "swe-2-high", "projected_usd": 0.0,
                 "deadline_at": env.clock.now() + 3600.0,
                 "deadline_actions": [], "priority": 1.0},
             "teamrun_agent": "devin",
             "scopepilot": None,
             "mismatches": [], "matched": True},
        ],
    }
    assert report == expected
    # the stored document is the same deterministic bytes
    assert json.loads(open(first["json_path"]).read()) == report


def test_ac_c1_writes_json_and_markdown_under_data_dir(env):
    """AC-C1: both renderings land under <data_dir>/shadow-compare/
    with fixed per-project names; the markdown is short and leads
    with mismatches."""
    make_project(env, "p1")
    accounts.enroll(env.conn, account_id="acctA", provider="p",
                    harness="h", alias="acctA", owner="o",
                    teamrun_agent="devin", now=env.clock.now())
    ledger = _ledger(
        env.tmp_path,
        {"T-a": _task(status="accepted", attempts=[_attempt()]),
         "T-b": _task(status="pending")})
    _shadow(env, "T-a", model="swe-2-high")
    _shadow(env, "T-b", outcome="wait", wait_reason="pool-empty",
            account_id=None)

    result = shadow_compare.compare_project(env.conn, "p1", ledger)
    jpath = env.data_dir + "/shadow-compare/p1.json"
    mpath = env.data_dir + "/shadow-compare/p1.md"
    assert result["json_path"] == jpath
    assert result["markdown_path"] == mpath
    assert json.loads(open(jpath).read()) == result["report"]
    md = open(mpath).read()
    assert md == result["markdown"]
    assert md.startswith("# Shadow compare: p1\n")
    assert "## Mismatches" in md and "## Totals" in md
    assert "T-a" in md and "T-b" in md
    assert len(md.splitlines()) < 30          # stays short


def test_ac_c1_ledger_source_read_only(env):
    """AC-C1: the ledger file is data only — bytes and mtime are
    unchanged, and the compare writes nothing to the DB."""
    make_project(env, "p1")
    prompt = env.tmp_path / "prompt.md"
    prompt.write_text("PROMPT-CONTENT-NEVER-READ")
    os.chmod(prompt, 0)
    ledger = _ledger(env.tmp_path, {
        "T-a": _task(status="accepted", attempts=[_attempt()],
                     prompt_file=str(prompt))})
    _shadow(env, "T-a")
    before = open(ledger, "rb").read()
    before_mtime = os.stat(ledger).st_mtime_ns
    events_before = env.conn.execute(
        "SELECT COUNT(*) FROM events").fetchone()[0]

    result = shadow_compare.compare_project(env.conn, "p1", ledger)

    assert open(ledger, "rb").read() == before
    assert os.stat(ledger).st_mtime_ns == before_mtime
    # compare is read-only against the coordinator DB
    assert env.conn.execute(
        "SELECT COUNT(*) FROM events").fetchone()[0] == events_before
    assert "PROMPT-CONTENT-NEVER-READ" not in \
        shadow_compare.render_json(result["report"])
    assert "PROMPT-CONTENT-NEVER-READ" not in result["markdown"]


def test_ac_c1_missing_project_and_malformed_ledger_fail(env):
    ledger = _ledger(env.tmp_path, {"T-a": _task()})
    with pytest.raises(NotFound):
        shadow_compare.compare_project(env.conn, "nope", ledger)
    make_project(env, "p1")
    bad = env.tmp_path / "bad.json"
    bad.write_text("{not json")
    with pytest.raises(Conflict):
        shadow_compare.compare_project(env.conn, "p1", str(bad))
    for version in (1, 3, "2", None):
        ledger = _ledger(env.tmp_path, {"T-a": _task()},
                         schema_version=version)
        with pytest.raises(Conflict):
            shadow_compare.compare_project(env.conn, "p1", ledger)


# --------------------------------------------------------- integration


@pytest.mark.integration
def test_ac_c1_import_tick_compare_end_to_end(env):
    """AC-C1 integration: import a team-run ledger, run a real shadow
    tick (policy + allocator + FakeRunner + FakeClock), then compare —
    the recorded shadow.decision drives the divergence verdict."""
    make_project(env, "p1")
    tasks = {
        "T-worked": _task(agent="devin", model="swe-2-high",
                          status="accepted", attempts=[_attempt()]),
        "T-pending": _task(agent="devin", model="swe-2-high",
                           status="pending", depends=["T-worked"]),
    }
    ledger = _ledger(env.tmp_path, tasks,
                     verifications=[_verification("T-worked")],
                     critiques=[_critique("T-worked")])
    teamrun_import.import_ledger(env.conn, ledger, project_id="p1",
                                 now=env.clock.now())
    env.conn.execute(
        "UPDATE projects SET policy=? WHERE project_id='p1'",
        (json.dumps({"mode": "shadow"}),))
    env.conn.commit()
    # the imported tasks' teamrun:<agent> pools match no account —
    # imported rows keep their ledger statuses, so make the pending
    # one dispatchable for the shadow round
    env.conn.execute(
        "UPDATE tasks SET status='eligible' WHERE task_id='T-pending'")
    env.conn.commit()
    policy_path = env.tmp_path / "policy.toml"
    policy_path.write_text(POLICY)
    policy = load_policy(policy_path)

    autopilot.tick(env.conn, "p1", {"fake": env.runner},
                   now=env.clock.now(), policy=policy)

    result = shadow_compare.compare_project(env.conn, "p1", ledger)
    rows = _rows(result["report"])
    worked = rows["T-worked"]
    # the tick never considered the delivered task: real work with no
    # decision is a coverage mismatch
    assert worked["mismatches"] == ["no-shadow-decision"]
    assert worked["scopepilot"]["status"] == "delivered"
    pending = rows["T-pending"]
    assert pending["shadow"]["outcome"] == "wait"
    assert pending["shadow"]["wait_reason"] == "pool-empty"
    # pending task shadow-waited but never ran — agreement, not drift
    assert pending["matched"] is True
    assert pending["scopepilot"]["role"] == "worker"
    # real file output under the data dir
    assert result["json_path"].endswith("shadow-compare/p1.json")
    assert os.path.exists(result["markdown_path"])


@pytest.mark.integration
def test_ac_c1_shadow_dispatch_matches_enrolled_agent(env):
    """AC-C1 integration: a shadow tick over an enrolled account plus a
    matching ledger task converges to a fully matched row."""
    make_project(env, "p1")
    # F4: the enrolled teamrun_agent is the account -> agent mapping the
    # compare checks; acctA is enrolled as 'devin' (API path)
    accounts.enroll(env.conn, account_id="acctA", provider="p",
                    harness="h", alias="acctA", owner="o",
                    teamrun_agent="devin", now=env.clock.now())
    accounts.verify(env.conn, "acctA", assurance="provider-verified",
                    verification_type="canary", now=env.clock.now())
    accounts.grant(env.conn, "acctA", "p1", "worker", "fake")
    accounts.add_to_pool(env.conn, "workers", "acctA")
    policy_path = env.tmp_path / "policy.toml"
    policy_path.write_text(POLICY)
    policy = load_policy(policy_path)
    make_task(env, "T-live", selector=pool("workers"), project_id="p1")
    env.conn.execute(
        "UPDATE projects SET policy=? WHERE project_id='p1'",
        (json.dumps({"mode": "shadow"}),))
    env.conn.commit()
    # imported-contract shape: the same task id exists in the ledger
    ledger = _ledger(env.tmp_path, {
        "T-live": _task(agent="devin", model="backend-default",
                        status="accepted", attempts=[
                            _attempt(agent="devin",
                                     model="backend-default")])})

    autopilot.tick(env.conn, "p1", {"fake": env.runner},
                   now=env.clock.now(), policy=policy)
    result = shadow_compare.compare_project(env.conn, "p1", ledger)
    row = _rows(result["report"])["T-live"]
    assert row["shadow"]["outcome"] == "dispatch"
    assert row["shadow"]["account_id"] == "acctA"
    assert row["shadow"]["model"] == "backend-default"
    # the selected account's mapped agent equals the ledger's actual
    # agent, and the routed model matches the actual attempt
    assert row["teamrun_agent"] == "devin"
    assert row["mismatches"] == [] and row["matched"] is True
    totals = result["report"]["totals"]
    assert totals["matched"] == 1 and totals["mismatched"] == 0


@pytest.mark.integration
def test_ac_c1_f4_shadow_dispatch_to_unmapped_account(env):
    """AC-C1/F4 end to end: a real shadow tick dispatches to an enrolled
    account with no teamrun_agent — the compare reports the explicit
    'unmapped' mismatch, never assuming account_id is an agent."""
    make_project(env, "p1")
    # account_id deliberately names a team-run agent — still unmapped
    make_account(env, "devin", pools=("workers",),
                 grants=(("p1", "worker", "fake"),))
    policy_path = env.tmp_path / "policy.toml"
    policy_path.write_text(POLICY)
    policy = load_policy(policy_path)
    make_task(env, "T-live", selector=pool("workers"), project_id="p1")
    env.conn.execute(
        "UPDATE projects SET policy=? WHERE project_id='p1'",
        (json.dumps({"mode": "shadow"}),))
    env.conn.commit()
    ledger = _ledger(env.tmp_path, {
        "T-live": _task(agent="devin", model="backend-default",
                        status="accepted", attempts=[
                            _attempt(agent="devin",
                                     model="backend-default")])})

    autopilot.tick(env.conn, "p1", {"fake": env.runner},
                   now=env.clock.now(), policy=policy)
    report = shadow_compare.compare_project(env.conn, "p1", ledger)["report"]
    row = _rows(report)["T-live"]
    assert row["shadow"]["outcome"] == "dispatch"
    assert row["shadow"]["account_id"] == "devin"
    assert row["teamrun_agent"] is None
    assert row["mismatches"] == ["unmapped"]
    assert row["matched"] is False
    assert report["mismatches"] == [
        {"task_id": "T-live", "codes": ["unmapped"]}]


@pytest.mark.integration
def test_ac_c1_f4_compare_agent_mapping_and_unmapped_first(env):
    """AC-C1/F4: matching, mismatching and unmapped account mappings —
    unmapped mismatch rows list before every other mismatch regardless
    of task_id order."""
    make_project(env, "p1")
    for aid, agent in (("acctA", "devin"), ("acctB", "codex")):
        accounts.enroll(env.conn, account_id=aid, provider="p",
                        harness="h", alias=aid, owner="o",
                        teamrun_agent=agent, now=env.clock.now())
    accounts.enroll(env.conn, account_id="acctC", provider="p",
                    harness="h", alias="acctC", owner="o",
                    now=env.clock.now())
    ledger = _ledger(env.tmp_path, {
        "T-match": _task(agent="devin", status="accepted",
                         attempts=[_attempt(agent="devin")]),
        "T-wrong": _task(agent="devin", status="accepted",
                         attempts=[_attempt(agent="devin")]),
        "T-zzz-unmapped": _task(agent="devin", status="accepted",
                                attempts=[_attempt(agent="devin")]),
    })
    _shadow(env, "T-match", account_id="acctA")
    _shadow(env, "T-wrong", account_id="acctB")
    _shadow(env, "T-aaa-ghost", account_id="acctA")
    _shadow(env, "T-zzz-unmapped", account_id="acctC")

    report = shadow_compare.compare_project(env.conn, "p1", ledger)["report"]
    rows = _rows(report)
    assert rows["T-match"]["matched"] is True
    assert rows["T-match"]["teamrun_agent"] == "devin"
    assert rows["T-wrong"]["mismatches"] == ["agent-mismatch"]
    assert rows["T-wrong"]["teamrun_agent"] == "codex"
    assert rows["T-zzz-unmapped"]["mismatches"] == ["unmapped"]
    assert rows["T-aaa-ghost"]["mismatches"] == ["no-ledger-task"]
    # mismatches first; the unmapped row leads them all despite sorting
    # last by task_id
    assert [m["task_id"] for m in report["mismatches"]] == \
        ["T-zzz-unmapped", "T-aaa-ghost", "T-wrong"]
    assert [r["task_id"] for r in report["tasks"]] == \
        ["T-zzz-unmapped", "T-aaa-ghost", "T-wrong", "T-match"]
    assert report["totals"]["matched"] == 1
    assert report["totals"]["mismatched"] == 3
