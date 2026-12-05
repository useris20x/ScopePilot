"""M5-MULTI: one autopilot tick covers all active projects (AC-4);
policy.toml per-project priority, caps and spend limit with weighted
fair share over shared account and worker slots (AC-5).

Every scenario drives the real DB, the real scheduler/autopilot/policy
code and a FakeRunner over real transactions; multi-project dispatch
shares the real worker_slots and account_slots tables. Nothing in
scheduler.py, autopilot.py or policy.py is stubbed.
"""

import json
import os
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from scopepilot import cli, gitops, scheduler
from scopepilot.autopilot import (TickReport, _resolve_promotion,
                                  run_forever, tick, tick_all)
from scopepilot.db import connect, tx
from scopepilot.policy import (PolicyError, ProjectPolicy, SpendRefused,
                               check_spend, load_policy, project_cap,
                               project_priority, route, spend_limit)
from helpers import (attempt_row, exact, make_account, make_project,
                     make_repo, make_task, pool, push_candidate,
                     task_row)

pytestmark = pytest.mark.integration

ROOT = Path(__file__).resolve().parents[1]
WGRANT = lambda pid: ((pid, "worker", "fake"),)
CGRANT = lambda pid: ((pid, "critic", "fake"),)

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
    p = tmp_path / "policy-multi.toml"
    p.write_text(text)
    return load_policy(p)


def _tick_all(env, policy=None):
    return tick_all(env.conn, {"fake": env.runner}, now=env.clock.now(),
                    policy=policy or load_policy())


def _set_limit(env, project_id, usd):
    """Set the owner-facing projects.spend_limit_usd (M6 AC-1) via the
    real `project set-spend-limit` CLI path."""
    assert cli.main(["--data-dir", env.data_dir, "project",
                     "set-spend-limit", "--project", project_id,
                     "--usd", str(usd)]) == 0


def make_project_repo(env, pid):
    """A per-project canonical repo under data_dir/repos/<pid>.git with
    one seed commit and the staging ref moved to it."""
    canon = gitops.init_canonical(os.path.join(env.data_dir, "repos"),
                                  pid)
    seed = str(env.tmp_path / f"seed-{pid}")
    gitops.git("clone", canon, seed)
    with open(os.path.join(seed, "README.md"), "w") as f:
        f.write(f"{pid}\n")
    gitops.git("add", "-A", cwd=seed)
    gitops.git("-c", "user.email=t@t", "-c", "user.name=t",
               "commit", "-m", "seed", cwd=seed)
    head = gitops.git("rev-parse", "HEAD", cwd=seed)
    gitops.git("fetch", seed, "HEAD:refs/heads/staging", cwd=canon)
    return canon, head, seed


def finish(env, att, output):
    handle = att["external_handle"]
    state = env.runner._load()
    state["handles"][handle].update(status="finished", output=output)
    env.runner._save(state)
    assert env.runner.collect(handle)["outcome"] == "completed"


def report_for(att, project_id, **over):
    doc = {
        "schema_version": 1,
        "project_id": project_id,
        "task_id": att["task_id"],
        "task_revision": f"{att['task_id']}-r{att['task_revision']}",
        "attempt_id": att["attempt_id"],
        "candidate_sha": "c" * 40,
        "changed_files": [{"path": "src/x.py", "change": "modified"}],
        "ac_map": [{"criterion_id": "AC-1", "code": ["src/x.py"],
                    "tests": ["tests/test_x.py"]}],
        "checks": [{"spec": "chk@1", "exit_status": 0, "status": "pass"}],
        "risks": [],
    }
    doc.update(over)
    return doc


# ---------------------------------------------------------------- AC-5
# policy.toml [projects.<id>]

@pytest.mark.unit
def test_ac5_policy_projects_parse(tmp_path):
    """AC-5: [projects.<id>] parses priority, caps and spend_limit_usd;
    unlisted projects get neutral defaults (priority 1, no caps, global
    spend limit)."""
    p = _load(tmp_path, BASE + """
[projects.alpha]
priority = 3
spend_limit_usd = 7.5

[projects.alpha.caps]
leads = 1
workers = 2
critics = 1
""")
    pp = p.projects["alpha"]
    assert isinstance(pp, ProjectPolicy)
    assert pp.priority == 3.0 and pp["priority"] == 3.0
    assert pp.caps == {"leads": 1, "workers": 2, "critics": 1}
    assert pp.spend_limit_usd == 7.5
    assert project_priority(p, "alpha") == 3.0
    assert project_cap(p, "alpha", "workers") == 2
    assert project_cap(p, "alpha", "critics") == 1
    assert project_cap(p, "alpha", "leads") == 1
    assert spend_limit(p, "alpha") == 7.5
    # unlisted project: neutral defaults
    assert project_priority(p, "beta") == 1.0
    assert project_cap(p, "beta", "workers") is None
    assert spend_limit(p, "beta") == 0
    # a policy without [projects] loads an empty mapping
    assert _load(tmp_path, BASE).projects == {}


@pytest.mark.unit
def test_ac5_policy_projects_validation(tmp_path):
    """AC-5: malformed [projects] entries raise PolicyError naming the
    dotted key path."""
    for extra, pat in (
            ("priority = 0", r"projects\.p1\.priority"),
            ("priority = -2", r"projects\.p1\.priority"),
            ('priority = "hi"', r"projects\.p1\.priority"),
            ("priority = true", r"projects\.p1\.priority"),
            ("unknown_key = 1", r"projects\.p1\.unknown_key"),
            ("caps = 3", r"projects\.p1\.caps"),
            ("spend_limit_usd = -1", r"projects\.p1\.spend_limit_usd"),
            ('spend_limit_usd = "x"', r"projects\.p1\.spend_limit_usd"),
            ("spend_limit_usd = true", r"projects\.p1\.spend_limit_usd")):
        with pytest.raises(PolicyError, match=pat):
            _load(tmp_path, BASE + f"\n[projects.p1]\n{extra}\n")
    for cap in ("foremen = 2", "workers = 0", "workers = -1",
                'workers = "two"', "workers = true", "leads = 0",
                "critics = 1.5"):
        with pytest.raises(PolicyError, match=r"projects\.p1\.caps"):
            _load(tmp_path, BASE + f"\n[projects.p1.caps]\n{cap}\n")
    with pytest.raises(PolicyError, match=r"projects\.p1"):
        _load(tmp_path, BASE + "\n[projects]\np1 = 3\n")


@pytest.mark.unit
def test_ac5_per_project_spend_limit(tmp_path):
    """AC-5: a project's spend_limit_usd overrides the global limit in
    check_spend; unlisted projects keep the global limit."""
    p = _load(tmp_path, BASE + """
[projects.rich]
spend_limit_usd = 10

[projects.poor]
spend_limit_usd = 0
""")
    # global limit 0: a paid model is refused without an override
    with pytest.raises(SpendRefused):
        check_spend(p, "paid-1", projected_usd=1)
    # rich allows paid spend up to 10
    check_spend(p, "paid-1", projected_usd=4, spent_usd=5,
                project_id="rich")
    with pytest.raises(SpendRefused, match="exceeds"):
        check_spend(p, "paid-1", projected_usd=6, spent_usd=5,
                    project_id="rich")
    # poor at 0 refuses paid even though it is listed
    with pytest.raises(SpendRefused):
        check_spend(p, "paid-1", projected_usd=1, project_id="poor")
    # unlisted project keeps the global limit
    with pytest.raises(SpendRefused):
        check_spend(p, "paid-1", projected_usd=1, project_id="ghost")
    # free models are still allowed everywhere
    check_spend(p, "free-1", project_id="poor")


# ---------------------------------------------------------------- AC-4
# one tick over all active projects


def test_ac4_tick_all_covers_all_projects(env):
    """AC-4: one tick_all runs every active project — two projects each
    dispatch their eligible worker task and get separate reports and
    per-project events."""
    make_project(env, "p1")
    make_project(env, "p2")
    make_account(env, "a1", pools=("workers",), grants=WGRANT("p1"))
    make_account(env, "a2", pools=("workers",), grants=WGRANT("p2"))
    make_task(env, "t1", selector=pool("workers"), project_id="p1")
    make_task(env, "t2", selector=pool("workers"), project_id="p2")

    reports = _tick_all(env)
    assert set(reports) == {"p1", "p2"}
    for pid, rep in reports.items():
        assert isinstance(rep, TickReport)
        (att_id,) = rep.dispatched["launched"]
        att = attempt_row(env, att_id)
        assert att["project_id"] == pid and att["state"] == "running"
    # per-project dispatch events
    evs = env.conn.execute(
        "SELECT project_id, payload FROM events"
        " WHERE kind='dispatch.round' ORDER BY project_id").fetchall()
    assert [e["project_id"] for e in evs] == ["p1", "p2"]
    assert json.loads(evs[0]["payload"])["launched"] == \
        reports["p1"].dispatched["launched"]

    # a second tick with no new input is idle for both projects
    reports2 = _tick_all(env)
    assert reports2["p1"].idle and reports2["p2"].idle


def test_ac4_run_forever_covers_all_projects(env):
    """AC-4: run_forever with project_id=None ticks every project; the
    report entry is a {project_id: TickReport} dict."""
    make_project(env, "p1")
    make_project(env, "p2")
    make_account(env, "a1", pools=("workers",), grants=WGRANT("p1"))
    make_account(env, "a2", pools=("workers",), grants=WGRANT("p2"))
    make_task(env, "t1", selector=pool("workers"), project_id="p1")
    make_task(env, "t2", selector=pool("workers"), project_id="p2")
    reports = run_forever(env.data_dir, None, once=True, conn=env.conn,
                          runners={"fake": env.runner}, clock=env.clock)
    assert len(reports) == 1
    assert set(reports[0]) == {"p1", "p2"}
    assert len(reports[0]["p1"].dispatched["launched"]) == 1
    assert len(reports[0]["p2"].dispatched["launched"]) == 1
    assert not os.path.exists(
        os.path.join(env.data_dir, "autopilot.pid"))


def test_ac4_cli_once_without_project_covers_all(env):
    """AC-4: `python3 -m scopepilot.autopilot --once` with no --project
    covers every project as a subprocess entry point."""
    make_project(env, "p1")
    e = dict(os.environ)
    e["PYTHONPATH"] = str(ROOT) + os.pathsep + e.get("PYTHONPATH", "")
    proc = subprocess.run(
        [sys.executable, "-m", "scopepilot.autopilot",
         "--data-dir", env.data_dir, "--once"],
        env=e, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    assert not os.path.exists(
        os.path.join(env.data_dir, "autopilot.pid"))


def test_ac4_reconcile_scoped_to_project(env):
    """AC-4: scheduler.reconcile(project_id=) resolves only that
    project's ambiguous attempts; another project's wait for its own
    pass."""
    env.runner._save({"handles": {}})     # probe can prove 'never'
    for pid, aid in (("p1", "aa1"), ("p2", "aa2")):
        make_project(env, pid)
        env.conn.execute(
            "INSERT INTO attempts (attempt_id, project_id, task_id,"
            " task_revision, role, backend, state, created_at, updated_at)"
            " VALUES (?,?,?,1,'worker','fake','reserved','0','0')",
            (aid, pid, f"t-{pid}"))
        env.conn.execute(
            "INSERT INTO dispatch_intents (intent_id, attempt_id,"
            " packet_digest, status, created_at)"
            " VALUES (?,?,?,'pending','0')", (f"di-{aid}", aid, "d"))

    rep = scheduler.reconcile(env.conn, {"fake": env.runner},
                              now=env.clock.now(), project_id="p1")
    assert rep["released"] == ["aa1"]
    assert attempt_row(env, "aa1")["state"] == "abandoned"
    assert attempt_row(env, "aa2")["state"] == "reserved"  # untouched

    rep2 = scheduler.reconcile(env.conn, {"fake": env.runner},
                               now=env.clock.now(), project_id="p2")
    assert rep2["released"] == ["aa2"]
    assert attempt_row(env, "aa2")["state"] == "abandoned"


def test_ac4_full_pipeline_per_project(env):
    """AC-4: tick_all drives the whole per-project pipeline — p1's
    worker collects, submits and verifies while p2 keeps dispatching;
    each project's report and events stay separate."""
    for pid, aid in (("p1", "a1"), ("p2", "a2")):
        canon, head, seed = make_project_repo(env, pid)
        make_project(env, pid)
        make_account(env, aid, pools=("workers",), grants=WGRANT(pid))
        make_task(env, f"task-{pid}", selector=pool("workers"),
                  project_id=pid, base_sha=head,
                  allowed_paths=["src/x.py"], criteria=("AC-1",))

    r1 = _tick_all(env)
    (att1,) = r1["p1"].dispatched["launched"]
    (att2,) = r1["p2"].dispatched["launched"]
    att = attempt_row(env, att1)
    seed = str(env.tmp_path / "seed-p1")
    sha = push_candidate(seed, att1, {"src/x.py": "x = 1\n"}, base=None)
    finish(env, att, json.dumps(report_for(att, "p1",
                                           candidate_sha=sha)))

    r2 = _tick_all(env)
    assert r2["p1"].collected == [{"attempt_id": att1,
                                 "task_id": "task-p1",
                                 "role": "worker", "candidate_sha": sha}]
    assert r2["p1"].submitted == [f"sub-{att1}"]
    assert r2["p1"].verified == [{"attempt_id": att1,
                                "task_id": "task-p1", "problems": [],
                                "check_results": []}]
    assert r2["p1"].critics_queued == [f"critic-task-p1-r1-{att1}"]
    # p2's report contains none of p1's pipeline output
    assert r2["p2"].collected == [] and r2["p2"].submitted == []
    assert r2["p2"].verified == []
    # events stay attributed to their own project
    kinds = {r[0] for r in env.conn.execute(
        "SELECT DISTINCT kind FROM events WHERE project_id='p2'")}
    assert "attempt.submitted" not in kinds
    assert env.conn.execute(
        "SELECT 1 FROM events WHERE project_id='p1'"
        " AND kind='attempt.submitted'").fetchone() is not None
    assert attempt_row(env, att2)["state"] == "running"


# ---------------------------------------------------------------- AC-5
# weighted fair share + per-project caps


def test_ac5_weighted_fair_share_no_starvation(env):
    """AC-5: 4 shared worker slots split 3:1 between a priority-3 and a
    priority-1 project — the low-priority project is never starved and
    the pool is never overrun."""
    scheduler.ensure_worker_slots(env.conn, 4)
    policy = _load(env.tmp_path, BASE + """
[projects.p-hi]
priority = 3

[projects.p-lo]
priority = 1
""")
    make_account(env, "acc-hi", pools=("hi",), grants=WGRANT("p-hi"),
                 capacity=4)
    make_account(env, "acc-lo", pools=("lo",), grants=WGRANT("p-lo"),
                 capacity=4)
    for i in range(4):
        make_task(env, f"hi-{i}", selector=pool("hi"), project_id="p-hi")
        make_task(env, f"lo-{i}", selector=pool("lo"), project_id="p-lo")

    res = scheduler.dispatch_pass_all(
        env.conn, {"fake": env.runner}, now=env.clock.now(),
        policy=policy)
    assert len(res["p-hi"]["launched"]) == 3     # weight 3 share
    assert len(res["p-lo"]["launched"]) == 1     # not starved
    assert env.conn.execute(
        "SELECT COUNT(*) FROM worker_slots"
        " WHERE attempt_id IS NULL").fetchone()[0] == 0
    # the rest wait for a free slot rather than overrunning the pool
    assert ("hi-3", "worker-slots-full") in res["p-hi"]["waiting"]
    assert all(r == "worker-slots-full"
               for _, r in res["p-lo"]["waiting"])


def test_ac5_shared_account_slots_fair_share(env):
    """AC-5: critic tasks share the account-slot pool — the same
    weighted 3:1 split applies to non-worker roles."""
    policy = _load(env.tmp_path, BASE + """
[projects.p-hi]
priority = 3

[projects.p-lo]
priority = 1
""")
    for pid, accs in (("p-hi", ("ch1", "ch2", "ch3")),
                      ("p-lo", ("cl1",))):
        for aid in accs:
            make_account(env, aid, pools=(f"c-{pid}",),
                         grants=CGRANT(pid))
    for i in range(4):
        make_task(env, f"chi-{i}", selector=pool("c-p-hi"),
                  project_id="p-hi", role="critic")
        make_task(env, f"clo-{i}", selector=pool("c-p-lo"),
                  project_id="p-lo", role="critic")

    res = scheduler.dispatch_pass_all(
        env.conn, {"fake": env.runner}, now=env.clock.now(),
        policy=policy)
    assert len(res["p-hi"]["launched"]) == 3
    assert len(res["p-lo"]["launched"]) == 1
    # remaining critic tasks wait on the shared pool, not worker slots
    assert ("clo-1", "pool-empty") in res["p-lo"]["waiting"]


def test_ac5_caps_workers_enforced(env):
    """AC-5: [projects.p1.caps].workers bounds live worker attempts — a
    second pass cannot overrun the cap either."""
    scheduler.ensure_worker_slots(env.conn, 3)
    policy = _load(env.tmp_path, BASE + """
[projects.p1]
priority = 1

[projects.p1.caps]
workers = 1
""")
    make_account(env, "a1", pools=("workers",), grants=WGRANT("p1"),
                 capacity=3)
    for i in range(3):
        make_task(env, f"t{i}", selector=pool("workers"),
                  project_id="p1")

    res = scheduler.dispatch_pass_all(
        env.conn, {"fake": env.runner}, now=env.clock.now(),
        policy=policy)
    assert len(res["p1"]["launched"]) == 1
    assert res["p1"]["waiting"] == [("t1", "cap-workers"),
                                  ("t2", "cap-workers")]
    live = env.conn.execute(
        "SELECT COUNT(*) FROM attempts WHERE project_id='p1'"
        " AND role='worker' AND state IN"
        " ('reserved','running','waiting_decision','cancelling',"
        "  'quarantined')").fetchone()[0]
    assert live == 1
    # a second pass still cannot overrun the cap
    res2 = scheduler.dispatch_pass_all(
        env.conn, {"fake": env.runner}, now=env.clock.now(),
        policy=policy)
    assert res2["p1"]["launched"] == []
    assert res2["p1"]["waiting"] == [("t1", "cap-workers"),
                                   ("t2", "cap-workers")]


def test_ac5_caps_critics_enforced(env):
    """AC-5: the critics bucket caps live critic attempts."""
    policy = _load(env.tmp_path, BASE + """
[projects.p1.caps]
critics = 1
""")
    make_account(env, "c1", pools=("critics",), grants=CGRANT("p1"),
                 capacity=3)
    for i in range(2):
        make_task(env, f"c{i}", selector=pool("critics"),
                  project_id="p1", role="critic")
    res = scheduler.dispatch_pass_all(
        env.conn, {"fake": env.runner}, now=env.clock.now(),
        policy=policy)
    assert len(res["p1"]["launched"]) == 1
    assert res["p1"]["waiting"] == [("c1", "cap-critics")]


def test_ac5_caps_are_per_project_not_global(env):
    """AC-5: a cap on one project does not constrain another — p1 caps
    workers at 1 while uncapped p2 keeps dispatching."""
    scheduler.ensure_worker_slots(env.conn, 3)
    policy = _load(env.tmp_path, BASE + """
[projects.p1.caps]
workers = 1
""")
    make_account(env, "a1", pools=("w1",), grants=WGRANT("p1"),
                 capacity=2)
    make_account(env, "a2", pools=("w2",), grants=WGRANT("p2"),
                 capacity=2)
    for i in range(2):
        make_task(env, f"t{i}", selector=pool("w1"), project_id="p1")
        make_task(env, f"u{i}", selector=pool("w2"), project_id="p2")
    res = scheduler.dispatch_pass_all(
        env.conn, {"fake": env.runner}, now=env.clock.now(),
        policy=policy)
    assert len(res["p1"]["launched"]) == 1
    assert res["p1"]["waiting"] == [("t1", "cap-workers")]
    assert len(res["p2"]["launched"]) == 2     # uncapped: both dispatch


def test_ac5_tick_all_dispatch_uses_shared_fair_round(env):
    """AC-4+AC-5: tick_all closes with ONE shared fair-share round — a
    high-priority project cannot drain the worker pool before a
    lower-priority project is served."""
    scheduler.ensure_worker_slots(env.conn, 2)
    policy = _load(env.tmp_path, BASE + """
[projects.p-hi]
priority = 3

[projects.p-lo]
priority = 1
""")
    make_account(env, "acc-hi", pools=("hi",), grants=WGRANT("p-hi"),
                 capacity=2)
    make_account(env, "acc-lo", pools=("lo",), grants=WGRANT("p-lo"),
                 capacity=2)
    for i in range(2):
        make_task(env, f"hi-{i}", selector=pool("hi"), project_id="p-hi")
    make_task(env, "lo-0", selector=pool("lo"), project_id="p-lo")

    reports = _tick_all(env, policy)
    # with sequential per-project dispatch p-hi would take both slots;
    # the shared round serves p-lo after p-hi's first claim
    assert len(reports["p-hi"].dispatched["launched"]) == 1
    assert len(reports["p-lo"].dispatched["launched"]) == 1
    held = env.conn.execute(
        "SELECT a.project_id, COUNT(*) FROM worker_slots w"
        " JOIN attempts a ON a.attempt_id=w.attempt_id"
        " GROUP BY a.project_id").fetchall()
    assert dict(held) == {"p-hi": 1, "p-lo": 1}


def test_ac5_caps_leads_enforced(env):
    """AC-5: the leads bucket caps live pm/architect/lead attempts — a
    second pm task is held by leads=1."""
    policy = _load(env.tmp_path, BASE + """
[projects.p1.caps]
leads = 1
""")
    make_account(env, "pm1", pools=("pms",),
                 grants=(("p1", "pm", "fake"),), capacity=3)
    for i in range(2):
        make_task(env, f"m{i}", selector=pool("pms"),
                  project_id="p1", role="pm")
    res = scheduler.dispatch_pass_all(
        env.conn, {"fake": env.runner}, now=env.clock.now(),
        policy=policy)
    assert len(res["p1"]["launched"]) == 1
    assert res["p1"]["waiting"] == [("m1", "cap-leads")]
    live = env.conn.execute(
        "SELECT COUNT(*) FROM attempts WHERE project_id='p1'"
        " AND role='pm' AND state IN"
        " ('reserved','running','waiting_decision','cancelling',"
        "  'quarantined')").fetchone()[0]
    assert live == 1


def test_ac5_concurrent_passes_respect_cap(env):
    """AC-5 (F2): two dispatch passes on separate connections cannot
    both pass the per-project role cap — the cap check and the slot
    claims run inside the same BEGIN IMMEDIATE transaction, so the
    passes serialize and at most one worker attempt is ever live."""
    scheduler.ensure_worker_slots(env.conn, 4)
    policy = _load(env.tmp_path, BASE + """
[projects.p1.caps]
workers = 1
""")
    make_account(env, "a1", pools=("workers",), grants=WGRANT("p1"),
                 capacity=4)
    for i in range(4):
        make_task(env, f"t{i}", selector=pool("workers"),
                  project_id="p1")

    barrier = threading.Barrier(2)
    results = [None, None]

    def run_pass(idx):
        c = connect(env.data_dir)
        barrier.wait()
        try:
            results[idx] = scheduler.dispatch_pass_all(
                c, {"fake": env.runner}, now=env.clock.now(),
                policy=policy)
        finally:
            c.close()

    threads = [threading.Thread(target=run_pass, args=(i,))
               for i in (0, 1)]
    for th in threads:
        th.start()
    for th in threads:
        th.join()

    launched = [a for r in results if r
                for a in r["p1"]["launched"]]
    assert len(launched) <= 1, (
        f"cap overrun: {len(launched)} launches, waits={results}")
    live = env.conn.execute(
        "SELECT COUNT(*) FROM attempts WHERE project_id='p1'"
        " AND role='worker' AND state IN"
        " ('reserved','running','waiting_decision','cancelling',"
        "  'quarantined')").fetchone()[0]
    assert live <= 1


def test_ac5_concurrent_reserve_no_duplicate_claim(env):
    """AC-5 (F4): two passes that snapshotted the same eligible task
    cannot both reserve it — the task claim is conditional on the task
    still being 'eligible' inside the reservation transaction."""
    make_account(env, "a1", grants=WGRANT("p1"), capacity=2)
    make_task(env, "t0", selector=exact("a1"), project_id="p1")

    barrier = threading.Barrier(2)
    outcomes = [None, None]

    def race(idx):
        c = connect(env.data_dir)
        task = c.execute(
            "SELECT * FROM tasks WHERE task_id='t0'").fetchone()
        barrier.wait()
        try:
            with tx(c):
                att, reason = scheduler.reserve(
                    c, task, now=env.clock.now())
            outcomes[idx] = att["attempt_id"] if att else f"none:{reason}"
        except Exception as e:
            outcomes[idx] = str(e)
        finally:
            c.close()

    threads = [threading.Thread(target=race, args=(i,)) for i in (0, 1)]
    for th in threads:
        th.start()
    for th in threads:
        th.join()

    # exactly one attempt exists and it owns the task's fence
    assert env.conn.execute(
        "SELECT COUNT(*) FROM attempts WHERE task_id='t0'"
    ).fetchone()[0] == 1
    assert "task-not-eligible" in outcomes, outcomes
    winners = [o for o in outcomes
               if not str(o).startswith(("none", "task-"))]
    assert len(winners) == 1, outcomes
    att = env.conn.execute(
        "SELECT * FROM attempts WHERE task_id='t0'").fetchone()
    assert task_row(env, "t0")["active_fence"] == att["fence"]
    # the loser freed everything it had optimistically claimed
    assert env.conn.execute(
        "SELECT COUNT(*) FROM account_slots WHERE attempt_id"
        " IS NOT NULL AND attempt_id != ?",
        (att["attempt_id"],)).fetchone()[0] == 0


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


def test_ac5_fair_share_repeated_rounds_and_restart(env):
    """AC-5 (F3): one shared worker slot + one shared account under
    continuously eligible work — the weighted-fair-share service
    history survives completions and a coordinator restart (fresh
    connection), the priority-3 project is served first, and the
    priority-1 project is never starved."""
    env.conn.execute("DELETE FROM worker_slots WHERE ordinal > 0")
    policy = _load(env.tmp_path, BASE + """
[projects.p-hi]
priority = 3

[projects.p-lo]
priority = 1
""")
    make_account(env, "shared", grants=(("p-hi", "worker", "fake"),
                                        ("p-lo", "worker", "fake")))
    for pid in ("p-hi", "p-lo"):
        make_project(env, pid)
        make_task(env, f"task-{pid}", selector=exact("shared"),
                  project_id=pid)

    expected = ["p-hi", "p-lo", "p-hi", "p-hi", "p-hi", "p-lo",
                "p-hi", "p-hi", "p-hi", "p-lo", "p-hi", "p-hi"]
    winners = []
    conn = env.conn
    for i in range(len(expected)):
        if i == 6:
            # simulated coordinator restart: a brand-new connection —
            # the service history must persist (it lives in the
            # attempts table, not in memory or slot occupancy)
            conn.close()
            conn = connect(env.data_dir)
        res = scheduler.dispatch_pass_all(
            conn, {"fake": env.runner}, now=env.clock.now(),
            policy=policy)
        won = [pid for pid in ("p-hi", "p-lo")
               if res[pid]["launched"]]
        assert len(won) == 1, f"round {i}: {res}"
        winners.append(won[0])
        _complete_and_recycle(conn, res[won[0]]["launched"][0])
    assert winners == expected
    assert winners.count("p-lo") == 3       # never starved
    # the shared pools were released cleanly every round
    assert conn.execute(
        "SELECT COUNT(*) FROM worker_slots"
        " WHERE attempt_id IS NOT NULL").fetchone()[0] == 0
    assert conn.execute(
        "SELECT COUNT(*) FROM account_slots"
        " WHERE attempt_id IS NOT NULL").fetchone()[0] == 0


def test_ac5_dispatch_enforces_spend_before_launch(env):
    """AC-5 (F1): the spend gate runs inside the reservation
    transaction — a task declaring a paid model is refused at the zero
    spend limit BEFORE reserve and launch: no attempt is created and
    the task stays eligible."""
    policy = _load(env.tmp_path, BASE)      # spend_limit_usd = 0
    make_account(env, "a1", pools=("workers",), grants=WGRANT("p1"),
                 capacity=3)
    scheduler.ensure_worker_slots(env.conn, 3)
    make_task(env, "t-paid",
              selector={**pool("workers"), "model": "paid-1"},
              project_id="p1")
    make_task(env, "t-free",
              selector={**pool("workers"), "model": "free-1"},
              project_id="p1")
    make_task(env, "t-nomodel", selector=pool("workers"),
              project_id="p1")

    res = scheduler.dispatch_pass_all(
        env.conn, {"fake": env.runner}, now=env.clock.now(),
        policy=policy)
    assert ("t-paid", "spend-refused") in res["p1"]["waiting"]
    assert len(res["p1"]["launched"]) == 2
    assert {attempt_row(env, a)["task_id"]
            for a in res["p1"]["launched"]} == {"t-free", "t-nomodel"}
    # refused before reserve: no attempt row, task still eligible
    assert task_row(env, "t-paid")["status"] == "eligible"
    assert env.conn.execute(
        "SELECT COUNT(*) FROM attempts WHERE task_id='t-paid'"
    ).fetchone()[0] == 0
    # the declared model is digest-bound into the dispatch packet and
    # reaches the runner
    free_att = next(a for a in res["p1"]["launched"]
                    if attempt_row(env, a)["task_id"] == "t-free")
    handle = env.runner.handle_for(free_att)
    assert handle is not None

    # an unlisted model fails closed
    make_task(env, "t-ghost",
              selector={**pool("workers"), "model": "ghost-model"},
              project_id="p1")
    res2 = scheduler.dispatch_pass_all(
        env.conn, {"fake": env.runner}, now=env.clock.now(),
        policy=policy)
    assert res2["p1"]["launched"] == []
    assert {t for t, _ in res2["p1"]["waiting"]} == {"t-ghost", "t-paid"}
    assert all(r == "spend-refused" for _, r in res2["p1"]["waiting"])


def test_ac5_dispatch_spend_override_and_recorded_spend(env):
    """AC-5 (F1): a project's spend_limit_usd override authorizes paid
    dispatch, and recorded USD spend counts toward the limit — a launch
    that would cross it is refused before reserve."""
    policy = _load(env.tmp_path, BASE + """
[projects.p1]
spend_limit_usd = 10

[projects.p2]
spend_limit_usd = 0
""")
    make_account(env, "a1", pools=("w1",), grants=WGRANT("p1"),
                 capacity=3)
    make_account(env, "a2", pools=("w2",), grants=WGRANT("p2"))
    scheduler.ensure_worker_slots(env.conn, 3)
    env.conn.execute(
        "INSERT INTO usage_records (record_id, account_id, attempt_id,"
        " project_id, kind, units, recorded_at) VALUES"
        " ('u1','a1',NULL,'p1','usd',8,0)")
    make_task(env, "t-over",
              selector={**pool("w1"), "model": "paid-1", "est_usd": 4},
              project_id="p1")
    # M6 AC-1: the owner-facing DB limit defaults to 0 and would refuse
    # all paid spend — raise p1's above the peak recorded+projected
    # total (8+4=12) so the M5 policy cap (10) stays the only binding
    # gate.
    _set_limit(env, "p1", 20)

    res = scheduler.dispatch_pass_all(
        env.conn, {"fake": env.runner}, now=env.clock.now(),
        policy=policy)
    assert res["p1"]["launched"] == []
    assert res["p1"]["waiting"] == [("t-over", "spend-refused")]  # 8+4>10
    assert task_row(env, "t-over")["status"] == "eligible"

    make_task(env, "t-cheap",
              selector={**pool("w1"), "model": "paid-1", "est_usd": 1},
              project_id="p1")
    # t-p2 carries a positive est_usd so the policy gate reaches the
    # cap check (a paid model with no estimate fails closed first,
    # policy.py:393), and p2's owner limit is raised above that
    # estimate so the M6 owner gate stays nonbinding — the p2 policy
    # cap of 0 is then the ONLY gate that can refuse it.
    make_task(env, "t-p2",
              selector={**pool("w2"), "model": "paid-1", "est_usd": 1},
              project_id="p2")
    _set_limit(env, "p2", 20)
    res2 = scheduler.dispatch_pass_all(
        env.conn, {"fake": env.runner}, now=env.clock.now(),
        policy=policy)
    assert len(res2["p1"]["launched"]) == 1        # 8+1 <= 10: allowed
    assert attempt_row(env, res2["p1"]["launched"][0])["task_id"] == \
        "t-cheap"
    assert ("t-over", "spend-refused") in res2["p1"]["waiting"]
    # p2's own policy limit of 0 refuses the same paid model
    assert ("t-p2", "spend-refused") in res2["p2"]["waiting"]


def test_ac5_dispatch_spend_role_route_model(env):
    """AC-5 (F1): when a task declares no model, the role's routed
    model applies — a paid routed model is refused at the zero limit
    before launch."""
    policy = _load(env.tmp_path, BASE.replace(
        'worker = { mode = "pool", name = "workers" }',
        'worker = { mode = "pool", name = "workers",'
        ' model = "paid-1" }'))
    make_account(env, "a1", pools=("workers",), grants=WGRANT("p1"))
    make_task(env, "t1", selector=pool("workers"), project_id="p1")
    res = scheduler.dispatch_pass_all(
        env.conn, {"fake": env.runner}, now=env.clock.now(),
        policy=policy)
    assert res["p1"]["launched"] == []
    assert res["p1"]["waiting"] == [("t1", "spend-refused")]


def test_ac5_role_dispatch_cost_keys_parse(tmp_path):
    """AC-5: optional model/est_usd keys on role entries parse and
    route; bad values raise PolicyError naming the dotted key."""
    p = _load(tmp_path, BASE.replace(
        'worker = { mode = "pool", name = "workers" }',
        'worker = { mode = "pool", name = "workers",'
        ' model = "free-1", est_usd = 0.5 }'))
    assert route(p, "worker")["model"] == "free-1"
    assert route(p, "worker")["est_usd"] == 0.5
    for bad in ("model = 3", 'model = ""', "est_usd = -1",
                'est_usd = "x"', "est_usd = true"):
        with pytest.raises(PolicyError, match=r"roles\.worker"):
            _load(tmp_path, BASE.replace(
                'worker = { mode = "pool", name = "workers" }',
                f'worker = {{ mode = "pool", name = "workers",'
                f' {bad} }}'))


def test_ac4_tick_all_requires_per_project_canonical(env):
    """AC-4/AC-5 (D-43/F9): under the all-project pass every project
    must declare its own canonical repo — repos/<pid>.git — and the
    shared legacy fallback data_dir/../canon.git is NOT consulted:
    a fallback-only project is skipped with a canonical.missing event
    while a project with its own repo still reconciles. The legacy
    fallback is kept only for sole-project deployments (F5 preserved —
    covered by test_m5_legacy)."""
    _, head, _ = make_repo(env.tmp_path)      # legacy tmp_path/canon.git
    _, p1_head, _ = make_project_repo(env, "p1")
    make_project(env, "p1")
    make_project(env, "p2")
    # identical pending intents: p1's resolves against its own canon
    # (staging == expected_old, no marker → 'unapplied'); p2's would
    # have resolved the same way against the legacy fallback — under
    # the strict per-project rule it must stay pending instead
    for intent, pid, expected in (("pub-p1", "p1", p1_head),
                                  ("pub-p2", "p2", head)):
        env.conn.execute(
            "INSERT INTO promotions (intent_id, project_id,"
            " milestone_revision, target_ref, expected_old, new_sha,"
            " marker_ref, status, created_at) VALUES"
            f" ('{intent}','{pid}','M1','refs/heads/staging',?,?,?,"
            " 'pending','0')",
            (expected, "d" * 40, f"refs/scopepilot/promotions/{intent}"))

    reports = _tick_all(env)
    assert reports["p1"].promotions_reconciled["unapplied"] == ["pub-p1"]
    assert reports["p2"].promotions_reconciled == \
        {"applied": [], "unapplied": [], "held": []}
    assert env.conn.execute(
        "SELECT status FROM promotions WHERE intent_id='pub-p2'"
    ).fetchone()["status"] == "pending"
    ev = env.conn.execute(
        "SELECT payload FROM events WHERE kind='canonical.missing'"
        " AND project_id='p2'").fetchone()
    assert ev is not None
    assert "repos/p2.git" in ev["payload"]
    # the fallback-only project was NOT resolved against canon.git
    assert env.conn.execute(
        "SELECT COUNT(*) FROM events WHERE kind='promotion.reconciled'"
        " AND project_id='p2'").fetchone()[0] == 0

    # the project-scoped tick applies the same deployment-count rule:
    # with two projects registered it must NOT resolve canon.git either
    # (the fallback is kept only for sole-project deployments — F5 is
    # covered by test_m5_legacy's single-project tick tests)
    rep = tick(env.conn, "p2", {"fake": env.runner},
               now=env.clock.now(), policy=load_policy())
    assert rep.promotions_reconciled == \
        {"applied": [], "unapplied": [], "held": []}


def test_ac4_reconcile_reattach_renews_deadline_before_defaults(env):
    """AC-4 (kill9 regression, D-46/F8): a reserved attempt whose
    authorized deadline lapsed during the coordinator outage is
    REATTACHED on runner evidence with its ORIGINAL deadline — never
    silently re-issued — and the overdue check with its bounded 2x
    extension cap runs immediately: this first offense extends once."""
    make_account(env, "a1", grants=WGRANT("p1"), capacity=1)
    make_task(env, "t0", selector=exact("a1"), project_id="p1")
    with tx(env.conn):
        att, reason = scheduler.reserve(
            env.conn, task_row(env, "t0"), now=env.clock.now())
    assert att is not None, reason
    # the child launched while the coordinator was down
    env.runner.start({"attempt_id": att["attempt_id"]})

    now = env.clock.now()
    # deadline lapsed by 1s: created=now-20, deadline=now-1 (duration 19)
    env.conn.execute(
        "UPDATE attempts SET created_at=?, deadline_at=?, updated_at=?"
        " WHERE attempt_id=?",
        (now - 20, now - 1, now, att["attempt_id"]))
    env.conn.commit()

    rep = tick(env.conn, "p1", {"fake": env.runner}, now=now,
               policy=load_policy())
    att2 = attempt_row(env, att["attempt_id"])
    assert rep.reconciled["reattached"] == [att["attempt_id"]]
    assert att2["state"] == "running"          # extended, not closed
    # overdue check cap: min(now + 19, created + 2*19) = now + 18
    assert float(att2["deadline_at"]) == now + 18
    assert len(rep.defaults_applied) == 1
    # F12: enforcement ran inside reconcile itself — the applied
    # default is reported through the reconcile report and merged into
    # the tick's defaults_applied
    assert rep.reconciled["defaults_applied"] == rep.defaults_applied
    dec = env.conn.execute(
        "SELECT authority_ref, answer FROM decisions WHERE question_id=?",
        (rep.defaults_applied[0],)).fetchone()
    assert dict(dec) == {"authority_ref": "deadline-extend:t0",
                         "answer": "extend"}
    assert task_row(env, "t0")["status"] == "in_progress"
    assert env.conn.execute(
        "SELECT status FROM dispatch_intents WHERE attempt_id=?",
        (att["attempt_id"],)).fetchone()["status"] == "launched"


def test_ac4_reconcile_reattach_past_cap_closes(env):
    """D-46/F8 second half: when the lapsed deadline is already past the
    bounded extension cap (created + 2*duration <= now), the reattach
    still happens on runner evidence and the overdue check closes and
    quarantines the attempt — no silent renewal, no false extend."""
    make_account(env, "a1", grants=WGRANT("p1"), capacity=1)
    make_task(env, "t0", selector=exact("a1"), project_id="p1")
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

    rep = tick(env.conn, "p1", {"fake": env.runner}, now=now,
               policy=load_policy())
    att2 = attempt_row(env, att["attempt_id"])
    assert rep.reconciled["reattached"] == [att["attempt_id"]]
    assert len(rep.defaults_applied) == 1
    # F12: the close default was applied inside reconcile and reported
    # through its defaults_applied list
    assert rep.reconciled["defaults_applied"] == rep.defaults_applied
    dec = env.conn.execute(
        "SELECT authority_ref, answer FROM decisions WHERE question_id=?",
        (rep.defaults_applied[0],)).fetchone()
    assert dict(dec) == {"authority_ref":
                         f"deadline-close:t0:{att['attempt_id']}",
                         "answer": "close"}
    assert att2["state"] == "quarantined"
    assert float(att2["deadline_at"]) == now - 15   # never rewritten
    assert task_row(env, "t0")["status"] == "closed"


def test_ac5_spend_reservation_accumulates(env):
    """AC-5 (D-43/F1): the projected spend of each reservation is
    charged into the project's USD usage inside the reservation
    transaction — serialized dispatches accumulate pending spend, so
    two $6 launches cannot both pass a $10 limit."""
    policy = _load(env.tmp_path, BASE + """
[projects.p1]
spend_limit_usd = 10
""")
    make_account(env, "a1", pools=("workers",), grants=WGRANT("p1"),
                 capacity=3)
    scheduler.ensure_worker_slots(env.conn, 3)
    make_task(env, "t-a",
              selector={**pool("workers"), "model": "paid-1",
                        "est_usd": 6}, project_id="p1")
    make_task(env, "t-b",
              selector={**pool("workers"), "model": "paid-1",
                        "est_usd": 6}, project_id="p1")
    # M6 AC-1: the owner-facing DB limit defaults to 0 and would refuse
    # all paid spend — raise it above the peak recorded+projected total
    # (6+6=12) so the M5 policy cap (10) stays the only binding gate.
    _set_limit(env, "p1", 20)

    res = scheduler.dispatch_pass_all(
        env.conn, {"fake": env.runner}, now=env.clock.now(),
        policy=policy)
    # t-a passed at spent=0 and charged its $6 authorization; t-b then
    # sees spent=6 and 6+6>10 is refused in the same pass
    (att_a,) = res["p1"]["launched"]
    assert attempt_row(env, att_a)["task_id"] == "t-a"
    assert res["p1"]["waiting"] == [("t-b", "spend-refused")]
    assert task_row(env, "t-b")["status"] == "eligible"
    charge = env.conn.execute(
        "SELECT units FROM usage_records WHERE record_id=?",
        (f"usd-{att_a}",)).fetchone()
    assert charge is not None and charge["units"] == 6
    # the pending charge is durable: a later pass still refuses t-b
    res2 = scheduler.dispatch_pass_all(
        env.conn, {"fake": env.runner}, now=env.clock.now(),
        policy=policy)
    assert res2["p1"]["launched"] == []
    assert res2["p1"]["waiting"] == [("t-b", "spend-refused")]


def test_ac5_dispatch_binds_routed_model_to_packet(env):
    """AC-5 (D-43/F7): when the task selector declares no model, the
    role's routed model is resolved ONCE at reservation and pinned
    into the durable selector — the packet bound by the digest and the
    packet sent to the runner carry the authorized model, never a
    re-resolved one."""

    class SpyRunner:
        name = "fake"

        def __init__(self, inner):
            self.inner = inner
            self.packets = []

        def __getattr__(self, n):
            return getattr(self.inner, n)

        def start(self, packet):
            self.packets.append(packet)
            return self.inner.start(packet)

    policy = _load(env.tmp_path, BASE.replace(
        'worker = { mode = "pool", name = "workers" }',
        'worker = { mode = "pool", name = "workers",'
        ' model = "free-1", est_usd = 0 }'))
    make_account(env, "a1", pools=("workers",), grants=WGRANT("p1"))
    make_task(env, "t1", selector=pool("workers"), project_id="p1")
    spy = SpyRunner(env.runner)

    res = scheduler.dispatch_pass_all(
        env.conn, {"fake": spy}, now=env.clock.now(), policy=policy)
    (att_id,) = res["p1"]["launched"]
    # stored at reservation: the routed model is pinned into the
    # durable selector the packet digest binds
    stored = json.loads(task_row(env, "t1")["account_selector"])
    assert stored["model"] == "free-1"
    # sent to the runner: the packet carries the stored model and the
    # digest proves it is the reservation-time binding
    (packet,) = spy.packets
    assert packet["model"] == "free-1"
    assert packet["packet_digest"] == \
        attempt_row(env, att_id)["packet_digest"]
    # digest-bound: a drifted model would have aborted the launch
    assert scheduler.packet_digest(
        {k: v for k, v in packet.items()
         if k in ("attempt_id", "project_id", "task_id",
                  "task_revision", "goal_revision",
                  "milestone_revision", "outcome_id", "outcome",
                  "journey", "task_spec", "check_specs",
                  "criterion_ids", "role", "backend", "base_sha",
                  "allowed_paths", "mandatory_checks", "dependencies",
                  "deadline_at", "fence", "account_id", "model",
                  "worker_network_isolation")}
    ) == packet["packet_digest"]


def test_ac5_failed_launch_never_retried_in_same_tick(env):
    """AC-5 (D-46): a launch that fails recycles its task to 'eligible',
    but the dispatch pass must never re-select it inside the same tick —
    at most one reservation/launch attempt per task per pass."""
    class FailingRunner:
        name = "fake"

        def __init__(self, inner):
            self.inner = inner
            self.starts = 0

        def __getattr__(self, n):
            return getattr(self.inner, n)

        def start(self, packet):
            self.starts += 1
            raise RuntimeError("start refused")

    make_account(env, "a1", grants=WGRANT("p1"))
    make_task(env, "t1", selector=exact("a1"), project_id="p1")
    env.runner._save({"handles": {}})    # probe -> 'never': clean failure
    runner = FailingRunner(env.runner)

    res = scheduler.dispatch_pass_all(
        env.conn, {"fake": runner}, now=env.clock.now(),
        policy=load_policy())
    assert runner.starts == 1            # never retried in this pass
    assert res["p1"]["launched"] == []
    assert res["p1"]["waiting"] == [("t1", "launch-failed")]
    attempts = env.conn.execute("SELECT * FROM attempts").fetchall()
    assert len(attempts) == 1
    assert attempts[0]["state"] == "failed"
    # the task was recycled — a LATER pass may retry, this one may not
    assert task_row(env, "t1")["status"] == "eligible"


def test_ac5_fair_service_counts_only_contended_pools(env):
    """AC-5 (D-43/F8): fair-share service counts only grants made
    while the pool was contended — a project's uncontended solo
    history leaves no service, so an incumbent is never penalized for
    private-pool work when a contender later joins its account."""
    env.conn.execute("DELETE FROM worker_slots WHERE ordinal > 0")
    policy = _load(env.tmp_path, BASE)
    make_account(env, "shared", grants=(("p-inc", "worker", "fake"),
                                      ("p-new", "worker", "fake")))
    for i in range(3):
        make_task(env, f"ti-{i}", selector=exact("shared"),
                  project_id="p-inc")

    # incumbent runs solo rounds: every grant is uncontended (only
    # p-inc demands the pools) and accrues NO fair-share service
    for _ in range(3):
        res = scheduler.dispatch_pass_all(
            env.conn, {"fake": env.runner}, now=env.clock.now(),
            policy=policy)
        (att_id,) = res["p-inc"]["launched"]
        _complete_and_recycle(env.conn, att_id)
    assert env.conn.execute(
        "SELECT COUNT(*) FROM fair_share_service"
        " WHERE project_id='p-inc'").fetchone()[0] == 0

    # a contender joins the same account + worker pool: both projects
    # start at equal service and alternate — the incumbent's history
    # does not starve it (uncontended grants were never counted)
    make_task(env, "tn", selector=exact("shared"), project_id="p-new")
    winners = []
    for _ in range(4):
        res = scheduler.dispatch_pass_all(
            env.conn, {"fake": env.runner}, now=env.clock.now(),
            policy=policy)
        won = [pid for pid in ("p-inc", "p-new") if res[pid]["launched"]]
        assert len(won) == 1, res
        winners.append(won[0])
        _complete_and_recycle(env.conn, res[won[0]]["launched"][0])
    assert winners == ["p-inc", "p-new", "p-inc", "p-new"]


def test_ac5_concurrent_passes_no_double_grant(env):
    """AC-5 (D-43/F3): the fair choice is revalidated inside the same
    write-locked transaction that reserves — two passes on separate
    connections over two projects sharing one worker slot and one
    account grant exactly one launch, never a stale-ordering double."""
    env.conn.execute("DELETE FROM worker_slots WHERE ordinal > 0")
    policy = _load(env.tmp_path, BASE)
    make_account(env, "shared", grants=(("p1", "worker", "fake"),
                                      ("p2", "worker", "fake")))
    for pid in ("p1", "p2"):
        make_task(env, f"t-{pid}", selector=exact("shared"),
                  project_id=pid)

    barrier = threading.Barrier(2)
    results = [None, None]

    def run_pass(idx):
        c = connect(env.data_dir)
        barrier.wait()
        try:
            results[idx] = scheduler.dispatch_pass_all(
                c, {"fake": env.runner}, now=env.clock.now(),
                policy=policy)
        finally:
            c.close()

    threads = [threading.Thread(target=run_pass, args=(i,))
               for i in (0, 1)]
    for th in threads:
        th.start()
    for th in threads:
        th.join()

    launched = [a for r in results if r
                for rep in r.values() for a in rep["launched"]]
    assert len(launched) == 1, f"double grant: {results}"
    # the contended grant charged exactly one service quantum per pool
    # it drew from, visible to any later serialized pass
    service = {r["pool"]: r["seconds"] for r in env.conn.execute(
        "SELECT pool, seconds FROM fair_share_service")}
    assert service == {"worker": 1, "acct:shared": 1}


def test_ac5_promotion_resolution_cas_keeps_newer_state(env):
    """AC-4 (D-43/F10): promotion resolution CASes on the expected
    'pending' state — a stale resolution computed from a snapshot can
    never overwrite a terminal result a concurrent pass committed."""
    _, head, _ = make_project_repo(env, "p1")
    make_project(env, "p1")
    env.conn.execute(
        "INSERT INTO promotions (intent_id, project_id,"
        " milestone_revision, target_ref, expected_old, new_sha,"
        " marker_ref, status, created_at) VALUES"
        " ('pub-1','p1','M1','refs/heads/staging',?,?,?,'pending','0')",
        (head, "d" * 40, "refs/scopepilot/promotions/pub-1"))

    now = env.clock.now()
    with tx(env.conn):
        assert _resolve_promotion(env.conn, "pub-1", "applied", "p1",
                                  now) is True
    # a stale 'unapplied' resolution from the same snapshot loses the
    # CAS — the committed result is never overwritten
    with tx(env.conn):
        assert _resolve_promotion(env.conn, "pub-1", "unapplied", "p1",
                                  now) is False
    row = env.conn.execute(
        "SELECT status FROM promotions WHERE intent_id='pub-1'"
    ).fetchone()
    assert row["status"] == "applied"
