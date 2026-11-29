import json
import sys
import subprocess
from concurrent.futures import ThreadPoolExecutor

import pytest

from scopepilot import autopilot, contracts, decisions, notify, scheduler
from scopepilot.db import connect, migrate, tx
from scopepilot.errors import FenceError
from scopepilot.policy import load_policy
from helpers import (attempt_row, exact, free_account_slots, make_account,
                     make_project, make_task, task_row)

GRANT = ("p1", "worker", "fake")


@pytest.fixture
def db(tmp_path):
    conn = connect(str(tmp_path))
    migrate(conn)
    conn.execute("INSERT INTO projects (project_id, owner, goal_revision, created_at) VALUES ('p','o','1','0')")
    yield conn
    conn.close()


def ask(db, cls, **kwargs):
    return decisions.ask(db, project_id="p", decision_class=cls, owner="o",
                         default_action=kwargs.pop("default_action", "resume"), now=1, **kwargs)


def test_route_and_spend(db, tmp_path):
    q = ask(db, "technical", reason="safe")
    row = db.execute("SELECT * FROM decisions WHERE question_id=?", (q,)).fetchone()
    assert (row["status"], row["answer"], row["answered_by"], row["reason"]) == ("defaulted", "resume", "coordinator", "safe")
    db.execute("UPDATE projects SET spend_limit_usd=10 WHERE project_id='p'")
    under = ask(db, "spend_over_limit", projected_spend_usd=10)
    over = ask(db, "spend_over_limit", projected_spend_usd=10.01)
    design = ask(db, "design_flaw")
    assert db.execute("SELECT status FROM decisions WHERE question_id=?", (under,)).fetchone()[0] == "defaulted"
    lines = [json.loads(x) for x in (tmp_path / 'outbox/owner.jsonl').read_text().splitlines()]
    assert {x['question_id'] for x in lines} == {over, design}
    notify.retry(db, now=2)
    assert len((tmp_path / 'outbox/owner.jsonl').read_text().splitlines()) == 2
    with pytest.raises(ValueError):
        ask(db, "unknown")
    with pytest.raises(ValueError):
        ask(db, "spend_over_limit", projected_spend_usd=float('nan'))
    decisions.apply_due_defaults(db, now=100)
    assert db.execute("SELECT status FROM decisions WHERE question_id=?", (design,)).fetchone()[0] == 'open'
    decisions.answer(db, design, text='fix', answered_by='owner', now=101)
    assert db.execute("SELECT status FROM decisions WHERE question_id=?", (design,)).fetchone()[0] == 'answered'


def test_command_failure_and_retry(db, tmp_path):
    script = tmp_path / 'sink.py'
    output = tmp_path / 'delivered'
    script.write_text("import pathlib,sys\np=pathlib.Path(sys.argv[1])\nif not p.exists(): sys.exit(1)\np.write_text(sys.stdin.read())\n")
    policy = {"notification_command": [sys.executable, str(script), str(output)]}
    db.execute("UPDATE projects SET policy=? WHERE project_id='p'", (json.dumps(policy),))
    q = ask(db, 'design_flaw')
    row = db.execute("SELECT * FROM notifications").fetchone()
    assert row['status'] == 'pending' and row['last_error'] and row['attempts'] == 1
    output.touch()
    notify.retry(db, now=2)
    assert json.loads(output.read_text())['question_id'] == q
    assert db.execute("SELECT status FROM notifications").fetchone()[0] == 'delivered'


def test_transaction_rollback_discards_notification(db):
    with pytest.raises(RuntimeError):
        with tx(db):
            notify.send(db, 'owner_question', {'question_id': 'q', 'project_id': 'p'}, now=1)
            raise RuntimeError()
    assert db.execute('SELECT count(*) FROM notifications').fetchone()[0] == 0


def test_project_isolation_and_quarantine_hold(db):
    db.execute("INSERT INTO projects (project_id,owner,goal_revision,created_at) VALUES ('other','o','1','0')")
    for task, project in [('own', 'p'), ('foreign', 'other'), ('held', 'p')]:
        db.execute("INSERT INTO tasks (task_id,task_revision,project_id,goal_revision,milestone_revision,outcome_id,role,backend,account_selector,status,created_at) VALUES (?,1,?,'1','1','x','worker','fake','x','in_progress','0')", (task, project))
        db.execute("INSERT INTO attempts (attempt_id,project_id,task_id,task_revision,role,backend,state,created_at,updated_at) VALUES (?,?,?,1,'worker','fake',?,'0','0')", (task, project, task, 'quarantined' if task == 'held' else 'running'))
    db.execute("INSERT INTO worker_slots VALUES (0,'own'),(1,'held')")
    q = ask(db, 'design_flaw', affected_tasks=['own', 'foreign', 'held'])
    assert dict(db.execute("SELECT attempt_id,state FROM attempts").fetchall()) == {'own': 'quarantined', 'foreign': 'running', 'held': 'quarantined'}
    assert [r[0] for r in db.execute('SELECT attempt_id FROM worker_slots ORDER BY ordinal')] == ['own', 'held']
    decisions.answer(db, q, text='ok', answered_by='owner', now=2)
    assert db.execute("SELECT status FROM tasks WHERE task_id='foreign'").fetchone()[0] == 'in_progress'
    assert db.execute("SELECT status FROM tasks WHERE task_id='own'").fetchone()[0] == 'eligible'
    assert db.execute("SELECT state FROM attempts WHERE attempt_id='own'").fetchone()[0] == 'quarantined'
    assert [r[0] for r in db.execute("SELECT attempt_id FROM worker_slots ORDER BY ordinal")] == ['own', 'held']


def test_routine_resumes_waiting_task_unless_owner_hold(db):
    db.execute("INSERT INTO tasks (task_id,task_revision,project_id,goal_revision,milestone_revision,outcome_id,role,backend,account_selector,status,created_at) VALUES ('t',1,'p','1','1','x','worker','fake','x','waiting','0')")
    ask(db, 'technical', affected_tasks=['t'])
    assert db.execute("SELECT status FROM tasks WHERE task_id='t'").fetchone()[0] == 'eligible'
    q = ask(db, 'design_flaw', affected_tasks=['t'])
    ask(db, 'technical', affected_tasks=['t'])
    assert db.execute("SELECT status FROM tasks WHERE task_id='t'").fetchone()[0] == 'waiting'
    decisions.answer(db, q, text='ok', answered_by='owner', now=2)
    assert db.execute("SELECT status FROM tasks WHERE task_id='t'").fetchone()[0] == 'eligible'


def test_partial_outbox_repair_and_concurrent_retry(db, tmp_path):
    with tx(db):
        notify.send(db, 'owner_question', {'question_id': 'q', 'project_id': 'p'}, now=1)
    outbox = tmp_path / 'outbox'
    outbox.mkdir()
    (outbox / 'owner.jsonl').write_bytes(b'{"old":true}\n{"part')
    def deliver(_):
        conn = connect(str(tmp_path))
        try:
            notify.retry(conn, now=2)
        finally:
            conn.close()
    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(deliver, range(2)))
    lines = [json.loads(x) for x in (outbox / 'owner.jsonl').read_text().splitlines()]
    assert lines == [{'old': True}, {'_notification_id': 'owner_question:q', 'project_id': 'p', 'question_id': 'q'}]


@pytest.mark.parametrize('timeout', ['nan', 'inf', 0])
def test_invalid_timeout_and_single_retry_per_tick(env, timeout):
    """F6: a real tick retries a failed notification at most once — even
    though reconcile and deadline defaults nest inside it — and the next
    tick retries again even with the same now."""
    make_project(env, 'p1')
    env.conn.execute("UPDATE projects SET policy=? WHERE project_id='p1'",
                     (json.dumps({'notification_command': [sys.executable, '-c', 'pass'],
                                  'notification_timeout_s': timeout}),))
    with tx(env.conn):
        notify.send(env.conn, 'owner_question',
                    {'question_id': 'q', 'project_id': 'p1'}, now=1)
    now = env.clock.now()
    autopilot.tick(env.conn, 'p1', {'fake': env.runner}, now=now,
                   policy=load_policy())
    row = env.conn.execute(
        'SELECT attempts,last_error,status FROM notifications').fetchone()
    assert (row['attempts'], row['status']) == (1, 'pending')
    assert 'finite and positive' in row['last_error']
    autopilot.tick(env.conn, 'p1', {'fake': env.runner}, now=now,
                   policy=load_policy())
    assert env.conn.execute('SELECT attempts FROM notifications').fetchone()[0] == 2


def test_command_timeout_is_recorded_and_retried(db):
    policy = {'notification_command': [sys.executable, '-c', 'import time; time.sleep(1)'], 'notification_timeout_s': 0.02}
    db.execute("UPDATE projects SET policy=? WHERE project_id='p'", (json.dumps(policy),))
    ask(db, 'design_flaw')
    row = db.execute('SELECT status,attempts,last_error FROM notifications').fetchone()
    assert row[0] == 'pending' and row[1] == 1 and 'timed out' in row[2]
    notify.retry(db, now=2, project_id='p')
    assert db.execute('SELECT attempts FROM notifications').fetchone()[0] == 2


def test_command_receiver_must_deduplicate_after_crash(db, tmp_path):
    output = tmp_path / 'calls'
    script = tmp_path / 'sink.py'
    script.write_text("import json,os,pathlib,sys\np=pathlib.Path(sys.argv[1])\nwith p.open('a') as f: f.write(json.dumps([json.load(sys.stdin),os.environ.get('SCOPEPILOT_NOTIFY_ID')])+'\\n')\n")
    db.execute("UPDATE projects SET policy=? WHERE project_id='p'", (json.dumps({'notification_command': [sys.executable, str(script), str(output)]}),))
    ask(db, 'design_flaw')
    # Model a crash after the receiver acts and before the delivered commit.
    db.execute("UPDATE notifications SET status='pending', delivered_at=NULL")
    notify.retry(db, now=2)
    calls = [json.loads(line) for line in output.read_text().splitlines()]
    assert len(calls) == 2 and calls[0] == calls[1]
    assert calls[0][0]['question_id'] == calls[0][1]


@pytest.mark.parametrize("action,expected", [("resume", "eligible"), ("hold", "waiting"), ("cancel", "closed")])
def test_default_action_effect(db, action, expected):
    db.execute("INSERT INTO tasks (task_id,task_revision,project_id,goal_revision,milestone_revision,outcome_id,role,backend,account_selector,status,created_at) VALUES ('t',1,'p','1','1','x','worker','fake','x','waiting','0')")
    q = ask(db, 'technical', default_action=action, affected_tasks=['t'])
    assert db.execute("SELECT status FROM tasks WHERE task_id='t'").fetchone()[0] == expected
    assert db.execute("SELECT answer FROM decisions WHERE question_id=?", (q,)).fetchone()[0] == action


def _running_attempt(env):
    out = scheduler.dispatch_pass(env.conn, "p1", {"fake": env.runner},
                                  now=env.clock.now())
    return out["launched"][0]


@pytest.mark.parametrize(
    "action,task_status,att_state",
    [("resume", "in_progress", "running"),
     ("hold", "waiting", "quarantined"),
     ("cancel", "closed", "quarantined")])
def test_default_action_effect_on_live_attempt(env, action, task_status,
                                               att_state):
    """F2: each closed-set default applies its own effect. resume leaves
    live work alone; hold parks the task and fences its attempt like a
    pending question; cancel closes the task and quarantines the
    attempt (slots stay held until evidence resolves it)."""
    make_account(env, "acc-a", grants=[GRANT], capacity=1)
    make_task(env, "t1", selector=exact("acc-a"))
    att = _running_attempt(env)
    q = decisions.ask(env.conn, project_id="p1", decision_class="technical",
                      owner="o", default_action=action,
                      affected_tasks=["t1"], now=env.clock.now())
    assert task_row(env, "t1")["status"] == task_status
    assert attempt_row(env, att)["state"] == att_state
    row = env.conn.execute(
        "SELECT status,answer,answered_by FROM decisions"
        " WHERE question_id=?", (q,)).fetchone()
    assert tuple(row) == ("defaulted", action, "coordinator")


def test_answer_successor_reserve_and_reconcile(env):
    """F7: after the owner answers, the resumed task reserves a
    successor while the quarantined attempt still holds its slot;
    reconcile then resolves the quarantine on runner evidence without
    touching the successor."""
    make_account(env, "acc-a", grants=[GRANT], capacity=2)
    make_task(env, "t1", selector=exact("acc-a"))
    att = _running_attempt(env)
    q = decisions.ask(env.conn, project_id="p1",
                      decision_class="design_flaw", owner="o",
                      affected_tasks=["t1"], now=env.clock.now())
    assert attempt_row(env, att)["state"] == "quarantined"
    assert task_row(env, "t1")["status"] == "waiting"
    decisions.answer(env.conn, q, text="resume", answered_by="owner",
                     now=env.clock.now())
    assert task_row(env, "t1")["status"] == "eligible"
    with tx(env.conn):
        succ, reason = scheduler.reserve(env.conn, task_row(env, "t1"),
                                         now=env.clock.now())
    assert succ is not None, reason
    assert succ["attempt_id"] != att
    env.runner.start({"attempt_id": succ["attempt_id"],
                      "packet_digest": succ["packet_digest"]})
    report = scheduler.reconcile(env.conn, {"fake": env.runner},
                                 now=env.clock.now(), project_id="p1")
    assert att in report["released"]
    assert attempt_row(env, att)["state"] == "stopped"
    assert succ["attempt_id"] in report["reattached"]
    assert attempt_row(env, succ["attempt_id"])["state"] == "running"
    assert task_row(env, "t1")["status"] == "in_progress"
    assert free_account_slots(env, "acc-a") == 1


def test_invalid_default_rejected(db):
    with pytest.raises(ValueError):
        ask(db, 'technical', default_action='continue')


def test_spend_cli_routes_under_and_over_limit(db, tmp_path):
    db.execute("UPDATE projects SET spend_limit_usd=10 WHERE project_id='p'")
    for amount in ('10', '10.01'):
        result = subprocess.run([sys.executable, '-m', 'scopepilot', '--data-dir', str(tmp_path),
                                 'decision', 'ask', '--project', 'p', '--class', 'spend_over_limit',
                                 '--owner', 'o', '--default', 'resume', '--projected-spend-usd', amount],
                                capture_output=True, text=True)
        assert result.returncode == 0, result.stderr
    assert [r[0] for r in db.execute("SELECT status FROM decisions ORDER BY rowid")] == ['defaulted', 'open']
    assert len((tmp_path / 'outbox/owner.jsonl').read_text().splitlines()) == 1


def test_retry_scoped_to_project(db):
    db.execute("INSERT INTO projects (project_id,owner,goal_revision,created_at) VALUES ('other','o','1','0')")
    with tx(db):
        for project in ('p', 'other'):
            notify.send(db, 'owner_question', {'question_id': project, 'project_id': project}, now=1)
    notify.retry(db, now=1, project_id='p')
    assert dict(db.execute("SELECT notification_id,status FROM notifications")) == {'owner_question:p': 'delivered', 'owner_question:other': 'pending'}


def _failing_command(env, tmp_path):
    """A notification command that records each invocation then fails."""
    calls = tmp_path / 'calls'
    script = tmp_path / 'fail.py'
    script.write_text(
        "import pathlib,sys\n"
        "pathlib.Path(sys.argv[1]).open('a').write('x\\n')\n"
        "sys.exit(1)\n")
    env.conn.execute(
        "UPDATE projects SET policy=? WHERE project_id='p1'",
        (json.dumps({'notification_command':
                     [sys.executable, str(script), str(calls)]}),))
    return calls


def _queue_question(env):
    with tx(env.conn):
        notify.send(env.conn, 'owner_question',
                    {'question_id': 'q1', 'project_id': 'p1'}, now=1)


def test_tick_runs_failed_command_once_per_tick(env, tmp_path):
    """F6: count real command invocations across two same-now ticks —
    reconcile and apply_due_defaults nest inside the tick and must not
    multiply the single top-level retry."""
    make_project(env, 'p1')
    calls = _failing_command(env, tmp_path)
    _queue_question(env)
    now = env.clock.now()
    autopilot.tick(env.conn, 'p1', {'fake': env.runner}, now=now,
                   policy=load_policy())
    assert calls.read_text() == 'x\n'
    autopilot.tick(env.conn, 'p1', {'fake': env.runner}, now=now,
                   policy=load_policy())
    assert calls.read_text() == 'x\nx\n'
    row = env.conn.execute(
        'SELECT attempts,status FROM notifications').fetchone()
    assert (row['attempts'], row['status']) == (2, 'pending')


def test_tick_all_runs_failed_command_once_per_tick(env, tmp_path):
    """F6: tick_all's global retry plus each nested project reconcile and
    the global defaults pass still run the command once per tick."""
    make_project(env, 'p1')
    calls = _failing_command(env, tmp_path)
    _queue_question(env)
    now = env.clock.now()
    autopilot.tick_all(env.conn, {'fake': env.runner}, now=now,
                       policy=load_policy())
    assert calls.read_text() == 'x\n'
    autopilot.tick_all(env.conn, {'fake': env.runner}, now=now,
                       policy=load_policy())
    assert calls.read_text() == 'x\nx\n'
    assert env.conn.execute(
        'SELECT attempts FROM notifications').fetchone()[0] == 2


def test_report_emission_does_not_rerun_failed_command(env, tmp_path):
    """F6+F8: a report emitted inside the tick delivers only its own
    notification — the already-failed owner question is attempted once by
    the tick's top-level retry, not again by the report's send."""
    make_project(env, 'p1')
    calls = _failing_command(env, tmp_path)
    _queue_question(env)
    env.conn.execute(
        "INSERT INTO tasks (task_id,task_revision,project_id,goal_revision,"
        "milestone_revision,outcome_id,role,backend,account_selector,status,"
        "created_at) VALUES ('t',1,'p1','1','M1-r1','x','worker','fake','x',"
        "'waiting','0')")
    now = env.clock.now()
    autopilot.tick(env.conn, 'p1', {'fake': env.runner}, now=now,
                   policy=load_policy())
    # owner question (top-level retry) + report notification (scoped
    # delivery): exactly one run each, never a third for the question.
    assert calls.read_text() == 'x\nx\n'
    autopilot.tick(env.conn, 'p1', {'fake': env.runner}, now=now,
                   policy=load_policy())
    assert calls.read_text() == 'x\nx\nx\nx\n'
    rows = dict(env.conn.execute(
        'SELECT notification_id,attempts FROM notifications'))
    assert sorted(rows) == ['owner_question:q1',
                            [k for k in rows if k.startswith('report:')][0]]
    assert all(v == 2 for v in rows.values())


def test_send_rejects_identity_reuse_with_different_payload(db):
    with tx(db):
        notify.send(db, 'owner_question',
                    {'question_id': 'q', 'project_id': 'p'}, now=1)
    with pytest.raises(ValueError):
        with tx(db):
            notify.send(db, 'owner_question',
                        {'question_id': 'q', 'project_id': 'p', 'extra': 1},
                        now=2)


# ------------------------------------------------------- M6C-F2: revisions
#
# The task key is (task_id, task_revision). A decision must fence every
# live attempt of the task on its own revision, and its task-status
# effects must never resurrect or disturb a revision it did not hold.

def _task_rev(conn, task_id, rev, status, *, project='p', fence=None,
              created='0'):
    conn.execute(
        "INSERT INTO tasks (task_id,task_revision,project_id,goal_revision,"
        "milestone_revision,outcome_id,role,backend,account_selector,status,"
        "active_fence,created_at) VALUES (?,?,?,'1','1','x','worker','fake',"
        "'x',?,?,?)", (task_id, rev, project, status, fence, created))


def _attempt_rev(conn, attempt_id, task_id, rev, state, *, project='p',
                 fence=None, created='0'):
    conn.execute(
        "INSERT INTO attempts (attempt_id,project_id,task_id,task_revision,"
        "role,backend,state,fence,created_at,updated_at)"
        " VALUES (?,?,?,?,'worker','fake',?,?,?,?)",
        (attempt_id, project, task_id, rev, state, fence, created, created))


def _rev_status(conn, task_id, project='p'):
    return dict(conn.execute(
        "SELECT task_revision,status FROM tasks"
        " WHERE task_id=? AND project_id=?", (task_id, project)))


def _fences(conn, task_id):
    return dict(conn.execute(
        "SELECT task_revision,active_fence FROM tasks WHERE task_id=?",
        (task_id,)))


def _assert_all_fences_stale(conn, task_id):
    """Every attempt's recorded fence lost submission authority: the
    fence check in submit_candidate must fail on every revision."""
    fences = _fences(conn, task_id)
    for att in conn.execute(
            "SELECT attempt_id,task_revision,fence FROM attempts"
            " WHERE task_id=?", (task_id,)):
        assert att["fence"] != fences[att["task_revision"]], att


def test_owner_hold_fences_live_attempt_on_every_revision(db):
    """M6C-F2: a hold fences every live attempt of the task, each on its
    own revision row — never just the newest. An attempt left unfenced
    on the current revision keeps submission authority while the owner
    is still deciding."""
    _task_rev(db, 't', 1, 'in_progress', fence=20)
    _task_rev(db, 't', 2, 'in_progress', fence=10)
    # the current-revision attempt is the older one; a stale-revision
    # successor was reserved after it
    _attempt_rev(db, 'cur-live', 't', 2, 'running', fence=10, created='1')
    _attempt_rev(db, 'old-live', 't', 1, 'running', fence=20, created='2')
    ask(db, 'design_flaw', affected_tasks=['t'])
    states = dict(db.execute("SELECT attempt_id,state FROM attempts"))
    assert states == {'cur-live': 'quarantined', 'old-live': 'quarantined'}
    _assert_all_fences_stale(db, 't')
    assert _rev_status(db, 't') == {1: 'waiting', 2: 'waiting'}
    # the held task can never accept a late submission on any revision
    with pytest.raises(FenceError):
        scheduler.submit_candidate(db, attempt_id='cur-live',
                                   candidate_sha='0' * 40,
                                   idempotency_key='late', now=2)


def test_answer_resumes_only_current_revision(db):
    """M6C-F2: an owner answer releases the current revision only. A
    superseded revision stays parked — reviving it to 'eligible' makes
    a dispatchable zombie whose attempts can never submit."""
    _task_rev(db, 't', 1, 'in_progress', fence=101)
    _task_rev(db, 't', 2, 'in_progress', fence=202)
    _attempt_rev(db, 'a1', 't', 1, 'running', fence=101)
    _attempt_rev(db, 'a2', 't', 2, 'running', fence=202, created='1')
    q = ask(db, 'design_flaw', affected_tasks=['t'])
    assert _rev_status(db, 't') == {1: 'waiting', 2: 'waiting'}
    decisions.answer(db, q, text='ok', answered_by='owner', now=2)
    assert _rev_status(db, 't') == {1: 'waiting', 2: 'eligible'}


def test_answer_never_revives_superseded_revision(env):
    """M6C-F2: a revision created while the question is open is a new
    contract. The owner answer must leave the superseded revision
    parked — dispatch has no revision filter, so reviving it to
    'eligible' would reserve a zombie — and must not disturb the new
    revision's live successor."""
    scheduler.ensure_worker_slots(env.conn, 4)
    make_account(env, "acc-a", grants=[GRANT], capacity=3)
    make_task(env, "t1", selector=exact("acc-a"))
    att = _running_attempt(env)
    q = decisions.ask(env.conn, project_id="p1",
                      decision_class="design_flaw", owner="o",
                      affected_tasks=["t1"], now=env.clock.now())
    assert attempt_row(env, att)["state"] == "quarantined"
    contracts.revise_task(env.conn, "t1", project_id="p1",
                        now=env.clock.now())
    contracts.approve_plan(env.conn, "p1", milestone_revision="M1",
                          now=env.clock.now())
    out = scheduler.dispatch_pass(env.conn, "p1", {"fake": env.runner},
                                  now=env.clock.now())
    succ = out["launched"][0]
    assert attempt_row(env, succ)["task_revision"] == 2
    # the quarantined r1 attempt keeps its slot while r2's runs
    assert free_account_slots(env, "acc-a") == 1
    decisions.answer(env.conn, q, text="resume", answered_by="owner",
                     now=env.clock.now())
    assert _rev_status(env.conn, 't1', 'p1') == \
        {1: 'waiting', 2: 'in_progress'}
    assert attempt_row(env, succ)["state"] == "running"
    # no zombie reservation can be taken on the dead revision afterwards
    out2 = scheduler.dispatch_pass(env.conn, "p1", {"fake": env.runner},
                                   now=env.clock.now())
    assert out2["launched"] == []


def test_overlapping_questions_across_revisions(db):
    """M6C-F2: answering an older question cannot release a revision a
    newer open question holds; answering the newer one resumes only the
    live contract, never the superseded one."""
    _task_rev(db, 't', 1, 'in_progress', fence=101)
    _attempt_rev(db, 'a1', 't', 1, 'running', fence=101)
    q1 = ask(db, 'design_flaw', affected_tasks=['t'])
    _task_rev(db, 't', 2, 'in_progress', fence=202, created='1')
    _attempt_rev(db, 'a2', 't', 2, 'running', fence=202, created='1')
    q2 = ask(db, 'design_flaw', affected_tasks=['t'])
    decisions.answer(db, q1, text='x', answered_by='owner', now=2)
    assert _rev_status(db, 't') == {1: 'waiting', 2: 'waiting'}
    decisions.answer(db, q2, text='x', answered_by='owner', now=3)
    assert _rev_status(db, 't') == {1: 'waiting', 2: 'eligible'}


def test_default_hold_fences_live_attempts_on_every_revision(db):
    """M6C-F2: the automatic 'hold' default applies the same
    revision-exact fencing as a pending owner question."""
    _task_rev(db, 't', 1, 'in_progress', fence=101)
    _task_rev(db, 't', 2, 'in_progress', fence=202)
    _attempt_rev(db, 'a1', 't', 1, 'running', fence=101)
    _attempt_rev(db, 'a2', 't', 2, 'running', fence=202, created='1')
    ask(db, 'technical', default_action='hold', affected_tasks=['t'])
    assert _rev_status(db, 't') == {1: 'waiting', 2: 'waiting'}
    states = dict(db.execute("SELECT attempt_id,state FROM attempts"))
    assert states == {'a1': 'quarantined', 'a2': 'quarantined'}
    _assert_all_fences_stale(db, 't')


def test_default_resume_releases_only_current_revision(db):
    """M6C-F2: an automatic 'resume' never revives a superseded
    revision to a dispatchable state."""
    _task_rev(db, 't', 1, 'waiting')
    _task_rev(db, 't', 2, 'waiting')
    ask(db, 'technical', default_action='resume', affected_tasks=['t'])
    assert _rev_status(db, 't') == {1: 'waiting', 2: 'eligible'}


def test_default_cancel_quarantines_every_live_attempt(db):
    """Cancel ends the task lineage: every non-terminal revision closes
    and every live attempt is fenced on its own revision and
    quarantined, keeping its slots until evidence resolves it."""
    _task_rev(db, 't', 1, 'in_progress', fence=101)
    _task_rev(db, 't', 2, 'in_progress', fence=202)
    _attempt_rev(db, 'a1', 't', 1, 'running', fence=101)
    _attempt_rev(db, 'a2', 't', 2, 'waiting_decision', fence=202, created='1')
    ask(db, 'technical', default_action='cancel', affected_tasks=['t'])
    assert _rev_status(db, 't') == {1: 'closed', 2: 'closed'}
    states = dict(db.execute("SELECT attempt_id,state FROM attempts"))
    assert states == {'a1': 'quarantined', 'a2': 'quarantined'}


def test_revision_scoped_hold_stays_in_project(db):
    """M6C-F2 + F1: revision-scoped effects never cross the project
    boundary — the foreign task keeps its revisions and live attempts."""
    db.execute("INSERT INTO projects (project_id,owner,goal_revision,"
               "created_at) VALUES ('other','o','1','0')")
    for rev in (1, 2):
        _task_rev(db, 't', rev, 'in_progress', fence=rev)
        _attempt_rev(db, f'a{rev}', 't', rev, 'running', fence=rev,
                     created=str(rev))
        _task_rev(db, 'fx', rev, 'in_progress', project='other', fence=rev)
        _attempt_rev(db, f'f{rev}', 'fx', rev, 'running', project='other',
                     fence=rev, created=str(rev))
    ask(db, 'design_flaw', affected_tasks=['t', 'fx'])
    own = dict(db.execute(
        "SELECT attempt_id,state FROM attempts WHERE project_id='p'"))
    foreign = dict(db.execute(
        "SELECT attempt_id,state FROM attempts WHERE project_id='other'"))
    assert own == {'a1': 'quarantined', 'a2': 'quarantined'}
    assert foreign == {'f1': 'running', 'f2': 'running'}
    assert _rev_status(db, 't') == {1: 'waiting', 2: 'waiting'}
    assert _rev_status(db, 'fx', 'other') == \
        {1: 'in_progress', 2: 'in_progress'}


def test_concurrent_asks_fence_each_live_attempt_once(db, tmp_path):
    """Two questions racing on the same multi-revision task serialize on
    the write lock: each live attempt is fenced exactly once and the
    second ask re-parks nothing."""
    _task_rev(db, 't', 1, 'in_progress', fence=101)
    _task_rev(db, 't', 2, 'in_progress', fence=202)
    _attempt_rev(db, 'a1', 't', 1, 'running', fence=101)
    _attempt_rev(db, 'a2', 't', 2, 'running', fence=202, created='1')

    def other_ask(_):
        conn = connect(str(tmp_path))
        try:
            return decisions.ask(conn, project_id='p',
                                 decision_class='design_flaw', owner='o',
                                 affected_tasks=['t'], now=1)
        finally:
            conn.close()

    with ThreadPoolExecutor(max_workers=2) as pool:
        q1, q2 = pool.map(other_ask, range(2))
    assert q1 != q2
    open_qs = {r[0] for r in db.execute(
        "SELECT question_id FROM decisions WHERE status='open'")}
    assert open_qs == {q1, q2}
    states = dict(db.execute("SELECT attempt_id,state FROM attempts"))
    assert states == {'a1': 'quarantined', 'a2': 'quarantined'}
    # exactly one fence bump per revision across both racing holds
    assert db.execute("SELECT count(*) FROM fences").fetchone()[0] == 2
    assert _rev_status(db, 't') == {1: 'waiting', 2: 'waiting'}


# ------------------------------------------- M6C-F2: held-revision identity
#
# status='waiting' does not prove a question held a revision: revisions
# also wait on the coordinator's own holds (pool exhaustion, default
# 'hold', a later revision's own question). The held set is therefore
# recorded with the question itself; an answer may only release a
# revision that question durably held, and only while no other open
# question holds it.

def test_answer_never_resumes_revision_created_after_question(db):
    """M6C-F2 correction: q holds r1; r2 is created afterwards and put
    in waiting independently. Answering the r1 question must not change
    r2 — it never held that revision."""
    _task_rev(db, 't', 1, 'in_progress', fence=101)
    _attempt_rev(db, 'a1', 't', 1, 'running', fence=101)
    q = ask(db, 'design_flaw', affected_tasks=['t'])
    _task_rev(db, 't', 2, 'waiting', fence=202, created='5')
    decisions.answer(db, q, text='ok', answered_by='owner', now=6)
    assert _rev_status(db, 't') == {1: 'waiting', 2: 'waiting'}


def test_held_revisions_recorded_with_the_question(db):
    """The held set is durable audit data bound to the question row's
    decision.asked event, not inferred later from task status."""
    _task_rev(db, 't', 1, 'in_progress', fence=101)
    _task_rev(db, 't', 2, 'in_progress', fence=202)
    _task_rev(db, 'u', 1, 'deferred')          # terminal: never held
    q = ask(db, 'design_flaw', affected_tasks=['t', 'u', 'ghost'])
    row = db.execute(
        "SELECT payload FROM events WHERE kind='decision.asked'"
        " AND json_extract(payload,'$.question_id')=?", (q,)).fetchone()
    held = json.loads(row["payload"])["held_revisions"]
    assert held == {'t': [1, 2], 'u': [], 'ghost': []}


def test_held_binding_survives_restart(tmp_path):
    """The question → held-revision binding is durable: a coordinator
    restart between ask and answer cannot turn it into a guess that
    resumes a same-timestamp successor the question never held."""
    conn = connect(str(tmp_path))
    migrate(conn)
    conn.execute("INSERT INTO projects (project_id,owner,goal_revision,"
                 "created_at) VALUES ('p','o','1','0')")
    _task_rev(conn, 't', 1, 'in_progress', fence=101, created='0')
    _attempt_rev(conn, 'a1', 't', 1, 'running', fence=101, created='0')
    q = decisions.ask(conn, project_id='p', decision_class='design_flaw',
                      owner='o', affected_tasks=['t'], now=1)
    # r2 is created after the question but shares its timestamp: only
    # the recorded binding can prove the question never held it.
    _task_rev(conn, 't', 2, 'waiting', fence=202, created='1')
    conn.close()

    conn2 = connect(str(tmp_path))
    try:
        decisions.answer(conn2, q, text='ok', answered_by='owner', now=2)
        assert _rev_status(conn2, 't') == {1: 'waiting', 2: 'waiting'}
        # and the held revision itself is still releasable: q3 asks and
        # holds what is left, its answer resumes it
        q3 = decisions.ask(conn2, project_id='p',
                           decision_class='design_flaw', owner='o',
                           affected_tasks=['t'], now=3)
        decisions.answer(conn2, q3, text='go', answered_by='owner', now=4)
        assert _rev_status(conn2, 't') == {1: 'waiting', 2: 'eligible'}
    finally:
        conn2.close()


def _insert_open_decision(conn, qid, *, task='t', created='1',
                          deadline=None, default_action=None,
                          default_authorized=0, cls='design_flaw'):
    conn.execute(
        "INSERT INTO decisions (question_id,project_id,decision_class,"
        "owner,affected_tasks,status,created_at,deadline,default_action,"
        "default_authorized) VALUES (?,?,?,?,?,'open',?,?,?,?)",
        (qid, 'p', cls, 'o', json.dumps([task]), created, deadline,
         default_action, default_authorized))


def test_unbound_answer_releases_nothing(db):
    """M6C-F2 correction: an open decision with no recorded binding —
    a legacy row, a migrated row, a scheduler-escalated spend question —
    cannot prove it held any revision, so answering it releases nothing
    and the task stays held fail-closed. Recovery is a fresh bound
    question: it adopts the still-waiting revision and its answer
    releases it."""
    _task_rev(db, 't', 1, 'waiting', created='0')
    _insert_open_decision(db, 'Q-legacy')
    assert [r[0] for r in db.execute(
        "SELECT question_id FROM decisions WHERE status='open'")] == \
        ['Q-legacy']
    decisions.answer(db, 'Q-legacy', text='ok', answered_by='owner', now=2)
    assert _rev_status(db, 't') == {1: 'waiting'}
    q = ask(db, 'design_flaw', affected_tasks=['t'])
    decisions.answer(db, q, text='go', answered_by='owner', now=3)
    assert _rev_status(db, 't') == {1: 'eligible'}


def test_unbound_answer_identical_timestamps_releases_nothing(db):
    """Identical created_at values carry no binding information: a
    revision sharing the legacy decision's timestamp could have been
    created after it, so the answer must not release it."""
    _task_rev(db, 't', 1, 'waiting', created='1')
    _insert_open_decision(db, 'Q-legacy', created='1')
    decisions.answer(db, 'Q-legacy', text='ok', answered_by='owner', now=2)
    assert _rev_status(db, 't') == {1: 'waiting'}


def test_legacy_question_never_resumes_later_revision(db):
    """A legacy question could not have held a revision created after
    it, so its answer leaves that revision waiting."""
    _task_rev(db, 't', 1, 'waiting', created='0')
    _task_rev(db, 't', 2, 'waiting', created='5')
    _insert_open_decision(db, 'Q-legacy')
    decisions.answer(db, 'Q-legacy', text='ok', answered_by='owner', now=6)
    assert _rev_status(db, 't') == {1: 'waiting', 2: 'waiting'}


def test_open_unbound_question_holds_later_revision(db):
    """An open unbound question fails closed on every revision of its
    affected task — including one created after it was asked: a bound
    question's answer cannot release the revision while it is open, and
    answering the unbound question itself releases nothing."""
    _insert_open_decision(db, 'Q-spend', cls='spend_over_limit',
                          created='1')
    _task_rev(db, 't', 1, 'in_progress', fence=101, created='2')
    _attempt_rev(db, 'a1', 't', 1, 'running', fence=101, created='2')
    q1 = ask(db, 'design_flaw', affected_tasks=['t'], )
    _task_rev(db, 't', 2, 'in_progress', fence=202, created='5')
    _attempt_rev(db, 'a2', 't', 2, 'running', fence=202, created='5')
    q2 = ask(db, 'design_flaw', affected_tasks=['t'])
    decisions.answer(db, q2, text='x', answered_by='owner', now=6)
    assert _rev_status(db, 't') == {1: 'waiting', 2: 'waiting'}
    decisions.answer(db, 'Q-spend', text='x', answered_by='owner', now=7)
    assert _rev_status(db, 't') == {1: 'waiting', 2: 'waiting'}
    # once no unbound question is open, a fresh bound question releases
    q3 = ask(db, 'design_flaw', affected_tasks=['t'])
    decisions.answer(db, q3, text='go', answered_by='owner', now=8)
    assert _rev_status(db, 't') == {1: 'waiting', 2: 'eligible'}


def test_newer_question_releases_its_revision_while_earlier_open(db):
    """Overlapping questions release independently per revision: q1
    held only r1, so it cannot block q2's release of r2 — and q1's own
    answer afterwards changes nothing it never held."""
    _task_rev(db, 't', 1, 'in_progress', fence=101)
    _attempt_rev(db, 'a1', 't', 1, 'running', fence=101)
    q1 = ask(db, 'design_flaw', affected_tasks=['t'])
    _task_rev(db, 't', 2, 'in_progress', fence=202, created='1')
    _attempt_rev(db, 'a2', 't', 2, 'running', fence=202, created='1')
    q2 = ask(db, 'design_flaw', affected_tasks=['t'])
    decisions.answer(db, q2, text='x', answered_by='owner', now=2)
    assert _rev_status(db, 't') == {1: 'waiting', 2: 'eligible'}
    decisions.answer(db, q1, text='x', answered_by='owner', now=3)
    assert _rev_status(db, 't') == {1: 'waiting', 2: 'eligible'}


def test_second_question_co_holds_already_waiting_revision(db):
    """A question asked while the revision is already waiting still
    holds it: answering only the first question must not release the
    task; the last open hold wins."""
    _task_rev(db, 't', 1, 'in_progress', fence=101)
    q1 = ask(db, 'design_flaw', affected_tasks=['t'])
    q2 = ask(db, 'design_flaw', affected_tasks=['t'])
    decisions.answer(db, q1, text='x', answered_by='owner', now=2)
    assert _rev_status(db, 't') == {1: 'waiting'}
    decisions.answer(db, q2, text='x', answered_by='owner', now=3)
    assert _rev_status(db, 't') == {1: 'eligible'}


def test_open_unbound_question_still_holds_earlier_revision(db):
    """An open question with no recorded binding (scheduler spend
    escalation shape) fails closed on the whole task: answering the
    bound question cannot release the revision while it is open, and
    answering the unbound question itself releases nothing — the
    revision stays held until a fresh bound question releases it."""
    _task_rev(db, 't', 1, 'in_progress', fence=101, created='0')
    q1 = ask(db, 'design_flaw', affected_tasks=['t'])
    _insert_open_decision(db, 'Q-spend', cls='spend_over_limit', created='2')
    # while open the unbound question stays visible to the owner
    assert {r[0] for r in db.execute(
        "SELECT question_id FROM decisions WHERE status='open'")} == \
        {q1, 'Q-spend'}
    decisions.answer(db, q1, text='x', answered_by='owner', now=3)
    assert _rev_status(db, 't') == {1: 'waiting'}
    decisions.answer(db, 'Q-spend', text='x', answered_by='owner', now=4)
    assert _rev_status(db, 't') == {1: 'waiting'}
    q3 = ask(db, 'design_flaw', affected_tasks=['t'])
    decisions.answer(db, q3, text='go', answered_by='owner', now=5)
    assert _rev_status(db, 't') == {1: 'eligible'}


def test_deadline_default_resume_is_revision_bounded(db):
    """Automatic resume through apply_due_defaults follows the same
    binding rules: resolving an unbound legacy row by its default is an
    answer in default's clothing — it releases no revision, bound or
    not, current or superseded."""
    _task_rev(db, 't', 1, 'waiting', created='0')
    _task_rev(db, 't', 2, 'waiting', created='5')
    _insert_open_decision(db, 'Q-dd', cls='technical', created='1',
                          deadline=2, default_action='resume',
                          default_authorized=1)
    assert decisions.apply_due_defaults(db, now=10) == ['Q-dd']
    assert _rev_status(db, 't') == {1: 'waiting', 2: 'waiting'}

    # an older revision predating the row does not change that: the
    # unbound row proves no hold, so it releases nothing either
    _task_rev(db, 'u', 1, 'waiting', created='0')
    _insert_open_decision(db, 'Q-dd2', task='u', cls='technical',
                          created='1', deadline=2, default_action='resume',
                          default_authorized=1)
    assert decisions.apply_due_defaults(db, now=10) == ['Q-dd2']
    assert _rev_status(db, 'u') == {1: 'waiting'}


def test_concurrent_answers_converge_on_held_revisions(db, tmp_path):
    """Two answers on overlapping questions serialize on the write
    lock; either order ends with the newer held revision eligible and
    the superseded one parked."""
    _task_rev(db, 't', 1, 'in_progress', fence=101)
    _attempt_rev(db, 'a1', 't', 1, 'running', fence=101)
    q1 = ask(db, 'design_flaw', affected_tasks=['t'])
    _task_rev(db, 't', 2, 'in_progress', fence=202, created='1')
    _attempt_rev(db, 'a2', 't', 2, 'running', fence=202, created='1')
    q2 = ask(db, 'design_flaw', affected_tasks=['t'])

    def answer_other(qid):
        conn = connect(str(tmp_path))
        try:
            decisions.answer(conn, qid, text='x', answered_by='owner',
                             now=2)
        finally:
            conn.close()

    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(answer_other, [q1, q2]))
    assert _rev_status(db, 't') == {1: 'waiting', 2: 'eligible'}


# ------------------------------------- M6C-REVISIONS/F1: retained holds
#
# A decision row with no recorded held-revision binding — a legacy or
# migrated row, or one written before bindings existed — can never prove
# what it held. Answering it releases nothing, but the answer alone must
# not erase the hold: the row keeps its fail-closed grip, stays listed
# in the owner questions, and a later automatic resume stays blocked
# until a question with an explicit binding releases the revision.

def test_answered_unbound_hold_stays_visible_and_blocks_auto_resume(db):
    """M6C-REVISIONS/F1: answering an unbound legacy question records
    the answer yet retains the fail-closed hold — the task stays
    waiting, the question stays visible to the owner, and a later
    automatic 'resume' cannot release the revision. A bound question's
    answer is the recovery path: it releases the revision and resolves
    the retained hold."""
    _task_rev(db, 't', 1, 'waiting', created='0')
    _insert_open_decision(db, 'Q-legacy')
    decisions.answer(db, 'Q-legacy', text='ok', answered_by='owner',
                     now=2)
    # the answer is recorded but the unprovable hold is retained and
    # stays visible in the owner-question list
    assert 'Q-legacy' in {r['question_id'] for r in
                          decisions.pending(db, 'p')}
    assert _rev_status(db, 't') == {1: 'waiting'}
    # an automatic resume carries no binding: the retained hold blocks
    ask(db, 'technical', default_action='resume', affected_tasks=['t'])
    assert _rev_status(db, 't') == {1: 'waiting'}
    # a bound owner question is the recovery path: answering it
    # releases the bound revision and discharges the retained hold
    q = ask(db, 'design_flaw', affected_tasks=['t'])
    decisions.answer(db, q, text='go', answered_by='owner', now=3)
    assert _rev_status(db, 't') == {1: 'eligible'}
    assert db.execute(
        "SELECT status FROM decisions WHERE question_id='Q-legacy'"
    ).fetchone()[0] == 'answered'
    assert 'Q-legacy' not in {r['question_id'] for r in
                              decisions.pending(db, 'p')}


def test_retained_hold_never_binds_by_equal_timestamp(db):
    """Identical created_at values carry no binding information: both
    revisions stay held after the legacy answer, and an automatic
    resume cannot release the current one."""
    _task_rev(db, 't', 1, 'waiting', created='1')
    _task_rev(db, 't', 2, 'waiting', created='1')
    _insert_open_decision(db, 'Q-legacy', created='1')
    decisions.answer(db, 'Q-legacy', text='ok', answered_by='owner',
                     now=2)
    assert _rev_status(db, 't') == {1: 'waiting', 2: 'waiting'}
    ask(db, 'technical', default_action='resume', affected_tasks=['t'])
    assert _rev_status(db, 't') == {1: 'waiting', 2: 'waiting'}


def test_retained_hold_overlapping_questions(db):
    """Overlapping holds: a live unbound question blocks a bound
    release while it is unanswered; once answered its retained hold
    still stops an automatic resume but discharges on the next
    explicit bound release, which also resolves the legacy row."""
    _task_rev(db, 't', 1, 'in_progress', fence=101, created='0')
    _attempt_rev(db, 'a1', 't', 1, 'running', fence=101, created='0')
    q1 = ask(db, 'design_flaw', affected_tasks=['t'])
    _insert_open_decision(db, 'Q-legacy', created='2')
    decisions.answer(db, q1, text='x', answered_by='owner', now=3)
    # the live unbound question still holds every revision
    assert _rev_status(db, 't') == {1: 'waiting'}
    decisions.answer(db, 'Q-legacy', text='x', answered_by='owner',
                     now=4)
    assert _rev_status(db, 't') == {1: 'waiting'}
    ask(db, 'technical', default_action='resume', affected_tasks=['t'])
    assert _rev_status(db, 't') == {1: 'waiting'}
    q2 = ask(db, 'design_flaw', affected_tasks=['t'])
    decisions.answer(db, q2, text='go', answered_by='owner', now=5)
    assert _rev_status(db, 't') == {1: 'eligible'}
    assert db.execute(
        "SELECT status FROM decisions WHERE question_id='Q-legacy'"
    ).fetchone()[0] == 'answered'
    # the release never restores the fenced attempt's submission
    # authority or lifts its quarantine
    assert db.execute("SELECT state FROM attempts WHERE attempt_id='a1'"
                      ).fetchone()[0] == 'quarantined'
    _assert_all_fences_stale(db, 't')


def test_retained_hold_survives_restart(tmp_path):
    """The retained hold is durable: a coordinator restart between the
    legacy answer and a later automatic resume cannot drop it."""
    conn = connect(str(tmp_path))
    migrate(conn)
    conn.execute("INSERT INTO projects (project_id,owner,goal_revision,"
                 "created_at) VALUES ('p','o','1','0')")
    _task_rev(conn, 't', 1, 'waiting', created='0')
    _insert_open_decision(conn, 'Q-legacy')
    decisions.answer(conn, 'Q-legacy', text='ok', answered_by='owner',
                     now=2)
    conn.close()

    conn2 = connect(str(tmp_path))
    try:
        assert 'Q-legacy' in {r['question_id'] for r in
                              decisions.pending(conn2, 'p')}
        decisions.ask(conn2, project_id='p', decision_class='technical',
                      owner='o', default_action='resume',
                      affected_tasks=['t'], now=3)
        assert _rev_status(conn2, 't') == {1: 'waiting'}
    finally:
        conn2.close()


def test_retained_hold_stays_in_project(db):
    """A retained hold never crosses the project boundary: the foreign
    project's revision of the same task keeps running, and its own
    waiting revision still auto-resumes — the retained row in 'p'
    neither blocks nor leaks."""
    db.execute("INSERT INTO projects (project_id,owner,goal_revision,"
               "created_at) VALUES ('other','o','1','0')")
    _task_rev(db, 't', 1, 'waiting', created='0')
    _task_rev(db, 't', 2, 'in_progress', project='other', fence=7,
              created='0')
    _task_rev(db, 'u', 1, 'waiting', project='other', created='0')
    _attempt_rev(db, 'f1', 't', 2, 'running', project='other', fence=7)
    _insert_open_decision(db, 'Q-legacy')
    decisions.answer(db, 'Q-legacy', text='ok', answered_by='owner',
                     now=2)
    ask(db, 'technical', default_action='resume', affected_tasks=['t'])
    decisions.ask(db, project_id='other', decision_class='technical',
                  owner='o', default_action='resume',
                  affected_tasks=['u'], now=2)
    assert _rev_status(db, 't') == {1: 'waiting'}
    assert _rev_status(db, 't', 'other') == {2: 'in_progress'}
    assert _rev_status(db, 'u', 'other') == {1: 'eligible'}
    assert db.execute("SELECT state FROM attempts WHERE attempt_id='f1'"
                      ).fetchone()[0] == 'running'


def test_deadline_defaulted_unbound_row_retains_hold(db):
    """An authorized 'resume' default firing on an unbound legacy row
    is an answer in default's clothing: it releases nothing, the row
    keeps its fail-closed hold visible instead of vanishing into
    'defaulted', and the defaults pass never reprocesses it."""
    _task_rev(db, 't', 1, 'waiting', created='0')
    _insert_open_decision(db, 'Q-dd', cls='technical', created='1',
                          deadline=2, default_action='resume',
                          default_authorized=1)
    assert decisions.apply_due_defaults(db, now=10) == ['Q-dd']
    assert _rev_status(db, 't') == {1: 'waiting'}
    assert 'Q-dd' in {r['question_id'] for r in
                      decisions.pending(db, 'p')}
    ask(db, 'technical', default_action='resume', affected_tasks=['t'])
    assert _rev_status(db, 't') == {1: 'waiting'}
    assert decisions.apply_due_defaults(db, now=11) == []
    # a bound release discharges the retained default with its
    # 'defaulted' provenance intact
    q = ask(db, 'design_flaw', affected_tasks=['t'])
    decisions.answer(db, q, text='go', answered_by='owner', now=12)
    assert _rev_status(db, 't') == {1: 'eligible'}
    assert db.execute(
        "SELECT status FROM decisions WHERE question_id='Q-dd'"
    ).fetchone()[0] == 'defaulted'


def test_concurrent_answer_and_auto_resume_keep_retained_hold(
        db, tmp_path):
    """A racing automatic resume may commit before or after the legacy
    answer; either way the retained hold wins and the revision is never
    released without an explicit binding."""
    _task_rev(db, 't', 1, 'waiting', created='0')
    _insert_open_decision(db, 'Q-legacy')

    def auto_resume(_):
        conn = connect(str(tmp_path))
        try:
            decisions.ask(conn, project_id='p',
                          decision_class='technical', owner='o',
                          default_action='resume',
                          affected_tasks=['t'], now=2)
        finally:
            conn.close()

    def legacy_answer(_):
        conn = connect(str(tmp_path))
        try:
            decisions.answer(conn, 'Q-legacy', text='ok',
                             answered_by='owner', now=2)
        finally:
            conn.close()

    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(lambda f: f(0), [auto_resume, legacy_answer]))
    assert _rev_status(db, 't') == {1: 'waiting'}
    assert 'Q-legacy' in {r['question_id'] for r in
                          decisions.pending(db, 'p')}
