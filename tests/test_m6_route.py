import json
import sys
import subprocess
from concurrent.futures import ThreadPoolExecutor

import pytest

from scopepilot import autopilot, decisions, notify, scheduler
from scopepilot.db import connect, migrate, tx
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
