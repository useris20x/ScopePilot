import json

from scopepilot import cli
from scopepilot.db import connect, migrate, tx


def test_owner_commands_and_project_spend_limit(tmp_path, capsys):
    conn = connect(str(tmp_path))
    migrate(conn)
    conn.execute("INSERT INTO projects(project_id,owner,goal_revision,created_at) VALUES('p','o','g','1')")
    conn.close()
    assert cli.main(['--data-dir', str(tmp_path), 'project', 'set-spend-limit', '--project', 'p', '--usd', '7.5']) == 0
    capsys.readouterr()
    assert cli.main(['--data-dir', str(tmp_path), 'owner', 'questions']) == 0
    assert json.loads(capsys.readouterr().out) == []
    conn = connect(str(tmp_path))
    assert conn.execute("SELECT spend_limit_usd FROM projects WHERE project_id='p'").fetchone()[0] == 7.5


def test_accepted_report_is_once_and_project_scoped(tmp_path):
    from scopepilot import reports
    conn = connect(str(tmp_path))
    migrate(conn)
    for project in ('p', 'other'):
        conn.execute("INSERT INTO projects(project_id,owner,goal_revision,outcome,created_at) VALUES(?,?,?,?,'1')", (project, 'o', 'g', 'outcome ' + project))
    reports.accepted(conn, 'p', 'M1-r1', now=2)
    reports.accepted(conn, 'p', 'M1-r1', now=3)
    listed = reports.list_reports(conn, project_id='p')
    assert len(listed) == 1
    assert 'outcome p' in listed[0]['text']
    assert 'outcome other' not in listed[0]['text']
    assert len((tmp_path / 'outbox' / 'owner.jsonl').read_text().splitlines()) == 1


def test_waiting_transition_reports_once_and_again_after_recovery(tmp_path):
    from scopepilot import reports
    conn = connect(str(tmp_path))
    migrate(conn)
    conn.execute("INSERT INTO projects(project_id,owner,goal_revision,created_at) VALUES('p','o','g','1')")
    conn.execute("INSERT INTO tasks(task_id,task_revision,project_id,goal_revision,milestone_revision,outcome_id,role,backend,account_selector,status,created_at) VALUES('t',1,'p','g','M1-r1','o','worker','fake','{}','waiting','1')")
    reports.transitions(conn, 'p', now=2)
    reports.transitions(conn, 'p', now=3)
    assert len(reports.list_reports(conn, project_id='p')) == 1
    conn.execute("UPDATE tasks SET status='eligible' WHERE task_id='t'")
    reports.transitions(conn, 'p', now=4)
    conn.execute("UPDATE tasks SET status='waiting' WHERE task_id='t'")
    reports.transitions(conn, 'p', now=5)
    assert len(reports.list_reports(conn, project_id='p')) == 3


def test_report_markdown_path_and_overdue_transitions(tmp_path):
    from scopepilot import reports
    conn = connect(str(tmp_path))
    migrate(conn)
    conn.execute("INSERT INTO projects(project_id,owner,goal_revision,outcome,created_at) VALUES('p','o','g','delivery','1')")
    conn.execute("INSERT INTO tasks(task_id,task_revision,project_id,goal_revision,milestone_revision,outcome_id,role,backend,account_selector,status,created_at) VALUES('t',1,'p','g','M1-r1','o','worker','fake','{}','in_progress','1')")
    conn.execute("INSERT INTO attempts(attempt_id,project_id,task_id,task_revision,role,backend,state,deadline_at,created_at,updated_at) VALUES('a','p','t',1,'worker','fake','running',10,'1','1')")
    reports.transitions(conn, 'p', now=9)
    assert not reports.list_reports(conn, project_id='p')
    reports.transitions(conn, 'p', now=11)
    reports.transitions(conn, 'p', now=12)
    result = reports.list_reports(conn, project_id='p')
    assert len(result) == 1
    text = (tmp_path / 'reports' / 'M1-r1.md').read_text()
    assert '\n## Checks\n' in text and '\\n' not in text
    assert 'overdue' in text.lower() and 't' in text
    conn.execute("UPDATE attempts SET state='completed' WHERE attempt_id='a'")
    reports.transitions(conn, 'p', now=13)
    assert len(reports.list_reports(conn, project_id='p')) == 2


def test_acceptance_recovered_from_published_promotion(tmp_path):
    from scopepilot import reports
    conn = connect(str(tmp_path))
    migrate(conn)
    conn.execute("INSERT INTO projects(project_id,owner,goal_revision,created_at) VALUES('p','o','g','1')")
    conn.execute("INSERT INTO promotions(intent_id,project_id,milestone_revision,target_ref,expected_old,new_sha,marker_ref,status,created_at) VALUES('i','p','M1-r1','ref','old','new','marker','applied','1')")
    reports.transitions(conn, 'p', now=2)
    reports.transitions(conn, 'p', now=3)
    assert len(reports.list_reports(conn, project_id='p')) == 1
    assert reports.list_reports(conn, project_id='p')[0]['key'] == 'accepted:M1-r1'


def test_report_path_does_not_overwrite_another_project(tmp_path):
    from scopepilot import reports
    conn = connect(str(tmp_path))
    migrate(conn)
    for project in ('p', 'q'):
        conn.execute("INSERT INTO projects(project_id,owner,goal_revision,outcome,created_at) VALUES(?,?,? ,?,'1')", (project, 'o', 'g', project))
        reports.accepted(conn, project, 'M1-r1', now=2)
    p = reports.list_reports(conn, project_id='p')[0]
    q = reports.list_reports(conn, project_id='q')[0]
    assert p['path'] != q['path']
    assert open(p['path']).read().startswith('# p:')
    assert open(q['path']).read().startswith('# q:')


def test_tick_scopes_retry_and_reports_to_one_project(tmp_path):
    """The tick hook retries only the project's own pending deliveries —
    another project's notification command must not run on this tick —
    and emits that project's change-only transition report."""
    from scopepilot import notify, reports
    conn = connect(str(tmp_path))
    migrate(conn)
    for project in ('p', 'other'):
        conn.execute("INSERT INTO projects(project_id,owner,goal_revision,created_at) VALUES(?, 'o','g','1')", (project,))
    conn.execute("INSERT INTO tasks(task_id,task_revision,project_id,goal_revision,milestone_revision,outcome_id,role,backend,account_selector,status,created_at) VALUES('t',1,'p','g','M1-r1','o','worker','fake','{}','waiting','1')")
    with tx(conn):
        notify.send(conn, 'owner_question', {'question_id': 'qp', 'project_id': 'p'}, now=1)
        notify.send(conn, 'owner_question', {'question_id': 'qo', 'project_id': 'other'}, now=1)
    reports.tick(conn, 'p', now=2)
    statuses = dict(conn.execute(
        "SELECT notification_id,status FROM notifications"
        " WHERE notification_id LIKE 'owner_question%'"))
    assert statuses == {'owner_question:qp': 'delivered',
                        'owner_question:qo': 'pending'}
    assert len(reports.list_reports(conn, project_id='p')) == 1
    assert reports.list_reports(conn, project_id='other') == []
    reports.tick(conn, 'other', now=3)
    assert conn.execute("SELECT status FROM notifications WHERE notification_id='owner_question:qo'").fetchone()[0] == 'delivered'


def test_decision_ask_accepts_projected_spend(tmp_path, capsys):
    conn = connect(str(tmp_path))
    migrate(conn)
    conn.execute("INSERT INTO projects(project_id,owner,goal_revision,created_at) VALUES('p','o','g','1')")
    conn.close()
    assert cli.main(['--data-dir', str(tmp_path), 'decision', 'ask', '--project', 'p', '--class', 'spend_over_limit', '--owner', 'o', '--projected-spend-usd', '5']) == 0
    qid = json.loads(capsys.readouterr().out)['question_id']
    conn = connect(str(tmp_path))
    assert conn.execute('SELECT status FROM decisions WHERE question_id=?', (qid,)).fetchone()[0] == 'open'
