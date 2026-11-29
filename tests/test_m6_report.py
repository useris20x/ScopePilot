import json

from scopepilot import cli
from scopepilot.db import connect, migrate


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
    assert len(reports.list_reports(conn, project_id='p')) == 2
