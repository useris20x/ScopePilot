import json
import os
import sqlite3

import pytest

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


def _project_with_waiting_task(tmp_path):
    conn = connect(str(tmp_path))
    migrate(conn)
    conn.execute("INSERT INTO projects(project_id,owner,goal_revision,created_at) VALUES('p','o','g','1')")
    conn.execute("INSERT INTO tasks(task_id,task_revision,project_id,goal_revision,milestone_revision,outcome_id,role,backend,account_selector,status,created_at) VALUES('t',1,'p','g','M1-r1','o','worker','fake','{}','waiting','1')")
    return conn


@pytest.mark.parametrize('fail_kind', ['owner.report', 'owner.report_state'])
def test_transition_report_write_is_atomic_and_recovers(tmp_path, monkeypatch, fail_kind):
    """F8/A2: report event, transition state and notification commit in
    one tx. A fault at either event write rolls back the whole emission —
    nothing partial survives to wedge recovery or reuse an identity —
    and a state change between the crash and the next pass is still
    reported, exactly once."""
    from scopepilot import reports
    conn = _project_with_waiting_task(tmp_path)
    real = reports.record_event

    def flaky(c, kind, actor, **kw):
        if kind == fail_kind:
            raise RuntimeError('crash during report write')
        return real(c, kind, actor, **kw)

    monkeypatch.setattr(reports, 'record_event', flaky)
    with pytest.raises(RuntimeError):
        reports.transitions(conn, 'p', now=2)
    assert conn.execute('SELECT count(*) FROM notifications').fetchone()[0] == 0
    assert conn.execute("SELECT count(*) FROM events WHERE kind LIKE 'owner.report%'").fetchone()[0] == 0
    monkeypatch.undo()

    # The world moved on before the retry: the recovered report reflects
    # the current transition and the transition is not lost to a stale key.
    conn.execute("INSERT INTO tasks(task_id,task_revision,project_id,goal_revision,milestone_revision,outcome_id,role,backend,account_selector,status,created_at) VALUES('t2',1,'p','g','M1-r1','o','worker','fake','{}','waiting','1')")
    reports.transitions(conn, 'p', now=3)
    listed = reports.list_reports(conn, project_id='p')
    assert len(listed) == 1
    report = listed[0]
    assert report['key'] == 'transition:M1-r1:0'
    assert 't' in report['text'] and 't2' in report['text']
    assert open(report['path']).read() == report['text']
    assert conn.execute('SELECT status FROM notifications').fetchone()[0] == 'delivered'
    assert len((tmp_path / 'outbox' / 'owner.jsonl').read_text().splitlines()) == 1
    reports.transitions(conn, 'p', now=4)
    assert len(reports.list_reports(conn, project_id='p')) == 1


def test_report_notification_insert_failure_rolls_back(tmp_path, monkeypatch):
    """A2: a fault inside notify.send also discards file-visible state
    transitions — no owner.report_state event without its report."""
    from scopepilot import reports
    conn = _project_with_waiting_task(tmp_path)

    def boom(*a, **kw):
        raise RuntimeError('crash inside send')

    monkeypatch.setattr(reports.notify, 'send', boom)
    with pytest.raises(RuntimeError):
        reports.transitions(conn, 'p', now=2)
    monkeypatch.undo()
    assert conn.execute('SELECT count(*) FROM notifications').fetchone()[0] == 0
    assert conn.execute("SELECT count(*) FROM events WHERE kind LIKE 'owner.report%'").fetchone()[0] == 0
    reports.transitions(conn, 'p', now=3)
    assert len(reports.list_reports(conn, project_id='p')) == 1


def test_rolled_back_transition_never_touches_committed_file(tmp_path, monkeypatch):
    """F10: the report file is staged as <path>.<rowid>.tmp and renamed
    into place only after its row commits. A rolled-back emission
    leaves the previously committed file byte-identical and drops its
    staged tmp — no file is created and none is touched."""
    from scopepilot import reports
    conn = _project_with_waiting_task(tmp_path)
    reports.transitions(conn, 'p', now=2)
    path = reports.list_reports(conn, project_id='p')[0]['path']
    committed = open(path).read()
    conn.execute("INSERT INTO tasks(task_id,task_revision,project_id,goal_revision,milestone_revision,outcome_id,role,backend,account_selector,status,created_at) VALUES('t2',1,'p','g','M1-r1','o','worker','fake','{}','waiting','1')")
    real = reports.record_event

    def flaky(c, kind, actor, **kw):
        if kind == 'owner.report_state':
            raise RuntimeError('crash after the file was staged')
        return real(c, kind, actor, **kw)

    monkeypatch.setattr(reports, 'record_event', flaky)
    with pytest.raises(RuntimeError):
        reports.transitions(conn, 'p', now=3)
    monkeypatch.undo()
    assert open(path).read() == committed
    assert [r['key'] for r in reports.list_reports(conn, project_id='p')] == ['transition:M1-r1:0']
    assert list((tmp_path / 'reports').glob('*.tmp')) == []
    reports.transitions(conn, 'p', now=4)
    listed = reports.list_reports(conn, project_id='p')
    assert len(listed) == 2
    assert 't2' in listed[1]['text']
    assert open(listed[1]['path']).read() == listed[1]['text']


def test_committed_report_recovers_file_staged_by_row_id(tmp_path, monkeypatch):
    """F10 crash window: the rows commit but the process dies before the
    post-commit rename, leaving only the rowid-staged .tmp. The next
    scan sees the committed key, completes the rename and does not
    emit a duplicate report."""
    from scopepilot import reports
    conn = _project_with_waiting_task(tmp_path)

    def boom(src, dst):
        raise RuntimeError('crash before rename')

    monkeypatch.setattr(os, 'replace', boom)
    with pytest.raises(RuntimeError):
        reports.transitions(conn, 'p', now=2)
    monkeypatch.undo()
    listed = reports.list_reports(conn, project_id='p')
    assert len(listed) == 1
    path = listed[0]['path']
    assert not os.path.exists(path)
    staged = [p for p in (tmp_path / 'reports').iterdir()
              if p.name.startswith(os.path.basename(path) + '.')
              and p.name.endswith('.tmp')]
    assert len(staged) == 1
    assert staged[0].name[len(os.path.basename(path)) + 1:-4].isdigit()
    reports.transitions(conn, 'p', now=3)
    listed = reports.list_reports(conn, project_id='p')
    assert len(listed) == 1
    assert open(path).read() == listed[0]['text']


def test_simultaneous_transition_scans_emit_one_report(tmp_path, monkeypatch):
    """F11: the digest read, compare, report insert and digest update
    hold one BEGIN IMMEDIATE transaction. A rival scan that starts
    while the first scan's commit is open sees only the committed
    digest: exactly one report and one recorded state — never a
    digest update without its report."""
    from scopepilot import reports
    conn = _project_with_waiting_task(tmp_path)
    rival = connect(str(tmp_path))
    rival.execute('PRAGMA busy_timeout=50')
    raced = {'done': False}
    real_emit = reports._emit

    def racing_emit(c, project_id, milestone_revision, key, **kw):
        if not raced['done']:
            raced['done'] = True
            try:
                reports.transitions(rival, 'p', now=kw['now'])
            except sqlite3.OperationalError:
                pass  # the outer scan's BEGIN IMMEDIATE holds the lock
            try:
                rival.execute("UPDATE tasks SET status='eligible' WHERE task_id='t'")
            except sqlite3.OperationalError:
                pass  # still locked under the fix; lands pre-commit unfixed
        return real_emit(c, project_id, milestone_revision, key, **kw)

    monkeypatch.setattr(reports, '_emit', racing_emit)
    reports.transitions(conn, 'p', now=2)
    monkeypatch.undo()
    reports.transitions(conn, 'p', now=3)
    rival.close()
    listed = reports.list_reports(conn, project_id='p')
    states = conn.execute(
        "SELECT count(*) FROM events WHERE kind='owner.report_state'").fetchone()[0]
    assert len(listed) == 1
    assert states == 1


def test_report_includes_deadline_default_decisions(tmp_path):
    """F9: automatic deadline-default decisions appear in the report's
    decision list since the last report."""
    from scopepilot import decisions, reports
    conn = connect(str(tmp_path))
    migrate(conn)
    conn.execute("INSERT INTO projects(project_id,owner,goal_revision,outcome,created_at) VALUES('p','o','g','d','1')")
    conn.execute("INSERT INTO tasks(task_id,task_revision,project_id,goal_revision,milestone_revision,outcome_id,role,backend,account_selector,status,created_at) VALUES('t',1,'p','g','M1-r1','o','worker','fake','{}','in_progress','1')")
    cur = conn.execute("INSERT INTO fences(created_at) VALUES('1')")
    conn.execute("UPDATE tasks SET active_fence=? WHERE task_id='t'", (cur.lastrowid,))
    conn.execute("INSERT INTO attempts(attempt_id,project_id,task_id,task_revision,role,backend,state,fence,deadline_at,created_at,updated_at) VALUES('a','p','t',1,'worker','fake','running',?,10,'5','5')", (cur.lastrowid,))
    applied = decisions.apply_due_defaults(conn, now=11)
    assert len(applied) == 1
    row = conn.execute('SELECT answer,answered_by FROM decisions WHERE question_id=?', (applied[0],)).fetchone()
    assert (row['answer'], row['answered_by']) == ('extend', 'deadline-default')
    reports.accepted(conn, 'p', 'M1-r1', now=12)
    listed = reports.list_reports(conn, project_id='p')
    assert len(listed) == 1
    assert applied[0] in listed[0]['text']
    assert 'extend (deadline-default)' in listed[0]['text']
    assert applied[0] in listed[0]['decision_ids']
