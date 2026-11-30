import json
import os
import sqlite3

import pytest

from helpers import make_project
from scopepilot import cli
from scopepilot.db import connect, migrate, tx
from scopepilot.policy import load_policy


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
    # D-74: creating the report only inserted the row holding the full
    # text — no file yet; the derived export lands it.
    assert listed[0]['exported_at'] is None
    assert not os.path.exists(listed[0]['path'])
    reports.export_pending(conn, str(tmp_path), now=4)
    assert open(listed[0]['path']).read() == listed[0]['text']
    assert reports.list_reports(conn, project_id='p')[0]['exported_at'] == '4'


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
    text = open(result[0]['path']).read()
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
    reports.export_pending(conn, str(tmp_path), now=3)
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
    listed = reports.list_reports(conn, project_id='p')
    assert len(listed) == 1
    # reports.tick is also an export entry point: the row it just
    # emitted lands its derived markdown in the same tick.
    assert listed[0]['exported_at'] is not None
    assert open(listed[0]['path']).read() == listed[0]['text']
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


def test_reask_hold_transitions_and_acceptance_report(tmp_path):
    from scopepilot import decisions, reports
    conn = _project_with_waiting_task(tmp_path)
    reports.transitions(conn, 'p', now=1)
    conn.execute("INSERT INTO holds(project_id,task_id,task_revision,revision_id,"
                 "generation,created_at) VALUES('p','t',1,'t-r1',1,'2')")
    reports.transitions(conn, 'p', now=2)
    reports.transitions(conn, 'p', now=3)
    rows = reports.list_reports(conn, project_id='p')
    assert len(rows) == 2
    assert 't-r1: held; needs a re-ask' in rows[-1]['text']
    reports.accepted(conn, 'p', 'M1-r1', now=4)
    assert 't-r1: held; needs a re-ask' in reports.list_reports(conn, project_id='p')[-1]['text']

    question = decisions.ask(conn, project_id='p', decision_class='design_flaw',
                             owner='o', affected_tasks=['t'], now=5)
    reports.transitions(conn, 'p', now=6)
    reports.transitions(conn, 'p', now=7)
    rows = reports.list_reports(conn, project_id='p')
    assert len(rows) == 4
    assert 't-r1: held; needs a re-ask' not in rows[-1]['text']
    assert question in rows[-1]['text']
    decisions.answer(conn, question, text='resume', answered_by='o', now=8)
    reports.transitions(conn, 'p', now=9)
    reports.transitions(conn, 'p', now=10)
    assert len(reports.list_reports(conn, project_id='p')) == 5


def test_reask_holds_are_scoped_and_ignore_ended_or_bound(tmp_path):
    from scopepilot import decisions, reports
    conn = _project_with_waiting_task(tmp_path)
    for task, milestone in [('u', 'M1-r1'), ('v', 'M2-r1'), ('w', 'M1-r1')]:
        conn.execute("INSERT INTO tasks(task_id,task_revision,project_id,goal_revision,"
                     "milestone_revision,outcome_id,role,backend,account_selector,status,created_at)"
                     " VALUES(?,1,'p','g',?,'o','worker','fake','{}','waiting','1')",
                     (task, milestone))
    for task in ('t', 'u', 'v', 'w'):
        conn.execute("INSERT INTO holds(project_id,task_id,task_revision,revision_id,"
                     "generation,created_at) VALUES('p',?,1,?,1,'1')", (task, task + '-r1'))
    conn.execute("UPDATE holds SET ended_at=2 WHERE task_id='u'")
    decisions.ask(conn, project_id='p', decision_class='design_flaw', owner='o',
                  affected_tasks=['w'], now=2)
    reports.accepted(conn, 'p', 'M1-r1', now=3)
    report = reports.list_reports(conn, project_id='p')[0]['text']
    assert 't-r1: held; needs a re-ask' in report
    for task in ('u', 'v', 'w'):
        assert f'{task}-r1: held; needs a re-ask' not in report


@pytest.mark.parametrize('fail_kind', ['report_row', 'owner.report_state'])
def test_transition_report_write_is_atomic_and_recovers(tmp_path, monkeypatch, fail_kind):
    """F8/A2 + D-74: the report row, transition state and notification
    commit in one tx. A fault at either write rolls back the whole
    emission — nothing partial survives to wedge recovery or reuse an
    identity — and a state change between the crash and the next pass is
    still reported, exactly once."""
    from scopepilot import reports
    conn = _project_with_waiting_task(tmp_path)
    real = reports.record_event

    def flaky(c, kind, actor, **kw):
        if kind == fail_kind:
            raise RuntimeError('crash during report write')
        return real(c, kind, actor, **kw)

    if fail_kind == 'report_row':
        # A fault inside the report write (the row insert's sibling
        # notification write) discards the report row too.
        monkeypatch.setattr(
            reports.notify, 'send',
            lambda *a, **kw: (_ for _ in ()).throw(
                RuntimeError('crash during report write')))
    else:
        monkeypatch.setattr(reports, 'record_event', flaky)
    with pytest.raises(RuntimeError):
        reports.transitions(conn, 'p', now=2)
    assert conn.execute('SELECT count(*) FROM notifications').fetchone()[0] == 0
    assert conn.execute("SELECT count(*) FROM events WHERE kind LIKE 'owner.report%'").fetchone()[0] == 0
    assert conn.execute('SELECT count(*) FROM reports').fetchone()[0] == 0
    assert list((tmp_path / 'reports').glob('*.md')) == []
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
    assert conn.execute('SELECT count(*) FROM reports').fetchone()[0] == 0
    assert list((tmp_path / 'reports').glob('*.md')) == []
    reports.transitions(conn, 'p', now=3)
    assert len(reports.list_reports(conn, project_id='p')) == 1


def test_rolled_back_transition_leaves_no_file_and_prior_intact(tmp_path, monkeypatch):
    """D-74: creating a report only inserts the row inside the writer's
    transaction. A rolled-back emission therefore leaves no file behind
    and never touches the previously exported file — the next pass
    re-emits under a fresh report id, so names are never reused."""
    from scopepilot import reports
    conn = _project_with_waiting_task(tmp_path)
    reports.transitions(conn, 'p', now=2)
    path = reports.list_reports(conn, project_id='p')[0]['path']
    committed = open(path).read()
    conn.execute("INSERT INTO tasks(task_id,task_revision,project_id,goal_revision,milestone_revision,outcome_id,role,backend,account_selector,status,created_at) VALUES('t2',1,'p','g','M1-r1','o','worker','fake','{}','waiting','1')")
    real = reports.record_event

    def flaky(c, kind, actor, **kw):
        if kind == 'owner.report_state':
            raise RuntimeError('crash during report write')
        return real(c, kind, actor, **kw)

    monkeypatch.setattr(reports, 'record_event', flaky)
    with pytest.raises(RuntimeError):
        reports.transitions(conn, 'p', now=3)
    monkeypatch.undo()
    assert conn.execute('SELECT count(*) FROM reports').fetchone()[0] == 1
    assert [r['key'] for r in reports.list_reports(conn, project_id='p')] == ['transition:M1-r1:0']
    assert open(path).read() == committed
    assert [p.name for p in (tmp_path / 'reports').iterdir()] == [os.path.basename(path)]
    reports.transitions(conn, 'p', now=4)
    listed = reports.list_reports(conn, project_id='p')
    assert len(listed) == 2
    assert 't2' in listed[1]['text']
    assert listed[1]['path'] != path
    assert open(listed[1]['path']).read() == listed[1]['text']
    assert open(path).read() == committed


def test_export_crash_after_write_before_mark_recovers_identical(tmp_path, monkeypatch):
    """D-74 crash window: the export lands the file, then the process
    dies before exported_at is marked. The row is still pending, so the
    next pass re-exports the same name with identical bytes and marks
    it — no second file, no wedged .tmp."""
    from scopepilot import reports
    conn = _project_with_waiting_task(tmp_path)
    reports.accepted(conn, 'p', 'M1-r1', now=2)
    row = reports.list_reports(conn, project_id='p')[0]
    assert row['exported_at'] is None

    def boom(*a, **kw):
        raise RuntimeError('crash between write and mark')

    monkeypatch.setattr(reports, 'tx', boom)
    with pytest.raises(RuntimeError):
        reports.export_pending(conn, str(tmp_path), now=3)
    monkeypatch.undo()
    # The file landed; the mark did not.
    assert open(row['path']).read() == row['text']
    assert conn.execute('SELECT exported_at FROM reports').fetchone()[0] is None
    written = reports.export_pending(conn, str(tmp_path), now=4)
    assert written == [row['report_id']]
    listed = reports.list_reports(conn, project_id='p')
    assert listed[0]['exported_at'] == '4'
    assert open(row['path']).read() == row['text']
    # Idempotent afterwards: nothing pending, no stray files.
    assert reports.export_pending(conn, str(tmp_path), now=5) == []
    names = sorted(p.name for p in (tmp_path / 'reports').iterdir())
    assert names == [os.path.basename(row['path'])]


def test_concurrent_exporters_stage_distinct_temps(tmp_path, monkeypatch):
    """D-74 concurrency: two export_pending passes on separate
    connections can select the same pending row. Each stages a uniquely
    created temp file, so the interleaved pass neither truncates the
    other's temp nor renames it away — one .md lands with identical
    bytes, the mark stays single and no stray temp remains."""
    from scopepilot import reports
    conn = _project_with_waiting_task(tmp_path)
    reports.accepted(conn, 'p', 'M1-r1', now=2)
    row = reports.list_reports(conn, project_id='p')[0]
    rival = connect(str(tmp_path))
    staged = []
    raced = {'done': False}
    real_replace = os.replace

    def racing_replace(src, dst):
        staged.append(src)
        if not raced['done']:
            raced['done'] = True
            # The rival pass runs to completion — stage, rename, mark —
            # while this pass sits between stage and rename.
            assert reports.export_pending(
                rival, str(tmp_path), now=4) == [row['report_id']]
        return real_replace(src, dst)

    monkeypatch.setattr(os, 'replace', racing_replace)
    try:
        assert reports.export_pending(
            conn, str(tmp_path), now=3) == [row['report_id']]
    finally:
        monkeypatch.undo()
        rival.close()
    # Two passes, two distinct staged temps, never the final name.
    assert len(staged) == 2 and staged[0] != staged[1]
    assert all(src != row['path'] for src in staged)
    names = [p.name for p in (tmp_path / 'reports').iterdir()]
    assert names == [os.path.basename(row['path'])]
    assert open(row['path']).read() == row['text']
    assert conn.execute(
        'SELECT exported_at FROM reports').fetchone()[0] == '4'


def test_export_pending_refused_inside_transaction(tmp_path):
    """D-74: the export must run outside any transaction — a rolled-back
    caller would otherwise leave files no committed row backs."""
    from scopepilot import reports
    conn = _project_with_waiting_task(tmp_path)
    reports.accepted(conn, 'p', 'M1-r1', now=2)
    conn.execute('BEGIN IMMEDIATE')
    with pytest.raises(RuntimeError):
        reports.export_pending(conn, str(tmp_path), now=3)
    conn.execute('ROLLBACK')
    row = reports.list_reports(conn, project_id='p')[0]
    assert row['exported_at'] is None
    assert not os.path.exists(row['path'])
    assert reports.export_pending(conn, str(tmp_path), now=4) == [row['report_id']]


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
    real_emit = reports._emit_locked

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

    monkeypatch.setattr(reports, '_emit_locked', racing_emit)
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


def test_owner_report_events_migrate_into_report_rows(tmp_path, monkeypatch):
    """D-74 migration: a database created before the reports table keeps
    its history — each owner.report event is backfilled into a report
    row with exported_at NULL, so dedupe still suppresses re-emission
    and the derived export lands the file under its new row-id name."""
    from scopepilot import db, reports
    conn = connect(str(tmp_path))
    # Genuine pre-v8 database: the real migrate path applies versions
    # 1-7 only, so no reports table exists and no v8 marker is recorded.
    monkeypatch.setattr(db, 'MIGRATIONS',
                        {v: s for v, s in db.MIGRATIONS.items() if v < 8})
    assert db.migrate(conn) == [1, 2, 3, 4, 5, 6, 7]
    monkeypatch.undo()
    conn.execute("INSERT INTO projects(project_id,owner,goal_revision,created_at) VALUES('p','o','g','1')")
    payload = json.dumps({
        'notification_id': 'report-old', 'project_id': 'p',
        'milestone_revision': 'M1-r1', 'key': 'accepted:M1-r1',
        'text': '# old report\n', 'path': '/gone/M1-r1.md',
        'decision_ids': ['q1']})
    from scopepilot.db import record_event
    record_event(conn, 'owner.report', 'coordinator', project_id='p',
                 payload=payload, now=2)
    # The upgrade applies v8's report backfill and the later migrations
    # through the merged target in one migration transaction; a second
    # run is a no-op.
    assert db.migrate(conn) == list(range(8, 16))
    assert db.migrate(conn) == []
    row = conn.execute('SELECT * FROM reports').fetchone()
    assert row['project_id'] == 'p'
    assert row['milestone_revision'] == 'M1-r1'
    assert row['report_key'] == 'accepted:M1-r1'
    assert row['text'] == '# old report\n'
    assert json.loads(row['decision_ids']) == ['q1']
    assert row['exported_at'] is None
    # Dedupe survives the upgrade: the accepted key emits no second row.
    reports.accepted(conn, 'p', 'M1-r1', now=3)
    assert len(reports.list_reports(conn, project_id='p')) == 1
    written = reports.export_pending(conn, str(tmp_path), now=4)
    assert written == [row['report_id']]
    path = reports.list_reports(conn, project_id='p')[0]['path']
    assert os.path.basename(path) == 'M1-r1-%d.md' % row['report_id']
    assert open(path).read() == '# old report\n'


def _pending_report(tmp_path):
    """A committed report row whose derived file was never written:
    the exact state export_pending exists to recover."""
    from scopepilot import reports
    conn = connect(str(tmp_path))
    migrate(conn)
    conn.execute("INSERT INTO projects(project_id,owner,goal_revision,outcome,created_at) VALUES('p','o','g','outcome','1')")
    reports.accepted(conn, 'p', 'M1-r1', now=2)
    row = reports.list_reports(conn, project_id='p')[0]
    assert row['exported_at'] is None
    assert not os.path.exists(row['path'])
    conn.close()
    return row


def test_owner_reports_cli_exports_pending_reports(tmp_path, capsys):
    """F1/D-74: `owner reports` is a mandated export entry point — it
    runs export_pending before listing, so a committed-but-unexported
    row lands its markdown through the real CLI, and a repeat call is
    idempotent. Removing the hook at cli.py's reports branch leaves the
    file unwritten."""
    from scopepilot import reports
    row = _pending_report(tmp_path)
    capsys.readouterr()
    assert cli.main(['--data-dir', str(tmp_path), 'owner', 'reports']) == 0
    listed = json.loads(capsys.readouterr().out)
    assert len(listed) == 1
    assert listed[0]['exported_at'] is not None
    assert open(row['path']).read() == row['text']
    # Repeated invocation: nothing pending, the one file is unchanged.
    assert cli.main(['--data-dir', str(tmp_path), 'owner', 'reports']) == 0
    json.loads(capsys.readouterr().out)
    names = [p.name for p in (tmp_path / 'reports').iterdir()]
    assert names == [os.path.basename(row['path'])]
    conn = connect(str(tmp_path))
    assert reports.list_reports(conn, project_id='p')[0]['exported_at'] == listed[0]['exported_at']


def test_decision_tick_cli_exports_pending_reports(tmp_path, capsys):
    """F1/D-74: `decision tick` is a mandated export entry point — the
    same pending row lands its file through the real CLI tick, and the
    tick stays idempotent on a second run."""
    row = _pending_report(tmp_path)
    capsys.readouterr()
    assert cli.main(['--data-dir', str(tmp_path), 'decision', 'tick']) == 0
    assert json.loads(capsys.readouterr().out)['defaulted'] == []
    assert open(row['path']).read() == row['text']
    assert cli.main(['--data-dir', str(tmp_path), 'decision', 'tick']) == 0
    capsys.readouterr()
    names = [p.name for p in (tmp_path / 'reports').iterdir()]
    assert names == [os.path.basename(row['path'])]


def test_real_autopilot_tick_exports_pending_report(env):
    """F1/D-74: the real autopilot tick is an export entry point — a
    row committed without its file is picked up by the tick's
    transitions pass and lands identically, and the next tick is a
    no-op."""
    from scopepilot import autopilot, reports
    make_project(env, 'p1')
    reports.accepted(env.conn, 'p1', 'M1', now=1)
    row = reports.list_reports(env.conn, project_id='p1')[0]
    assert row['exported_at'] is None
    assert not os.path.exists(row['path'])
    autopilot.tick(env.conn, 'p1', {'fake': env.runner},
                   now=env.clock.now(), policy=load_policy())
    listed = reports.list_reports(env.conn, project_id='p1')
    assert len(listed) == 1 and listed[0]['exported_at'] is not None
    assert open(row['path']).read() == row['text']
    autopilot.tick(env.conn, 'p1', {'fake': env.runner},
                   now=env.clock.now(), policy=load_policy())
    names = [p.name for p in
             (env.tmp_path / 'data' / 'reports').iterdir()]
    assert names == [os.path.basename(row['path'])]


def test_real_tick_all_exports_pending_report(env):
    """F1/D-74: tick_all's per-project transitions pass is likewise an
    export entry point — the same pending row lands through the shared
    multi-project tick."""
    from scopepilot import autopilot, reports
    make_project(env, 'p1')
    reports.accepted(env.conn, 'p1', 'M1', now=1)
    row = reports.list_reports(env.conn, project_id='p1')[0]
    assert not os.path.exists(row['path'])
    autopilot.tick_all(env.conn, {'fake': env.runner},
                       now=env.clock.now(), policy=load_policy())
    assert open(row['path']).read() == row['text']
    assert reports.list_reports(
        env.conn, project_id='p1')[0]['exported_at'] is not None


def test_autopilot_tick_crash_after_write_recovers_identical(env, monkeypatch):
    """F1/D-74 end-to-end: the real tick's transitions pass creates the
    transition report and lands its file, then the process dies before
    exported_at commits. The next real tick re-exports the same name
    with identical bytes and marks it — one file, no stray temp, no
    duplicate report."""
    from scopepilot import autopilot, reports
    make_project(env, 'p1')
    env.conn.execute("INSERT INTO tasks(task_id,task_revision,project_id,goal_revision,milestone_revision,outcome_id,role,backend,account_selector,status,created_at) VALUES('t',1,'p1','G1','M1','o','worker','fake','{}','waiting','1')")
    real_replace = os.replace

    def crash_after_rename(src, dst):
        real_replace(src, dst)
        raise RuntimeError('crash between write and mark')

    monkeypatch.setattr(os, 'replace', crash_after_rename)
    with pytest.raises(RuntimeError):
        autopilot.tick(env.conn, 'p1', {'fake': env.runner},
                       now=env.clock.now(), policy=load_policy())
    monkeypatch.undo()
    # The report committed inside the tick; the file landed; the mark
    # did not.
    row = reports.list_reports(env.conn, project_id='p1')[0]
    assert row['key'] == 'transition:M1:0'
    assert open(row['path']).read() == row['text']
    assert env.conn.execute(
        'SELECT exported_at FROM reports').fetchone()[0] is None
    autopilot.tick(env.conn, 'p1', {'fake': env.runner},
                   now=env.clock.now(), policy=load_policy())
    listed = reports.list_reports(env.conn, project_id='p1')
    assert len(listed) == 1 and listed[0]['exported_at'] is not None
    assert open(row['path']).read() == row['text']
    autopilot.tick(env.conn, 'p1', {'fake': env.runner},
                   now=env.clock.now(), policy=load_policy())
    names = [p.name for p in
             (env.tmp_path / 'data' / 'reports').iterdir()]
    assert names == [os.path.basename(row['path'])]


def test_caller_owned_rollback_leaves_no_new_file_and_prior_intact(tmp_path):
    """F1/D-74 caller-owned boundary: when the emission runs inside a
    caller's transaction (the in_transaction branch, as a batched
    caller uses it), the report row's fate is the caller's — a rollback
    discards row, notification and digest together and no derived file
    can exist for an uncommitted row. The earlier exported file is
    untouched and recovery emits a fresh report beside it."""
    from scopepilot import reports
    conn = _project_with_waiting_task(tmp_path)
    reports.transitions(conn, 'p', now=2)
    first = reports.list_reports(conn, project_id='p')[0]
    committed = open(first['path']).read()
    conn.execute("INSERT INTO tasks(task_id,task_revision,project_id,goal_revision,milestone_revision,outcome_id,role,backend,account_selector,status,created_at) VALUES('t2',1,'p','g','M1-r1','o','worker','fake','{}','waiting','1')")
    with pytest.raises(RuntimeError):
        with tx(conn):
            reports.transitions(conn, 'p', now=3)
            raise RuntimeError('caller rollback')
    assert conn.execute('SELECT count(*) FROM reports').fetchone()[0] == 1
    assert [r['key'] for r in reports.list_reports(conn, project_id='p')] == [first['key']]
    assert conn.execute('SELECT count(*) FROM notifications').fetchone()[0] == 1
    names = [p.name for p in (tmp_path / 'reports').iterdir()]
    assert names == [os.path.basename(first['path'])]
    assert open(first['path']).read() == committed
    reports.transitions(conn, 'p', now=4)
    listed = reports.list_reports(conn, project_id='p')
    assert len(listed) == 2
    assert 't2' in listed[1]['text']
    assert listed[1]['path'] != first['path']
    assert open(listed[1]['path']).read() == listed[1]['text']
    assert open(first['path']).read() == committed
    names = sorted(p.name for p in (tmp_path / 'reports').iterdir())
    assert names == sorted([os.path.basename(first['path']),
                            os.path.basename(listed[1]['path'])])


@pytest.mark.parametrize('role', ['critic', 'pm'])
def test_migrated_reask_report_for_all_roles_and_superseded_revision(tmp_path, monkeypatch, role):
    from scopepilot import db, decisions, reports
    conn = connect(str(tmp_path))
    monkeypatch.setattr(db, 'MIGRATIONS', {v: s for v, s in db.MIGRATIONS.items() if v <= 8})
    assert migrate(conn) == list(range(1, 9))
    monkeypatch.undo()
    conn.execute("INSERT INTO projects(project_id,owner,goal_revision,created_at) VALUES('p','o','g','1')")
    for rev, status in [(1, 'waiting'), (2, 'waiting')]:
        conn.execute("INSERT INTO tasks(task_id,task_revision,project_id,goal_revision,milestone_revision,outcome_id,role,backend,account_selector,status,created_at) VALUES('t',?,'p','g','M1','o',?,'fake','{}',?,'1')", (rev, role, status))
    assert migrate(conn) == list(range(9, 16))
    reports.transitions(conn, 'p', now=2)
    reports.transitions(conn, 'p', now=3)
    rows = reports.list_reports(conn, project_id='p')
    assert len(rows) == 1
    assert 't-r1: superseded' in rows[-1]['text']
    assert 't-r1: held; needs a re-ask' not in rows[-1]['text']
    assert 't-r2: held; needs a re-ask' in rows[-1]['text']
    q = decisions.ask(conn, project_id='p', decision_class='design_flaw', owner='o', affected_tasks=['t'], now=4)
    reports.transitions(conn, 'p', now=5)
    assert len(reports.list_reports(conn, project_id='p')) == 2
    decisions.answer(conn, q, text='resume', answered_by='o', now=6)
    reports.transitions(conn, 'p', now=7)
    reports.transitions(conn, 'p', now=8)
    rows = reports.list_reports(conn, project_id='p')
    assert len(rows) == 3
    assert 't-r2: held; needs a re-ask' not in rows[-1]['text']
    assert 't-r2: eligible' in rows[-1]['text']
    assert 't-r1: superseded' in rows[-1]['text']
    assert conn.execute("SELECT status FROM tasks WHERE task_id='t' AND task_revision=1").fetchone()[0] != 'eligible'
