"""Owner-facing milestone reports."""
import fcntl
import hashlib
import json
import os
import tempfile
from urllib.parse import quote

from . import notify
from .db import record_event


def list_reports(conn, *, project_id=None, since=None):
    sql = "SELECT project_id,payload,created_at FROM events WHERE kind='owner.report'"
    args = []
    if project_id is not None:
        sql += ' AND project_id=?'
        args.append(project_id)
    if since is not None:
        sql += ' AND CAST(created_at AS REAL)>=?'
        args.append(since)
    return [dict(json.loads(row['payload']), project_id=row['project_id'], created_at=row['created_at'])
            for row in conn.execute(sql + ' ORDER BY event_id', args)]


def accepted(conn, project_id, milestone_revision, *, now):
    key = 'accepted:' + milestone_revision
    return _write(conn, project_id, milestone_revision, key, now=now)


def transitions(conn, project_id, *, now):
    """Record changes to each milestone's blocked and overdue state."""
    tasks = conn.execute("SELECT task_id,milestone_revision,status FROM tasks WHERE project_id=? AND role='worker'", (project_id,)).fetchall()
    overdue = set()
    for row in conn.execute("SELECT affected_tasks FROM decisions WHERE project_id=? AND status='open' AND deadline IS NOT NULL AND CAST(deadline AS REAL)<=?", (project_id, float(now))):
        overdue.update(json.loads(row['affected_tasks']))
    states = {}
    for task in tasks:
        state = states.setdefault(task['milestone_revision'], {'blocked': [], 'overdue': []})
        if task['status'] == 'waiting':
            state['blocked'].append(task['task_id'])
        if task['task_id'] in overdue:
            state['overdue'].append(task['task_id'])
    for milestone_revision, state in states.items():
        for ids in state.values():
            ids.sort()
        rows = conn.execute("SELECT payload FROM events WHERE project_id=? AND kind='owner.report_state' ORDER BY event_id", (project_id,)).fetchall()
        history = [json.loads(row['payload']) for row in rows]
        history = [item for item in history if item['milestone_revision'] == milestone_revision]
        previous = history[-1]['state'] if history else {'blocked': [], 'overdue': []}
        if state == previous:
            continue
        if state['blocked'] or state['overdue']:
            _write(conn, project_id, milestone_revision,
                   f'transition:{milestone_revision}:{len(history)}', now=now)
        record_event(conn, 'owner.report_state', 'coordinator', project_id=project_id,
                     payload=json.dumps({'milestone_revision': milestone_revision, 'state': state}), now=now)


def _write(conn, project_id, milestone_revision, key, *, now):
    data_dir = os.path.dirname(conn.execute('PRAGMA database_list').fetchone()['file'])
    lock_dir = os.path.join(data_dir, 'reports')
    os.makedirs(lock_dir, exist_ok=True)
    lock_name = hashlib.sha256(project_id.encode()).hexdigest() + '.lock'
    with open(os.path.join(lock_dir, lock_name), 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        return _write_locked(conn, project_id, milestone_revision, key, now=now)


def _write_locked(conn, project_id, milestone_revision, key, *, now):
    previous = list_reports(conn, project_id=project_id)
    if any(r['key'] == key for r in previous):
        return None
    project = conn.execute('SELECT outcome FROM projects WHERE project_id=?', (project_id,)).fetchone()
    if project is None:
        raise ValueError('project not found')
    tasks = conn.execute('SELECT task_id,task_revision,status FROM tasks WHERE project_id=? AND milestone_revision=? AND role=? ORDER BY task_id,task_revision',
                         (project_id, milestone_revision, 'worker')).fetchall()
    subjects = {milestone_revision} | {f'{r["task_id"]}-r{r["task_revision"]}' for r in tasks}
    verdicts = [r for r in conn.execute('SELECT gate,subject_revision,verdict,candidate_sha FROM verdicts WHERE project_id=? ORDER BY created_at,verdict_id', (project_id,)) if r['subject_revision'] in subjects]
    seen = {qid for report in previous for qid in report.get('decision_ids', [])}
    decisions = [r for r in conn.execute("SELECT question_id,answer,reason FROM decisions WHERE project_id=? AND answered_by='coordinator' ORDER BY answered_at,question_id", (project_id,)) if r['question_id'] not in seen]
    questions = conn.execute("SELECT question_id,decision_class FROM decisions WHERE project_id=? AND status='open' AND decision_class IN ('design_flaw','spend_over_limit') ORDER BY question_id", (project_id,)).fetchall()
    shas = {r['candidate_sha'] for r in verdicts if r['candidate_sha']}
    checks = []
    if shas:
        marks = ','.join('?' for _ in shas)
        checks = conn.execute('SELECT r.check_id,r.check_version,r.exit_status FROM check_results r JOIN check_definitions d ON d.check_id=r.check_id AND d.version=r.check_version WHERE d.project_id=? AND r.sha IN (' + marks + ') ORDER BY r.ran_at', (project_id, *shas)).fetchall()
    def lines(items):
        return '\n'.join('- ' + item for item in items) if items else '- None'
    text = (f'# {project_id}: {milestone_revision}\n\n## Delivered\n{project["outcome"]}\n' +
            lines([f'{r["task_id"]}-r{r["task_revision"]}: {r["status"]}' for r in tasks]) +
            '\n\n## Checks\n' + lines([f'{r["check_id"]}@{r["check_version"]}: exit {r["exit_status"]}' for r in checks]) +
            '\n\n## Review rounds\n' + lines([f'{r["gate"]} {r["subject_revision"]}: {r["verdict"]}' for r in verdicts]) +
            '\n\n## Automatic decisions since last report\n' + lines([f'{r["question_id"]}: {r["answer"]} ({r["reason"] or ""})' for r in decisions]) +
            '\n\n## Open owner questions\n' + lines([f'{r["question_id"]}: {r["decision_class"]}' for r in questions]) + '\n')
    data_dir = os.path.dirname(conn.execute('PRAGMA database_list').fetchone()['file'])
    def safe(value):
        encoded = quote(value, safe='')
        return encoded if encoded not in ('', '.', '..') else '%' + value.encode().hex()
    directory = os.path.join(data_dir, 'reports', safe(project_id))
    os.makedirs(directory, exist_ok=True)
    path = os.path.join(directory, safe(milestone_revision) + '.md')
    with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=directory,
                                     delete=False) as f:
        temp_path = f.name
        try:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        except BaseException:
            os.unlink(temp_path)
            raise
    try:
        os.replace(temp_path, path)
    finally:
        if os.path.exists(temp_path):
            os.unlink(temp_path)
    notification_id = 'report-' + hashlib.sha256((project_id + '\0' + key).encode()).hexdigest()
    payload = {'notification_id': notification_id, 'project_id': project_id,
               'milestone_revision': milestone_revision, 'key': key, 'text': text,
               'path': path, 'decision_ids': [r['question_id'] for r in decisions]}
    notify.send(conn, 'report', payload, now=now)
    record_event(conn, 'owner.report', 'coordinator', project_id=project_id,
                 payload=json.dumps(payload), now=now)
    return payload
