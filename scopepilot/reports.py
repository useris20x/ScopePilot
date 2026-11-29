"""Owner-facing milestone reports."""
import fcntl
import hashlib
import json
import os
from urllib.parse import quote

from . import notify
from .db import record_event, tx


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
    return _emit(conn, project_id, milestone_revision,
                 'accepted:' + milestone_revision, now=now)


def _emit(conn, project_id, milestone_revision, key, *, now, state=None,
          pending=None):
    """Write one report as a single durable change (F8/A2/F10): the
    queued notification, the owner.report event and — for a transition —
    the owner.report_state event commit in one db.tx, while the report
    file is staged as ``<path>.<rowid>.tmp`` inside that transaction and
    renamed into place only after the commit. A crash either leaves no
    record (the next pass regenerates the report under the same key) or
    the complete record (the key dedupe then suppresses re-emission and
    restores a file that never landed), so recovery can neither lose the
    transition, wedge on a reused notification identity nor clobber a
    previously committed file.
    When called inside a caller's transaction the caller owns the
    boundary; staged renames are handed back through ``pending`` when the
    caller completes the commit, otherwise the file is staged in place.
    After our own commit we deliver only the freshly queued identity,
    never the whole queue (F6)."""
    if conn.in_transaction:
        payload, _ = _emit_locked(conn, project_id, milestone_revision,
                                  key, now=now, state=state,
                                  pending=pending)
        return payload
    staged = []
    try:
        with tx(conn):
            payload, _ = _emit_locked(conn, project_id, milestone_revision,
                                      key, now=now, state=state,
                                      pending=staged)
    except BaseException:
        _discard_staged(staged)
        raise
    _commit_staged(conn, staged, now=now, project_id=project_id)
    return payload


def _emit_locked(conn, project_id, milestone_revision, key, *, now,
                 state=None, pending=None):
    payload, row_id = _write(conn, project_id, milestone_revision, key,
                             now=now, state=state, pending=pending)
    if payload is None:
        # The key deduped to an earlier committed report: no report row,
        # and therefore no digest update (F11).
        return None, None
    if state is not None:
        record_event(conn, 'owner.report_state', 'coordinator',
                     project_id=project_id,
                     payload=json.dumps({'milestone_revision': milestone_revision,
                                         'state': state}), now=now)
    return payload, row_id


def _commit_staged(conn, staged, *, now, project_id):
    """Rename each staged report file now that its row has committed
    (F10), then deliver only the freshly queued identities (F6)."""
    row_ids = []
    for entry in staged:
        os.replace(entry['tmp'], entry['final'])
        row_ids.append(entry['row_id'])
    if row_ids:
        notify.retry(conn, now=now, project_id=project_id,
                     notification_ids=set(row_ids))


def _discard_staged(staged):
    for entry in staged:
        try:
            os.unlink(entry['tmp'])
        except OSError:
            pass


def tick(conn, project_id, *, now):
    """Project-scoped tick hook for the coordinator loop: retry this
    project's pending notification deliveries, then emit change-only
    blocked/overdue transition reports. Scoped so one project's tick
    never runs another project's notification command."""
    notify.retry(conn, now=now, project_id=project_id)
    transitions(conn, project_id, now=now)


def transitions(conn, project_id, *, now):
    """Record changes to each milestone's blocked and overdue state.
    The scan — digest read, compare, report insert and digest update —
    runs inside one BEGIN IMMEDIATE transaction (F11): a concurrent
    scan blocks at BEGIN, then reads the committed digest and emits
    nothing, so simultaneous scans produce exactly one report and
    never a digest without its report."""
    if conn.in_transaction:
        _transitions_locked(conn, project_id, now=now, pending=None)
        return
    staged = []
    try:
        with tx(conn):
            _transitions_locked(conn, project_id, now=now, pending=staged)
    except BaseException:
        _discard_staged(staged)
        raise
    _commit_staged(conn, staged, now=now, project_id=project_id)


def _transitions_locked(conn, project_id, *, now, pending):
    for report in list_reports(conn, project_id=project_id):
        _restore_file(conn, report)
    for row in conn.execute("SELECT DISTINCT milestone_revision FROM promotions WHERE project_id=? AND status='applied'", (project_id,)):
        _emit(conn, project_id, row['milestone_revision'],
              'accepted:' + row['milestone_revision'], now=now,
              pending=pending)
    tasks = conn.execute("SELECT task_id,milestone_revision,status FROM tasks WHERE project_id=? AND role='worker'", (project_id,)).fetchall()
    overdue = set()
    for row in conn.execute("SELECT affected_tasks FROM decisions WHERE project_id=? AND status='open' AND deadline IS NOT NULL AND CAST(deadline AS REAL)<=?", (project_id, float(now))):
        overdue.update(json.loads(row['affected_tasks']))
    overdue.update(row['task_id'] for row in conn.execute(
        "SELECT DISTINCT a.task_id FROM attempts a JOIN tasks t ON "
        "t.project_id=a.project_id AND t.task_id=a.task_id AND t.task_revision=a.task_revision "
        "WHERE a.project_id=? AND a.deadline_at IS NOT NULL AND a.deadline_at<=? "
        "AND a.state IN ('reserved','running','waiting_decision','cancelling','quarantined') "
        "AND t.status IN ('reserved','in_progress','waiting')", (project_id, float(now))))
    states = {}
    quarantined = {row['task_id'] for row in conn.execute(
        "SELECT task_id FROM attempts WHERE project_id=? AND state='quarantined'", (project_id,))}
    for task in tasks:
        state = states.setdefault(task['milestone_revision'], {'blocked': [], 'overdue': []})
        if task['status'] == 'waiting' or (task['task_id'] in quarantined and task['status'] in ('reserved', 'in_progress')):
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
        _emit(conn, project_id, milestone_revision,
              f'transition:{milestone_revision}:{len(history)}',
              now=now, state=state, pending=pending)


def _write(conn, project_id, milestone_revision, key, *, now, state=None,
           pending=None):
    data_dir = os.path.dirname(conn.execute('PRAGMA database_list').fetchone()['file'])
    lock_dir = os.path.join(data_dir, 'reports')
    os.makedirs(lock_dir, exist_ok=True)
    lock_name = '.reports.lock'
    with open(os.path.join(lock_dir, lock_name), 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        return _write_locked(conn, project_id, milestone_revision, key,
                             now=now, state=state, pending=pending)


def _write_locked(conn, project_id, milestone_revision, key, *, now,
                  state=None, pending=None):
    previous = list_reports(conn, project_id=project_id)
    for r in previous:
        if r['key'] == key:
            _restore_file(conn, r)
            return None, None
    project = conn.execute('SELECT outcome FROM projects WHERE project_id=?', (project_id,)).fetchone()
    if project is None:
        raise ValueError('project not found')
    tasks = conn.execute('SELECT task_id,task_revision,status FROM tasks WHERE project_id=? AND milestone_revision=? AND role=? ORDER BY task_id,task_revision',
                         (project_id, milestone_revision, 'worker')).fetchall()
    subjects = {milestone_revision} | {f'{r["task_id"]}-r{r["task_revision"]}' for r in tasks}
    verdicts = [r for r in conn.execute('SELECT gate,subject_revision,verdict,candidate_sha FROM verdicts WHERE project_id=? ORDER BY created_at,verdict_id', (project_id,)) if r['subject_revision'] in subjects]
    seen = {qid for report in previous for qid in report.get('decision_ids', [])}
    decisions = [r for r in conn.execute("SELECT question_id,answer,reason,answered_by FROM decisions WHERE project_id=? AND answered_by IN ('coordinator','deadline-default') ORDER BY answered_at,question_id", (project_id,)) if r['question_id'] not in seen]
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
            '\n\n## Automatic decisions since last report\n' + lines([f'{r["question_id"]}: {r["answer"]} ({r["reason"] or r["answered_by"]})' for r in decisions]) +
            '\n\n## Open owner questions\n' + lines([f'{r["question_id"]}: {r["decision_class"]}' for r in questions]) + '\n')
    if state is not None:
        text += '\n## Blocked and overdue\n' + lines([f'{name}: {", ".join(ids) or "None"}' for name, ids in state.items()]) + '\n'
    data_dir = os.path.dirname(conn.execute('PRAGMA database_list').fetchone()['file'])
    def safe(value):
        encoded = quote(value, safe='')
        return encoded if encoded not in ('', '.', '..') else '%' + value.encode().hex()
    directory = os.path.join(data_dir, 'reports')
    os.makedirs(directory, exist_ok=True)
    path = os.path.join(directory, safe(milestone_revision) + '.md')
    own = [r for r in previous if r.get('milestone_revision') == milestone_revision]
    if own:
        path = own[-1]['path']
    elif os.path.exists(path):
        suffix = hashlib.sha256(project_id.encode()).hexdigest()
        path = os.path.join(directory, safe(milestone_revision) + '-' + suffix + '.md')
    notification_id = 'report-' + hashlib.sha256((project_id + '\0' + key).encode()).hexdigest()
    payload = {'notification_id': notification_id, 'project_id': project_id,
               'milestone_revision': milestone_revision, 'key': key, 'text': text,
               'path': path, 'decision_ids': [r['question_id'] for r in decisions]}
    row_id = notify.send(conn, 'report', payload, now=now)
    record_event(conn, 'owner.report', 'coordinator', project_id=project_id,
                 payload=json.dumps(payload), now=now)
    report_row = conn.execute('SELECT rowid FROM notifications WHERE notification_id=?',
                              (row_id,)).fetchone()
    tmp_path = f'{path}.{report_row[0]}.tmp'
    try:
        with open(tmp_path, 'w', encoding='utf-8') as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
    except BaseException:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
        raise
    if pending is None:
        # The caller owns the commit boundary: stage the file in place.
        os.replace(tmp_path, path)
    else:
        pending.append({'tmp': tmp_path, 'final': path, 'row_id': row_id})
    return payload, row_id


def _restore_file(conn, report):
    """Make a committed report row whole when its file never landed — a
    crash between the commit and the post-commit rename leaves only the
    rowid-staged .tmp behind (F10). Complete that exact rename — the
    rowid binds the tmp to this report's row — or rewrite the file from
    the stored payload."""
    path = report.get('path')
    if not path or os.path.exists(path):
        return
    row = conn.execute('SELECT rowid FROM notifications WHERE notification_id=?',
                       (report.get('notification_id'),)).fetchone()
    text = report.get('text')
    tmp_path = f"{path}.{row[0] if row else 'restore'}.tmp"
    if row and os.path.exists(tmp_path):
        os.replace(tmp_path, path)
        return
    if text is None:
        return
    with open(tmp_path, 'w', encoding='utf-8') as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp_path, path)
