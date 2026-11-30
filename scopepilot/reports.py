"""Owner-facing milestone reports.

D-74: the reports table is the source of truth. Creating a report
inserts one row holding the full text inside the writer's transaction
and never touches the filesystem, so a rollback leaves no file.
export_pending() is the derived export: for each row whose exported_at
is still NULL it writes reports/<milestone>-<rev>-<report_id>.md through
a uniquely created tmp file plus os.replace, then marks exported_at. It
refuses inside an open transaction and is invoked on every tick and
from `owner reports`. A crash between the write and the mark only
re-exports identical bytes, and file names are bound to the report row
id, so they are never reused. Concurrent exporters never share a temp
path, so a rival's rename or truncation cannot corrupt the write.
"""
import hashlib
import json
import os
import tempfile
import time
from urllib.parse import quote

from . import notify
from .db import record_event, tx


def _data_dir(conn):
    db_path = conn.execute('PRAGMA database_list').fetchone()[2]
    return os.path.dirname(db_path) if db_path else '.'


def _safe(value):
    encoded = quote(value, safe='')
    return encoded if encoded not in ('', '.', '..') else '%' + value.encode().hex()


def _file_name(milestone_revision, report_id):
    return _safe(milestone_revision) + '-' + str(report_id) + '.md'


def _path(conn, milestone_revision, report_id):
    return os.path.join(_data_dir(conn), 'reports',
                        _file_name(milestone_revision, report_id))


def list_reports(conn, *, project_id=None, since=None):
    sql = ("SELECT report_id, project_id, milestone_revision, report_key,"
           " notification_id, text, decision_ids, created_at, exported_at"
           " FROM reports")
    clauses = []
    args = []
    if project_id is not None:
        clauses.append('project_id=?')
        args.append(project_id)
    if since is not None:
        clauses.append('CAST(created_at AS REAL)>=?')
        args.append(since)
    if clauses:
        sql += ' WHERE ' + ' AND '.join(clauses)
    return [
        {'report_id': row['report_id'],
         'notification_id': row['notification_id'],
         'project_id': row['project_id'],
         'milestone_revision': row['milestone_revision'],
         'key': row['report_key'],
         'text': row['text'],
         'path': _path(conn, row['milestone_revision'], row['report_id']),
         'decision_ids': json.loads(row['decision_ids']),
         'created_at': row['created_at'],
         'exported_at': row['exported_at']}
        for row in conn.execute(sql + ' ORDER BY report_id', args)]


def accepted(conn, project_id, milestone_revision, *, now):
    return _emit(conn, project_id, milestone_revision,
                 'accepted:' + milestone_revision, now=now)


def export_pending(conn, data_dir, *, now=None):
    """Derived export: write <data_dir>/reports/<milestone>-<rev>-
    <report_id>.md for each report row whose exported_at is NULL —
    through a uniquely created tmp file plus os.replace — then mark
    exported_at. Refused inside an open transaction, so a rollback can
    never leave a file behind. Idempotent: a crash between the write
    and the mark re-runs the same write to the same name on the next
    pass, and a written file is never clobbered by a different report.
    Each pass stages to its own mkstemp path: a concurrent exporter
    that selected the same row neither truncates this pass's temp nor
    renames it away, and the losing pass's os.replace simply rewrites
    identical bytes before its mark update no-ops."""
    if conn.in_transaction:
        raise RuntimeError('export_pending requires a committed transaction')
    rows = conn.execute(
        "SELECT report_id, milestone_revision, text FROM reports"
        " WHERE exported_at IS NULL ORDER BY report_id").fetchall()
    if not rows:
        return []
    directory = os.path.join(data_dir, 'reports')
    os.makedirs(directory, exist_ok=True)
    stamp = str(now if now is not None else time.time())
    written = []
    for row in rows:
        final = os.path.join(
            directory, _file_name(row['milestone_revision'], row['report_id']))
        fd, tmp = tempfile.mkstemp(
            dir=directory,
            prefix=_file_name(row['milestone_revision'], row['report_id']) + '.',
            suffix='.tmp')
        try:
            with os.fdopen(fd, 'w', encoding='utf-8') as f:
                f.write(row['text'])
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, final)
        except BaseException:
            if os.path.lexists(tmp):
                os.unlink(tmp)
            raise
        with tx(conn):
            conn.execute("UPDATE reports SET exported_at=?"
                         " WHERE report_id=? AND exported_at IS NULL",
                         (stamp, row['report_id']))
        written.append(row['report_id'])
    return written


def tick(conn, project_id, *, now):
    """Project-scoped tick hook for the coordinator loop: retry this
    project's pending notification deliveries, then emit change-only
    blocked/overdue transition reports. transitions() also exports
    pending report files, so one tick both creates the rows and lands
    their derived markdown."""
    notify.retry(conn, now=now, project_id=project_id)
    transitions(conn, project_id, now=now)


def _reask_holds(conn, project_id):
    """Live holds without an effective bound question, grouped by milestone."""
    result = {}
    for row in conn.execute(
            "SELECT t.milestone_revision,h.task_id,h.task_revision FROM holds h"
            " JOIN tasks t ON t.project_id=h.project_id AND t.task_id=h.task_id"
            " AND t.task_revision=h.task_revision"
            " WHERE h.project_id=? AND t.task_revision=(SELECT MAX(t2.task_revision)"
            " FROM tasks t2 WHERE t2.project_id=t.project_id AND t2.task_id=t.task_id)"
            " AND h.released_at IS NULL AND h.ended_at IS NULL"
            " AND NOT EXISTS (SELECT 1 FROM decisions d WHERE d.hold_id=h.hold_id"
            " AND d.status != 'cancelled')", (project_id,)):
        result.setdefault(row['milestone_revision'], []).append(
            f'{row["task_id"]}-r{row["task_revision"]}')
    return result


def transitions(conn, project_id, *, now):
    """Record changes to each milestone's blocked and overdue state.
    The scan — digest read, compare, report insert and digest update —
    runs inside one BEGIN IMMEDIATE transaction (F11): a concurrent
    scan blocks at BEGIN, then reads the committed digest and emits
    nothing, so simultaneous scans produce exactly one report and
    never a digest without its report. After the commit only the
    freshly queued notification identities are delivered (F6) and the
    pending report files are exported (D-74)."""
    if conn.in_transaction:
        _transitions_locked(conn, project_id, now=now)
        return
    with tx(conn):
        emitted = _transitions_locked(conn, project_id, now=now)
    if emitted:
        notify.retry(conn, now=now, project_id=project_id,
                     notification_ids=set(emitted))
    export_pending(conn, _data_dir(conn), now=now)


def _transitions_locked(conn, project_id, *, now):
    emitted = []
    for row in conn.execute("SELECT DISTINCT milestone_revision FROM promotions WHERE project_id=? AND status='applied'", (project_id,)):
        _, nid = _emit_locked(conn, project_id, row['milestone_revision'],
                              'accepted:' + row['milestone_revision'], now=now)
        if nid is not None:
            emitted.append(nid)
    tasks = conn.execute("SELECT t.task_id,t.task_revision,t.milestone_revision,t.status,"
                         " (t.task_revision < (SELECT MAX(t2.task_revision) FROM tasks t2"
                         " WHERE t2.project_id=t.project_id AND t2.task_id=t.task_id)) AS superseded"
                         " FROM tasks t WHERE t.project_id=?", (project_id,)).fetchall()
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
    reask = _reask_holds(conn, project_id)
    for task in tasks:
        state = states.setdefault(task['milestone_revision'], {'blocked': [], 'overdue': []})
        if task['superseded']:
            state.setdefault('superseded', []).append(f'{task["task_id"]}-r{task["task_revision"]}')
            continue
        if task['status'] == 'waiting' or (task['task_id'] in quarantined and task['status'] in ('reserved', 'in_progress')):
            state['blocked'].append(task['task_id'])
        if task['task_id'] in overdue:
            state['overdue'].append(task['task_id'])
    for milestone_revision, state in states.items():
        if reask.get(milestone_revision):
            state['held_needing_reask'] = reask[milestone_revision]
        for ids in state.values():
            ids.sort()
        rows = conn.execute("SELECT payload FROM events WHERE project_id=? AND kind='owner.report_state' ORDER BY event_id", (project_id,)).fetchall()
        history = [json.loads(row['payload']) for row in rows]
        history = [item for item in history if item['milestone_revision'] == milestone_revision]
        previous = history[-1]['state'] if history else {'blocked': [], 'overdue': []}
        if state == previous:
            continue
        _, nid = _emit_locked(conn, project_id, milestone_revision,
                              f'transition:{milestone_revision}:{len(history)}',
                              now=now, state=state)
        if nid is not None:
            emitted.append(nid)
    return emitted


def _emit(conn, project_id, milestone_revision, key, *, now, state=None):
    """Write one report as a single durable change (F8/A2): the report
    row — which holds the full text — plus the queued notification and,
    for a transition, the owner.report_state event commit in one db.tx.
    No file is written here (D-74); export_pending derives the markdown
    after commit. When called inside a caller's transaction the caller
    owns the boundary. After our own commit we deliver only the freshly
    queued identity, never the whole queue (F6)."""
    if conn.in_transaction:
        payload, _ = _emit_locked(conn, project_id, milestone_revision,
                                  key, now=now, state=state)
        return payload
    with tx(conn):
        payload, nid = _emit_locked(conn, project_id, milestone_revision,
                                    key, now=now, state=state)
    if nid is not None:
        notify.retry(conn, now=now, project_id=project_id,
                     notification_ids={nid})
    return payload


def _emit_locked(conn, project_id, milestone_revision, key, *, now,
                 state=None):
    payload, nid = _write(conn, project_id, milestone_revision, key,
                          now=now, state=state)
    if payload is None:
        # The key deduped to an earlier committed report: no report row,
        # and therefore no digest update (F11).
        return None, None
    if state is not None:
        record_event(conn, 'owner.report_state', 'coordinator',
                     project_id=project_id,
                     payload=json.dumps({'milestone_revision': milestone_revision,
                                         'state': state}), now=now)
    return payload, nid


def _write(conn, project_id, milestone_revision, key, *, now, state=None):
    """Insert the report row holding the full text inside the caller's
    transaction — the reports table is the source of truth (D-74). Key
    dedupe reads committed rows under BEGIN IMMEDIATE: a concurrent
    emitter blocks at BEGIN, then sees the row and emits nothing, and
    the unique index on (project_id, report_key) is the belt. Returns
    (payload, notification_id) or (None, None) when the key already has
    a report."""
    previous = list_reports(conn, project_id=project_id)
    for r in previous:
        if r['key'] == key:
            return None, None
    project = conn.execute('SELECT outcome FROM projects WHERE project_id=?', (project_id,)).fetchone()
    if project is None:
        raise ValueError('project not found')
    tasks = conn.execute('SELECT t.task_id,t.task_revision,t.status,'
                         ' (t.task_revision < (SELECT MAX(t2.task_revision) FROM tasks t2'
                         ' WHERE t2.project_id=t.project_id AND t2.task_id=t.task_id)) AS superseded'
                         ' FROM tasks t WHERE t.project_id=? AND t.milestone_revision=? ORDER BY t.task_id,t.task_revision',
                         (project_id, milestone_revision)).fetchall()
    subjects = {milestone_revision} | {f'{r["task_id"]}-r{r["task_revision"]}' for r in tasks}
    verdicts = [r for r in conn.execute('SELECT gate,subject_revision,verdict,candidate_sha FROM verdicts WHERE project_id=? ORDER BY created_at,verdict_id', (project_id,)) if r['subject_revision'] in subjects]
    seen = {qid for report in previous for qid in report.get('decision_ids', [])}
    decisions = [r for r in conn.execute("SELECT question_id,answer,reason,answered_by FROM decisions WHERE project_id=? AND answered_by IN ('coordinator','deadline-default') ORDER BY answered_at,question_id", (project_id,)) if r['question_id'] not in seen]
    questions = conn.execute("SELECT question_id,decision_class FROM decisions WHERE project_id=? AND status='open' AND decision_class IN ('design_flaw','spend_over_limit') ORDER BY question_id", (project_id,)).fetchall()
    reask = sorted(_reask_holds(conn, project_id).get(milestone_revision, []))
    shas = {r['candidate_sha'] for r in verdicts if r['candidate_sha']}
    checks = []
    if shas:
        marks = ','.join('?' for _ in shas)
        checks = conn.execute('SELECT r.check_id,r.check_version,r.exit_status FROM check_results r JOIN check_definitions d ON d.check_id=r.check_id AND d.version=r.check_version WHERE d.project_id=? AND r.sha IN (' + marks + ') ORDER BY r.ran_at', (project_id, *shas)).fetchall()
    def lines(items):
        return '\n'.join('- ' + item for item in items) if items else '- None'
    text = (f'# {project_id}: {milestone_revision}\n\n## Delivered\n{project["outcome"]}\n' +
            lines([f'{r["task_id"]}-r{r["task_revision"]}: {"superseded" if r["superseded"] else r["status"]}' for r in tasks]) +
            '\n\n## Checks\n' + lines([f'{r["check_id"]}@{r["check_version"]}: exit {r["exit_status"]}' for r in checks]) +
            '\n\n## Review rounds\n' + lines([f'{r["gate"]} {r["subject_revision"]}: {r["verdict"]}' for r in verdicts]) +
            '\n\n## Automatic decisions since last report\n' + lines([f'{r["question_id"]}: {r["answer"]} ({r["reason"] or r["answered_by"]})' for r in decisions]) +
            '\n\n## Open owner questions\n' + lines([f'{r["question_id"]}: {r["decision_class"]}' for r in questions]) +
            '\n\n## Holds needing a re-ask\n' + lines([f'{revision}: held; needs a re-ask' for revision in reask]) + '\n')
    if state is not None:
        text += '\n## Blocked and overdue\n' + lines([f'{name}: {", ".join(ids) or "None"}' for name, ids in state.items()]) + '\n'
    notification_id = 'report-' + hashlib.sha256((project_id + '\0' + key).encode()).hexdigest()
    decision_ids = [r['question_id'] for r in decisions]
    cur = conn.execute(
        "INSERT INTO reports (project_id, milestone_revision, report_key,"
        " notification_id, text, decision_ids, created_at)"
        " VALUES (?,?,?,?,?,?,?)",
        (project_id, milestone_revision, key, notification_id, text,
         json.dumps(decision_ids), str(now)))
    payload = {'notification_id': notification_id, 'project_id': project_id,
               'milestone_revision': milestone_revision, 'key': key, 'text': text,
               'path': _path(conn, milestone_revision, cur.lastrowid),
               'decision_ids': decision_ids}
    notify.send(conn, 'report', payload, now=now)
    return payload, 'report:' + notification_id
