"""M6B-INTEG: AC-5 owner channel end-to-end on one real project.

One test drives the real paths for a project: a routine decision is
auto-decided without any notification, spend_over_limit notifies only
when the projection exceeds the project's limit, a design_flaw notifies
once and the owner's answer resumes the affected task, and milestone
accept writes exactly one report whose markdown lands through the
derived export (D-74). The notification sink is a fake command script.
"""

import json
import os
import sys
from pathlib import Path

import pytest

from scopepilot import (autopilot, cli, decisions, gates, gitops, milestone,
                        notify, reports, scheduler, verifier)
from scopepilot.policy import load_policy
from helpers import (attempt_row, exact, make_account, make_project,
                     make_repo, make_task, task_row)

pytestmark = pytest.mark.integration

# Fake command sink: appends each delivered payload — the stdin JSON
# plus the SCOPEPILOT_NOTIFY_ID idempotency identity — as one JSON line.
SINK = (
    "import json, os, pathlib, sys\n"
    "p = pathlib.Path(sys.argv[1])\n"
    "payload = json.loads(sys.stdin.read())\n"
    "payload['_notify_id'] = os.environ.get('SCOPEPILOT_NOTIFY_ID')\n"
    "with p.open('a') as f:\n"
    "    f.write(json.dumps(payload, sort_keys=True) + '\\n')\n"
)


def _sink_calls(path):
    if not path.exists():
        return []
    return [json.loads(line)
            for line in path.read_text().splitlines() if line.strip()]


def test_ac5_owner_channel_real_paths(env, capsys):
    make_project(env, 'p1')
    calls = env.tmp_path / 'sink-calls.jsonl'
    script = env.tmp_path / 'sink.py'
    script.write_text(SINK)
    env.conn.execute(
        "UPDATE projects SET policy=? WHERE project_id='p1'",
        (json.dumps({'notification_command':
                     [sys.executable, str(script), str(calls)],
                     'notification_timeout_s': 30}),))

    # A live worker attempt gives the design_flaw question a real task
    # to hold and resume.
    make_account(env, 'acc-a', grants=[('p1', 'worker', 'fake')],
                 capacity=1)
    make_task(env, 't-flaw', selector=exact('acc-a'), criteria=('journey',))
    launched = scheduler.dispatch_pass(
        env.conn, 'p1', {'fake': env.runner},
        now=env.clock.now())['launched']
    assert len(launched) == 1
    att = launched[0]
    assert task_row(env, 't-flaw')['status'] == 'in_progress'

    # Routine decision: auto-decided in the same transaction, no
    # notification row and nothing on the sink.
    q_routine = decisions.ask(
        env.conn, project_id='p1', decision_class='technical',
        owner='o', default_action='resume', affected_tasks=['t-flaw'],
        reason='routine triage', now=env.clock.now())
    row = env.conn.execute(
        "SELECT status, answer, answered_by FROM decisions"
        " WHERE question_id=?", (q_routine,)).fetchone()
    assert (row['status'], row['answer'], row['answered_by']) == \
        ('defaulted', 'resume', 'coordinator')
    assert env.conn.execute(
        "SELECT count(*) FROM notifications").fetchone()[0] == 0
    assert _sink_calls(calls) == []
    assert task_row(env, 't-flaw')['status'] == 'in_progress'

    # Spend limit through the real CLI; only the over-limit projection
    # becomes an owner question — the under-limit one auto-decides.
    assert cli.main(['--data-dir', env.data_dir, 'project',
                     'set-spend-limit', '--project', 'p1',
                     '--usd', '10']) == 0
    capsys.readouterr()
    under = decisions.ask(
        env.conn, project_id='p1', decision_class='spend_over_limit',
        owner='o', default_action='resume', projected_spend_usd=9.99,
        now=env.clock.now())
    over = decisions.ask(
        env.conn, project_id='p1', decision_class='spend_over_limit',
        owner='o', default_action='resume', projected_spend_usd=10.01,
        now=env.clock.now())
    statuses = dict(env.conn.execute(
        "SELECT question_id, status FROM decisions"
        " WHERE question_id IN (?,?)", (under, over)))
    assert statuses == {under: 'defaulted', over: 'open'}
    got = _sink_calls(calls)
    assert [c.get('question_id') for c in got] == [over]
    assert got[0]['class'] == 'spend_over_limit'
    assert got[0]['projected_spend_usd'] == 10.01
    assert got[0]['_notify_id'] == over

    # design_flaw: one notification, the live attempt is quarantined
    # and the task waits; the owner's answer resumes the task.
    q_flaw = decisions.ask(
        env.conn, project_id='p1', decision_class='design_flaw',
        owner='o', affected_tasks=['t-flaw'], now=env.clock.now())
    assert task_row(env, 't-flaw')['status'] == 'waiting'
    assert attempt_row(env, att)['state'] == 'quarantined'
    assert [c.get('question_id') for c in _sink_calls(calls)] == \
        [over, q_flaw]
    # A redundant flush redelivers nothing: delivery is at-least-once
    # but the delivered row is never pending again.
    notify.retry(env.conn, now=env.clock.now(), project_id='p1')
    assert len(_sink_calls(calls)) == 2

    assert cli.main(['--data-dir', env.data_dir, 'owner', 'questions',
                     '--project', 'p1']) == 0
    open_qs = {q['question_id']
               for q in json.loads(capsys.readouterr().out)}
    assert open_qs == {over, q_flaw}
    assert cli.main(['--data-dir', env.data_dir, 'owner', 'answer',
                     q_flaw, '--text', 'proceed with the redesign']) == 0
    capsys.readouterr()
    assert task_row(env, 't-flaw')['status'] == 'eligible'
    assert cli.main(['--data-dir', env.data_dir, 'owner', 'questions',
                     '--project', 'p1']) == 0
    assert {q['question_id']
            for q in json.loads(capsys.readouterr().out)} == {over}

    # A repeated identical ask is a new question: fresh question_id,
    # fresh notification identity, second sink delivery — dedup is
    # per question, not per ask (F1).
    q_flaw2 = decisions.ask(
        env.conn, project_id='p1', decision_class='design_flaw',
        owner='o', affected_tasks=['t-flaw'], now=env.clock.now())
    assert q_flaw2 != q_flaw
    got = _sink_calls(calls)
    assert [c['question_id'] for c in got] == [over, q_flaw, q_flaw2]
    assert got[-1]['_notify_id'] == q_flaw2
    assert cli.main(['--data-dir', env.data_dir, 'owner', 'answer',
                     q_flaw2, '--text', 'proceed anyway']) == 0
    capsys.readouterr()
    assert task_row(env, 't-flaw')['status'] == 'eligible'

    # Milestone accept through the real gate: journey check + PASS
    # verdict bound to the staging SHA + PM accept + CAS publish.
    canon, head, seed = make_repo(env.tmp_path / 'rel')
    repos = os.path.join(env.data_dir, 'repos')
    os.makedirs(repos, exist_ok=True)
    canonical = os.path.join(repos, 'p1.git')
    os.rename(canon, canonical)
    gitops.git('remote', 'set-url', 'origin', canonical, cwd=seed)
    canon = canonical
    wd = str(env.tmp_path / 'wd')
    journey = env.tmp_path / 'journey.py'
    journey.write_text('import sys\nsys.exit(0)\n')
    verifier.define_check(env.conn, project_id='p1', check_id='journey',
                          argv=['python3', str(journey)],
                          now=env.clock.now())
    journey_result = verifier.run_check(
        env.conn, canonical_repo=canon, sha=head, check_spec='journey@1',
        workdirs_dir=wd, project_id='p1', now=env.clock.now())
    assert journey_result['exit_status'] == 0
    gates.record_verdict(
        env.conn, review_job_id='R-M1', gate='milestone', project_id='p1',
        subject_revision='M1', criteria_revision='M1', verdict='PASS',
        candidate_sha=head,
        criterion_evidence={'journey': [journey_result['result_id']]},
        now=env.clock.now(), canonical_repo=canon)
    milestone.accept(
        env.conn, canon=canon, workdirs_dir=wd, project_id='p1',
        milestone_revision='M1', journey_check='journey@1',
        now=env.clock.now())

    # Exactly one report row + one report notification; D-74: no file
    # exists until the derived export runs.
    listed = reports.list_reports(env.conn, project_id='p1')
    assert len(listed) == 1
    report = listed[0]
    assert report['key'] == 'accepted:M1'
    assert report['exported_at'] is None
    assert not os.path.exists(report['path'])
    report_calls = [c for c in _sink_calls(calls)
                    if c.get('key') == 'accepted:M1']
    assert len(report_calls) == 1
    assert report_calls[0]['_notify_id'] == report['notification_id']
    assert over in report['text']          # still-open owner question
    assert q_flaw not in report['text']    # answered ones leave the list

    # Derived export: the real autopilot tick lands the markdown; a
    # repeat tick re-exports nothing and `owner reports` stays idempotent.
    autopilot.tick(env.conn, 'p1', {'fake': env.runner},
                   now=env.clock.now(), policy=load_policy())
    listed = reports.list_reports(env.conn, project_id='p1')
    assert len(listed) == 1
    assert listed[0]['exported_at'] is not None
    assert Path(listed[0]['path']).read_text() == listed[0]['text']
    assert os.path.basename(listed[0]['path']).startswith('M1-')
    autopilot.tick(env.conn, 'p1', {'fake': env.runner},
                   now=env.clock.now(), policy=load_policy())
    assert len(reports.list_reports(env.conn, project_id='p1')) == 1
    report_dir = Path(env.data_dir) / 'reports'
    assert [p.name for p in report_dir.iterdir()] == \
        [os.path.basename(listed[0]['path'])]
    assert cli.main(['--data-dir', env.data_dir, 'owner', 'reports']) == 0
    out = json.loads(capsys.readouterr().out)
    assert [r['key'] for r in out] == ['accepted:M1']
    assert out[0]['exported_at'] is not None
