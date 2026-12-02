"""M23 correction: scoped runner interface and streamed classification."""
import inspect
import re

import pytest

from scopepilot import quota, scheduler
from scopepilot.runners import (_LOCAL_SUPERVISOR_SCRIPT,
                                _LOCAL_CAPTURE_QUOTA_PATTERNS)
from helpers import exact, make_account, make_task


@pytest.mark.unit
@pytest.mark.parametrize("chunks, expected", [
    ([b'authentication failed after 429', b'ms'], (False, True)),
    ([b'429'], (True, False)),
    ([b'rate-', b'limit'], (True, False)),
])
def test_embedded_streaming_classifier(chunks, expected):
    section = _LOCAL_SUPERVISOR_SCRIPT.split('quota_res =', 1)[1].split('stderr_capture = BoundedStderrCapture()', 1)[0]
    namespace = {'re': re, 'quota_patterns': _LOCAL_CAPTURE_QUOTA_PATTERNS,
                 'auth_patterns': quota._AUTH_PATTERNS, 'class_subs': [],
                 'TAIL_LINES': 20, 'LINE_BYTES': 2000}
    exec('quota_res =' + section, namespace)
    capture = namespace['BoundedStderrCapture']()
    for chunk in chunks:
        capture.feed(chunk)
    capture.finish_eof()
    seen = namespace['class_seen']
    assert (seen['quota'], seen['auth']) == expected


@pytest.mark.unit
def test_scheduler_has_no_fake_runner_dispatch():
    source = inspect.getsource(scheduler)
    assert 'FakeRunner' not in source
    assert '_classify_fake_local_attempt' not in source


@pytest.mark.integration
def test_fake_local_scope_observation_and_release(env):
    make_account(env, 'scope-double', grants=[('p1', 'worker', 'local')])
    make_task(env, 'scope-task', selector=exact('scope-double'), backend='local')
    aid = scheduler.dispatch_pass(env.conn, 'p1', {'local': env.runner}, now=env.clock.now())['launched'][0]
    att = env.conn.execute('SELECT * FROM attempts WHERE attempt_id=?', (aid,)).fetchone()
    scan = scheduler._classify_legacy_local_attempt(env.runner, att, conn=env.conn)
    assert scan['classification'] == 'live'
    assert env.conn.execute('SELECT count(*) FROM account_slots WHERE attempt_id=?', (aid,)).fetchone()[0] == 1
    env.runner.cancel(att['external_handle'])
    scan = scheduler._classify_legacy_local_attempt(env.runner, att, conn=env.conn)
    assert scan['classification'] == 'modern'
    assert scheduler._local_attempt_termination_proven(env.conn, att, runner=env.runner) == (True, None)
    state = env.runner._load()
    del state['handles'][att['external_handle']]['scope_unit']
    env.runner._save(state)
    assert scheduler._classify_legacy_local_attempt(env.runner, att, conn=env.conn)['classification'] != 'modern'
    assert scheduler._local_attempt_termination_proven(env.conn, att, runner=env.runner) == (False, 'local scope identity missing')
    assert env.conn.execute('SELECT count(*) FROM account_slots WHERE attempt_id=?', (aid,)).fetchone()[0] == 1
    state['handles'][att['external_handle']]['scope_unit'] = f'sp-att-{aid}.scope'
    env.runner._save(state)
    scheduler.stop_attempt(env.conn, aid, now=env.clock.now(), runner=env.runner)
    assert env.conn.execute('SELECT count(*) FROM account_slots WHERE attempt_id=?', (aid,)).fetchone()[0] == 0


@pytest.mark.integration
def test_fake_backend_is_not_local_legacy_candidate(env):
    make_account(env, 'plain-double', grants=[('p1', 'worker', 'fake')])
    make_task(env, 'plain-task', selector=exact('plain-double'), backend='fake')
    aid = scheduler.dispatch_pass(env.conn, 'p1', {'fake': env.runner}, now=env.clock.now())['launched'][0]
    scheduler.stop_attempt(env.conn, aid, now=env.clock.now(), runner=env.runner)
    assert aid not in [row['attempt_id'] for row in scheduler._legacy_local_candidates(env.conn)]
