import sys
from datetime import datetime, timezone

import pytest

from scopepilot import accounts, quota
from helpers import make_account

pytestmark = pytest.mark.unit


def _probe(env, account_id, script, now=None, timeout_s=60):
    return quota.probe(env.conn, account_id,
                       [sys.executable, "-c", script],
                       now=env.clock.now() if now is None else now,
                       timeout_s=timeout_s)


def _health(env, account_id):
    row = env.conn.execute(
        "SELECT health, cooldown_until FROM accounts WHERE account_id=?",
        (account_id,)).fetchone()
    return row["health"], row["cooldown_until"]


def test_ac4_available_probe_changes_nothing(env):
    """AC-4: exit 0 without failure signatures -> available, no DB change."""
    make_account(env, "a1")
    res = _probe(env, "a1", "print('probe ok')")
    assert res == "available"
    assert res.outcome == "available"
    assert res.exit_code == 0
    assert res.reset_at is None
    assert "probe ok" in res.output
    assert _health(env, "a1") == ("ok", None)


def test_ac4_quota_sets_cooldown_default(env):
    """AC-4: quota output -> cooldown with now+3600 when no reset is given."""
    make_account(env, "a1")
    now = env.clock.now()
    res = _probe(env, "a1",
                 "import sys; sys.stderr.write('429 rate limit');"
                 " sys.exit(1)")
    assert res == "quota"                      # string view
    assert res.outcome == "quota"              # attribute view
    assert res["outcome"] == "quota"           # dict view
    assert res.get("outcome") == "quota"
    assert res.reset_at == now + quota.DEFAULT_COOLDOWN_S
    assert res.cooldown_until == res.reset_at
    assert res["cooldown_until"] == res.reset_at
    assert _health(env, "a1") == ("cooldown", now + 3600)
    assert accounts.eligibility(env.conn, "a1", project_id="p1",
                                role="worker", backend="fake",
                                now=now) == "health-cooldown"


def test_ac4_quota_parses_retry_after(env):
    """AC-4: a parsed relative reset overrides the now+3600 default."""
    make_account(env, "a1")
    now = env.clock.now()
    res = _probe(env, "a1",
                 "import sys; sys.exit('rate limited, retry-after: 120')")
    assert res == "quota"
    assert res.reset_at == now + 120
    assert _health(env, "a1") == ("cooldown", now + 120)


def test_ac4_quota_parses_epoch_and_iso(env):
    """AC-4: epoch and ISO-8601 reset times override the default."""
    make_account(env, "a1")
    res = _probe(env, "a1",
                 "import sys; sys.exit('usage limit, reset_at=1900.5')",
                 now=1000.0)
    assert res == "quota"
    assert res.reset_at == 1900.5
    assert _health(env, "a1") == ("cooldown", 1900.5)

    make_account(env, "a2")
    expected = datetime(2026, 11, 28, 18, 0,
                        tzinfo=timezone.utc).timestamp()
    res = _probe(env, "a2",
                 "import sys; sys.exit('quota exceeded; resets at"
                 " 2026-11-28T18:00:00Z')",
                 now=1000.0)
    assert res == "quota"
    assert res.reset_at == expected
    assert _health(env, "a2") == ("cooldown", expected)


def test_ac4_auth_marks_expired(env):
    """AC-4: auth failure marks the account health=expired."""
    make_account(env, "a1")
    res = _probe(env, "a1",
                 "import sys; sys.exit('401 unauthorized')")
    assert res == "auth"
    assert res.exit_code == 1
    assert res.reset_at is None
    assert _health(env, "a1") == ("expired", None)
    assert accounts.eligibility(env.conn, "a1", project_id="p1",
                                role="worker", backend="fake",
                                now=env.clock.now()) == "health-expired"


def test_ac4_unknown_nonzero_exit_changes_nothing(env):
    """AC-4: non-zero exit without a signature -> unknown, no DB change."""
    make_account(env, "a1")
    res = _probe(env, "a1", "import sys; sys.exit('some plain failure')")
    assert res == "unknown"
    assert res.exit_code == 1
    assert res.reset_at is None
    assert _health(env, "a1") == ("ok", None)


def test_ac4_timeout_is_unknown(env):
    """AC-4: subprocess timeout -> unknown, exit_code None, no DB change."""
    make_account(env, "a1")
    res = _probe(env, "a1", "import time; time.sleep(10)", timeout_s=0.3)
    assert res == "unknown"
    assert res.exit_code is None
    assert _health(env, "a1") == ("ok", None)


def test_ac4_missing_executable_is_unknown(env):
    """AC-4: OSError (no such binary) -> unknown, no DB change."""
    make_account(env, "a1")
    res = quota.probe(env.conn, "a1", ["/definitely/not/a/binary"],
                      now=env.clock.now())
    assert res == "unknown"
    assert res.exit_code is None
    assert _health(env, "a1") == ("ok", None)


def test_ac4_argv_validation(env):
    """AC-4: argv must be a non-empty sequence of strings."""
    make_account(env, "a1")
    for bad in ([], (), None, "echo hi", b"echo hi", ["echo", 1]):
        with pytest.raises(ValueError):
            quota.probe(env.conn, "a1", bad, now=env.clock.now())


def test_ac4_probe_runs_once_without_shell(env, tmp_path):
    """AC-4: argv executes exactly once and metacharacters are data."""
    make_account(env, "a1")
    marker = tmp_path / "ran.txt"
    _probe(env, "a1",
           f"open({str(marker)!r}, 'a').write('x');"
           " import sys; sys.exit(1)")
    assert marker.read_text() == "x"           # one execution, no retry

    pwn = tmp_path / "pwned"
    res = quota.probe(env.conn, "a1",
                      ["echo", f"rate limit; touch {pwn}"],
                      now=env.clock.now())
    assert res == "quota"                      # text seen, not executed
    assert not pwn.exists()


@pytest.mark.parametrize("output,now,expected", [
    ("retry-after: 120", 1000.0, 1120.0),
    ("retry_after=60", 1000.0, 1060.0),
    ("resets in 90s", 1000.0, 1090.0),
    ("reset in 600", 1000.0, 1600.0),
    ("try again in 2 minutes", 1000.0, 1120.0),
    ("available after 1h", 1000.0, 4600.0),
    ("reset_at=1900", 1000.0, 1900.0),
    ("reset: 2500.5", 1000.0, 2500.5),
    ("cooldown_until=3000", 1000.0, 3000.0),
    ("until 1800", 1000.0, 1800.0),
    ("no reset info", 1000.0, None),
    ("reset_at=500", 1000.0, None),            # past epoch ignored
    ("", 1000.0, None),
])
def test_ac4_parse_reset_time(output, now, expected):
    """AC-4: parse_reset_time handles relative, epoch and invalid input."""
    assert quota.parse_reset_time(output, now) == expected


def test_ac4_result_equality_and_mapping(env):
    """AC-4: ProbeResult works as str, object and mapping interchangeably."""
    make_account(env, "a1")
    res = _probe(env, "a1", "import sys; sys.exit('permission denied')")
    assert res == "auth"
    assert res != "quota"
    assert res == quota.ProbeResult(account_id="a1", outcome="auth",
                                    exit_code=res.exit_code,
                                    reset_at=None, output=res.output)
    assert {k: res[k] for k in ("outcome", "account_id", "exit_code",
                                "reset_at", "cooldown_until", "output")}
    assert res.get("nonexistent") is None
    assert res.get("nonexistent", "d") == "d"
    with pytest.raises(KeyError):
        res["nonexistent"]
