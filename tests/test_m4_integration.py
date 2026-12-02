"""M4 AC-5: policy-as-data -> routing -> quota probe -> pool failover,
end to end against a real SQLite DB and a real (fake) probe executable.

The default packaged policy routes the worker role to the catalog-backed
"pool:worker" pool; the legacy "workers" pool name remains an alias. A
fake provider probe script is written into tmp_path and run for real by
quota.probe (shell=False, once); its stdout/stderr decides the classified
outcome, which sets account health and drives accounts.next_pool_member /
select_account failover. Nothing in policy.py, quota.py or accounts.py is
stubbed.
"""

import pytest

from scopepilot import accounts, quota
from scopepilot.policy import (SpendRefused, check_spend, critic_pool,
                               deadline_hours, load_policy, route)

from helpers import make_account, make_project

pytestmark = pytest.mark.integration

GRANT = ("p1", "worker", "fake")


@pytest.fixture
def probe_script(tmp_path):
    """An executable fake provider probe. argv[1] is the account id,
    argv[2] selects the signature it reports (default: quota with a
    retry-after reset)."""
    p = tmp_path / "fake_probe.py"
    p.write_text(
        "#!/usr/bin/env python3\n"
        "import sys\n"
        "account = sys.argv[1] if len(sys.argv) > 1 else '?'\n"
        "mode = sys.argv[2] if len(sys.argv) > 2 else 'quota'\n"
        "messages = {\n"
        "    'quota': f'{account}: 429 rate limit exceeded,"
        " retry-after: 600',\n"
        "    'quota-default': f'{account}: usage limit reached',\n"
        "    'auth': f'{account}: 401 unauthorized',\n"
        "    'unknown': f'{account}: the probe blew up oddly',\n"
        "}\n"
        "sys.stderr.write(messages[mode] + '\\n')\n"
        "sys.exit(0 if mode == 'available' else 1)\n")
    p.chmod(0o755)
    return p


def workers_pool(env):
    """Default policy + two verified members of the pool:worker pool."""
    policy = load_policy()                          # AC-1: packaged default
    assert policy.spend_limit_usd == 0
    sel = route(policy, "worker")                   # AC-2: role -> selector
    assert sel == {"mode": "pool", "name": "pool:worker"}
    make_project(env, "p1")
    for aid in ("member-1", "member-2"):
        make_account(env, aid, pools=(sel["name"],), grants=(GRANT,))
    return policy, sel


def select(env, sel):
    return accounts.select_account(
        env.conn, sel, project_id="p1", role="worker", backend="fake",
        now=env.clock.now())


def failover(env, sel, failed, tried):
    return accounts.next_pool_member(
        env.conn, sel, failed, project_id="p1", role="worker",
        backend="fake", tried_accounts=tried, now=env.clock.now())


# AC-5 (primary): the whole M4 chain on real machinery — default policy
# (AC-1) routes worker to a pool selector (AC-2), a real probe run marks
# member-1 quota-cooled (AC-4), the pool fails over to member-2, and the
# spend gate refuses paid and unlisted models at USD 0 (AC-3).
def test_ac5_policy_probe_failover_and_spend_guard(env, probe_script):
    policy, sel = workers_pool(env)

    # lowest-loaded member, account_id order: member-1. No account is
    # enrolled in the legacy pool directly, so a legacy "workers" selection
    # can succeed only through the alias in scopepilot/accounts.py.
    legacy_sel = {"mode": "pool", "name": "workers"}
    assert env.conn.execute(
        "SELECT COUNT(*) FROM pools WHERE pool_name='workers'"
    ).fetchone()[0] == 0
    assert select(env, sel) == ("member-1", None)
    assert select(env, legacy_sel) == ("member-1", None)

    # AC-4: probe reports quota on member-1 with a parseable reset
    now = env.clock.now()
    res = quota.probe(env.conn, "member-1",
                      [str(probe_script), "member-1"], now=now)
    assert res.outcome == "quota"
    assert res.reset_at == now + 600                # retry-after: 600
    assert accounts.eligibility(
        env.conn, "member-1", project_id="p1", role="worker",
        backend="fake", now=now) == "health-cooldown"

    # AC-5 failover: member-2 is the pick however the pool is asked
    assert failover(env, sel, "member-1", tried={"member-1"}) == "member-2"
    assert failover(env, sel, "member-1", tried=set()) == "member-2"
    assert failover(env, legacy_sel, "member-1",
                    tried={"member-1"}) == "member-2"
    assert select(env, sel) == ("member-2", None)
    assert select(env, legacy_sel) == ("member-2", None)

    # AC-3: fail closed — free model passes, paid and unlisted refused
    assert check_spend(policy, "swe-2-high") is None
    with pytest.raises(SpendRefused):
        check_spend(policy, "claude-opus-5-5-api")
    with pytest.raises(SpendRefused):
        check_spend(policy, "swe-2-high-lightning")
    with pytest.raises(SpendRefused):
        check_spend(policy, "never-listed-model")


# AC-4: 'auth' marks member-1 expired so the pool fails over; 'unknown'
# leaves member-2's health untouched. A later quota probe with no
# parseable reset applies the default cooldown, and once it lapses
# member-1 is eligible again.
def test_auth_unknown_and_cooldown_recovery(env, probe_script):
    _, sel = workers_pool(env)

    res = quota.probe(env.conn, "member-1",
                      [str(probe_script), "member-1", "auth"],
                      now=env.clock.now())
    assert res == "auth"
    assert res.reset_at is None
    assert accounts.eligibility(
        env.conn, "member-1", project_id="p1", role="worker",
        backend="fake", now=env.clock.now()) == "health-expired"
    assert failover(env, sel, "member-1", tried={"member-1"}) == "member-2"
    assert select(env, sel) == ("member-2", None)

    res = quota.probe(env.conn, "member-2",
                      [str(probe_script), "member-2", "unknown"],
                      now=env.clock.now())
    assert res == "unknown"
    row = env.conn.execute(
        "SELECT health FROM accounts WHERE account_id='member-2'"
    ).fetchone()
    assert row["health"] == "ok"                    # unknown: no DB change
    assert select(env, sel) == ("member-2", None)

    # re-probe member-1: quota without a reset -> default now+3600
    now = env.clock.now()
    res = quota.probe(env.conn, "member-1",
                      [str(probe_script), "member-1", "quota-default"],
                      now=now)
    assert res == "quota"
    assert res.reset_at == now + quota.DEFAULT_COOLDOWN_S
    assert accounts.eligibility(
        env.conn, "member-1", project_id="p1", role="worker",
        backend="fake", now=now) == "health-cooldown"

    env.clock.advance(quota.DEFAULT_COOLDOWN_S + 1)
    assert accounts.eligibility(
        env.conn, "member-1", project_id="p1", role="worker",
        backend="fake", now=env.clock.now()) is None
    assert select(env, sel) == ("member-1", None)   # eligible again


# AC-2: critic tiers from the default policy map to real pool selectors
# consumed by select_account; deadline_hours returns per-kind defaults.
def test_critic_tiers_and_deadlines(env):
    policy = load_policy()
    assert critic_pool(policy, "A") == "pool:critic"
    assert critic_pool(policy, "B") == "pool:critic"
    assert critic_pool(policy, "C") is None         # 'none': no critic

    make_project(env, "p1")
    make_account(env, "critic-a1", pools=("pool:critic",),
                 grants=(("p1", "critic", "fake"),))
    make_account(env, "critic-b1", pools=("critics",),
                 grants=(("p1", "critic", "fake"),))

    for tier, expected in (("A", "critic-a1"), ("B", "critic-a1")):
        sel = {"mode": "pool", "name": critic_pool(policy, tier)}
        aid, reason = accounts.select_account(
            env.conn, sel, project_id="p1", role="critic",
            backend="fake", now=env.clock.now())
        assert (aid, reason) == (expected, None)

    assert deadline_hours(policy, "milestone") == 8
    assert deadline_hours(policy, "task") == 3
    assert deadline_hours(policy, "critic") == 2
