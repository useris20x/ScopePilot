"""M20-F1 library units: strict fallback policy and quota-only evidence."""

import json

import pytest

from scopepilot import accounts, scheduler
from scopepilot.errors import ScopePilotError
from scopepilot.policy import PolicyError, load_policy
from helpers import exact, make_account, make_task, pool

pytestmark = pytest.mark.unit
GRANT = ("p1", "worker", "fake")


def _load(tmp_path, role_body):
    path = tmp_path / "policy.toml"
    path.write_text("""spend_limit_usd = 0
[roles]
worker = """ + role_body + """
critic = {mode = "pool", name = "critics"}
pm = {mode = "pool", name = "pms"}
architect = {mode = "pool", name = "architects"}
[tiers]
A = "critics"
B = "critics"
C = "none"
[caps]
agents = 5
[deadlines]
milestone = 8
task = 3
critic = 2
[models]
"free-model" = {paid = false}
"backend-default" = {paid = false}
""")
    return load_policy(str(path))


def test_ac_f1_valid_fallback_entries_are_parsed_and_routed(tmp_path):
    pol = _load(tmp_path, '''{mode = "pool", name = "workers", fallback = [
  {mode = "pool", name = "workers2", model = "free-model", est_usd = 0},
  {mode = "exact", account = "a2"},
]}''')
    routed = pol.roles["worker"]
    assert routed["fallback"] == [
        {"mode": "pool", "name": "workers2", "model": "free-model", "est_usd": 0},
        {"mode": "exact", "id": "a2", "account": "a2"},
    ]
    from scopepilot.policy import route
    assert route(pol, "worker")["fallback"][1]["account"] == "a2"


@pytest.mark.parametrize("bad", [
    '{mode = "pool", name = "workers", fallback = [{mode = "pool", name = "w", unexpected = 1}]}',
    '{mode = "pool", name = "workers", fallback = [{mode = "exact", account = "a", fallback = []}]}',
    '{mode = "pool", name = "workers", fallback = [{mode = "exact"}]}',
    '{mode = "pool", name = "workers", fallback = [{mode = "pool"}]}',
    '{mode = "pool", name = "workers", fallback = [{mode = "pool", name = "w", est_usd = -1}]}',
])
def test_ac_f1_invalid_fallback_entries_are_refused(tmp_path, bad):
    with pytest.raises(PolicyError, match="roles.worker.fallback"):
        _load(tmp_path, bad)


def _setup_quota_pool(env):
    make_account(env, "main", pools=("workers",), grants=[GRANT])
    make_account(env, "backup", grants=[GRANT])
    accounts.set_health(env.conn, "main", "cooldown",
                        cooldown_until=env.clock.now() + 100,
                        now=env.clock.now())


def test_ac_f1_quota_only_pool_triggers_ordered_fallback(env):
    _setup_quota_pool(env)
    primary = pool("workers")
    fallbacks = [exact("backup"), exact("missing")]
    out = accounts.select_with_fallback(
        env.conn, primary, fallbacks, project_id="p1", role="worker",
        backend="fake", now=env.clock.now())
    assert out["account_id"] == "backup"
    assert out["selector"]["id"] == "backup"
    assert out["fallback"]["primary"] == primary
    assert out["fallback"]["quota_evidence"] == {"main": ["health-cooldown"]}


def test_ac_f1_empty_exact_capacity_and_mixed_reasons_never_trigger(env):
    _setup_quota_pool(env)
    exact_out = accounts.select_with_fallback(
        env.conn, exact("main"), [exact("backup")], project_id="p1",
        role="worker", backend="fake", now=env.clock.now())
    assert exact_out["account_id"] is None and exact_out["fallback"] is None

    empty = accounts.select_with_fallback(
        env.conn, pool("empty"), [exact("backup")], project_id="p1",
        role="worker", backend="fake", now=env.clock.now())
    assert empty["reason"] == "pool-empty" and empty["fallback"] is None

    # Occupy main's slot through a real reservation: capacity-full hidden
    # behind cooldown is still a non-quota cause and forbids fallback.
    make_task(env, "holder", selector=exact("main"))
    # cooldown would normally make main ineligible, so clear it just for the holder
    accounts.set_health(env.conn, "main", "ok", cooldown_until=None, now=env.clock.now())
    out = scheduler.dispatch_pass(env.conn, "p1", {"fake": env.runner}, now=env.clock.now())
    assert out["launched"]
    accounts.set_health(env.conn, "main", "cooldown",
                        cooldown_until=env.clock.now() + 100,
                        now=env.clock.now())
    detail = accounts.select_account_detailed(
        env.conn, pool("workers"), project_id="p1", role="worker",
        backend="fake", now=env.clock.now())
    assert detail["evidence"]["main"] == ["health-cooldown", "capacity-full"]
    blocked = accounts.select_with_fallback(
        env.conn, pool("workers"), [exact("backup")], project_id="p1",
        role="worker", backend="fake", now=env.clock.now())
    assert blocked["account_id"] is None and blocked["fallback"] is None

    accounts.set_enabled(env.conn, "main", False, now=env.clock.now())
    mixed = accounts.select_with_fallback(
        env.conn, pool("workers"), [exact("backup")], project_id="p1",
        role="worker", backend="fake", now=env.clock.now())
    assert mixed["fallback"] is None
