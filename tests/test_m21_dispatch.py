"""M21 AC-C6 scheduler dispatch model/risk/spend selection tests."""

import json

import pytest

from scopepilot import accounts, scheduler
from scopepilot.agent_catalog import ModelSpec
from scopepilot.db import tx
from scopepilot.policy import load_policy
from helpers import attempt_row, make_account, make_task, pool, task_row


GRANT = ("p1", "worker", "fake")


def _write_policy(tmp_path, worker_route, extra_models=""):
    path = tmp_path / "policy-ac-c6.toml"
    path.write_text(
        """spend_limit_usd = 0

[roles]
worker = """
        + worker_route
        + """
critic = { mode = "pool", name = "critics" }

[tiers]
A = "critics"
B = "critics"
C = "none"

[models]
"backend-default" = { paid = false }
sonar = { paid = false }
high = { paid = false }
primary-model = { paid = false }
fallback-model = { paid = false }
"""
        + extra_models
    )
    return load_policy(str(path))


def _catalog_account(env, account_id, models, *, pools=(), allowed_tiers=("A", "B", "C"), capacity=1):
    make_account(env, account_id, pools=pools, grants=[GRANT], capacity=capacity)
    accounts.upsert_catalog_meta(
        env.conn, account_id, agent_id="agy", allowed_tiers=allowed_tiers,
        now=env.clock.now())
    accounts.sync_account_models(
        env.conn, account_id,
        {mid: {"tier": "paid" if paid else "free", "paid": paid,
               "roles": roles}
         for mid, paid, roles in models},
        now=env.clock.now())


def _preflight_live(env, account_id, catalog_models, live_models):
    agent = type(
        "Agent", (), {
            "agent_id": "agy",
            "models": {mid: ModelSpec(model_id=mid, paid=False)
                       for mid in catalog_models},
        })()
    accounts.record_model_preflight(
        env.conn, account_id, agent=agent,
        result={"status": "ok", "live_models": live_models,
                "unavailable": sorted(set(catalog_models) - set(live_models))},
        now=env.clock.now())


class PacketSpy:
    name = "fake"

    def __init__(self, inner):
        self.inner = inner
        self.packets = []

    def __getattr__(self, name):
        return getattr(self.inner, name)

    def start(self, packet):
        self.packets.append(packet)
        return self.inner.start(packet)


@pytest.mark.unit
def test_ac_c6_unit_policy_model_tier_and_spend_are_resolved_before_selection(
        env, tmp_path):
    """AC-C6 unit: reserve resolves the policy-routed model before choosing
    an account, and the same choice applies the task's risk tier plus the
    effective zero-USD spend constraint. The lexically first account would
    win without those constraints, so z-ok proves they ran."""
    pol = _write_policy(
        tmp_path,
        '{ mode = "pool", name = "workers", model = "sonar", est_usd = 0 }')
    _catalog_account(env, "a-tier-c-only", [("sonar", False, ())],
                     pools=("workers",), allowed_tiers=("C",))
    _catalog_account(env, "b-paid", [("sonar", True, ())],
                     pools=("workers",))
    _catalog_account(env, "z-ok", [("sonar", False, ())],
                     pools=("workers",))
    make_task(env, "t-unit", selector=pool("workers"))
    task = task_row(env, "t-unit")

    with tx(env.conn):
        attempt, reason = scheduler.reserve(
            env.conn, task, now=env.clock.now(), runner_name="fake",
            policy=pol)
    assert reason is None
    assert attempt["account_id"] == "z-ok"
    stored = json.loads(attempt["account_selector"])
    assert stored["model"] == "sonar"
    assert json.loads(task_row(env, "t-unit")["account_selector"])["model"] == "sonar"


@pytest.mark.integration
def test_ac_c6_integration_policy_model_routes_to_offerer_and_unavailable_fails(
        env, tmp_path):
    """AC-C6 integration: a model supplied only by policy routes the pool to
    the account offering it; when preflight later marks that model unavailable,
    a new dispatch is refused before reserve/launch and the runner sees nothing."""
    pol = _write_policy(
        tmp_path,
        '{ mode = "pool", name = "workers", model = "sonar", est_usd = 0 }')
    _catalog_account(env, "a-high-only", [("high", False, ())],
                     pools=("workers",))
    _catalog_account(env, "z-sonar", [("sonar", False, ())],
                     pools=("workers",), capacity=2)
    spy = PacketSpy(env.runner)

    make_task(env, "t-policy-model", selector=pool("workers"))
    out = scheduler.dispatch_pass(
        env.conn, "p1", {"fake": spy}, now=env.clock.now(), policy=pol)
    assert out["waiting"] == []
    (att_id,) = out["launched"]
    att = attempt_row(env, att_id)
    assert att["account_id"] == "z-sonar"
    assert json.loads(att["account_selector"])["model"] == "sonar"
    assert spy.packets[-1]["model"] == "sonar"
    auth = env.conn.execute(
        "SELECT payload FROM events WHERE kind='dispatch.authorized'"
        " AND attempt_id=?", (att_id,)).fetchone()
    assert json.loads(auth["payload"])["model"] == "sonar"

    _preflight_live(env, "z-sonar", ("sonar", "high"), ["high"])
    assert accounts.get_account_models(
        env.conn, "z-sonar")["sonar"]["status"] == "unavailable"

    make_task(env, "t-gone", selector={"mode": "exact", "id": "z-sonar"})
    before_handles = len(env.runner._load()["handles"])
    out2 = scheduler.dispatch_pass(
        env.conn, "p1", {"fake": spy}, now=env.clock.now(), policy=pol)
    assert out2["launched"] == []
    assert ("t-gone", "model-unavailable") in out2["waiting"]
    assert task_row(env, "t-gone")["status"] == "eligible"
    assert env.conn.execute(
        "SELECT COUNT(*) FROM attempts WHERE task_id='t-gone'").fetchone()[0] == 0
    authorized_tasks = [
        json.loads(row["payload"])["task_id"] for row in env.conn.execute(
            "SELECT payload FROM events WHERE kind='dispatch.authorized'")]
    assert "t-gone" not in authorized_tasks
    assert len(env.runner._load()["handles"]) == before_handles
    assert len(spy.packets) == 1


@pytest.mark.integration
def test_ac_c6_integration_fallback_model_is_selected_authorized_and_pinned(
        env, tmp_path):
    """AC-C6 integration: quota-only primary exhaustion uses the fallback's
    own model, routes only to a fallback account offering that model, and the
    authorized/pinned/runner model are the same coherent value."""
    pol = _write_policy(
        tmp_path,
        '{ mode = "pool", name = "primary", model = "primary-model", est_usd = 0, '
        'fallback = [{ mode = "pool", name = "fallbacks", model = "fallback-model", est_usd = 0 }] }')
    _catalog_account(env, "main-1", [("primary-model", False, ())],
                     pools=("primary",))
    _catalog_account(env, "main-2", [("primary-model", False, ())],
                     pools=("primary",))
    _catalog_account(env, "a-fallback-wrong", [("fallback-model", False, ())],
                     pools=("fallbacks",), allowed_tiers=("C",))
    _catalog_account(env, "z-fallback-right", [("fallback-model", False, ())],
                     pools=("fallbacks",))
    for account_id in ("main-1", "main-2"):
        accounts.set_health(
            env.conn, account_id, "cooldown",
            cooldown_until=env.clock.now() + 600, now=env.clock.now())
    spy = PacketSpy(env.runner)

    make_task(env, "t-fallback", selector=pool("primary"))
    out = scheduler.dispatch_pass(
        env.conn, "p1", {"fake": spy}, now=env.clock.now(), policy=pol)
    assert out["waiting"] == []
    (att_id,) = out["launched"]
    att = attempt_row(env, att_id)
    assert att["account_id"] == "z-fallback-right"
    assert json.loads(att["account_selector"])["model"] == "fallback-model"
    assert spy.packets[-1]["model"] == "fallback-model"

    auth = env.conn.execute(
        "SELECT payload FROM events WHERE kind='dispatch.authorized'"
        " AND attempt_id=?", (att_id,)).fetchone()
    assert json.loads(auth["payload"])["model"] == "fallback-model"
    fb = env.conn.execute(
        "SELECT payload FROM events WHERE kind='role.fallback'"
        " AND attempt_id=?", (att_id,)).fetchone()
    assert fb is not None
    assert json.loads(fb["payload"])["chosen"]["model"] == "fallback-model"


@pytest.mark.integration
def test_ac_c6_integration_fallback_inherits_policy_model_before_selection(
        env, tmp_path):
    """AC-C6 integration: when a fallback selector names no replacement model,
    the policy-routed primary model remains the authorized constraint across
    fallback selection instead of being pinned only after the wrong account
    was chosen."""
    pol = _write_policy(
        tmp_path,
        '{ mode = "pool", name = "primary", model = "primary-model", est_usd = 0, '
        'fallback = [{ mode = "pool", name = "fallbacks" }] }')
    _catalog_account(env, "main-1", [("primary-model", False, ())],
                     pools=("primary",))
    _catalog_account(env, "a-fallback-wrong", [("high", False, ())],
                     pools=("fallbacks",))
    _catalog_account(env, "z-fallback-right", [("primary-model", False, ())],
                     pools=("fallbacks",))
    accounts.set_health(
        env.conn, "main-1", "cooldown",
        cooldown_until=env.clock.now() + 600, now=env.clock.now())
    spy = PacketSpy(env.runner)

    make_task(env, "t-fallback-inherit", selector=pool("primary"))
    out = scheduler.dispatch_pass(
        env.conn, "p1", {"fake": spy}, now=env.clock.now(), policy=pol)
    assert out["waiting"] == []
    (att_id,) = out["launched"]
    att = attempt_row(env, att_id)
    assert att["account_id"] == "z-fallback-right"
    assert json.loads(att["account_selector"])["model"] == "primary-model"
    assert spy.packets[-1]["model"] == "primary-model"
