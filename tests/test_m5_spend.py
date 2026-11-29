"""M5M-SPEND: the AC-5 spend gate runs for EVERY dispatch under a
loaded policy (F1), and the authorized model is a concrete,
policy-classified name recorded durably per reservation (F7).

- A resolved PAID model with no positive est_usd fails closed before
  reserve: no attempt row, no slot consumed, task stays 'eligible'.
- A still-unresolved model authorizes under the reserved
  'backend-default' classification, which must be DECLARED in
  [models]: undeclared it fails closed — the operator's declaration
  binds the classification's billing (F7/A4) — and declared paid it
  is refused unconditionally. The classification is never pinned into
  the selector or packet, so nothing invented reaches the runner.
  The packet omits "model" BY DESIGN: the runner then uses the
  account's own backend default, which is exactly what the authorized
  classification names — authorized == dispatched at classification
  level (F7/A4).
- The reserved name applies ONLY to the unresolved-default path: an
  explicit selector/routed model literally named 'backend-default'
  is refused outright as a reserved classification, whether or not
  the declared entry exists (F13); a paid 'backend-default'
  classification is unauthorizable even with a routed est_usd under a
  positive limit (F14).
- The authorized classification commits atomically with the
  reservation as a 'dispatch.authorized' event (F15) and is also
  summarized per launch in dispatch.round's authorized_models.
"""

import json

import pytest

from scopepilot import cli, scheduler
from scopepilot.policy import SpendRefused, check_spend, load_policy
from helpers import (attempt_row, make_account, make_task, pool,
                     task_row)

pytestmark = pytest.mark.integration

WGRANT = lambda pid: ((pid, "worker", "fake"),)

BASE = """
spend_limit_usd = 0

[roles]
worker = { mode = "pool", name = "workers" }
critic = { mode = "pool", name = "critics" }

[tiers]
A = "critics"
B = "critics"
C = "none"

[models]
"backend-default" = { paid = false }
free-1 = { paid = false }
paid-1 = { paid = true }
"""


def _load(tmp_path, text):
    p = tmp_path / "policy-spend.toml"
    p.write_text(text)
    return load_policy(p)


def _dispatch(env, policy):
    return scheduler.dispatch_pass_all(
        env.conn, {"fake": env.runner}, now=env.clock.now(),
        policy=policy)


def _round_payloads(env):
    return [json.loads(r["payload"]) for r in env.conn.execute(
        "SELECT payload FROM events WHERE kind='dispatch.round'"
        " ORDER BY event_id")]


def _authorized_events(env):
    """(attempt_id, payload) pairs of the durable per-reservation
    'dispatch.authorized' audit record (M5M/F15)."""
    return [(r["attempt_id"], json.loads(r["payload"]))
            for r in env.conn.execute(
                "SELECT attempt_id, payload FROM events"
                " WHERE kind='dispatch.authorized' ORDER BY event_id")]


def _set_limit(env, project_id, usd):
    """Set the owner-facing projects.spend_limit_usd (M6 AC-1) via the
    real `project set-spend-limit` CLI path."""
    assert cli.main(["--data-dir", env.data_dir, "project",
                     "set-spend-limit", "--project", project_id,
                     "--usd", str(usd)]) == 0


def test_paid_model_without_est_fails_closed(env):
    """F1: a resolved PAID model with no positive est_usd may not
    launch without a USD reservation — SpendRefused inside the
    reservation transaction even under a positive spend limit: the
    task stays eligible, no attempt exists, no slot is consumed and no
    USD is authorized."""
    policy = _load(env.tmp_path, BASE + """
[projects.p1]
spend_limit_usd = 10
""")
    make_account(env, "a1", pools=("workers",), grants=WGRANT("p1"),
                 capacity=2)
    make_task(env, "t-paid",
              selector={**pool("workers"), "model": "paid-1"},
              project_id="p1")

    res = _dispatch(env, policy)
    assert res["p1"]["launched"] == []
    assert res["p1"]["waiting"] == [("t-paid", "spend-refused")]
    assert task_row(env, "t-paid")["status"] == "eligible"
    assert env.conn.execute(
        "SELECT COUNT(*) FROM attempts WHERE task_id='t-paid'"
    ).fetchone()[0] == 0
    assert env.conn.execute(
        "SELECT COUNT(*) FROM account_slots"
        " WHERE attempt_id IS NOT NULL").fetchone()[0] == 0
    assert env.conn.execute(
        "SELECT COUNT(*) FROM worker_slots"
        " WHERE attempt_id IS NOT NULL").fetchone()[0] == 0
    assert env.conn.execute(
        "SELECT COUNT(*) FROM usage_records WHERE kind='usd'"
    ).fetchone()[0] == 0
    # a later pass refuses the same task again — it never slips through
    res2 = _dispatch(env, policy)
    assert res2["p1"]["launched"] == []
    assert res2["p1"]["waiting"] == [("t-paid", "spend-refused")]


def test_backend_default_declared_paid_fails_closed(env):
    """F7: a task whose selector and role route resolve no model is
    authorized under the reserved 'backend-default' classification —
    an operator that declares it paid fails model-less dispatches
    closed."""
    policy = _load(env.tmp_path, BASE.replace(
        '"backend-default" = { paid = false }',
        '"backend-default" = { paid = true }'))
    make_account(env, "a1", pools=("workers",), grants=WGRANT("p1"),
                 capacity=2)
    make_task(env, "t-default", selector=pool("workers"),
              project_id="p1")

    res = _dispatch(env, policy)
    assert res["p1"]["launched"] == []
    assert res["p1"]["waiting"] == [("t-default", "spend-refused")]
    assert task_row(env, "t-default")["status"] == "eligible"
    assert env.conn.execute(
        "SELECT COUNT(*) FROM attempts").fetchone()[0] == 0


def test_backend_default_undeclared_fails_closed(env):
    """F7/A4: the gate never classifies an undeclared backend default
    as free on its own — a model-less dispatch under a policy whose
    [models] omits 'backend-default' fails closed before reserve. Only
    an explicit operator declaration admits it, which is what binds
    the dispatched backend default to a billing classification."""
    policy = _load(env.tmp_path, BASE.replace(
        '"backend-default" = { paid = false }\n', ''))
    make_account(env, "a1", pools=("workers",), grants=WGRANT("p1"),
                 capacity=2)
    make_task(env, "t-undeclared", selector=pool("workers"),
              project_id="p1")

    res = _dispatch(env, policy)
    assert res["p1"]["launched"] == []
    assert res["p1"]["waiting"] == [("t-undeclared", "spend-refused")]
    assert task_row(env, "t-undeclared")["status"] == "eligible"
    # refused before reserve: no attempt, no slot, no USD charge, no
    # authorization record
    assert env.conn.execute(
        "SELECT COUNT(*) FROM attempts").fetchone()[0] == 0
    assert env.conn.execute(
        "SELECT COUNT(*) FROM account_slots"
        " WHERE attempt_id IS NOT NULL").fetchone()[0] == 0
    assert _authorized_events(env) == []


def test_modelless_default_policy_launches_and_gate_ran(env):
    """F7/F1 hard constraint: model-less tasks still dispatch under
    the DEFAULT policy — the reserved classification is declared free
    in the shipped [models] — but the gate demonstrably ran: the
    authorized 'backend-default' classification is recorded per launch
    and recorded USD spend over the zero limit refuses even a
    model-less task."""

    class SpyRunner:
        name = "fake"

        def __init__(self, inner):
            self.inner = inner
            self.packets = []

        def __getattr__(self, n):
            return getattr(self.inner, n)

        def start(self, packet):
            self.packets.append(packet)
            return self.inner.start(packet)

    spy = SpyRunner(env.runner)
    make_account(env, "a1", pools=("workers",), grants=WGRANT("p1"),
                 capacity=3)
    scheduler.ensure_worker_slots(env.conn, 3)
    make_task(env, "t-free", selector=pool("workers"), project_id="p1")

    res = scheduler.dispatch_pass_all(
        env.conn, {"fake": spy}, now=env.clock.now(),
        policy=load_policy())
    (att,) = res["p1"]["launched"]
    assert attempt_row(env, att)["task_id"] == "t-free"
    # durable audit: the authorized classification is recorded per
    # launch — authorized == dispatched
    payloads = _round_payloads(env)
    assert payloads[-1]["authorized_models"] == {
        att: scheduler.DEFAULT_DISPATCH_MODEL}
    # F7/A4 equality, bound by durable evidence: the F15 record that
    # committed with the reservation names the 'backend-default'
    # classification while the runner packet omits "model" BY DESIGN —
    # the dispatched model IS the account's backend default, which is
    # exactly what the authorized classification names
    auth = _authorized_events(env)
    assert [a for a, _ in auth] == [att]
    assert auth[0][1]["model"] == scheduler.DEFAULT_DISPATCH_MODEL
    assert auth[0][1]["projected_usd"] == 0.0
    # nothing invented reaches the durable selector or the packet the
    # runner receives — the backend default stays the backend default
    stored = json.loads(task_row(env, "t-free")["account_selector"])
    assert stored.get("model") is None
    (packet,) = spy.packets
    assert "model" not in packet

    # recorded USD spend over the project's limit refuses even a
    # model-less dispatch — proof the gate ran rather than skipping
    env.conn.execute(
        "INSERT INTO usage_records (record_id, account_id, attempt_id,"
        " project_id, kind, units, recorded_at) VALUES"
        " ('u1','a1',NULL,'p1','usd',5,0)")
    make_task(env, "t-blocked", selector=pool("workers"),
              project_id="p1")
    res2 = _dispatch(env, load_policy())
    assert res2["p1"]["launched"] == []
    assert ("t-blocked", "spend-refused") in res2["p1"]["waiting"]
    assert task_row(env, "t-blocked")["status"] == "eligible"
    assert env.conn.execute(
        "SELECT COUNT(*) FROM attempts WHERE task_id='t-blocked'"
    ).fetchone()[0] == 0


def test_routed_model_usd_accounting(env):
    """F1/F7: a role-routed model with est_usd is authorized once,
    pinned into the durable selector (the packet binds it), charged
    its projected USD at reservation and recorded per launch — the
    next serialized dispatch sees the accumulated spend."""
    policy = _load(env.tmp_path, BASE.replace(
        'worker = { mode = "pool", name = "workers" }',
        'worker = { mode = "pool", name = "workers",'
        ' model = "paid-1", est_usd = 6 }') + """
[projects.p1]
spend_limit_usd = 10
""")
    make_account(env, "a1", pools=("workers",), grants=WGRANT("p1"),
                 capacity=3)
    scheduler.ensure_worker_slots(env.conn, 3)
    make_task(env, "t-a", selector=pool("workers"), project_id="p1")
    make_task(env, "t-b", selector=pool("workers"), project_id="p1")
    # M6 AC-1: the owner-facing DB limit defaults to 0 and would refuse
    # all paid spend — raise it above the scenario's peak
    # recorded+projected total (6+6=12) so the M5 policy cap (10) stays
    # the only binding gate and t-b's refusal raises no owner question.
    _set_limit(env, "p1", 20)

    res = _dispatch(env, policy)
    (att,) = res["p1"]["launched"]
    assert attempt_row(env, att)["task_id"] == "t-a"
    # t-a authorized $6 at spent=0; t-b then sees spent=6 and 6+6>10
    # is refused inside the same pass
    assert res["p1"]["waiting"] == [("t-b", "spend-refused")]
    assert task_row(env, "t-b")["status"] == "eligible"
    # the routed model is pinned into the durable selector the packet
    # digest binds — authorized == dispatched
    stored = json.loads(task_row(env, "t-a")["account_selector"])
    assert stored["model"] == "paid-1"
    payloads = _round_payloads(env)
    assert payloads[-1]["authorized_models"] == {att: "paid-1"}
    # the durable per-reservation audit names the same model the
    # packet binds — authorized == dispatched
    auth = _authorized_events(env)
    assert [a for a, _ in auth] == [att]
    assert auth[0][1]["model"] == "paid-1"
    assert auth[0][1]["projected_usd"] == 6
    # the reservation wrote the projected USD charge...
    charge = env.conn.execute(
        "SELECT units FROM usage_records WHERE record_id=?",
        (f"usd-{att}",)).fetchone()
    assert charge is not None and charge["units"] == 6
    # ...which the next serialized dispatch sees accumulated
    res2 = _dispatch(env, policy)
    assert res2["p1"]["launched"] == []
    assert res2["p1"]["waiting"] == [("t-b", "spend-refused")]


def test_explicit_backend_default_refused_reserved_name(env):
    """F13/F7: an explicit selector model literally named
    'backend-default' is NOT the unresolved-default classification —
    the name is reserved for the dispatch mode, so even though the
    [models] entry exists (it declares the classification free), an
    explicit or routed use is refused outright: pinning the audit
    label into the selector would smuggle it into the real runner
    packet."""
    policy = _load(env.tmp_path, BASE)
    make_account(env, "a1", pools=("workers",), grants=WGRANT("p1"),
                 capacity=2)
    make_task(env, "t-exp",
              selector={**pool("workers"), "model": "backend-default"},
              project_id="p1")

    res = _dispatch(env, policy)
    assert res["p1"]["launched"] == []
    assert res["p1"]["waiting"] == [("t-exp", "spend-refused")]
    assert task_row(env, "t-exp")["status"] == "eligible"
    # refused before reserve: no attempt, no slot, no USD charge, no
    # authorization record — and no packet ever carried the name
    assert env.conn.execute(
        "SELECT COUNT(*) FROM attempts").fetchone()[0] == 0
    assert env.conn.execute(
        "SELECT COUNT(*) FROM account_slots"
        " WHERE attempt_id IS NOT NULL").fetchone()[0] == 0
    assert env.conn.execute(
        "SELECT COUNT(*) FROM usage_records WHERE kind='usd'"
    ).fetchone()[0] == 0
    assert _authorized_events(env) == []


def test_routed_backend_default_refused_reserved_name(env):
    """F17/F13: a ROLE ROUTE to 'backend-default' hits the same
    reserved-name guard as an explicit selector — the audit label can
    never reach a selector or packet through routing either."""
    policy = _load(env.tmp_path, BASE.replace(
        'worker = { mode = "pool", name = "workers" }',
        'worker = { mode = "pool", name = "workers",'
        ' model = "backend-default" }'))
    make_account(env, "a1", pools=("workers",), grants=WGRANT("p1"),
                 capacity=2)
    make_task(env, "t-routed", selector=pool("workers"),
              project_id="p1")

    res = _dispatch(env, policy)
    assert res["p1"]["launched"] == []
    assert res["p1"]["waiting"] == [("t-routed", "spend-refused")]
    assert task_row(env, "t-routed")["status"] == "eligible"
    assert env.conn.execute(
        "SELECT COUNT(*) FROM attempts").fetchone()[0] == 0
    assert _authorized_events(env) == []


def test_paid_default_classification_refused_despite_est(env):
    """F14: models."backend-default".paid = true fails model-less
    dispatches closed UNCONDITIONALLY — a paid classification for an
    unknown concrete model can never be bounded, so even a routed
    positive est_usd under a positive project limit is refused."""
    policy = _load(env.tmp_path, BASE.replace(
        '"backend-default" = { paid = false }',
        '"backend-default" = { paid = true }').replace(
        'worker = { mode = "pool", name = "workers" }',
        'worker = { mode = "pool", name = "workers", est_usd = 5 }')
        + """
[projects.p1]
spend_limit_usd = 10
""")
    make_account(env, "a1", pools=("workers",), grants=WGRANT("p1"),
                 capacity=2)
    make_task(env, "t-def", selector=pool("workers"), project_id="p1")

    res = _dispatch(env, policy)
    assert res["p1"]["launched"] == []
    assert res["p1"]["waiting"] == [("t-def", "spend-refused")]
    assert task_row(env, "t-def")["status"] == "eligible"
    assert env.conn.execute(
        "SELECT COUNT(*) FROM attempts").fetchone()[0] == 0
    assert _authorized_events(env) == []


def test_authorized_event_survives_launch_failure(env):
    """F15: 'dispatch.authorized' commits inside the reservation
    transaction — a launch that later fails cannot lose the
    authorized-model audit the way a post-loop dispatch.round write
    could."""

    class FailingRunner:
        name = "fake"

        def __init__(self, inner):
            self.inner = inner

        def __getattr__(self, n):
            return getattr(self.inner, n)

        def start(self, packet):
            raise RuntimeError("start refused")

    make_account(env, "a1", pools=("workers",), grants=WGRANT("p1"),
                 capacity=2)
    make_task(env, "t-fragile", selector=pool("workers"),
              project_id="p1")
    env.runner._save({"handles": {}})      # probe -> 'never': clean fail
    runner = FailingRunner(env.runner)

    res = scheduler.dispatch_pass_all(
        env.conn, {"fake": runner}, now=env.clock.now(),
        policy=load_policy())
    assert res["p1"]["launched"] == []
    assert res["p1"]["waiting"] == [("t-fragile", "launch-failed")]
    # the reservation committed its authorization record before the
    # launch failed — the audit survives
    auth = _authorized_events(env)
    (failed_att,) = env.conn.execute(
        "SELECT attempt_id FROM attempts").fetchall()
    assert [a for a, _ in auth] == [failed_att[0]]
    assert auth[0][1]["model"] == scheduler.DEFAULT_DISPATCH_MODEL
    assert auth[0][1]["task_id"] == "t-fragile"


# ---------------------------------------------------------------- F16
# Pure-unit coverage of the new check_spend semantics: direct calls and
# policy loads only — no database. Marked unit (this module's default
# mark is integration, as in test_m3_tick.py).


@pytest.mark.unit
def test_unit_check_spend_unknown_model_refused(tmp_path):
    """F16/F13: any unlisted model fails closed; the reserved name as
    an ordinary lookup (default_model=None — explicit/routed values
    are refused upstream in _dispatch_cost before this lookup) is an
    ordinary declared model."""
    p = _load(tmp_path, BASE)
    with pytest.raises(SpendRefused):
        check_spend(p, "never-listed")
    # declared in BASE: an ordinary lookup of the name is admissible —
    # the reserved-name guard lives in scheduler._dispatch_cost, not here
    assert check_spend(p, "backend-default") is None


@pytest.mark.unit
def test_unit_default_classification_declared_or_refused(tmp_path):
    """F16/F7+A4+F14: the reserved default classification requires an
    explicit [models] declaration — undeclared it fails closed rather
    than classifying free on its own; declared free it authorizes;
    declared paid it is refused UNCONDITIONALLY, even with a positive
    estimate under a positive limit, because a paid classification for
    an unknown concrete model can never be bounded."""
    free = _load(tmp_path, BASE)
    assert check_spend(free, "backend-default",
                       default_model="backend-default") is None
    undeclared = _load(tmp_path, BASE.replace(
        '"backend-default" = { paid = false }\n', ''))
    with pytest.raises(SpendRefused, match="undeclared"):
        check_spend(undeclared, "backend-default",
                    default_model="backend-default")
    paid = _load(tmp_path, BASE.replace(
        '"backend-default" = { paid = false }',
        '"backend-default" = { paid = true }') + """
[projects.p1]
spend_limit_usd = 10
""")
    with pytest.raises(SpendRefused):
        check_spend(paid, "backend-default", projected_usd=5,
                    spent_usd=0, project_id="p1",
                    default_model="backend-default")
    with pytest.raises(SpendRefused):
        check_spend(paid, "backend-default", project_id="p1",
                    default_model="backend-default")


@pytest.mark.unit
def test_unit_paid_model_requires_positive_est(tmp_path):
    """F16/F1: a listed paid model without a positive projected_usd
    fails closed even under a positive spend limit — a launch with no
    USD reservation cannot be bounded."""
    p = _load(tmp_path, BASE + """
[projects.p1]
spend_limit_usd = 10
""")
    with pytest.raises(SpendRefused):
        check_spend(p, "paid-1", project_id="p1")
    with pytest.raises(SpendRefused):
        check_spend(p, "paid-1", projected_usd=0, project_id="p1")
    assert check_spend(p, "paid-1", projected_usd=1,
                       project_id="p1") is None
