"""M4 policy tests: AC-1 (strict TOML loading), AC-2 (routing helpers),
AC-3 (spend gating, fail closed)."""

import pytest

from scopepilot import accounts
from scopepilot.errors import ScopePilotError
from scopepilot.policy import (DEFAULT_POLICY_PATH, ModelPolicy, Policy,
                               PolicyError, SpendRefused, check_spend,
                               critic_pool, deadline_hours, load_policy,
                               route)

from helpers import make_account, make_project

pytestmark = pytest.mark.unit

BASE = """
spend_limit_usd = 0

[roles]
worker = { mode = "pool", name = "workers" }
critic = { mode = "pool", name = "critics" }
solo = { mode = "exact", account = "w1" }
byid = { mode = "exact", id = "w2" }

[tiers]
A = "critics-a"
B = "critics"
C = "none"

[caps.agents]
devin = 2

[caps.pools]
workers = 4

[deadlines]
milestone = 8
task = 3
critic = 2

[models]
free-1 = { paid = false }
paid-1 = { paid = true }
"""


def _write(tmp_path, text=BASE):
    p = tmp_path / "policy.toml"
    p.write_text(text)
    return p


def _load(tmp_path, text=BASE):
    return load_policy(_write(tmp_path, text))


# --- AC-1: load_policy ------------------------------------------------


def test_ac1_loads_packaged_default():
    """AC-1: path=None loads scopepilot/templates/policy.toml with AC-C5 catalog pools."""
    assert DEFAULT_POLICY_PATH.name == "policy.toml"
    assert DEFAULT_POLICY_PATH.parent.name == "templates"
    p = load_policy()
    assert isinstance(p, Policy)
    assert p.spend_limit_usd == 0
    assert set(p.roles) >= {"pm", "architect", "worker", "critic", "lead"}
    assert p.roles["worker"] == {"mode": "pool", "name": "pool:worker"}
    assert p.roles["critic"] == {"mode": "pool", "name": "pool:critic"}
    assert p.roles["lead"] == {
        "mode": "pool",
        "name": "pool:lead",
        "fallback": [
            {"mode": "pool", "name": "pool:go"},
            {"mode": "pool", "name": "pool:devin"},
        ],
    }
    assert p.roles["pm"] == p.roles["lead"]
    assert p.tiers == {"A": "pool:critic", "B": "pool:critic", "C": None}
    assert p.caps["agents"]["devin"] == 2
    assert p.caps["pools"]["workers"] == 4
    assert p.caps["pools"]["pool:worker"] == 4
    assert p.caps["pools"]["pool:critic"] == 2
    assert p.deadlines == {"milestone": 8, "task": 3, "critic": 2}
    assert p.models["swe-2-high"]["paid"] is False
    assert p.models["swe-2-high"].paid is False
    assert p.models["claude-opus-5-5-api"]["paid"] is True


def test_ac1_loads_default_by_explicit_path():
    """AC-1: the packaged default also loads when its path is passed."""
    p = load_policy(DEFAULT_POLICY_PATH)
    assert p.roles["critic"]["name"] == "critics"


def test_ac1_loads_custom_file_str_and_path(tmp_path):
    """AC-1: a caller-supplied TOML file loads via str and Path."""
    path = _write(tmp_path)
    a, b = load_policy(str(path)), load_policy(path)
    assert a.roles == b.roles
    assert a.roles["byid"] == {"mode": "exact", "id": "w2", "account": "w2"}


def test_ac1_optional_sections_default(tmp_path):
    """AC-1: omitted spend_limit_usd, deadlines and caps get defaults."""
    text = """
[roles]
worker = { mode = "pool", name = "workers" }
[tiers]
A = "critics"
[models]
free-1 = { paid = false }
"""
    p = _load(tmp_path, text)
    assert p.spend_limit_usd == 0
    assert p.deadlines == {"milestone": 8, "task": 3, "critic": 2}
    assert p.caps == {}


def test_ac1_partial_deadlines_merge_with_defaults(tmp_path):
    """AC-1: a [deadlines] table overrides only the kinds it sets."""
    text = BASE.replace("task = 3", "task = 5.5")
    p = _load(tmp_path, text)
    assert p.deadlines == {"milestone": 8, "task": 5.5, "critic": 2}


def test_ac1_caps_flat_keys(tmp_path):
    """AC-1: flat positive-int keys under [caps] are accepted."""
    text = BASE.replace(
        "[caps.agents]",
        "[caps]\nper_agent = 4\nper_pool = 2\n\n[caps.agents]")
    p = _load(tmp_path, text)
    assert p.caps["per_agent"] == 4
    assert p.caps["per_pool"] == 2
    assert p.caps["agents"]["devin"] == 2


def test_ac1_invalid_toml_raises(tmp_path):
    """AC-1: TOML syntax errors raise PolicyError."""
    bad = _write(tmp_path, "roles = = =")
    with pytest.raises(PolicyError):
        load_policy(bad)


def test_ac1_unreadable_file_raises(tmp_path):
    """AC-1: a missing/unreadable file raises PolicyError."""
    with pytest.raises(PolicyError):
        load_policy(tmp_path / "nope.toml")


def test_ac1_unknown_top_level_key(tmp_path):
    """AC-1: unknown top-level keys raise PolicyError naming the key."""
    with pytest.raises(PolicyError, match="unknown key: bogus"):
        _load(tmp_path, "bogus = 1\n" + BASE)


def test_ac1_required_sections(tmp_path):
    """AC-1: [roles], [tiers] and [models] are required."""
    for section in ("roles", "tiers", "models"):
        # drop the section header and its entries
        text, skip = "", False
        for line in BASE.splitlines():
            s = line.strip()
            if s.startswith("["):
                skip = s == f"[{section}]"
            if not skip:
                text += line + "\n"
        with pytest.raises(PolicyError, match=section):
            _load(tmp_path, text)


MINIMAL = """
spend_limit_usd = 0
{roles}
[tiers]
A = "critics"
[models]
m = {{ paid = false }}
"""


def test_ac1_roles_must_be_nonempty_table(tmp_path):
    """AC-1: [roles] must be a non-empty table."""
    with pytest.raises(PolicyError, match="roles"):
        _load(tmp_path, MINIMAL.format(roles="[roles]"))


def test_ac1_roles_scalar_rejected(tmp_path):
    """AC-1: roles given as a non-table raises PolicyError."""
    with pytest.raises(PolicyError, match="roles"):
        _load(tmp_path, MINIMAL.format(roles="roles = 5"))


def test_ac1_role_entry_must_be_table(tmp_path):
    """AC-1: a role selector that is not a table raises PolicyError."""
    with pytest.raises(PolicyError, match="roles.worker"):
        _load(tmp_path, BASE.replace(
            'worker = { mode = "pool", name = "workers" }',
            'worker = "workers"'))


def test_ac1_role_bad_or_missing_mode(tmp_path):
    """AC-1: roles.<role>.mode must be 'pool' or 'exact'."""
    for mode in ('mode = "bogus"', "name = \"workers\""):
        with pytest.raises(PolicyError, match=r"roles\.worker\.mode"):
            _load(tmp_path, BASE.replace(
                'worker = { mode = "pool", name = "workers" }',
                "worker = { " + mode + " }"))


def test_ac1_pool_role_validation(tmp_path):
    """AC-1: pool selectors need a non-empty name and no extra keys."""
    with pytest.raises(PolicyError, match=r"roles\.worker\.name"):
        _load(tmp_path, BASE.replace('name = "workers"', "name = 5"))
    with pytest.raises(PolicyError, match=r"roles\.worker\.name"):
        _load(tmp_path, BASE.replace(', name = "workers"', ""))
    with pytest.raises(PolicyError, match=r"roles\.worker\.account"):
        _load(tmp_path, BASE.replace(
            'worker = { mode = "pool", name = "workers" }',
            'worker = { mode = "pool", name = "workers",'
            ' account = "w1" }'))


def test_ac1_exact_role_validation(tmp_path):
    """AC-1: exact selectors need exactly one of account/id."""
    # neither account nor id
    with pytest.raises(PolicyError, match=r"roles\.solo\.account"):
        _load(tmp_path, BASE.replace(
            'solo = { mode = "exact", account = "w1" }',
            'solo = { mode = "exact" }'))
    # both account and id
    with pytest.raises(PolicyError, match=r"roles\.solo"):
        _load(tmp_path, BASE.replace(
            'solo = { mode = "exact", account = "w1" }',
            'solo = { mode = "exact", account = "w1", id = "w2" }'))
    # non-string account
    with pytest.raises(PolicyError, match=r"roles\.solo\.account"):
        _load(tmp_path, BASE.replace('account = "w1"', "account = 5"))
    # empty-string id
    with pytest.raises(PolicyError, match=r"roles\.byid\.account"):
        _load(tmp_path, BASE.replace('id = "w2"', 'id = ""'))
    # unknown extra key in exact selector
    with pytest.raises(PolicyError, match=r"roles\.solo\.foo"):
        _load(tmp_path, BASE.replace(
            'solo = { mode = "exact", account = "w1" }',
            'solo = { mode = "exact", account = "w1", foo = 1 }'))


def test_ac1_tiers_validation(tmp_path):
    """AC-1: tiers allow only A/B/C; 'none' only for C."""
    with pytest.raises(PolicyError, match=r"tiers\.D"):
        _load(tmp_path, BASE.replace('C = "none"', 'C = "none"\nD = "x"'))
    with pytest.raises(PolicyError, match=r"tiers\.A"):
        _load(tmp_path, BASE.replace('A = "critics-a"', 'A = "none"'))
    with pytest.raises(PolicyError, match=r"tiers\.B"):
        _load(tmp_path, BASE.replace('B = "critics"', 'B = ""'))
    with pytest.raises(PolicyError, match=r"tiers\.B"):
        _load(tmp_path, BASE.replace('B = "critics"', "B = 3"))


def test_ac1_caps_validation(tmp_path):
    """AC-1: caps values must be positive ints in agents/pools or flat."""
    cases = [
        ("devin = 2", "devin = 0", r"caps\.agents\.devin"),
        ("devin = 2", "devin = true", r"caps\.agents\.devin"),
        ("devin = 2", 'devin = "two"', r"caps\.agents\.devin"),
        ("devin = 2", "devin = { x = 1 }", r"caps\.agents\.devin"),
        ("[caps.agents]", "[caps.limits]", r"caps\.limits"),
        ("workers = 4", "workers = -1", r"caps\.pools\.workers"),
    ]
    for old, new, pat in cases:
        with pytest.raises(PolicyError, match=pat):
            _load(tmp_path, BASE.replace(old, new))


def test_ac1_deadlines_validation(tmp_path):
    """AC-1: deadlines allow only milestone/task/critic, positive numbers."""
    cases = [
        ("milestone = 8", "bogus = 1", r"deadlines\.bogus"),
        ("task = 3", "task = 0", r"deadlines\.task"),
        ("task = 3", "task = -2", r"deadlines\.task"),
        ("task = 3", "task = true", r"deadlines\.task"),
        ("task = 3", 'task = "3"', r"deadlines\.task"),
    ]
    for old, new, pat in cases:
        with pytest.raises(PolicyError, match=pat):
            _load(tmp_path, BASE.replace(old, new))


def test_ac1_models_validation(tmp_path):
    """AC-1: each model table needs a boolean paid key, nothing else."""
    cases = [
        ("free-1 = { paid = false }", "free-1 = 5", r"models\.free-1"),
        ("free-1 = { paid = false }",
         "free-1 = { paid = false, x = 1 }", r"models\.free-1\.x"),
        ("free-1 = { paid = false }", "free-1 = {}", r"models\.free-1\.paid"),
        ("free-1 = { paid = false }",
         'free-1 = { paid = "yes" }', r"models\.free-1\.paid"),
        # int 1 is not a bool even though it is truthy
        ("free-1 = { paid = false }",
         "free-1 = { paid = 1 }", r"models\.free-1\.paid"),
    ]
    for old, new, pat in cases:
        with pytest.raises(PolicyError, match=pat):
            _load(tmp_path, BASE.replace(old, new))


def test_ac1_spend_limit_validation(tmp_path):
    """AC-1: spend_limit_usd must be a non-negative number, not bool."""
    for bad in ("true", "-1", '"10"'):
        with pytest.raises(PolicyError, match="spend_limit_usd"):
            _load(tmp_path, BASE.replace(
                "spend_limit_usd = 0", f"spend_limit_usd = {bad}"))


def test_ac1_model_policy_entry_access(tmp_path):
    """AC-1: model entries support dict and attribute access."""
    p = _load(tmp_path)
    entry = p.models["paid-1"]
    assert isinstance(entry, ModelPolicy)
    assert entry["paid"] is True
    assert entry.paid is True
    assert entry.get("paid") is True


# --- AC-2: routing helpers --------------------------------------------


def test_ac2_route_pool_selector(tmp_path):
    """AC-2: route returns a pool selector copy; mutation stays local."""
    p = _load(tmp_path)
    sel = route(p, "worker")
    assert sel == {"mode": "pool", "name": "workers"}
    sel["name"] = "mutated"
    assert p.roles["worker"]["name"] == "workers"


def test_ac2_route_exact_selector_has_id_and_account(tmp_path):
    """AC-2: exact selectors carry both 'id' and 'account'."""
    p = _load(tmp_path)
    assert route(p, "solo") == {"mode": "exact", "id": "w1",
                                "account": "w1"}
    assert route(p, "byid") == {"mode": "exact", "id": "w2",
                                "account": "w2"}


def test_ac2_route_unknown_role(tmp_path):
    """AC-2: unknown roles raise PolicyError naming the role."""
    p = _load(tmp_path)
    with pytest.raises(PolicyError, match=r"roles\.nobody"):
        route(p, "nobody")


def test_ac2_route_feeds_accounts_selection(tmp_path, env):
    """AC-2: route() selectors drive select_account/next_pool_member
    for pool and exact modes."""
    p = _load(tmp_path)
    make_project(env, "p1")
    make_account(env, "w1", pools=("workers",),
                 grants=(("p1", "worker", "fake"),))
    make_account(env, "w2", pools=("workers",),
                 grants=(("p1", "worker", "fake"),))
    make_account(env, "w3", pools=("critics",),
                 grants=(("p1", "critic", "fake"),))

    sel = route(p, "worker")
    aid, reason = accounts.select_account(
        env.conn, sel, project_id="p1", role="worker", backend="fake",
        now=env.clock.now())
    assert reason is None
    assert aid in {"w1", "w2"}

    nxt = accounts.next_pool_member(
        env.conn, sel, aid, project_id="p1", role="worker",
        backend="fake", tried_accounts={aid}, now=env.clock.now())
    assert nxt in {"w1", "w2"} - {aid}

    other = route(p, "critic")
    aid2, reason2 = accounts.select_account(
        env.conn, other, project_id="p1", role="critic", backend="fake",
        now=env.clock.now())
    assert (aid2, reason2) == ("w3", None)


def test_ac2_route_exact_feeds_select_account(tmp_path, env):
    """AC-2: an exact selector resolves via selector['id']."""
    p = _load(tmp_path)
    make_project(env, "p1")
    make_account(env, "w1", grants=(("p1", "worker", "fake"),))
    sel = route(p, "solo")
    aid, reason = accounts.select_account(
        env.conn, sel, project_id="p1", role="worker", backend="fake",
        now=env.clock.now())
    assert (aid, reason) == ("w1", None)
    # exact selectors never fail over
    assert accounts.next_pool_member(
        env.conn, sel, "w1", project_id="p1", role="worker",
        backend="fake", tried_accounts={"w1"},
        now=env.clock.now()) is None


def test_ac2_critic_pool(tmp_path):
    """AC-2: critic_pool returns pool names; 'none' maps to None."""
    p = _load(tmp_path)
    assert critic_pool(p, "A") == "critics-a"
    assert critic_pool(p, "B") == "critics"
    assert critic_pool(p, "C") is None
    with pytest.raises(PolicyError, match=r"tiers\.D"):
        critic_pool(p, "D")


def test_ac2_deadline_hours(tmp_path):
    """AC-2: deadline_hours returns configured/default hours."""
    p = _load(tmp_path)
    assert deadline_hours(p, "milestone") == 8
    assert deadline_hours(p, "task") == 3
    assert deadline_hours(p, "critic") == 2
    with pytest.raises(PolicyError, match=r"deadlines\.review"):
        deadline_hours(p, "review")


def test_ac2_deadline_hours_custom(tmp_path):
    """AC-2: custom deadline values are honored."""
    p = _load(tmp_path, BASE.replace("task = 3", "task = 1.5"))
    assert deadline_hours(p, "task") == 1.5


# --- AC-3: spend gating ------------------------------------------------


def test_ac3_free_model_passes_at_zero_limit(tmp_path):
    """AC-3: free models are allowed even at spend_limit_usd = 0."""
    p = _load(tmp_path)
    assert check_spend(p, "free-1") is None
    assert check_spend(p, "free-1", projected_usd=0.0,
                       spent_usd=0.0) is None


def test_ac3_paid_model_refused_at_zero_limit(tmp_path):
    """AC-3: a paid model at spend_limit_usd = 0 raises SpendRefused."""
    p = _load(tmp_path)
    with pytest.raises(SpendRefused, match="paid model 'paid-1'"):
        check_spend(p, "paid-1")
    with pytest.raises(SpendRefused):
        check_spend(p, "paid-1", projected_usd=0.5)


def test_ac3_paid_model_allowed_within_positive_limit(tmp_path):
    """AC-3: paid models pass when projected spend fits the limit."""
    p = _load(tmp_path, BASE.replace(
        "spend_limit_usd = 0", "spend_limit_usd = 10"))
    assert check_spend(p, "paid-1", projected_usd=4.0,
                       spent_usd=6.0) is None


def test_ac3_spend_crossing_limit_refused(tmp_path):
    """AC-3: spent + projected over the limit raises SpendRefused."""
    p = _load(tmp_path, BASE.replace(
        "spend_limit_usd = 0", "spend_limit_usd = 10"))
    with pytest.raises(SpendRefused, match="exceeds spend_limit_usd"):
        check_spend(p, "free-1", projected_usd=4.0, spent_usd=6.5)
    with pytest.raises(SpendRefused):
        check_spend(p, "paid-1", projected_usd=1.0, spent_usd=10.0)


def test_ac3_paid_model_at_exhausted_limit_refused(tmp_path):
    """AC-3: a paid model already at the limit is refused even with
    zero new spend."""
    p = _load(tmp_path, BASE.replace(
        "spend_limit_usd = 0", "spend_limit_usd = 10"))
    with pytest.raises(SpendRefused):
        check_spend(p, "paid-1", projected_usd=0.0, spent_usd=10.0)


def test_ac3_unknown_model_fails_closed(tmp_path):
    """AC-3: a model missing from [models] raises SpendRefused."""
    p = _load(tmp_path, BASE.replace(
        "spend_limit_usd = 0", "spend_limit_usd = 100"))
    with pytest.raises(SpendRefused, match=r"models\.mystery"):
        check_spend(p, "mystery")


def test_ac3_invalid_amounts_refused(tmp_path):
    """AC-3: negative, non-numeric or boolean amounts raise SpendRefused."""
    p = _load(tmp_path, BASE.replace(
        "spend_limit_usd = 0", "spend_limit_usd = 10"))
    for kwargs in ({"projected_usd": -1}, {"spent_usd": -0.5},
                   {"projected_usd": True}, {"spent_usd": False},
                   {"projected_usd": "1"}, {"spent_usd": float("nan")},
                   {"projected_usd": float("inf")}):
        with pytest.raises(SpendRefused):
            check_spend(p, "free-1", **kwargs)


def test_ac3_spend_refused_is_policy_error(tmp_path):
    """AC-3: SpendRefused subclasses PolicyError and ScopePilotError."""
    p = _load(tmp_path)
    assert issubclass(SpendRefused, PolicyError)
    assert issubclass(SpendRefused, ScopePilotError)
    with pytest.raises(PolicyError):
        check_spend(p, "paid-1")
    with pytest.raises(ScopePilotError):
        check_spend(p, "paid-1")
