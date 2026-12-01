"""Policy loading, routing selectors and spend gating (M4).

The policy is a strictly validated TOML document mapping roles to account
selectors (consumed by accounts.select_account / next_pool_member), tiers
to critic pools, deadline defaults, caps and a USD spend limit. Unknown
keys or bad values raise PolicyError naming the dotted key path. Spend
checks fail closed: an unlisted model or a paid model with no positive
spend limit is refused.

M5: an optional [projects.<id>] table per project carries the fair-share
priority weight, per-project concurrency caps for the leads/workers/
critics buckets and an optional per-project spend_limit_usd override.
"""

from __future__ import annotations

import json
import math
import tomllib
from dataclasses import dataclass, field, replace
from pathlib import Path

from . import agent_catalog
from .errors import ScopePilotError


class PolicyError(ScopePilotError):
    pass


class SpendRefused(PolicyError):
    pass


DEFAULT_POLICY_PATH = Path(__file__).parent / "templates" / "policy.toml"

DEFAULT_DEADLINES = {"milestone": 8, "task": 3, "critic": 2}

_TOP_KEYS = frozenset(
    {"roles", "tiers", "caps", "deadlines", "spend_limit_usd", "models",
     "projects"})
_DEADLINE_KINDS = frozenset(DEFAULT_DEADLINES)
_TIERS = frozenset({"A", "B", "C"})
_CAP_GROUPS = frozenset({"agents", "pools"})
_PROJECT_KEYS = frozenset({"priority", "caps", "spend_limit_usd"})
_PROJECT_CAP_BUCKETS = frozenset({"leads", "workers", "critics"})


@dataclass(frozen=True)
class ModelPolicy(dict):
    """Model entry; supports both entry["paid"] and entry.paid."""

    paid: bool

    def __post_init__(self):
        self["paid"] = self.paid


@dataclass(frozen=True)
class ProjectPolicy(dict):
    """[projects.<id>] entry; supports entry["priority"] and
    entry.priority. spend_limit_usd=None inherits the global limit."""

    priority: float = 1.0
    caps: dict = field(default_factory=dict)
    spend_limit_usd: float | None = None

    def __post_init__(self):
        self["priority"] = self.priority
        self["caps"] = self.caps
        self["spend_limit_usd"] = self.spend_limit_usd


@dataclass(frozen=True)
class Policy:
    roles: dict[str, dict]
    tiers: dict[str, str | None]
    caps: dict[str, dict[str, int] | int]
    deadlines: dict[str, int | float]
    spend_limit_usd: float
    models: dict[str, ModelPolicy]
    projects: dict[str, ProjectPolicy] = field(default_factory=dict)


def _pos_int(v):
    return isinstance(v, int) and not isinstance(v, bool) and v >= 1


def _num(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool) \
        and math.isfinite(v)


def _parse_fallback_entries(role, value):
    if value is None:
        return None
    if not isinstance(value, list):
        raise PolicyError(f"roles.{role}.fallback: must be a list")
    out = []
    for i, entry in enumerate(value):
        path = f"roles.{role}.fallback.{i}"
        if not isinstance(entry, dict):
            raise PolicyError(f"{path}: must be a table")
        model = entry.get("model")
        if model is not None and (not isinstance(model, str) or not model):
            raise PolicyError(f"{path}.model: must be a non-empty string")
        est = entry.get("est_usd")
        if est is not None and (not _num(est) or est < 0):
            raise PolicyError(f"{path}.est_usd: must be a non-negative number")
        extras = {}
        if model is not None:
            extras["model"] = model
        if est is not None:
            extras["est_usd"] = est
        mode = entry.get("mode")
        if mode == "pool":
            for k in entry:
                if k not in ("mode", "name", "model", "est_usd"):
                    raise PolicyError(f"{path}.{k}: unknown key")
            name = entry.get("name")
            if not isinstance(name, str) or not name:
                raise PolicyError(f"{path}.name: pool mode requires a non-empty pool name")
            out.append({"mode": "pool", "name": name, **extras})
        elif mode == "exact":
            for k in entry:
                if k not in ("mode", "account", "id", "model", "est_usd"):
                    raise PolicyError(f"{path}.{k}: unknown key")
            if ("account" in entry) == ("id" in entry):
                raise PolicyError(f"{path}.account: exact mode requires exactly one of 'account' or 'id'")
            val = entry.get("account", entry.get("id"))
            if not isinstance(val, str) or not val:
                raise PolicyError(f"{path}.account: exact mode requires a non-empty account id")
            out.append({"mode": "exact", "id": val, "account": val, **extras})
        else:
            raise PolicyError(f"{path}.mode: must be 'pool' or 'exact'")
    return out


def _parse_roles(table):
    if not isinstance(table, dict) or not table:
        raise PolicyError("roles: required non-empty table")
    roles = {}
    for role, entry in table.items():
        if not isinstance(entry, dict):
            raise PolicyError(f"roles.{role}: must be a table")
        mode = entry.get("mode")
        # optional dispatch-cost keys: the model a launch would run and
        # its projected USD cost — the scheduler's spend gate falls
        # back to these when a task selector does not declare its own
        model = entry.get("model")
        if model is not None and (not isinstance(model, str)
                                  or not model):
            raise PolicyError(
                f"roles.{role}.model: must be a non-empty string")
        est = entry.get("est_usd")
        if est is not None and (not _num(est) or est < 0):
            raise PolicyError(
                f"roles.{role}.est_usd: must be a non-negative number")
        extras = {}
        if model is not None:
            extras["model"] = model
        if est is not None:
            extras["est_usd"] = est
        if mode == "pool":
            for k in entry:
                if k not in ("mode", "name", "model", "est_usd", "fallback"):
                    raise PolicyError(f"roles.{role}.{k}: unknown key")
            name = entry.get("name")
            if not isinstance(name, str) or not name:
                raise PolicyError(
                    f"roles.{role}.name: pool mode requires a non-empty"
                    " pool name")
            roles[role] = {"mode": "pool", "name": name, **extras}
        elif mode == "exact":
            for k in entry:
                if k not in ("mode", "account", "id", "model",
                             "est_usd", "fallback"):
                    raise PolicyError(f"roles.{role}.{k}: unknown key")
            if ("account" in entry) == ("id" in entry):
                raise PolicyError(
                    f"roles.{role}.account: exact mode requires exactly"
                    " one of 'account' or 'id'")
            val = entry.get("account", entry.get("id"))
            if not isinstance(val, str) or not val:
                raise PolicyError(
                    f"roles.{role}.account: exact mode requires a"
                    " non-empty account id")
            roles[role] = {"mode": "exact", "id": val, "account": val,
                           **extras}
        else:
            raise PolicyError(
                f"roles.{role}.mode: must be 'pool' or 'exact'")
        fallback = _parse_fallback_entries(role, entry.get("fallback"))
        if fallback is not None:
            roles[role]["fallback"] = fallback
    return roles


def _parse_tiers(table):
    if not isinstance(table, dict):
        raise PolicyError("tiers: required table")
    tiers = {}
    for k, v in table.items():
        if k not in _TIERS:
            raise PolicyError(f"tiers.{k}: unknown tier")
        if not isinstance(v, str) or not v:
            raise PolicyError(
                f"tiers.{k}: must be a non-empty critic pool name or"
                " 'none'")
        if v == "none":
            if k != "C":
                raise PolicyError(
                    f"tiers.{k}: 'none' is only allowed for tier C")
            tiers[k] = None
        else:
            tiers[k] = v
    return tiers


def _parse_caps(table):
    if not isinstance(table, dict):
        raise PolicyError("caps: must be a table")
    caps = {}
    for k, v in table.items():
        if isinstance(v, dict):
            if k not in _CAP_GROUPS:
                raise PolicyError(f"caps.{k}: unknown cap group")
            group = {}
            for k2, v2 in v.items():
                if not _pos_int(v2):
                    raise PolicyError(
                        f"caps.{k}.{k2}: must be a positive integer")
                group[k2] = v2
            caps[k] = group
        else:
            if not _pos_int(v):
                raise PolicyError(f"caps.{k}: must be a positive integer")
            caps[k] = v
    return caps


def _parse_deadlines(table):
    if not isinstance(table, dict):
        raise PolicyError("deadlines: must be a table")
    deadlines = dict(DEFAULT_DEADLINES)
    for k, v in table.items():
        if k not in _DEADLINE_KINDS:
            raise PolicyError(f"deadlines.{k}: unknown deadline kind")
        if not _num(v) or v <= 0:
            raise PolicyError(f"deadlines.{k}: must be a positive number")
        deadlines[k] = v
    return deadlines


def _parse_models(table):
    if not isinstance(table, dict):
        raise PolicyError("models: required table")
    models = {}
    for name, entry in table.items():
        if not isinstance(entry, dict):
            raise PolicyError(f"models.{name}: must be a table")
        for k in entry:
            if k != "paid":
                raise PolicyError(f"models.{name}.{k}: unknown key")
        if not isinstance(entry.get("paid"), bool):
            raise PolicyError(f"models.{name}.paid: must be a boolean")
        models[name] = ModelPolicy(paid=entry["paid"])
    return models


def _parse_projects(table):
    if not isinstance(table, dict):
        raise PolicyError("projects: must be a table")
    projects = {}
    for pid, entry in table.items():
        if not isinstance(entry, dict):
            raise PolicyError(f"projects.{pid}: must be a table")
        for k in entry:
            if k not in _PROJECT_KEYS:
                raise PolicyError(f"projects.{pid}.{k}: unknown key")
        priority = entry.get("priority", 1)
        if not _num(priority) or priority <= 0:
            raise PolicyError(
                f"projects.{pid}.priority: must be a positive number")
        caps = entry.get("caps", {})
        if not isinstance(caps, dict):
            raise PolicyError(f"projects.{pid}.caps: must be a table")
        pcaps = {}
        for k, v in caps.items():
            if k not in _PROJECT_CAP_BUCKETS:
                raise PolicyError(
                    f"projects.{pid}.caps.{k}: unknown cap bucket")
            if not _pos_int(v):
                raise PolicyError(
                    f"projects.{pid}.caps.{k}: must be a positive"
                    " integer")
            pcaps[k] = v
        spend = entry.get("spend_limit_usd")
        if spend is not None and (not _num(spend) or spend < 0):
            raise PolicyError(
                f"projects.{pid}.spend_limit_usd: must be a"
                " non-negative number")
        projects[pid] = ProjectPolicy(
            priority=float(priority), caps=pcaps, spend_limit_usd=spend)
    return projects


_CATALOG_ROLE_ROUTES = {
    "worker": {"mode": "pool", "name": "pool:worker"},
    "critic": {"mode": "pool", "name": "pool:critic"},
    "lead": {
        "mode": "pool",
        "name": "pool:lead",
        "fallback": [
            {"mode": "pool", "name": "pool:go"},
            {"mode": "pool", "name": "pool:devin"},
        ],
    },
    "pm": {
        "mode": "pool",
        "name": "pool:lead",
        "fallback": [
            {"mode": "pool", "name": "pool:go"},
            {"mode": "pool", "name": "pool:devin"},
        ],
    },
}

_CATALOG_TIERS = {"A": "pool:critic", "B": "pool:critic", "C": None}


def _merge_catalog_models(models: dict[str, ModelPolicy],
                          catalog: agent_catalog.AgentCatalog
                          ) -> dict[str, ModelPolicy]:
    merged = dict(models)
    for mid, paid in catalog.model_policies().items():
        if mid not in merged or (paid and not merged[mid].paid):
            merged[mid] = ModelPolicy(paid=paid)
    return merged


def _apply_catalog_pools(pol: Policy,
                         catalog: agent_catalog.AgentCatalog) -> Policy:
    roles = {k: dict(v) for k, v in pol.roles.items()}
    for role, route_cfg in _CATALOG_ROLE_ROUTES.items():
        copied = dict(route_cfg)
        if "fallback" in copied:
            copied["fallback"] = [dict(x) for x in copied["fallback"]]
        roles[role] = copied
    tiers = dict(_CATALOG_TIERS)
    caps = {k: (dict(v) if isinstance(v, dict) else v)
            for k, v in pol.caps.items()}
    agent_caps = dict(caps.get("agents") or {})
    for agent_id, spec in catalog.agents.items():
        agent_caps.setdefault(agent_id, spec.capacity)
    caps["agents"] = agent_caps
    pool_caps = dict(caps.get("pools") or {})
    pool_caps.setdefault("pool:worker", 4)
    pool_caps.setdefault("pool:critic", 2)
    caps["pools"] = pool_caps
    models = _merge_catalog_models(pol.models, catalog)
    return replace(pol, roles=roles, tiers=tiers, caps=caps, models=models)


def load_policy(path=None, *, catalog_pools=None, data_dir=None):
    """Load and strictly validate a policy TOML file.

    path=None loads the packaged default scopepilot/templates/policy.toml,
    merges catalog model billing flags into ``models``, and enables the
    AC-C5 catalog role pools (``pool:worker``, ``pool:critic``,
    ``pool:lead`` with ``pool:go``/``pool:devin`` quota fallback) unless
    ``catalog_pools=False``. Passing an explicit ``path`` preserves that
    custom policy's own routes/tiers/models unless ``catalog_pools=True``.
    Raises PolicyError on unreadable files, TOML syntax errors, unknown
    keys and invalid values, naming the dotted key path.
    """
    p = Path(path) if path is not None else DEFAULT_POLICY_PATH
    try:
        with p.open("rb") as f:
            data = tomllib.load(f)
    except OSError as e:
        raise PolicyError(f"{p}: cannot read policy file: {e}") from e
    except tomllib.TOMLDecodeError as e:
        raise PolicyError(f"{p}: invalid TOML: {e}") from e

    for k in data:
        if k not in _TOP_KEYS:
            raise PolicyError(f"unknown key: {k}")

    spend = data.get("spend_limit_usd", 0)
    if not _num(spend) or spend < 0:
        raise PolicyError(
            "spend_limit_usd: must be a non-negative number")

    missing = [k for k in ("roles", "tiers", "models") if k not in data]
    if missing:
        raise PolicyError(f"{missing[0]}: required table missing")

    models = _parse_models(data["models"])
    pol = Policy(
        roles=_parse_roles(data["roles"]),
        tiers=_parse_tiers(data["tiers"]),
        caps=_parse_caps(data.get("caps", {})),
        deadlines=_parse_deadlines(data.get("deadlines", {})),
        spend_limit_usd=spend,
        models=models,
        projects=_parse_projects(data.get("projects", {})),
    )
    use_catalog_pools = ((path is None) if catalog_pools is None
                         else bool(catalog_pools))
    if path is None or use_catalog_pools:
        catalog = agent_catalog.load_catalog(data_dir=data_dir)
        if use_catalog_pools:
            return _apply_catalog_pools(pol, catalog)
        return replace(pol, models=_merge_catalog_models(pol.models, catalog))
    return pol


def load_catalog_policy(path=None, *, data_dir=None):
    """Load policy with AC-C5 catalog pool routing enabled."""
    return load_policy(path, catalog_pools=True, data_dir=data_dir)


_PROJECT_MODES = frozenset({"live", "shadow"})


def project_mode(raw):
    """A project's dispatch mode — the projects.policy JSON "mode" key
    (AC-S1). 'live' (the default when the key or policy is unset) runs
    the real dispatch pipeline; 'shadow' is observe-only: the tick
    records shadow.decision evidence instead of dispatching — no
    slots, runner calls, refs or spend. Unknown values fail closed."""
    cfg = json.loads(raw) if isinstance(raw, str) else (raw or {})
    if not isinstance(cfg, dict):
        raise PolicyError("projects.policy: must be a JSON object")
    mode = cfg.get("mode", "live")
    if mode not in _PROJECT_MODES:
        raise PolicyError(f"policy.mode: unknown project mode {mode!r}")
    return mode


def route(policy, role):
    """Return a copy of the account selector configured for role."""
    if role not in policy.roles:
        raise PolicyError(f"roles.{role}: unknown role")
    routed = dict(policy.roles[role])
    if "fallback" in routed:
        routed["fallback"] = [dict(x) for x in routed["fallback"]]
    return routed


def critic_pool(policy, tier):
    """Return the critic pool name for tier, or None when configured
    'none'."""
    if tier not in policy.tiers:
        raise PolicyError(f"tiers.{tier}: unknown tier")
    return policy.tiers[tier]


def deadline_hours(policy, kind):
    """Return the configured or default hours for milestone/task/critic."""
    if kind not in policy.deadlines:
        raise PolicyError(f"deadlines.{kind}: unknown deadline kind")
    return policy.deadlines[kind]


def project_policy(policy, project_id):
    """The [projects.<id>] entry, or the neutral default (priority 1,
    no caps, global spend limit) for unlisted projects."""
    pp = getattr(policy, "projects", {}).get(project_id)
    if pp is not None:
        return pp
    return ProjectPolicy()


def project_priority(policy, project_id):
    """Fair-share weight for shared slots: [projects.<id>].priority."""
    return project_policy(policy, project_id)["priority"]


def project_cap(policy, project_id, bucket):
    """Per-project live-attempt cap for a role bucket ('leads',
    'workers' or 'critics'), or None when uncapped."""
    return project_policy(policy, project_id)["caps"].get(bucket)


def spend_limit(policy, project_id):
    """Effective USD spend limit for a project: its
    [projects.<id>].spend_limit_usd override, else the global limit."""
    override = project_policy(policy, project_id)["spend_limit_usd"]
    return policy.spend_limit_usd if override is None else override


def check_spend(policy, model, projected_usd=0.0, spent_usd=0.0, *,
                project_id=None, default_model=None):
    """Refuse spend that violates the policy. Fails closed.

    Raises SpendRefused for invalid amounts, models missing from [models],
    paid models with no positive projected_usd (a launch with no USD
    reservation cannot be bounded), paid models at spend_limit_usd <= 0,
    and totals crossing the limit. When project_id is given the project's
    spend_limit_usd override (if any) replaces the global limit.

    default_model names the caller's reserved classification for a
    dispatch that resolves no concrete model (the scheduler's backend
    default). Callers pass it ONLY when the model came from that
    unresolved-default path: an explicit selector/routed value that
    happens to equal the reserved name is a user-declared model and
    must never reach this lookup (M5M/F13). The classification itself
    must be DECLARED in [models]: an undeclared default fails closed
    — the gate never classifies an undeclared backend default as free
    on its own (M5M/F7/A4, the operator declaration binds the
    classification's billing). Declared paid it is refused
    UNCONDITIONALLY — a paid classification for an unknown concrete
    model can never be bounded by any estimate or limit, so the
    operator must declare a concrete model instead (M5M/F14).
    """
    for name, v in (("projected_usd", projected_usd),
                    ("spent_usd", spent_usd)):
        if not _num(v) or v < 0:
            raise SpendRefused(f"{name}: invalid spend amount {v!r}")
    entry = policy.models.get(model)
    is_default_class = (default_model is not None
                        and model == default_model)
    if entry is None:
        if is_default_class:
            raise SpendRefused(
                f"models.{model}: undeclared default classification"
                f" — the operator must declare models.{model!r}"
                " in [models] for model-less dispatches (fail closed)")
        raise SpendRefused(
            f"models.{model}: unknown model (fail closed)")
    if is_default_class and entry["paid"]:
        raise SpendRefused(
            f"paid {default_model!r} classification is unauthorizable"
            " — declare a concrete model in [models]")
    limit = spend_limit(policy, project_id) if project_id \
        else policy.spend_limit_usd
    is_paid = entry["paid"]
    if is_paid and projected_usd <= 0:
        raise SpendRefused(
            f"paid model {model!r} refused without a positive"
            " projected_usd")
    if is_paid and limit <= 0:
        raise SpendRefused(
            f"paid model {model!r} refused at spend_limit_usd=0")
    if spent_usd + projected_usd > limit:
        raise SpendRefused(
            f"projected spend {spent_usd + projected_usd} exceeds"
            f" spend_limit_usd {limit}")
    if is_paid and spent_usd >= limit:
        raise SpendRefused(
            f"paid model {model!r} exhausted spend_limit_usd"
            f" {limit}")


def check_model_spend(policy, model, *, agent_id=None, catalog=None,
                      data_dir=None, projected_usd=0.0, spent_usd=0.0,
                      project_id=None, default_model=None):
    """Per-agent spend check honoring catalog ``paid=true`` flags even when
    another enabled agent shares the same model name (e.g. ``auto`` on
    copilot vs kiro, or ``mimo-v2.6-pro`` on go vs mimo-code)."""
    eff_policy = policy
    if agent_id is not None and (
            default_model is None or model != default_model):
        cat = catalog or agent_catalog.load_catalog(data_dir=data_dir)
        if agent_id in cat.agents:
            agent_paid = cat.is_model_paid(agent_id, model)
            if agent_paid is None:
                raise SpendRefused(
                    f"models.{agent_id}.{model}: unknown model for agent "
                    f"{agent_id!r} (fail closed)")
            cur_entry = policy.models.get(model)
            if cur_entry is None or (agent_paid and not cur_entry["paid"]):
                new_models = dict(policy.models)
                new_models[model] = ModelPolicy(paid=agent_paid)
                eff_policy = replace(policy, models=new_models)
    return check_spend(
        eff_policy, model, projected_usd=projected_usd, spent_usd=spent_usd,
        project_id=project_id, default_model=default_model)
