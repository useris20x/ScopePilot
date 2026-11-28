"""Policy loading, routing selectors and spend gating (M4).

The policy is a strictly validated TOML document mapping roles to account
selectors (consumed by accounts.select_account / next_pool_member), tiers
to critic pools, deadline defaults, caps and a USD spend limit. Unknown
keys or bad values raise PolicyError naming the dotted key path. Spend
checks fail closed: an unlisted model or a paid model with no positive
spend limit is refused.
"""

from __future__ import annotations

import math
import tomllib
from dataclasses import dataclass
from pathlib import Path

from .errors import ScopePilotError


class PolicyError(ScopePilotError):
    pass


class SpendRefused(PolicyError):
    pass


DEFAULT_POLICY_PATH = Path(__file__).parent / "templates" / "policy.toml"

DEFAULT_DEADLINES = {"milestone": 8, "task": 3, "critic": 2}

_TOP_KEYS = frozenset(
    {"roles", "tiers", "caps", "deadlines", "spend_limit_usd", "models"})
_DEADLINE_KINDS = frozenset(DEFAULT_DEADLINES)
_TIERS = frozenset({"A", "B", "C"})
_CAP_GROUPS = frozenset({"agents", "pools"})


@dataclass(frozen=True)
class ModelPolicy(dict):
    """Model entry; supports both entry["paid"] and entry.paid."""

    paid: bool

    def __post_init__(self):
        self["paid"] = self.paid


@dataclass(frozen=True)
class Policy:
    roles: dict[str, dict]
    tiers: dict[str, str | None]
    caps: dict[str, dict[str, int] | int]
    deadlines: dict[str, int | float]
    spend_limit_usd: float
    models: dict[str, ModelPolicy]


def _pos_int(v):
    return isinstance(v, int) and not isinstance(v, bool) and v >= 1


def _num(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool) \
        and math.isfinite(v)


def _parse_roles(table):
    if not isinstance(table, dict) or not table:
        raise PolicyError("roles: required non-empty table")
    roles = {}
    for role, entry in table.items():
        if not isinstance(entry, dict):
            raise PolicyError(f"roles.{role}: must be a table")
        mode = entry.get("mode")
        if mode == "pool":
            for k in entry:
                if k not in ("mode", "name"):
                    raise PolicyError(f"roles.{role}.{k}: unknown key")
            name = entry.get("name")
            if not isinstance(name, str) or not name:
                raise PolicyError(
                    f"roles.{role}.name: pool mode requires a non-empty"
                    " pool name")
            roles[role] = {"mode": "pool", "name": name}
        elif mode == "exact":
            for k in entry:
                if k not in ("mode", "account", "id"):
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
            roles[role] = {"mode": "exact", "id": val, "account": val}
        else:
            raise PolicyError(
                f"roles.{role}.mode: must be 'pool' or 'exact'")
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


def load_policy(path=None):
    """Load and strictly validate a policy TOML file.

    path=None loads the packaged default scopepilot/templates/policy.toml.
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

    return Policy(
        roles=_parse_roles(data["roles"]),
        tiers=_parse_tiers(data["tiers"]),
        caps=_parse_caps(data.get("caps", {})),
        deadlines=_parse_deadlines(data.get("deadlines", {})),
        spend_limit_usd=spend,
        models=_parse_models(data["models"]),
    )


def route(policy, role):
    """Return a copy of the account selector configured for role."""
    if role not in policy.roles:
        raise PolicyError(f"roles.{role}: unknown role")
    return dict(policy.roles[role])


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


def check_spend(policy, model, projected_usd=0.0, spent_usd=0.0):
    """Refuse spend that violates the policy. Fails closed.

    Raises SpendRefused for invalid amounts, models missing from [models],
    paid models at spend_limit_usd <= 0, and totals crossing the limit.
    """
    for name, v in (("projected_usd", projected_usd),
                    ("spent_usd", spent_usd)):
        if not _num(v) or v < 0:
            raise SpendRefused(f"{name}: invalid spend amount {v!r}")
    if model not in policy.models:
        raise SpendRefused(
            f"models.{model}: unknown model (fail closed)")
    is_paid = policy.models[model]["paid"]
    if is_paid and policy.spend_limit_usd <= 0:
        raise SpendRefused(
            f"paid model {model!r} refused at spend_limit_usd=0")
    if spent_usd + projected_usd > policy.spend_limit_usd:
        raise SpendRefused(
            f"projected spend {spent_usd + projected_usd} exceeds"
            f" spend_limit_usd {policy.spend_limit_usd}")
    if is_paid and spent_usd >= policy.spend_limit_usd:
        raise SpendRefused(
            f"paid model {model!r} exhausted spend_limit_usd"
            f" {policy.spend_limit_usd}")
