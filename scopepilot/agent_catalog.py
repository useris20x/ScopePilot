"""Agent catalog loading, strict validation, operator overrides and preflight.

Loads the packaged ``scopepilot/agents.toml`` via ``importlib.resources``
and merges an optional operator override ``<data_dir>/agents.toml``.
Malformed catalogs fail closed with ``CatalogError``; operator overrides
can add agents/accounts or disable entries, and can never enable a
catalog-disabled entry without non-empty ``owner_evidence`` (AC-C1).
"""

from __future__ import annotations

import importlib.resources
import os
import re
import shlex
import shutil
import subprocess
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from .errors import ScopePilotError


class CatalogError(ScopePilotError):
    """Raised when a catalog or override file is malformed or unsafe."""


_VALID_ROLES = frozenset({"lead", "worker", "critic"})
_VALID_TIERS = frozenset({"A", "B", "C"})
_VALID_MODEL_TIERS = frozenset({"free", "paid"})
_ACCOUNT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\Z")
_TOP_KEYS = frozenset({"agents", "worker_order"})
_AGENT_KEYS = frozenset({
    "binary", "argv", "provider", "harness", "teamrun_agent", "roles",
    "fallback_roles", "allowed_tiers", "default_model", "model_list_argv",
    "capacity", "enabled", "disabled_reason", "owner_evidence", "models",
    "accounts",
})
_MODEL_KEYS = frozenset({"tier", "paid", "roles"})
_ACCOUNT_KEYS = frozenset({
    "home_dir", "env", "sandbox_rw_paths", "capacity", "enabled",
    "disabled_reason", "owner_evidence",
})

_DEFAULT_WORKER_ORDER = (
    "local", "opencode-free", "agy", "numes", "devin", "devin-kk", "go",
    "copilot",
)
_PROBE_ENV_ALLOWLIST = ("PATH", "LANG", "LC_ALL", "TERM", "TMPDIR", "TZ")
_SIGNED_OUT_RE = re.compile(
    r"(?:not signed in|signed[\s_-]*out|not logged in|"
    r"authentication required|please log ?in|eligibility check failed|"
    r"unauthorized|login required|session expired)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class ModelSpec:
    model_id: str
    paid: bool
    tier: str = "free"
    roles: tuple[str, ...] = ()


@dataclass(frozen=True)
class AccountSpec:
    account_id: str
    agent_id: str
    home_dir: str
    env: dict[str, str]
    sandbox_rw_paths: tuple[str, ...]
    capacity: int
    enabled: bool
    disabled_reason: str | None = None
    owner_evidence: str | None = None
    catalog_disabled: bool = False


@dataclass(frozen=True)
class AgentSpec:
    agent_id: str
    binary: str
    argv: tuple[str, ...]
    provider: str
    harness: str
    teamrun_agent: str
    roles: tuple[str, ...]
    fallback_roles: tuple[str, ...] = ()
    allowed_tiers: tuple[str, ...] = ()
    default_model: str | None = None
    model_list_argv: tuple[str, ...] | None = None
    capacity: int = 1
    enabled: bool = True
    disabled_reason: str | None = None
    owner_evidence: str | None = None
    catalog_disabled: bool = False
    models: dict[str, ModelSpec] = field(default_factory=dict)
    accounts: dict[str, AccountSpec] = field(default_factory=dict)


@dataclass(frozen=True)
class AgentCatalog:
    agents: dict[str, AgentSpec]
    worker_order: tuple[str, ...] = _DEFAULT_WORKER_ORDER

    def iter_accounts(self):
        for agent in self.agents.values():
            for acct in agent.accounts.values():
                yield agent, acct

    def find_account(self, account_id: str):
        for agent in self.agents.values():
            acct = agent.accounts.get(account_id)
            if acct is not None:
                return agent, acct
        return None

    def worker_rank(self, agent_id: str | None) -> int:
        if not agent_id:
            return len(self.worker_order) + 10
        aliases = {
            "opencode": "opencode-free",
        }
        key = aliases.get(agent_id, agent_id)
        if key in self.worker_order:
            return self.worker_order.index(key)
        if agent_id in self.worker_order:
            return self.worker_order.index(agent_id)
        return len(self.worker_order) + 10

    def model_policies(self) -> dict[str, bool]:
        """Return model_id -> paid across the catalog.

        Enabled agents define shared model billing first (so e.g. copilot
        ``auto`` and go ``mimo-v2.6-pro`` remain subscription/free globally)
        while disabled agents' models default to paid when not already
        declared free by an enabled agent. Per-agent lookups must use
        ``is_model_paid``."""
        out: dict[str, bool] = {}
        for agent in self.agents.values():
            if not agent.enabled:
                continue
            for mid, mspec in agent.models.items():
                if mid not in out:
                    out[mid] = mspec.paid
                elif mspec.paid:
                    out[mid] = True
        for agent in self.agents.values():
            if agent.enabled:
                continue
            for mid, mspec in agent.models.items():
                if mid not in out:
                    out[mid] = mspec.paid
        return out

    def is_model_paid(self, agent_id: str, model_id: str) -> bool | None:
        agent = self.agents.get(agent_id)
        if agent is None:
            return None
        spec = agent.models.get(model_id)
        return None if spec is None else spec.paid


def _pos_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and v >= 1


def _non_empty_str(v) -> bool:
    return isinstance(v, str) and bool(v.strip())


def _str_list(v, path: str, *, allow_empty: bool = False) -> tuple[str, ...]:
    if not isinstance(v, list):
        raise CatalogError(f"{path}: must be a list of strings")
    if not allow_empty and not v:
        raise CatalogError(f"{path}: must be a non-empty list of strings")
    out = []
    for item in v:
        if not isinstance(item, str) or not item:
            raise CatalogError(f"{path}: entries must be non-empty strings")
        out.append(item)
    return tuple(out)


def _parse_models(raw_models, path: str) -> dict[str, ModelSpec]:
    if not isinstance(raw_models, dict) or not raw_models:
        raise CatalogError(f"{path}: must be a non-empty table")
    models: dict[str, ModelSpec] = {}
    for mid, entry in raw_models.items():
        mpath = f"{path}.{mid}"
        if not _non_empty_str(mid):
            raise CatalogError(f"{mpath}: model id must be non-empty")
        if not isinstance(entry, dict):
            raise CatalogError(f"{mpath}: must be a table")
        for k in entry:
            if k not in _MODEL_KEYS:
                raise CatalogError(f"{mpath}.{k}: unknown key")
        paid = entry.get("paid")
        if not isinstance(paid, bool):
            raise CatalogError(f"{mpath}.paid: must be a boolean")
        tier = entry.get("tier", "paid" if paid else "free")
        if tier not in _VALID_MODEL_TIERS:
            raise CatalogError(f"{mpath}.tier: must be 'free' or 'paid'")
        if paid and tier == "free":
            raise CatalogError(
                f"{mpath}: paid=true is inconsistent with tier='free'")
        if not paid and tier == "paid":
            raise CatalogError(
                f"{mpath}: paid=false is inconsistent with tier='paid'")
        roles = ()
        if "roles" in entry:
            roles = _str_list(entry["roles"], f"{mpath}.roles",
                              allow_empty=True)
            bad_roles = [r for r in roles if r not in _VALID_ROLES]
            if bad_roles:
                raise CatalogError(
                    f"{mpath}.roles: invalid roles {bad_roles!r}")
        models[mid] = ModelSpec(model_id=mid, paid=paid, tier=tier,
                                roles=roles)
    return models


def _parse_env(raw_env, path: str) -> dict[str, str]:
    if raw_env is None:
        return {}
    if not isinstance(raw_env, dict):
        raise CatalogError(f"{path}: must be a table")
    out: dict[str, str] = {}
    for k, v in raw_env.items():
        if not isinstance(k, str) or not _ENV_NAME_RE.match(k):
            raise CatalogError(f"{path}.{k}: invalid env variable name")
        if not isinstance(v, str):
            raise CatalogError(f"{path}.{k}: env value must be a string")
        out[k] = v
    return out


def _parse_account(
    agent_id: str,
    aid: str,
    entry,
    *,
    default_capacity: int,
    agent_enabled: bool,
    agent_reason: str | None,
    path: str,
    allow_owner_evidence: bool,
) -> AccountSpec:
    if not _ACCOUNT_ID_RE.match(aid):
        raise CatalogError(f"{path}: invalid account_id {aid!r}")
    if not isinstance(entry, dict):
        raise CatalogError(f"{path}: must be a table")
    for k in entry:
        if k not in _ACCOUNT_KEYS:
            raise CatalogError(f"{path}.{k}: unknown key")
    if "owner_evidence" in entry and not allow_owner_evidence:
        raise CatalogError(
            f"{path}.owner_evidence: only valid in operator override")
    home_dir = entry.get("home_dir", "~")
    if not _non_empty_str(home_dir):
        raise CatalogError(f"{path}.home_dir: must be a non-empty string")
    env = _parse_env(entry.get("env"), f"{path}.env")
    rw_paths = _str_list(entry.get("sandbox_rw_paths", []),
                         f"{path}.sandbox_rw_paths", allow_empty=True)
    capacity = entry.get("capacity", default_capacity)
    if not _pos_int(capacity):
        raise CatalogError(f"{path}.capacity: must be a positive integer")
    enabled = entry.get("enabled", agent_enabled)
    if not isinstance(enabled, bool):
        raise CatalogError(f"{path}.enabled: must be a boolean")
    reason = entry.get("disabled_reason")
    if reason is not None and not _non_empty_str(reason):
        raise CatalogError(
            f"{path}.disabled_reason: must be a non-empty string")
    if not enabled and reason is None:
        reason = agent_reason
    if not enabled and not _non_empty_str(reason):
        raise CatalogError(
            f"{path}.disabled_reason: disabled account requires a reason")
    evidence = entry.get("owner_evidence")
    if evidence is not None and not _non_empty_str(evidence):
        raise CatalogError(
            f"{path}.owner_evidence: must be a non-empty string")
    return AccountSpec(
        account_id=aid,
        agent_id=agent_id,
        home_dir=home_dir,
        env=env,
        sandbox_rw_paths=rw_paths,
        capacity=capacity,
        enabled=enabled,
        disabled_reason=reason if not enabled else None,
        owner_evidence=evidence,
        catalog_disabled=(not enabled and not allow_owner_evidence),
    )


def _parse_agent(
    agent_id: str,
    entry,
    *,
    path: str,
    allow_owner_evidence: bool,
) -> AgentSpec:
    if not _non_empty_str(agent_id):
        raise CatalogError(f"{path}: agent id must be non-empty")
    if not isinstance(entry, dict):
        raise CatalogError(f"{path}: must be a table")
    for k in entry:
        if k not in _AGENT_KEYS:
            raise CatalogError(f"{path}.{k}: unknown key")
    if "owner_evidence" in entry and not allow_owner_evidence:
        raise CatalogError(
            f"{path}.owner_evidence: only valid in operator override")
    binary = entry.get("binary")
    if not _non_empty_str(binary):
        raise CatalogError(f"{path}.binary: required non-empty string")
    argv = _str_list(entry.get("argv"), f"{path}.argv")
    if not any("{packet}" in a or "{packet_file}" in a for a in argv):
        raise CatalogError(
            f"{path}.argv: template must carry '{{packet}}' or "
            "'{{packet_file}}'")
    provider = entry.get("provider", agent_id)
    if not _non_empty_str(provider):
        raise CatalogError(f"{path}.provider: must be a non-empty string")
    harness = entry.get("harness", agent_id)
    if not _non_empty_str(harness):
        raise CatalogError(f"{path}.harness: must be a non-empty string")
    teamrun_agent = entry.get("teamrun_agent", agent_id)
    if not _non_empty_str(teamrun_agent):
        raise CatalogError(f"{path}.teamrun_agent: must be a non-empty string")
    if "roles" not in entry:
        raise CatalogError(f"{path}.roles: required list")
    roles = _str_list(entry["roles"], f"{path}.roles", allow_empty=True)
    bad_roles = [r for r in roles if r not in _VALID_ROLES]
    if bad_roles:
        raise CatalogError(f"{path}.roles: invalid roles {bad_roles!r}")
    fallback_roles = _str_list(entry.get("fallback_roles", []),
                               f"{path}.fallback_roles", allow_empty=True)
    bad_fb = [r for r in fallback_roles if r not in _VALID_ROLES]
    if bad_fb:
        raise CatalogError(
            f"{path}.fallback_roles: invalid roles {bad_fb!r}")
    allowed_tiers = _str_list(entry.get("allowed_tiers", []),
                              f"{path}.allowed_tiers", allow_empty=True)
    bad_tiers = [t for t in allowed_tiers if t not in _VALID_TIERS]
    if bad_tiers:
        raise CatalogError(
            f"{path}.allowed_tiers: invalid tiers {bad_tiers!r}")
    capacity = entry.get("capacity", 1)
    if not _pos_int(capacity):
        raise CatalogError(f"{path}.capacity: must be a positive integer")
    enabled = entry.get("enabled", True)
    if not isinstance(enabled, bool):
        raise CatalogError(f"{path}.enabled: must be a boolean")
    reason = entry.get("disabled_reason")
    if reason is not None and not _non_empty_str(reason):
        raise CatalogError(
            f"{path}.disabled_reason: must be a non-empty string")
    if not enabled and not _non_empty_str(reason):
        raise CatalogError(
            f"{path}.disabled_reason: disabled agent requires a reason")
    evidence = entry.get("owner_evidence")
    if evidence is not None and not _non_empty_str(evidence):
        raise CatalogError(
            f"{path}.owner_evidence: must be a non-empty string")
    model_list_argv = None
    if "model_list_argv" in entry:
        model_list_argv = _str_list(entry["model_list_argv"],
                                    f"{path}.model_list_argv")
    models = _parse_models(entry.get("models"), f"{path}.models")
    default_model = entry.get("default_model")
    if default_model is not None:
        if not _non_empty_str(default_model):
            raise CatalogError(
                f"{path}.default_model: must be a non-empty string")
        if default_model not in models:
            raise CatalogError(
                f"{path}.default_model: {default_model!r} is not in models")
    raw_accounts = entry.get("accounts")
    if not isinstance(raw_accounts, dict) or not raw_accounts:
        raise CatalogError(f"{path}.accounts: must be a non-empty table")
    accounts: dict[str, AccountSpec] = {}
    for aid, acct_entry in raw_accounts.items():
        accounts[aid] = _parse_account(
            agent_id, aid, acct_entry,
            default_capacity=capacity,
            agent_enabled=enabled,
            agent_reason=reason,
            path=f"{path}.accounts.{aid}",
            allow_owner_evidence=allow_owner_evidence,
        )
    return AgentSpec(
        agent_id=agent_id,
        binary=binary,
        argv=argv,
        provider=provider,
        harness=harness,
        teamrun_agent=teamrun_agent,
        roles=roles,
        fallback_roles=fallback_roles,
        allowed_tiers=allowed_tiers,
        default_model=default_model,
        model_list_argv=model_list_argv,
        capacity=capacity,
        enabled=enabled,
        disabled_reason=reason if not enabled else None,
        owner_evidence=evidence,
        catalog_disabled=(not enabled and not allow_owner_evidence),
        models=models,
        accounts=accounts,
    )


def _read_toml_bytes(raw: bytes, source: str) -> dict:
    try:
        data = tomllib.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as e:
        raise CatalogError(f"{source}: invalid catalog TOML: {e}") from e
    if not isinstance(data, dict):
        raise CatalogError(f"{source}: root must be a table")
    for k in data:
        if k not in _TOP_KEYS:
            raise CatalogError(f"{source}: unknown top-level key {k!r}")
    return data


def _parse_catalog_data(data: dict, source: str) -> AgentCatalog:
    raw_agents = data.get("agents")
    if not isinstance(raw_agents, dict) or not raw_agents:
        raise CatalogError(f"{source}: 'agents' required non-empty table")
    worker_order = _DEFAULT_WORKER_ORDER
    if "worker_order" in data:
        worker_order = _str_list(data["worker_order"], "worker_order")
    agents: dict[str, AgentSpec] = {}
    seen_accounts: dict[str, str] = {}
    for agent_id, entry in raw_agents.items():
        spec = _parse_agent(agent_id, entry, path=f"agents.{agent_id}",
                            allow_owner_evidence=False)
        for aid in spec.accounts:
            if aid in seen_accounts:
                raise CatalogError(
                    f"duplicate account_id {aid!r} in {seen_accounts[aid]}"
                    f" and {agent_id}")
            seen_accounts[aid] = agent_id
        agents[agent_id] = spec
    return AgentCatalog(agents=agents, worker_order=worker_order)


def _merge_override(base: AgentCatalog, ov_data: dict, source: str) -> AgentCatalog:
    agents = dict(base.agents)
    worker_order = base.worker_order
    if "worker_order" in ov_data:
        worker_order = _str_list(ov_data["worker_order"],
                                 f"{source}: worker_order")
    raw_agents = ov_data.get("agents", {})
    if not isinstance(raw_agents, dict):
        raise CatalogError(f"{source}: 'agents' must be a table")

    seen_accounts = {
        aid: ag_id
        for ag_id, spec in agents.items()
        for aid in spec.accounts
    }

    for agent_id, entry in raw_agents.items():
        apath = f"agents.{agent_id}"
        if not isinstance(entry, dict):
            raise CatalogError(f"{source}: {apath} must be a table")
        if agent_id not in agents:
            spec = _parse_agent(agent_id, entry, path=apath,
                                allow_owner_evidence=True)
            for aid in spec.accounts:
                if aid in seen_accounts:
                    raise CatalogError(
                        f"{source}: duplicate account_id {aid!r}")
                seen_accounts[aid] = agent_id
            agents[agent_id] = spec
            continue

        # Partial override of an existing catalog agent.
        cur = agents[agent_id]
        for k in entry:
            if k not in _AGENT_KEYS:
                raise CatalogError(f"{source}: {apath}.{k}: unknown key")

        binary = entry.get("binary", cur.binary)
        if not _non_empty_str(binary):
            raise CatalogError(f"{source}: {apath}.binary: must be non-empty")
        argv = (
            _str_list(entry["argv"], f"{apath}.argv")
            if "argv" in entry else cur.argv
        )
        if not any("{packet}" in a or "{packet_file}" in a for a in argv):
            raise CatalogError(
                f"{source}: {apath}.argv: must carry '{{packet}}' or "
                "'{{packet_file}}'")
        provider = entry.get("provider", cur.provider)
        harness = entry.get("harness", cur.harness)
        teamrun_agent = entry.get("teamrun_agent", cur.teamrun_agent)
        if not (_non_empty_str(provider) and _non_empty_str(harness)
                and _non_empty_str(teamrun_agent)):
            raise CatalogError(
                f"{source}: {apath}: provider/harness/teamrun_agent invalid")
        roles = (
            _str_list(entry["roles"], f"{apath}.roles", allow_empty=True)
            if "roles" in entry else cur.roles
        )
        if any(r not in _VALID_ROLES for r in roles):
            raise CatalogError(f"{source}: {apath}.roles: invalid role")
        fallback_roles = (
            _str_list(entry["fallback_roles"], f"{apath}.fallback_roles",
                      allow_empty=True)
            if "fallback_roles" in entry else cur.fallback_roles
        )
        if any(r not in _VALID_ROLES for r in fallback_roles):
            raise CatalogError(
                f"{source}: {apath}.fallback_roles: invalid role")
        allowed_tiers = (
            _str_list(entry["allowed_tiers"], f"{apath}.allowed_tiers",
                      allow_empty=True)
            if "allowed_tiers" in entry else cur.allowed_tiers
        )
        if any(t not in _VALID_TIERS for t in allowed_tiers):
            raise CatalogError(
                f"{source}: {apath}.allowed_tiers: invalid tier")
        capacity = entry.get("capacity", cur.capacity)
        if not _pos_int(capacity):
            raise CatalogError(
                f"{source}: {apath}.capacity: must be positive integer")
        model_list_argv = (
            _str_list(entry["model_list_argv"], f"{apath}.model_list_argv")
            if "model_list_argv" in entry else cur.model_list_argv
        )

        # Models merge: never downgrade a catalog paid=true model to free.
        models = dict(cur.models)
        if "models" in entry:
            parsed_models = _parse_models(entry["models"], f"{apath}.models")
            for mid, mspec in parsed_models.items():
                if mid in models and models[mid].paid and not mspec.paid:
                    raise CatalogError(
                        f"{source}: {apath}.models.{mid}: cannot mark a "
                        "catalog paid model as free")
                models[mid] = mspec

        default_model = entry.get("default_model", cur.default_model)
        if default_model is not None and default_model not in models:
            raise CatalogError(
                f"{source}: {apath}.default_model: {default_model!r} not in "
                "models")

        # Enabled merge: catalog-disabled cannot be enabled without evidence.
        evidence = entry.get("owner_evidence")
        if evidence is not None and not _non_empty_str(evidence):
            raise CatalogError(
                f"{source}: {apath}.owner_evidence: must be non-empty string")
        if "enabled" in entry:
            if not isinstance(entry["enabled"], bool):
                raise CatalogError(
                    f"{source}: {apath}.enabled: must be a boolean")
            new_enabled = entry["enabled"]
            if cur.catalog_disabled and new_enabled and not evidence:
                raise CatalogError(
                    f"{source}: {apath}: cannot enable catalog-disabled "
                    f"agent ({cur.disabled_reason}) without owner_evidence")
        else:
            new_enabled = cur.enabled

        if not new_enabled:
            new_reason = entry.get("disabled_reason", cur.disabled_reason)
            if not _non_empty_str(new_reason):
                raise CatalogError(
                    f"{source}: {apath}.disabled_reason: disabled agent "
                    "requires a reason")
        else:
            new_reason = None

        # Accounts merge.
        accounts = dict(cur.accounts)
        raw_accts = entry.get("accounts", {})
        if not isinstance(raw_accts, dict):
            raise CatalogError(f"{source}: {apath}.accounts: must be a table")
        for aid, acct_entry in raw_accts.items():
            acct_path = f"{apath}.accounts.{aid}"
            if not isinstance(acct_entry, dict):
                raise CatalogError(f"{source}: {acct_path}: must be a table")
            if aid not in accounts:
                if aid in seen_accounts:
                    raise CatalogError(
                        f"{source}: duplicate account_id {aid!r}")
                # New account on a catalog-disabled agent inherits disabled
                # unless owner_evidence authorizes enabling it.
                acct_default_enabled = new_enabled
                acct_default_reason = new_reason
                parsed_acct = _parse_account(
                    agent_id, aid, acct_entry,
                    default_capacity=capacity,
                    agent_enabled=acct_default_enabled,
                    agent_reason=acct_default_reason,
                    path=acct_path,
                    allow_owner_evidence=True,
                )
                if (cur.catalog_disabled and parsed_acct.enabled
                        and not (parsed_acct.owner_evidence or evidence)):
                    raise CatalogError(
                        f"{source}: {acct_path}: cannot enable account on "
                        "catalog-disabled agent without owner_evidence")
                seen_accounts[aid] = agent_id
                accounts[aid] = parsed_acct
            else:
                cur_acct = accounts[aid]
                for k in acct_entry:
                    if k not in _ACCOUNT_KEYS:
                        raise CatalogError(
                            f"{source}: {acct_path}.{k}: unknown key")
                acct_evidence = acct_entry.get("owner_evidence")
                if acct_evidence is not None and not _non_empty_str(
                        acct_evidence):
                    raise CatalogError(
                        f"{source}: {acct_path}.owner_evidence: must be "
                        "non-empty string")
                effective_evidence = acct_evidence or evidence
                if "enabled" in acct_entry:
                    if not isinstance(acct_entry["enabled"], bool):
                        raise CatalogError(
                            f"{source}: {acct_path}.enabled: must be boolean")
                    acct_en = acct_entry["enabled"]
                    if ((cur_acct.catalog_disabled or cur.catalog_disabled)
                            and acct_en and not effective_evidence):
                        why = cur_acct.disabled_reason or cur.disabled_reason
                        raise CatalogError(
                            f"{source}: {acct_path}: cannot enable "
                            f"catalog-disabled account ({why}) without "
                            "owner_evidence")
                elif not new_enabled:
                    acct_en = False
                elif new_enabled and not cur.enabled and evidence:
                    # Agent itself was re-enabled with owner_evidence; keep
                    # independently disabled accounts disabled unless they also
                    # carry evidence.
                    if cur_acct.catalog_disabled and (
                            cur_acct.disabled_reason != cur.disabled_reason):
                        acct_en = False
                    else:
                        acct_en = True
                else:
                    acct_en = cur_acct.enabled

                if not acct_en:
                    acct_reason = acct_entry.get(
                        "disabled_reason",
                        cur_acct.disabled_reason or new_reason)
                    if not _non_empty_str(acct_reason):
                        raise CatalogError(
                            f"{source}: {acct_path}.disabled_reason: disabled "
                            "account requires a reason")
                else:
                    acct_reason = None

                acct_home = acct_entry.get("home_dir", cur_acct.home_dir)
                if not _non_empty_str(acct_home):
                    raise CatalogError(
                        f"{source}: {acct_path}.home_dir: must be non-empty")
                acct_env = (
                    _parse_env(acct_entry["env"], f"{acct_path}.env")
                    if "env" in acct_entry else cur_acct.env
                )
                acct_rw = (
                    _str_list(acct_entry["sandbox_rw_paths"],
                              f"{acct_path}.sandbox_rw_paths",
                              allow_empty=True)
                    if "sandbox_rw_paths" in acct_entry
                    else cur_acct.sandbox_rw_paths
                )
                acct_cap = acct_entry.get("capacity", cur_acct.capacity)
                if not _pos_int(acct_cap):
                    raise CatalogError(
                        f"{source}: {acct_path}.capacity: must be positive")
                accounts[aid] = AccountSpec(
                    account_id=aid,
                    agent_id=agent_id,
                    home_dir=acct_home,
                    env=acct_env,
                    sandbox_rw_paths=acct_rw,
                    capacity=acct_cap,
                    enabled=acct_en,
                    disabled_reason=acct_reason,
                    owner_evidence=(effective_evidence
                                    or cur_acct.owner_evidence),
                    catalog_disabled=cur_acct.catalog_disabled,
                )

        # Propagate agent-level disable onto existing accounts of that agent.
        if not new_enabled:
            for aid, cur_acct in list(accounts.items()):
                if cur_acct.enabled:
                    accounts[aid] = AccountSpec(
                        account_id=cur_acct.account_id,
                        agent_id=cur_acct.agent_id,
                        home_dir=cur_acct.home_dir,
                        env=cur_acct.env,
                        sandbox_rw_paths=cur_acct.sandbox_rw_paths,
                        capacity=cur_acct.capacity,
                        enabled=False,
                        disabled_reason=(cur_acct.disabled_reason
                                         or new_reason),
                        owner_evidence=cur_acct.owner_evidence,
                        catalog_disabled=cur_acct.catalog_disabled,
                    )

        agents[agent_id] = AgentSpec(
            agent_id=agent_id,
            binary=binary,
            argv=argv,
            provider=provider,
            harness=harness,
            teamrun_agent=teamrun_agent,
            roles=roles,
            fallback_roles=fallback_roles,
            allowed_tiers=allowed_tiers,
            default_model=default_model,
            model_list_argv=model_list_argv,
            capacity=capacity,
            enabled=new_enabled,
            disabled_reason=new_reason,
            owner_evidence=evidence or cur.owner_evidence,
            catalog_disabled=cur.catalog_disabled,
            models=models,
            accounts=accounts,
        )

    return AgentCatalog(agents=agents, worker_order=worker_order)


def load_packaged_catalog() -> AgentCatalog:
    """Load and validate the packaged ``scopepilot/agents.toml``."""
    try:
        raw = (importlib.resources.files("scopepilot")
               .joinpath("agents.toml").read_bytes())
    except OSError as e:
        raise CatalogError(
            f"packaged agents.toml unreadable: {e}") from e
    data = _read_toml_bytes(raw, "scopepilot/agents.toml")
    return _parse_catalog_data(data, "scopepilot/agents.toml")


def load_catalog(
    data_dir: str | Path | None = None,
    *,
    packaged_path: str | Path | None = None,
    override_path: str | Path | None = None,
) -> AgentCatalog:
    """Load the packaged catalog and apply optional ``<data_dir>/agents.toml``
    operator overrides. Fails closed on any malformed catalog or unsafe
    override."""
    if packaged_path is not None:
        p = Path(packaged_path)
        try:
            raw = p.read_bytes()
        except OSError as e:
            raise CatalogError(f"{p}: cannot read catalog: {e}") from e
        base = _parse_catalog_data(_read_toml_bytes(raw, str(p)), str(p))
    else:
        base = load_packaged_catalog()

    ov = Path(override_path) if override_path is not None else (
        Path(data_dir) / "agents.toml" if data_dir is not None else None)
    if ov is not None and (override_path is not None or ov.exists()):
        try:
            ov_raw = ov.read_bytes()
        except OSError as e:
            raise CatalogError(
                f"{ov}: cannot read override catalog: {e}") from e
        ov_data = _read_toml_bytes(ov_raw, str(ov))
        return _merge_override(base, ov_data, str(ov))
    return base


def render_launcher(agent: AgentSpec) -> str:
    """Render the argv template as a shell-escaped launcher string."""
    return shlex.join(agent.argv)


def check_account_usability(
    agent: AgentSpec,
    account: AccountSpec,
    *,
    search_path: str | None = None,
) -> tuple[bool, str | None]:
    """Check binary on PATH and home_dir existence ONLY (never opens auth
    or credential files)."""
    path_arg = os.environ.get("PATH", "") if search_path is None else search_path
    exe = shutil.which(agent.binary, path=path_arg)
    if not exe:
        return False, "binary-not-found"
    home = os.path.expanduser(account.home_dir)
    if not os.path.isdir(home):
        return False, "home-not-found"
    return True, None


def _probe_env(account: AccountSpec) -> dict[str, str]:
    env = {k: os.environ[k] for k in _PROBE_ENV_ALLOWLIST if k in os.environ}
    env["HOME"] = os.path.expanduser("~")
    for k, v in account.env.items():
        env[k] = os.path.expanduser(v) if v.startswith("~") else v
    return env


def _parse_model_list_output(stdout: str) -> list[str]:
    models: list[str] = []
    seen: set[str] = set()
    for raw in stdout.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or set(line) <= {"-", "="}:
            continue
        if "\t" in line:
            mid = line.split("\t", 1)[0].strip()
        else:
            mid = line.split()[0].strip()
        if not mid or mid.lower() in {"model", "models", "id", "name"}:
            continue
        if mid.endswith(":") and " " in line:
            continue
        if mid not in seen:
            seen.add(mid)
            models.append(mid)
    return models


def probe_account_models(
    agent: AgentSpec,
    account: AccountSpec,
    *,
    search_path: str | None = None,
    timeout_s: float = 15.0,
) -> dict | None:
    """Run the agent's model-list command for one account (if configured)
    and compare its live model list against the catalog (AC-C6).

    Returns None when the agent has no ``model_list_argv``.
    """
    if not agent.model_list_argv:
        return None
    path_arg = os.environ.get("PATH", "") if search_path is None else search_path
    exe = shutil.which(agent.model_list_argv[0], path=path_arg)
    if not exe:
        return {
            "status": "error",
            "error": "binary-not-found",
            "live_models": None,
            "available": [],
            "unavailable": [],
        }
    env = _probe_env(account)
    try:
        res = subprocess.run(
            [exe, *agent.model_list_argv[1:]],
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout_s,
        )
    except (OSError, subprocess.SubprocessError) as e:
        return {
            "status": "error",
            "error": type(e).__name__,
            "live_models": None,
            "available": [],
            "unavailable": [],
        }
    combined = f"{res.stdout or ''}\n{res.stderr or ''}"
    if _SIGNED_OUT_RE.search(combined):
        return {
            "status": "signed-out",
            "error": "signed-out",
            "live_models": [],
            "available": [],
            "unavailable": sorted(agent.models),
        }
    if res.returncode != 0:
        return {
            "status": "error",
            "error": f"exit-{res.returncode}",
            "live_models": None,
            "available": [],
            "unavailable": [],
        }
    live = _parse_model_list_output(res.stdout or "")
    live_set = set(live)
    available = [m for m in agent.models if m in live_set]
    unavailable = [m for m in agent.models if m not in live_set]
    unknown = [m for m in live if m not in agent.models]
    return {
        "status": "ok",
        "live_models": live,
        "available": available,
        "unavailable": unavailable,
        "unknown": unknown,
    }
