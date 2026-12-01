import json
import re
from importlib import resources

from .errors import Conflict


class InvalidThreatMap(Conflict):
    """Raised when a tier-A candidate's threat_map fails validation."""

_ID_RE = re.compile(r"^(T\d+)\s")
_NA_RE = re.compile(r"^n/a: (.+)$")
_MITIGATED_RE = re.compile(r"^mitigated: (.+):([1-9]\d*); test: (.+)$")


def checklist_text() -> str:
    return resources.files("scopepilot").joinpath("threats.md").read_text()


def checklist_ids() -> list[str]:
    return [m.group(1) for line in checklist_text().splitlines()
            if (m := _ID_RE.match(line))]


def parse_threat_ids(value) -> list[str]:
    if isinstance(value, str):
        raw = value.split(",")
    elif isinstance(value, (list, tuple)):
        raw = list(value)
    else:
        raise Conflict("threat ids must be a comma string or list/tuple")
    if not raw:
        raise Conflict("threat ids must not be empty")

    known = checklist_ids()
    picked = set()
    for item in raw:
        if not isinstance(item, str):
            raise Conflict("threat ids must be strings")
        item = item.strip()
        if not item:
            raise Conflict("threat ids must not contain empty IDs")
        if item not in known:
            raise Conflict(f"unknown threat id {item}")
        picked.add(item)
    return [tid for tid in known if tid in picked]


def task_tier(risk) -> str:
    if risk in ("A", "B", "C"):
        return risk
    if risk in ("high", "critical"):
        return "A"
    if risk in ("low", "cosmetic"):
        return "C"
    return "B"


def required_threat_ids(task) -> list[str]:
    if task_tier(task["risk"]) != "A":
        return []
    stored = task["threats"]
    if isinstance(stored, str):
        try:
            stored = json.loads(stored)
        except json.JSONDecodeError as exc:
            raise Conflict("task threats are not valid JSON") from exc
    if not stored:
        return checklist_ids()
    return parse_threat_ids(stored)


def _valid_entry(value) -> bool:
    if not isinstance(value, str):
        return False
    match = _NA_RE.match(value)
    if match:
        return bool(match.group(1).strip())
    match = _MITIGATED_RE.match(value)
    return bool(match and match.group(1).strip() and match.group(3).strip())


def validate_threat_map(mapping, required_ids) -> None:
    required = parse_threat_ids(required_ids) if required_ids else []
    if mapping is None:
        raise InvalidThreatMap("threat_map missing required entries: "
                               + ", ".join(required))
    if not isinstance(mapping, dict):
        raise InvalidThreatMap("threat_map must be an object")

    missing = []
    for tid in required:
        value = mapping.get(tid)
        if (tid not in mapping or value is None
                or (isinstance(value, str) and not value.strip())):
            missing.append(tid)
    if missing:
        raise InvalidThreatMap("threat_map missing required entries: "
                               + ", ".join(missing))

    known = set(checklist_ids())
    unknown = [key for key in mapping if key not in known]
    if unknown:
        raise InvalidThreatMap(
            "unknown threat id(s): " + ", ".join(map(str, unknown)))
    for tid, value in mapping.items():
        if not _valid_entry(value):
            raise InvalidThreatMap(f"bad threat_map format for {tid}")
