"""Provider quota probes (M4 AC-4).

probe() runs a configured argv once with shell=False, classifies the
result as available|quota|auth|unknown, extracts an optional reset time,
and records quota/auth outcomes via accounts.set_health.
"""
import re
import subprocess
from dataclasses import dataclass
from datetime import datetime, timezone

from . import accounts

AVAILABLE = "available"
QUOTA = "quota"
AUTH = "auth"
UNKNOWN = "unknown"
OUTCOMES = frozenset({AVAILABLE, QUOTA, AUTH, UNKNOWN})
DEFAULT_COOLDOWN_S = 3600

_RESULT_KEYS = ("outcome", "account_id", "exit_code", "reset_at",
                "cooldown_until", "output")


@dataclass(frozen=True, eq=False)
class ProbeResult:
    account_id: str
    outcome: str
    exit_code: int | None
    reset_at: float | None = None
    output: str = ""

    @property
    def cooldown_until(self):
        return self.reset_at

    def __eq__(self, other):
        if isinstance(other, str):
            return self.outcome == other
        if isinstance(other, ProbeResult):
            return (self.account_id, self.outcome, self.exit_code,
                    self.reset_at, self.output) == (
                    other.account_id, other.outcome, other.exit_code,
                    other.reset_at, other.output)
        return NotImplemented

    def __hash__(self):
        return hash((self.account_id, self.outcome, self.exit_code,
                     self.reset_at, self.output))

    def __getitem__(self, key):
        if key not in _RESULT_KEYS:
            raise KeyError(key)
        return getattr(self, key)

    def get(self, key, default=None):
        try:
            return self[key]
        except KeyError:
            return default


# heuristic probe-output signatures; revisit when the pinned acpx adapter
# documents its real quota/auth status format
_QUOTA_PATTERNS = (
    r"rate[-_ ]?limit",
    r"\b429\b",
    r"too many requests",
    r"usage[-_ ]?limit",
    r"insufficient[-_ ]?quota",
    r"quota.{0,20}(exceeded|exhausted|limit|reached|blocked)",
    r"out of (tokens?|credits?|quota)",
    r"weekly (cap|limit|allowance)",
    r"cooldown",
    r"try again in \d+",
    r"retry[-_ ]?after",
)

_AUTH_PATTERNS = (
    r"\b401\b",
    r"\b403\b",
    r"unauthori[sz]ed",
    r"forbidden",
    r"authentication (failed|error|required|expired)",
    r"auth(entication)?[-_ ]?(error|failed|expired)",
    r"invalid (api[-_ ]?)?(key|token|credentials)",
    r"expired (token|key|session|login|credentials)",
    r"login (required|expired)",
    r"not logged in",
    r"permission denied",
    r"access denied",
    r"re-?auth",
)

_UNITS = {"s": 1, "sec": 1, "secs": 1, "second": 1, "seconds": 1,
          "m": 60, "min": 60, "mins": 60, "minute": 60, "minutes": 60,
          "h": 3600, "hr": 3600, "hrs": 3600, "hour": 3600, "hours": 3600}

_ISO_PAT = re.compile(
    r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?"
    r"(?:Z|[+-]\d{2}:?\d{2})?")

_ABS_PAT = re.compile(
    r"(?:reset_at|reset_time|cooldown_until|until|resets?)"
    r"(?:\s+at)?\s*[:=]?\s*(\d+(?:\.\d+)?)", re.I)

_REL_PATTERNS = tuple(re.compile(p, re.I) for p in (
    r"retry[-_ ]?after\s*[:=]?\s*(\d+(?:\.\d+)?)\s*"
    r"(seconds?|secs?|minutes?|mins?|hours?|hrs?|[smh])?\b",
    r"(?:resets?|try again|available|cooldown)\s+(?:in|after)\s+"
    r"(\d+(?:\.\d+)?)\s*"
    r"(seconds?|secs?|minutes?|mins?|hours?|hrs?|[smh])?\b",
))


def _matches(patterns, output):
    return any(re.search(p, output, re.I) for p in patterns)


def _classify(exit_code, output):
    if _matches(_QUOTA_PATTERNS, output):
        return QUOTA
    if _matches(_AUTH_PATTERNS, output):
        return AUTH
    if exit_code == 0:
        return AVAILABLE
    return UNKNOWN


def _text(chunk):
    if chunk is None:
        return ""
    if isinstance(chunk, bytes):
        return chunk.decode("utf-8", "replace")
    return chunk


def parse_reset_time(output, now):
    """Extract a reset timestamp from probe output.

    Returns an absolute timestamp > now, or None. Handles ISO-8601
    datetimes, relative durations ("retry-after: 120", "resets in 5m")
    and absolute epoch values ("reset_at=1900").
    """
    if not output:
        return None
    for m in _ISO_PAT.finditer(output):
        try:
            ts = datetime.fromisoformat(m.group(0).replace("Z", "+00:00"))
        except ValueError:
            continue
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        if ts.timestamp() > now:
            return ts.timestamp()
    for pat in _REL_PATTERNS:
        m = pat.search(output)
        if m:
            unit = (m.group(2) or "s").lower()
            return float(now) + float(m.group(1)) * _UNITS.get(unit, 1)
    for m in _ABS_PAT.finditer(output):
        # skip numbers that are part of a date/time (e.g. "at 2026-11-28")
        if m.end() < len(output) and output[m.end()] in "-:":
            continue
        val = float(m.group(1))
        if val > now:
            return val
    return None


def probe(conn, account_id, argv, *, now, timeout_s=60):
    """Run the provider probe argv once (no shell, no retry) and update
    account health: quota -> cooldown, auth -> expired. Unknown and
    available leave the account row untouched."""
    if isinstance(argv, (str, bytes)) or not argv:
        raise ValueError("argv must be a non-empty sequence of strings")
    argv = list(argv)
    if not all(isinstance(a, str) for a in argv):
        raise ValueError("argv must be a non-empty sequence of strings")
    try:
        proc = subprocess.run(argv, shell=False, capture_output=True,
                              text=True, timeout=timeout_s, check=False)
    except subprocess.TimeoutExpired as e:
        output = _text(e.stdout) + _text(e.stderr)
        output += f"probe timed out after {timeout_s}s"
        return ProbeResult(account_id=account_id, outcome=UNKNOWN,
                           exit_code=None, output=output)
    except OSError as e:
        return ProbeResult(account_id=account_id, outcome=UNKNOWN,
                           exit_code=None,
                           output=f"probe failed to execute: {e}")
    output = _text(proc.stdout) + _text(proc.stderr)
    outcome = _classify(proc.returncode, output)
    reset_at = None
    if outcome == QUOTA:
        reset = parse_reset_time(output, now)
        reset_at = (float(reset) if reset is not None and reset > now
                    else float(now) + DEFAULT_COOLDOWN_S)
        accounts.set_health(conn, account_id, "cooldown",
                            cooldown_until=reset_at, now=now)
    elif outcome == AUTH:
        accounts.set_health(conn, account_id, "expired",
                            cooldown_until=None, now=now)
    return ProbeResult(account_id=account_id, outcome=outcome,
                       exit_code=proc.returncode, reset_at=reset_at,
                       output=output)
