"""Parse and classify structured role output (spec §6.2, §6.4).

A role attempt ends with one strict JSON object as its final answer;
anything around it (prose, fenced code, progress notes) is noise.
`parse_output` extracts the *final* JSON object candidate in the text
and validates it against the bundled schema for the role:

    worker -> worker_report   critic -> critic_verdict
    pm     -> plan            architect -> plan

    r = outputs.parse_output("worker", text)
    if r.ok:
        r = r.expect(task_id="T-save", task_revision="T-save-r2")

Result.error is None on success or one of:

    empty             no output text at all
    not_json          no usable final JSON object: none found, or the
                      last candidate is malformed or truncated. Every
                      top-level '{' outside an already-consumed
                      candidate opens a new one — there is no "looks
                      like JSON" prefilter, so a trailing {'a': 'b'} or
                      {not_json} is a malformed candidate, not prose.
                      The LAST candidate is authoritative — an earlier
                      complete object never substitutes for it, a '{'
                      inside a failed candidate is never accepted as a
                      nested fragment, and non-JSON constants (NaN,
                      Infinity) are rejected.
    schema_invalid    final object found but failed the role schema
    binding_mismatch  valid doc bound to a different subject; produced by
                      Result.expect, never by parse_output alone

Callers verify task binding through `Result.expect(**fields)` so
`parse_output` keeps its required (role, text) signature while the
subject binding stays checkable.

`classify_failure(result, log_text)` decides whether a failed attempt
consumes its budget. It returns one of quota, auth, model, timeout,
infra, killed, unknown or incorrect_result — evidenced provider-side
causes return counts_against_budget=False; an unusable, misbound,
unexplained or unconfirmed failure counts against the budget.
"""

import errno
import json
import os
import re
import signal
import stat
from dataclasses import dataclass, replace

from . import schemas

ROLE_SCHEMAS = {
    "pm": "plan",
    "architect": "plan",
    "worker": "worker_report",
    "critic": "critic_verdict",
}

EMPTY = "empty"
NOT_JSON = "not_json"
SCHEMA_INVALID = "schema_invalid"
BINDING_MISMATCH = "binding_mismatch"
ERRORS = frozenset({EMPTY, NOT_JSON, SCHEMA_INVALID, BINDING_MISMATCH})

# fields a caller may compare through Result.expect; the spec binds every
# role artifact to an explicit subject and revision
_BINDING_KEYS = {
    "plan": ("project_id", "goal_revision"),
    "worker_report": ("project_id", "task_id", "task_revision",
                      "attempt_id", "candidate_sha"),
    "critic_verdict": ("project_id", "review_job_id", "gate",
                       "subject_revision", "criteria_revision",
                       "base_sha", "candidate_sha"),
}

_BLOCKING_SEVERITIES = ("P1", "P2")

# Coordinator-read worker report channel (M27C/D-290, D-291): a fixed file
# in the attempt inbox, never worker stdout. Strict JSON string values are
# scanned at every depth for the D-268/D-291 key shapes; D-293 also scans
# property names not declared anywhere in the worker-report schema.
# matching content is refused whole rather than redacted because the report
# itself is authority-bearing structured output.
WORKER_REPORT_MAX_BYTES = 64 * 1024
WORKER_REPORT_SECRET_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:"
    r"sk[-_][a-z0-9_-]{16,}"
    r"|gh[pousr]_[a-z0-9]{20,}"
    r"|github_pat_"
    r"|xox[abposr]-"
    r"|(?:akia|asia)[a-z0-9]{16}"
    r"|eyj[a-z0-9_-]{10,}\."
    r"|glpat-[a-z0-9_-]{16,}"
    r"|-----begin"
    r")",
    re.IGNORECASE,
)
WORKER_REPORT_CHANNEL = "scopepilot-worker-report/v1"


def _declared_report_names():
    names = set()
    stack = [schemas.load_schema("worker_report")]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            names.update(node.get("properties", {}))
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)
    return frozenset(names)


_REPORT_DECLARED_NAMES = _declared_report_names()


class _SecretFound(Exception):
    pass


def worker_report_channel_log(report_error=None):
    """Coordinator-generated evidence token for the report channel.

    LocalRunner must not read worker logs, so it uses the existing log slot
    for this fixed non-provider token; it carries no worker-controlled bytes.
    """
    return (WORKER_REPORT_CHANNEL + ":" + report_error
            if report_error else WORKER_REPORT_CHANNEL)


def _string_has_secret_shape(text, canary_lower):
    if WORKER_REPORT_SECRET_RE.search(text):
        return True
    if canary_lower:
        low = text.lower()
        for value in canary_lower:
            if value in low:
                return True
    return False


def _value_has_secret_shape(node, canary_lower):
    stack = [node]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            if _string_has_secret_shape(cur, canary_lower):
                return True
        elif isinstance(cur, list):
            stack.extend(cur)
        elif isinstance(cur, dict):
            stack.extend(cur.values())
    return False


def _decode_json_escapes(text):
    """Best-effort single-pass decoder for JSON string escape sequences.

    Used only when strict ``json.loads`` rejects non-strict/malformed report
    text so ``\\uXXXX`` (including UTF-16 surrogate pairs) and ``\\/`` escapes
    cannot hide D-291 secret shapes inside prefix/suffix/truncated payloads.
    """
    out = []
    i = 0
    n = len(text)
    simple = {
        '"': '"',
        "\\": "\\",
        "/": "/",
        "b": "\b",
        "f": "\f",
        "n": "\n",
        "r": "\r",
        "t": "\t",
    }
    while i < n:
        ch = text[i]
        if ch != "\\" or i + 1 >= n:
            out.append(ch)
            i += 1
            continue
        nxt = text[i + 1]
        if nxt in simple:
            out.append(simple[nxt])
            i += 2
            continue
        if nxt == "u" and i + 6 <= n:
            hex4 = text[i + 2:i + 6]
            try:
                code = int(hex4, 16)
            except ValueError:
                out.append(ch)
                i += 1
                continue
            if 0xD800 <= code <= 0xDBFF and i + 12 <= n and text[i + 6:i + 8] == "\\u":
                low_hex = text[i + 8:i + 12]
                try:
                    low = int(low_hex, 16)
                except ValueError:
                    low = -1
                if 0xDC00 <= low <= 0xDFFF:
                    cp = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00)
                    out.append(chr(cp))
                    i += 12
                    continue
            out.append("\ufffd" if 0xD800 <= code <= 0xDFFF else chr(code))
            i += 6
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def worker_report_secret_shaped(text, *, canary_values=()):
    """True when strict JSON string values carry a D-291 key shape.

    Names declared in the worker-report schema are exempt; other names are
    scanned under D-293 because free-form maps can be stored in a submission.
    When ``text`` is not valid strict JSON, scans both raw ``text`` and
    JSON-escape-decoded ``text`` for the same key shapes so malformed,
    prefixed/suffixed, or truncated escaped-secret payloads are still refused.
    """
    if not isinstance(text, str):
        return False
    canary_lower = tuple(
        v.lower() for v in (canary_values or ())
        if isinstance(v, str) and v)

    def _pairs_hook(pairs):
        # Inspect every pair value before dict() collapses duplicate keys;
        # nested dicts have already been checked bottom-up.
        for key, v in pairs:
            if (key not in _REPORT_DECLARED_NAMES
                    and _string_has_secret_shape(key, canary_lower)):
                raise _SecretFound()
            if isinstance(v, (str, list)) and _value_has_secret_shape(
                    v, canary_lower):
                raise _SecretFound()
        return dict(pairs)

    try:
        doc = json.loads(
            text, parse_constant=_reject_constant,
            object_pairs_hook=_pairs_hook)
    except _SecretFound:
        return True
    except (ValueError, RecursionError):
        if _string_has_secret_shape(text, canary_lower):
            return True
        return _string_has_secret_shape(
            _decode_json_escapes(text), canary_lower)
    if not isinstance(doc, dict):
        return _value_has_secret_shape(doc, canary_lower)
    return False


def _strict_worker_report_dict(text, *, canary_values=()):
    """Verify report-channel text is secret-free and ONE strict JSON object.

    Returns ``(doc, None)`` when valid strict JSON object with no secret
    shapes, or ``(None, reason)`` where reason is ``secret-shaped`` or
    ``unparsable`` (empty/non-strict/non-object). Secret scanning always runs
    before any strictness error so escaped secrets in malformed inputs are
    classified as ``secret-shaped`` and never echoed.
    """
    if worker_report_secret_shaped(text, canary_values=canary_values):
        return None, "secret-shaped"
    if not isinstance(text, str) or not text.strip():
        return None, "unparsable: Empty at 0"
    try:
        doc = json.loads(text, parse_constant=_reject_constant)
    except (ValueError, RecursionError) as e: return None, f"unparsable: {type(e).__name__} at {getattr(e, 'pos', 'unknown')}"
    if not isinstance(doc, dict):
        return None, "unparsable: NotObject at 0"
    return doc, None


def parse_worker_report(text, *, canary_values=()):
    """Parse report-channel content requiring the ENTIRE input to be one
    strict JSON object and scanning all decoded string values per D-291
    before returning any parsed document or error detail."""
    schema = ROLE_SCHEMAS["worker"]
    if not isinstance(text, str) or not text.strip():
        if isinstance(text, str) and worker_report_secret_shaped(
                text, canary_values=canary_values):
            return Result("worker", schema, error=NOT_JSON,
                          detail="secret-shaped")
        return Result("worker", schema, error=EMPTY, detail="no output")
    doc, err = _strict_worker_report_dict(text, canary_values=canary_values)
    if err == "secret-shaped":
        return Result("worker", schema, error=NOT_JSON,
                      detail="secret-shaped")
    if err is not None:
        return Result("worker", schema, error=NOT_JSON,
                      detail="report must be one strict JSON object")
    try:
        validated = schemas.validate(schema, doc)
    except schemas.ValidationError as e:
        return Result("worker", schema, error=SCHEMA_INVALID,
                      detail=str(e), doc=doc)
    return Result("worker", schema, doc=validated)


def read_worker_report(path, *, canary_values=(),
                       max_bytes=WORKER_REPORT_MAX_BYTES):
    """Read the fixed worker-report file under the T1/T2 constraints.

    Returns ``(text, None)`` on success or ``(None, reason)`` with reason
    one of missing|not-regular|oversize|secret-shaped|unreadable|unparsable.
    The path is opened with O_NOFOLLOW and validated by fstat before a
    bounded read. The entire payload must be one strict JSON object and pass
    D-291 secret scanning; rejected content is never returned, stored or
    logged by the coordinator.
    """
    # O_NONBLOCK matters for hostile FIFOs: the regular-file fstat check
    # happens only after open, and a blocking FIFO open would otherwise hang
    # collection before the file type is known.
    flags = (os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
             | getattr(os, "O_NONBLOCK", 0))
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return None, "missing"
    except OSError as e:
        if e.errno == errno.ELOOP:
            return None, "not-regular"
        return None, "unreadable"
    try:
        try:
            st = os.fstat(fd)
        except OSError:
            return None, "unreadable"
        if not stat.S_ISREG(st.st_mode):
            return None, "not-regular"
        if st.st_size > max_bytes:
            return None, "oversize"
        chunks = []
        total = 0
        while total <= max_bytes:
            try:
                chunk = os.read(fd, min(8192, max_bytes + 1 - total))
            except OSError:
                return None, "unreadable"
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        data = b"".join(chunks)
    finally:
        os.close(fd)
    if len(data) > max_bytes:
        return None, "oversize"
    try:
        text = data.decode("utf-8", "strict")
    except UnicodeDecodeError:
        fallback = data.decode("utf-8", "replace")
        if worker_report_secret_shaped(fallback, canary_values=canary_values):
            return None, "secret-shaped"
        return None, "unparsable: UnicodeDecodeError at unknown"
    _doc, err = _strict_worker_report_dict(text, canary_values=canary_values)
    if err is not None:
        return None, err
    return text, None


@dataclass(frozen=True)
class Result:
    """Outcome of parse_output / Result.expect.

    On success `doc` is the validated document with schema defaults
    applied (e.g. a critic finding without severity carries P2, one
    without status is open). On schema_invalid/binding_mismatch `doc`
    is the parsed but rejected document, kept for diagnostics; on
    empty/not_json it is None.
    """
    role: str
    schema: str
    error: str | None = None
    detail: str = ""
    doc: dict | None = None

    @property
    def ok(self):
        return self.error is None

    def binding(self):
        """The doc's subject-binding fields for this role's schema.
        Declared keys absent from the doc appear as None."""
        doc = self.doc or {}
        return {k: doc.get(k) for k in _BINDING_KEYS.get(self.schema, ())}

    def expect(self, **fields):
        """Verify the task/subject binding declared in the doc.

        Returns self when every expected field equals the bound value.
        Otherwise returns a copy with error "binding_mismatch": a bound
        value that differs, or an expected key that is not a binding
        field for this schema, is a mismatch. A failed result is
        returned unchanged."""
        if not self.ok:
            return self
        bound = self.binding()
        bad = []
        for key, want in fields.items():
            if key not in bound:
                bad.append(f"{key}: not a binding field for {self.schema}")
            elif bound[key] != want:
                bad.append(f"{key}: expected {want!r}, got {bound[key]!r}")
        if not bad:
            return self
        return replace(self, error=BINDING_MISMATCH, detail="; ".join(bad))

    def blocking_findings(self):
        """Open findings that hold the gate (critic verdicts only).

        Severity P1/P2 blocks, P3 is advisory, and a finding blocks only
        while open — a later verdict clears it with status "resolved".
        Validation already fills a missing severity with P2 and a
        missing status with open, so an unstated finding blocks.
        """
        if not self.ok or self.schema != "critic_verdict":
            return []
        return [f for f in self.doc.get("findings") or []
                if f.get("severity", "P2") in _BLOCKING_SEVERITIES
                and f.get("status", "open") == "open"]


def parse_output(role, text):
    """Extract the final strict JSON object from role output `text` and
    validate it against the role's bundled schema. Never raises for bad
    output; raises schemas.ValidationError for an unknown role."""
    schema = ROLE_SCHEMAS.get(role)
    if schema is None:
        raise schemas.ValidationError(f"no output schema for role {role!r}")
    if not text or not text.strip():
        return Result(role, schema, error=EMPTY, detail="no output")
    doc, problem = _final_object(text)
    if problem:
        return Result(role, schema, error=NOT_JSON,
                      detail=f"final JSON object is {problem}")
    if doc is None:
        return Result(role, schema, error=NOT_JSON,
                      detail="no JSON object in output")
    try:
        validated = schemas.validate(schema, doc)
    except schemas.ValidationError as e:
        return Result(role, schema, error=SCHEMA_INVALID,
                      detail=str(e), doc=doc)
    return Result(role, schema, doc=validated)


def _reject_constant(value):
    raise ValueError(f"non-JSON constant {value}")


def _final_object(text):
    """Scan top-level object candidates; return (last_doc, problem).

    Every '{' not inside an already-consumed candidate opens a new one.
    A parsed candidate is consumed whole, so nested braces never
    double-count. A failed candidate is skipped at its balanced close,
    so a valid object nested inside it is never accepted as a fragment;
    one that never balances is a truncated tail. The last candidate
    decides: (doc, None) when it parses, (None, "malformed"|"truncated")
    when it does not — an earlier complete object is not returned in
    its place.
    """
    dec = json.JSONDecoder(parse_constant=_reject_constant)
    doc = None
    problem = None
    i = 0
    while True:
        i = text.find("{", i)
        if i < 0:
            break
        try:
            doc, i = dec.raw_decode(text, i)
            problem = None
        except ValueError:
            close = _object_extent(text, i)
            if close is None:
                # a stray apostrophe can look like a string opener and
                # hide the real close (e.g. {don't}); retry honoring
                # '"' only before declaring the tail truncated
                close = _object_extent(text, i, single=False)
            if close is None:
                return None, "truncated"
            doc, problem, i = None, "malformed", close
    return doc, problem


def _object_extent(text, i, single=True):
    """Index just past the '}' balancing the '{' at i, honoring string
    literals and escapes; None when the braces never balance.

    With `single`, "'" also delimits a string, so python-dict tails
    like {'a': '}'} do not close early."""
    depth = 0
    quote = None
    esc = False
    for j in range(i, len(text)):
        c = text[j]
        if quote:
            if esc:
                esc = False
            elif c == "\\":
                esc = True
            elif c == quote:
                quote = None
        elif c == '"' or (single and c == "'"):
            quote = c
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return j + 1
    return None


@dataclass(frozen=True)
class Failure:
    """How a failed attempt is charged.

    error_class is quota|auth|model|timeout|infra|killed|unknown|
    incorrect_result — never "other". Provider-side classes are
    transient for the task (counts_against_budget=False); an unexplained
    or unconfirmed failure counts against the budget so it cannot retry
    forever.
    """
    error_class: str
    counts_against_budget: bool
    evidence: str


# heuristic backend-log signatures; revisit when the pinned acpx adapter
# documents its real status/error format (§6.2)
_LOG_SIGNATURES = (
    ("quota", (
        r"rate.?limit", r"\b429\b", r"too many requests",
        r"usage.?limit", r"insufficient.?quota",
        r"quota.{0,10}(exceeded|exhausted|limit)",
        r"out of (tokens|credit|quota)",
    )),
    ("auth", (
        r"\b401\b", r"\b403\b", r"unauthori[sz]ed", r"forbidden",
        r"authenticat", r"invalid (api )?key", r"permission denied",
        r"access denied", r"not logged in",
    )),
    ("model", (
        r"unknown model", r"no such model", r"invalid model",
        r"model.{0,30}(not found|not supported|unavailable"
        r"|does not exist)", r"model.{0,20}overloaded",
    )),
    ("timeout", (
        r"timed out", r"timeout", r"time-out", r"deadline exceeded",
        r"etimedout",
    )),
    ("infra", (
        r"econn(refused|reset|aborted)", r"connection (refused|reset|closed)",
        r"network (error|unreachable)", r"no route to host",
        r"\b50[234]\b", r"bad gateway", r"service unavailable",
        r"broken pipe", r"temporary failure",
    )),
)


def classify_failure(result, log_text, *, exit_code=None, exit_signal=None):
    """Classify a failed attempt and decide whether it consumes budget.

    `result` is the parse_output Result (or None when no output was
    captured); `log_text` is the backend/adapter log, not the role
    output itself (`None` means unavailable evidence; `""` means a
    known-empty log). A valid-but-misbound artifact is always
    incorrect_result — log noise cannot excuse it. Otherwise an
    evidenced provider-side cause wins over output shape and does not
    count against the budget; an unusable artifact or an unexplained
    failure is incorrect_result and counts.
    """
    if result is not None and result.error == BINDING_MISMATCH:
        return Failure("incorrect_result", True,
                       "output binds a different subject")
    if (type(exit_code) is int and exit_code == 0
            and isinstance(log_text, str)
            and log_text.startswith(WORKER_REPORT_CHANNEL)
            and (result is None or result.error is not None)):
        report_error = ""
        if log_text.startswith(WORKER_REPORT_CHANNEL + ":"):
            report_error = log_text.split(":", 1)[1]
        if result is None or result.error == EMPTY:
            if report_error == "unparsable" or report_error.startswith("unparsable:"):
                return Failure("incorrect_result", True,
                               "worker report " + (report_error if ':' in report_error else "unparsable: Unknown at unknown"))
            if report_error:
                return Failure("incorrect_result", True,
                               "worker report " + report_error)
            return Failure("incorrect_result", True,
                           "worker report unparsable: no output")
        if result.error == NOT_JSON and result.detail == "secret-shaped":
            return Failure("incorrect_result", True,
                           "worker report secret-shaped")
        detail = ("Unknown at unknown" if result.error == NOT_JSON
                  else "invalid schema")
        return Failure("incorrect_result", True,
                       f"worker report unparsable: {detail}")
    if log_text is None:
        return Failure("unknown", True, "unavailable backend log")
    if not exit_signal and type(exit_code) is int and exit_code < 0:
        try:
            exit_signal = signal.Signals(-exit_code).name
        except ValueError:
            exit_signal = f"SIG{-exit_code}"
    if str(log_text) == "":
        if exit_signal:
            return Failure("killed", False,
                           f"terminated by {exit_signal} with an empty log")
        return Failure("unknown", True, "empty backend log")
    if not str(log_text).strip():
        return Failure("unknown", True, "whitespace-only backend log")
    if type(exit_code) is not int:
        return Failure("unknown", True,
                       "missing or non-integer exit status")
    hit = _log_class(log_text)
    if hit:
        cls, pat = hit
        if cls != "quota" or exit_code != 0:
            return Failure(cls, False, f"backend log matches /{pat}/")
    if result is not None and result.error is not None:
        return Failure("incorrect_result", True,
                       f"unusable role output ({result.error})")
    return Failure("incorrect_result", True, "no failure signature found")


def _log_class(log_text):
    if not log_text:
        return None
    for cls, patterns in _LOG_SIGNATURES:
        for pat in patterns:
            if re.search(pat, log_text, re.I):
                return cls, pat
    return None
