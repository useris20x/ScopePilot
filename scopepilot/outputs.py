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

import json
import re
import signal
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
