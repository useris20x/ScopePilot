"""M23-F3 (AC-F3, D-249): capture-time provider rate-limit classification.

AC-F3:
- Capture-time bounded stderr classifier recognizes case-insensitive
  ``rate limit``, ``rate-limit``, ``ratelimit``, ``429``, ``quota exceeded``,
  and ``too many requests`` without broadening to auth errors.
- Secrecy is preserved: no raw stderr beyond the existing bounded sanitized tail
  and no reads of worker logs or auth files.
- Fake-provider canary integration through ``_run_d233_w3_flow`` writes a
  structured outcome file with ``rate_limited=true`` and stops promptly with no
  further stages.
"""

import contextlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

from scopepilot.cli import main as cli_main
from scopepilot.runners import (
    LOCAL_PROVIDER_DIAG_SCHEMA,
    LocalRunner,
    _LOCAL_CAPTURE_QUOTA_PATTERNS,
    _classify_local_capture_stderr,
    _normalize_local_provider_diag,
    _sanitize_err_line,
)
import test_m16_live_worker as live_harness


_WORKER_PYTHON = live_harness._WORKER_PYTHON
_REQUIRES_SCOPE = pytest.mark.skipif(
    not shutil.which("bwrap")
    or not shutil.which("systemd-run")
    or not shutil.which("systemctl")
    or not os.path.exists("/sys/fs/cgroup/cgroup.controllers"),
    reason="real diagnostic/canary integration requires bwrap and cgroup v2 user scopes",
)


def _packet(tmp_path, attempt_id, launcher):
    workdir = tmp_path / f"work-{attempt_id}"
    workdir.mkdir(exist_ok=True)
    inbox = tmp_path / f"inbox-{attempt_id}"
    inbox.mkdir(exist_ok=True)
    home = inbox / "home"
    home.mkdir(exist_ok=True)
    return {
        "account_id": "test-local",
        "inbox": str(inbox),
        "catalog": {
            "agent_id": "manual",
            "manual": True,
            "env": {"HOME": str(home)},
            "sandbox_rw_paths": [],
            "models": {},
        },
        "attempt_id": attempt_id,
        "task_id": "t-f3",
        "task_revision": 1,
        "project_id": "p-f3",
        "base_sha": "0" * 40,
        "allowed_paths": [],
        "cwd": str(workdir),
        "launcher": launcher,
    }


def _wait_terminal(runner, handle, timeout=15.0):
    deadline = time.monotonic() + timeout
    observations = []
    while time.monotonic() < deadline:
        observation = runner.inspect(handle)
        observations.append(observation)
        status = observation["status"]
        if status != "running" and not (
                status == "unknown" and observation.get("provisional") is True):
            return observation, observations
        time.sleep(0.03)
    pytest.fail(f"timed out waiting for terminal observation: {observations!r}")


def _cleanup_attempt(runner, handle):
    try:
        observation = runner.inspect(handle)
        if observation["status"] == "running" or observation.get("provisional") is True:
            runner.cancel(handle)
    except Exception:
        pass


@pytest.mark.unit
@pytest.mark.parametrize("observations", [
    [{"status": "running"}, {"status": "unknown", "provisional": True},
     {"status": "exited"}],
    [{"status": "unknown", "provisional": True},
     {"status": "unknown", "reason": "ambiguous scope"}],
    [{"status": "unknown"}],
])
def test_wait_terminal_distinguishes_provisional_unknown(observations):
    class Runner:
        def inspect(self, handle):
            return next(results)

    results = iter(observations)
    result, history = _wait_terminal(Runner(), "handle")
    assert result == observations[-1]
    assert history == observations


@pytest.mark.unit
def test_wait_terminal_times_out_with_provisional_evidence(monkeypatch):
    class Runner:
        def inspect(self, handle):
            return {"status": "unknown", "provisional": True}

    ticks = iter([0.0, 0.0, 1.0])
    monkeypatch.setattr(time, "monotonic", lambda: next(ticks))
    monkeypatch.setattr(time, "sleep", lambda _: None)
    with pytest.raises(pytest.fail.Exception, match="provisional.*True"):
        _wait_terminal(Runner(), "handle", timeout=1.0)


@pytest.mark.unit
@pytest.mark.parametrize("stderr_text", [
    "rate limit reached",
    "Rate Limit Exceeded",
    "RATE  LIMIT\tACTIVE",
    "rate-limit exceeded",
    "Provider Rate-Limit hit",
    "RATE-LIMIT",
    "ratelimit hit",
    "RateLimitError",
    "RATELIMIT",
    "429",
    "HTTP 429",
    "http/429 error",
    "429 Too Many Requests",
    "quota exceeded",
    "Quota Exceeded",
    "QUOTA EXCEEDED",
    "quota-exceeded",
    "quota_exceeded",
    "quota for free tier models has been exceeded",
    "exceeded quota",
    "too many requests",
    "Too Many Requests",
    "TOO MANY REQUESTS",
    "too-many-requests",
    "too_many_requests",
    "too  many  requests",
    "\x1b[31mrate\x1b[0m \x1b[31mlimit\x1b[0m",
    "\x1b[31m429\x1b[0m",
])
def test_ac_f3_unit_capture_classifier_recognizes_rate_limit_variants(stderr_text):
    """AC-F3 unit: capture-time classifier recognizes all required rate-limit
    phrases case-insensitively, including common separator and code shapes."""
    res = _classify_local_capture_stderr(stderr_text, exit_code=1)
    assert res["outcome"] == "quota"
    assert res["rate_limited"] is True
    assert res["auth_classification"] == "no-auth-evidence"

    # Also verify raw pattern list passed to the isolated supervisor matches.
    stripped = re.sub(r"\x1b\[[0-9;?]*[ -/]*[@-~]", "", stderr_text)
    compiled = [re.compile(p, re.I) for p in _LOCAL_CAPTURE_QUOTA_PATTERNS]
    assert any(p.search(stripped) for p in compiled)


@pytest.mark.unit
@pytest.mark.parametrize(("stderr_text", "exit_code", "expected_outcome", "expected_auth"), [
    ("HTTP 401 Unauthorized", 1, "auth", "auth"),
    ("HTTP 403 Forbidden", 1, "auth", "auth"),
    ("authentication failed: invalid api key SECRET", 3, "auth", "auth"),
    ("expired token; login required", 1, "auth", "auth"),
    ("permission denied", 1, "auth", "auth"),
    ("access denied", 1, "auth", "auth"),
    ("not logged in; please re-auth", 1, "auth", "auth"),
    ("authentication failed (request_id=388a429f4fa7)", 1, "auth", "auth"),
    ("authentication failed after 429ms", 1, "auth", "auth"),
    ("model unavailable", 1, "unknown", "no-auth-evidence"),
    ("exit status 14290", 1, "unknown", "no-auth-evidence"),
    ("HTTP429", 1, "unknown", "no-auth-evidence"),
    ("status_429", 1, "unknown", "no-auth-evidence"),
    ("error_429", 1, "unknown", "no-auth-evidence"),
    ("err429", 1, "unknown", "no-auth-evidence"),
    ("code429", 1, "unknown", "no-auth-evidence"),
    ("429_error", 1, "unknown", "no-auth-evidence"),
    ("429error", 1, "unknown", "no-auth-evidence"),
    ("", 0, "available", "no-auth-evidence"),
])
def test_ac_f3_unit_capture_classifier_does_not_broaden_to_auth_or_unrelated_errors(
        stderr_text, exit_code, expected_outcome, expected_auth):
    """AC-F3 unit: capture-time rate-limit patterns never broaden to auth errors,
    hex IDs/latencies containing 429, or unrelated unavailable/nonzero failures."""
    res = _classify_local_capture_stderr(stderr_text, exit_code=exit_code)
    assert res["outcome"] == expected_outcome
    assert res["rate_limited"] is False
    assert res["auth_classification"] == expected_auth


@pytest.mark.unit
def test_ac_f3_unit_secrecy_and_normalization_fail_closed(tmp_path):
    """AC-F3 unit secrecy: existing allowlist sanitizer never leaks raw stderr
    secrets alongside rate-limit phrases, and normalization fails closed when
    input_source is unavailable."""
    secret = "AC_F3_UNIT_SECRET_DO_NOT_LEAK"
    for phrase in (
        f"Rate Limit {secret}",
        f"Rate-Limit {secret}",
        f"RateLimit {secret}",
        f"HTTP 429 {secret}",
        f"Quota Exceeded {secret}",
        f"Too Many Requests {secret}",
    ):
        clean = _sanitize_err_line(phrase)
        assert secret not in clean
        assert clean.endswith("<redacted>")
        assert len(clean) <= 2000
    assert _sanitize_err_line(f"Quota Exceeded {secret}") == "<redacted>"
    assert _sanitize_err_line(f"Too Many Requests {secret}") == "<redacted>"

    norm = _normalize_local_provider_diag(
        {
            "schema": LOCAL_PROVIDER_DIAG_SCHEMA,
            "attempt_id": "att-f3-norm",
            "state": "exited",
            "provider_exit_code": 1,
            "quota_classifier": {
                "outcome": "quota",
                "rate_limited": True,
                "input_source": "unavailable",
            },
            "auth_classification": "no-auth-evidence",
            "startup_classification": "exited-error",
            "stderr_tail_sanitized": [f"rate-limit {secret}"],
        },
        attempt_id="att-f3-norm",
        path=str(tmp_path / "diag.json"),
    )
    assert norm["quota_classifier"]["outcome"] == "unknown"
    assert norm["quota_classifier"]["rate_limited"] is False
    assert secret not in json.dumps(norm)
    assert norm["stderr_tail_sanitized"] == ["rate-limit <redacted>"]


@pytest.mark.integration
@_REQUIRES_SCOPE
@pytest.mark.parametrize(
    ("label", "stderr_expr", "exit_code", "expected_outcome", "expected_rate_limited", "expected_auth"),
    [
        ("rate-space", "print('RATE LIMIT HIT ' + secret, file=sys.stderr)", 1, "quota", True, "no-auth-evidence"),
        ("rate-hyphen", "print('Provider Rate-Limit ' + secret, file=sys.stderr)", 1, "quota", True, "no-auth-evidence"),
        ("ratelimit", "print('RateLimitError ' + secret, file=sys.stderr)", 1, "quota", True, "no-auth-evidence"),
        ("code-429", "print('HTTP 429 ' + secret, file=sys.stderr)", 1, "quota", True, "no-auth-evidence"),
        ("quota-exceeded", "print('Quota Exceeded ' + secret, file=sys.stderr)", 1, "quota", True, "no-auth-evidence"),
        ("too-many-req", "print('Too Many Requests ' + secret, file=sys.stderr)", 1, "quota", True, "no-auth-evidence"),
        ("long-line-quota", "sys.stderr.write('X' * 4096 + ' QUOTA EXCEEDED ' + secret + '\\n')", 1, "quota", True, "no-auth-evidence"),
        ("chunk-split-quota", "sys.stderr.write('A' * 65532 + 'RATE-LIMIT ' + secret + '\\n')", 1, "quota", True, "no-auth-evidence"),
        ("auth-401-hex", "print('401 Unauthorized request_id=388a429f4fa7 ' + secret, file=sys.stderr)", 3, "auth", False, "auth"),
        ("auth-split-429ms", "sys.stderr.write('authentication failed ' + secret + ' after 429'); sys.stderr.flush(); __import__('time').sleep(0.3); sys.stderr.write('ms\\n')", 1, "auth", False, "auth"),
        ("plain-unavail", "print('unavailable ' + secret, file=sys.stderr)", 1, "unknown", False, "no-auth-evidence"),
    ],
)
def test_ac_f3_integration_local_runner_capture_variants_and_auth_boundary(
        tmp_path, label, stderr_expr, exit_code, expected_outcome,
        expected_rate_limited, expected_auth):
    """AC-F3 real LocalRunner integration: capture-time classifier detects all
    six rate-limit signatures case-insensitively across real bwrap + systemd
    scopes without broadening to auth errors or leaking raw stderr."""
    attempt_id = f"att-f3-{label}"
    workdir = tmp_path / f"work-{attempt_id}"
    workdir.mkdir()
    secret = f"AC_F3_SECRET_{label.upper().replace('-', '_')}"
    provider = workdir / "fake_provider.py"
    provider.write_text(
        "import sys\n"
        f"secret = {secret!r}\n"
        f"{stderr_expr}\n"
        "sys.stderr.flush()\n"
        f"sys.exit({exit_code})\n"
    )
    runner = LocalRunner(str(tmp_path / "data" / "local-runner.json"))
    handle = runner.start(_packet(
        tmp_path, attempt_id, f"{_WORKER_PYTHON} fake_provider.py"))
    try:
        observation, history = _wait_terminal(runner, handle, timeout=15)
        assert observation["status"] == "exited", f"observations: {history!r}"
    finally:
        _cleanup_attempt(runner, handle)

    diag = runner.read_provider_diagnostic(attempt_id)
    diag_path = runner.provider_diagnostic_path(attempt_id)
    raw_diag_text = Path(diag_path).read_text()

    assert diag["schema"] == LOCAL_PROVIDER_DIAG_SCHEMA
    assert diag["available"] is True
    assert diag["state"] == "exited"
    assert diag["provider_exit_code"] == exit_code
    assert diag["provider_exit_code_status"] == "observed"
    assert diag["quota_classifier"]["outcome"] == expected_outcome
    assert diag["quota_classifier"]["rate_limited"] is expected_rate_limited
    assert diag["quota_classifier"]["input_source"] == "capture-time bounded provider stderr"
    assert diag["auth_classification"] == expected_auth
    assert len(diag["stderr_tail_sanitized"]) <= 20
    assert all(len(line) <= 2000 for line in diag["stderr_tail_sanitized"])
    assert secret not in raw_diag_text
    assert secret not in json.dumps(diag, sort_keys=True)
    if label in ("quota-exceeded", "too-many-req", "long-line-quota"):
        assert "quota exceeded" not in raw_diag_text.lower()
        assert "too many requests" not in raw_diag_text.lower()


@pytest.mark.integration
@_REQUIRES_SCOPE
@pytest.mark.parametrize("mode", ["immediate_exit", "in_scope_then_exit"])
def test_ac_f3_integration_fake_provider_canary_outcome_rate_limited_and_stops_promptly(
        tmp_path, monkeypatch, capsys, mode):
    """AC-F3 fake-provider canary integration: runs the real _run_d233_w3_flow
    canary harness under bwrap + systemd-run with a rate-limited fake provider,
    proving the outcome file records rate_limited=true and the canary stops
    promptly at launch with no further stages and no log/auth reads."""
    probe = subprocess.run(
        [live_harness._SYSTEMD_RUN, "--user", "--scope", "--quiet",
         "--unit", f"sp-att-f3probe-{os.getpid()}-{mode}", "--", "/bin/true"],
        capture_output=True, text=True, timeout=10,
    )
    if probe.returncode != 0:
        pytest.skip("systemd-run --user --scope unavailable")

    home, d201_ro, d201_rw = live_harness._setup_d201_home(tmp_path, monkeypatch)
    auth_file = os.path.realpath(os.path.join(d201_rw[0], "auth.json"))
    with open(auth_file, "w") as f:
        f.write('{"token": "AC_F3_AUTH_SECRET_NEVER_READ"}\n')

    data = tmp_path / "data"
    live_harness._install_no_secret_read_guard(monkeypatch, [data / "logs", *d201_rw])
    capsys.readouterr()

    secret = f"AC_F3_CANARY_STDERR_SECRET_{mode.upper()}"
    if mode == "immediate_exit":
        fake_code = (
            "import sys\n"
            f"sys.stderr.write('Error: Rate-Limit reached (429 Too Many Requests) {secret}\\n')\n"
            "sys.stderr.flush()\n"
            "sys.exit(1)\n"
        )
    else:
        # Stay inside the D-201 sandbox briefly so scope_observed=True like
        # M22-live-d243-outcome-{1,2}.json, then exit on rate limit without
        # pushing a candidate.
        fake_code = (
            "import sys, time\n"
            "time.sleep(0.35)\n"
            f"sys.stderr.write('Quota Exceeded; HTTP429 {secret}\\n')\n"
            "sys.stderr.flush()\n"
            "sys.exit(1)\n"
        )
    provider_launcher = f"{_WORKER_PYTHON} -c {shlex.quote(fake_code)}"

    def cli(*args):
        rc = cli_main(["--data-dir", str(data), *args])
        captured = capsys.readouterr()
        assert rc == 0, f"{args}: rc={rc}\n{captured.err}\n{captured.out}"
        return json.loads(captured.out)

    t0 = time.monotonic()
    with pytest.raises((pytest.fail.Exception, pytest.skip.Exception)) as exc_info:
        live_harness._run_d233_w3_flow(
            data=data,
            seed=tmp_path / "seed",
            cli=cli,
            d201_ro=d201_ro,
            d201_rw=d201_rw,
            home=str(home),
            provider_account_id="devin-canary",
            provider_name="cognition",
            harness="devin",
            provider_launcher=provider_launcher,
            is_provider_run=False,
            candidate_timeout=120.0,
            candidate_poll=0.05,
            scope_timeout=30.0,
        )
    elapsed = time.monotonic() - t0

    exc_msg = str(exc_info.value)
    assert elapsed < 10.0, f"canary did not stop promptly ({elapsed:.2f}s): {exc_msg}"
    assert "did not enter active sandboxed scope" not in exc_msg
    assert "candidate ref absent after" not in exc_msg

    outcome_path = data / live_harness._LIVE_OUTCOME_NAME
    outcome_text = outcome_path.read_text()
    assert secret not in outcome_text
    assert "AC_F3_AUTH_SECRET_NEVER_READ" not in outcome_text

    outcome = json.loads(outcome_text)
    assert outcome["schema"] == live_harness._LIVE_OUTCOME_SCHEMA
    assert outcome["provider_diagnostic_available"] is True
    assert outcome["provider_diagnostic_state"] == "exited"
    assert outcome["provider_exit_code"] == 1
    assert outcome["provider_exit_code_status"] == "observed"
    assert outcome["quota_classifier"] == {
        "classifier": live_harness._CAPTURE_CLASSIFIER,
        "outcome": "quota",
        "rate_limited": True,
        "input_source": live_harness._CAPTURE_CLASSIFIER,
    }
    assert outcome["auth_classification"] == "no-auth-evidence"
    assert outcome["startup_classification"] == "exited-error"
    assert outcome["stage_reached"] == "launch"
    assert outcome["failure_stage"] == "candidate"
    assert outcome["stages"]["launch"]["reached"] is True
    if mode == "in_scope_then_exit":
        assert outcome["stages"]["launch"]["scope_observed"] is True
    for stage in ("candidate", "submission", "check", "verdict", "stop"):
        assert outcome["stages"][stage]["reached"] is False, (
            f"unexpected stage reached after rate-limit exit: {stage}")
    assert outcome["secrecy"]["raw_worker_log_read"] is False
    assert outcome["secrecy"]["auth_files_read"] is False
    assert len(outcome["stderr_tail_sanitized"]) <= 20
    if outcome["provider_diagnostic_path"]:
        assert secret not in Path(outcome["provider_diagnostic_path"]).read_text()

    db_path = str(next(data.glob("*.db")))
    with contextlib.closing(live_harness._open_db_ro(db_path)) as db:
        assert db.execute(
            "SELECT COUNT(*) FROM attempts WHERE project_id='canary'"
        ).fetchone()[0] == 1
        assert db.execute("SELECT COUNT(*) FROM submissions").fetchone()[0] == 0
        assert db.execute("SELECT COUNT(*) FROM check_results").fetchone()[0] == 0
        assert db.execute(
            "SELECT COUNT(*) FROM verdicts WHERE project_id='canary'"
        ).fetchone()[0] == 0


@pytest.mark.integration
@_REQUIRES_SCOPE
def test_ac_f3_integration_fake_provider_canary_auth_error_stays_not_rate_limited(
        tmp_path, monkeypatch, capsys):
    """AC-F3 negative canary integration: an auth failure through the real
    _run_d233_w3_flow harness stops promptly without further stages and records
    auth_classification='auth', quota_classifier.outcome='auth', and
    rate_limited=false without leaking raw secrets."""
    probe = subprocess.run(
        [live_harness._SYSTEMD_RUN, "--user", "--scope", "--quiet",
         "--unit", f"sp-att-f3auth-{os.getpid()}", "--", "/bin/true"],
        capture_output=True, text=True, timeout=10,
    )
    if probe.returncode != 0:
        pytest.skip("systemd-run --user --scope unavailable")

    home, d201_ro, d201_rw = live_harness._setup_d201_home(tmp_path, monkeypatch)
    auth_file = os.path.realpath(os.path.join(d201_rw[0], "auth.json"))
    with open(auth_file, "w") as f:
        f.write('{"token": "AC_F3_AUTH_SECRET_NEVER_READ"}\n')

    data = tmp_path / "data"
    live_harness._install_no_secret_read_guard(monkeypatch, [data / "logs", *d201_rw])
    capsys.readouterr()

    secret = "AC_F3_CANARY_AUTH_SECRET_VALUE"
    fake_code = (
        "import sys\n"
        f"sys.stderr.write('401 Unauthorized: invalid api key {secret}\\n')\n"
        "sys.stderr.flush()\n"
        "sys.exit(3)\n"
    )
    provider_launcher = f"{_WORKER_PYTHON} -c {shlex.quote(fake_code)}"

    def cli(*args):
        rc = cli_main(["--data-dir", str(data), *args])
        captured = capsys.readouterr()
        assert rc == 0, f"{args}: rc={rc}\n{captured.err}\n{captured.out}"
        return json.loads(captured.out)

    t0 = time.monotonic()
    with pytest.raises((pytest.fail.Exception, pytest.skip.Exception)) as exc_info:
        live_harness._run_d233_w3_flow(
            data=data,
            seed=tmp_path / "seed",
            cli=cli,
            d201_ro=d201_ro,
            d201_rw=d201_rw,
            home=str(home),
            provider_account_id="devin-canary",
            provider_name="cognition",
            harness="devin",
            provider_launcher=provider_launcher,
            is_provider_run=False,
            candidate_timeout=120.0,
            candidate_poll=0.05,
            scope_timeout=30.0,
        )
    elapsed = time.monotonic() - t0
    assert elapsed < 10.0, f"auth canary did not stop promptly ({elapsed:.2f}s): {exc_info.value}"

    outcome_text = (data / live_harness._LIVE_OUTCOME_NAME).read_text()
    assert secret not in outcome_text
    assert "AC_F3_AUTH_SECRET_NEVER_READ" not in outcome_text
    outcome = json.loads(outcome_text)
    assert outcome["provider_exit_code"] == 3
    assert outcome["quota_classifier"]["outcome"] == "auth"
    assert outcome["quota_classifier"]["rate_limited"] is False
    assert outcome["auth_classification"] == "auth"
    assert outcome["stage_reached"] == "launch"
    assert outcome["failure_stage"] == "candidate"
    for stage in ("candidate", "submission", "check", "verdict", "stop"):
        assert outcome["stages"][stage]["reached"] is False
