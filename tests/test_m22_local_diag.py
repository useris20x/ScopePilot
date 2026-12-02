"""M22-LOCAL-DIAG (D-243): trusted local-provider diagnostic capture.

AC-D1: the coordinator exposes a structured diagnostic file/API without
reading worker logs or auth files; malformed input degrades to unknown.
AC-D2: stderr capture is bounded to the last 20 sanitized lines, bounds
hostile line lengths, never persists raw secret material, and cannot block
the supervisor behind an output flood.
AC-D3: provider exit code plus quota/rate-limit, auth and startup
classification are recorded when capture evidence exists and remain unknown
when unavailable.
AC-D4: stdout/stderr forwarding, launch/scope cancellation and crash
recovery behavior are preserved on the real LocalRunner/bwrap/systemd path.
"""

import builtins
import json
import os
import shutil
import stat
import subprocess
import sys
import time

import pytest

from scopepilot.runners import (
    LOCAL_PROVIDER_DIAG_SCHEMA,
    LocalRunner,
    _sanitize_err_line,
)

_WORKER_PYTHON = (
    "/usr/bin/python3"
    if os.path.exists("/usr/bin/python3")
    else sys.executable
)
_REQUIRES_SCOPE = pytest.mark.skipif(
    not shutil.which("bwrap")
    or not shutil.which("systemd-run")
    or not shutil.which("systemctl")
    or not os.path.exists("/sys/fs/cgroup/cgroup.controllers"),
    reason="real diagnostic integration requires bwrap and cgroup v2 user scopes",
)


def _packet(tmp_path, attempt_id, launcher, **kw):
    workdir = tmp_path / f"work-{attempt_id}"
    workdir.mkdir(exist_ok=True)
    inbox = tmp_path / f"inbox-{attempt_id}"
    inbox.mkdir(exist_ok=True)
    home = inbox / "home"
    home.mkdir(exist_ok=True)
    packet = {
        "account_id": "test-local",
        "inbox": str(inbox),
        "catalog": {"agent_id": "manual", "manual": True, "env": {"HOME": str(home)}, "sandbox_rw_paths": [], "models": {}},
        "attempt_id": attempt_id,
        "task_id": "t-diag",
        "task_revision": 1,
        "project_id": "p-diag",
        "base_sha": "0" * 40,
        "allowed_paths": [],
        "cwd": str(workdir),
        "launcher": launcher,
    }
    packet.update(kw)
    return packet


def _wait_terminal(runner, handle, timeout=15.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        status = runner.inspect(handle)["status"]
        if status != "running":
            return status
        time.sleep(0.03)
    return "running"


def _cleanup_attempt(runner, handle):
    try:
        if runner.inspect(handle)["status"] == "running":
            runner.cancel(handle)
    except Exception:
        pass


@pytest.mark.unit
def test_ac_d1_unit_missing_diagnostic_is_unknown_without_log_or_auth_reads(
        tmp_path, monkeypatch):
    """AC-D1/AC-D3: the no-log interface fails closed to unknown for a
    missing diagnostic and does not look at worker logs or auth files."""
    opened = []
    real_open = builtins.open

    def spy_open(file, *args, **kwargs):
        opened.append(os.fspath(file))
        return real_open(file, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", spy_open)
    runner = LocalRunner(str(tmp_path / "data" / "local-runner.json"))
    diag = runner.read_provider_diagnostic("att-missing")

    assert diag["schema"] == LOCAL_PROVIDER_DIAG_SCHEMA
    assert diag["available"] is False
    assert diag["error"] == "missing"
    assert diag["provider_exit_code"] is None
    assert diag["quota_classifier"]["outcome"] == "unknown"
    assert diag["quota_classifier"]["rate_limited"] is False
    assert diag["auth_classification"] == "unknown"
    assert diag["startup_classification"] == "unknown"
    assert diag["stderr_tail_sanitized"] == []
    forbidden = [p for p in opened if "/logs/" in p or "auth" in os.path.basename(p)]
    assert forbidden == []


@pytest.mark.unit
def test_ac_d1_d2_unit_reader_rebounds_and_resanitizes_hostile_file(tmp_path):
    """AC-D1/AC-D2: even a corrupted/tampered diagnostic is bounded and
    passed through the existing allowlist sanitizer again before use."""
    runner = LocalRunner(str(tmp_path / "data" / "local-runner.json"))
    path = runner.provider_diagnostic_path("att-corrupt")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    secret = "CANARYSECRETVALUE-DO-NOT-PERSIST"
    lines = [f"noise-{i:02d}-{secret}" for i in range(25)]
    lines[-1] = "rate limit " + secret
    payload = {
        "schema": LOCAL_PROVIDER_DIAG_SCHEMA,
        "attempt_id": "att-corrupt",
        "state": "not-a-state",
        "provider_exit_code": "7",
        "quota_classifier": {"outcome": "not-an-outcome", "rate_limited": True},
        "auth_classification": "attacker-controlled",
        "startup_classification": "attacker-controlled",
        "stderr_tail_sanitized": lines,
        "capture": {"stderr_truncated": True, "stderr_lines_seen": 25},
    }
    with open(path, "w") as f:
        json.dump(payload, f)

    diag = runner.read_provider_diagnostic("att-corrupt")
    encoded = json.dumps(diag, sort_keys=True)
    assert diag["available"] is True
    assert secret not in encoded
    assert len(diag["stderr_tail_sanitized"]) == 20
    assert all(len(line) <= 2000 for line in diag["stderr_tail_sanitized"])
    assert any("rate limit" in line for line in diag["stderr_tail_sanitized"])
    assert diag["provider_exit_code"] is None
    assert diag["provider_exit_code_status"] == "not-exited-or-unavailable"
    assert diag["quota_classifier"]["outcome"] == "unknown"
    assert diag["auth_classification"] == "unknown"
    assert diag["startup_classification"] == "unknown"
    assert diag["capture"]["stderr_truncated"] is True

    with open(path, "w") as f:
        json.dump({"schema": "wrong", "attempt_id": "att-corrupt"}, f)
    wrong = runner.read_provider_diagnostic("att-corrupt")
    assert wrong["available"] is False
    assert wrong["error"] == "malformed"
    assert wrong["quota_classifier"]["outcome"] == "unknown"


@pytest.mark.unit
def test_ac_d2_unit_existing_allowlist_sanitizer_preserves_only_classification():
    """AC-D2: the production stderr allowlist keeps classification evidence
    while redacting unlabelled secret/prose material."""
    secret = "CANARYSECRETVALUE"
    clean = _sanitize_err_line(
        "authentication failed because api key " + secret + " was rejected")
    assert "authentication failed" in clean
    assert secret not in clean
    assert clean.endswith("<redacted>")
    assert _sanitize_err_line("ordinary prose " + secret) == "<redacted>"


@pytest.mark.integration
@_REQUIRES_SCOPE
def test_ac_d1_d2_d3_d4_integration_fake_provider_real_scope_and_restart(
        tmp_path):
    """AC-D1..D4 real local integration: a fake provider floods stdout,
    emits >20 hostile stderr lines including secret-shaped material and a
    long line, exits nonzero, and is captured through the real bwrap +
    systemd-scope LocalRunner path. A reconstructed runner reads the same
    durable diagnostic without opening the raw worker log."""
    workdir = tmp_path / "work-att-diag-main"
    workdir.mkdir()
    secret = "CANARYSECRETVALUE-DO-NOT-PERSIST"
    provider = workdir / "fake_provider.py"
    provider.write_text(f'''\
import sys
sys.stdout.write("stdout-visible\\n")
sys.stdout.write("B" * 140000)
sys.stdout.flush()
for i in range(24):
    print(f"noise-{{i:02d}}-{secret}", file=sys.stderr)
print("rate limit provider window exhausted {secret}", file=sys.stderr)
sys.stderr.write("Z" * 10000 + "\\n")
sys.stderr.flush()
sys.exit(7)
''')
    runner = LocalRunner(str(tmp_path / "data" / "local-runner.json"))
    packet = _packet(
        tmp_path, "att-diag-main", f"{_WORKER_PYTHON} fake_provider.py")
    assert packet["cwd"] == str(workdir)
    handle = runner.start(packet)
    try:
        status = _wait_terminal(runner, handle, timeout=15)
        assert status == "exited"
    finally:
        _cleanup_attempt(runner, handle)

    diag = runner.read_provider_diagnostic("att-diag-main")
    encoded = json.dumps(diag, sort_keys=True)
    assert diag["schema"] == LOCAL_PROVIDER_DIAG_SCHEMA
    assert diag["available"] is True
    assert diag["state"] == "exited"
    assert diag["provider_exit_code"] == 7
    assert diag["provider_exit_code_status"] == "observed"
    assert diag["quota_classifier"]["outcome"] == "quota"
    assert diag["quota_classifier"]["rate_limited"] is True
    assert diag["auth_classification"] == "no-auth-evidence"
    assert diag["startup_classification"] == "exited-error"
    assert secret not in encoded
    assert len(diag["stderr_tail_sanitized"]) == 20
    assert all(len(line) <= 2000 for line in diag["stderr_tail_sanitized"])
    assert any("rate limit" in line for line in diag["stderr_tail_sanitized"])
    assert diag["capture"]["stderr_truncated"] is True
    assert diag["capture"]["stderr_lines_seen"] == 26
    assert diag["capture"]["stdout_bytes"] >= 140000
    assert diag["capture"]["stdout_eof"] is True
    assert diag["capture"]["stderr_eof"] is True

    diag_path = runner.provider_diagnostic_path("att-diag-main")
    persisted_diag = json.load(open(diag_path))
    assert len(persisted_diag["stderr_tail_sanitized"]) == 20
    assert secret not in open(diag_path).read()
    assert stat.S_IMODE(os.stat(diag_path).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(os.path.dirname(diag_path)).st_mode) == 0o700
    info = runner.inspect(handle)
    assert info["diagnostic_path"] == diag_path
    assert runner.collect(handle)["diagnostic_path"] == diag_path

    # The disposable test log proves stream forwarding is preserved. This is
    # not part of the diagnostic interface and is never needed by the harness.
    log_text = (tmp_path / "data" / "logs" / "att-diag-main.log").read_text(
        errors="replace")
    assert "stdout-visible" in log_text
    assert "B" * 1000 in log_text
    assert "rate limit" in log_text

    # Crash/restart recovery: a fresh coordinator object recovers the durable
    # structured result from the state path alone, with no raw-log access.
    restarted = LocalRunner(str(tmp_path / "data" / "local-runner.json"))
    recovered = restarted.read_provider_diagnostic("att-diag-main")
    assert recovered["available"] is True
    assert recovered["provider_exit_code"] == 7
    assert recovered["quota_classifier"]["outcome"] == "quota"
    assert recovered["stderr_tail_sanitized"] == diag["stderr_tail_sanitized"]


@pytest.mark.integration
@_REQUIRES_SCOPE
def test_ac_d3_integration_classification_survives_truncated_hostile_line(
        tmp_path):
    """AC-D2/AC-D3: line-length truncation bounds the persisted tail, but
    capture-time classification still scans the bounded stream beyond the
    persisted prefix. No raw part of the hostile long line is persisted."""
    workdir = tmp_path / "work-att-diag-long"
    workdir.mkdir()
    secret = "QUOTASECRETVALUE-DO-NOT-PERSIST"
    provider = workdir / "fake_provider.py"
    provider.write_text(f'''\
import sys
sys.stderr.write("Q" * 5000 + " insufficient quota {secret}")
sys.stderr.flush()
sys.exit(4)
''')
    runner = LocalRunner(str(tmp_path / "data" / "local-runner.json"))
    handle = runner.start(_packet(
        tmp_path, "att-diag-long", f"{_WORKER_PYTHON} fake_provider.py"))
    try:
        assert _wait_terminal(runner, handle, timeout=15) == "exited"
    finally:
        _cleanup_attempt(runner, handle)

    diag = runner.read_provider_diagnostic("att-diag-long")
    assert diag["provider_exit_code"] == 4
    assert diag["quota_classifier"]["outcome"] == "quota"
    assert diag["quota_classifier"]["rate_limited"] is True
    assert diag["capture"]["stderr_truncated"] is True
    assert len(diag["stderr_tail_sanitized"]) == 1
    assert len(diag["stderr_tail_sanitized"][0]) <= 2000
    encoded = json.dumps(diag, sort_keys=True)
    assert secret not in encoded
    assert "insufficient quota" not in encoded


@pytest.mark.integration
@_REQUIRES_SCOPE
def test_ac_d3_integration_auth_classification_and_exit_code(tmp_path):
    """AC-D3: auth evidence is classified at capture time while the secret
    portion of the provider line never reaches the structured channel."""
    workdir = tmp_path / "work-att-diag-auth"
    workdir.mkdir()
    secret = "AUTHSECRETVALUE-DO-NOT-PERSIST"
    provider = workdir / "fake_provider.py"
    provider.write_text(f'''\
import sys
print("authentication failed: invalid api key {secret}", file=sys.stderr)
sys.exit(3)
''')
    runner = LocalRunner(str(tmp_path / "data" / "local-runner.json"))
    handle = runner.start(_packet(
        tmp_path, "att-diag-auth", f"{_WORKER_PYTHON} fake_provider.py"))
    try:
        assert _wait_terminal(runner, handle, timeout=15) == "exited"
    finally:
        _cleanup_attempt(runner, handle)

    diag = runner.read_provider_diagnostic("att-diag-auth")
    assert diag["provider_exit_code"] == 3
    assert diag["quota_classifier"]["outcome"] == "auth"
    assert diag["quota_classifier"]["rate_limited"] is False
    assert diag["auth_classification"] == "auth"
    assert diag["startup_classification"] == "exited-error"
    assert secret not in json.dumps(diag, sort_keys=True)
    assert secret not in open(
        runner.provider_diagnostic_path("att-diag-auth")).read()
    assert any("authentication failed" in line
               for line in diag["stderr_tail_sanitized"])


@pytest.mark.integration
@_REQUIRES_SCOPE
def test_ac_d2_d4_integration_diagnostic_storage_failure_stays_auxiliary(
        tmp_path):
    """AC-D4 fail-closed integration: diagnostic storage is auxiliary
    evidence, never part of the authoritative launch boundary. If its parent
    cannot even be a directory, the real scoped payload still launches and
    exits; the missing structured evidence reads back as unavailable/unknown
    instead of blocking launch or inventing provider state."""
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    (data_dir / "local-diagnostics").write_text("not a directory\n")
    workdir = tmp_path / "work-att-diag-blocked"
    workdir.mkdir()
    provider = workdir / "fake_provider.py"
    provider.write_text('''\
import sys
with open("ran", "w") as f:
    f.write("yes")
print("provider ran", file=sys.stderr)
sys.exit(0)
''')
    runner = LocalRunner(str(data_dir / "local-runner.json"))
    handle = runner.start(_packet(
        tmp_path, "att-diag-blocked", f"{_WORKER_PYTHON} fake_provider.py"))
    try:
        assert _wait_terminal(runner, handle, timeout=15) == "exited"
    finally:
        _cleanup_attempt(runner, handle)

    assert (workdir / "ran").read_text() == "yes"
    diag = runner.read_provider_diagnostic("att-diag-blocked")
    assert diag["available"] is False
    assert diag["error"] in {"missing", "unreadable"}
    assert diag["provider_exit_code"] is None
    assert diag["quota_classifier"]["outcome"] == "unknown"
    assert diag["auth_classification"] == "unknown"
    assert diag["startup_classification"] == "unknown"


@pytest.mark.integration
@_REQUIRES_SCOPE
def test_ac_d2_integration_preexisting_diagnostic_directory_is_made_private(
        tmp_path):
    """AC-D2 permissions: even when the auxiliary diagnostic directory
    already exists loosely, the trusted supervisor enforces 0700 before
    persisting the bounded diagnostic and keeps the diagnostic file 0600."""
    data_dir = tmp_path / "data"
    diag_dir = data_dir / "local-diagnostics"
    diag_dir.mkdir(parents=True)
    os.chmod(diag_dir, 0o777)
    workdir = tmp_path / "work-att-diag-perms"
    workdir.mkdir()
    provider = workdir / "fake_provider.py"
    provider.write_text('''\
import sys
print("authentication failed", file=sys.stderr)
sys.exit(3)
''')
    runner = LocalRunner(str(data_dir / "local-runner.json"))
    handle = runner.start(_packet(
        tmp_path, "att-diag-perms", f"{_WORKER_PYTHON} fake_provider.py"))
    try:
        assert _wait_terminal(runner, handle, timeout=15) == "exited"
    finally:
        _cleanup_attempt(runner, handle)

    diag_path = runner.provider_diagnostic_path("att-diag-perms")
    diag = runner.read_provider_diagnostic("att-diag-perms")
    assert diag["available"] is True
    assert diag["provider_exit_code"] == 3
    assert stat.S_IMODE(os.stat(diag_dir).st_mode) == 0o700
    assert stat.S_IMODE(os.stat(diag_path).st_mode) == 0o600


@pytest.mark.integration
@_REQUIRES_SCOPE
def test_ac_d3_d4_integration_scope_cancel_preserves_fail_closed_unknown(
        tmp_path):
    """AC-D3/AC-D4: cancelling a real live scope still terminates the worker
    tree through the authoritative cgroup path. If the supervisor is killed
    before it can observe a provider exit, the diagnostic honestly remains
    unavailable/unknown rather than inventing an exit code."""
    workdir = tmp_path / "work-att-diag-cancel"
    workdir.mkdir()
    provider = workdir / "fake_provider.py"
    provider.write_text('''\
import os, time
with open("ready", "w") as f:
    f.write(str(os.getpid()))
time.sleep(300)
''')
    runner = LocalRunner(str(tmp_path / "data" / "local-runner.json"))
    handle = runner.start(_packet(
        tmp_path, "att-diag-cancel", f"{_WORKER_PYTHON} fake_provider.py"))
    try:
        deadline = time.monotonic() + 10
        while not (workdir / "ready").exists() and time.monotonic() < deadline:
            time.sleep(0.03)
        assert (workdir / "ready").exists()
        assert runner.inspect(handle)["status"] == "running"
        runner.cancel(handle)
        assert runner.inspect(handle)["status"] == "exited"
    finally:
        _cleanup_attempt(runner, handle)

    diag = runner.read_provider_diagnostic("att-diag-cancel")
    assert diag["available"] is True
    assert diag["schema"] == LOCAL_PROVIDER_DIAG_SCHEMA
    assert diag["startup_classification"] in {
        "started", "exited-signal", "exited-error", "unknown",
    }
    if diag["provider_exit_code"] is None:
        assert diag["provider_exit_code_status"] == "not-exited-or-unavailable"
    else:
        assert diag["provider_exit_code"] < 0
    assert diag["quota_classifier"]["outcome"] == "unknown"
    assert diag["quota_classifier"]["rate_limited"] is False
    assert diag["auth_classification"] in {"unknown", "no-auth-evidence"}
