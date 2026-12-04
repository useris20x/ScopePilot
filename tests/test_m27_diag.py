"""M27E-DIAG: closed-design provider stderr diagnostics (with D-304 amendments)."""

import json
import os
import random
import re
import shutil
import string
import subprocess
import sys
import time
from pathlib import Path

import pytest

from scopepilot import quota, runners
from scopepilot.runners import (
    LOCAL_PROVIDER_DIAG_SCHEMA,
    LocalRunner,
    _CLASS_SUBS,
    _LOCAL_CAPTURE_QUOTA_PATTERNS,
    _LOCAL_SUPERVISOR_SCRIPT,
    _STDERR_DIAG_HOME_ROOTS,
    _STDERR_DIAG_PATH_BASENAMES,
    _STDERR_DIAG_PUNCTUATION,
    _STDERR_DIAG_ROOT_LABELS,
    _STDERR_DIAG_VOCABULARY,
    _normalize_local_provider_diag,
    _sanitize_err_line,
)
import test_m16_live_worker as live_harness


_WORKER_PYTHON = (
    "/usr/bin/python3" if os.path.exists("/usr/bin/python3") else sys.executable
)
_REQUIRES_SCOPE = pytest.mark.skipif(
    not shutil.which("bwrap")
    or not shutil.which("systemd-run")
    or not shutil.which("systemctl")
    or not os.path.exists("/sys/fs/cgroup/cgroup.controllers"),
    reason="real LocalRunner diagnostic integration requires bwrap and cgroup v2 user scopes",
)
_LABEL_RE = re.compile(r"<path:([a-z0-9-]+)(?:/([^/<>]+))?>\Z")
# Bare "429" (from " 429" in _CLASS_SUBS) is excluded from closed stderr
# emission under D-304; "http 429" remains a fixed classification phrase.
_CLOSED_CLASSIFICATION_PHRASES = sorted(
    {
        sub.strip().lower()
        for sub in _CLASS_SUBS
        if sub.strip() and sub.strip().lower() != "429"
    },
    key=len,
    reverse=True,
)
_REQUIRED_VOCABULARY = (
    "error", "fatal", "failed", "refusing", "cannot", "could", "not",
    "no", "such", "file", "directory", "read-only", "system",
    "permission", "denied", "untrusted", "workspace", "trust", "lock",
    "session", "model", "unknown", "invalid", "unsupported", "timeout",
    "network", "connection", "refused", "exited", "panic", "errno",
    "open", "eacces", "enoent", "eperm", "erofs", "enospc",
)


def _supervisor_namespace(*, child_home=""):
    start = _LOCAL_SUPERVISOR_SCRIPT.index("_STDERR_DIAG_VOCABULARY =")
    end = _LOCAL_SUPERVISOR_SCRIPT.index("class BoundedStderrCapture", start)
    namespace = {
        "os": os,
        "re": re,
        "class_subs": list(_CLASS_SUBS),
        "child_home": child_home,
        "LINE_BYTES": 2000,
    }
    exec(_LOCAL_SUPERVISOR_SCRIPT[start:end], namespace)
    return namespace


def _capture_namespace(*, child_home=""):
    section = _LOCAL_SUPERVISOR_SCRIPT.split("quota_res =", 1)[1].split(
        "stderr_capture = BoundedStderrCapture()", 1)[0]
    namespace = {
        "re": re,
        "quota_patterns": _LOCAL_CAPTURE_QUOTA_PATTERNS,
        "auth_patterns": quota._AUTH_PATTERNS,
        "class_subs": list(_CLASS_SUBS),
        "child_home": child_home,
        "TAIL_LINES": 20,
        "LINE_BYTES": 2000,
    }
    exec("quota_res =" + section, namespace)
    return namespace


def _valid_closed_label(token):
    match = _LABEL_RE.fullmatch(token)
    if not match:
        return False
    root, basename = match.groups()
    return (
        root in _STDERR_DIAG_ROOT_LABELS
        and (basename is None or basename in _STDERR_DIAG_PATH_BASENAMES)
    )


def _assert_closed_output(output):
    """Validate whitespace tokens against the D-304 closed output set:
    every piece is a classification phrase, a vocabulary word, a path label,
    or <redacted>; adjacent <redacted> collapse; no digits except in fixed labels."""
    pos = 0
    while pos < len(output):
        assert output[pos] != " "
        phrase_match = None
        for phrase in _CLOSED_CLASSIFICATION_PHRASES:
            end = pos + len(phrase)
            if output.startswith(phrase, pos) and (
                    end == len(output) or output[end] == " "):
                phrase_match = phrase
                break
        if phrase_match is not None:
            pos += len(phrase_match)
            if pos < len(output):
                assert output[pos] == " "
                pos += 1
            continue
        end = output.find(" ", pos)
        if end < 0:
            end = len(output)
        token = output[pos:end]
        assert token
        is_label = _valid_closed_label(token)
        assert (
            token in _STDERR_DIAG_VOCABULARY
            or token == "<redacted>"
            or is_label
        ), f"token outside closed set: {token!r} in {output!r}"
        if not is_label:
            assert not any(ch.isdigit() for ch in token), (
                f"digit leaked in non-label token {token!r} in {output!r}"
            )
        pos = end + (1 if end < len(output) else 0)
    if "<redacted> <redacted>" in output:
        raise AssertionError(f"adjacent redactions not collapsed: {output!r}")


def _packet(tmp_path, attempt_id, launcher, *, child_home=None, manual=True):
    workdir = tmp_path / f"work-{attempt_id}"
    workdir.mkdir(exist_ok=True)
    inbox = tmp_path / f"inbox-{attempt_id}"
    inbox.mkdir(exist_ok=True)
    if child_home is None:
        home = inbox / "home"
        home.mkdir(exist_ok=True)
    else:
        home = Path(child_home)
        home.mkdir(parents=True, exist_ok=True)
    return {
        "account_id": "test-local",
        "inbox": str(inbox),
        "catalog": {
            "agent_id": "manual" if manual else "devin",
            "manual": manual,
            "env": {"HOME": str(home)},
            "sandbox_rw_paths": [],
            "models": {},
        },
        "attempt_id": attempt_id,
        "task_id": "t-m27-diag",
        "task_revision": 1,
        "project_id": "p-m27-diag",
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
        if observation["status"] != "running" and not (
                observation["status"] == "unknown"
                and observation.get("provisional") is True):
            return observation
        time.sleep(0.03)
    pytest.fail(f"timed out waiting for provider exit: {observations!r}")


def _cleanup_attempt(runner, handle):
    try:
        observation = runner.inspect(handle)
        if observation["status"] == "running" or observation.get("provisional") is True:
            runner.cancel(handle)
    except Exception:
        pass


@pytest.mark.unit
def test_ac5_readability_examples_are_canonical(monkeypatch):
    # Coordinator HOME intentionally differs from child_home to prove AC-2 HOME.
    monkeypatch.setenv("HOME", "/home/coordinator")
    assert _sanitize_err_line(
        "Error: EROFS: read-only file system, open "
        "'/home/u/.local/share/devin/cli/session.lock'",
        child_home="/home/u",
    ) == "error erofs read-only file system open <path:devin-data/session.lock>"
    assert _sanitize_err_line(
        "Refusing to run in an untrusted workspace: /tmp/x",
        child_home="/home/u",
    ) == "refusing <redacted> untrusted workspace <path:tmp>"


@pytest.mark.unit
def test_ac1_vocabulary_canonical_redactions_collapse_and_no_digits(monkeypatch):
    monkeypatch.setenv("HOME", "/home/coordinator")
    for word in _REQUIRED_VOCABULARY:
        assert word in _STDERR_DIAG_VOCABULARY
        assert _sanitize_err_line(f"({word.upper()}),") == word

    assert _sanitize_err_line(
        "ERROR: cannot; [File] (read-only) EACCES ENOENT EPERM EROFS ENOSPC."
    ) == "error cannot file read-only eacces enoent eperm erofs enospc"
    assert _sanitize_err_line(
        "foo bar error baz qux"
    ) == "<redacted> error <redacted>"
    # AC-1(d) deleted (D-304): numeric tokens of ANY length become <redacted>.
    assert _sanitize_err_line("PIN: 1234") == "<redacted>"
    assert _sanitize_err_line("token: 12 34 56 78") == "<redacted>"
    assert _sanitize_err_line("PIN: 429") == "<redacted>"
    assert _sanitize_err_line("PIN: 4290") == "<redacted>"
    assert _sanitize_err_line("token: 12 429 34") == "<redacted>"
    assert _sanitize_err_line(
        "1 9999 -123 +42 10000 00001 429 errorXYZ123"
    ) == "<redacted>"
    assert _sanitize_err_line("error 1234") == "error <redacted>"
    assert _sanitize_err_line("errno 13 EACCES") == "errno <redacted> eacces"


@pytest.mark.unit
def test_ac1_classification_leakage_boundaries():
    # Legitimate classification phrases match (AC-1(a)).
    assert _sanitize_err_line("HOSTILE_SECRET HTTP 429") == "http 429 <redacted>"
    assert _sanitize_err_line("HTTP 429") == "http 429"
    assert _sanitize_err_line("temporarily unavailable") == "temporar unavailable"

    # Embedded substrings inside secrets, numbers, emails, URLs, KEY=value,
    # or non-vocabulary identifiers must NOT trigger classification leakage.
    for payload in (
        "sk-timeout-secret123",
        "ghp_forbidden_secret_12345",
        "https://user:forbidden@example.com/path?q=secret",
        "KEY=unauthorized_token",
        "user+unavailable@example.com",
        "timeoutXYZ123",
        "temporarilySecretToken123",
        "temporar123",
        "HTTP 42900",
        "foo 42900",
        "myhttp 429",
    ):
        assert _sanitize_err_line(payload) == "<redacted>", payload

    assert _sanitize_err_line(
        "authentication failed after 429ms"
    ) == "authentication failed <redacted>"
    assert _sanitize_err_line(
        "open /home/u/.config/devin/timeout/secret",
        child_home="/home/u",
    ) == "open <path:devin-config>"


@pytest.mark.unit
@pytest.mark.parametrize(("path", "expected"), [
    ("/home/u/.config/devin/x", "<path:devin-config>"),
    ("/home/u/.config/devin/config.json", "<path:devin-config/config.json>"),
    ("~/.local/share/devin/cli/session.lock", "<path:devin-data/session.lock>"),
    ("/home/u/.cache/devin/settings.json", "<path:devin-cache/settings.json>"),
    ("/home/u/.devin/auth.lock", "<path:devin-home/auth.lock>"),
    ("/tmp/x", "<path:tmp>"),
    ("//tmp/x", "<path:tmp>"),
    ("/tmp/resolv.conf", "<path:tmp/resolv.conf>"),
    ("/tmp/session.lock.bak", "<path:tmp>"),
    ("/tmp/Session.lock", "<path:tmp>"),
    ("/home/u/other", "<path:home>"),
    ("/home/u/config.json/", "<path:home/config.json>"),
    ("/etc/resolv.conf", "<path:other/resolv.conf>"),
    ("/home/u/.config/devin2/config.json", "<path:home/config.json>"),
    ("/home/u/.config/devin/../secret", "<path:home>"),
    ("/tmp/../etc/passwd", "<path:other>"),
    ("/tmp2/x", "<path:other>"),
    ("~other/.config/devin/config.json", "<path:other/config.json>"),
])
def test_ac2_path_labels_never_print_path_text(monkeypatch, path, expected):
    monkeypatch.setenv("HOME", "/home/coordinator")
    output = _sanitize_err_line(f"open {path} failed", child_home="/home/u")
    assert output == f"open {expected} failed"
    assert path not in output
    assert "/home/u" not in output
    assert "/home/coordinator" not in output
    _assert_closed_output(output)


@pytest.mark.unit
def test_ac2_child_home_never_uses_coordinator_or_supervisor_env(monkeypatch):
    # Binding D-304 test: coordinator HOME=/home/coordinator, child HOME=/srv/account.
    monkeypatch.setenv("HOME", "/home/coordinator")

    srv_path = "/srv/account/.local/share/devin/cli/session.lock"
    coord_path = "/home/coordinator/.local/share/devin/cli/session.lock"

    # Host copy uses explicit child_home, never os.environ["HOME"].
    assert _sanitize_err_line(
        srv_path, child_home="/srv/account"
    ) == "<path:devin-data/session.lock>"
    assert _sanitize_err_line(
        coord_path, child_home="/srv/account"
    ) == "<path:other/session.lock>"
    # Calling without child_home must NEVER resolve against os.environ["HOME"].
    assert _sanitize_err_line(coord_path) == "<path:other/session.lock>"
    assert _sanitize_err_line(srv_path) == "<path:other/session.lock>"
    assert _sanitize_err_line("~/.local/share/devin/cli/session.lock") == "<path:other/session.lock>"

    # Supervisor copy behaves identically when given child_home.
    ns = _supervisor_namespace(child_home="/srv/account")
    assert ns["sanitize_err_line"](srv_path) == "<path:devin-data/session.lock>"
    assert ns["sanitize_err_line"](coord_path) == "<path:other/session.lock>"

    # Supervisor copy with no child_home never falls back to os.environ["HOME"].
    ns_empty = _supervisor_namespace(child_home="")
    assert ns_empty["sanitize_err_line"](coord_path) == "<path:other/session.lock>"

    # Child HOME located under /tmp still classifies under home/devin-* by specificity.
    assert _sanitize_err_line(
        "/tmp/acct-home/.local/share/devin/cli/session.lock",
        child_home="/tmp/acct-home",
    ) == "<path:devin-data/session.lock>"
    assert _sanitize_err_line(
        "/tmp/acct-home/work",
        child_home="/tmp/acct-home",
    ) == "<path:home>"
    assert _sanitize_err_line(
        "/tmp/other",
        child_home="/tmp/acct-home",
    ) == "<path:tmp>"

    # Child HOME literally "/" is ignored so root paths stay "other".
    assert _sanitize_err_line("/etc/resolv.conf", child_home="/") == "<path:other/resolv.conf>"


@pytest.mark.unit
def test_ac2_localrunner_start_passes_child_home_explicitly_never_coordinator_home(
        tmp_path, monkeypatch):
    coord_home = "/home/coordinator"
    srv_home = tmp_path / "srv" / "account"
    srv_home.mkdir(parents=True)
    monkeypatch.setenv("HOME", coord_home)

    captured_sup = []

    class _FakeProc:
        pid = 424242

        def poll(self):
            return None

    real_popen = runners.subprocess.Popen

    def spy_popen(argv, *args, **kwargs):
        if (isinstance(argv, (list, tuple))
                and any(x == _LOCAL_SUPERVISOR_SCRIPT for x in argv)):
            captured_sup.append((list(argv), dict(kwargs.get("env") or {})))
            return _FakeProc()
        return real_popen(argv, *args, **kwargs)

    monkeypatch.setattr(runners.subprocess, "Popen", spy_popen)
    monkeypatch.setattr(
        LocalRunner, "_await_scope_entry",
        lambda self, proc, aid, unit, **kw: {
            "scope_unit": unit,
            "cgroup_path": "/sys/fs/cgroup/" + unit,
            "cgroup_inode": [1, 2],
            "scope_invocation_id": "test",
        },
    )
    monkeypatch.setattr(
        LocalRunner, "_authorize_launch",
        staticmethod(lambda fd, path: os.close(fd)),
    )

    data = tmp_path / "data"
    runner = LocalRunner(str(data / "local-runner.json"))
    packet = _packet(
        tmp_path, "att-m27-child-home",
        f"{_WORKER_PYTHON} -c 'pass'",
        child_home=str(srv_home), manual=False,
    )
    handle = runner.start(packet)
    assert len(captured_sup) == 1
    sup_cmd, sup_env = captured_sup[0]
    i = sup_cmd.index("--") + 1
    assert sup_env["HOME"] == str(coord_home)
    cfg = json.loads(sup_cmd[i + 12])
    assert cfg["child_home"] == os.path.realpath(str(srv_home))
    assert cfg["child_home"] != str(coord_home)

    # Host readback re-sanitizes using the recorded child_home, not coordinator HOME.
    diag_path = runner.provider_diagnostic_path("att-m27-child-home")
    os.makedirs(os.path.dirname(diag_path), exist_ok=True)
    with open(diag_path, "w") as f:
        json.dump({
            "schema": LOCAL_PROVIDER_DIAG_SCHEMA,
            "attempt_id": "att-m27-child-home",
            "state": "exited",
            "provider_exit_code": 1,
            "quota_classifier": {
                "outcome": "unknown",
                "rate_limited": False,
                "input_source": "capture-time bounded provider stderr",
            },
            "auth_classification": "no-auth-evidence",
            "startup_classification": "exited-error",
            "stderr_tail_sanitized": [
                f"open {srv_home}/.local/share/devin/cli/session.lock",
                f"open {coord_home}/.local/share/devin/cli/session.lock",
            ],
            "capture": {},
        }, f)
    assert runner._load()["handles"][handle]["child_home"] == os.path.realpath(str(srv_home))
    diag = runner.read_provider_diagnostic("att-m27-child-home")
    assert diag["stderr_tail_sanitized"] == [
        "open <path:devin-data/session.lock>",
        "open <path:other/session.lock>",
    ]


@pytest.mark.unit
def test_ac2_attempt_like_path_is_label_and_token_like_segment_is_gone(monkeypatch):
    monkeypatch.setenv("HOME", "/home/coordinator")
    secret_segment = "sk-tokenlike-secret"
    output = _sanitize_err_line(
        f"cannot open /tmp/attempt-worktree/{secret_segment}/file",
        child_home="/srv/account",
    )
    assert output == "cannot open <path:tmp>"
    assert secret_segment not in output
    assert "attempt-worktree" not in output


@pytest.mark.unit
def test_ac1_supervisor_copy_uses_rendered_shared_table_and_matches_host(monkeypatch):
    for const in (
        _STDERR_DIAG_VOCABULARY,
        _STDERR_DIAG_PATH_BASENAMES,
        _STDERR_DIAG_HOME_ROOTS,
        _STDERR_DIAG_ROOT_LABELS,
        _STDERR_DIAG_PUNCTUATION,
    ):
        assert repr(const) in _LOCAL_SUPERVISOR_SCRIPT
    monkeypatch.setenv("HOME", "/home/coordinator")
    namespace = _supervisor_namespace(child_home="/srv/account")
    supervisor_sanitize = namespace["sanitize_err_line"]
    cases = [
        "Error: EROFS: read-only file system, open '/srv/account/.local/share/devin/cli/session.lock'",
        "Error: EROFS: read-only file system, open '/home/coordinator/.local/share/devin/cli/session.lock'",
        "Refusing to run in an untrusted workspace: /tmp/x",
        "authentication failed because api key CANARYSECRET was rejected",
        "rate limit reached for sk-secret-value",
        "HTTP 429 too many requests /tmp/session.lock",
        "PIN: 1234 token: 12 34 56 78 /etc/resolv.conf",
        "foo 1234 12345 /etc/resolv.conf",
        "sk-timeout-secret123 error EACCES",
        "<path:devin-data/session.lock> <redacted>",
        "",
    ]
    for line in cases:
        host_out = _sanitize_err_line(line, child_home="/srv/account")
        sup_out = supervisor_sanitize(line)
        assert sup_out == host_out
        _assert_closed_output(sup_out)


@pytest.mark.unit
@pytest.mark.parametrize("secret", [
    "sk-testsecret12345678901234567890",
    "ghp_testsecret123456789012345678901234",
    "AKIAIOSFODNN7EXAMPLE",
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJleGFtcGxlIn0.c2lnbmF0dXJl",
    "https://user:pass@example.com/path?q=secret",
    "user.name+tag@example.com",
    "0123456789abcdef0123456789abcdef01234567",
    "KEY=value",
    "12345",
    "1234",
    "PIN: 1234",
    "token: 12 34 56 78",
    "errorXYZ123",
    "timeoutXYZ123",
    "sk-timeout-secret123",
])
def test_ac4_secret_and_nonclosed_shapes_stay_out(secret):
    output = _sanitize_err_line(secret, child_home="/srv/account")
    assert output == "<redacted>"
    assert secret not in output
    assert not any(ch.isdigit() for ch in output)


@pytest.mark.unit
def test_ac4_property_random_printable_lines_stay_in_closed_set(monkeypatch):
    monkeypatch.setenv("HOME", "/home/coordinator")
    namespace = _supervisor_namespace(child_home="/srv/account")
    supervisor_sanitize = namespace["sanitize_err_line"]
    rng = random.Random(0x27D1A6)
    alphabet = string.ascii_letters + string.digits + string.punctuation + " \t"
    for idx in range(500):
        if idx < 50:
            # Bias 50 iterations toward digit-heavy and path-heavy inputs.
            digits_and_paths = string.digits + "/~.:=- \t" + string.ascii_letters
            line = "".join(
                rng.choice(digits_and_paths) for _ in range(rng.randrange(0, 180)))
        else:
            line = "".join(
                rng.choice(alphabet) for _ in range(rng.randrange(0, 180)))
        output = _sanitize_err_line(line, child_home="/srv/account")
        assert len(output) <= 2000
        assert supervisor_sanitize(line) == output
        _assert_closed_output(output)


@pytest.mark.unit
def test_ac1_readback_is_idempotent_and_rejects_tampered_labels(tmp_path):
    good = "error erofs read-only file system open <path:devin-data/session.lock>"
    tampered_secret_basename = "<path:devin-data/secret.txt>"
    tampered_bad_root = "<path:evil/session.lock>"
    quoted_label = '"<path:devin-data/session.lock>"'
    normalized = _normalize_local_provider_diag(
        {
            "schema": LOCAL_PROVIDER_DIAG_SCHEMA,
            "attempt_id": "att-m27-idempotent",
            "state": "exited",
            "provider_exit_code": 1,
            "quota_classifier": {
                "outcome": "unknown",
                "rate_limited": False,
                "input_source": "capture-time bounded provider stderr",
            },
            "auth_classification": "no-auth-evidence",
            "startup_classification": "exited-error",
            "stderr_tail_sanitized": [
                good,
                tampered_secret_basename,
                tampered_bad_root,
                quoted_label,
            ],
            "capture": {},
        },
        attempt_id="att-m27-idempotent",
        path=str(tmp_path / "diag.json"),
    )
    assert normalized["stderr_tail_sanitized"] == [
        good,
        "<redacted>",
        "<redacted>",
        "<redacted>",
    ]


@pytest.mark.unit
def test_ac3_tail_and_line_bounds_and_capture_classification_are_unchanged():
    namespace = _capture_namespace(child_home="/srv/account")
    capture = namespace["BoundedStderrCapture"]()
    for index in range(25):
        capture.feed(f"noise-{index:02d} secret\n".encode())
    capture.finish_eof()
    assert capture.lines_seen == 25
    assert len(capture.clean_lines) == 20
    assert all(len(line) <= 2000 for line in capture.clean_lines)
    assert all(line == "<redacted>" for line in capture.clean_lines)

    namespace = _capture_namespace(child_home="/srv/account")
    long_capture = namespace["BoundedStderrCapture"]()
    long_capture.feed(b"A" * 2500 + b"\n")
    assert long_capture.truncated is True
    assert len(long_capture.clean_lines) == 1
    assert len(long_capture.clean_lines[0]) <= 2000
    assert long_capture.clean_lines[0] == "<redacted>"

    namespace = _capture_namespace(child_home="/srv/account")
    quota_capture = namespace["BoundedStderrCapture"]()
    quota_capture.feed(b"rate limit reached\n")
    quota_capture.finish_eof()
    assert namespace["class_seen"] == {"quota": True, "auth": False}

    namespace = _capture_namespace(child_home="/srv/account")
    auth_capture = namespace["BoundedStderrCapture"]()
    auth_capture.feed(b"authentication failed\n")
    auth_capture.finish_eof()
    assert namespace["class_seen"] == {"quota": False, "auth": True}

    expanded = _sanitize_err_line("/ " * 1000, child_home="/srv/account")
    assert len(expanded) <= 2000
    _assert_closed_output(expanded)
    assert not expanded.endswith("<path")


@pytest.mark.integration
def test_ac6_fake_provider_under_real_supervisor_diagnostic(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", "/home/coordinator")
    data = tmp_path / "data"
    auth_dir = tmp_path / "auth-home"
    auth_dir.mkdir()
    (auth_dir / "auth.json").write_text('{"token": "M27_SECRET_NEVER_READ"}\n')
    live_harness._install_no_secret_read_guard(monkeypatch, [data / "logs", auth_dir])

    workdir = tmp_path / "work-att-m27-direct"
    workdir.mkdir()
    provider = workdir / "fake_provider.py"
    provider.write_text('''\
import sys
print("Error: EROFS: read-only file system, open '/srv/account/.local/share/devin/cli/session.lock'", file=sys.stderr)
print("open '/home/coordinator/.local/share/devin/cli/session.lock'", file=sys.stderr)
print("PIN: 1234 token: 12 34 56 78", file=sys.stderr)
sys.stderr.flush()
sys.exit(1)
''')

    runner = LocalRunner(str(data / "local-runner.json"))
    attempt_id = "att-m27-direct"
    diag_path = runner.provider_diagnostic_path(attempt_id)
    attempt_dir = tmp_path / "attempt-dir"
    proof_path = tmp_path / "exit-proof.json"
    cancel_path = tmp_path / "cancel-marker"
    proof_r, proof_w = os.pipe()
    launch_r, launch_w = os.pipe()
    try:
        os.write(proof_w, b"m27-proof-nonce")
    finally:
        os.close(proof_w)
    argv = [
        _WORKER_PYTHON, "-I", "-S", "-c", _LOCAL_SUPERVISOR_SCRIPT,
        json.dumps(None), str(proof_path), str(proof_r), str(launch_r),
        str(cancel_path), attempt_id, diag_path,
        json.dumps({"subs": list(_CLASS_SUBS), "child_home": "/srv/account"}),
        json.dumps(list(_LOCAL_CAPTURE_QUOTA_PATTERNS)),
        json.dumps(list(quota._AUTH_PATTERNS)),
        str(attempt_dir), _WORKER_PYTHON, "-I", str(provider),
    ]
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/home/coordinator",
        "TERM": "xterm",
    }
    proc = None
    try:
        proc = subprocess.Popen(
            argv, env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
            start_new_session=True, close_fds=True,
            pass_fds=(proof_r, launch_r))
    finally:
        os.close(proof_r)
        os.close(launch_r)
    assert proc is not None
    try:
        os.write(launch_w, b"G")
    finally:
        os.close(launch_w)
    _, forwarded = proc.communicate(timeout=10)
    assert proc.returncode == 1
    assert b"session.lock" in forwarded

    diag = runner.read_provider_diagnostic(attempt_id)
    expected = "error erofs read-only file system open <path:devin-data/session.lock>"
    assert diag["available"] is True
    assert diag["provider_exit_code"] == 1
    assert diag["startup_classification"] == "exited-error"
    assert diag["stderr_tail_sanitized"] == [
        expected,
        "open <path:other/session.lock>",
        "<redacted>",
    ]
    for line in diag["stderr_tail_sanitized"]:
        _assert_closed_output(line)
    encoded = json.dumps(diag, sort_keys=True)
    for forbidden in (
        "/srv/account", "/home/coordinator", "1234", "56", "78",
        "M27_SECRET_NEVER_READ",
    ):
        assert forbidden not in encoded
    persisted = Path(diag_path).read_text()
    assert expected in persisted
    assert "/srv/account" not in persisted
    assert "1234" not in persisted


@pytest.mark.integration
@_REQUIRES_SCOPE
def test_ac6_fake_provider_real_localrunner_diagnostic(tmp_path, monkeypatch):
    probe = subprocess.run(
        [shutil.which("systemd-run"), "--user", "--scope", "--quiet",
         "--unit", f"sp-att-m27probe-{os.getpid()}", "--", "/bin/true"],
        capture_output=True, text=True, timeout=10,
    )
    if probe.returncode != 0:
        pytest.skip("systemd-run --user --scope unavailable")

    coord_home = "/home/coordinator"
    child_home = tmp_path / "srv" / "account"
    child_home.mkdir(parents=True)
    monkeypatch.setenv("HOME", coord_home)

    data = tmp_path / "data"
    auth_dir = tmp_path / "auth-home"
    auth_dir.mkdir()
    (auth_dir / "auth.json").write_text('{"token": "M27_SECRET_NEVER_READ"}\n')
    live_harness._install_no_secret_read_guard(monkeypatch, [data / "logs", auth_dir])

    workdir = tmp_path / "work-att-m27-diag"
    workdir.mkdir()
    provider = workdir / "fake_provider.py"
    provider.write_text(f'''\
import os, sys
child_home = os.environ["HOME"]
print(f"Error: EROFS: read-only file system, open '{{child_home}}/.local/share/devin/cli/session.lock'", file=sys.stderr)
print("open {coord_home}/.local/share/devin/cli/session.lock", file=sys.stderr)
print("PIN: 1234 token: 12 34 56 78", file=sys.stderr)
sys.stderr.flush()
sys.exit(1)
''')

    runner = LocalRunner(str(data / "local-runner.json"))
    packet = _packet(
        tmp_path, "att-m27-diag", f"{_WORKER_PYTHON} fake_provider.py",
        child_home=str(child_home), manual=False,
    )
    handle = runner.start(packet)
    try:
        observation = _wait_terminal(runner, handle)
        assert observation["status"] == "exited"
    finally:
        _cleanup_attempt(runner, handle)

    diag = runner.read_provider_diagnostic("att-m27-diag")
    expected = "error erofs read-only file system open <path:devin-data/session.lock>"
    assert diag["provider_exit_code"] == 1
    assert diag["stderr_tail_sanitized"] == [
        expected,
        "open <path:other/session.lock>",
        "<redacted>",
    ]
    for line in diag["stderr_tail_sanitized"]:
        _assert_closed_output(line)
    encoded = json.dumps(diag, sort_keys=True)
    for forbidden in (
        str(child_home), str(coord_home), "1234", "56", "78",
        "M27_SECRET_NEVER_READ",
    ):
        assert forbidden not in encoded
    persisted = Path(runner.provider_diagnostic_path("att-m27-diag")).read_text()
    assert expected in persisted
    assert str(child_home) not in persisted
    assert str(coord_home) not in persisted
    assert "1234" not in persisted
