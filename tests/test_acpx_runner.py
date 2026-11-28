"""AC-1/AC-2/AC-5: AcpxRunner against an executable fake `acpx` harness.

The fake emulates the installed acpx 0.23.0 CLI surface the runner uses:
`--version`, global options before the agent, and `opencode` subcommands
prompt/-s/-f/cancel/status. It records argv/env/cwd/HOME/session into a
capture dir so tests can assert isolation without a live provider.
"""
import json
import os
import stat
import subprocess
import sys
import time

import pytest

from scopepilot.runners import (ACPX_VERSION, AcpxRunner,
                                _classify_events, _pid_alive)

# names the fake harness may receive; extra_env refuses anything not
# explicitly allowlisted (F2)
FAKE_ENV = ("ACPX_FAKE_CAPTURE", "ACPX_FAKE_SLEEP", "ACPX_FAKE_DELAY")


FAKE_ACPX = """#!/bin/sh
# Fake acpx harness for scopepilot tests. Version baked in at write time.
cap="${ACPX_FAKE_CAPTURE:-/tmp/acpx-fake-capture}"
mkdir -p "$cap" 2>/dev/null
me="$cap/$$"
if [ "${1:-}" = "--version" ]; then
    printf '%s\\n' "__VERSION__"
    exit 0
fi
# record raw argv before any option parsing
i=0
: > "$me.argv"
for a in "$@"; do
    printf 'argv[%s]=%s\\n' "$i" "$a" >> "$me.argv"
    i=$((i + 1))
done
# consume global options until the agent name
cwd=""
while [ $# -gt 0 ]; do
    case "$1" in
        --cwd) cwd="$2"; shift 2 ;;
        --format|--model|--ttl|--timeout|--max-turns|--auth-policy|\\
        --non-interactive-permissions|--permission-policy|--policy|\\
        --mcp-config|--system-prompt|--append-system-prompt|\\
        --prompt-retries|--allowed-tools|--agent)
            shift 2 ;;
        --*) shift ;;
        *) break ;;
    esac
done
agent="${1:-}"
[ $# -gt 0 ] && shift
case "${1:-prompt}" in
    prompt|exec|cancel|status|sessions|set-mode|set) cmd="$1"; shift ;;
    *) cmd="prompt" ;;
esac
session=""
pfile=""
rest=""
while [ $# -gt 0 ]; do
    case "$1" in
        -s|--session) session="$2"; shift 2 ;;
        -f|--file) pfile="$2"; shift 2 ;;
        *) rest="$rest $1"; shift ;;
    esac
done
{
    printf 'agent=%s\\n' "$agent"
    printf 'cmd=%s\\n' "$cmd"
    printf 'cwd_opt=%s\\n' "$cwd"
    printf 'pwd=%s\\n' "$(pwd)"
    printf 'home=%s\\n' "$HOME"
    printf 'session=%s\\n' "$session"
    printf 'pfile=%s\\n' "$pfile"
} > "$me.$cmd.meta"
env | sort > "$me.$cmd.env"
case "$cmd" in
    prompt|exec)
        prompt="$(cat "$pfile" 2>/dev/null)$rest"
        printf '%s\\n' "$prompt" > "$me.prompt.txt"
        case "$prompt" in
            *SCENARIO=sleep*)
                sleep "${ACPX_FAKE_SLEEP:-30}"
                printf '%s\\n' '{"result":{"stopReason":"end_turn"}}' ;;
            *SCENARIO=decision*)
                printf '%s\\n' '{"method":"session/request_permission","params":{"id":"perm-1"}}' ;;
            *SCENARIO=rate*)
                printf '%s\\n' '{"error":{"message":"provider rate limit: HTTP 429"}}' ;;
            *SCENARIO=auth*)
                printf '%s\\n' '{"error":{"code":"authentication failed: unauthorized"}}'
                exit 1 ;;
            *SCENARIO=garbage*)
                printf '%s\\n' 'this is not json' '{"result": {"stopReason":'
                ;;
            *SCENARIO=done_garbage*)
                printf '%s\\n' '{"result":{"stopReason":"end_turn"}}' '{"result":{"stopReason":'
                ;;
            *SCENARIO=done_auth*)
                printf '%s\\n' '{"result":{"stopReason":"end_turn"}}'
                printf '%s\\n' '{"error":{"code":"authentication failed: unauthorized"}}'
                exit 1 ;;
            *SCENARIO=done_error*)
                printf '%s\\n' '{"result":{"stopReason":"end_turn"}}'
                printf '%s\\n' '{"error":{"code":"unexpected_error"}}' ;;
            *SCENARIO=unlabelled_secret*)
                printf '%s\\n' '{"error":{"message":"authentication failed: credential is CANARYVALUE123"}}'
                printf '%s\\n' 'provider dump: secret material CANARYRAWTOKEN456xyz end' >&2
                exit 1 ;;
            *SCENARIO=delayed*)
                sleep "${ACPX_FAKE_DELAY:-2}"
                printf '%s\\n' '{"result":{"stopReason":"end_turn"}}' ;;
            *SCENARIO=secret*)
                printf '%s\\n' '{"error":{"message":"invalid api key: token=sk-FAKECANARY123456789"}}'
                printf '%s\\n' 'stderr auth failed: bearer CANARYSTILLSECRET987' >&2
                exit 1 ;;
            *SCENARIO=silent*)
                : ;;
            *)
                printf '%s\\n' '{"method":"session/update","params":{"update":{"sessionUpdate":"agent_message_chunk"}}}'
                printf '%s\\n' '{"result":{"stopReason":"end_turn"}}' ;;
        esac
        ;;
    cancel)
        exit 0 ;;
    status)
        printf '%s\\n' '{"status":"idle"}' ;;
    sessions)
        printf '%s\\n' '[]' ;;
esac
exit 0
"""


def write_fake_acpx(path, version="0.23.0"):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(FAKE_ACPX.replace("__VERSION__", version))
    path.chmod(0o755)
    return str(path)


@pytest.fixture
def fake_acpx(tmp_path):
    return write_fake_acpx(tmp_path / "bin" / "acpx")


@pytest.fixture
def capture(tmp_path):
    d = tmp_path / "capture"
    d.mkdir()
    return d


def make_runner(tmp_path, fake, capture_dir, **kw):
    kw.setdefault("env_allowlist", FAKE_ENV)
    return AcpxRunner(
        str(tmp_path / "profiles"), acpx_path=fake,
        extra_env={"ACPX_FAKE_CAPTURE": str(capture_dir)}, **kw)


def make_packet(tmp_path, account="acct-a", attempt="att-1",
                prompt="do the work", **kw):
    ws = tmp_path / f"ws-{account}-{attempt}"
    ws.mkdir(parents=True, exist_ok=True)
    packet = {"attempt_id": attempt, "account_id": account,
              "cwd": str(ws), "prompt": prompt}
    packet.update(kw)
    return packet


def wait_status(runner, handle, want=("exited", "cancelled", "gone"),
                timeout=10):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        info = runner.inspect(handle)
        if info["status"] in want:
            return info
        time.sleep(0.02)
    pytest.fail(f"{handle} never reached {want}: "
                f"{runner.inspect(handle)}")


def metas(capture_dir, cmd):
    return [dict(kv.split("=", 1)
                 for kv in p.read_text().strip().splitlines())
            for p in sorted(capture_dir.glob(f"*.{cmd}.meta"))]


def argv_of(capture_dir, meta_path):
    """Raw argv recorded by the fake for the process behind meta_path."""
    pid = meta_path.name.split(".")[0]
    lines = (capture_dir / f"{pid}.argv").read_text().splitlines()
    return [l.split("=", 1)[1] for l in lines]


def read_env_file(path):
    return path.read_text()


def profile_files(profile_dir):
    for root, dirs, files in os.walk(profile_dir):
        for name in dirs + files:
            yield os.path.join(root, name)


# -- AC-1: argv, absolute cwd, pinned agent, named session -----------------

@pytest.mark.integration
def test_ac1_start_argv_session_and_completion(tmp_path, fake_acpx, capture):
    runner = make_runner(tmp_path, fake_acpx, capture)
    packet = make_packet(tmp_path, prompt="hello SCENARIO=done",
                         model="fake-model-1")
    handle = runner.start(packet)
    assert handle == f"acpx-{packet['attempt_id']}"

    wait_status(runner, handle)
    [meta_path] = capture.glob("*.prompt.meta")
    meta = dict(kv.split("=", 1)
                for kv in meta_path.read_text().strip().splitlines())
    assert meta["agent"] == "opencode"            # pinned agent
    assert meta["session"] == "sp-acct-a-att-1"   # attempt-specific name
    assert meta["cwd_opt"] == os.path.realpath(packet["cwd"])
    assert meta["pwd"] == os.path.realpath(packet["cwd"])
    assert meta["home"] == os.path.join(
        str(tmp_path / "profiles"), "acct-a", "home")
    assert meta["pfile"].endswith("prompt.txt")

    # exact ordered argv (arguments after the binary): global options
    # precede the pinned agent
    assert argv_of(capture, meta_path) == [
        "--format", "json", "--cwd",
        os.path.realpath(packet["cwd"]), "--model", "fake-model-1",
        "opencode", "prompt", "-s", "sp-acct-a-att-1", "-f",
        os.path.join(str(tmp_path / "profiles"), "acct-a", "attempts",
                     "att-1", "prompt.txt")]

    env_text = b""
    for p in capture.glob("*.prompt.env"):
        env_text += p.read_bytes()
    packet_env = [l for l in env_text.split(b"\n")
                  if l.startswith(b"SCOPEPILOT_PACKET=")][0]
    wire = json.loads(packet_env.split(b"=", 1)[1])
    assert wire["acpx_session"] == "sp-acct-a-att-1"
    assert wire["candidate_ref"] == \
        "refs/scopepilot/attempts/att-1/candidate"

    out = runner.collect(handle)
    assert out["outcome"] == "completed"
    assert out["status"] == "exited"


@pytest.mark.integration
def test_ac1_inspect_send_answer_collect_flow(tmp_path, fake_acpx, capture):
    runner = make_runner(tmp_path, fake_acpx, capture)
    packet = make_packet(tmp_path)
    handle = runner.start(packet)
    assert runner.inspect(handle)["session"] == "sp-acct-a-att-1"
    wait_status(runner, handle)

    runner.send_answer(handle, "decision: proceed SCENARIO=done")
    pmetas = metas(capture, "prompt")
    assert len(pmetas) == 2                       # start + answer prompts
    assert all(m["session"] == "sp-acct-a-att-1" for m in pmetas)
    prompts = list(capture.glob("*.prompt.txt"))
    assert any("decision: proceed" in p.read_text() for p in prompts)

    assert runner.collect(handle)["outcome"] == "completed"


@pytest.mark.integration
def test_ac1_reconstructed_runner_inspect_collect(tmp_path, fake_acpx,
                                                 capture):
    profile_dir = str(tmp_path / "profiles")
    extra = {"ACPX_FAKE_CAPTURE": str(capture)}
    r1 = AcpxRunner(profile_dir, acpx_path=fake_acpx, extra_env=extra,
                    env_allowlist=FAKE_ENV)
    handle = r1.start(make_packet(tmp_path))
    wait_status(r1, handle)

    r2 = AcpxRunner(profile_dir, acpx_path=fake_acpx, extra_env=extra,
                    env_allowlist=FAKE_ENV)
    assert r2.inspect(handle)["status"] == "exited"
    assert r2.collect(handle)["outcome"] == "completed"
    assert r2.probe("att-1") == "launched"
    assert r2.handle_for("att-1") == handle
    assert r2.probe("never-started") == "never"
    assert AcpxRunner(str(tmp_path / "empty")).probe("x") == "unknown"


# -- AC-2: version refusal + allowlisted env -------------------------------

@pytest.mark.unit
def test_ac2_pinned_version_is_literal():
    # independent of the fake's version string so changing the pin is
    # caught even if both were edited together
    assert ACPX_VERSION == "0.23.0"


@pytest.mark.unit
def test_ac2_version_mismatch_refused(tmp_path, capture):
    bad = write_fake_acpx(tmp_path / "badbin" / "acpx", version="9.9.9")
    runner = make_runner(tmp_path, bad, capture)
    with pytest.raises(RuntimeError, match="version mismatch"):
        runner.start(make_packet(tmp_path))
    # refused before launch: no attempt files, no recorded handle
    assert runner.probe("att-1") in ("never", "unknown")


@pytest.mark.unit
def test_ac2_missing_binary_refused(tmp_path, capture):
    runner = make_runner(tmp_path, str(tmp_path / "no-such-acpx"), capture)
    with pytest.raises(RuntimeError, match="not found"):
        runner.start(make_packet(tmp_path))


@pytest.mark.integration
def test_ac2_allowlisted_env_no_inherited_secrets(tmp_path, fake_acpx,
                                                 capture, monkeypatch):
    monkeypatch.setenv("TEST_SECRET_SENTINEL_TOKEN",
                       "CANARY-SECRET-9f3e")
    monkeypatch.setenv("ANOTHER_SENTINEL", "CANARY-SECRET-9f3e")
    runner = make_runner(tmp_path, fake_acpx, capture)
    handle = runner.start(make_packet(tmp_path))
    wait_status(runner, handle)

    [env_file] = capture.glob("*.prompt.env")
    env_text = read_env_file(env_file)
    assert "CANARY-SECRET-9f3e" not in env_text
    assert "TEST_SECRET_SENTINEL_TOKEN" not in env_text
    allowlisted = {l.split("=", 1)[0] for l in env_text.splitlines()}
    assert allowlisted <= {"PATH", "HOME", "TERM", "LANG",
                           "SCOPEPILOT_PACKET", "ACPX_FAKE_CAPTURE",
                           "PWD", "OLDPWD", "SHLVL", "_"}
    # nothing under the profile dir may contain the inherited sentinel
    for f in profile_files(str(tmp_path / "profiles")):
        if os.path.isfile(f):
            assert "CANARY-SECRET-9f3e" not in open(
                f, errors="replace").read()


@pytest.mark.unit
def test_ac2_extra_env_rejects_secret_names(tmp_path, fake_acpx, capture):
    runner = AcpxRunner(
        str(tmp_path / "profiles"), acpx_path=fake_acpx,
        extra_env={"ACPX_FAKE_CAPTURE": str(capture),
                   "PROVIDER_API_KEY": "should-not-pass"},
        env_allowlist=FAKE_ENV)
    with pytest.raises(RuntimeError, match="secret|disallowed"):
        runner.start(make_packet(tmp_path))


@pytest.mark.unit
@pytest.mark.parametrize("name", [
    "HOME", "PATH", "TERM", "LANG", "SCOPEPILOT_PACKET",
    "NODE_OPTIONS", "NODE_PATH", "LD_PRELOAD", "LD_LIBRARY_PATH",
    "DYLD_INSERT_LIBRARIES", "XDG_CONFIG_HOME", "XDG_DATA_HOME",
    "GIT_CONFIG_GLOBAL", "GIT_SSH_COMMAND", "PYTHONPATH",
    "PYTHONSTARTUP", "BASH_ENV", "NPM_CONFIG_PREFIX",
])
def test_ac2_extra_env_rejects_reserved_names(tmp_path, fake_acpx,
                                              capture, name):
    """AC-2/F2: adapter settings must never override the private HOME or
    inject code/config paths into the child."""
    runner = AcpxRunner(
        str(tmp_path / "profiles"), acpx_path=fake_acpx,
        extra_env={"ACPX_FAKE_CAPTURE": str(capture), name: "injected"},
        env_allowlist=FAKE_ENV)
    with pytest.raises(RuntimeError, match="refusing"):
        runner.start(make_packet(tmp_path))


@pytest.mark.integration
def test_ac2_provider_output_redacted(tmp_path, fake_acpx, capture):
    """AC-2/F6: secrets in provider stdout/stderr never reach log files
    or the collect() detail."""
    runner = make_runner(tmp_path, fake_acpx, capture)
    handle = runner.start(
        make_packet(tmp_path, prompt="x SCENARIO=secret"))
    wait_status(runner, handle)
    out = runner.collect(handle)
    assert out["outcome"] == "permanent_failure"
    state = runner._load()["handles"][handle]
    log = open(state["log_path"]).read()
    err = open(state["err_path"]).read()
    assert "FAKECANARY" not in log
    assert "sk-FAKECANARY" not in log
    assert "CANARYSTILLSECRET987" not in err
    assert "<redacted>" in log and "<redacted>" in err
    assert "FAKECANARY" not in (out["detail"] or "")
    assert "CANARYSTILLSECRET987" not in (out["detail"] or "")


# -- AC-1: outcome classification ------------------------------------------

@pytest.mark.unit
def test_ac1_classifier_rejects_contradictory_evidence():
    """AC-1/F1: a completion marker never wins over explicit failure or
    decision evidence, and malformed stream lines veto 'completed'."""
    done = {"result": {"stopReason": "end_turn"}}
    auth = {"error": {"code": "authentication failed: unauthorized"}}
    rate = {"error": {"message": "rate limit: HTTP 429"}}
    dec = {"method": "session/request_permission"}
    assert _classify_events([done])[0] == "completed"
    assert _classify_events([done], malformed=1)[0] == "unknown"
    assert _classify_events([done, auth])[0] == "permanent_failure"
    assert _classify_events([done, dec])[0] == "needs_decision"
    assert _classify_events([done, rate])[0] == "retryable_failure"
    assert _classify_events([], malformed=2)[0] == "unknown"
    # an explicit error object is failure evidence even when its text
    # matches no known substring, and a nonzero exit vetoes 'completed'
    unexpected = {"error": {"code": "unexpected_error"}}
    out, _ = _classify_events([done, unexpected])
    assert out in ("unknown", "retryable_failure", "permanent_failure")
    assert out != "completed"
    assert _classify_events([done], exit_code=1)[0] == "unknown"
    assert _classify_events([done], exit_code=0)[0] == "completed"
    # an absent/falsy error member is not failure evidence
    assert _classify_events([{"error": None}, done])[0] == "completed"
    assert _classify_events([{"error": "none"}, done])[0] == "completed"
    assert _classify_events([{"type": "error"}], exit_code=1)[0] == \
        "unknown"


@pytest.mark.integration
@pytest.mark.parametrize("scenario,expected", [
    ("done", "completed"),
    ("decision", "needs_decision"),
    ("rate", "retryable_failure"),
    ("auth", "permanent_failure"),
    ("garbage", "unknown"),
    ("done_garbage", "unknown"),       # F1: done + truncated → unknown
    ("done_auth", "permanent_failure"),  # F1: explicit auth failure wins
    ("done_error", "unknown"),    # F1: explicit unrecognised error vetoes
    ("silent", "unknown"),
])
def test_ac1_outcome_classes(tmp_path, fake_acpx, capture,
                             scenario, expected):
    runner = make_runner(tmp_path, fake_acpx, capture)
    handle = runner.start(
        make_packet(tmp_path, attempt=f"att-{scenario}",
                    prompt=f"run SCENARIO={scenario}"))
    wait_status(runner, handle)
    out = runner.collect(handle)
    assert out["outcome"] == expected
    assert out["outcome"] in (
        "completed", "needs_decision", "retryable_failure",
        "permanent_failure", "unknown")


@pytest.mark.integration
def test_ac1_running_process_collects_unknown(tmp_path, fake_acpx, capture):
    runner = make_runner(tmp_path, fake_acpx, capture)
    handle = runner.start(
        make_packet(tmp_path, prompt="x SCENARIO=sleep"))
    try:
        out = runner.collect(handle)
        assert out["outcome"] == "unknown"
        assert out["status"] == "running"
    finally:
        runner.cancel(handle)


@pytest.mark.integration
def test_ac1_cancel_verifies_child_dead(tmp_path, fake_acpx, capture):
    runner = make_runner(tmp_path, fake_acpx, capture)
    handle = runner.start(
        make_packet(tmp_path, prompt="x SCENARIO=sleep"))
    pid = runner.inspect(handle)["pid"]
    runner.cancel(handle)
    with pytest.raises(ProcessLookupError):
        os.kill(pid, 0)                     # really gone, not just asked
    assert runner.inspect(handle)["status"] == "cancelled"
    out = runner.collect(handle)
    assert out["outcome"] == "permanent_failure"
    # cooperative cancel was requested on the same session first
    [meta] = metas(capture, "cancel")
    assert meta["session"] == "sp-acct-a-att-1"


@pytest.mark.integration
def test_ac1_reconstructed_cancel_kills_owned_child(tmp_path, fake_acpx,
                                                  capture):
    """AC-1/A1: after a coordinator restart the runner may still kill
    the child — the persisted (boot_id, starttime) identity matches."""
    profile = str(tmp_path / "profiles")
    extra = {"ACPX_FAKE_CAPTURE": str(capture)}
    r1 = AcpxRunner(profile, acpx_path=fake_acpx, extra_env=extra,
                    env_allowlist=FAKE_ENV)
    handle = r1.start(make_packet(tmp_path, prompt="x SCENARIO=sleep"))
    pid = r1.inspect(handle)["pid"]

    r2 = AcpxRunner(profile, acpx_path=fake_acpx, extra_env=extra,
                    env_allowlist=FAKE_ENV)
    assert r2._procs.get(handle) is None      # simulated restart
    r2.cancel(handle)
    assert r2.inspect(handle)["status"] == "cancelled"
    assert not _pid_alive(pid)                # zombie counts as dead
    proc = r1._procs[handle]
    proc.wait()                               # reap


@pytest.mark.integration
def test_ac1_cancel_never_signals_reused_pid(tmp_path, fake_acpx,
                                             capture):
    """AC-1/F3: a persisted pid now held by a different process is never
    signalled — identity mismatch already proves the child is gone."""
    profile = str(tmp_path / "profiles")
    extra = {"ACPX_FAKE_CAPTURE": str(capture)}
    r1 = AcpxRunner(profile, acpx_path=fake_acpx, extra_env=extra,
                    env_allowlist=FAKE_ENV)
    handle = r1.start(make_packet(tmp_path, prompt="x SCENARIO=sleep"))
    stranger = subprocess.Popen(["sleep", "60"])
    try:
        state = json.loads(open(r1.state_path).read())
        # repoint the handle at an unrelated live pid with a stale
        # recorded identity → the live process mismatches = squatter
        ident = state["handles"][handle]["proc_identity"]
        state["handles"][handle]["pid"] = stranger.pid
        state["handles"][handle]["proc_identity"] = [ident[0], "1"]
        with open(r1.state_path, "w") as f:
            json.dump(state, f)
        r2 = AcpxRunner(profile, acpx_path=fake_acpx, extra_env=extra,
                        env_allowlist=FAKE_ENV)
        r2.cancel(handle)
        assert stranger.poll() is None        # never signalled
        assert r2.inspect(handle)["status"] == "cancelled"
    finally:
        stranger.kill()
        stranger.wait()
        r1.cancel(handle)                     # kill real child via Popen


@pytest.mark.integration
def test_ac1_cancel_refuses_unverifiable_pid(tmp_path, fake_acpx,
                                             capture):
    """AC-1/F3: without a recorded identity a live pid cannot be proven
    ours — cancel fails closed instead of signalling a stranger."""
    profile = tmp_path / "profiles"
    profile.mkdir()
    stranger = subprocess.Popen(["sleep", "60"])
    try:
        state = {"handles": {"acpx-att-9": {
            "attempt_id": "att-9", "account_id": "acct-a",
            "pid": stranger.pid, "proc_identity": None,
            "session": "sp-acct-a-att-9", "cwd": str(tmp_path),
            "home": str(tmp_path), "attempt_dir": str(tmp_path),
            "log_path": str(profile / "events.ndjson"),
            "err_path": str(profile / "stderr.log"),
            "candidate_ref":
                "refs/scopepilot/attempts/att-9/candidate",
            "status": "running"}}}
        (profile / "handles.json").write_text(json.dumps(state))
        runner = AcpxRunner(
            str(profile), acpx_path=fake_acpx,
            extra_env={"ACPX_FAKE_CAPTURE": str(capture)},
            env_allowlist=FAKE_ENV)
        with pytest.raises(RuntimeError, match="verify termination"):
            runner.cancel("acpx-att-9")
        assert stranger.poll() is None        # untouched
        assert runner._load()["handles"]["acpx-att-9"]["status"] == \
            "unknown"
    finally:
        stranger.kill()
        stranger.wait()


# -- AC-5: fail-closed validation + file privacy ----------------------------

@pytest.mark.unit
def test_ac5_missing_isolation_fields_fail_closed(tmp_path, fake_acpx,
                                                  capture):
    runner = make_runner(tmp_path, fake_acpx, capture)
    # scheduler-convention packet (no account_id/cwd/prompt) must refuse
    with pytest.raises(RuntimeError, match="missing required"):
        runner.start({"attempt_id": "att-1", "task_id": "t1"})


@pytest.mark.unit
@pytest.mark.parametrize("field,value", [
    ("account_id", "../escape"),
    ("attempt_id", "att 1; rm -rf"),
    ("cwd", "relative/dir"),
    ("candidate_ref", "refs/heads/shared"),
])
def test_ac5_invalid_packet_fields_refused(tmp_path, fake_acpx, capture,
                                           field, value):
    runner = make_runner(tmp_path, fake_acpx, capture)
    packet = make_packet(tmp_path, **{field: value})
    with pytest.raises(RuntimeError):
        runner.start(packet)


@pytest.mark.unit
def test_ac5_candidate_ref_must_be_attempt_scoped(tmp_path, fake_acpx,
                                                  capture):
    runner = make_runner(tmp_path, fake_acpx, capture)
    with pytest.raises(RuntimeError, match="attempt-scoped"):
        runner.start(make_packet(
            tmp_path, candidate_ref="refs/scopepilot/attempts/other/x"))


@pytest.mark.unit
def test_ac5_candidate_ref_prefix_is_own_attempt(tmp_path, fake_acpx,
                                                 capture):
    """AC-4/A2: the first path component beneath the attempts prefix
    must be the packet's own attempt_id — a ref under another attempt's
    namespace is refused even if it contains our id deeper down."""
    runner = make_runner(tmp_path, fake_acpx, capture)
    with pytest.raises(RuntimeError, match="attempt-scoped"):
        runner.start(make_packet(
            tmp_path, attempt="att-b",
            candidate_ref="refs/scopepilot/attempts/att-a/att-b/"
                          "candidate"))
    with pytest.raises(RuntimeError, match="attempt-scoped"):
        runner.start(make_packet(
            tmp_path,
            candidate_ref="refs/scopepilot/attempts/att-1x/evil"))
    with pytest.raises(RuntimeError, match="attempt-scoped"):
        runner.start(make_packet(
            tmp_path,
            candidate_ref="refs/scopepilot/attempts/att-1/../escape"))
    with pytest.raises(RuntimeError, match="attempt-scoped"):
        runner.start(make_packet(
            tmp_path,
            candidate_ref="refs/scopepilot/attempts/att-1"))


@pytest.mark.integration
def test_ac5_nested_ref_beneath_own_attempt_accepted(tmp_path,
                                                     fake_acpx, capture):
    runner = make_runner(tmp_path, fake_acpx, capture)
    handle = runner.start(make_packet(
        tmp_path,
        candidate_ref="refs/scopepilot/attempts/att-1/wip/candidate"))
    wait_status(runner, handle)
    assert runner.collect(handle)["outcome"] == "completed"


@pytest.mark.integration
def test_ac5_profile_files_are_private(tmp_path, fake_acpx, capture):
    runner = make_runner(tmp_path, fake_acpx, capture)
    runner.start(make_packet(tmp_path))
    for f in profile_files(str(tmp_path / "profiles")):
        mode = stat.S_IMODE(os.stat(f).st_mode)
        if os.path.isdir(f):
            assert mode == 0o700, f"{f} mode {oct(mode)}"
        else:
            assert mode == 0o600, f"{f} mode {oct(mode)}"


# -- AC-2/F2: extra_env is an explicit allowlist, not a denylist ----------

@pytest.mark.unit
@pytest.mark.parametrize("name", [
    # innocuous-looking but unapproved settings must also be refused:
    # proxy/cert/loader/provider names can reroute traffic, alter TLS
    # trust or point tooling at attacker-controlled config (F2)
    "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE",
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
    "AWS_PROFILE", "SSH_AUTH_SOCK", "DOCKER_HOST", "KUBECONFIG",
    "LC_ALL", "EDITOR", "OPENCODE_CONFIG", "ANTHROPIC_BASE_URL",
    "ACPX_QUEUE_OWNER_ARGS", "ACPX_AUTH_FAKE",
])
def test_ac2_extra_env_rejects_unapproved_names(tmp_path, fake_acpx,
                                              capture, name):
    """AC-2/F2: only names the embedder explicitly allowlisted may reach
    the child — anything else is refused before the child launches."""
    runner = AcpxRunner(
        str(tmp_path / "profiles"), acpx_path=fake_acpx,
        extra_env={"ACPX_FAKE_CAPTURE": str(capture), name: "injected"},
        env_allowlist=FAKE_ENV)
    with pytest.raises(RuntimeError, match="refusing"):
        runner.start(make_packet(tmp_path))


@pytest.mark.unit
def test_ac2_extra_env_needs_explicit_allowlist(tmp_path, fake_acpx):
    """AC-2/F2: the allowlist is per-name; a name not granted is refused,
    and reserved/secret-looking names can never be granted."""
    r = AcpxRunner(str(tmp_path / "p"), acpx_path=fake_acpx,
                   extra_env={"MY_SAFE_VAR": "v"})
    with pytest.raises(RuntimeError, match="refusing"):
        r._env("/tmp/x")
    r = AcpxRunner(str(tmp_path / "p"), acpx_path=fake_acpx,
                   extra_env={"MY_SAFE_VAR": "v"},
                   env_allowlist=("MY_SAFE_VAR",))
    assert r._env("/tmp/x")["MY_SAFE_VAR"] == "v"
    r = AcpxRunner(str(tmp_path / "p"), acpx_path=fake_acpx,
                   extra_env={"HOME": "/evil"},
                   env_allowlist=("HOME",))
    with pytest.raises(RuntimeError, match="refusing"):
        r._env("/tmp/x")
    r = AcpxRunner(str(tmp_path / "p"), acpx_path=fake_acpx,
                   extra_env={"MY_TOKEN": "v"},
                   env_allowlist=("MY_TOKEN",))
    with pytest.raises(RuntimeError, match="refusing"):
        r._env("/tmp/x")


# -- AC-2/F6: arbitrary provider secrets never reach logs or detail ------

@pytest.mark.integration
def test_ac2_unlabelled_provider_secret_redacted(tmp_path, fake_acpx,
                                                 capture):
    """AC-2/F6: a credential matching no labelled pattern (no key=, no
    known token prefix) still never lands in the persisted logs or in
    collect()'s returned detail."""
    runner = make_runner(tmp_path, fake_acpx, capture)
    handle = runner.start(
        make_packet(tmp_path, prompt="x SCENARIO=unlabelled_secret"))
    wait_status(runner, handle)
    out = runner.collect(handle)
    assert out["outcome"] != "completed"
    state = runner._load()["handles"][handle]
    for f in (state["log_path"], state["err_path"]):
        text = open(f).read()
        assert "CANARYVALUE123" not in text
        assert "CANARYRAWTOKEN456xyz" not in text
        assert "<redacted>" in text
    assert "CANARYVALUE123" not in (out["detail"] or "")
    assert "CANARYRAWTOKEN456xyz" not in (out["detail"] or "")


# -- AC-1/A3/F9: evidence survives coordinator process death --------------

COORD_LAUNCH = """\
import json, os, sys
sys.path.insert(0, sys.argv[4])
from scopepilot.runners import AcpxRunner
r = AcpxRunner(sys.argv[1], acpx_path=sys.argv[2],
               extra_env={"ACPX_FAKE_CAPTURE": sys.argv[3],
                          "ACPX_FAKE_DELAY": "2"},
               env_allowlist=("ACPX_FAKE_CAPTURE", "ACPX_FAKE_DELAY"))
print(r.start(json.loads(sys.argv[5])), flush=True)
os._exit(0)   # hard exit mid-attempt — simulates coordinator death
"""


@pytest.mark.integration
def test_ac1_output_survives_coordinator_death(tmp_path, fake_acpx,
                                               capture):
    """AC-1/A3/F9: the child writes straight to its private files, so a
    coordinator process that exits mid-attempt cannot take the child's
    output stream with it; a reconstructed runner recovers the result."""
    repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    profile = tmp_path / "profiles"
    packet = make_packet(tmp_path, prompt="work SCENARIO=delayed")
    proc = subprocess.run(
        [sys.executable, "-c", COORD_LAUNCH, str(profile), fake_acpx,
         str(capture), repo, json.dumps(packet)],
        capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stderr
    handle = proc.stdout.strip().splitlines()[-1]
    assert handle == "acpx-att-1"

    # the spawning process is gone; a reconstructed runner still sees
    # the child run to completion and collects its emitted evidence
    r2 = AcpxRunner(
        str(profile), acpx_path=fake_acpx,
        extra_env={"ACPX_FAKE_CAPTURE": str(capture)},
        env_allowlist=FAKE_ENV)
    wait_status(r2, handle, timeout=20)
    out = r2.collect(handle)
    assert out["status"] == "exited"
    assert out["outcome"] == "completed"
