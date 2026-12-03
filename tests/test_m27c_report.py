"""M27C worker-report channel tests (AC-R1..R4, T1..T4)."""

import builtins
import io
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

import pytest

from scopepilot import autopilot, gitops, outputs, sandbox, scheduler
from scopepilot.runners import LocalRunner, _LOCAL_SUPERVISOR_SCRIPT
from helpers import attempt_row, exact, make_account, make_local_packet, make_task, task_row
from test_m16_live_worker import _install_no_secret_read_guard


def _report(task_id="t1", task_revision=1, attempt_id="att", project_id="p1",
            candidate_sha="a" * 40, **updates):
    doc = {
        "schema_version": 1,
        "project_id": project_id,
        "task_id": task_id,
        "task_revision": f"{task_id}-r{task_revision}",
        "attempt_id": attempt_id,
        "candidate_sha": candidate_sha,
        "changed_files": [{"path": "canary.py", "change": "added"}],
        "ac_map": [],
        "checks": [],
        "risks": [],
    }
    doc.update(updates)
    return doc


def _seeded_runner(tmp_path, *, exit_code=0, write_report=None, report_name="worker-report.json"):
    data_dir = tmp_path / "data"
    inbox = tmp_path / "inbox"
    inbox.mkdir()
    attempt_dir = data_dir / "local.json.attempts" / "att"
    attempt_dir.mkdir(parents=True)
    (attempt_dir / "exit_code").write_text(str(exit_code))
    if write_report is not None:
        target = inbox / report_name
        if callable(write_report):
            write_report(target)
        else:
            target.write_text(write_report)
    runner = LocalRunner(str(data_dir / "local.json"))
    runner._save({"handles": {"local-att": {
        "attempt_id": "att", "pid": 99999999, "status": "running",
        "inbox": str(inbox), "attempt_dir": str(attempt_dir),
    }}})
    return runner, inbox


def test_ac_r1_prompt_renders_report_contract():
    packet = {
        "task_id": "t1", "task_revision": 2, "project_id": "p1",
        "goal_revision": "G1", "milestone_revision": "M1", "role": "worker", "backend": "local",
        "outcome_id": "O1", "candidate_ref": "refs/scopepilot/attempts/a/candidate",
        "base_sha": "b" * 40, "allowed_paths": ["canary.py"],
        "criterion_ids": [], "check_specs": [], "deadline_at": 123,
    }
    prompt = scheduler._prompt(packet)
    assert "$SCOPEPILOT_REPORT_PATH" in prompt
    assert "ONE strict JSON worker_report object" in prompt
    for key in ("schema_version", "project_id", "task_id", "task_revision",
                "attempt_id", "candidate_sha", "changed_files", "ac_map",
                "checks", "risks"):
        assert key in prompt
    assert "stdout is not the worker report channel" in prompt
    acpx = scheduler._prompt({**packet, "backend": "acpx"})
    assert "$SCOPEPILOT_REPORT_PATH" not in acpx
    assert "reply with the candidate git SHA and a worker report" in acpx
    critic = scheduler._prompt({**packet, "role": "critic"})
    assert "$SCOPEPILOT_REPORT_PATH" in critic
    assert "critic_verdict" in critic
    assert "worker_report object" not in critic


class _FakeProc:
    pid = 424242

    def poll(self):
        return None


def _mock_scope(monkeypatch):
    monkeypatch.setattr(
        LocalRunner, "_await_scope_entry",
        staticmethod(lambda proc, attempt_id, scope_unit, timeout=10.0: {
            "scope_unit": scope_unit,
            "cgroup_path": f"/sys/fs/cgroup/user.slice/{scope_unit}",
            "cgroup_inode": [0, 0],
            "scope_invocation_id": None,
        }))


def test_ac_r1_child_env_carries_fixed_inbox_report_path(monkeypatch, tmp_path):
    packet = make_local_packet(tmp_path, attempt_id="att-env")
    # A preexisting hostile leaf symlink must not retarget the fixed report
    # path in the child environment; collection later refuses the symlink.
    outside = tmp_path / "outside-report.json"
    outside.write_text("{}")
    os.symlink(outside, Path(packet["inbox"]) / "worker-report.json")
    runner = LocalRunner(str(tmp_path / "runner-state.json"))
    calls = []
    real_popen = subprocess.Popen

    def popen_spy(argv, *args, **kwargs):
        if (isinstance(argv, (list, tuple))
                and any(x == _LOCAL_SUPERVISOR_SCRIPT for x in argv)):
            calls.append((list(argv), dict(kwargs.get("env") or {})))
            return _FakeProc()
        return real_popen(argv, *args, **kwargs)

    monkeypatch.setattr(subprocess, "Popen", popen_spy)
    _mock_scope(monkeypatch)
    handle = runner.start(packet)
    assert calls, "supervisor launch was not captured"
    _argv, outer_env = calls[0]
    expected = os.path.join(os.path.realpath(packet["inbox"]), "worker-report.json")
    assert outer_env["SCOPEPILOT_REPORT_PATH"] == expected
    assert outer_env["SCOPEPILOT_REPORT_PATH"] != os.path.realpath(outside)
    # The sandboxed child receives the same fixed path inside its already
    # rw-bound inbox; the supervisor threads only this exact variable through.
    assert "SCOPEPILOT_REPORT_PATH" in outer_env
    assert runner.inspect(handle)["status"] in {"running", "unknown"}


def test_ac_r1_trusted_env_fixed_in_sandbox(tmp_path):
    """SCOPEPILOT_REPORT_PATH is part of sandbox.TRUSTED_ENV statically."""
    assert "SCOPEPILOT_REPORT_PATH" in sandbox.TRUSTED_ENV
    wt = tmp_path / "wt"
    ib = tmp_path / "inbox"
    home = ib / "home"
    wt.mkdir()
    ib.mkdir()
    argv = sandbox.sandbox_argv(
        str(wt), str(ib),
        {
            "HOME": str(home),
            "SCOPEPILOT_PACKET": "{}",
            "SCOPEPILOT_REPORT_PATH": str(ib / "worker-report.json"),
        },
    )
    assert "--setenv" in argv
    idx = [i for i, tok in enumerate(argv) if tok == "SCOPEPILOT_REPORT_PATH"]
    assert len(idx) == 1
    assert argv[idx[0] + 1] == str(ib / "worker-report.json")


def test_ac_r2_valid_report_is_collect_output(tmp_path):
    text = json.dumps(_report())
    runner, _inbox = _seeded_runner(tmp_path, write_report=text)
    col = runner.collect("local-att")
    assert col["outcome"] == "completed"
    assert col["output"] == text


def test_local_critic_uses_same_file_channel_with_verdict_schema(tmp_path):
    verdict = {"schema_version": 1, "review_job_id": "review-1",
               "gate": "task", "project_id": "p1",
               "subject_revision": "t1-r1", "criteria_revision": "1",
               "verdict": "PASS", "findings": [], "assumptions": []}
    text = json.dumps(verdict)
    runner, _ = _seeded_runner(tmp_path, write_report=text)
    col = runner.collect("local-att")
    assert col["output"] == text
    assert outputs.parse_output("critic", col["output"]).ok
    assert "report_error" not in col


def test_ac_r2_missing_report(tmp_path):
    runner, _inbox = _seeded_runner(tmp_path)
    col = runner.collect("local-att")
    assert col["output"] is None
    assert col["report_error"] == "missing"


def test_ac_r2_symlink_outside_inbox_is_not_followed(tmp_path):
    outside = tmp_path / "outside.json"
    outside.write_text(json.dumps(_report()))
    def link(target):
        target.symlink_to(outside)
    runner, _inbox = _seeded_runner(tmp_path, write_report=link)
    col = runner.collect("local-att")
    assert col["output"] is None
    assert col["report_error"] == "not-regular"
    assert outside.read_text() not in repr(col)


def test_ac_r2_dangling_symlink_is_not_followed(tmp_path):
    def link(target):
        target.symlink_to(tmp_path / "does-not-exist.json")
    runner, _inbox = _seeded_runner(tmp_path, write_report=link)
    col = runner.collect("local-att")
    assert col["output"] is None
    assert col["report_error"] == "not-regular"


def test_ac_r2_non_regular_file(tmp_path):
    runner, inbox = _seeded_runner(tmp_path)
    os.mkdir(inbox / "worker-report.json")
    col = runner.collect("local-att")
    assert col["output"] is None
    assert col["report_error"] == "not-regular"


def test_ac_r2_fifo_is_refused_without_blocking(tmp_path):
    runner, inbox = _seeded_runner(tmp_path)
    os.mkfifo(inbox / "worker-report.json")
    col = runner.collect("local-att")
    assert col["output"] is None
    assert col["report_error"] == "not-regular"


def test_ac_r2_oversize_report(tmp_path):
    payload = json.dumps(_report(summary="x" * (64 * 1024)))
    runner, _inbox = _seeded_runner(tmp_path, write_report=payload)
    col = runner.collect("local-att")
    assert col["output"] is None
    assert col["report_error"] == "oversize"


def test_ac_r2_exact_64k_boundary_passes(tmp_path):
    base = json.dumps(_report(summary=""))
    pad_len = outputs.WORKER_REPORT_MAX_BYTES - len(base.encode("utf-8"))
    payload = json.dumps(_report(summary="x" * pad_len))
    assert len(payload.encode("utf-8")) == outputs.WORKER_REPORT_MAX_BYTES
    runner, _inbox = _seeded_runner(tmp_path, write_report=payload)
    col = runner.collect("local-att")
    assert col["output"] == payload
    assert "report_error" not in col


_D291_SECRET_SAMPLES = [
    ("sk-dash", "sk-0123456789abcdef"),
    ("sk-underscore", "SK_live_0123456789abcdef"),
    ("ghp", "ghp_0123456789abcdefghij"),
    ("gho", "gho_0123456789abcdefghij"),
    ("ghu", "ghu_0123456789abcdefghij"),
    ("ghs", "ghs_0123456789abcdefghij"),
    ("ghr", "GHR_0123456789ABCDEFGHIJ"),
    ("github_pat", "github_pat_token123"),
    ("xoxa", "xoxa-123"),
    ("xoxb", "xoxb-123"),
    ("xoxp", "xoxp-123"),
    ("xoxo", "xoxo-123"),
    ("xoxs", "xoxs-123"),
    ("xoxr", "XOXR-123"),
    ("akia", "AKIA0123456789ABCDEF"),
    ("asia", "asia0123456789abcdef"),
    ("eyj", "eyJhbGciOiJIUzI1NiJ9.payload"),
    ("glpat", "glpat-0123456789abcdef"),
    ("pem-begin", "-----BEGIN OPENSSH PRIVATE KEY-----"),
]


@pytest.mark.parametrize("kind,secret_text", _D291_SECRET_SAMPLES)
@pytest.mark.parametrize("placement", ["start", "slash_prefix", "nested_ac_map"])
def test_ac_r2_d291_secret_shapes_refuse_whole_report(
        tmp_path, kind, secret_text, placement):
    if placement == "start":
        doc = _report(summary=secret_text)
    elif placement == "slash_prefix":
        doc = _report(summary=f"/tmp/{secret_text}")
    else:
        doc = _report(ac_map=[{
            "criterion_id": "AC-1",
            "code": ["scopepilot/outputs.py"],
            "tests": ["tests/test_m27c_report.py"],
            "evidence": [f"prefix/{secret_text}"],
        }])
    payload = json.dumps(doc)
    runner, _inbox = _seeded_runner(tmp_path, write_report=payload)
    col = runner.collect("local-att")
    assert col["output"] is None, f"{kind} ({placement}) was not refused"
    assert col["report_error"] == "secret-shaped"
    assert secret_text.lower() not in json.dumps(col).lower()


def test_ac_r2_d291_valid_task_paths_and_keys_pass(tmp_path):
    """D-291: task_id/task_revision keys and values like scopepilot/task_spec.py
    and /tmp/task-x pass strict-JSON value-only key-shape scanning."""
    doc = _report(
        changed_files=[
            {"path": "scopepilot/task_spec.py", "change": "modified"},
            {"path": "/tmp/task-x", "change": "added"},
        ],
        summary="Updated scopepilot/task_spec.py and /tmp/task-x",
    )
    payload = json.dumps(doc)
    runner, _inbox = _seeded_runner(tmp_path, write_report=payload)
    col = runner.collect("local-att")
    assert col["output"] == payload
    assert "report_error" not in col
    parsed = outputs.parse_output("worker", col["output"])
    assert parsed.ok


def test_d293_freeform_property_names_are_scanned(tmp_path):
    good = tmp_path / "good"
    good.mkdir()
    payload = json.dumps(_report(threat_map={"T1": "mitigated"}))
    runner, _ = _seeded_runner(good, write_report=payload)
    assert runner.collect("local-att")["output"] == payload
    bad = tmp_path / "bad"
    bad.mkdir()
    secret = "sk_0123456789abcdef"
    runner, _ = _seeded_runner(
        bad, write_report=json.dumps(_report(threat_map={secret: "mitigated"})))
    col = runner.collect("local-att")
    assert col["output"] is None
    assert col["report_error"] == "secret-shaped"
    assert secret not in repr(col)


def test_ac_r2_d291_duplicate_key_earlier_secret_value_refused(tmp_path):
    """Duplicate JSON keys cannot hide a secret in an overwritten value."""
    payload = (
        '{"schema_version":1,"project_id":"p1","task_id":"t1",'
        '"task_revision":"t1-r1","attempt_id":"att","candidate_sha":"'
        + "a" * 40
        + '","changed_files":[],"ac_map":[],"checks":[],"risks":[],'
        '"summary":"sk-0123456789abcdef","summary":"clean"}'
    )
    runner, _inbox = _seeded_runner(tmp_path, write_report=payload)
    col = runner.collect("local-att")
    assert col["output"] is None
    assert col["report_error"] == "secret-shaped"


def test_ac_r2_d291_residual_glued_to_preceding_letters_documented(tmp_path):
    """D-291 documented residual: a key shape glued directly to preceding
    alphanumeric characters (no non-alphanumeric boundary) is not matched."""
    glued = "prefixsk-0123456789abcdef"
    payload = json.dumps(_report(summary=glued))
    runner, _inbox = _seeded_runner(tmp_path, write_report=payload)
    col = runner.collect("local-att")
    assert col["output"] == payload
    assert "report_error" not in col


def test_ac_r2_malformed_json_with_secret_refused_without_secret_is_unparsable(
        tmp_path):
    p1 = tmp_path / "secret"
    p1.mkdir()
    runner, _inbox = _seeded_runner(
        p1, write_report='{"summary": "sk-0123456789abcdef"')
    col = runner.collect("local-att")
    assert col["output"] is None
    assert col["report_error"] == "secret-shaped"

    p2 = tmp_path / "unparsable"
    p2.mkdir()
    runner2, _inbox2 = _seeded_runner(p2, write_report="{not valid json")
    col2 = runner2.collect("local-att")
    assert col2["output"] is None
    assert col2["report_error"] == "unparsable"
    assert "{not valid json" not in repr(col2)
    res2 = outputs.parse_output("worker", col2["output"])
    failure2 = outputs.classify_failure(res2, col2["log"], exit_code=0)
    assert failure2.error_class == "incorrect_result"
    assert failure2.counts_against_budget is True
    assert failure2.evidence.startswith("worker report unparsable: ")


def test_ac_r2_lead_reproducer_prefix_escaped_secret_refused_end_to_end(tmp_path):
    """P1 regression: prefix garbage + \\uXXXX escaped secret is detected by
    worker_report_secret_shaped, rejected by parse_worker_report and
    read_worker_report/collect with zero leakage, while parse_output preserves
    other-runner prose extraction."""
    s = (
        "prefix "
        + json.dumps(_report(summary="sk-abcdefghijklmnop")).replace(
            "sk-abcdefghijklmnop", r"\u0073k-abcdefghijklmnop"
        )
    )
    assert outputs.worker_report_secret_shaped(s) is True

    strict_res = outputs.parse_worker_report(s)
    assert not strict_res.ok
    assert strict_res.error == outputs.NOT_JSON
    assert strict_res.detail == "secret-shaped"
    assert strict_res.doc is None
    assert "sk-abcdefghijklmnop" not in repr(strict_res)
    assert r"\u0073k-abcdefghijklmnop" not in repr(strict_res)

    runner, _inbox = _seeded_runner(tmp_path, write_report=s)
    col = runner.collect("local-att")
    assert col["output"] is None
    assert col["report_error"] == "secret-shaped"
    assert col["log"] == outputs.worker_report_channel_log("secret-shaped")
    assert "sk-abcdefghijklmnop" not in repr(col)
    assert r"\u0073k-abcdefghijklmnop" not in repr(col)

    failure = outputs.classify_failure(
        outputs.parse_output("worker", col["output"]), col["log"], exit_code=0)
    assert failure.error_class == "incorrect_result"
    assert failure.counts_against_budget is True
    assert failure.evidence == "worker report secret-shaped"

    # Other runner interfaces (stdout parse_output) preserve prose extraction.
    assert outputs.parse_output("worker", "prose\n" + json.dumps(_report())).ok


@pytest.mark.parametrize("payload", [
    'prefix ' + json.dumps(_report()),
    json.dumps(_report()) + ' suffix',
    json.dumps(_report()) + '\n' + json.dumps(_report()),
    "[1, 2, 3]",
    "{'a': 1}",
    '{"a": 1,}',
    '{"a": NaN}',
    "",
    "   \n\t ",
])
def test_ac_r2_non_strict_report_refused_without_returning_content(
        tmp_path, payload):
    assert outputs.worker_report_secret_shaped(payload) is False
    runner, _inbox = _seeded_runner(tmp_path, write_report=payload)
    col = runner.collect("local-att")
    assert col["output"] is None
    assert col["report_error"] == "unparsable"
    assert col["log"].startswith(outputs.worker_report_channel_log("unparsable"))
    if payload.strip():
        assert payload not in repr(col)
    strict_res = outputs.parse_worker_report(payload)
    assert not strict_res.ok
    assert strict_res.doc is None
    failure = outputs.classify_failure(
        outputs.parse_output("worker", col["output"]), col["log"], exit_code=0)
    assert failure.error_class == "incorrect_result"
    assert failure.counts_against_budget is True
    assert failure.evidence.startswith("worker report unparsable: ")


@pytest.mark.parametrize("payload", [
    '{"summary": "\\u0073k-abcdefghijklmnop"',
    '{"summary": "sk\\u002dabcdefghijklmnop',
    json.dumps(_report(summary="sk-abcdefghijklmnop")).replace(
        "sk-abcdefghijklmnop", r"\u0073k-abcdefghijklmnop"
    ) + " suffix",
    '{"summary": "\\ud83d\\ude00\\/\\u0073k-abcdefghijklmnop"',
    '{"summary": "x", bad: 1, "z": "ghp\\u005f0123456789abcdefghij"}',
    "[" * 2000 + '"sk-0123456789abcdef"' + "]" * 2000,
])
def test_ac_r2_malformed_escaped_secret_payloads_refused_without_leak(
        tmp_path, payload):
    assert outputs.worker_report_secret_shaped(payload) is True
    runner, _inbox = _seeded_runner(tmp_path, write_report=payload)
    col = runner.collect("local-att")
    assert col["output"] is None
    assert col["report_error"] == "secret-shaped"
    assert "sk-" not in repr(col).lower()
    assert "ghp_" not in repr(col).lower()
    assert r"\u0073" not in repr(col).lower()


def test_ac_r2_d291_escaped_glued_residual_and_literal_backslash(tmp_path):
    glued_valid = json.dumps(
        _report(summary="prefixsk-abcdefghijklmnop")
    ).replace("sk-abcdefghijklmnop", r"\u0073k-abcdefghijklmnop")
    assert outputs.worker_report_secret_shaped(glued_valid) is False

    glued_prefixed = "prefix " + glued_valid
    assert outputs.worker_report_secret_shaped(glued_prefixed) is False
    runner, _inbox = _seeded_runner(tmp_path, write_report=glued_prefixed)
    col = runner.collect("local-att")
    assert col["output"] is None
    assert col["report_error"] == "unparsable"

    literal_backslash = json.dumps(
        _report(summary=r"\u0073k-abcdefghijklmnop")
    )
    assert outputs.worker_report_secret_shaped(literal_backslash) is False


def test_ac_r2_invalid_utf8_refused_and_scanned_for_secrets(tmp_path):
    p1 = tmp_path / "bad_utf8_clean"
    p1.mkdir()
    runner1, _ = _seeded_runner(
        p1, write_report=lambda target: target.write_bytes(b'{"a": "\xff\xfe"}'))
    col1 = runner1.collect("local-att")
    assert col1["output"] is None
    assert col1["report_error"] == "unparsable"

    p2 = tmp_path / "bad_utf8_secret"
    p2.mkdir()
    runner2, _ = _seeded_runner(
        p2,
        write_report=lambda target: target.write_bytes(
            b'{"summary": "\xffsk-0123456789abcdef"}'))
    col2 = runner2.collect("local-att")
    assert col2["output"] is None
    assert col2["report_error"] == "secret-shaped"


def test_ac_r2_canary_value_helper_optional_limitation_d291(tmp_path):
    """D-291 dropped canary plumbing from LocalRunner (no canary source);
    helper retains optional canary_values parameter."""
    canary = "m27c-canary-value-9f27"
    payload = json.dumps(_report(summary=canary))
    path = tmp_path / "report.json"
    path.write_text(payload)
    text, err = outputs.read_worker_report(str(path), canary_values=(canary,))
    assert (text, err) == (None, "secret-shaped")


def test_ac_r2_unreadable_report(tmp_path, monkeypatch):
    payload = json.dumps(_report())
    runner, inbox = _seeded_runner(tmp_path, write_report=payload)
    report_path = os.path.realpath(inbox / "worker-report.json")
    real_open = os.open

    def guarded(path, flags, *args, **kwargs):
        if os.path.realpath(path) == report_path:
            raise PermissionError("denied")
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", guarded)
    col = runner.collect("local-att")
    assert col["output"] is None
    assert col["report_error"] == "unreadable"


def test_ac_r2_stdout_is_not_worker_output(tmp_path):
    # A historical stdout-shaped value in runner state must never become the
    # worker report: only the fixed inbox file is read.
    runner, _inbox = _seeded_runner(tmp_path)
    state = runner._load()
    state["handles"]["local-att"]["output"] = "worker stdout"
    state["handles"]["local-att"]["log"] = "worker stdout"
    runner._save(state)
    col = runner.collect("local-att")
    assert col["output"] is None
    assert col["report_error"] == "missing"
    assert col["log"].startswith(outputs.WORKER_REPORT_CHANNEL)
    assert "worker stdout" not in str(col)


@pytest.mark.parametrize("reason", [
    "missing", "not-regular", "oversize", "secret-shaped", "unreadable",
])
def test_ac_r3_none_output_is_incorrect_result_with_reason(reason):
    res = outputs.parse_output("worker", None)
    failure = outputs.classify_failure(
        res, outputs.worker_report_channel_log(reason), exit_code=0)
    assert failure.error_class == "incorrect_result"
    assert failure.counts_against_budget is True
    assert failure.evidence == f"worker report {reason}"

    failure_none_res = outputs.classify_failure(
        None, outputs.worker_report_channel_log(reason), exit_code=0)
    assert failure_none_res.error_class == "incorrect_result"
    assert failure_none_res.counts_against_budget is True
    assert failure_none_res.evidence == f"worker report {reason}"


def test_ac_r3_unparsable_report_is_incorrect_result():
    res = outputs.parse_output("worker", "not json")
    failure = outputs.classify_failure(
        res, outputs.worker_report_channel_log(), exit_code=0)
    assert failure.error_class == "incorrect_result"
    assert failure.counts_against_budget is True
    assert failure.evidence.startswith("worker report unparsable: ")


def test_t3_binding_mismatch_remains_incorrect_result():
    res = outputs.parse_output("worker", json.dumps(_report(attempt_id="other")))
    res = res.expect(project_id="p1", task_id="t1", task_revision="t1-r1",
                     attempt_id="att", candidate_sha="a" * 40)
    failure = outputs.classify_failure(
        res, outputs.worker_report_channel_log(), exit_code=0)
    assert failure.error_class == "incorrect_result"
    assert failure.counts_against_budget is True
    assert failure.evidence == "output binds a different subject"


# ---------------------------------------------------------------------------
# AC-R4 integration: real supervisor + real bwrap sandbox + autopilot.
# ---------------------------------------------------------------------------

_FAKE_WORKER = r'''
import json
import os
import subprocess
import sys
import traceback


def run(*args):
    subprocess.run(list(args), check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def main():
    packet = json.loads(os.environ["SCOPEPILOT_PACKET"])
    report_path = os.environ["SCOPEPILOT_REPORT_PATH"]
    inbox = os.path.dirname(report_path)
    with open("canary.py", "w") as f:
        f.write("def add(a, b):\n    return a + b\n")
    run("git", "add", "canary.py")
    run("git", "-c", "user.email=m27c@test", "-c", "user.name=m27c",
        "commit", "-m", "candidate")
    sha = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    run("git", "push", "origin", "HEAD:" + packet["candidate_ref"])
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    if mode in ("valid", "prefix_clean", "suffix_clean", "empty", "whitespace", "non_object",
                "prefix_escaped_secret", "malformed_escaped_secret", "malformed_glued_secret"):
        report = {
            "schema_version": 1,
            "project_id": packet["project_id"],
            "task_id": packet["task_id"],
            "task_revision": "%s-r%s" % (packet["task_id"], packet["task_revision"]),
            "attempt_id": packet["attempt_id"],
            "candidate_sha": sha,
            "changed_files": [{"path": "canary.py", "change": "added"}],
            "ac_map": [],
            "checks": [],
            "risks": [],
        }
        if mode == "valid":
            payload = json.dumps(report)
        elif mode in ("empty", "whitespace", "non_object"):
            payload = {"empty": "", "whitespace": "  \n\t", "non_object": "[1, 2]"}[mode]
        elif mode == "prefix_clean":
            payload = "prefix " + json.dumps(report)
        elif mode == "suffix_clean":
            payload = json.dumps(report) + " suffix"
        elif mode == "prefix_escaped_secret":
            report["summary"] = "sk-abcdefghijklmnop"
            payload = "prefix " + json.dumps(report).replace(
                "sk-abcdefghijklmnop", r"\u0073k-abcdefghijklmnop")
        elif mode == "malformed_glued_secret":
            payload = 'xsk-AAAAAAAAAAAAAAAAAAAA {broken'
        else:
            payload = '{"summary": "\\u0073k-abcdefghijklmnop"'
        tmp = report_path + ".tmp"
        with open(tmp, "w") as f:
            f.write(payload)
        os.replace(tmp, report_path)
    return 0


try:
    rc = main()
except BaseException:
    try:
        inbox = os.path.dirname(os.environ.get("SCOPEPILOT_REPORT_PATH", "."))
        with open(os.path.join(inbox, "worker-error.txt"), "w") as f:
            traceback.print_exc(file=f)
    except BaseException:
        pass
    os._exit(1)
os._exit(rc)
'''


def _canonical_with_fake_worker(env, tmp_path):
    repos = os.path.join(env.data_dir, "repos")
    os.makedirs(repos, exist_ok=True)
    canon = gitops.init_canonical(repos, "p1")
    seed = str(tmp_path / "seed")
    gitops.git("clone", canon, seed)
    (tmp_path / "seed" / "README.md").write_text("fixture\n")
    (tmp_path / "seed" / "fake_worker.py").write_text(_FAKE_WORKER)
    gitops.git("add", "-A", cwd=seed)
    gitops.git("-c", "user.email=t@t", "-c", "user.name=t",
               "commit", "-m", "seed", cwd=seed)
    head = gitops.git("rev-parse", "HEAD", cwd=seed)
    gitops.git("fetch", seed, "HEAD:refs/heads/staging", cwd=canon)
    return canon, head


def _wait_exited(runner, attempt_id, timeout=20):
    handle = runner.handle_for(attempt_id)
    assert handle
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        last = runner.collect(handle)
        if last.get("status") == "exited":
            return last
        time.sleep(0.1)
    try:
        runner.cancel(handle)
    except Exception:
        pass
    inbox = None
    try:
        state = runner._load()["handles"][handle]
        inbox = state.get("inbox")
    except Exception:
        pass
    err = ""
    if inbox:
        ep = os.path.join(inbox, "worker-error.txt")
        if os.path.exists(ep):
            err = "\nworker error evidence:\n" + open(ep).read()[-2000:]
    pytest.fail(f"local worker did not exit; last collect={last!r}{err}")


def _run_integration(env, tmp_path, monkeypatch, mode):
    _canon, head = _canonical_with_fake_worker(env, tmp_path)
    make_account(env, "local-acct", grants=[("p1", "worker", "local")])
    python = "/usr/bin/python3" if os.path.exists("/usr/bin/python3") else sys.executable
    launcher = f"{python} fake_worker.py {mode}"
    env.conn.execute("UPDATE accounts SET launcher=? WHERE account_id='local-acct'",
                     (launcher,))
    make_task(env, "t1", selector=exact("local-acct"), backend="local",
              base_sha=head, allowed_paths=("canary.py",))
    runner = LocalRunner(os.path.join(env.data_dir, "local-runner.json"))

    auth = tmp_path / "auth-home"
    auth.mkdir()
    (auth / "token").write_text("fixture-auth-token")
    forbidden = [os.path.join(env.data_dir, "logs"), str(auth)]
    _install_no_secret_read_guard(monkeypatch, forbidden)

    out = scheduler.dispatch_pass(env.conn, "p1", {"local": runner},
                                  now=env.clock.now())
    assert len(out["launched"]) == 1, out
    attempt_id = out["launched"][0]
    terminal = _wait_exited(runner, attempt_id)
    assert terminal.get("exit_code") == 0, terminal
    report = autopilot.tick(env.conn, "p1", {"local": runner},
                            now=env.clock.now() + 1)
    return report, attempt_id, runner, terminal


@pytest.mark.integration
@pytest.mark.parametrize(("mode", "reason"), [
    ("empty", "worker report unparsable: Empty at 0"),
    ("whitespace", "worker report unparsable: Empty at 0"),
    ("non_object", "worker report unparsable: NotObject at 0"),
])
def test_f5_empty_and_non_object_reasons_persist(env, tmp_path, monkeypatch, mode, reason):
    report, attempt_id, _runner, terminal = _run_integration(env, tmp_path, monkeypatch, mode)
    assert not report.submitted
    assert terminal["output"] is None
    failed = env.conn.execute(
        "SELECT payload FROM events WHERE kind='attempt.failed' AND attempt_id=?",
        (attempt_id,)).fetchone()
    assert json.loads(failed["payload"])["reason"] == reason


@pytest.mark.integration
def test_f5_malformed_report_reason_contains_only_exception_and_position(
        env, tmp_path, monkeypatch):
    report, attempt_id, _runner, terminal = _run_integration(
        env, tmp_path, monkeypatch, "malformed_glued_secret")
    assert not report.submitted
    assert terminal["output"] is None
    reason = outputs.classify_failure(
        outputs.parse_output("worker", None), terminal["log"], exit_code=0).evidence
    assert reason == "worker report unparsable: JSONDecodeError at 0"
    events = env.conn.execute("SELECT payload FROM events").fetchall()
    failed = env.conn.execute(
        "SELECT payload FROM events WHERE kind='attempt.failed' AND attempt_id=?",
        (attempt_id,)).fetchone()
    assert json.loads(failed["payload"])["reason"] == reason
    assert "sk-AAAAAAAAAAAAAAAAAAAA" not in reason + repr(terminal) + repr([tuple(e) for e in events])


@pytest.mark.integration
def test_ac_r4_valid_report_reaches_submitted(env, tmp_path, monkeypatch):
    report, attempt_id, _runner, terminal = _run_integration(
        env, tmp_path, monkeypatch, "valid")
    assert "report_error" not in terminal
    assert report.submitted == [f"sub-{attempt_id}"]
    att = attempt_row(env, attempt_id)
    assert att["state"] in ("submitted", "completed")
    sub = env.conn.execute(
        "SELECT * FROM submissions WHERE attempt_id=?", (attempt_id,)).fetchone()
    assert sub is not None
    doc = json.loads(sub["report_json"])
    assert doc["attempt_id"] == attempt_id
    assert doc["changed_files"] == [{"path": "canary.py", "change": "added"}]


@pytest.mark.integration
def test_ac_r4_missing_report_is_incorrect_result(env, tmp_path, monkeypatch):
    report, attempt_id, _runner, terminal = _run_integration(
        env, tmp_path, monkeypatch, "missing")
    assert terminal["output"] is None
    assert terminal["report_error"] == "missing"
    assert report.submitted == []
    rows = env.conn.execute(
        "SELECT payload FROM events WHERE kind='attempt.failed' AND attempt_id=?",
        (attempt_id,)).fetchall()
    assert rows, "attempt.failed event missing"
    payload = json.loads(rows[-1]["payload"])
    assert payload["error_class"] == "incorrect_result"
    assert payload["counts_against_budget"] is True
    assert payload["reason"] == "worker report missing"
    assert env.conn.execute(
        "SELECT COUNT(*) FROM submissions WHERE attempt_id=?",
        (attempt_id,)).fetchone()[0] == 0
    assert task_row(env, "t1")["status"] == "waiting"


@pytest.mark.integration
@pytest.mark.parametrize(
    ("mode", "expected_error", "expected_evidence"),
    [
        ("prefix_clean", "unparsable", "worker report unparsable: JSONDecodeError at 0"),
        ("suffix_clean", "unparsable", None),
        ("prefix_escaped_secret", "secret-shaped", "worker report secret-shaped"),
        ("malformed_escaped_secret", "secret-shaped", "worker report secret-shaped"),
    ],
)
def test_ac_r4_non_strict_or_escaped_secret_not_persisted_in_autopilot(
        env, tmp_path, monkeypatch, mode, expected_error, expected_evidence):
    """End-to-end collection-to-autopilot regression: non-strict reports and
    malformed/prefixed escaped-secret payloads are never accepted, persisted in
    submissions, or leaked via collect output/events."""
    report, attempt_id, _runner, terminal = _run_integration(
        env, tmp_path, monkeypatch, mode)
    assert terminal["output"] is None
    assert terminal["report_error"] == expected_error
    assert report.submitted == []
    assert env.conn.execute(
        "SELECT COUNT(*) FROM submissions WHERE attempt_id=?",
        (attempt_id,)).fetchone()[0] == 0
    rows = env.conn.execute(
        "SELECT payload FROM events WHERE kind='attempt.failed' AND attempt_id=?",
        (attempt_id,)).fetchall()
    assert rows, "attempt.failed event missing"
    payload = json.loads(rows[-1]["payload"])
    assert payload["error_class"] == "incorrect_result"
    assert payload["counts_against_budget"] is True
    if expected_evidence is None:
        assert re.fullmatch(r"worker report unparsable: JSONDecodeError at [0-9]+", payload["reason"])
        expected_evidence = payload["reason"]
    assert payload["reason"] == expected_evidence
    assert task_row(env, "t1")["repair_count"] == 1
    direct = outputs.classify_failure(
        outputs.parse_output("worker", terminal["output"]),
        terminal["log"], exit_code=0)
    assert direct.error_class == "incorrect_result"
    assert direct.counts_against_budget is True
    assert direct.evidence == expected_evidence
    all_events = env.conn.execute("SELECT payload FROM events").fetchall()
    dumped = json.dumps([dict(r) for r in all_events]) + json.dumps(terminal)
    assert "sk-abcdefghijklmnop" not in dumped
    assert r"\u0073k-abcdefghijklmnop" not in dumped
    assert task_row(env, "t1")["status"] == "waiting"
