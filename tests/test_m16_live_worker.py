"""Opt-in real local worker canary (AC-W3)."""
import json
import os
import re
import sqlite3
import subprocess
import sys
import time

import pytest
from scopepilot.runners import LocalRunner


CANARY_CHECK = ["python3", "-c",
                "import canary; assert canary.add(2,3)==5 and canary.add(-1,1)==0"]
RATE_LIMIT = re.compile(r"rate[ -]?limit(?:ed|ing)?|too many requests|\b429\b", re.IGNORECASE)


def test_ac_l4_coordinator_check_rejects_bad_candidate(tmp_path):
    candidate = tmp_path / "canary.py"
    candidate.write_text("def add(a, b): return 5\n")
    assert subprocess.run(CANARY_CHECK, cwd=tmp_path, capture_output=True).returncode != 0
    candidate.write_text("def add(a, b): return a + b\n")
    assert subprocess.run(CANARY_CHECK, cwd=tmp_path, capture_output=True).returncode == 0


def test_ac_l3_rate_limit_detection():
    assert RATE_LIMIT.search("Provider rate-limited the request")
    assert RATE_LIMIT.search("HTTP 429: Too Many Requests")
    assert not RATE_LIMIT.search("worker is preparing a candidate")


def assert_worker_running(runner, attempt, log):
    handle = runner.handle_for(attempt)
    if handle and runner.inspect(handle)["status"] in {"exited", "gone"}:
        lines = log.read_text(errors="replace").splitlines()[-20:] if log.exists() else []
        pytest.fail("worker exited without a candidate ref; last 20 log lines:\n" + "\n".join(lines))


def test_ac_l3_dead_worker_fails_with_log_tail(tmp_path):
    class DeadRunner:
        def handle_for(self, attempt): return "handle"
        def inspect(self, handle): return {"status": "exited"}
    log = tmp_path / "attempt.log"
    log.write_text("\n".join(str(i) for i in range(25)))
    with pytest.raises(pytest.fail.Exception, match="worker exited without a candidate ref") as exc:
        assert_worker_running(DeadRunner(), "attempt", log)
    assert "\n4\n" not in str(exc.value)
    assert "\n5\n" in str(exc.value)


@pytest.mark.live
@pytest.mark.skipif(os.environ.get("SCOPEPILOT_LIVE_WORKER") != "1",
                    reason="set SCOPEPILOT_LIVE_WORKER=1 to run the real worker")
def test_ac_w3_real_local_worker_candidate_and_trusted_check(tmp_path):
    data = tmp_path / "data"

    def cli(*args):
        proc = subprocess.run([sys.executable, "-m", "scopepilot", "--data-dir",
                               str(data), *args], text=True, capture_output=True,
                              timeout=60)
        assert proc.returncode == 0, f"{args}: {proc.stderr}\n{proc.stdout}"
        return json.loads(proc.stdout)

    goal = ("Add canary.py containing def add(a, b) that returns a + b, "
            "and tests/test_canary.py with pytest tests for add. "
            "Only change those two files, commit them, then push the candidate.")
    cli("project", "create", "--id", "canary", "--owner", "operator",
        "--goal-rev", "G1", "--outcome", goal)
    canon = data / "repos" / "canary.git"
    seed = tmp_path / "seed"
    subprocess.run(["git", "clone", str(canon), str(seed)], check=True,
                   capture_output=True)
    subprocess.run(["git", "-c", "user.name=Canary", "-c", "user.email=canary@example.invalid",
                    "commit", "--allow-empty", "-m", "base"], cwd=seed,
                   check=True, capture_output=True)
    base = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=seed, text=True).strip()
    subprocess.run(["git", "fetch", str(seed), "HEAD:refs/heads/staging"], cwd=canon,
                   check=True, capture_output=True)
    cli("account", "enroll", "--id", "devin-canary", "--alias", "devin-canary",
        "--provider", "cognition", "--harness", "devin", "--owner", "operator",
        "--grant", "canary:worker:local", "--launcher",
        "devin --model swe-2-1-high --permission-mode dangerous --respect-workspace-trust false --print {packet}",
        "--sandbox-ro", os.path.expanduser("~/.local/bin"),
        "--sandbox-rw", os.path.expanduser("~/.config/devin"),
        "--sandbox-rw", os.path.expanduser("~/.local/share/devin"),
        "--sandbox-rw", os.path.expanduser("~/.cache/devin"),
        "--sandbox-rw", os.path.expanduser("~/.devin"))
    cli("account", "verify", "--id", "devin-canary", "--assurance", "operator-attested")
    cli("check", "define", "--id", "pytest-canary", "--project", "canary",
        "--argv", json.dumps(CANARY_CHECK))
    cli("task", "add", "--id", "canary-task", "--project", "canary",
        "--goal-rev", "G1", "--milestone-rev", "M1", "--outcome-id", "O1",
        "--role", "worker", "--backend", "local", "--selector",
        json.dumps({"mode": "exact", "id": "devin-canary"}), "--base-sha", base,
        "--allowed-paths", json.dumps(["canary.py", "tests/test_canary.py"]),
        "--checks", '["pytest-canary@1"]', "--criteria", '["AC-add"]')
    cli("plan", "approve", "--project", "canary", "--milestone-rev", "M1")
    launch = cli("run", "start", "--project", "canary", "--worker-slots", "1")
    assert len(launch["launched"]) == 1, launch
    attempt = launch["launched"][0]
    ref = f"refs/scopepilot/attempts/{attempt}/candidate"
    sha = None
    try:
        deadline = time.monotonic() + 1200
        while time.monotonic() < deadline:
            status = cli("run", "status", "--project", "canary")
            assert any(a["attempt_id"] == attempt for a in status["attempts"])
            result = subprocess.run(
                ["git", "-C", str(canon), "-c", "core.hooksPath=/dev/null",
                 "fetch", "--no-tags", str(data / "inbox" / f"{attempt}.git"),
                 f"+{ref}:{ref}"], text=True, capture_output=True)
            if result.returncode == 0:
                sha = subprocess.check_output(
                    ["git", "-C", str(canon), "rev-parse", "--verify", ref],
                    text=True).strip()
                break
            log = data / "logs" / f"{attempt}.log"
            if log.exists() and RATE_LIMIT.search(log.read_text(errors="replace")):
                pytest.skip("provider rate-limited; stopping live worker")
            assert_worker_running(LocalRunner(str(data / "local-runner.json")), attempt, log)
            time.sleep(5)
        assert sha, "candidate ref absent after 20 minutes; see attempt log"
        cli("attempt", "submit", "--id", attempt, "--candidate", sha,
            "--idempotency-key", "canary-submission")
        verification = cli("submission", "verify", "--attempt", attempt, "--project", "canary")
        assert verification["problems"] == [], verification
        assert len(verification["check_results"]) == 1
        # Query the recorded trusted result, bound to the delivered SHA.
        db_path = next(data.glob("*.db"))
        with sqlite3.connect(db_path) as db:
            row = db.execute("SELECT sha, exit_status FROM check_results WHERE result_id=?",
                             (verification["check_results"][0],)).fetchone()
        assert row == (sha, 0)
        verdict = cli("gate", "verdict", "--review-job", "canary-review",
                      "--gate", "task", "--project", "canary", "--subject", "canary-task-r1",
                      "--criteria-rev", "1", "--verdict", "PASS", "--candidate-sha", sha,
                      "--evidence", json.dumps({"AC-add": verification["check_results"]}))
        assert verdict["verdict_id"]
        print(f"candidate={sha} trusted_check=passed attempt={attempt} verdict={verdict['verdict_id']}")
    finally:
        if sha is None:
            cli("attempt", "stop", "--id", attempt)
