import pytest

from scopepilot import gates, scheduler, verifier
from helpers import (exact, make_account, make_repo, make_task,
                     push_candidate, task_row)

pytestmark = pytest.mark.integration

GRANT = ("p1", "worker", "fake")

# trusted check: notes.py must generate distinct ids (use uuid, not a
# constant). The worker's own in-repo test is irrelevant — the check
# definition lives in coordinator state (§5).
DISTINCT_IDS = ["python3", "-c",
                "import sys; sys.exit(0 if 'uuid' in "
                "open('notes.py').read() else 1)"]

CONST_IMPL = {"notes.py": "def save(t): return 'constant-id'\n",
              "test_notes.py": "def test_save(): assert True\n"}  # weakened
UUID_IMPL = {"notes.py": "import uuid\n"
             "def save(t): return str(uuid.uuid4())\n"}


def _submit(env, seed, att, files):
    sha = push_candidate(seed, att, files)
    scheduler.submit_candidate(env.conn, attempt_id=att, candidate_sha=sha,
                               idempotency_key=f"s-{att}",
                               now=env.clock.now())
    return sha


def test_i4_constant_ids_fail_trusted_check(env):
    canon, base, seed = make_repo(env.tmp_path / "r1",
                                  files={"README.md": "x\n"})
    verifier.define_check(env.conn, project_id="p1", check_id="distinct-ids",
                          argv=DISTINCT_IDS, now=env.clock.now())
    make_account(env, "acc-a", grants=[GRANT])
    make_task(env, "t1", selector=exact("acc-a"), base_sha=base,
              allowed_paths=["notes.py", "test_notes.py"],
              checks=["distinct-ids@1"], criteria=["AC-distinct-ids"])
    att = scheduler.dispatch_pass(env.conn, "p1", {"fake": env.runner},
                                  now=env.clock.now())["launched"][0]
    _submit(env, seed, att, CONST_IMPL)

    out = gates.verify_submission(
        env.conn, canonical_repo=canon,
        workdirs_dir=str(env.tmp_path / "wd"), attempt_id=att,
        now=env.clock.now())
    assert out["problems"] == ["check-failed:distinct-ids@1"]
    assert task_row(env, "t1")["status"] == "eligible"   # repair allowed
    assert task_row(env, "t1")["repair_count"] == 1

    # corrected candidate passes the same trusted check
    att2 = scheduler.dispatch_pass(env.conn, "p1", {"fake": env.runner},
                                   now=env.clock.now())["launched"][0]
    _submit(env, seed, att2, UUID_IMPL)
    out2 = gates.verify_submission(
        env.conn, canonical_repo=canon,
        workdirs_dir=str(env.tmp_path / "wd"), attempt_id=att2,
        now=env.clock.now())
    assert out2["problems"] == []
    assert task_row(env, "t1")["status"] == "verified"


def test_i4_out_of_scope_diff_rejected(env):
    canon, base, seed = make_repo(env.tmp_path / "r2")
    make_account(env, "acc-a", grants=[GRANT])
    make_task(env, "t1", selector=exact("acc-a"), base_sha=base,
              allowed_paths=["notes.py"])
    att = scheduler.dispatch_pass(env.conn, "p1", {"fake": env.runner},
                                  now=env.clock.now())["launched"][0]
    _submit(env, seed, att, {"evil.py": "x=1\n"})
    out = gates.verify_submission(
        env.conn, canonical_repo=canon,
        workdirs_dir=str(env.tmp_path / "wd"), attempt_id=att,
        now=env.clock.now())
    assert out["problems"] == ["out-of-scope:evil.py"]


def test_i4_ancestry_violation_rejected(env):
    canon, base, seed = make_repo(env.tmp_path / "r3")
    make_account(env, "acc-a", grants=[GRANT])
    make_task(env, "t1", selector=exact("acc-a"), base_sha="f" * 40)
    att = scheduler.dispatch_pass(env.conn, "p1", {"fake": env.runner},
                                  now=env.clock.now())["launched"][0]
    sha = _submit(env, seed, att, {"notes.py": "x=1\n"})
    out = gates.verify_submission(
        env.conn, canonical_repo=canon,
        workdirs_dir=str(env.tmp_path / "wd"), attempt_id=att,
        now=env.clock.now())
    assert "ancestry-violation" in out["problems"]
