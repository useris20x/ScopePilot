import os

import pytest

from scopepilot import gates, gitops, milestone, promotion, scheduler, verifier
from helpers import (exact, make_account, make_repo, make_task,
                     push_candidate, task_row)

pytestmark = pytest.mark.integration

GRANT = ("p1", "worker", "fake")

SAVE_IMPL = {
    "notes.py": (
        "import json, os, uuid\n"
        "DB = 'notes.db'\n"
        "def save(text):\n"
        "    nid = str(uuid.uuid4())\n"
        "    with open(DB, 'a') as f:\n"
        "        f.write(json.dumps({'id': nid, 'text': text}) + '\\n')\n"
        "    return nid\n"),
}
GET_IMPL = {
    "notes.py": (
        "import json, os, uuid\n"
        "DB = 'notes.db'\n"
        "def save(text):\n"
        "    nid = str(uuid.uuid4())\n"
        "    with open(DB, 'a') as f:\n"
        "        f.write(json.dumps({'id': nid, 'text': text}) + '\\n')\n"
        "    return nid\n"
        "def all_ids():\n"
        "    if not os.path.exists(DB): return []\n"
        "    return [json.loads(l)['id'] for l in open(DB)]\n"),
}

# Journey script lives outside the repo (coordinator-owned). It saves two
# notes, then re-reads them in a FRESH python process — that is the
# release scenario's "retrieve after restart" leg.
JOURNEY = (
    "import subprocess, sys\n"
    "sys.path.insert(0, '.')\n"
    "import notes\n"
    "a = notes.save('alpha'); b = notes.save('beta')\n"
    "assert a != b\n"
    "r = subprocess.run([sys.executable, '-c', \"import sys;"
    "sys.path.insert(0,'.');import notes;ids=notes.all_ids();"
    "sys.exit(0 if len(set(ids))==2 else 1)\"])\n"
    "sys.exit(r.returncode)\n"
)


def _milestone_evidence(env, canon, sha, workdir):
    """Run the milestone evidence check on the authoritative staging SHA."""
    r = verifier.run_check(
        env.conn, canonical_repo=canon, sha=sha,
        check_spec="milestone-evidence@1", workdirs_dir=workdir,
        project_id="p1", now=env.clock.now())
    assert r["exit_status"] == 0
    assert verifier.result_binding_ok(
        env.conn, r, project_id="p1", sha=sha, canonical_repo=canon,
        require_expected_exit=True)
    return {"journey": [r["result_id"]], "AC-1": [r["result_id"]]}


def _ship(env, canon, seed, task_id, files, *, base,
          checks=("save-works@1",), criteria=("AC-1",), workdir):
    make_task(env, task_id, selector=exact("w1"), base_sha=base,
              allowed_paths=list(files), checks=checks, criteria=criteria)
    att = scheduler.dispatch_pass(env.conn, "p1", {"fake": env.runner},
                                  now=env.clock.now())["launched"][0]
    sha = push_candidate(seed, att, files, base=base)
    scheduler.submit_candidate(env.conn, attempt_id=att, candidate_sha=sha,
                               idempotency_key=f"s-{att}",
                               now=env.clock.now())
    out = gates.verify_submission(env.conn, canonical_repo=canon,
                                  workdirs_dir=workdir, attempt_id=att,
                                  now=env.clock.now())
    assert out["problems"] == []
    gates.record_verdict(
        env.conn, review_job_id=f"R-{task_id}", gate="task", project_id="p1",
        subject_revision=f"{task_id}-r1", criteria_revision="1",
        verdict="PASS", candidate_sha=sha,
        criterion_evidence={c: out["check_results"] for c in criteria},
        now=env.clock.now(), canonical_repo=canon)
    return promotion.integrate(env.conn, canon=canon, workdirs_dir=workdir,
                               project_id="p1", task_id=task_id,
                               task_revision=1, now=env.clock.now())


def _project_canonicalize(env, canon, seed):
    """Move a fresh fixture repo onto the project's canonical data-dir path."""
    repos = os.path.join(env.data_dir, "repos")
    os.makedirs(repos, exist_ok=True)
    target = os.path.join(repos, "p1.git")
    os.rename(canon, target)
    gitops.git("remote", "set-url", "origin", target, cwd=seed)
    return target


@pytest.fixture
def staged_save(env):
    """Worker 1's save path approved and staged; returns context."""
    canon, base, seed = make_repo(env.tmp_path / "rel")
    canon = _project_canonicalize(env, canon, seed)
    wd = str(env.tmp_path / "wd")
    jpath = env.tmp_path / "journey.py"
    jpath.write_text(JOURNEY)
    verifier.define_check(env.conn, project_id="p1", check_id="journey",
                          argv=["python3", str(jpath)], now=env.clock.now())
    verifier.define_check(env.conn, project_id="p1", check_id="save-works",
                          argv=["python3", "-c", "pass"], now=env.clock.now())
    verifier.define_check(env.conn, project_id="p1",
                          check_id="milestone-evidence",
                          argv=["python3", "-c", "pass"], now=env.clock.now())
    make_account(env, "w1", grants=[GRANT])
    sha1 = _ship(env, canon, seed, "t-save", SAVE_IMPL, base=base,
                 workdir=wd)
    return {"canon": canon, "seed": seed, "base": base, "sha1": sha1,
            "wd": wd}


def test_d_full_release_journey(env, staged_save):
    c = staged_save
    sha2 = _ship(env, c["canon"], c["seed"], "t-get", GET_IMPL,
                 base=c["sha1"], workdir=c["wd"])
    gates.record_verdict(
        env.conn, review_job_id="R-mile", gate="milestone", project_id="p1",
        subject_revision="M1", criteria_revision="M1", verdict="PASS",
        candidate_sha=sha2,
        criterion_evidence=_milestone_evidence(env, c["canon"], sha2, c["wd"]),
        now=env.clock.now(), canonical_repo=c["canon"])
    intent = milestone.accept(
        env.conn, canon=c["canon"], workdirs_dir=c["wd"], project_id="p1",
        milestone_revision="M1", journey_check="journey@1",
        now=env.clock.now())
    published = gitops.git("rev-parse", "refs/heads/accepted",
                           cwd=c["canon"])
    assert published == sha2
    assert task_row(env, "t-save")["status"] == "delivered"
    assert task_row(env, "t-get")["status"] == "delivered"
    # promotion marker exists — auditable publication
    assert gitops.rev_parse_or_none(
        c["canon"], f"refs/scopepilot/promotions/{intent}") == sha2


def test_d_failed_journey_holds_publication(env, staged_save):
    """Green task suite + failing integrated journey → no publication."""
    c = staged_save
    # only t-save is staged: all_ids() is missing → journey fails
    gates.record_verdict(
        env.conn, review_job_id="R-mile", gate="milestone", project_id="p1",
        subject_revision="M1", criteria_revision="M1", verdict="PASS",
        candidate_sha=c["sha1"],
        criterion_evidence=_milestone_evidence(env, c["canon"], c["sha1"], c["wd"]),
        now=env.clock.now(), canonical_repo=c["canon"])
    from scopepilot.errors import Conflict
    with pytest.raises(Conflict, match="journey failed"):
        milestone.accept(
            env.conn, canon=c["canon"], workdirs_dir=c["wd"],
            project_id="p1", milestone_revision="M1",
            journey_check="journey@1", now=env.clock.now())
    with pytest.raises(Exception):
        gitops.git("rev-parse", "refs/heads/accepted", cwd=c["canon"])


def test_d_stale_milestone_sha_holds(env, staged_save):
    c = staged_save
    # Record a valid verdict while sha1 really is staging, then let the next
    # task move staging forward; acceptance must still reject the stale binding.
    gates.record_verdict(
        env.conn, review_job_id="R-mile", gate="milestone", project_id="p1",
        subject_revision="M1", criteria_revision="M1", verdict="PASS",
        candidate_sha=c["sha1"],
        criterion_evidence=_milestone_evidence(env, c["canon"], c["sha1"], c["wd"]),
        now=env.clock.now(), canonical_repo=c["canon"])
    sha2 = _ship(env, c["canon"], c["seed"], "t-get", GET_IMPL,
                 base=c["sha1"], workdir=c["wd"])
    from scopepilot.errors import Conflict
    with pytest.raises(Conflict, match="stale SHA"):
        milestone.accept(
            env.conn, canon=c["canon"], workdirs_dir=c["wd"],
            project_id="p1", milestone_revision="M1",
            journey_check="journey@1", now=env.clock.now())
