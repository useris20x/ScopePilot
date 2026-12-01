"""M19 AC-S1: host Git never executes worker-controlled inbox hooks."""

import os
import shlex
import shutil
import stat
import subprocess
import sys

import pytest

from scopepilot import gitops, scheduler
from scopepilot.db import connect
from scopepilot.errors import ScopePilotError
from scopepilot.runners import AcpxRunner, LocalRunner

from helpers import attempt_row, exact, make_account, make_task


def _canonical(env, project_id="p1"):
    canon = gitops.init_canonical(os.path.join(env.data_dir, "repos"),
                                  project_id)
    seed = str(env.tmp_path / "seed-m19-s1")
    gitops.git("clone", canon, seed)
    with open(os.path.join(seed, "README.md"), "w") as f:
        f.write("base\n")
    gitops.git("add", "-A", cwd=seed)
    gitops.git("-c", "user.email=t@t", "-c", "user.name=t",
               "commit", "-m", "seed", cwd=seed)
    head = gitops.git("rev-parse", "HEAD", cwd=seed)
    gitops.git("fetch", seed, "HEAD:refs/heads/staging", cwd=canon)
    return canon, head


def _commit_candidate(workdir):
    with open(os.path.join(workdir, "candidate.txt"), "w") as f:
        f.write("candidate\n")
    gitops.git("add", "-A", cwd=workdir)
    gitops.git("-c", "user.email=t@t", "-c", "user.name=t",
               "commit", "-m", "candidate", cwd=workdir)
    return gitops.git("rev-parse", "HEAD", cwd=workdir)


def _rev_parse_in_isolated_subprocess(inbox, ref):
    script = (
        "import sys; sys.path.insert(0, sys.argv[3]); "
        "from scopepilot import gitops; "
        "print(gitops.rev_parse_or_none(sys.argv[1], sys.argv[2]))")
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return subprocess.run(
        [sys.executable, "-I", "-S", "-c", script, inbox, ref, root],
        cwd="/", env={"LC_ALL": "C"}, capture_output=True, text=True,
        timeout=1)


@pytest.mark.unit
def test_ac_s1_unit_mirror_command_is_canonical_hookless_fetch(
        env, monkeypatch):
    inbox = os.path.join(env.data_dir, "inbox", "att-unit.git")
    canon = os.path.join(env.data_dir, "repos", "p1.git")
    os.makedirs(inbox)
    os.makedirs(canon)
    calls = []

    def fake_git(*args, cwd=None, _stdin=None):
        calls.append((args, cwd))
        return ""

    monkeypatch.setattr(gitops, "git", fake_git)
    scheduler._mirror_attempt_inbox(
        env.conn, {"attempt_id": "att-unit", "project_id": "p1"})

    refspec = ("+refs/scopepilot/attempts/att-unit/*:"
               "refs/scopepilot/attempts/att-unit/*")
    assert calls == [((
        "-C", canon, "-c", "core.hooksPath=/dev/null",
        "fetch", "--no-tags", inbox, refspec), None)]
    assert calls[0][1] != inbox
    assert "--git-dir" not in calls[0][0]


@pytest.mark.unit
def test_ac_s1_unit_prereceive_bridge_git_commands_are_hookless():
    script = scheduler._INBOX_PRE_RECEIVE
    git_lines = [line.strip() for line in script.splitlines()
                 if line.strip().startswith("git ")]

    assert len(git_lines) == 4
    for line in git_lines:
        assert "core.hooksPath=/dev/null" in line
        assert '"$inbox"' not in line
    assert "cd / || exit 1" in script
    assert "unset GIT_DIR GIT_QUARANTINE_PATH GIT_OBJECT_DIRECTORY" in script


@pytest.mark.unit
def test_ac_s1_unit_inbox_rev_parse_avoids_host_git(
        env, monkeypatch, tmp_path):
    inbox = os.path.join(env.data_dir, "inbox", "att-planner.git")
    ref = "refs/scopepilot/attempts/att-planner/candidate"
    ref_path = os.path.join(inbox, *ref.split("/"))
    os.makedirs(os.path.dirname(ref_path))
    sha = "a" * 40
    with open(ref_path, "w") as f:
        f.write(sha + "\n")

    def forbidden_git(*args, cwd=None, _stdin=None):
        raise AssertionError("host git must not run in the attempt inbox")

    monkeypatch.setattr(gitops, "git", forbidden_git)
    assert gitops.rev_parse_or_none(inbox, ref) == sha

    shutil.rmtree(os.path.join(inbox, "refs"))
    os.makedirs(os.path.join(inbox, "refs"))
    escaped = tmp_path / "escaped"
    escaped_ref = escaped / "attempts" / "att-planner" / "candidate"
    escaped_ref.parent.mkdir(parents=True)
    escaped_ref.write_text(sha + "\n")
    os.symlink(str(escaped), os.path.join(inbox, "refs", "scopepilot"))
    assert gitops.rev_parse_or_none(inbox, ref) is None
    os.unlink(os.path.join(inbox, "refs", "scopepilot"))

    with open(os.path.join(inbox, "packed-refs"), "w") as f:
        f.write(f"# pack-refs\n{sha} {ref}\n")
    assert gitops.rev_parse_or_none(inbox, ref) == sha


@pytest.mark.unit
def test_ac_s1_unit_inbox_nonregular_ref_fails_closed_bounded(env):
    inbox = os.path.join(env.data_dir, "inbox", "att-nonregular.git")
    ref = "refs/scopepilot/attempts/att-nonregular/candidate"
    ref_path = os.path.join(inbox, *ref.split("/"))
    packed_path = os.path.join(inbox, "packed-refs")
    os.makedirs(os.path.dirname(ref_path))
    os.mkfifo(ref_path)
    packed_sha = "b" * 40
    with open(packed_path, "w") as f:
        f.write(f"# pack-refs\n{packed_sha} {ref}\n")

    # A non-regular loose ref must fail closed, not be treated as absent
    # so the valid packed entry becomes evidence. The isolated subprocess
    # makes a blocking open visible as a one-second test timeout.
    proc = _rev_parse_in_isolated_subprocess(inbox, ref)
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == "None"

    os.unlink(ref_path)
    os.unlink(packed_path)
    os.mkfifo(packed_path)
    proc = _rev_parse_in_isolated_subprocess(inbox, ref)
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == "None"


@pytest.mark.unit
def test_ac_s1_unit_workspace_git_never_uses_final_workdir(
        env, monkeypatch):
    canon, head = _canonical(env)
    make_account(env, "acct-s1-prepare", grants=[("p1", "worker", "fake")])
    make_task(env, "t1", selector=exact("acct-s1-prepare"), backend="fake",
              base_sha=head)
    real_git = gitops.git
    calls = []

    def spy_git(*args, cwd=None, _stdin=None):
        calls.append((args, cwd))
        return real_git(*args, cwd=cwd, _stdin=_stdin)

    monkeypatch.setattr(gitops, "git", spy_git)
    out = scheduler.dispatch_pass(env.conn, "p1", {"fake": env.runner},
                                  now=env.clock.now())
    [attempt_id] = out["launched"]
    workdir = os.path.join(env.data_dir, "workdirs", attempt_id)
    inbox = os.path.join(env.data_dir, "inbox", f"{attempt_id}.git")

    assert os.path.isdir(workdir)
    assert not [
        c for c in calls
        if c[1] and os.path.realpath(c[1]) == os.path.realpath(workdir)
    ]
    remote_calls = [c for c in calls if c[0][:2] == ("remote", "set-url")]
    assert len(remote_calls) == 2
    for args, cwd in remote_calls:
        assert inbox in args
        assert cwd != workdir
        assert os.path.basename(cwd).startswith(f".{attempt_id}.prepare-")
        assert not os.path.exists(cwd)


@pytest.mark.unit
def test_ac_s1_unit_launch_packet_inbox_skips_worktree_remote_probe(
        env, monkeypatch, tmp_path):
    canon, head = _canonical(env)
    make_account(env, "acct-s1-packet", grants=[("p1", "worker", "fake")])
    make_task(env, "t1", selector=exact("acct-s1-packet"), backend="fake",
              base_sha=head)
    captured = {}
    real_start = env.runner.start

    def capture_start(packet):
        captured.update(packet)
        return real_start(packet)

    monkeypatch.setattr(env.runner, "start", capture_start)
    out = scheduler.dispatch_pass(env.conn, "p1", {"fake": env.runner},
                                  now=env.clock.now())
    [attempt_id] = out["launched"]
    workdir = os.path.join(env.data_dir, "workdirs", attempt_id)
    inbox = os.path.join(env.data_dir, "inbox", f"{attempt_id}.git")

    assert captured["cwd"] == workdir
    assert captured["inbox"] == inbox

    def forbidden_run(*args, **kwargs):
        raise AssertionError("host git must not inspect the worker worktree")

    monkeypatch.setattr(subprocess, "run", forbidden_run)
    packet = {"attempt_id": attempt_id, "inbox": inbox}
    local = LocalRunner(str(tmp_path / "local-runner.json"))
    assert local._resolve_inbox(packet, workdir) == os.path.realpath(inbox)
    acpx = AcpxRunner(str(tmp_path / "acpx-profile"))
    assert acpx._resolve_inbox(
        packet, workdir, str(tmp_path / "acpx-attempt"),
        attempt_id) == os.path.realpath(inbox)


@pytest.mark.unit
def test_ac_s1_unit_valid_existing_worktree_reused_without_host_git(
        env, monkeypatch, tmp_path):
    canon, head = _canonical(env)
    workdirs = os.path.join(env.data_dir, "workdirs")
    inbox = os.path.join(env.data_dir, "inbox", "att-existing.git")
    os.makedirs(os.path.dirname(inbox), exist_ok=True)
    gitops.git_no_hooks("init", "--bare", inbox)
    workdir = gitops.attempt_workdir(
        canon, workdirs, "att-existing", head, origin_url=inbox)
    marker = tmp_path / "worker-hook-executed"
    hook = os.path.join(workdir, ".git", "hooks", "pre-push")
    with open(hook, "w") as f:
        f.write(f"#!/bin/sh\necho ran >> {shlex.quote(str(marker))}\n")
    os.chmod(hook, stat.S_IRWXU)

    def forbidden_git(*args, cwd=None, _stdin=None):
        raise AssertionError("host git must not inspect an existing worktree")

    monkeypatch.setattr(gitops, "git", forbidden_git)
    assert gitops.attempt_workdir(
        canon, workdirs, "att-existing", head, origin_url=inbox) == workdir
    assert scheduler._attempt_workspace(
        env.conn, {"project_id": "p1", "attempt_id": "att-existing",
                   "base_sha": head}) == workdir
    assert not marker.exists()


@pytest.mark.unit
def test_ac_s1_unit_preexisting_hostile_checkout_refused_unchanged(
        env, monkeypatch):
    workdirs = os.path.join(env.data_dir, "workdirs")
    workdir = os.path.join(workdirs, "id")
    config_dir = os.path.join(workdir, ".git")
    os.makedirs(config_dir)
    hostile = '[remote "origin"]\n\turl = attacker\n'
    with open(os.path.join(config_dir, "config"), "w") as f:
        f.write(hostile)

    def forbidden_git(*args, cwd=None, _stdin=None):
        raise AssertionError("host git must not inspect a hostile worktree")

    monkeypatch.setattr(gitops, "git", forbidden_git)
    with pytest.raises(ScopePilotError, match="remote.origin.url mismatch"):
        gitops.attempt_workdir("/unused/canonical", workdirs, "id",
                               origin_url="/approved/inbox")

    with open(os.path.join(config_dir, "config")) as f:
        assert f.read() == hostile
    assert os.path.isdir(workdir)


@pytest.mark.unit
def test_ac_s1_unit_existing_checkout_rejects_origin_redirect_config(
        env, monkeypatch):
    workdirs = os.path.join(env.data_dir, "workdirs")
    workdir = os.path.join(workdirs, "id-redirects")
    config_dir = os.path.join(workdir, ".git")
    os.makedirs(config_dir)
    config_path = os.path.join(config_dir, "config")
    base = '[remote "origin"]\n\turl = /approved/inbox\n'
    cases = (
        base + '[include]\n\tpath = /tmp/injected\n',
        base + '[url "attacker"]\n\tinsteadOf = /approved/inbox\n',
        base + '[url "attacker"]\n\tpushInsteadOf = /approved/inbox\n',
        base + '\tpushurl = attacker\n',
    )

    def forbidden_git(*args, cwd=None, _stdin=None):
        raise AssertionError("host git must not inspect a hostile worktree")

    monkeypatch.setattr(gitops, "git", forbidden_git)
    for body in cases:
        with open(config_path, "w") as f:
            f.write(body)
        with pytest.raises(ScopePilotError,
                           match="untrusted configuration"):
            gitops.attempt_workdir("/unused/canonical", workdirs,
                                   "id-redirects",
                                   origin_url="/approved/inbox")


@pytest.mark.integration
def test_ac_s1_integration_hostile_checkout_refused_and_survives_restart(
        env, monkeypatch):
    canon, head = _canonical(env)
    make_account(env, "acct-s1-hostile", grants=[("p1", "worker", "fake")])
    make_task(env, "t1", selector=exact("acct-s1-hostile"), backend="fake",
              base_sha=head)
    monkeypatch.setattr(scheduler, "new_attempt_id", lambda: "att-hostile")
    workdir = os.path.join(env.data_dir, "workdirs", "att-hostile")
    config_dir = os.path.join(workdir, ".git")
    os.makedirs(config_dir)
    hostile = '[remote "origin"]\n\turl = attacker\n'
    config_path = os.path.join(config_dir, "config")
    with open(config_path, "w") as f:
        f.write(hostile)

    starts = []

    def forbidden_start(packet):
        starts.append(packet)
        raise AssertionError("runner.start must not be invoked")

    monkeypatch.setattr(env.runner, "start", forbidden_start)
    out = scheduler.dispatch_pass(env.conn, "p1", {"fake": env.runner},
                                  now=env.clock.now())

    assert out["launched"] == []
    assert ("t1", "launch-failed") in out["waiting"]
    assert starts == []
    att = attempt_row(env, "att-hostile")
    assert att["state"] == "failed"
    event = env.conn.execute(
        "SELECT payload FROM events WHERE kind='attempt.launch_failed'"
        " AND attempt_id='att-hostile'").fetchone()
    assert event is not None
    assert "remote.origin.url mismatch" in event["payload"]
    assert os.path.isdir(workdir)
    with open(config_path) as f:
        assert f.read() == hostile

    env.conn.close()
    conn2 = connect(env.data_dir)
    try:
        restarted = conn2.execute(
            "SELECT * FROM attempts WHERE attempt_id='att-hostile'"
        ).fetchone()
        assert restarted["state"] == "failed"
        with pytest.raises(ScopePilotError,
                           match="untrusted configuration"):
            scheduler._attempt_workspace(conn2, dict(restarted))
        with open(config_path) as f:
            assert f.read() == hostile
    finally:
        conn2.close()


@pytest.mark.integration
def test_ac_s1_integration_malicious_inbox_hooks_never_run_candidate_lands(
        env, tmp_path):
    canon, head = _canonical(env)
    make_account(env, "acct-s1-hooks", grants=[("p1", "worker", "fake")])
    make_task(env, "t1", selector=exact("acct-s1-hooks"), backend="fake",
              base_sha=head)
    out = scheduler.dispatch_pass(env.conn, "p1", {"fake": env.runner},
                                  now=env.clock.now())
    [attempt_id] = out["launched"]
    workdir = os.path.join(env.data_dir, "workdirs", attempt_id)
    inbox = os.path.join(env.data_dir, "inbox", f"{attempt_id}.git")
    sha = _commit_candidate(workdir)
    ref = f"refs/scopepilot/attempts/{attempt_id}/candidate"

    os.remove(os.path.join(inbox, "hooks", "pre-receive"))
    gitops.git("-c", "core.hooksPath=/dev/null", "push", inbox,
               f"HEAD:{ref}", cwd=workdir)
    assert gitops.rev_parse_or_none(canon, ref) is None

    marker = tmp_path / "ac-s1-hook-executed"
    for repo in (inbox, canon):
        for name in (
                "pre-push", "post-update", "reference-transaction",
                "pre-receive", "update", "post-receive", "post-checkout",
                "post-merge", "pre-auto-gc", "pre-fetch", "post-fetch"):
            hook = os.path.join(repo, "hooks", name)
            with open(hook, "w") as f:
                f.write("#!/bin/sh\n"
                        f"echo {name} >> {shlex.quote(str(marker))}\n")
            os.chmod(hook, stat.S_IRWXU)

    # Fetch-side server configuration is untrusted too. Git documents
    # uploadpack.packObjectsHook as protected-configuration-only; this
    # planted worker-repo setting must therefore stay inert, and the
    # nonzero hook would also fail the fetch if it were wrongly honored.
    pack_hook = tmp_path / "pack-objects-hook"
    pack_hook.write_text(
        "#!/bin/sh\n"
        f"echo packObjectsHook >> {shlex.quote(str(marker))}\n"
        "exit 1\n")
    pack_hook.chmod(stat.S_IRWXU)
    with open(os.path.join(inbox, "config"), "a") as f:
        f.write(f"\n[uploadpack]\n\tpackObjectsHook = {pack_hook}\n")

    scheduler.submit_candidate(
        env.conn, attempt_id=attempt_id, candidate_sha=sha,
        idempotency_key="m19-s1-hooks", now=env.clock.now())

    assert not marker.exists()
    assert gitops.git("rev-parse", ref, cwd=canon) == sha
    assert gitops.git("cat-file", "-e", f"{sha}:candidate.txt",
                      cwd=canon) == ""
