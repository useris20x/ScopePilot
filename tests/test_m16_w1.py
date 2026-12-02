"""M16-W1 / AC-W1 + D-192: LocalRunner launch contract.

AC-W1: ``LocalRunner.start`` substitutes the approved ``packet['prompt']``
for ``{packet}`` and inside the ``{packet_file}`` JSON (the short
``_prompt`` summary is only a fallback when the packet carries none),
and spawns the launcher with ``cwd=packet['cwd']``; a cwd that does not
name an existing directory refuses BEFORE the spawn and discharges the
AC-S3 intent, so probe() may honestly answer 'never'.

D-192: end to end — a local-backend dispatch runs the account launcher
inside the per-attempt workdir; its ``git push origin HEAD:<candidate_ref>``
lands in the per-attempt push inbox and is mirrored into canonical, while
the canonical repository path never appears in the prompt (inbox
isolation: the worker publishes only inside its own attempt namespace).
"""
import json
import os
import subprocess
import sys
import time

import pytest

from scopepilot import gitops, scheduler
from scopepilot.runners import LocalRunner
from helpers import attempt_row, exact, make_account, make_task, isolated_local_packet


def _recorder(tmp_path):
    """Launcher payload recording the cwd it ran in and the prompt it
    received — via the ``{packet}`` argv or the ``{packet_file}`` JSON."""
    script = tmp_path / "recorder.py"
    script.write_text(
        "import json, os, sys\n"
        "outdir, mode, target = sys.argv[1:4]\n"
        "if mode == 'file':\n"
        "    prompt = json.load(open(target))['prompt']\n"
        "else:\n"
        "    prompt = target\n"
        "with open(os.path.join(outdir, 'cwd'), 'w') as f:\n"
        "    f.write(os.getcwd())\n"
        "with open(os.path.join(outdir, 'prompt'), 'w') as f:\n"
        "    f.write(prompt)\n")
    return str(script)


def _await(evidence, name, timeout=15):
    """Poll for a recorder output file; returns its text or None."""
    path = os.path.join(evidence, name)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with open(path) as f:
                text = f.read()
            if text:
                return text
        except OSError:
            pass
        time.sleep(0.05)
    return None


def _await_path(path, timeout=15):
    """Poll until `path` exists — even when its content is empty (an
    approved empty prompt records an empty file, which `_await` would
    never return)."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if os.path.exists(path):
            return True
        time.sleep(0.05)
    return False


def _packet(**kw):
    packet = {"attempt_id": "att-w1", "task_id": "t1", "task_revision": 1,
              "base_sha": "0" * 40, "allowed_paths": ["src/"],
              "launcher": "true"}
    packet.update(kw)
    return packet


# ---------- AC-W1: prompt substitution + cwd ------------------------------

@pytest.mark.unit
def test_ac_w1_packet_prompt_and_cwd_substitution(tmp_path):
    """``{packet}`` delivers ``packet['prompt']`` verbatim and the child
    runs in ``packet['cwd']`` — the approved prompt replaces the short
    ``_prompt`` fallback entirely."""
    evidence = tmp_path / "ev"
    evidence.mkdir()
    workdir = tmp_path / "wd"
    workdir.mkdir()
    runner = LocalRunner(str(tmp_path / "local.json"))
    prompt = "APPROVED PROMPT t1 r1: ship the slice\npush HEAD:ref"
    packet = _packet(
        sandbox_ro_paths=[sys.base_prefix], sandbox_rw_paths=[str(tmp_path)],
        prompt=prompt, cwd=str(workdir),
        launcher=f"{sys.executable} {_recorder(tmp_path)} "
                 f"{evidence} arg {{packet}}")
    packet = isolated_local_packet(tmp_path, packet)
    handle = runner.start(packet)
    try:
        assert _await(str(evidence), "prompt") == prompt
        got_cwd = _await(str(evidence), "cwd")
        assert got_cwd is not None
        assert os.path.realpath(got_cwd) == os.path.realpath(str(workdir))
        assert "implement the task contract" not in prompt
        assert runner.probe("att-w1") == "launched"
    finally:
        runner.cancel(handle)


@pytest.mark.unit
def test_ac_w1_packet_file_prompt_substitution(tmp_path):
    """``{packet_file}`` JSON carries ``packet['prompt']`` as its prompt —
    the same approved text ``{packet}`` would substitute."""
    evidence = tmp_path / "ev"
    evidence.mkdir()
    runner = LocalRunner(str(tmp_path / "local.json"))
    prompt = "APPROVED PROMPT delivered via packet file"
    packet = _packet(
        sandbox_ro_paths=[sys.base_prefix], sandbox_rw_paths=[str(tmp_path)],
        prompt=prompt,
        launcher=f"{sys.executable} {_recorder(tmp_path)} "
                 f"{evidence} file {{packet_file}}")
    packet = isolated_local_packet(tmp_path, packet)
    handle = runner.start(packet)
    try:
        assert _await(str(evidence), "prompt") == prompt
    finally:
        runner.cancel(handle)


@pytest.mark.unit
def test_ac_w1_prompt_fallback_only_when_absent(tmp_path):
    """A packet with no ``prompt`` still launches: ``{packet}`` falls
    back to the short ``LocalRunner._prompt`` summary."""
    evidence = tmp_path / "ev"
    evidence.mkdir()
    runner = LocalRunner(str(tmp_path / "local.json"))
    packet = _packet(
        sandbox_ro_paths=[sys.base_prefix], sandbox_rw_paths=[str(tmp_path)],
        task_id="t9", task_revision=3, base_sha="abc123",
        allowed_paths=["lib/"],
        launcher=f"{sys.executable} {_recorder(tmp_path)} "
                 f"{evidence} arg {{packet}}")
    packet = isolated_local_packet(tmp_path, packet)
    handle = runner.start(packet)
    try:
        got = _await(str(evidence), "prompt")
        assert got == runner._prompt(packet)
        assert "implement the task contract" in got
    finally:
        runner.cancel(handle)


@pytest.mark.unit
@pytest.mark.parametrize("mode", ["arg", "file"])
def test_ac_w1_empty_prompt_is_not_replaced_by_fallback(tmp_path, mode):
    """``prompt=""`` is a PRESENT prompt: key presence — not truthiness —
    selects it over the ``_prompt`` fallback, so the launcher receives
    the empty string verbatim via ``{packet}`` and ``{packet_file}``."""
    evidence = tmp_path / "ev"
    evidence.mkdir()
    runner = LocalRunner(str(tmp_path / "local.json"))
    token = "{packet_file}" if mode == "file" else "{packet}"
    packet = _packet(
        sandbox_ro_paths=[sys.base_prefix], sandbox_rw_paths=[str(tmp_path)],
        prompt="",
        launcher=f"{sys.executable} {_recorder(tmp_path)} "
                 f"{evidence} {mode} {token}")
    packet = isolated_local_packet(tmp_path, packet)
    handle = runner.start(packet)
    try:
        prompt_path = os.path.join(str(evidence), "prompt")
        assert _await_path(prompt_path), "launcher recorded no prompt"
        with open(prompt_path) as f:
            got = f.read()
        assert got == ""
        assert got != runner._prompt(packet)   # fallback would be non-empty
    finally:
        runner.cancel(handle)


# ---------- AC-W1: invalid cwd refuses before spawn ------------------------

@pytest.mark.unit
@pytest.mark.parametrize("kind", ["missing", "file"])
def test_ac_w1_invalid_cwd_refuses_before_spawn(tmp_path, monkeypatch,
                                                kind):
    """A ``cwd`` that does not name an existing directory refuses BEFORE
    the spawn: no Popen, the AC-S3 intent is discharged and probe() may
    honestly answer 'never'."""
    spawned = []

    def no_spawn(*a, **k):
        spawned.append((a, k))
        raise AssertionError("spawn must not be attempted")

    monkeypatch.setattr(subprocess, "Popen", no_spawn)
    runner = LocalRunner(str(tmp_path / "local.json"))
    runner._save({"handles": {}})
    if kind == "missing":
        bad = str(tmp_path / "no-such-dir")
    else:
        bad = str(tmp_path / "a-file")
        with open(bad, "w") as f:
            f.write("x")
    packet = _packet(attempt_id="att-bad", cwd=bad)
    with pytest.raises(RuntimeError, match="cwd"):
        runner.start(packet)
    assert spawned == []
    assert not runner._intents.exists("att-bad")
    assert runner.probe("att-bad") == "never"
    assert runner.handle_for("att-bad") is None


# ---------- D-192: dispatch → inbox → canonical ----------------------------

_WORKER = '''\
import json
import os
import subprocess
import sys
import traceback

evidence = sys.argv[1]
packet = json.loads(os.environ["SCOPEPILOT_PACKET"])


def dump(name, text):
    with open(os.path.join(evidence, name), "w") as f:
        f.write(text)


try:
    dump("cwd", os.getcwd())
    dump("prompt", sys.argv[2])
    dump("packet", os.environ["SCOPEPILOT_PACKET"])
    with open("worker-output.txt", "w") as f:
        f.write("candidate work")
    subprocess.run(["git", "add", "-A"], check=True)
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t",
                    "commit", "-m", "candidate"], check=True)
    sha = subprocess.run(["git", "rev-parse", "HEAD"], check=True,
                         capture_output=True, text=True).stdout.strip()
    dump("sha", sha)
    subprocess.run(["git", "push", "origin",
                    "HEAD:" + packet["candidate_ref"]], check=True)
    dump("status", "pushed")
except Exception:
    dump("status", "error")
    dump("traceback", traceback.format_exc())
    sys.exit(1)
'''


def _canon(env, project_id="p1"):
    """Canonical repo under the coordinator data dir
    (``<data>/repos/<project>.git``) with one seeded commit on staging —
    the same convention test_m1_acpx_dispatch uses."""
    canon = gitops.init_canonical(os.path.join(env.data_dir, "repos"),
                                  project_id)
    seed = str(env.tmp_path / f"seed-{project_id}")
    gitops.git("clone", canon, seed)
    with open(os.path.join(seed, "README.md"), "w") as f:
        f.write("x\n")
    gitops.git("add", "-A", cwd=seed)
    gitops.git("-c", "user.email=t@t", "-c", "user.name=t",
               "commit", "-m", "seed", cwd=seed)
    head = gitops.git("rev-parse", "HEAD", cwd=seed)
    gitops.git("fetch", seed, "HEAD:refs/heads/staging", cwd=canon)
    return canon, head


@pytest.mark.integration
def test_d192_local_dispatch_candidate_via_attempt_inbox(env, tmp_path):
    """D-192: the dispatched local launcher runs inside the packet cwd
    (the per-attempt clone), pushes ``HEAD:<candidate_ref>`` to origin —
    the per-attempt inbox — and the candidate is mirrored into canonical.
    The canonical path never appears in the prompt the worker received."""
    canon, head = _canon(env)
    evidence = tmp_path / "ev"
    evidence.mkdir()
    tools = tmp_path / "tools"
    tools.mkdir()
    worker = tools / "worker.py"
    worker.write_text(_WORKER)
    make_account(env, "loc-1", grants=[("p1", "worker", "local")])
    env.conn.execute(
        "UPDATE accounts SET launcher=?, sandbox_ro_paths=?, sandbox_rw_paths=? "
        "WHERE account_id='loc-1'",
        (f"{sys.executable} {worker} {evidence} {{packet}}",
         json.dumps([sys.base_prefix, str(tools)]), json.dumps([str(evidence)])))
    make_task(env, "t1", selector=exact("loc-1"), backend="local",
              base_sha=head)
    runner = LocalRunner(os.path.join(env.data_dir, "local.json"))

    out = scheduler.dispatch_pass(env.conn, "p1", {"local": runner},
                                  now=env.clock.now())
    [attempt_id] = out["launched"]
    att = attempt_row(env, attempt_id)
    assert att["state"] == "running" and att["runner"] == "local"
    assert att["external_handle"] == f"local-{attempt_id}"

    status_path = evidence / "status"
    deadline = time.monotonic() + 30
    while not status_path.exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    assert status_path.exists(), "local launcher did not finish"
    if status_path.read_text().strip() != "pushed":
        pytest.fail("local launcher failed: "
                    + (evidence / "traceback").read_text())

    workdir = os.path.join(env.data_dir, "workdirs", attempt_id)
    inbox = os.path.join(env.data_dir, "inbox", f"{attempt_id}.git")
    wire = json.loads((evidence / "packet").read_text())
    ref = f"refs/scopepilot/attempts/{attempt_id}/candidate"
    assert wire["candidate_ref"] == ref
    assert wire["cwd"] == workdir

    # the launcher ran inside packet['cwd'] and received packet['prompt']
    assert os.path.realpath((evidence / "cwd").read_text()) == \
        os.path.realpath(workdir)
    assert (evidence / "prompt").read_text() == wire["prompt"]
    assert ref in wire["prompt"]                     # publish instruction

    # inbox isolation: the canonical path is absent from the prompt and
    # the clone's origin never spells it — only the per-attempt inbox
    prompt = wire["prompt"]
    assert canon not in prompt
    assert os.path.realpath(canon) not in prompt
    remotes = gitops.git("remote", "-v", cwd=workdir)
    assert os.path.realpath(inbox) in remotes
    assert os.path.realpath(canon) not in remotes

    # the push landed in the inbox and was mirrored into canonical
    sha = (evidence / "sha").read_text().strip()
    assert gitops.git("rev-parse", ref, cwd=inbox) == sha
    scheduler.submit_candidate(env.conn, attempt_id=attempt_id, candidate_sha=sha,
                               idempotency_key="m16-submit", now=env.clock.now())
    assert gitops.git("rev-parse", ref, cwd=canon) == sha
    assert gitops.git("cat-file", "-e", f"{sha}:worker-output.txt",
                      cwd=canon) == ""
