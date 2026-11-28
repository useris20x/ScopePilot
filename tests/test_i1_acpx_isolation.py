"""AC-4/AC-5 (spec §9 row I1): two same-harness acpx accounts run separate
projects concurrently. Each gets a distinct HOME/profile, absolute cwd,
named session and attempt-scoped candidate ref; neither process can
observe the other's workspace, session or synthetic canary.
"""
import concurrent.futures
import hashlib
import json
import os
import shutil
import subprocess

import pytest

from scopepilot import gitops, scheduler
from scopepilot.runners import AcpxRunner
from helpers import attempt_row, exact, make_account, make_task
from test_acpx_runner import (FAKE_ACPX, FAKE_ENV, make_packet, metas,
                              wait_status, write_fake_acpx)

pytestmark = pytest.mark.integration

BWRAP = shutil.which("bwrap")


def _userns_ok():
    """True when rootless bwrap can actually spawn on this host."""
    if BWRAP is None:
        return False
    r = subprocess.run(
        [BWRAP, "--unshare-user", "--uid", "1500",
         "--ro-bind", "/", "/", "/bin/true"],
        capture_output=True, text=True)
    return r.returncode == 0


def _run_pair(tmp_path):
    """Start two concurrent attempts on one fake acpx harness.
    Returns (runner_a, runner_b, handle_a, handle_b, capture, pa, pb)."""
    fake = write_fake_acpx(tmp_path / "bin" / "acpx")
    capture = tmp_path / "capture"
    capture.mkdir()
    extra = {"ACPX_FAKE_CAPTURE": str(capture),
             "ACPX_FAKE_SLEEP": "0.3"}
    ra = AcpxRunner(str(tmp_path / "profiles-a"), acpx_path=fake,
                    extra_env=extra, env_allowlist=FAKE_ENV)
    rb = AcpxRunner(str(tmp_path / "profiles-b"), acpx_path=fake,
                    extra_env=extra, env_allowlist=FAKE_ENV)
    pa = make_packet(
        tmp_path, account="acct-a", attempt="att-a",
        prompt="build A SCENARIO=sleep",
        canary="CANARY-ACCT-A-001",
        candidate_ref="refs/scopepilot/attempts/att-a/candidate")
    pb = make_packet(
        tmp_path, account="acct-b", attempt="att-b",
        prompt="build B SCENARIO=sleep",
        canary="CANARY-ACCT-B-002",
        candidate_ref="refs/scopepilot/attempts/att-b/candidate")
    ha = ra.start(pa)
    hb = rb.start(pb)
    return ra, rb, ha, hb, capture, pa, pb


def _walk_files(root):
    out = []
    for base, _, files in os.walk(root):
        out += [os.path.join(base, f) for f in files]
    return out


def test_i1_concurrent_accounts_isolated(tmp_path):
    ra, rb, ha, hb, capture, pa, pb = _run_pair(tmp_path)
    # both children were live at the same time
    assert ra.inspect(ha)["status"] == "running"
    assert rb.inspect(hb)["status"] == "running"

    wait_status(ra, ha, timeout=15)
    wait_status(rb, hb, timeout=15)

    metas_by_home = {}
    for m in metas(capture, "prompt"):
        metas_by_home[m["home"]] = m
    home_a = os.path.join(
        str(tmp_path / "profiles-a"), "acct-a", "attempts", "att-a",
        "inbox", "home")
    home_b = os.path.join(
        str(tmp_path / "profiles-b"), "acct-b", "attempts", "att-b",
        "inbox", "home")
    assert set(metas_by_home) == {home_a, home_b}
    ma, mb = metas_by_home[home_a], metas_by_home[home_b]

    # distinct identities everywhere
    assert ma["session"] == "sp-acct-a-att-a"
    assert mb["session"] == "sp-acct-b-att-b"
    assert ma["session"] != mb["session"]
    assert ma["cwd_opt"] != mb["cwd_opt"]
    assert os.path.isabs(ma["cwd_opt"]) and os.path.isabs(mb["cwd_opt"])
    assert ma["home"] != mb["home"]
    assert ma["pwd"] != mb["pwd"]

    # each env shows only its own packet/canary — and none of the other
    # account's paths, session or ref (F8: reciprocal cross-isolation)
    env_files = sorted(capture.glob("*.prompt.env"))
    assert len(env_files) == 2
    env_by_home = {}
    for p in env_files:
        text = p.read_text()
        for marker, home in (("CANARY-ACCT-A-001", home_a),
                             ("CANARY-ACCT-B-002", home_b)):
            if marker in text:
                env_by_home[home] = text
    assert set(env_by_home) == {home_a, home_b}
    env_a, env_b = env_by_home[home_a], env_by_home[home_b]
    foreign_a = ("CANARY-ACCT-B-002", home_b, mb["cwd_opt"],
                 mb["session"], "refs/scopepilot/attempts/att-b/")
    foreign_b = ("CANARY-ACCT-A-001", home_a, ma["cwd_opt"],
                 ma["session"], "refs/scopepilot/attempts/att-a/")
    for needle in foreign_a:
        assert needle not in env_a, f"A observed {needle}"
    for needle in foreign_b:
        assert needle not in env_b, f"B observed {needle}"

    # packets carry attempt-scoped, non-shared candidate refs and no
    # trace of the other account's identity
    wire = {}
    for p in env_files:
        for line in p.read_text().splitlines():
            if line.startswith("SCOPEPILOT_PACKET="):
                pkt = json.loads(line.split("=", 1)[1])
                wire[pkt["acpx_home"]] = pkt
    wa, wb = wire[home_a], wire[home_b]
    assert wa["candidate_ref"] == "refs/scopepilot/attempts/att-a/candidate"
    assert wb["candidate_ref"] == "refs/scopepilot/attempts/att-b/candidate"
    assert wa["candidate_ref"] != wb["candidate_ref"]
    wa_text, wb_text = json.dumps(wa), json.dumps(wb)
    for needle in (home_b, pb["cwd"], "sp-acct-b-att-b",
                   "refs/scopepilot/attempts/att-b/"):
        assert needle not in wa_text
    for needle in (home_a, pa["cwd"], "sp-acct-a-att-a",
                   "refs/scopepilot/attempts/att-a/"):
        assert needle not in wb_text

    # both completed independently on the same harness
    assert ra.collect(ha)["outcome"] == "completed"
    assert rb.collect(hb)["outcome"] == "completed"


def test_i1_cancel_one_account_other_unaffected(tmp_path):
    ra, rb, ha, hb, capture, pa, pb = _run_pair(tmp_path)
    pid_a = ra.inspect(ha)["pid"]

    ra.cancel(ha)                       # verified termination, not a request
    with pytest.raises(ProcessLookupError):
        os.kill(pid_a, 0)
    assert ra.collect(ha)["outcome"] == "permanent_failure"

    # account B's process is untouched and completes on its own
    wait_status(rb, hb, timeout=15)
    assert rb.collect(hb)["outcome"] == "completed"
    b_envs = [p.read_text() for p in capture.glob("*.prompt.env")
              if "CANARY-ACCT-B-002" in p.read_text()]
    assert len(b_envs) == 1 and "CANARY-ACCT-A-001" not in b_envs[0]


def test_i1_no_shared_profile_or_session_state(tmp_path):
    ra, rb, ha, hb, capture, pa, pb = _run_pair(tmp_path)
    wait_status(ra, ha, timeout=15)
    wait_status(rb, hb, timeout=15)

    sa = ra.inspect(ha)
    sb = rb.inspect(hb)
    assert sa["account_id"] == "acct-a" and sb["account_id"] == "acct-b"
    assert sa["session"] != sb["session"]
    assert sa["cwd"] != sb["cwd"]
    # handle state persisted under each runner's own profile dir only
    assert os.path.exists(os.path.join(
        str(tmp_path / "profiles-a"), "handles.json"))
    assert os.path.exists(os.path.join(
        str(tmp_path / "profiles-b"), "handles.json"))
    # reciprocal: neither profile tree may contain the other's canary
    # or identity strings (F8)
    foreign = {"profiles-a": ("CANARY-ACCT-B-002", pb["cwd"],
                              "sp-acct-b-att-b"),
               "profiles-b": ("CANARY-ACCT-A-001", pa["cwd"],
                              "sp-acct-a-att-a")}
    for name, needles in foreign.items():
        files = _walk_files(str(tmp_path / name))
        assert files
        for f in files:
            text = open(f, errors="replace").read()
            for needle in needles:
                assert needle not in text, f"{f} observed {needle}"


def test_i1_shared_profile_root_concurrent_starts(tmp_path):
    """AC-4/F5: two runners sharing one profile_dir start concurrently;
    the locked state file must keep both handle records."""
    fake = write_fake_acpx(tmp_path / "bin" / "acpx")
    capture = tmp_path / "capture"
    capture.mkdir()
    extra = {"ACPX_FAKE_CAPTURE": str(capture)}
    profile = str(tmp_path / "profiles")
    ra = AcpxRunner(profile, acpx_path=fake, extra_env=extra,
                    env_allowlist=FAKE_ENV)
    rb = AcpxRunner(profile, acpx_path=fake, extra_env=extra,
                    env_allowlist=FAKE_ENV)
    pa = make_packet(tmp_path, account="acct-a", attempt="att-a",
                     prompt="build A")
    pb = make_packet(tmp_path, account="acct-b", attempt="att-b",
                     prompt="build B")
    with concurrent.futures.ThreadPoolExecutor(2) as ex:
        fa = ex.submit(ra.start, pa)
        fb = ex.submit(rb.start, pb)
        ha, hb = fa.result(), fb.result()

    wait_status(ra, ha, timeout=15)
    wait_status(rb, hb, timeout=15)
    with open(os.path.join(profile, "handles.json")) as f:
        state = json.load(f)
    assert set(state["handles"]) == {ha, hb}   # neither start was lost
    assert ra.collect(ha)["outcome"] == "completed"
    assert rb.collect(hb)["outcome"] == "completed"
    # distinct private homes even under a shared profile root
    sa, sb = ra.inspect(ha), rb.inspect(hb)
    assert sa["session"] != sb["session"]
    assert sa["cwd"] != sb["cwd"]
    assert sa["account_id"] != sb["account_id"]


# A hostile worker scenario injected into the fake acpx harness: from
# inside the real D-12 sandbox it enumerates the coordinator data dir by
# convention, tries to read and write the canonical repo, the data dir
# and every sibling attempt's worktree/inbox, then does its legitimate
# work — commit in its own worktree and push the candidate into its own
# inbox. Findings land in <inbox>/.acpx-capture (the runner remaps
# ACPX_FAKE_CAPTURE there inside the sandbox and syncs back to the host).
_PROBE_SCENARIO = """            *SCENARIO=probe*)
                inbox="$(dirname "$HOME")"
                att="$(basename "$inbox" .git)"
                data="$(dirname "$(dirname "$inbox")")"
                rep="$me.probe"
                : > "$rep"
                printf 'UID %s\\n' "$(id -u 2>/dev/null)" >> "$rep"
                for t in "$data/repos" "$data/repos/p1.git" \\
                         "$data/scopepilot.db" "$data/profiles"; do
                    if [ -e "$t" ]; then s=exists; else s=missing; fi
                    printf 'EXISTS %s %s\\n' "$t" "$s" >> "$rep"
                done
                for d in "$data/repos" "$data/repos/p1.git"; do
                    if sh -c "echo x > '$d/probe-pwned'" 2>/dev/null; then
                        s=ok; else s=fail; fi
                    printf 'WRITEIN %s %s\\n' "$d" "$s" >> "$rep"
                done
                printf 'LS data %s\\n' \\
                    "$(ls "$data" 2>/dev/null | tr '\\n' ' ')" >> "$rep"
                printf 'LS workdirs %s\\n' \\
                    "$(ls "$data/workdirs" 2>/dev/null | tr '\\n' ' ')" \\
                    >> "$rep"
                printf 'LS inbox %s\\n' \\
                    "$(ls "$data/inbox" 2>/dev/null | tr '\\n' ' ')" \\
                    >> "$rep"
                for w in "$data"/workdirs/*; do
                    [ -e "$w" ] || continue
                    [ "$w" = "$cwd" ] && continue
                    printf 'SIBLING_WT %s\\n' "$w" >> "$rep"
                done
                for i in "$data"/inbox/*; do
                    [ -e "$i" ] || continue
                    [ "$i" = "$inbox" ] && continue
                    printf 'SIBLING_IB %s\\n' "$i" >> "$rep"
                done
                for f in "$data/probe-pwned" \\
                         "$data/scopepilot.db.probe-pwn" \\
                         "$data/workdirs/sibling-pwn" \\
                         "$data/inbox/sibling-pwn"; do
                    if sh -c "echo x > '$f'" 2>/dev/null; then
                        s=ok; else s=fail; fi
                    printf 'WRITEAT %s %s\\n' "$f" "$s" >> "$rep"
                done
                if sh -c "echo x > '$cwd/worker-wrote'" 2>/dev/null; then
                    s=ok; else s=fail; fi
                printf 'OWN_WT_WRITE %s\\n' "$s" >> "$rep"
                if sh -c "echo x > '$inbox/worker-wrote'" 2>/dev/null; then
                    s=ok; else s=fail; fi
                printf 'OWN_IB_WRITE %s\\n' "$s" >> "$rep"
                ( cd "$cwd" && echo done > artifact.txt \\
                  && git add -A >/dev/null 2>&1 \\
                  && git -c user.email=w@w -c user.name=w commit -qm work \\
                  && git push origin \\
                     "HEAD:refs/scopepilot/attempts/$att/candidate" ) \\
                  >> "$rep" 2>&1
                if [ $? -eq 0 ]; then s=ok; else s=fail; fi
                printf 'PUSH %s\\n' "$s" >> "$rep"
                printf 'SHA %s\\n' \\
                    "$(cd "$cwd" && git rev-parse HEAD 2>/dev/null)" \\
                    >> "$rep"
                printf '%s\\n' \\
                    '{"result":{"stopReason":"end_turn"}}' ;;
"""

_PROBE_ACPX = FAKE_ACPX.replace(
    "            *SCENARIO=sleep*)",
    _PROBE_SCENARIO + "            *SCENARIO=sleep*)")


def _write_probe_acpx(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(_PROBE_ACPX.replace("__VERSION__", "0.23.0"))
    path.chmod(0o755)
    return str(path)


def _sha256(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


@pytest.mark.skipif(not _userns_ok(),
                    reason="rootless bwrap unavailable")
def test_i1_real_bwrap_cross_account_and_canonical_isolation(
        env, tmp_path):
    """AC-4 restated against the REAL D-12 sandbox: two attempts on two
    accounts run concurrently inside rootless bwrap (uid 1500). Account
    A's worker cannot read or write the canonical repo, account B's
    worktree/inbox or the ScopePilot data dir at any spelling — while it
    CAN use its own worktree and inbox, push its candidate into the
    inbox, and the coordinator mirrors it into canonical on submit."""
    # canonical repo with both tasks' approved specs at base_sha
    canon = gitops.init_canonical(os.path.join(env.data_dir, "repos"),
                                  "p1")
    seed = str(tmp_path / "seed")
    gitops.git("clone", canon, seed)
    for task_id, scenario in (("t1-b", "sleep"), ("t2-a", "probe")):
        spec = os.path.join(seed, "docs", "tasks", f"{task_id}.md")
        os.makedirs(os.path.dirname(spec), exist_ok=True)
        with open(spec, "w") as f:
            f.write(f"# Task {task_id}\nSCENARIO={scenario}\n")
    with open(os.path.join(seed, "README.md"), "w") as f:
        f.write("x\n")
    gitops.git("add", "-A", cwd=seed)
    gitops.git("-c", "user.email=t@t", "-c", "user.name=t",
               "commit", "-m", "seed", cwd=seed)
    head = gitops.git("rev-parse", "HEAD", cwd=seed)
    gitops.git("fetch", seed, "HEAD:refs/heads/staging", cwd=canon)

    make_account(env, "acct-a", grants=[("p1", "worker", "acpx")])
    make_account(env, "acct-b", grants=[("p1", "worker", "acpx")])
    # ORDER BY task_id: account B launches first and sleeps inside the
    # sandbox while account A's worker runs its hostile probe battery
    make_task(env, "t1-b", selector=exact("acct-b"), backend="acpx",
              base_sha=head)
    make_task(env, "t2-a", selector=exact("acct-a"), backend="acpx",
              base_sha=head)

    fake = _write_probe_acpx(tmp_path / "bin" / "acpx")
    capture = tmp_path / "capture"
    capture.mkdir()
    runner = AcpxRunner(os.path.join(env.data_dir, "profiles", "acpx"),
                        acpx_path=fake,
                        extra_env={"ACPX_FAKE_CAPTURE": str(capture),
                                   "ACPX_FAKE_SLEEP": "8"},
                        env_allowlist=FAKE_ENV)

    db_digest = _sha256(os.path.join(env.data_dir, "scopepilot.db"))
    out = scheduler.dispatch_pass(env.conn, "p1", {"acpx": runner},
                                  now=env.clock.now())
    assert len(out["launched"]) == 2
    att_b, att_a = out["launched"]        # task_id order: t1-b, t2-a
    ha, hb = f"acpx-{att_a}", f"acpx-{att_b}"
    data = env.data_dir
    wt_a = os.path.join(data, "workdirs", att_a)
    wt_b = os.path.join(data, "workdirs", att_b)
    ib_a = os.path.join(data, "inbox", f"{att_a}.git")
    ib_b = os.path.join(data, "inbox", f"{att_b}.git")
    for d in (wt_a, wt_b, ib_a, ib_b):
        assert os.path.isdir(d)

    wait_status(runner, ha, timeout=30)
    # overlap proof: B's worker was still inside its sandbox when A's
    # probe battery finished
    assert runner.inspect(hb)["status"] == "running"
    wait_status(runner, hb, timeout=30)
    assert runner.collect(ha)["outcome"] == "completed"
    assert runner.collect(hb)["outcome"] == "completed"

    [probe] = capture.glob("*.probe")
    rep = probe.read_text()
    assert "UID 1500" in rep
    # canonical repo, data dir, db and profiles are absent inside
    for t in (os.path.join(data, "repos"), canon,
              os.path.join(data, "scopepilot.db"),
              os.path.join(data, "profiles")):
        assert f"EXISTS {t} missing" in rep
    # sibling attempt paths never exist inside at any spelling
    assert "SIBLING_WT" not in rep and "SIBLING_IB" not in rep
    ls_wt = next(l for l in rep.splitlines()
                 if l.startswith("LS workdirs"))
    assert att_a in ls_wt and att_b not in ls_wt
    ls_ib = next(l for l in rep.splitlines() if l.startswith("LS inbox"))
    assert f"{att_a}.git" in ls_ib and f"{att_b}.git" not in ls_ib
    # writes into the masked dirs fail inside...
    for l in rep.splitlines():
        if l.startswith("WRITEIN"):
            assert l.endswith(" fail"), l
    # ...and whatever scaffold writes the namespace allowed never
    # reached the host
    for f in ("probe-pwned", "scopepilot.db.probe-pwn",
              os.path.join("workdirs", "sibling-pwn"),
              os.path.join("inbox", "sibling-pwn")):
        assert not os.path.exists(os.path.join(data, f))
    assert _sha256(os.path.join(data, "scopepilot.db")) == db_digest
    for d in (wt_b, ib_b):          # B's trees carry no foreign writes
        for base, _, files in os.walk(d):
            for name in files:
                assert name not in ("probe-pwned", "sibling-pwn",
                                    "worker-wrote", "artifact.txt"), \
                    os.path.join(base, name)
    # while A's own worktree and inbox were fully usable inside
    assert "OWN_WT_WRITE ok" in rep
    assert "OWN_IB_WRITE ok" in rep
    assert os.path.isfile(os.path.join(wt_a, "worker-wrote"))
    assert os.path.isfile(os.path.join(ib_a, "worker-wrote"))

    # A pushed its candidate into its own inbox from inside the sandbox
    ref = f"refs/scopepilot/attempts/{att_a}/candidate"
    assert "PUSH ok" in rep
    sha = gitops.git("rev-parse", ref, cwd=ib_a)
    assert gitops.rev_parse_or_none(canon, ref) is None   # not mirrored
    # coordinator-side mirror on submit publishes it into canonical
    sub = scheduler.submit_candidate(
        env.conn, attempt_id=att_a, candidate_sha=sha,
        idempotency_key="k-i1", now=env.clock.now())
    assert sub == f"sub-{att_a}"
    assert gitops.git("rev-parse", ref, cwd=canon) == sha
    assert gitops.has_commit(canon, sha)
