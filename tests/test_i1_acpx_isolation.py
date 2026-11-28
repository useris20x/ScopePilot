"""AC-4/AC-5 (spec §9 row I1): two same-harness acpx accounts run separate
projects concurrently. Each gets a distinct HOME/profile, absolute cwd,
named session and attempt-scoped candidate ref; neither process can
observe the other's workspace, session or synthetic canary.
"""
import concurrent.futures
import json
import os

import pytest

from scopepilot.runners import AcpxRunner
from test_acpx_runner import (FAKE_ENV, make_packet, metas, wait_status,
                              write_fake_acpx)

pytestmark = pytest.mark.integration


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
    home_a = os.path.join(str(tmp_path / "profiles-a"), "acct-a", "home")
    home_b = os.path.join(str(tmp_path / "profiles-b"), "acct-b", "home")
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
