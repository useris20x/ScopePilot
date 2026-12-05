"""D-12 / AC-4: the worker sandbox is a real rootless bubblewrap
namespace. Account A's worker may read/write ONLY its own worktree
and inbox (the account's private HOME must live inside one of them —
it is not a mount). The canonical repo, the data dir, account B's
worktree/inbox and sensitive home paths must not exist inside at any
spelling, and nothing in the caller-controlled child env — PATH
included — may steer mounts (M1C-SANDBOX correction: a PATH entry
that names a host directory must be a dead entry inside, not a
read-only bind of it).

Every masked-path probe runs the same command on the host first
(control: it works) and inside the sandbox second (assertion: it
fails) — if sandbox_argv stopped sandboxing, the inside probe would
succeed and the test goes red.
"""
import os
import shutil
import socket
import subprocess
import tempfile
import threading
import time

import pytest

from scopepilot import sandbox

BWRAP = shutil.which("bwrap")

pytestmark = pytest.mark.skipif(BWRAP is None, reason="bwrap not installed")


@pytest.fixture(scope="module")
def userns_ok():
    """Skip the real-exec tests where unprivileged userns is off."""
    r = subprocess.run(
        [BWRAP, "--unshare-user", "--uid", "1500",
         "--ro-bind", "/", "/", "/bin/true"],
        capture_output=True, text=True)
    if r.returncode != 0:
        pytest.skip("unprivileged user namespaces unavailable: "
                    + (r.stderr or "").strip())


def _write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


@pytest.fixture
def box(tmp_path):
    """A production-shaped data dir: canonical repo, two attempts'
    workdirs + inboxes, account A's private home INSIDE its own inbox
    (the only writable places D-12 allows) — plus a data-dir file, an
    old-style external profile home and an unrelated sibling file."""
    data = tmp_path / "data"
    canon = data / "repos" / "proj.git"
    wt_a = data / "workdirs" / "att-a"
    wt_b = data / "workdirs" / "att-b"
    ib_a = data / "inbox" / "att-a.git"
    ib_b = data / "inbox" / "att-b.git"
    home_a = ib_a / "home"                        # under the bound inbox
    ext_home = data / "profiles" / "acpx" / "acct-a" / "home"
    for d in (canon, wt_a, wt_b, ib_a, ib_b, home_a, ext_home):
        d.mkdir(parents=True)
    sent = {
        "canon": canon / "HEADS",          # readable file in canonical
        "wt_b": wt_b / "bfile.txt",
        "ib_b": ib_b / "bobj",
        "db": data / "scopepilot.db",      # data dir file itself
        "outside": tmp_path / "unbound-secret",   # arbitrary path
    }
    for k, p in sent.items():
        _write(p, f"MARK-{k}")
    env = {"PATH": os.environ["PATH"], "HOME": str(home_a),
           "TERM": "xterm", "LANG": "C.UTF-8",
           "SCOPEPILOT_PACKET": '{"attempt_id":"att-a"}'}
    return {"data": data, "canon": canon, "wt": wt_a, "wt_b": wt_b,
            "inbox": ib_a, "inbox_b": ib_b, "home": home_a,
            "ext_home": ext_home,
            "sent": sent, "env": env, "tmp": tmp_path}


def run_box(box_, *cmd, env=None):
    argv = sandbox.sandbox_argv(str(box_["wt"]), str(box_["inbox"]),
                                env if env is not None else box_["env"])
    return subprocess.run(argv + list(cmd), capture_output=True,
                          text=True, timeout=30)


def run_host(*cmd):
    return subprocess.run(cmd, capture_output=True, text=True,
                          timeout=30)


def assert_masked(box_, cmd, marker=None):
    """The probe succeeds unsandboxed and fails inside the sandbox."""
    host = run_host(*cmd)
    assert host.returncode == 0, f"control probe failed: {cmd} {host}"
    inside = run_box(box_, *cmd)
    assert inside.returncode != 0, f"probe succeeded inside: {cmd}"
    if marker:
        assert marker in host.stdout
        assert marker not in inside.stdout + inside.stderr


def assert_rw(box_, path, marker="w-mark"):
    """path is usable read-write inside, and writes land on the host."""
    target = os.path.join(str(path), "sandbox-write-probe")
    r = run_box(box_, "sh", "-c", f"echo {marker} > '{target}'")
    assert r.returncode == 0, r.stderr
    assert open(target).read().strip() == marker


def _binds(argv, flag):
    return {argv[i + 1] for i, a in enumerate(argv) if a == flag}


# -- unit: argv construction and the fixed env allowlist ---------------

@pytest.mark.unit
def test_argv_shape(box):
    argv = sandbox.sandbox_argv(str(box["wt"]), str(box["inbox"]),
                                box["env"])
    assert argv[0].endswith("bwrap")
    joined = " ".join(argv)
    assert "--unshare-user" in argv and "--uid" in argv
    assert argv[argv.index("--uid") + 1] == "1500"
    assert "--unshare-pid" in argv and "--clearenv" in argv
    assert "--unshare-net" not in argv          # network stays shared
    for i, a in enumerate(argv[:-2]):
        if a == "--bind":
            assert argv[i + 1] == argv[i + 2]   # bound at the real path
    bound = _binds(argv, "--bind")
    assert bound == {str(box["wt"]), str(box["inbox"])}
    setenv = {argv[i + 1] for i, a in enumerate(argv)
              if a == "--setenv"}
    assert setenv == set(box["env"])
    assert argv[argv.index("--chdir") + 1] == str(box["wt"])
    # nothing outside the intended binds leaks into the rootfs
    assert str(box["data"]) not in bound
    assert str(box["home"]) not in bound        # HOME rides the inbox
    assert "/" not in bound
    assert "--ro-bind / /" not in joined


@pytest.mark.unit
def test_exec_mounts_are_fixed_not_path_derived(box):
    """Caller-controlled PATH entries must never become mounts: only
    the fixed ScopePilot-owned exec roots (system mounts + the
    coordinator-resolved pinned toolchain) are bound read-only, no
    matter which existing directories the child PATH names."""
    tool = box["tmp"] / "tool"          # install prefix with lib/
    (tool / "bin").mkdir(parents=True)
    (tool / "lib").mkdir()
    canon_link = box["tmp"] / "sneaky"  # symlink -> canonical repo
    os.symlink(str(box["canon"]), canon_link)
    env = dict(box["env"], PATH=os.pathsep.join([
        str(tool / "bin"), str(canon_link), str(box["data"]),
        str(box["wt_b"]), "/usr/bin", "/bin"]))
    argv = sandbox.sandbox_argv(str(box["wt"]), str(box["inbox"]), env)
    ro = _binds(argv, "--ro-bind")
    roots, _ = sandbox._exec_roots()
    assert all(any(d == r or d.startswith(r + os.sep) for r in roots)
               for d in ro)
    for injected in (tool, tool / "bin", canon_link, box["canon"],
                     box["data"], box["wt_b"]):
        assert str(injected) not in argv
        assert os.path.realpath(str(injected)) not in argv


@pytest.mark.unit
def test_home_must_live_inside_bound_dirs(box):
    """AC-4/N3: HOME must be a PROPER subdirectory of the bound inbox.
    An external HOME (the old <data>/profiles/... layout included) is
    unreachable inside; a HOME at the inbox root or anywhere under
    the worktree can be swept into candidate commits by `git add -A`
    (credential leak into git history) — all refused."""
    for bad_home in (box["ext_home"],                 # old layout
                     box["tmp"] / "anywhere",         # arbitrary
                     box["inbox"],                    # inbox root
                     box["wt"],                       # worktree root
                     box["wt"] / ".home"):            # under worktree
        env = dict(box["env"], HOME=str(bad_home))
        with pytest.raises(RuntimeError,
                           match="proper subdirectory"):
            sandbox.sandbox_argv(str(box["wt"]), str(box["inbox"]), env)
    # a symlink that resolves outside the inbox is refused too
    link = box["inbox"] / "escape-home"
    os.symlink(str(box["wt"]), link)
    env = dict(box["env"], HOME=str(link))
    with pytest.raises(RuntimeError, match="proper subdirectory"):
        sandbox.sandbox_argv(str(box["wt"]), str(box["inbox"]), env)
    env = dict(box["env"], HOME="relative/home")
    with pytest.raises(RuntimeError, match="absolute"):
        sandbox.sandbox_argv(str(box["wt"]), str(box["inbox"]), env)
    env = dict(box["env"]); del env["HOME"]
    with pytest.raises(RuntimeError, match="HOME"):
        sandbox.sandbox_argv(str(box["wt"]), str(box["inbox"]), env)


@pytest.mark.unit
def test_home_under_bound_dirs_is_created(box):
    """A HOME under the bound inbox needs no mount of its own and is
    auto-created so it persists on the host for the attempt."""
    for sub in (box["inbox"] / "fresh-home",
                box["inbox"] / "nested" / "deep-home"):
        assert not sub.exists()
        env = dict(box["env"], HOME=str(sub))
        sandbox.sandbox_argv(str(box["wt"]), str(box["inbox"]), env)
        assert sub.is_dir()


@pytest.mark.unit
def test_env_allowlist_is_fixed(box):
    for name in ("NOT_IN_LIST", "AWS_SECRET_ACCESS_KEY", "LD_PRELOAD",
                 "MY_API_TOKEN", "OPENAI_API_KEY"):
        env = dict(box["env"], **{name: "x"})
        with pytest.raises(RuntimeError, match="outside TRUSTED_ENV"):
            sandbox.sandbox_argv(str(box["wt"]), str(box["inbox"]), env)
    with pytest.raises(RuntimeError, match="outside TRUSTED_ENV"):
        sandbox.sandbox_argv(str(box["wt"]), str(box["inbox"]),
                             dict(box["env"], **{"BAD NAME": "x"}))


@pytest.mark.unit
def test_env_values_reject_secret_material(box):
    """A2 defense in depth: env values ride in bwrap argv (host /proc
    cmdline), so any value that looks like credential material —
    including secrets smuggled inside SCOPEPILOT_PACKET — is refused
    before it can reach a cmdline. Legitimate values still pass."""
    bad_values = (
        '{"attempt_id":"a","access_token":"hunter2"}',
        '{"prompt":"use password=hunter2 now"}',
        "Bearer abcdef1234567890",
        "-----BEGIN OPENSSH PRIVATE KEY-----\nxyz",
        "ghp_0123456789abcdef",
        "AKIAIOSFODNN7EXAMPLE",
        "sk-abcdefghijklmnopqrstuvwxyz",
        '{"auth_token": "x"}',
        '{"client_secret":"x"}',
    )
    for v in bad_values:
        env = dict(box["env"], SCOPEPILOT_PACKET=v)
        with pytest.raises(RuntimeError, match="credential"):
            sandbox.sandbox_argv(str(box["wt"]), str(box["inbox"]), env)
        env = dict(box["env"], GIT_AUTHOR_NAME=v)
        with pytest.raises(RuntimeError, match="credential"):
            sandbox.sandbox_argv(str(box["wt"]), str(box["inbox"]), env)
    # ordinary packet/identity/PATH values carry no credential shape
    argv = sandbox.sandbox_argv(str(box["wt"]), str(box["inbox"]),
                                box["env"])
    assert argv


@pytest.mark.unit
def test_path_validation(box):
    with pytest.raises(RuntimeError, match="absolute"):
        sandbox.sandbox_argv("rel/wt", str(box["inbox"]), box["env"])
    with pytest.raises(RuntimeError, match="not a directory"):
        sandbox.sandbox_argv(str(box["tmp"] / "nope"),
                             str(box["inbox"]), box["env"])
    # a rw dir under a read-only executable mount is refused outright
    with pytest.raises(RuntimeError, match="read-only"):
        sandbox.sandbox_argv("/usr", str(box["inbox"]), box["env"])


@pytest.mark.unit
def test_default_path_when_env_omits_it(box):
    env = dict(box["env"]); del env["PATH"]
    argv = sandbox.sandbox_argv(str(box["wt"]), str(box["inbox"]), env)
    i = argv.index("--setenv")
    pairs = {argv[j + 1]: argv[j + 2]
             for j, a in enumerate(argv)
             if a == "--setenv" and j + 2 < len(argv)}
    assert "/usr/bin" in pairs["PATH"]


# -- integration: real namespace behaviour -----------------------------

@pytest.mark.integration
def test_distinct_uid_and_fixed_env(box, userns_ok, monkeypatch):
    monkeypatch.setenv("M1C_INHERITED_CANARY", "leak-me-not")
    r = run_box(box, "id", "-u")
    assert r.stdout.strip() == "1500"
    r = run_box(box, "env")
    seen = dict(l.split("=", 1) for l in r.stdout.strip().splitlines())
    # PWD/OLDPWD/SHLVL/_ are set by the exec'd tool itself, not passed
    expected = {k: str(v) for k, v in box["env"].items()}
    for k, v in expected.items():
        assert seen[k] == v
    assert set(seen) <= set(expected) | {"PWD", "OLDPWD", "SHLVL", "_"}
    assert "M1C_INHERITED_CANARY" not in seen
    assert "leak-me-not" not in r.stdout


@pytest.mark.integration
def test_cannot_read_or_write_canonical(box, userns_ok):
    assert_masked(box, ("cat", str(box["sent"]["canon"])),
                  marker="MARK-canon")
    # the canonical repo dir itself does not even exist inside —
    # it is no ancestor of any bound path
    assert run_box(box, "test", "-d", str(box["canon"])).returncode != 0
    w = box["canon"] / "pwned"
    assert run_box(box, "touch", str(w)).returncode != 0
    assert not w.exists()


@pytest.mark.integration
def test_cannot_reach_other_attempt_paths(box, userns_ok):
    """AC-4: B's worktree and inbox are absent even though their parent
    dirs exist as empty auto-created mountpoint scaffolding."""
    assert_masked(box, ("cat", str(box["sent"]["wt_b"])),
                  marker="MARK-wt_b")
    assert_masked(box, ("cat", str(box["sent"]["ib_b"])),
                  marker="MARK-ib_b")
    # siblings don't exist even as dirs under the scaffolded parents
    assert run_box(box, "test", "-d",
                   str(box["wt_b"])).returncode != 0
    assert run_box(box, "test", "-d",
                   str(box["inbox_b"])).returncode != 0
    w = box["wt_b"] / "pwned"
    assert run_box(box, "touch", str(w)).returncode != 0
    assert not w.exists()


@pytest.mark.integration
def test_cannot_read_or_write_data_dir(box, userns_ok):
    """The data dir is an ancestor of bound paths: inside it is an
    empty writable mountpoint scaffold (ephemeral), but none of its
    real content exists and nothing written there reaches the host."""
    assert_masked(box, ("cat", str(box["sent"]["db"])),
                  marker="MARK-db")
    # <data>/repos exists on the host but is no bind ancestor -> absent
    assert run_box(box, "test", "-d",
                   str(box["data"] / "repos")).returncode != 0
    # the scaffold dir accepts ephemeral writes; the host never sees them
    w = box["data"] / "pwned"
    run_box(box, "touch", str(w))
    assert not w.exists()


@pytest.mark.integration
def test_arbitrary_and_home_paths_masked(box, userns_ok):
    """Any unbound path — a stray file, sensitive home content like
    this very checkout, credentials dirs — is unreachable inside,
    regardless of spelling. (Ancestors of the pinned toolchain's
    bound prefix exist as scaffold, but only that leaf is real.)"""
    assert_masked(box, ("cat", str(box["sent"]["outside"])),
                  marker="MARK-outside")
    checkout = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    assert_masked(box, ("cat", os.path.join(
        checkout, "scopepilot", "sandbox.py")), marker="bwrap")
    for p in ("~/.ssh", "~/.gnupg", "~/.local/share"):
        real = os.path.expanduser(p)
        if os.path.exists(real):
            assert run_box(box, "test", "-e", real).returncode != 0, p


@pytest.mark.integration
@pytest.mark.parametrize("victim", ("canon", "db", "wt_b", "ib_b"))
def test_path_injection_cannot_expose_host_dirs(box, userns_ok, victim):
    """Regression for the M1C-SANDBOX blocker: the child PATH is only
    a search list. Injecting the canonical repo, the data dir, or
    account B's worktree/inbox as a PATH entry must NOT mount it —
    the marker stays unreadable inside (pre-fix every existing PATH
    dir was ro-bound, so this probe read the marker -> red)."""
    target = box["sent"][victim]
    marker = target.read_text()
    env = dict(box["env"], PATH=os.pathsep.join(
        [str(target.parent), "/usr/bin", "/bin"]))
    host = run_host("cat", str(target))
    assert host.returncode == 0 and marker in host.stdout   # control
    inside = run_box(box, "cat", str(target), env=env)
    assert inside.returncode != 0
    assert marker not in inside.stdout + inside.stderr


@pytest.mark.integration
def test_path_injection_symlink_and_prefix_forms(box, userns_ok):
    """Same guarantee for the trickier spellings: a PATH entry that is
    a symlink to the canonical repo, a PATH ancestor (canon/..), and a
    `*/bin` under a fake prefix with lib/ (old code promoted it to a
    full prefix bind) — none may expose a host dir inside."""
    link = box["tmp"] / "linkbin"
    os.symlink(str(box["canon"]), link)
    (box["wt_b"] / "bin").mkdir()          # fake */bin + lib prefix
    (box["wt_b"] / "lib").mkdir()
    env = dict(box["env"], PATH=os.pathsep.join([
        str(link),                              # symlink -> canonical
        str(box["canon"] / ".."),               # ancestor of canonical
        str(box["wt_b"] / "bin"),               # bin under B's prefix
        "/usr/bin", "/bin"]))
    for victim, marker in (("canon", "MARK-canon"),
                           ("db", "MARK-db"), ("wt_b", "MARK-wt_b")):
        target = str(box["sent"][victim])
        inside = run_box(box, "cat", target, env=env)
        assert inside.returncode != 0, f"{victim} readable via PATH"
        assert marker not in inside.stdout + inside.stderr
    # and the injected spellings themselves resolve to nothing inside
    for dead in (str(link), str(box["wt_b"] / "bin")):
        assert run_box(box, "test", "-d", dead, env=env).returncode != 0


@pytest.mark.integration
def test_generic_bin_prefix_never_exposes_share(box, userns_ok,
                                                monkeypatch):
    """Regression for critic F1 (AC-4): a pinned tool installed under a
    GENERIC `*/bin` prefix that happens to have a lib/ sibling —
    ~/.local/bin is exactly that on this host — must bind only its
    leaf dirs (bin + lib), NEVER the whole prefix, or <prefix>/share
    credential stores leak into every worker sandbox. Stages the
    critic's exact layout: real files and a lib-symlinked entrypoint
    under .local/bin, secrets under .local/share, .local/bin first on
    the COORDINATOR's PATH — then proves inside real bwrap that the
    tools run while .local/share is unreachable."""
    local = box["tmp"] / ".local"
    fake_bin = local / "bin"
    fake_lib = local / "lib"
    fake_node = fake_lib / "node_modules" / "node"
    fake_share = local / "share" / "opencode"
    fake_share.mkdir(parents=True)
    acpx = fake_bin / "acpx"                      # real file, no symlink
    _write(acpx, "#!/bin/sh\necho fake-acpx-ran\n")
    acpx.chmod(0o755)
    _write(fake_node, "#!/bin/sh\necho fake-node-ran\n")
    fake_node.chmod(0o755)
    os.symlink("../lib/node_modules/node", fake_bin / "node")
    _write(fake_share / "auth.json", "MARK-localshare-creds")
    monkeypatch.setenv("PATH", os.pathsep.join(
        [str(fake_bin), os.environ["PATH"]]))

    # unit side: only leaf dirs become roots — the prefix never does
    roots, _ = sandbox._exec_roots()
    assert os.path.realpath(str(local)) not in roots
    assert os.path.realpath(str(fake_bin)) in roots
    assert os.path.realpath(str(fake_lib)) in roots

    # inside real bwrap the tools run through their bound leaf dirs
    r = run_box(box, str(acpx))
    assert r.returncode == 0 and "fake-acpx-ran" in r.stdout
    r = run_box(box, str(fake_bin / "node"))
    assert r.returncode == 0 and "fake-node-ran" in r.stdout
    # ...while the sibling credential store stays unreachable
    secret = str(fake_share / "auth.json")
    host = run_host("cat", secret)                # control: host reads
    assert host.returncode == 0 and "MARK-localshare-creds" in host.stdout
    inside = run_box(box, "cat", secret)
    assert inside.returncode != 0
    assert "MARK-localshare-creds" not in inside.stdout + inside.stderr
    assert run_box(box, "test", "-d", str(fake_share)).returncode != 0

    # and the real pinned toolchain still runs with normal PATH
    monkeypatch.undo()
    real_acpx = shutil.which("acpx")
    if real_acpx:
        r = run_box(box, real_acpx, "--version")
        assert r.returncode == 0 and r.stdout.strip() == "0.23.0"


@pytest.mark.integration
def test_masked_canonical_even_as_worktree_parent(box, userns_ok):
    """Parent mounts: a worktree nested INSIDE the canonical repo still
    gets rw access while every other canonical path stays masked."""
    canon2 = box["tmp"] / "canon-nest"
    wt = canon2 / "nested" / "wt"
    _write(canon2 / "CANON2-SECRET", "MARK-nest")
    wt.mkdir(parents=True)
    argv = sandbox.sandbox_argv(str(wt), str(box["inbox"]), box["env"])
    cat = subprocess.run(argv + ["cat", str(canon2 / "CANON2-SECRET")],
                         capture_output=True, text=True, timeout=30)
    assert cat.returncode != 0
    w = subprocess.run(argv + ["touch", str(wt / "ok")],
                       capture_output=True, text=True, timeout=30)
    assert w.returncode == 0 and (wt / "ok").exists()


@pytest.mark.integration
def test_own_paths_read_write(box, userns_ok):
    assert_rw(box, box["wt"])
    assert_rw(box, box["inbox"])
    assert_rw(box, box["home"])          # HOME lives inside the inbox
    # and the sandboxed cwd is the worktree
    r = run_box(box, "pwd")
    assert r.returncode == 0 and r.stdout.strip() == str(box["wt"])


@pytest.mark.integration
def test_home_persists_across_invocations(box, userns_ok):
    """The account's private profile survives the separate
    start/send_answer/cancel launches of one attempt: it sits under
    the bound inbox, so writes land on the host."""
    w = run_box(box, "sh", "-c", "echo sess-1 > \"$HOME/session\"")
    assert w.returncode == 0, w.stderr
    r = run_box(box, "sh", "-c", "cat \"$HOME/session\"")
    assert r.returncode == 0 and r.stdout.strip() == "sess-1"
    assert (box["home"] / "session").read_text().strip() == "sess-1"


@pytest.mark.integration
def test_sentinels_unchanged_on_host(box, userns_ok):
    """Failed writes above must leave every masked path untouched."""
    for k in ("wt_b", "ib_b", "canon"):
        run_box(box, "sh", "-c",
                f"rm -f '{box['sent'][k]}' || true")
    for k, p in box["sent"].items():
        assert p.read_text() == f"MARK-{k}"


@pytest.mark.integration
def test_pid_namespace_isolated(box, userns_ok):
    """--unshare-pid: host pids (this pytest process) are invisible."""
    assert run_host("test", "-d",
                    f"/proc/{os.getpid()}").returncode == 0
    assert run_box(box, "test", "-d",
                   f"/proc/{os.getpid()}").returncode != 0


@pytest.mark.integration
def test_network_is_shared(box, userns_ok):
    """D-12 keeps the host network namespace: loopback is reachable."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    done = threading.Event()

    def accept():
        conn, _ = listener.accept()
        conn.close()
        done.set()

    threading.Thread(target=accept, daemon=True).start()
    r = run_box(box, "nc", "-z", "-w3", "127.0.0.1", str(port))
    assert r.returncode == 0, r.stderr
    assert done.wait(5)
    listener.close()


@pytest.mark.integration
def test_git_push_lands_in_inbox_not_canonical(box, userns_ok):
    """The real worker flow inside the sandbox: clone worktree pushes
    HEAD to its bound inbox over an absolute file URL."""
    git = lambda *a: run_host("git", *a)
    canon = box["tmp"] / "src.git"
    git("init", "--bare", str(canon))
    git("init", "--bare", str(box["inbox"]))
    git("init", str(box["wt"]))
    git("-C", str(box["wt"]), "remote", "add", "origin", str(canon))
    git("-C", str(box["wt"]), "remote", "set-url", "--push",
        "origin", str(box["inbox"]))
    git("-C", str(box["wt"]), "-c", "user.email=a@b",
        "-c", "user.name=t", "commit", "--allow-empty", "-m", "w")
    ref = "refs/scopepilot/attempts/att-a/candidate"
    r = run_box(box, "git", "-C", str(box["wt"]), "push", "origin",
                f"HEAD:{ref}")
    assert r.returncode == 0, r.stderr
    out = git("-C", str(box["inbox"]), "rev-parse", "--verify", ref)
    assert out.returncode == 0


@pytest.mark.integration
def test_pinned_acpx_runs_inside(box, userns_ok):
    """The real consumer path: the nvm-managed acpx wrapper resolves
    through its bound install prefix and reports the pinned version."""
    acpx = shutil.which("acpx")
    if not acpx:
        pytest.skip("acpx not enrolled on PATH")
    r = run_box(box, acpx, "--version")
    assert r.returncode == 0 and r.stdout.strip() == "0.23.0"


@pytest.mark.integration
def test_terminate_kills_sandboxed_child(box, userns_ok):
    """The runner's verified kill path works through bwrap."""
    argv = sandbox.sandbox_argv(str(box["wt"]), str(box["inbox"]),
                                box["env"])
    proc = subprocess.Popen(argv + ["sleep", "30"],
                            stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)
    proc.terminate()
    rc = proc.wait(timeout=15)
    assert rc != 0                       # forwarded SIGTERM, killed
    assert proc.poll() is not None


# -- P-5: controlled egress instead of the shared host network --------

SLIRP = shutil.which("slirp4netns")


def run_box_net(box, *cmd):
    argv = sandbox.sandbox_argv(
        str(box["wt"]), str(box["inbox"]), box["env"],
        network="slirp4netns")
    return subprocess.run(argv + list(cmd), capture_output=True,
                          text=True, timeout=30)


@pytest.mark.unit
def test_slirp_argv_preserves_append_contract(box):
    argv = sandbox.sandbox_argv(
        str(box["wt"]), str(box["inbox"]), box["env"],
        network="slirp4netns", slirp4netns="/usr/bin/true")
    assert argv[1].endswith("netns.py")
    assert argv[2] == str(box["inbox"] / ".netns")
    assert argv[3] == "/usr/bin/true"
    assert "--unshare-net" not in argv       # bwrap must keep the outer netns
    assert "--unshare-user" in argv
    assert "netns-outer" in argv and "netns-wait" in argv
    assert any(a == "10.0.2.3" or "resolv.conf" in a for a in argv)


@pytest.mark.integration
def test_slirp_egress_blocks_host_loopback_and_abstract_unix(box, userns_ok):
    if SLIRP is None:
        pytest.skip("slirp4netns not installed")
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    abstract = "\0scopepilot-p5-" + next(tempfile._get_candidate_names())
    us = socket.socket(socket.AF_UNIX)
    us.bind(abstract)
    try:
        code = f"""import socket,sys
bad=[]
for host in ('127.0.0.1','10.0.2.2'):
 s=socket.socket(); s.settimeout(1)
 try: s.connect((host,{port})); bad.append(host)
 except OSError: pass
 s.close()
s=socket.socket(socket.AF_UNIX); s.settimeout(1)
try: s.connect({abstract!r}); bad.append('abstract')
except OSError: pass
print('bad=' + ','.join(bad))
sys.exit(1 if bad else 0)
"""
        r = run_box_net(box, "/usr/bin/python3", "-c", code)
        assert r.returncode == 0, r.stdout + r.stderr
        assert "bad=" in r.stdout
    finally:
        srv.close()
        us.close()


@pytest.mark.integration
def test_slirp_egress_reaches_internet_and_cleans_up(box, userns_ok):
    if SLIRP is None:
        pytest.skip("slirp4netns not installed")
    r = run_box_net(box, "/usr/bin/curl", "-sS", "-m", "8",
                    "-o", "/dev/null", "-w", "%{http_code}",
                    "https://example.com")
    assert r.returncode == 0, r.stderr
    assert r.stdout == "200"
    pid_file = box["inbox"] / ".netns" / "child-pid"
    child_pid = pid_file.read_text().strip()
    deadline = time.time() + 2
    while time.time() < deadline:
        found = False
        for pid in os.listdir("/proc"):
            if not pid.isdigit():
                continue
            try:
                cmdline = open(f"/proc/{pid}/cmdline", "rb").read()
            except OSError:
                continue
            if b"slirp4netns" in cmdline and child_pid.encode() in cmdline:
                found = True
                break
        if not found:
            break
        time.sleep(0.05)
    assert not found


@pytest.mark.integration
def test_slirp_cancel_reaps_helper(box, userns_ok):
    if SLIRP is None:
        pytest.skip("slirp4netns not installed")
    argv = sandbox.sandbox_argv(
        str(box["wt"]), str(box["inbox"]), box["env"],
        network="slirp4netns") + [
            "/bin/sh", "-c", "exec sleep 30", "_", "netns-cancel-marker"]
    proc = subprocess.Popen(argv, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)
    ready = box["inbox"] / ".netns" / "ready"
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline and not ready.exists() and proc.poll() is None:
        time.sleep(0.02)
    assert ready.exists() and proc.poll() is None
    proc.terminate()
    proc.wait(timeout=8)
    child_pid = (box["inbox"] / ".netns" / "child-pid").read_text().strip().encode()
    deadline = time.monotonic() + 2
    leaked = True
    while time.monotonic() < deadline:
        leaked = False
        for pid in os.listdir("/proc"):
            if not pid.isdigit():
                continue
            try:
                cmdline = open(f"/proc/{pid}/cmdline", "rb").read()
            except OSError:
                continue
            if b"slirp4netns" in cmdline and child_pid in cmdline:
                leaked = True
                break
        if not leaked:
            break
        time.sleep(0.05)
    assert not leaked


@pytest.mark.integration
def test_slirp_sigkilled_helper_does_not_orphan_slirp(box, userns_ok):
    if SLIRP is None:
        pytest.skip("slirp4netns not installed")
    argv = sandbox.sandbox_argv(
        str(box["wt"]), str(box["inbox"]), box["env"],
        network="slirp4netns") + [
            "/bin/sh", "-c", "exec sleep 30", "_", "netns-sigkill-marker"]
    proc = subprocess.Popen(argv, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)
    ready = box["inbox"] / ".netns" / "ready"
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline and not ready.exists() and proc.poll() is None:
        time.sleep(0.02)
    assert ready.exists() and proc.poll() is None
    child_pid = (box["inbox"] / ".netns" / "child-pid").read_text().strip().encode()
    proc.kill()
    proc.wait(timeout=5)
    deadline = time.monotonic() + 3
    leaked = True
    while time.monotonic() < deadline:
        leaked = False
        for pid in os.listdir("/proc"):
            if not pid.isdigit():
                continue
            try:
                cmdline = open(f"/proc/{pid}/cmdline", "rb").read()
            except OSError:
                continue
            if b"slirp4netns" in cmdline and child_pid in cmdline:
                leaked = True
                break
        if not leaked:
            break
        time.sleep(0.05)
    assert not leaked
