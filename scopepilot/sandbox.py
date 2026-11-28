"""Worker sandbox (owner ruling D-12): every untrusted worker process —
the acpx launch and its send_answer/cancel follow-ups — runs inside a
rootless bubblewrap namespace.

Usage contract (AcpxRunner.start/send_answer/cancel):

    argv = sandbox_argv(worktree, inbox, env) + child_argv
    subprocess.Popen(argv, stdin=..., stdout=log_fd, stderr=err_fd)
    # no env= needed: the environment is baked into argv via --setenv

Inside the sandbox:

- uid 1500 in private user/pid/ipc/uts/cgroup namespaces; the network
  is shared with the host (D-12) and there is deliberately no
  --die-with-parent — a sandboxed attempt must outlive a coordinator
  crash so probe/collect can still recover its evidence files.
- The rootfs starts EMPTY (not masked piecemeal), so the canonical
  repo, the ScopePilot data dir, other accounts' worktrees/inboxes,
  user home dirs and agent sockets are unreachable at ANY path,
  including under parent mounts or aliases. Only these exist:

  * `worktree` — bound read-write at its real absolute path, so the
    clone's absolute push URL keeps working;
  * `inbox` — the attempt's bare push repo, bound read-write.
    These are the ONLY read-write mounts (D-12);
  * executable roots — a FIXED ScopePilot-owned set, bound read-only:
    the system mounts plus leaf dirs of the pinned worker toolchain
    (_PINNED_TOOLS) resolved through the COORDINATOR's own PATH — each
    tool's own bin dir and, for nvm-style installs, the <prefix>/lib
    subtree. A whole install prefix is NEVER bound: a generic */bin
    such as ~/.local/bin would otherwise expose <prefix>/share
    credential stores. Nothing in the child env steers mounts. The
    child's PATH is only a search list: an entry naming a directory
    that was never bound (the canonical repo, the data dir, another
    account's worktree/inbox, an attacker-chosen ancestor, a symlink
    target or a fake "install prefix") is simply dead — it cannot
    expose a host path at any spelling;
  * `env["HOME"]` — NOT a mount. It must be a proper subdirectory of
    `inbox` (e.g. `<inbox>/home`, recommended: the bare repo ignores
    the extra directory) and rides the inbox's read-write bind; the
    module creates it if missing so it persists on the host across
    the start/send_answer/cancel invocations of one attempt. A HOME
    anywhere else — the inbox root itself, anywhere under the
    worktree (a `git add -A` could sweep credentials into a candidate
    commit), or the old `<data>/profiles/...` layout — is refused
    outright;
  * /tmp private tmpfs; fresh /proc and a minimal /dev.

Consequences callers must design for:

- Seed per-account credential material (e.g. the acpx profile) into
  the per-attempt HOME from the coordinator side before launch: the
  sandbox cannot and must not reach `<data>/profiles`. Anything
  seeded there persists for the attempt's lifetime under the bound
  inbox/worktree; it does NOT carry over to the account's next
  attempt without re-seeding.
- Every file the child opens BY PATH (acpx `-f` prompt file, answer
  files) must live under `worktree` or `inbox`. Inherited fds
  (stdout/stderr logs) need no mount. Pass realpaths — symlinked
  spellings of bound paths do not exist inside.
- Inbox git hooks execute inside the sandbox: a post-receive mirror
  to the canonical repo cannot work there — mirroring accepted refs
  into canonical is a coordinator-side job.
- `env_allowlist` is the COMPLETE child environment (name -> value);
  every name must be in TRUSTED_ENV, the fixed allowlist this module
  owns — callers cannot extend it (ACPX-F2). Values ride in the bwrap
  argv, hence host /proc cmdline: packets must never contain secrets
  (AC-2 forbids keys in packets), and any value carrying
  credential-looking material (PEM blocks, Bearer/API tokens,
  "key: value" assignments) is refused outright as defense in depth.
  PATH is optional; when absent a default naming the bound executable
  dirs is injected.
- Ancestors of bound paths exist inside as empty writable scaffold
  dirs (bwrap creates mountpoint parents); writes into them land in
  the namespace's ephemeral rootfs and never reach the host — only
  the bound leaves themselves are real.
"""

import os
import re
import shutil

BWRAP = "bwrap"
SANDBOX_UID = "1500"
SANDBOX_GID = "1500"

# The only names a sandboxed worker may receive. ScopePilot-owned.
TRUSTED_ENV = frozenset({
    "PATH", "HOME", "TERM", "LANG", "TZ",
    # the attempt wire packet
    "SCOPEPILOT_PACKET",
    # uid 1500 has no passwd entry: `git commit` cannot auto-detect an
    # identity, so the worker gets one explicitly.
    "GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL",
    "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL",
    # acpx test-harness doubles (fixed names; production workers simply
    # never set them)
    "ACPX_FAKE_CAPTURE", "ACPX_FAKE_SLEEP", "ACPX_FAKE_DELAY",
})

_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")

# Env values ride in the bwrap argv, hence in host /proc cmdline —
# visible to every host process. AC-2 already forbids secrets in
# packets; this defense-in-depth check refuses any env VALUE that
# looks like credential material (a PEM block, a Bearer/API token,
# or a "key: value" credential assignment smuggled into e.g.
# SCOPEPILOT_PACKET) before it ever reaches a cmdline.
_ENV_VALUE_SECRET = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"
    r"|(?i:bearer\s+[A-Za-z0-9._~+/=-]{8,})"
    r"|AKIA[0-9A-Z]{16}"
    r"|(?:ghp|gho|ghu|ghs|ghr|glpat|xox[baprs])_[A-Za-z0-9_]{8,}"
    r"|github_pat_[A-Za-z0-9_]{8,}"
    r"|sk-[A-Za-z0-9]{16,}"
    r"|(?i:password|passwd|secret|api[-_ ]?key|access[-_ ]?token"
    r"|auth[-_ ]?token|client[-_ ]?secret|private[-_ ]?key"
    r"|refresh[-_ ]?token|session[-_ ]?token)[\s\"']*[:=][\s\"']*\S")

# Read-only mounts every sandboxed worker needs to run dynamically
# linked tools (node, git, sh) and resolve DNS/TLS on the shared
# network. Symlinks are recreated (merged-usr hosts), dirs bound ro.
_SYSTEM_MOUNTS = (
    "/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32",
    "/etc", "/opt",
)

# The pinned worker toolchain. Resolved through the COORDINATOR's own
# PATH at build time — never through the per-attempt env — so the
# mounted executable roots stay a fixed ScopePilot-owned set. `node`
# rides along because the nvm-style acpx entrypoint (`#!/usr/bin/env
# node` through a lib/node_modules symlink) needs its runtime.
_PINNED_TOOLS = ("acpx", "node")

_FALLBACK_PATH = "/usr/local/bin:/usr/bin:/bin"


def _abspath_dir(path, field):
    if not isinstance(path, str) or not os.path.isabs(path):
        raise RuntimeError(
            f"sandbox: {field} must be an absolute path, got {path!r}")
    real = os.path.realpath(path)
    if not os.path.isdir(real):
        raise RuntimeError(
            f"sandbox: {field} is not a directory: {path!r}")
    return real


def _covered(path, bound):
    return any(path == b or path.startswith(b + os.sep) for b in bound)


def _exec_roots():
    """The fixed executable roots bound read-only into every sandbox:
    the system mounts plus leaf dirs of the pinned toolchain — each
    resolved tool's own bin dir and, for nvm-style installs, the
    <prefix>/lib subtree. A whole install prefix is NEVER bound: a
    generic */bin like ~/.local/bin must not expose <prefix>/share
    credential stores. Returns (roots, bin_dirs) where bin_dirs are
    the resolved directories holding the tools, for the default
    PATH."""
    roots = set()
    bins = []
    real_home = os.path.realpath(os.path.expanduser("~"))
    for p in _SYSTEM_MOUNTS:
        real = os.path.realpath(p)
        if os.path.isdir(real):
            roots.add(real)
    for tool in _PINNED_TOOLS:
        exe = shutil.which(tool)
        if exe is None:
            continue
        d = os.path.realpath(os.path.dirname(exe))
        real_exe = os.path.realpath(exe)
        if d != os.sep:
            roots.add(d)
        prefix = os.path.dirname(d)
        lib = os.path.join(prefix, "lib")
        lib_real = os.path.realpath(lib)
        # nvm-style install: the entrypoint symlinks into <prefix>/lib,
        # and node's runtime tree lives there too. Bind the lib subtree
        # ONLY — never the whole prefix, or a generic */bin like
        # ~/.local/bin would expose <prefix>/share credential stores.
        if (os.path.basename(d) == "bin" and os.path.isdir(lib)
                and (real_exe.startswith(lib_real + os.sep)
                     or tool == "node")):
            roots.add(lib_real)
        else:
            # a symlinked entrypoint resolving outside its PATH dir:
            # bind only the target's own directory so the link still
            # resolves inside — never a broad ancestor like $HOME or /,
            # which would expose everything under it.
            target = os.path.dirname(real_exe)
            if (target not in (os.sep, real_home)
                    and not _covered(target, roots)):
                roots.add(target)
        if d not in bins:
            bins.append(d)
    return roots, bins


def sandbox_argv(worktree, inbox, env_allowlist) -> list:
    """bwrap argv prefix for one attempt's worker. See module docstring
    for the contract; append the child argv to the returned list."""
    bwrap = shutil.which(BWRAP)
    if not bwrap:
        raise RuntimeError(
            "sandbox: bwrap not found on PATH; rootless bubblewrap "
            "is required to launch workers (D-12)")
    if not isinstance(env_allowlist, dict):
        raise RuntimeError(
            "sandbox: env_allowlist must be a dict name -> value")
    bad = [str(k) for k in env_allowlist
           if not _ENV_NAME.match(str(k)) or str(k) not in TRUSTED_ENV]
    if bad:
        raise RuntimeError(
            f"sandbox: env names outside TRUSTED_ENV refused: "
            f"{sorted(bad)!r} (the allowlist is fixed; callers cannot "
            f"extend it)")
    leaky = [str(k) for k, v in env_allowlist.items()
             if _ENV_VALUE_SECRET.search(str(v))]
    if leaky:
        raise RuntimeError(
            f"sandbox: env values carrying credential material "
            f"refused: {sorted(leaky)!r} — values ride in bwrap argv "
            f"(host /proc cmdline); secrets must never reach the "
            f"worker env (AC-2)")
    if "HOME" not in env_allowlist:
        raise RuntimeError(
            "sandbox: env must carry the account's private HOME")

    roots, tool_bins = _exec_roots()
    system_real = {os.path.realpath(p) for p in _SYSTEM_MOUNTS
                   if os.path.isdir(p) or os.path.islink(p)}

    # worktree and inbox are the only read-write mounts; parents
    # before children, a dest already inside a bound rw tree needs no
    # second mount.
    wt = _abspath_dir(worktree, "worktree")
    ib = _abspath_dir(inbox, "inbox")
    rw = []
    for field, d in (("worktree", wt), ("inbox", ib)):
        if _covered(d, roots):
            raise RuntimeError(
                f"sandbox: {field} {d!r} lies under a read-only "
                f"executable mount")
        if not _covered(d, rw):
            rw.append(d)
    rw.sort(key=lambda p: p.count(os.sep))

    # HOME is not a mount: it must be a PROPER subdirectory of the
    # bound inbox (e.g. <inbox>/home) — the bare repo ignores the
    # extra directory, the profile persists on the host across the
    # attempt's launches, and a worker's `git add -A` in the worktree
    # can never sweep HOME credentials into a candidate commit. The
    # old <data>/profiles/... layout and any worktree/inbox-root or
    # external HOME are refused outright.
    home_raw = env_allowlist["HOME"]
    if not isinstance(home_raw, str) or not os.path.isabs(home_raw):
        raise RuntimeError(
            f"sandbox: env HOME must be an absolute path, got "
            f"{home_raw!r}")
    home = os.path.realpath(home_raw)
    if not home.startswith(ib + os.sep):
        raise RuntimeError(
            f"sandbox: env HOME {home_raw!r} (-> {home!r}) must be a "
            f"proper subdirectory of the bound inbox (e.g. "
            f"<inbox>/home): an external HOME is unreachable inside "
            f"the sandbox, and a HOME at the inbox root or inside the "
            f"worktree can be swept into candidate commits "
            f"(credential leak into git history)")
    os.makedirs(home, exist_ok=True)

    env = {str(k): str(v) for k, v in env_allowlist.items()}
    if "PATH" not in env:
        env["PATH"] = os.pathsep.join(
            tool_bins + _FALLBACK_PATH.split(os.pathsep))

    argv = [bwrap,
            "--unshare-user", "--uid", SANDBOX_UID,
            "--gid", SANDBOX_GID,
            "--unshare-pid", "--unshare-ipc", "--unshare-uts",
            "--unshare-cgroup-try", "--new-session"]
    for path in _SYSTEM_MOUNTS:
        if os.path.islink(path):
            argv += ["--symlink", os.readlink(path), path]
        elif os.path.isdir(path):
            argv += ["--ro-bind", path, path]
    argv += ["--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp"]
    for d in sorted(roots - system_real):
        argv += ["--ro-bind", d, d]
    for d in rw:
        argv += ["--bind", d, d]
    argv += ["--clearenv"]
    for k in sorted(env):
        argv += ["--setenv", k, env[k]]
    argv += ["--chdir", wt]
    return argv
