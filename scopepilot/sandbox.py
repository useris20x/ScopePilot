"""Worker sandbox (owner ruling D-12): every untrusted worker process —
the acpx launch and its send_answer/cancel follow-ups — runs inside a
rootless bubblewrap namespace.

Usage contract (AcpxRunner.start/send_answer/cancel, LocalRunner.start):

    argv = sandbox_argv(worktree, inbox, env) + child_argv
    subprocess.Popen(argv, stdin=..., stdout=log_fd, stderr=err_fd)
    # no env= needed: the environment is baked into argv via --setenv

Inside the sandbox:

- uid 1500 in private user/pid/ipc/uts/cgroup namespaces. Production
  worker launches use ``network='slirp4netns'`` controlled egress; the
  legacy ``shared`` mode remains only as an explicit test/legacy policy
  escape. ``die_with_parent=False`` (default) deliberately omits
  ``--die-with-parent`` so a sandboxed attempt can outlive a coordinator
  crash and still yield evidence to probe/collect.
  ``die_with_parent=True`` is ONLY valid when ``bwrap`` is spawned by a
  detached host-side supervisor that itself survives coordinator crashes:
  on supervisor exit/cancel, ``--die-with-parent`` terminates the inner
  PID-namespace init so the kernel reaps the entire sandbox tree.
- The rootfs starts EMPTY (not masked piecemeal), so the canonical
  repo, the ScopePilot data dir, other accounts' worktrees/inboxes,
  user home dirs and agent sockets are unreachable at ANY path,
  including under parent mounts or aliases. Only these exist:

  * `worktree` — bound read-write at its real absolute path, so the
    clone's absolute push URL keeps working;
  * `inbox` — the attempt's bare push repo, bound read-write.
    These are the only read-write mounts for acpx workers (D-12).
    Catalog local workers may add their catalog-declared account config
    leaves through the explicit ``extra_rw_paths``/``catalog_account``
    boundary documented on sandbox_argv; nothing caller-controlled can
    widen that fixed trusted declaration at runtime;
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
  * `env["HOME"]` — NOT itself a host mount. For acpx it must be a
    proper subdirectory of `inbox` (e.g. `<inbox>/home`, recommended:
    the bare repo ignores the extra directory) and rides the inbox's
    read-write bind; the module creates it if missing so it persists
    on the host across the start/send_answer/cancel invocations of one
    attempt. For a catalog account it may instead be the catalog account
    HOME: outside declared rw leaves that HOME is only an ephemeral
    namespace directory, so host credential files remain unreachable.
    A HOME at the inbox root or inside the worktree is still refused;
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
import sys

BWRAP = "bwrap"
SANDBOX_UID = "1500"
SANDBOX_GID = "1500"

# The only names a sandboxed worker may receive. ScopePilot-owned.
TRUSTED_ENV = frozenset({
    "PATH", "HOME", "TERM", "LANG", "TZ",
    # the attempt wire packet and fixed worker report path
    "SCOPEPILOT_PACKET", "SCOPEPILOT_REPORT_PATH",
    # uid 1500 has no passwd entry: `git commit` cannot auto-detect an
    # identity, so the worker gets one explicitly.
    "GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL",
    "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL",
    # acpx test-harness doubles (fixed names; production workers simply
    # never set them)
    "ACPX_FAKE_CAPTURE", "ACPX_FAKE_SLEEP", "ACPX_FAKE_DELAY",
})

# Catalog accounts may need a provider-owned config path in addition to
# HOME. This is still a fixed ScopePilot-owned extension, not a caller
# allowlist: values are scrubbed below and unknown catalog env names are
# refused before launch.
CATALOG_ACCOUNT_ENV = frozenset({
    "HOME", "CODEX_HOME", "CLAUDE_CONFIG_DIR",
    "XDG_DATA_HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME",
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


def _is_broad_exec_root(path, real_home):
    """True when binding `path` read-only would expose `/` or host $HOME."""
    return path == os.sep or _covered(real_home, [path])


def _exec_mounts(extra_tools=()):
    """The executable mounts bound read-only into a sandbox: the system
    mounts plus leaf dirs (or single-file binds when a launcher lives
    directly under $HOME, its ancestors, or `/`) of the pinned
    toolchain and any catalog launcher executable — each resolved
    through the COORDINATOR's own PATH. A whole install prefix or $HOME
    is NEVER bound: a generic */bin like ~/.local/bin must not expose
    <prefix>/share credential stores, and a binary in $HOME must not
    expose unrelated home content.
    Returns (roots, file_binds, symlinks, bin_dirs)."""
    roots = set()
    file_binds = set()
    symlinks = set()
    bins = []
    real_home = os.path.realpath(os.path.expanduser("~"))
    for p in _SYSTEM_MOUNTS:
        real = os.path.realpath(p)
        if os.path.isdir(real):
            roots.add(real)
    extra_set = tuple(extra_tools or ())
    for tool in (*_PINNED_TOOLS, *extra_set):
        exe = shutil.which(tool)
        if exe is None:
            if tool in extra_set:
                raise RuntimeError(
                    f"sandbox: catalog launcher executable not found: "
                    f"{tool!r}")
            continue
        d = os.path.realpath(os.path.dirname(exe))
        real_exe = os.path.realpath(exe)
        target = os.path.dirname(real_exe)
        broad_d = _is_broad_exec_root(d, real_home)
        broad_target = _is_broad_exec_root(target, real_home)
        if not broad_d:
            roots.add(d)
            if d not in bins:
                bins.append(d)
        leaf = target if broad_d else d
        prefix = os.path.dirname(leaf)
        lib = os.path.join(prefix, "lib")
        lib_real = os.path.realpath(lib)
        # nvm-style / virtualenv / conda install: the entrypoint symlinks
        # into <prefix>/lib, or node/python stdlib runtime trees live
        # there. Bind the lib subtree ONLY — never the whole prefix, or a
        # generic */bin like ~/.local/bin would expose <prefix>/share
        # credential stores — and never bind ~/lib directly.
        if (not _is_broad_exec_root(leaf, real_home)
                and os.path.basename(leaf) == "bin"
                and os.path.isdir(lib)
                and os.path.realpath(prefix) != real_home
                and not _is_broad_exec_root(lib_real, real_home)
                and (real_exe.startswith(lib_real + os.sep)
                     or tool == "node"
                     or os.path.basename(real_exe).startswith(
                         ("node", "python")))):
            roots.add(lib_real)
        if broad_target:
            # Executable itself resolves directly under $HOME, its ancestor,
            # or `/`: bind only that file, never its parent directory.
            if not _covered(real_exe, roots):
                file_binds.add(real_exe)
            if target != os.sep and target not in bins:
                bins.append(target)
        else:
            if not _covered(target, roots):
                roots.add(target)
            if target not in bins:
                bins.append(target)
        if broad_d and not broad_target and d != os.sep and os.path.islink(exe):
            link_path = os.path.join(d, os.path.basename(exe))
            if link_path != real_exe:
                symlinks.add((real_exe, link_path))
                if d not in bins:
                    bins.append(d)
    # A catalog entrypoint can be a wrapper in the same bin leaf that
    # invokes another executable symlink there. Close over those
    # executable symlink targets, but only target leaf
    # executable dirs — never $HOME, an install prefix or a share root.
    for d in list(bins):
        if _is_broad_exec_root(d, real_home):
            continue
        try:
            names = os.listdir(d)
        except OSError:
            continue
        for name in names:
            link = os.path.join(d, name)
            if not os.path.islink(link):
                continue
            real = os.path.realpath(link)
            if not (os.path.isfile(real) and os.access(real, os.X_OK)):
                continue
            target = os.path.dirname(real)
            if (os.path.basename(target) in ("bin", "libexec")
                    and not _is_broad_exec_root(target, real_home)
                    and not _covered(target, roots)):
                roots.add(target)
    return roots, file_binds, symlinks, bins


def _exec_roots(extra_tools=()):
    """Backwards-compatible (roots, bin_dirs) view of _exec_mounts()."""
    roots, _file_binds, _symlinks, bins = _exec_mounts(extra_tools)
    return roots, bins


def _overlap(a, b):
    return (a == b or a.startswith(b + os.sep)
            or b.startswith(a + os.sep))


def isolated_network_argv(argv, inbox, *, network="shared",
                          slirp4netns=None):
    """Wrap a complete bwrap prefix in controlled network-namespace egress.

    ``argv`` must be the usual prefix to which the caller will append the
    worker argv. In shared mode it is returned unchanged. In slirp4netns
    mode the result is a host-side helper invocation whose positional shell
    plumbing preserves that exact append contract: the worker argv reaches
    the waiting in-sandbox shell unchanged, while the helper attaches
    slirp4netns before touching the ready file. Host loopback is disabled;
    the only network identity is the isolated namespace's user-mode egress.
    """
    if network == "shared":
        return argv
    if network != "slirp4netns":
        raise RuntimeError(
            f"sandbox: unknown worker network mode {network!r}")
    slirp = slirp4netns or shutil.which("slirp4netns")
    if not slirp or not (os.path.isfile(slirp) and os.access(slirp, os.X_OK)):
        raise RuntimeError(
            "sandbox: slirp4netns not found; controlled worker egress "
            "requires slirp4netns when network='slirp4netns'")
    unshare = shutil.which("unshare")
    if not unshare:
        for candidate in ("/usr/bin/unshare", "/bin/unshare"):
            if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                unshare = candidate
                break
    if not unshare:
        raise RuntimeError("sandbox: unshare not found for network isolation")

    ib = _abspath_dir(inbox, "inbox")
    netdir = os.path.join(ib, ".netns")
    os.makedirs(netdir, mode=0o700, exist_ok=True)
    os.chmod(netdir, 0o700)
    pid_path = os.path.join(netdir, "child-pid")
    ready_path = os.path.join(netdir, "ready")
    resolv_path = os.path.join(netdir, "resolv.conf")

    # slirp DNS listens at 10.0.2.3. Bind that resolver over the host
    # resolver's real destination: on systemd-resolved hosts /etc/resolv.conf
    # is a symlink into /run, which otherwise either does not exist inside the
    # rootfs or points at a loopback DNS service unreachable from the isolated
    # namespace.
    host_resolv = "/etc/resolv.conf"
    resolv_target = (os.path.realpath(host_resolv)
                     if os.path.islink(host_resolv) else host_resolv)
    if resolv_target.startswith("/run/"):
        argv += ["--dir", os.path.dirname(resolv_target)]
    argv += ["--ro-bind", resolv_path, resolv_target]

    wait_script = (
        'ready=$1; shift; '
        'while [ ! -f "$ready" ]; do sleep 0.02; done; '
        'exec "$@"')
    payload = argv + ["--", "/bin/sh", "-c", wait_script,
                      "netns-wait", ready_path]
    outer_script = 'pid=$1; shift; echo $$ > "$pid"; exec "$@"'
    helper = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                          "netns.py")
    return [sys.executable, helper, netdir, slirp, "--",
            unshare, "--user", "--map-root-user", "--net",
            "sh", "-c", outer_script, "netns-outer", pid_path] + payload


def sandbox_argv(worktree, inbox, env_allowlist, *, extra_rw_paths=(),
                 extra_tools=(), catalog_account=False,
                 die_with_parent=False, network="shared",
                 slirp4netns=None) -> list:
    """bwrap argv prefix for one attempt's worker. See module docstring
    for the contract; append the child argv to the returned list.

    ``catalog_account`` admits only the fixed CATALOG_ACCOUNT_ENV names
    and catalog-declared ``extra_rw_paths``. Those paths are trusted
    operator declarations: they are the one controlled exception to the
    worktree+inbox-only rw boundary, so a provider account can reach its
    own config home without copying credential files. They must be
    disjoint from the attempt paths, must not be $HOME or one of its
    ancestors, and must never overlap the system executable mounts.
    ``die_with_parent`` may be enabled ONLY when ``bwrap`` runs under a
    detached host-side supervisor (never directly under the coordinator)
    so worker cancellation terminates the inner namespace tree without
    killing the worker on a coordinator crash.

    ``network='slirp4netns'`` moves the worker into an outer user+network
    namespace and attaches controlled user-mode egress with host loopback
    disabled. The returned argv then starts the host-side netns helper;
    callers still append the unchanged worker argv. Anything else keeps
    the historical shared host network namespace."""
    bwrap = shutil.which(BWRAP)
    if not bwrap:
        # Discovery tests and minimal coordinator environments often put
        # only provider fakes on PATH. bwrap itself is a fixed system
        # tool, so fall back to the standard system spellings rather
        # than letting a provider-controlled PATH shadow that decision.
        for candidate in ("/usr/bin/bwrap", "/bin/bwrap"):
            if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                bwrap = candidate
                break
    if not bwrap:
        raise RuntimeError(
            "sandbox: bwrap not found; rootless bubblewrap is required "
            "to launch workers (D-12)")
    if not isinstance(env_allowlist, dict):
        raise RuntimeError(
            "sandbox: env_allowlist must be a dict name -> value")
    trusted = TRUSTED_ENV | (CATALOG_ACCOUNT_ENV if catalog_account
                             else frozenset())
    bad = [str(k) for k in env_allowlist
           if not _ENV_NAME.match(str(k)) or str(k) not in trusted]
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

    roots, ro_files, tool_symlinks, tool_bins = _exec_mounts(extra_tools)
    system_real = {os.path.realpath(p) for p in _SYSTEM_MOUNTS
                   if os.path.isdir(p) or os.path.islink(p)}

    # worktree and inbox are the base read-write mounts; catalog rw
    # paths are added only under the controlled exception above.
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

    host_home = os.path.realpath(os.path.expanduser("~"))
    if extra_rw_paths and not catalog_account:
        raise RuntimeError(
            "sandbox: extra_rw_paths is only permitted for catalog_account=True")
    account_rw = []
    for raw in extra_rw_paths or ():
        if not isinstance(raw, str):
            raise RuntimeError(
                f"sandbox: catalog rw path must be a string, got {raw!r}")
        expanded = os.path.expanduser(raw)
        if not os.path.isabs(expanded):
            raise RuntimeError(
                f"sandbox: catalog rw path must be absolute, got {raw!r}")
        d = os.path.realpath(expanded)
        if d in account_rw:
            continue
        if d == os.sep or _covered(host_home, [d]):
            raise RuntimeError(
                f"sandbox: catalog rw path {raw!r} is too broad: mounting "
                "$HOME or its ancestor read-write would expose unrelated "
                "accounts and credentials")
        if any(_overlap(d, sysroot) for sysroot in system_real):
            raise RuntimeError(
                f"sandbox: catalog rw path {raw!r} overlaps a read-only "
                "system executable mount")
        if any(_overlap(d, base) for base in (wt, ib)):
            raise RuntimeError(
                f"sandbox: catalog rw path {raw!r} overlaps the attempt "
                "worktree or inbox")
        if any(_overlap(d, other) for other in account_rw):
            raise RuntimeError(
                f"sandbox: catalog rw paths overlap: {raw!r}")
        account_rw.append(d)
    for d in account_rw:
        os.makedirs(d, exist_ok=True)
        if not os.path.isdir(d):
            raise RuntimeError(
                f"sandbox: catalog rw path is not a directory: {d!r}")
    rw.extend(account_rw)
    rw.sort(key=lambda p: p.count(os.sep))

    # Devin catalog launchers run in-process, so the account-state daemon
    # socket is never legitimate worker input. Mask it when the declared
    # account rw leaf includes it; otherwise a worker could reach a host
    # daemon outside this namespace through the pathname socket.
    daemon_masks = []
    if catalog_account:
        xdg_data = env_allowlist.get("XDG_DATA_HOME")
        if not isinstance(xdg_data, str) or not xdg_data:
            xdg_data = os.path.join(
                os.path.realpath(os.path.expanduser("~")),
                ".local", "share")
        daemon_dir = os.path.realpath(os.path.join(
            xdg_data, "devin", "cli", "daemon"))
        if any(daemon_dir == d or daemon_dir.startswith(d + os.sep)
               for d in account_rw):
            daemon_masks.append(daemon_dir)

    # HOME inside the inbox keeps the original acpx boundary. Catalog
    # accounts may instead name their declared account HOME: that path is
    # not itself mounted unless the catalog declared it rw, so the rest of
    # the host home remains unreachable and writes outside declared rw
    # leaves land only in the namespace's ephemeral rootfs.
    home_raw = env_allowlist["HOME"]
    if not isinstance(home_raw, str) or not os.path.isabs(home_raw):
        raise RuntimeError(
            f"sandbox: env HOME must be an absolute path, got "
            f"{home_raw!r}")
    home = os.path.realpath(home_raw)
    inbox_home = home.startswith(ib + os.sep)
    if inbox_home:
        os.makedirs(home, exist_ok=True)
    else:
        if not catalog_account:
            raise RuntimeError(
                f"sandbox: env HOME {home_raw!r} (-> {home!r}) must be a "
                f"proper subdirectory of the bound inbox (e.g. "
                f"<inbox>/home): an external HOME is unreachable inside "
                f"the sandbox, and a HOME at the inbox root or inside the "
                f"worktree can be swept into candidate commits "
                f"(credential leak into git history)")
        if _covered(home, [wt]) or home == ib:
            raise RuntimeError(
                f"sandbox: catalog HOME {home_raw!r} must not be the "
                "inbox root or inside the worktree")
        if not os.path.isdir(home):
            raise RuntimeError(
                f"sandbox: catalog HOME {home_raw!r} is not a directory")

    env = {str(k): str(v) for k, v in env_allowlist.items()}
    if "PATH" not in env:
        env["PATH"] = os.pathsep.join(
            tool_bins + _FALLBACK_PATH.split(os.pathsep))

    argv = [bwrap,
            "--unshare-user", "--uid", SANDBOX_UID,
            "--gid", SANDBOX_GID,
            "--unshare-pid", "--unshare-ipc", "--unshare-uts",
            "--unshare-cgroup-try", "--new-session"]
    if die_with_parent:
        argv.append("--die-with-parent")
    for path in _SYSTEM_MOUNTS:
        if os.path.islink(path):
            argv += ["--symlink", os.readlink(path), path]
        elif os.path.isdir(path):
            argv += ["--ro-bind", path, path]
    argv += ["--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp"]
    if catalog_account and not inbox_home:
        argv += ["--dir", home]
    for d in rw:
        argv += ["--bind", d, d]
    for d in daemon_masks:
        argv += ["--tmpfs", d]
    # Executable leaves are mounted after rw parents so a catalog rw
    # ancestor (for example a provider data/install tree) cannot make
    # the resolved executable leaf itself writable.
    for d in sorted(roots - system_real):
        argv += ["--ro-bind", d, d]
    for f in sorted(ro_files):
        if not _covered(f, roots):
            argv += ["--ro-bind", f, f]
    for target, link_path in sorted(tool_symlinks):
        if (not _covered(link_path, roots)
                and link_path not in ro_files
                and not any(_overlap(link_path, r) for r in rw)):
            argv += ["--symlink", target, link_path]
    argv += ["--clearenv"]
    for k in sorted(env):
        argv += ["--setenv", k, env[k]]
    argv += ["--chdir", wt]

    return isolated_network_argv(
        argv, ib, network=network, slirp4netns=slirp4netns)
