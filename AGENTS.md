# ScopePilot

Coordinator for multi-agent milestone delivery. The contract is
`Technical_Specification.md` (spec names the system "Goalweave"; the shipped
name is ScopePilot — package `scopepilot`, CLI `scopepilot`).

## Status

All four spec increments are implemented at engineering-evidence level
(FakeRunner doubles + disposable git repos). The opt-in host-specific
MVP release rehearsal in `tests/test_live_release.py` exercises the live
Devin worker path, fresh Codex reviews, negative control, exact-SHA
publication and backup/restore evidence; provider-verified identity and
authenticated canaries are not claimed.

- A: account registry, exact/pool selectors, slot+fence+lease, atomic
  dispatch intent, reconcile-on-restart.
- B: versioned contracts + dep validation, decision engine (deadline
  defaults), trusted verifier (checks outside the repo, bound results),
  submission pipeline (ancestry/scope), critic gates, receipts.
- C: handoff to supervised backends, promotion CAS + marker refs +
  crash reconciliation, serial staging integration, backup/restore.
- D: milestone gate (journey check + verdict + PM accept → publish),
  notes release scenario in `tests/test_d_release.py`.

M1 replaced the `AcpxRunner` stub with a real adapter: `acpx` 0.23.0 and
`ao` 0.15.6 are installed, and `start` refuses unless `acpx --version`
reports the pinned 0.23.0. The runner spawns `acpx --format json` with the
`opencode` agent, session `sp-<account>-<attempt>`, an absolute `--cwd`
(the isolated per-attempt worktree clone), and an allowlisted env;
`cancel` verifies child termination. Every worker process runs inside
`scopepilot/sandbox.py` (D-12): a rootless `bwrap` namespace
(`--unshare-user --uid 1500`, private pid/ipc/uts/cgroup namespaces,
controlled `slirp4netns` egress) whose rootfs starts empty — only the
attempt's worktree and push inbox are bound read-write, plus fixed
read-only executable roots. HOME is a per-attempt `<inbox>/home` for
acpx/manual workers; enrolled catalog workers may instead use their
catalog-declared account HOME and fixed rw leaves. The child environment
is the fixed `TRUSTED_ENV` allowlist (env values that look like credential
material are refused outright). Devin catalog entries force
`--process-model in-process` and the account-state daemon directory is
masked, so a worker cannot attach to a host daemon through the mounted
account state. A detached supervisor sanitizes provider output
(canaries/secrets never reach logs), harvests events, and writes a durable `exit_code` file so
`collect`/`probe` recover evidence across coordinator restarts. AO is
operator-delegated by design: `run start` reserves the fenced attempt and
`scopepilot ao spawn-worker ATTEMPT` performs the supervised launch/bind;
there is no unattended in-process `AoRunner`.

`scopepilot readiness` (S2) probes every enrolled account holding an
`acpx`/`local` backend grant and appends one `readiness.probe` event per
record: adapter and AO versions, backend readiness, profile/launcher
checks, assurance and `canary_result` (`ok`/`failed`/`skipped`), printed
as JSON. `--canary` opts into the authenticated acpx canary (pinned
`opencode` agent, `opencode-go/*` subscription model only). Live provider
evidence is operator-attested unless a canary is explicitly run; skipped
canaries must not be represented as provider verification.

## Commands

```sh
python3 -m pytest tests/ -m "not live"   # all engineering tests
python3 -m pytest tests/ -m smoke        # S1 (+ live canary, skips unenrolled)
python3 -m scopepilot --data-dir .scopepilot <cmd>   # CLI
python3 -m scopepilot --data-dir .scopepilot readiness [--canary]  # S2 probes
```

Test layout mirrors spec §9: `smoke`, `unit`, `integration`, `live`.
`tests/helpers.py` holds fixtures; `FakeClock` gives controlled time;
`FakeRunner` persists to disk so it survives a simulated coordinator restart.

## Invariants worth knowing

- Every multi-row write goes through `db.tx()` (BEGIN IMMEDIATE).
- Account slots are rows in `account_slots` (capacity N); global worker
  slots are rows in `worker_slots`. Reservation claims both atomically.
- Submission authority = attempt.fence == task.active_fence. Stop/revoke/
  handoff bumps the fence; late submissions raise FenceError.
- A quarantined attempt keeps its slots until evidence resolves it; a
  stripped hold is re-bound by the next `reserve`/`reconcile`
  (`_restore_pending_quarantines`/`_ensure_quarantined_slots`), and task
  recycling never clobbers a live successor (`_recycle_task_if_unclaimed`).
- Every reservation carries an authorized `deadline_at` — the project's
  `attempt_seconds_limit` or `DEFAULT_ATTEMPT_SECONDS_LIMIT` (3600 s);
  a missing/non-positive deadline fails closed before `runner.start`.
- The dispatch packet is digest-bound (`packet_digest`): task identity,
  outcome/journey, the approved `task_spec` text (from `sot_path` or the
  canonical repo at `base_sha`), allowed paths, criteria and the
  `check_definitions` argv/exit specs — drift aborts the launch.
- Worker pushes go to a per-attempt inbox `<data>/inbox/<att>.git`
  (origin fetch AND push URLs both point there; the clone never spells
  the canonical path). Its `update` hook admits only
  `refs/scopepilot/attempts/<att>/*`; `pre-receive` mirrors into
  canonical before accepting on the host — inside the sandbox canonical
  is unmounted, so `submit_candidate`/`reconcile` mirror inbox →
  canonical (`_mirror_attempt_inbox`), failing closed if the candidate
  SHA is absent.
- Coordinator-owned refs (staging/accepted) are written only by local
  `update-ref`/`fetch` inside the canonical repo; pushes land only in
  `refs/scopepilot/attempts/*` or `refs/scopepilot/checkpoints/*`
  (enforced by the canonical repo's update hook).
- Verifier sandbox: rootless bwrap user namespace by default — uid/gid
  1500, no network, private pid namespace; mode `off` is an operator
  opt-out. Its host root remains visible read-only, so undeclared
  readable host inputs are still outside input-digest evidence.
- Worker networking defaults to digest-bound `slirp4netns` controlled
  egress: the worker cannot reach host loopback TCP or host abstract
  AF_UNIX endpoints, but outbound provider networking works. The legacy
  project-policy value `worker_network_isolation="shared"` is an
  explicit test/legacy escape and fails production readiness.
