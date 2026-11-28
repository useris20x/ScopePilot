# ScopePilot

Coordinator for multi-agent milestone delivery. The contract is
`Technical_Specification.md` (spec names the system "Goalweave"; the shipped
name is ScopePilot — package `scopepilot`, CLI `scopepilot`).

## Status

All four spec increments are implemented at engineering-evidence level
(FakeRunner doubles + disposable git repos); `live`-marked provider
evidence is still open.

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
`opencode` agent, session `sp-<account>-<attempt>`, an absolute `--cwd`, a
private per-account HOME under `<data>/profiles/acpx/<account>/` and an
allowlisted env; `cancel` verifies child termination. There is still no AO
runner — supervised handoff stays operator-driven.

`scopepilot readiness` (S2) probes every enrolled account holding an
`acpx`/`local` backend grant and appends one `readiness.probe` event per
record: adapter and AO versions, backend readiness, profile/launcher
checks, assurance and `canary_result` (`ok`/`failed`/`skipped`), printed
as JSON. `--canary` opts into the authenticated acpx canary (pinned
`opencode` agent, `opencode-go/*` subscription model only). Live provider
evidence remains open.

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
- A quarantined attempt keeps its slots until evidence resolves it.
- Coordinator-owned refs (staging/accepted) are written only by local
  `update-ref`/`fetch` inside the canonical repo; pushes land only in
  `refs/scopepilot/attempts/*` or `refs/scopepilot/checkpoints/*`
  (enforced by the canonical repo's update hook).
- Verifier shortcut (recorded): checks run as the current uid with a
  scrubbed env, no uid/netns isolation — upgrade before live release.
