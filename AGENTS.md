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

`acpx` and `ao` are not installed on this machine — `AcpxRunner` is a stub
that raises until the pinned version is enrolled. Do not build adapter
internals against undocumented behavior.

## Commands

```sh
python3 -m pytest tests/ -m "not live"   # all engineering tests
python3 -m pytest tests/ -m smoke        # S1 readiness only
python3 -m scopepilot --data-dir .scopepilot <cmd>   # CLI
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
