# Threat checklist for tier A work (D-208). Every item gets: N/A + why, or mitigation file:line + test name.
T1 Worker-writable paths: list every path the worker can write (worktree, inbox, logs, tmp). The host never runs a tool with such a path as cwd, GIT_DIR, config or hooks dir (git: `-c core.hooksPath=/dev/null`, fetch into the trusted repo instead of push from the untrusted one).
T2 Interpreter search paths: no `python -c`/`python script` with an untrusted cwd or sys.path (use `-I -S`, cwd outside the worktree); no PATH entries the worker can write; resolve executables before entering the sandbox.
T3 Output is not evidence: never decide started/passed/quota from text the checked program or worker can print. Use exit status, a coordinator-created file with a per-run nonce, or a structured channel the worker cannot write.
T4 Process lifetime: every spawned tree has its own session/pgid; stop kills the group and proves exit before releasing slots; never signal os.getpgrp() or pgid <= 1; PID-reuse guard.
T5 Concurrency: claim before create (exclusive mkdir/O_EXCL, CAS on fence/state); cleanup removes only what this invocation created.
T6 Sandbox mounts: list ro/rw binds; provider state dirs the CLI writes must be rw, everything else ro; a missing bind fails closed.
T7 Identity of evidence: backups, results and receipts are bound to their source (data dir id, commit, fingerprint); a valid artifact from elsewhere is refused.
T8 Secrets: no credentials in prompts, logs, packets or tests; env scrubbed for checks.
