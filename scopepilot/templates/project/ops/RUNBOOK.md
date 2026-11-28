# Operations runbook

| Area | Record or verify |
| --- | --- |
| Provisioning | Runtime versions and pinned launchers, project grants, private account profiles, AO host and harness binding, and authorized transfer path. Store aliases and references only. |
| Baseline | Clean checkout, required local dependencies, build commands, trusted verification command and expected results. |
| Handoff | Stop or fence the acpx attempt, capture approved checkpoint, bind a fresh supervised AO attempt, verify its starting SHA, and submit the new candidate through normal QA. |
| Pause or failure | Record the affected tasks and next decision owner. Release a slot once execution is confirmed stopped and its submission authority invalidated. Quarantine an uncertain execution. |
| Publication | Verify authorized publication identity, staging and accepted refs, target health and finalized receipt. |
| Recovery | Identify backup owner, last verified revision and evidence scope. Reconcile Git and coordinator records. Document environment rollback or a reviewed forward fix and verify recovery. |
| Support | Name the operator, access path, telemetry pointers, and escalation contact. |

During kickoff, replace the procedural placeholders with real commands, access references and owners appropriate to the project. Keep runtime databases, secrets, logs and session histories in their dedicated stores.
