# Sources of truth

| Question | Authoritative record | Who can change it |
| --- | --- | --- |
| What outcome and constraints were approved? | Approved project brief revision and the coordinator's recorded owner approval | Project owner or explicitly delegated PM |
| What work is authorized? | Approved plan and task revision, assigned base SHA, applicable decision and check versions in coordinator state | Coordinator after authorized approval |
| What work is running or blocked? | Coordinator durable run, attempt, decision, lease and fence records | Coordinator from validated events |
| What actually ran at the backend? | Bound acpx or AO execution handle and trusted runner observation, reconciled into coordinator state | Bound runner or authorized AO operator submits observations |
| What code is staged or accepted? | Canonical Git ref and exact commit SHA | Coordinator publication identity |
| Which checks apply and what passed? | Approved check registry revision and trusted, SHA-bound check result and evidence manifest | Authorized QA approver approves definitions. Verifier emits results. |
| What was reviewed and accepted? | Coordinator verdict with subject revision, SHA and evidence digest, plus applicable PM or owner approval | Bound Critic, PM or owner within delegated authority |
| What was delivered? | Canonical Git publication and reconciled promotion receipt, plus any required downstream confirmation | Coordinator verifies and records delivery |
| What credentials and permissions apply? | Enrollment/grants and external isolated credential store | Account administrator |

Markdown plans, dashboards, Worker reports and session transcripts can help locate the canonical records. A checklist tick or chat assertion cannot advance a gate. If Git and the promotion ledger disagree, hold publication and reconcile the intent, actual ref and marker. If scope or check revisions conflict, resolve the applicable approved revision before dispatching, reviewing or promoting affected work. Keep stable IDs and immutable revisions linked instead of copying state into multiple files.
