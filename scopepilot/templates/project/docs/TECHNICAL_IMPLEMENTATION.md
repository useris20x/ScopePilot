# Technical implementation

Complete the sections for the first runnable slice before expanding the design.

| Section | Document |
| --- | --- |
| System boundary | Actors, dependencies, data exchange, trust boundaries and deployment topology. Link diagrams or interfaces under `docs/architecture/`. |
| Build and execution | Supported platform, exact toolchain versions, dependency lock, clean build procedure, configuration, and local run commands. |
| Data and interfaces | Contracts, ownership, schema versions, migrations, compatibility, test-data policy and sensitive data handling. |
| Failure behavior | Retry limits, partial failures, concurrency, recovery, and idempotency where applicable. |
| Delivery integration | Canonical repository, coordinator-authorized staging and promotion, candidate workspace isolation, and branch protection mechanism. |
| Agent runtime | acpx adapter and versions, AO verifier/operator profile, authorized account aliases, handoff artifacts and external data-sharing scope. |
| Operations | Telemetry and support ownership, health checks, deployment, backup and rollback. Link `ops/RUNBOOK.md`. |
| Decisions and risks | Link accepted architecture decisions and unresolved technical or operational risks. |

Define the first runnable slice, the expected baseline result, and the command someone else can run from a clean checkout. Keep any project-specific vendor configuration under explicit review and keep provider credentials outside the project.
