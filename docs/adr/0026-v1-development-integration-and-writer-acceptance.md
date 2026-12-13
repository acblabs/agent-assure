# ADR 0026 · Development integration and writer acceptance

**Proposed.** The owner adopts the executable policy. Work can begin after an authenticated owner decision also selects its batch and operation.

## Decision

A grant names the eligible work package, operation and consumed interfaces. Isolated work can start from the selected baseline. Integration requires successful checks of those interfaces and the affected regressions. The owner may authorize both operations in one batch. This decision introduces `contract-development-acceptance/v1` for development integrations that emit a contract. Qualification and release use the full schema and dependency-graph evidence required by the applicable release policy.

A settled design permits authorized isolated reference work and fixtures. Named integration requires passing checks on the measured candidate. A merge may include a development writer when its full contract is accepted for the selected execution paths. A production writer and any consumer relying on release-bearing data still require applicable original schema/DAG and other stronger evidence. The production trust boundary rejects development-only inputs.

## Durable decision

For each selected writer the trusted job must measure the exact writer and source commit/tree, lock and toolchain, installed wheel, schema version and complete original bytes, canonical projection, transitive digest dependencies, compatibility entry, emitted-record inventory, verification evidence and passing results. Include fields a first consumer ignores. The trusted job records what it ran and the artifact it actually installed. A changed bound input produces a new evidence record.

Each acceptance covers one writer and contract and one or more explicitly permitted development integrations. Its canonical JSON includes issuer, schema competence, review mode, limitation, purpose, effect and measurements. Identify a software integration by the exact ticket, logical consumer entry point and execution path. Each entry must match all three. `scripts/v1_development_writer.py` computes a purpose-specific SHA-256 digest over canonical bytes. The protected owner decision binds the approved digests, demonstrated competence evidence and permitted contracts. One PR can accept the complete set of writer and contract pairs on the final candidate. An integration requires a valid decision for every pair in the selected scope. Changed measurements require a new decision before the affected integration can proceed.

Runtime evidence identity remains independently verified. Where a consumer actually uses a compiled statistical/evidence instance, bind its consumer, requirement, claim, endpoint and obligation projection and its pinned contract. The same discriminator under a different claim represents a different instance. The governance ticket and execution path do not change the runtime compiler, drain matrix, or historical first-writer receipt semantics.

## Scope of the owner decision

The owner can adopt the measured policy and select a named batch in one authenticated decision. Issuing development acceptances requires demonstrated competence and authority for the named contracts. The `acblabs` account represents one maintainer. The maintainer records routine substantive review under `maintainer_development` and `NO_INDEPENDENT_REVIEW`. An independent decision requires a competent nonauthor using the independent-review credential in its established custody. Review changes to mathematical bounds, estimands, trusted oracles and eligibility before a verdict or release relies on them.

The verifier checks the independently supplied protected head for isolated dispatch. Integration additionally consumes the controller's CI observations for the measured candidate. The hosted rehearsal runs during the ordinary rollout. A missing or invalid handoff holds its affected integration. Use the [verification procedure](../governance/v1/revision-6.6/README.md) to check the grant and evidence. Operational trust, independent qualification, publication and deployment have their own evidence and authority requirements.

For a GitHub-backed decision the controller verifies that `main` is protected, a pull-request rule applies, and the PR that introduced the effective owner-state bytes was merged by the owner. The human owner checks exclusive control of the merge and administration credentials and records the finding in that decision. The private selection is compared with the complete public eligibility entries before that merge.

An owner can explicitly pin separate isolated and integration verifier digests. The isolated digest covers the selection checks and their runtime. The integration digest also covers the recipe, collector, hosted workflow and writer checks. A maintenance PR can apply a reviewed implementation and its corresponding digest in one owner decision while preserving the batch grants. The hosted collector runs the final check for each eligible scope and records either the decision or what held it.
