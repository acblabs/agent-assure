# Schema Reference

The prospective compatibility API and matrix values are documented in
[Schema Evolution](schema_evolution.md#prospective-installed-reader-compatibility).
They use exact producer/writer/artifact/reader identities and return one of
`semantic_replay_and_authorization_eligible`, `shape_and_integrity_only` or
`unsupported`, always with `authorization_effect="none"`. The inspection API
checks packaged resources; actual artifact validation remains a separate step.
New production v1 schemas and their completion receipts remain pending.

Current writer schema version: `0.6.6`.
Version-bound writer schema snapshot: `schemas/v0.6.6/`.
The v0.7.0 package line emits this snapshot; its matching stable tag freezes
it. Earlier released snapshots remain immutable and available for bounded
compatibility reads.

`agent-assure schema export --out <directory>` continues to export the 58
legacy writer schemas. Development tooling can explicitly request
`--writer-schema-version 1.0.0rc1`, or pass that exact value as
`writer_schema_version` to `export_json_schemas()`. This profile requires the
exact 42-contract set and each model's required literal identity. It currently
rejects the incomplete implementation before creating or changing output.
The provisional catalog currently contains 17 model roots: source-event
identity, model identity, signature envelope, approval-allocation proof bundle,
and 13 release-related data contracts. The other 25 production contracts and
the complete resource set remain pending. These models have no SCHEMA-01D
implementation acceptance; their declared graph and release DTO constraints
still need the bound semantic and authenticated dependency verification route.
Candidate resource payloads are prepared completely before persistence; this
does not establish schema acceptance or installed-reader compatibility.

The implemented `SourceEventIdentity` value has exactly `identity_contract_id`,
`run_id`, `producer_id`, `producer_epoch` and `event_id`. All five are required;
the discriminator is `source-event-identity/v1`, and the other fields are
strict strings of 1 through 512 characters. The frozen value preserves case,
whitespace and Unicode without normalization. It has no artifact envelope or
self-digest and is not registered as a new assurance-valid artifact root.
`source_event_identity_projection_bytes()` validates a plain five-key JSON
object and returns its exact RFC 8785 UTF-8 bytes. It bounds strings before
serialization, preserves the original Unicode representation and rejects
invalid Unicode scalar values. It does not choose a hash or digest domain.

The model-identity value binds an immutable candidate subject that exists
before the release manifest, preserving the manifest-to-identity dependency
direction. Its four identity classes and explicit attestation coverage are
assertions for later verification; mutable aliases cannot claim eligible stable
B1/D1 identity. Signature envelopes preserve their DSSE transport and bind the
exact canonical claim, profile, subject, authority domain, scope and replay/time
contexts. Parsing does not verify signatures or establish signer authority.

The matching projection APIs enforce canonical vertex/pair sets and preserve
history order. The proof-bundle value checks supplied graph/certificate data and
its declared digest. The instance graph checks declared reference closure,
allowed type edges, scoped historical order and cycles. Actual payload/schema
resolution, authenticated ancestry, method truth and canonical certificate
selection remain separate required checks. These values grant no authority.

The 13 provisional release roots also have explicit domain-separated digest
profiles through `v1_root_projection_bytes()`, `v1_root_digest()` and
`require_v1_root_self_digest()`. Each reparses its exact closed model and excludes
only the root `self_digest`. Nested self-digests, signature references and the
declared `digest_graph` remain covered. Recomputing this digest does not establish
authenticated dependency closure, ancestry, authority or the truth of release
assertions. The complete 42-contract set and A/D implementation acceptances
remain pending.

Exported JSON Schema is a structural interoperability contract, not a complete
trust decision. Draft 2020-12 cannot express every cross-field arithmetic,
filesystem, digest-replay, temporal, or external-evidence invariant enforced by
the reference runtime. Consumers making assurance or release decisions must
run `agent-assure validate` or the corresponding typed gate; schema-only
acceptance is never sufficient.

Persisted artifacts include `schema_version` and `artifact_kind`. Current
models emit `schema_version: 0.6.6` and continue to accept legacy
`schema_version: 0.2.0`, `schema_version: 0.3.1`, `schema_version: 0.4.3`,
`schema_version: 0.5.0`, `schema_version: 0.6.0`,
`schema_version: 0.6.1`, `schema_version: 0.6.2`,
`schema_version: 0.6.3`, `schema_version: 0.6.4`, and
`schema_version: 0.6.5` artifacts where their
compatibility contracts permit those labels. Historical artifacts validate
against their frozen schema snapshots. The v0.6.0, v0.6.1, v0.6.2, v0.6.3,
v0.6.4, and v0.6.5 snapshots remain immutable; current v0.6 relational checks
continue to apply after validated legacy projection, including each
evidence-carrying root's
self-digest. The v0.6.6 schemas are current writer contracts: every
root and nested persisted model pins
`schema_version` to that model's emitted default. Thus nested current mutation
operators, expected-detection contracts, and results use `0.6.6`. The
independently versioned usage segment, ledger, summary, summary-delta, and
pricing-snapshot models emit `0.6.6` while retaining their declared legacy
read compatibility. Compatibility
projection of a frozen artifact does not widen the current wire schema.
Importable models and their direct `model_validate()` and `model_json_schema()`
APIs retain declared legacy read compatibility for migration and inspection;
their acceptance is not an assurance decision. Checked-in schemas and current
artifact validation use the separately pinned writer-schema projection. Use
`agent-assure validate`, the typed artifact loader or gate, or
`writer_json_schema()` for assurance and persistence boundaries. A current live
protocol or report requires current nested plans and plan items, while matching
legacy parent/member projections remain available only through the documented
compatibility path.

One security-critical trust boundary is explicit. Historical
`evaluation-summary`, `evaluation-report`, `comparison-summary`,
`comparison-report`, and `evidence-packet` roots through v0.6.5 are
archival-only at the public assurance validator. Their immutable schemas remain
available for structural interoperability, and their models remain available
to explicit migration tooling, but neither path is a complete version-specific
semantic replay. Historical release manifests and digest replays are also
archival-only at the public assurance boundary. Their distinct release-replay
path checks frozen shape, retained role/path identity, and exact digests for
integrity-only reproduction; it does not certify them as assurance-valid.

Every pre-v0.6
`live-protocol-record`, `live-evaluation-report`, and `live-comparison-report`
is archival-only because its frozen schema cannot prove cross-field arithmetic
or decision state. Pre-v0.6 `live-drift-report` and `live-trajectory-report`
roots are archival-only for the same reason. The drift and trajectory boundary
extends through v0.6.5: those wire forms do not bind the complete plan and exact
source artifacts needed to prove that diagnostics, invariants, checks, or
events were not removed. `agent-assure validate` rejects all of these roots
instead of returning plain validity. Their frozen schemas remain immutable
structural interoperability resources, but schema acceptance is not assurance
acceptance. v0.6.0-v0.6.5 protocol, evaluation, and comparison roots remain
eligible only after their version-aware semantic projection succeeds.

Since v0.6.1 the run-set evidence-link identifiers use the same exact ASCII
machine-identifier grammar in runtime and JSON Schema. This covers `EvidenceRef.ref_id`,
`EvidenceRef.source_id`, `EvidenceRef.claim_ids`, `EvidenceItem.ref_id`,
`EvidenceItem.source_id`, `ClaimRecord.claim_id`,
`ClaimEvidenceLink.claim_id`, `ClaimEvidenceLink.evidence_ref_id`,
`Expectation.required_evidence_refs`, and `Expectation.material_claim_ids`:
`[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}`. They are therefore nonempty, limited to
256 characters, and cannot carry whitespace, controls, format characters,
private-use characters, unassigned code points, or other Unicode text. These
producer constraints do not retroactively invalidate identifier strings
admitted by the immutable v0.6.0 schema.

A current `AgentRunRecord` also requires its evidence references, evidence
items, claims, and claim-evidence links to carry the current schema version. A
current `CompiledSuite` likewise requires current resolved expectations. These
targeted coherence checks match the v0.6.6 writer schemas without applying
parent-version equality to independently versioned components such as usage
records. Matching legacy parent/member projections remain supported through
their frozen schemas.

A current `EvidencePacket` likewise requires each nested persisted artifact
covered by its writer schema to use the packet schema version, while nested
`UsageSummary` and `UsageSummaryDelta` retain their independently emitted
version. The same exact relationship is enforced for coherent v0.6.1 and
v0.6.2 packet projection. Packet persistence validates the post-redaction
payload against the root-version-selected current writer or legacy frozen
schema before writing bytes, so a current packet cannot embed a legacy
evaluation or comparison summary.

A current evidence packet also binds exactly one `evaluation-summary` digest.
It binds exactly one `comparison-summary` digest when, and only when, a nested
comparison is present. Runtime model validation, packet construction, and CI
gating enforce this cardinality so a missing or duplicate digest cannot make the
packet ambiguous. Packet construction obtains the parsed summary, raw SHA-256,
and release-manifest path from one bounded file snapshot. Trusted packet gating
reopens that confined source file and requires both its exact raw digest and its
fully parsed model to match the packet; privacy redaction is not an integrity
comparison.

A current packet may bind an evidence graph by carrying both
`evidence_graph_digest`, the graph's semantic RFC 8785 digest, and exactly one
`assurance-evidence-graph` artifact digest, the raw SHA-256 of the transported
JSON file. When a release manifest is nested, it must contain the same exact
artifact digest. The two bindings are all-or-none, but graph binding remains
optional in the packet schema for compatible third-party producers. The graph
does not contain packet identity or packet-file digests, so this relationship
does not create a digest cycle. Current first-party packet and CI producers emit
the graph, privacy-filter its sources before projection, and verify the exact
file plus a fresh semantic reconstruction before publishing the packet.

A current packet may also carry one `evidence-sensitivity-report`. Its
counterfactual RunSet ID and digest must equal the packet evaluation's
authenticated subject; when comparison evidence is present, both report arm
identities must equal the comparison pair. The nested report and exactly one
raw `evidence-sensitivity-report` digest in both the packet and release manifest
are all-or-none. First-party graph projection preserves the report's typed
status and limitations without adding node or edge kinds.

A packet may additionally carry the repeated-study
`statistical-sufficiency-report` and
`stochastic-evidence-sensitivity-report` together. A verdict-bearing pair
requires the packet evaluation's RunSet ID and digest to equal the exact
counterfactual source dependency and requires both source RunSet
execution-configuration digests to equal their protocol-arm configurations. If
comparison evidence is present, both its baseline and candidate RunSet IDs and
digests must equal the exact source arms. The graph projection preserves the
same candidate RunSet/configuration binding.

Whenever either repeated-study field is present, packet artifact digests also
require exactly one `stochastic-baseline-source-runset` and one
`stochastic-counterfactual-source-runset` role; the pair is atomic. A release
manifest, when present, requires the same two roles and exact digests. The
RunSets remain separate files rather than nested statistical-report fields.
Verification parses both files, recomputes their canonical RunSet and
per-record digests into the two `source_runsets` dependency objects, requires
exact equality, reruns the canonical paired observation assembler, and requires
the entire ordered result to equal the persisted sufficiency observations.
Recommendation, outcome, disposition, cluster, endpoint, and source-record
semantics are therefore source-derived rather than merely membership-checked.
The nested reports without the confined release-manifest artifact root or an
explicit exact source-RunSet pair are insufficient for stochastic packet
verification and make the packet invalid.

At schema versions `0.6.0`, `0.6.1`, `0.6.2`, `0.6.3`, `0.6.4`,
`0.6.5`, and `0.6.6`,
`evaluation-report` requires
`runset_digest`: SHA-256 over the RFC 8785 canonical bytes of the version-aware
schema-validated, current `RunSet` model JSON projection. The projection
retains the accepted `schema_version` and materializes schema-permitted omitted
defaults before hashing; it is not a digest of raw input bytes. The report also
requires an explicit `waiver_dispositions` array. The latter records one
matched, unmatched, or expired disposition per supplied waiver, including its
bounded privacy-screened owner, reviewer, rationale, and expiry, without
changing the gate rollup. Only fail-state findings are waiver eligible;
`not_evaluated` remains distinct, cannot be downgraded, and yields an unmatched
disposition. Mutation execution checks the RunSet
binding for both source and candidate reports so equal `runset_id` labels
cannot make stale report content admissible. Campaign source, nested mutation
result, evidence subject, and source evaluator digests use this same
projection; transformed-result and candidate evaluator digests do likewise.
The report disposition list covers every supplied waiver, but a current
summary's authenticated replay context retains only scoring-effective matched
and artifact-bound expired waivers. This is sufficient for exact scoring
replay: unmatched waivers have no scoring effect, while retaining expired
entries reproduces the synthetic expiration blocker. Runtime model validation
also rejects duplicate disposition IDs and requires the matched/expired
disposition set to correspond exactly to replay-context waivers, including
their report digest binding and governance fields. JSON Schema rejects
byte-equivalent duplicate array items; the stronger identity and replay checks
are runtime constraints. Runtime validation also restricts `waiver_id` to an
ASCII machine-identifier grammar; these runtime checks do not retroactively
modify older frozen schema contracts.

Since v0.6.3, the `evaluation-summary` writer admits an optional `runset_digest`
with the same canonical projection. The built-in evaluator always copies its
authenticated report digest into the summary, and a first-party packet graph
uses that value as its primary subject digest. A present summary digest must
match its enclosing evaluation report and the graph's primary subject; any
conflict with mutation or control-efficacy source digests fails closed. The
field is optional for current independent producers, while frozen summary
schemas through v0.6.2 omit it. Graph projection never infers the missing join
for those summaries.

The v0.6.4 `comparison-summary` writer similarly requires
`baseline_runset_digest` and `candidate_runset_digest`, each computed from the
same version-aware canonical RunSet projection. The import model keeps the pair
optional so validated frozen summaries through v0.6.3 can be projected without
inventing historical identities, but rejects a partial pair. First-party normal
and invalid-comparison writers always emit both digests. Sensitivity packet and
graph binding verifies them against the exact RunSets embedded in the detector
report before comparing the remaining canonical comparison semantics.
Comparison reports and evidence packets always require the comparison's
candidate RunSet ID to match the corresponding evaluation; when both sides
carry RunSet digests, those authenticated identities must also match. The same
rule is rechecked by CI so an unvalidated in-memory copy cannot bypass it. A
current comparison whose fixture-equivalence state is `fail` must classify as
`invalid_comparison`; that invariant is enforced by both the runtime model and
the published summary schema, and therefore propagates through enclosing
comparison reports and evidence packets. A current comparison report also
requires its detailed fixture-equivalence state to equal the state embedded in
its comparison summary. A
missing optional evaluation digest remains explicitly unbound rather than being
inferred from the comparison. Comparison JSON publication validates the
privacy-filtered report and summary against the active writer schemas before
creating either output file.

Current `agent-run-record` writers can attach one `structured_field_origins`
object covering recommendation, outcome, summary, tools, evidence references
and items, claims and links, policy results, and human-review flags. The origin
vocabulary is `fixture`, `instrumented_adapter`, `model_self_report`,
`runner_observed`, and `legacy_unspecified`. Current first-party runners always
emit the object. For compatible older artifacts, omission is projected as
`fixture` only when `execution_mode=fixture`; omission on a live record remains
`legacy_unspecified`.

Control eligibility is source-aware. Fixture and instrumented-adapter fields
can satisfy declared controls within their documented producer trust boundary;
model-self-reported and legacy-unspecified process fields cannot. Direct
OpenAI-compatible calls use a strict, decision-only response contract, so the
model cannot populate process fields. Runner-observed provenance is valid only
for the runner's excluded runtime-error record shape. Untrusted positive policy
results are ignored, while negative policy states, forbidden-tool reports, and
evidence contradictions remain verdict-bearing.

Every v0.6 live `agent-run-record` also requires
`cost_budget_committed_usd`, `generated_token_budget_committed`, and
`total_token_budget_committed`. These fields record conservative amounts
charged against local dispatch ceilings, including retained reservations for
network attempts whose billing or generation outcome is ambiguous; they are
distinct from provider-reported usage and estimated invoice cost.

Exported roots:

- `assurance-evidence-descriptor`
- `assurance-evidence-graph`
- `assurance-mutation-campaign`
- `assurance-mutation-catalog`
- `assurance-mutation-operator`
- `assurance-mutation-result`
- `agent-run-record`
- `process-equivalence-benchmark`
- `process-equivalence-reproduction-index`
- `real-model-study-manifest`
- `real-model-study-execution-review`
- `real-model-study-registration-review`
- `real-model-study-statistical-method-review`
- `real-model-study-report`
- `repeated-evidence-sensitivity-protocol`
- `compiled-suite`
- `comparison-report`
- `comparison-summary`
- `control-coverage-report`
- `control-efficacy-report`
- `external-pilot-evidence`
- `external-pilot-input-manifest`
- `external-pilot-independence-review`
- `evaluation-report`
- `evaluation-summary`
- `emergency-process-record`
- `environment-info`
- `evidence-packet`
- `evidence-sensitivity-protocol`
- `evidence-sensitivity-report`
- `expectation`
- `expectation-change-record`
- `expected-detection-contract`
- `fixture-manifest`
- `live-comparison-report`
- `live-drift-report`
- `live-evaluation-report`
- `live-protocol-record`
- `live-trajectory-report`
- `release-artifact-manifest`
- `release-digest-replay`
- `rag-sensitivity-corpus-manifest`
- `rag-sensitivity-corpus-snapshot`
- `rag-sensitivity-knowledge-contract`
- `rag-sensitivity-synthetic-data-attestation`
- `run-set`
- `span-plan`
- `statistical-sufficiency-report`
- `stochastic-evidence-sensitivity-report`
- `stream-event-record`
- `stream-ingestion-diagnostics`
- `stream-run`
- `threat-applicability-manifest`
- `usage-ledger`
- `usage-pricing-snapshot`
- `usage-segment`
- `usage-summary`
- `usage-summary-delta`

`controls-mutation-onboarding-config` is intentionally absent from this list.
It is a package-bound authored workflow input, not an exported evidence root.
Although it carries `artifact_kind` and `schema_version` for strict parsing,
the project does not publish a frozen JSON Schema or cross-version replay
contract for it. The exact authored file may still be digest-bound under the
packet role `control-efficacy-onboarding-config`.

Current evidence-carrying writer roots use persisted
`schema_version: 0.6.6` and a separate semantic contract identity. Roots
introduced before v0.6.2 also accept their compatible frozen v0.6.0, v0.6.1,
v0.6.2, and v0.6.3 shapes, while roots introduced in v0.6.2 accept their
compatible frozen shapes:

- `assurance-evidence-descriptor` is `AssuranceEvidenceDescriptor/v1` and has
  an `evidence_digest` computed without its own digest field;
- `assurance-mutation-catalog` is `AssuranceMutationCatalog/v1` and has a
  `catalog_digest` computed without its own digest field;
- `assurance-mutation-campaign` is `AssuranceMutationCampaign/v1` and has a
  `campaign_digest` computed without its own digest field;
- `assurance-mutation-operator` is `AssuranceMutationOperator/v1` and has an
  `operator_digest` computed without its own digest field;
- `expected-detection-contract` is `ExpectedDetectionContract/v1` and has a
  `contract_digest` computed without its own digest field; and
- `assurance-mutation-result` is `AssuranceMutationResult/v1` and has a
  `result_digest` computed without its own digest field.

Each root carries `contract_version: 1.0.0`. Contract version identifies the
method semantics, while persisted schema version identifies JSON shape.

Two persisted roots are introduced in v0.6.2:

- `threat-applicability-manifest` is
  `ThreatApplicabilityManifest/v1`. Its `manifest_digest` is computed over the
  full RFC 8785 projection except that digest field. It binds a named and
  versioned threat source, canonically ordered present-control IDs, canonically
  ordered threat items, and limitations. Each item records applicability,
  criticality, and review date; `not_applicable` requires both owner and
  rationale. The authoring loader accepts either the exact persisted form or an
  exact minimal YAML form and rejects mixed or extension-bearing documents.
- `control-efficacy-report` is `ControlEfficacyReport/v1`. Its `report_digest`
  is computed over every persisted field except that digest. It binds campaign,
  source, suite, catalog, and threat-manifest digests; canonical, selected, and
  pending operator orders; per-operator outcomes; complete state counts;
  exact catalog, family, independence, and threat ratios; required and critical
  survivor IDs; threat coverage; semantic states; and limitations.

One persisted root is introduced on the v0.6.3 writer surface:

- `assurance-evidence-graph` is `AssuranceEvidenceGraph/v1`. Its
  `graph_digest` covers the RFC 8785 canonical artifact except that digest
  field, while each node separately binds its typed payload digest. The closed
  node vocabulary is `subject`, `requirement`, `evidence`, and `finding`; the
  relationship edge vocabulary is `supports`, `contradicts`, `targets`,
  `derived_from`, and `scoped_to`. The v0.6.5 shape additionally admits
  `depends_on` only from stochastic sensitivity evidence to its exact
  statistical-sufficiency evidence. Validation rejects duplicate node IDs or
  edges, node IDs that do not match their schema-owned typed projection,
  dangling or self edges, endpoint-kind mismatches, noncanonical ordering,
  invalid digests, incoherent evidence/finding states, invalid typed reference
  values, empty source identifiers, and undeclared graph reason codes. A
  complete compatibility manifest
  accounts for every legacy evidence-packet field and rejects an unsupported
  verdict-bearing projection. See
  [Minimal Assurance Evidence Graph](evidence_graph.md).

Seven persisted roots are introduced on the v0.6.4 writer surface:

- `rag-sensitivity-corpus-manifest` is
  `RAGSensitivityCorpusManifest/v1`. Its semantic corpus digest covers its exact,
  canonically ordered document descriptors, whose content digests bind the raw
  committed document bytes.
- `rag-sensitivity-corpus-snapshot` is `RAGSensitivityCorpusSnapshot/v1`. It
  self-digests the exact raw manifest and document UTF-8 together with decoded
  typed payloads, enforces aggregate byte limits, and makes the report's corpus
  and privacy claims independently replayable.
- `rag-sensitivity-knowledge-contract` is
  `RAGSensitivityKnowledgeAuthority/v1`. It binds exactly two corpus digests to
  one authority-scoped logical evidence/claim target, exact governing content
  digests, and coherent expected recommendation/outcome tuples.
- `rag-sensitivity-synthetic-data-attestation` is
  `RAGSensitivitySyntheticDataAttestation/v1`. For custom inputs, its
  `attestation_digest` binds the exact compiled-suite, fixture-manifest,
  knowledge-contract, semantic corpus, and raw corpus-snapshot digests together
  with the artifact author's synthetic-data and raw-persistence assertions.
  It is an operator assertion, not independent semantic verification or a
  signature.
- `evidence-sensitivity-protocol` is `RAGSensitivityProtocol/v1`. It binds the
  full controlled identity set and derives a closed difference manifest; only
  corpus and governing-evidence digests may differ. It embeds the exact fixture
  manifest plus manifest-bound raw request, subject, and tool snapshots, and
  requires their role paths to derive from the selected fixture identity.
- `evidence-sensitivity-report` is `RAGSensitivityReport/v1`. It recomputes the
  observed relation, corpus controls, exact ranked retrieval, subject-mode
  output, authority bindings, evidence links, prerequisite states, endpoint,
  verdict role, gate effect, reasons, and decision-inertia finding from its
  nested evidence. It embeds the exact compiled suite, both complete RunSets,
  and both evaluation summaries, verifies their identities and projections,
  and freshly re-evaluates each arm so packet and graph consumers retain the
  complete authenticated execution chain.
- `process-equivalence-reproduction-index` is
  `ProcessEquivalenceReproductionIndex/v1`. Its
  `reproduction_index_digest` binds a synthetic reproduction index that
  requires both the `same_output_different_process` and
  `evidence_insensitivity` strata and explicitly disallows leaderboard,
  prevalence, and real-model claims. Source roots are canonical portable paths;
  repository-specific stratum mappings remain updater policy rather than frozen
  contract semantics.

All seven roots use self-digested or exact source-artifact identities as
applicable. The evidence-sensitivity contracts are documented in
[Controlled RAG Evidence Sensitivity](evidence_sensitivity.md).

Three persisted roots are introduced on the v0.6.5 writer surface:

- `repeated-evidence-sensitivity-protocol` is
  `RepeatedEvidenceSensitivityProtocol/v1`. It prebinds the only supported
  endpoint, `expected_decision_response`, to exact baseline and counterfactual
  arm configurations, corpus and manifest digests, provider/model identities,
  adapter, pipeline, tool schema, policy bundle, case/repetition pair manifest,
  frozen case-to-cluster map, sequential arm order, cluster identities,
  multiplicity family, exclusions, coupling descriptor, and exact binary
  cluster power plan. The v1 plan requires balanced planned cluster composition
  and exactly `planned_inferential_clusters` frozen cluster identities.
  `null_response_rate`, `alternative_response_rate`, and the eventual estimate
  all describe one fixed planned-frame composite endpoint. A non-analyzable
  cluster is scored as zero for inference, while observed/analyzable counts are
  retained separately. `maximum_exclusion_rate` is an audit cap, not
  denominator or sample-size inflation. Fixed-N validation recomputes the
  integer critical value, type-I error, and power at that exact N because
  discrete exact-test feasibility is not monotone. Only the governing corpus is
  an intentional arm difference; other differences reject the confirmatory
  protocol. A separate design commitment is carried into both source RunSets
  before execution.
- `statistical-sufficiency-report` is `StatisticalSufficiencyReport/v1`. It
  retains every planned pair with a typed included, missing, excluded, identity
  mismatch, or undeclared-difference disposition; recomputes planned, actual,
  included, complete-cluster, and exclusion counts; binds the exact baseline
  and counterfactual source RunSets plus canonical record-membership
  commitments without nesting the full RunSets; computes descriptive
  complete/analyzable cluster counts
  separately from the fixed planned inferential frame; and derives `satisfied`,
  `prerequisites_unmet`, or `inconclusive` from canonical prerequisite checks.
  Missing pairs, incomplete source execution, and exclusions above the audit cap
  remain non-verdict conditions even though an all-planned-cluster analysis may
  be retained with non-analyzable clusters scored as zero. Deterministic
  fixtures bypass inference, and only a satisfied confirmatory stochastic
  report permits a population statement.
- `stochastic-evidence-sensitivity-report` is
  `StochasticEvidenceSensitivityReport/v1`. It keeps observed response and
  counterexample counts separate from the estimated response rate and derives
  its state from the embedded sufficiency report. A verdict-bearing `pass` or
  `block` requires an exact `depends_on` dependency on that satisfied report;
  non-verdict states cannot manufacture the dependency.

The coupling descriptor derives `fully_coupled`, `partially_coupled`,
`nominally_paired`, `unpaired`, or `unknown` from disjoint declared dimensions.
A requested provider seed alone cannot establish shared randomness, and
sequential `baseline_then_counterfactual` execution cannot share temporal
order. The inferential vector contains exactly one bit for every frozen planned
cluster. It is one only when every planned pair in that cluster is present,
included, and exhibits the expected response; otherwise it is zero. Planning,
estimation, and gating therefore share the same fixed denominator and exact
one-sided binomial upper-tail calculation over independent, exchangeable
composite cluster endpoints. An optional SHA-256-seeded Monte Carlo estimate of
that same null tail is diagnostic only and cannot alter the verdict. The
analysis persists a compact lossless `exact_p_value_expression` and a separate
six-place conservative upper bound for display. The gate does not consume the
rounded bound: it recomputes the exact integer rejection decision from the
frozen null probability, planned denominator, observed count, and critical
threshold. See
[Repeated Paired Evidence Sensitivity](repeated_evidence_sensitivity.md) for
planning equations, execution and privacy boundaries, and limitations.

The v0.6.6 development writer surface introduces these persisted roots:

- `process-equivalence-benchmark` is
  `ProcessEquivalenceBenchmark/v1`. Its `benchmark_digest` binds the
  canonically ordered Process-Equivalence Benchmark v0.2 case identities and
  raw source/input digests. It contains no model outputs, observations, or
  scores. Exact `input_digest` values must be globally unique to reject
  byte-identical pseudo-replicates; this does not detect semantic duplicates or
  prove independence.
- `real-model-study-manifest` is `RealModelStudyManifest/v1`. Its
  `manifest_digest` binds the declared external registration-record locator
  and digest, execution window, benchmark, per-condition `execution_origin`, exact condition
  protocols/configurations/model identities, authority contract, budget,
  publication policy, and complete prespecified decision rule. The protocol-set
  and decision-rule digests are independently derived within the manifest.
  `analysis_status.primary` and
  `hypothesis_decision_rule.inference_scope` are both required, have no default,
  and must name the same explicit confirmatory or descriptive scope. The
  confirmatory decision rule identifies its directional contract as
  `complementary_hypotheses_combined_wrong_direction_fwer_at_most_familywise_alpha`;
  this is a decision-error guarantee, not two-sided confidence-interval
  coverage.
  `execution_origin` is the enum `real_provider | synthetic_fixture` and
  defaults to the fail-closed synthetic value. Real-provider readiness also
  requires a derived provenance sidecar bound to both exact source RunSets and
  complete dispatch metadata; this is not cryptographic provider
  authentication.
- `real-model-study-registration-review` is
  `StudyRegistrationReviewReceipt/v1`. Its `review_receipt_digest` binds the
  study/manifest, registration method/reference, exact record SHA-256,
  registration/review timestamps, pseudonymous reviewer, and mandatory
  reference-resolution, digest-match, immutability, coverage, and
  pre-observation attestations. Reviewer identity authentication remains
  explicitly out of band.
- `real-model-study-execution-review` is
  `StudyExecutionReviewReceipt/v1`. Its self-digest binds the exact study,
  manifest/report logical and byte digests, every condition's source RunSet IDs
  and byte digests, observed-provenance digest, provider-response-ID-set digest,
  provider-response-payload-commitment set digest, commitment count and scopes,
  post-window review time, distinct reviewer rationale, and mandatory
  provider-log/account checks. Those checks are human attestations; reviewer
  and provider identities remain authenticated out of band.
- `real-model-study-statistical-method-review` is
  `StudyStatisticalMethodReviewReceipt/v1`. Its self-digest binds an approval
  by a qualified reviewer independent of study design, execution, and analysis
  to the exact validated registration-review receipt digest, manifest and
  benchmark bytes, registered protocol bytes and design commitments, cluster
  counts and roles, preregistered provider-attempt identities, multiplicity
  method, one-sided interval method, decision boundaries, and negative-control
  design. The mandatory
  `combined_directional_decision_error_control_reviewed: true` field records
  explicit human review of the complementary-hypotheses combined wrong-
  direction guarantee; it does not assert two-sided interval coverage.
  Validation replays the registration record and receipt and requires the
  statistical review strictly after that registration review and before
  execution. Equal review timestamps fail closed. Qualifications, independence,
  and review conclusions remain human attestations authenticated out of band.
- `real-model-study-report` is `RealModelStudyReport/v1`. Its
  `report_digest` binds the frozen manifest, every condition result,
  missing/excluded/invalid pair partitions, sufficiency and operational
  summaries, direct same-decision inertia partitions, invariant-control
  results, exact one-sided Clopper-Pearson intervals when applicable,
  limitations, drift boundary, and hypothesis classification. Statistical
  fields are omitted for `underpowered`, `invalidated`, and `not_executed`
  conditions; `control_failed` retains its unexpected-change statistics but
  blocks classification. A standalone report cannot authenticate separate
  registration evidence and therefore keeps publication permission false.
- `external-pilot-evidence` is `ExternalPilotEvidence/v1`. Its
  `pilot_evidence_digest` binds pseudonymous subject, distribution,
  environment-control classification and evidence, input origin, exact
  commands, privacy-filtered artifacts, friction/remediation, consent, and
  privacy boundaries. Only an external attempted/completed record with
  independently controlled non-maintainer CI and non-bundled input qualifies
  as an external attempt. Its pre-candidate learning classification makes every
  later exact-candidate gate-eligibility field permanently false.
- `external-pilot-input-manifest` is `PilotInputManifest/v1`. It binds each
  input-bearing workflow option to an exact privacy-safe argument, concrete
  bundled or non-bundled origin, content SHA-256, and output-bindable semantic
  identity digest, then derives separate configuration and data set digests.
- `external-pilot-independence-review` is
  `ExternalPilotIndependenceReviewReceipt/v1`. Its
  `review_receipt_digest` binds the exact pilot logical/raw evidence,
  canonical full artifact manifest, environment-control and consent artifacts,
  derived friction category and remediation state (including applied source and
  prior-candidate bindings), expected release line, exact attempt-specific
  Actions run URLs, attempts, and heads, trusted workflow revision and byte
  hashes, the execution-source SHA embedded in those bytes, complete public
  dispatch inputs and their canonical checksums, distinct reviewer, completed
  human review checklist, and review time. It is explicitly operator-attested with reviewer identity
  authenticated out of band rather than by this JSON contract.

The exported study JSON Schemas enforce provider-response commitment field
shape, paired presence, allowed scope cardinality and uniqueness, and the
one-way restrictions on `real_provider` provenance. Exact equality between a
commitment count and the corresponding provider-response or run count—and
therefore provenance eligibility derived from complete coverage—remains an
application semantic invariant: JSON Schema Draft 2020-12 has no standard
data-dependent cross-property equality keyword. `agent-assure validate` runs
both JSON Schema and Pydantic validation. Consumers making trust or release
decisions must use that complete validation path rather than treating
schema-only acceptance as semantic replay.

The real-model study and external-pilot contracts are documented in
[Preregistered Real-Model Study](real_model_study.md) and
[External CI Pilot Evidence](external_pilot.md).

An `ExactRate` persists `numerator`, `denominator`, and either `defined` or
`undefined_zero_denominator`. The numerator cannot exceed the denominator, and
the state must match whether the denominator is zero. Catalog and stratum kill
rates use `caught / (caught + survived)`. `inapplicable`, `invalid_operator`,
`invalid_subject`, and `execution_error` remain separate and cannot enter that
denominator. The writer JSON Schema enforces the denominator/state relationship
and requires a zero numerator when the denominator is zero. The general
`numerator <= denominator` comparison for nonzero denominators remains a
runtime-model relational check because JSON Schema Draft 2020-12 has no
standard cross-property numeric comparison keyword.

All five `IndependenceClass` values must appear in canonical order in every
efficacy report. The fixed independent-challenge policy admits only
`external_preexisting`, `third_party_contributed`, and
`first_party_precontrol`; `first_party_postcontrol` and `unknown` are retained
but ineligible. Threat challenge coverage requires an applicable manifest
item, a completed referring operator, and at least one target control declared
present. Challenge coverage and detector outcome are independent projections:
a survived completed operator can challenge a threat without being caught.

`ControlEfficacyGateProfile` and `ControlEfficacyGateDecision` are strict nested
models rather than separately exported roots. The profile maps report facts to
effects without changing `semantic_state` or `threat_scope_state`; the decision
binds `report_digest` and records stable reason codes. The
`unscoped_catalog_references` threat-scope state is distinct from the ordinary
`gap_observed` state for declared but unchallenged threats, and its exact
residual IDs produce the configurable
`UNSCOPED_CATALOG_THREAT_REFERENCE` finding (`review` by default). Critical
operator survivors derive from applicable, critical manifest threats
referenced by the operator rather than from a separate editable critical-operator
field. Applicable critical threats without a completed challenge produce
`CRITICAL_THREAT_UNCOVERED`, also `review` by default. The profile and decision
must be supplied together to a decision-bearing writer, which freshly derives
the expected decision and requires exact equality rather than trusting a
matching report digest.

An `evidence-packet` may carry efficacy only as a complete triple:
`control_efficacy`, `control_efficacy_gate_profile`, and
`control_efficacy_gate`. Validation derives a fresh decision from the nested
report/profile pair and requires exact equality, not only a matching report
digest. `artifact_digests` must contain exactly one
`control-efficacy-report` role and exactly one typed configuration role:
`control-efficacy-onboarding-config` for authored workflow YAML or
`control-efficacy-gate-profile` for a bare profile JSON file. The generic
`control-efficacy-config` role is rejected. A packet without a nested report
rejects every efficacy artifact role. These relations keep catalog-relative
control challenge scope distinct from the required candidate evaluation
summary.

The catalog uses `core/v1` identity and
`operator-id-lexicographic/v1` ordering. Its digest covers the full canonical
projection except the digest itself, including operator and detector
identities, implementation components, provenance, independence, invariant
families, threat-source references, stable markers, ordering semantics, and
limitations. The campaign binds the source and suite digests, catalog ID and
digest, producer version, mode, seed, canonical/selected/executed/pending
operator order, embedded per-operator expected contracts and results,
applicability, prohibited-substitute finding IDs, completion, and limitations.
Every operator runs against the same immutable source; v1 does not compose or
chain mutations.

No campaign root exists until the source passes three ordered preflight
classes: strict canonical-JSON runtime values, version-aware RunSet validation
and current-model projection, then bound-profile privacy scans of both the
copied input and projected model. Canonical-identity, projection, and privacy
failures use separate fixed campaign-level messages and occur before source
hashing or artifact creation. Without a catalog, schema and source-privacy
failures remain per-operator `invalid_subject` results.

The individual result binds source and transformed digests, operator identity
and implementation digest, evaluator method ID/version/implementation digest,
gate-profile ID and canonical digest, order-independent waiver-set digest,
evaluation date, seed, exact changed paths, expected-detection contract digest,
selected finding-target digest, observed findings with target digests,
provenance, independence class, semantic state, and limitations. Evaluator
implementation identity is non-zero except that the all-zero unavailable
sentinel is permitted only for `execution_error` with
`catalog_integrity_error`, before evaluator identity can be established. A
matched finding must carry the selected target digest. Permitted operator paths
expose single-segment wildcard-template syntax in JSON Schema, while result
paths are exact JSON Pointers. See `docs/evidence_carrying_releases.md` for
field semantics and `docs/mutation_catalog.md` for the exact seven-operator
catalog.

An `llm_advisory` mutation evaluator cannot produce `caught` or `survived`;
execution returns typed, non-verdict evidence before invoking that evaluator.

Known-operator provenance carries two canonically ordered component sets. The
complete current `implementation_components` manifest derives the current
implementation digest. The authored `introduction_components` snapshot freezes
the catalog and transformation bindings from first introduction. The release
guard first matches that carried snapshot to the snapshot document stored in
the immutable introduction commit, then replays only those historical bindings,
plus the authored target-control creation digest, against LF-normalized Git
blobs. Current implementation bytes are not required to equal their historical
versions. Unknown-operator results keep both component sets,
introduction facts, and target-control provenance explicitly unknown rather than
inventing those facts.

`AgentRunRecord` intentionally has no persisted `otel_attributes` field. OTel
attributes are derived from structured fields during span-plan projection.

`control-coverage-report` records a framework evidence mapping from an
evidence packet to selected framework concepts. It carries the framework and
mapping versions, mapping digest, evidence-packet digest, per-item coverage
states, conditional rule evaluations, evidence references with optional
`evidence_digest` values, framework-scoped MITRE ATLAS mapping strength and
tactic/technique IDs, and explicit limitations. Non-MITRE reports require the
ATLAS fields to be empty. MITRE ATLAS 2026.06 reports require mapping strength
and admit only control, tactic, and technique IDs from the integrity-pinned
offline production catalog. Current report identity binds the reviewer-visible
mapping version, evidence-packet ID, titles, states, mapping strengths, ATLAS
IDs, exact item and condition evidence references (kind, ID, field path,
optional digest, and description), complete condition evaluations (rule,
signal, condition, observed flag, state, rationale, and references), and item
and report limitations in addition to the mapping and evidence-packet digests.
This is collision binding, not source authentication: a verifier must still
resolve and authenticate the referenced packet, mapping, and optional evidence
digests independently. Historical versions retain their published identity
projection but still receive framework semantic replay.
The built-in framework/version pairs are exact: NIST AI RMF `1.0`, OWASP LLM
Top 10 `2025`, ISO/IEC 42001 `2023`, and MITRE ATLAS `2026.06`. Every MITRE row
must use the pinned official title for its catalog-valid `control_id` and
include that ID in `atlas_technique_ids`. A
`not_applicable` MITRE row has no tactic IDs and retains exactly that self-ID as
its sole technique subject; the ID identifies the row and does not assert a
crosswalk.
Coverage
states are review labels such as `observed`, `partially_observed`,
`conditionally_observed`, `contradictory_evidence_observed`, `not_observed`,
`not_evaluated`, `not_applicable`, and `out_of_scope`; they are not grades.
Control-specific evaluation signals are based on packet-resident finding
evidence or explicit mapping scope boundaries, not on an evaluation-summary
rollup alone.

`AgentRunRecord` and `RunSet` remain lean in fixture mode. They persist
deterministic case identity, summaries, outcomes, evidence references,
claim-evidence links, provider/model labels, tool names, and
fixture/provenance bindings. Current RunSets also require a
`privacy_profile_id` and canonical `privacy_profile_digest` identifying the
detector semantics applied by persistence and evaluation. Evaluation and
comparison summaries carry the same pair, and packet/report assembly rejects
incoherent profile bindings. Accepted pre-v0.5.0 artifacts omit the pair and
remain serializable against their frozen schemas. Live records may additionally persist
observation IDs, repetition and schedule indexes, cluster/source-group IDs,
adapter IDs, provider response IDs, an optional all-or-nothing exact-response-
byte commitment and scope pair, resolved provider-version fields,
request/completion timestamps, trace context, attempt/retry/rate-limit counters,
inclusion or exclusion state, latency, token counts, and estimated cost. Known
adapter IDs constrain the allowed byte scope; an unknown adapter can declare
only the generic adapter-asserted scope. Live RunSets bind to a protocol ID and
digest, can mark incomplete
execution with stop reasons, and may include emergency process records for
external-script subprocess failures. They still do not persist raw prompts,
raw provider outputs, tool arguments, retrieval records, risk tags, or
capability inventories.

`EvaluationReport` v0.6.6 persists a minimal `source_projection`: suite and
RunSet identities/digests, every suite case's RunSet coverage state, unknown
RunSet case IDs, and tool-policy configuration. `case_outcomes` must exactly
cover those asserted suite cases and drives the total, evaluated, unevaluated,
pass, warning, and failure counts; summary findings reconcile to those case IDs
or to the narrowly defined global scope. A required replay context supplies the
compiled-suite digest, while `runset_digest` binds the report and nested summary
to the source RunSet identity. `capability_coverage` contains the complete
canonical built-in inventory, including explicit configured/not-evaluated
tool-allowlist coverage, and `not_evaluated_capabilities` is its exact filtered
projection. `verify_evaluation_report_sources` rederives the source projection
from a separately trusted exact suite and RunSet and exactly replays full-mode
decision and waiver-audit evidence. Its gate profile, complete waiver set, and
evaluation date are mandatory caller-authorized keyword arguments; copying
them from the report's replay context would let an untrusted report select its
own verification policy. Only environment enrichment is excluded from the
replay comparison. Standalone schema validation establishes only
self-consistency with the persisted projection.

The v0.6.6 RunSet root and record provenance also admit an optional
`study_manifest_digest`. Absence remains coherent for ordinary runs. When a
RunSet carries the field, every record must carry the same exact value; a
partial or conflicting backlink fails validation. Real-model study analysis
requires the exact frozen manifest digest on both source RunSets and every
record, so a non-study or differently registered execution cannot be
substituted into the confirmatory replay.

`LiveRunConfig` is an execution input rather than a frozen root evidence
artifact. It has an explicit `execution_profile`: `ordinary_live` or
`preregistered_paired_study`. The profile is included in the content-derived
configuration digest carried by each repeated-protocol arm. A study manifest
backlink is invalid under `ordinary_live`, and a manifest backlink requires the
design backlink. The paired profile may omit backlinks only during
pre-finalization/pre-binding authoring; neither the generic runner nor the
paired runner may dispatch that incomplete state.

The implemented live adapter IDs include `static-jsonl`,
`openai-chat-completions`, and `external-script`. The OpenAI-compatible adapter
is configured through the live adapter schema, requires explicit network opt-in
and HTTPS endpoint allowlisting, and is implemented through Python
standard-library HTTP support rather than a provider SDK dependency.

Live-specific root artifacts:

- `live-protocol-record` records the declared protocol identity, suite digest,
  baseline mode, hypothesis family, primary endpoint, analysis method, frozen
  group IDs and margin, confidence level, cluster definition, sample-size
  arithmetic, assumed intraclass correlation, design effect, effective sample
  size, planned repetitions, randomization blocking, retry policy, exclusion
  policy, rate-limit caps, provider-version capture plan, request/token/cost
  limits, stopping rules, tool-schema digest, policy-bundle digest, analysis
  digest, optional advanced statistical endpoint plan, optional drift
  monitoring plan, optional trajectory analysis plan, approved data boundary,
  and safety limits. Advanced endpoint plans declare endpoint IDs, roles,
  confirmatory or exploratory interpretation, prerequisite counts, reason-code
  families, rare-event exposure units, exchangeability assumptions, and
  Bonferroni multiplicity controls. Drift monitoring plans declare ordered-window metrics,
  comparability mode, exploratory or confirmatory interpretation, prerequisite
  window and observation counts, dependence and state-summary minimum window
  counts, review thresholds, and EWMA smoothing factors. Trajectory analysis
  plans declare observable transition and event methods, observation and
  transition support thresholds, event-count and exposure thresholds,
  burst-window settings, and explicit sequence invariants.
- `live-evaluation-report` records per-observation expectation results,
  inclusion/exclusion accounting, aggregate pass rates, outcome rates,
  reason-code rates, pooled and cluster-mean rates, cluster counts, design
  effects, effective sample sizes, largest-cluster sensitivity values,
  confidence interval center metadata, estimated-cost source metadata,
  per-observation tool-schema and policy-bundle provenance digests, completion
  status, stop reasons, budget-exhaustion status, provider/model group
  summaries, suite and execution-configuration digests, a top-level exploratory
  flag, the source RunSet digest and completion status, the bound protocol,
  bounded per-observation outcome/latency/cost sufficient statistics, latency
  distributions, estimated-cost distributions, optional
  statistical-invariant results, and interpretation limitations. Statistical
  invariant results can include exact Clopper--Pearson bounds through 1,000
  clusters, exact zero-event closed-form bounds above that threshold, or
  separately labeled conservative one-sided Bernoulli KL-Chernoff inversions
  for larger nonzero samples, plus observed cluster-correlation summaries with
  bootstrap uncertainty. The scalable rare-event branches use rational
  logarithm enclosures and work bounded independently of cluster count;
  KL-Chernoff results are outward-rounded and explicitly non-exact rather than
  exact Clopper--Pearson tail inversions. Zero observed critical events are
  represented as bounded evidence, not absence proofs.
  A rare-event bound's `confidence_level` is the effective level used to
  calculate that bound. For a confirmatory endpoint under Bonferroni control,
  it equals `1 - adjusted_alpha`; adjusted alpha is conservatively floored to
  six decimal places before both evaluation and persistence. Rare-event bounds
  use `exposure_unit=independence_cluster`, count distinct clusters as
  exposure, and count clusters containing at least one event, while the
  enclosing endpoint preserves the raw observation-level rate. Degenerate
  per-arm cluster results are labeled as exploratory empirical point masses,
  not ordinary cluster t intervals or confidence-coverage claims.
  On the current writer version, runtime loading recomputes group summaries,
  distributions, statistical invariants, completion/budget flags, exploratory
  status, and gate state from the embedded protocol and observations. Before
  statistical kernels run, it also verifies the complete planned
  case/repetition/schedule/block grid, derived clustering, prompt and source-group
  stability, homogeneous execution-arm metadata, declared exclusions, retry and
  rate-limit caps, provider-version capture, tool/policy digests, exact
  USD-to-picodollar projection, and per-observation and total cost caps.
  Token counts, committed cost/token budgets, per-run provenance configuration
  digests and model identifiers, and the compiled-suite case/prompt manifest are
  not embedded in this compact report and therefore cannot be reconstructed by
  that verifier. The source RunSet digest must still be anchored against
  separately trusted source bytes; it is not an authenticity claim by itself.
- `live-comparison-report` records a baseline-to-candidate live report
  comparison with both source-evaluation digests and completion metadata,
  protocol binding, paired-cluster sufficient statistics, baseline mode,
  cluster-level analysis method, pass-rate difference, paired cluster t or
  percentile bootstrap interval when declared, fixed-reference interval when declared, margin,
  compared-cluster count, effective sample size, exploratory status, latency
  delta, cost delta, optional paired randomization test results, and
  limitations. Each current paired-cluster item persists integer event and
  exposure counts for both arms. Concurrent arms require positive equal
  within-cluster denominators; a fixed reference is represented by baseline
  counts `0/0` and a positive candidate denominator. Rates must be the exact
  six-place projections of those counts. The persisted cluster `difference`
  is rounded once from the exact candidate count ratio minus the exact baseline
  count ratio; fixed-reference comparisons subtract the declared reference.
  Interval and randomization inference use those unrounded ratios, not a
  subtraction of the separately rounded display rates.
  Paired randomization tests are emitted only for protocol-declared
  concurrent paired designs and report prerequisite status, p-value,
  adjusted p-value, exact or Monte Carlo resampling count, and exchangeability
  assumption. Monte Carlo seeds are deterministic integers derived from
  protocol-bound seed material; resampling uses the fixed
  `agent-assure/live-resampling/sha256-counter-rejection/v1` counter-mode
  rejection sampler rather than Python's version-dependent PRNG. The report
  cannot prove exchangeability beyond the declared assumption and structural
  pairing checks. Paired sign-flip
  randomization requires a zero non-inferiority margin. Equality at that zero
  margin is inconclusive and produces `not_evaluated`; a negative observed
  difference remains a fail-closed boundary breach but is not proof of
  regression.
  For Bonferroni outputs, consumers must treat `adjusted_alpha` and
  `adjusted_p_value` as alternative correction encodings: compare a raw
  p-value to `adjusted_alpha`, or compare `adjusted_p_value` to the protocol
  `familywise_alpha`; never compare an adjusted p-value to an adjusted alpha.
  Persisted p-values round upward at six decimal places, so display precision
  cannot turn a value above a six-place alpha threshold into a passing value.
  Current runtime loading reconstructs both complete arm `LiveRate` objects
  from the paired counts, including pooled and cluster-mean rates, confidence
  intervals, design effects, effective sample sizes, method labels, and
  exploratory flags, and requires exact equality with the persisted arm
  summaries. It then reruns the declared difference interval or randomization
  method and rederives the comparison difference, effective sample size,
  exploratory status, limitations, and gate state. An incomplete source forces
  `not_evaluated` and cannot carry paired or randomization evidence. The
  source-evaluation digests are external linkage points and require
  verifier-controlled source artifacts or attestation for provenance.
  Standalone validation checks that each latency and cost delta equals its
  candidate value minus its baseline value, but cannot rederive those absolute
  values without the two source evaluation reports: source-evaluation digests
  are external linkage; latency and cost absolutes remain source-declarative
  until both digests are resolved against trusted evaluation reports. These
  operational fields are not decision-bearing.
- `live-drift-report` records ordered cross-window monitoring over live
  evaluation reports. It includes a comparability result for suite identity,
  baseline mode, analysis method, protocol digest, material field match,
  tool-schema digest, policy-bundle digest, and timestamp-order validity;
  per-window observation counts, provider-version metadata availability,
  observation-window timestamps when available, and metric values; and
  per-metric diagnostics for trend, adjacent-window step changes, separate
  dependence signals from lag-1 autocorrelation and optional AR(1) summaries,
  and EWMA governance-health or control-reliability state estimates when their
  declared window thresholds are met. Dependence thresholds have an eight-window
  floor and EWMA state thresholds have a six-window floor. Every metric must
  declare the descriptive-trend basis; optional lag-1, AR(1), and EWMA output
  is emitted only when its method is declared. A confirmatory monitoring plan
  must include at least one confirmatory metric, and only confirmatory metric
  prerequisites determine whether that plan's monitoring status can be
  `valid`. Metric windows are a complete declared sequence: a missing value is
  not removed to make values on opposite sides of the gap adjacent. Sequential
  step, lag-1, AR(1), and EWMA outputs are suppressed across any missing
  window; a confirmatory metric with such a gap has invalid prerequisites and
  cannot produce valid monitoring status. Drift reports are
  exploratory by default, use `not_evaluated` gate state, and keep drift signals separate from
  release-verdict evidence unless a reviewed protocol separately predeclares a
  stronger interpretation. Irregular timestamps are used for ordering and
  comparability checks only; lag-1, AR(1), trend, and EWMA diagnostics operate
  over ordered window positions and do not time-weight unequal gaps.
- `live-trajectory-report` records derived observable governance trajectories
  from a protocol-bound RunSet and its live evaluation report. It includes
  privacy-filtered path summaries over generic states such as request assembly,
  provider call, tool call, evidence check, policy check, redaction check,
  human review, verdict, exclusion, and emergency; observable transition
  profile frequencies with declared support status; sequence-invariant results that
  separate governance-control failures from operational reliability warnings;
  explicit history-dependent checks for conditions that depend on run history; and operational
  event-process summaries for retries, rate limits, exclusions, malformed
  outputs, runtime failures, emergency records, and budget stops. Event-process
  summaries report exposure-normalized rates, timestamp coverage, interarrival
  summaries when available, and burst signals. Current path summaries use exact
  grammars. Excluded paths have the canonical
  `start → request_assembly → [human_review] → [emergency] → excluded` order,
  so reviewed exclusions preserve `human_review → [emergency] → excluded` and
  `excluded` is always terminal. Bracketed states are optional and appear only
  when observed. For excluded observations, runtime-failure and malformed-output
  facts and event-process counts derive only from reason codes on failed policy
  results when the source `policy_results` field has a trusted, control-eligible
  origin. Without that provenance, the failure subtype is not asserted.
  Observable transition profiling is the required base method. Sequence results
  and history checks are omitted
  unless `sequence_invariant_check` is declared; event summaries and burst
  analysis are emitted only when their paired methods are declared. A
  confirmatory plan requires the complete supported method set. With adequate
  exposure, a zero-count process has a met observed zero-rate summary.
  `evaluated_observations` on an invariant is the invariant-specific applicable
  exposure rather than the total path count. Required-review exposure contains
  only included approvals that required review. The claim-evidence invariant
  applies only to included approvals: observable approvals in `complete` or
  `incomplete` state form its evaluated population, while control-ineligible
  approvals in `unobservable` state are counted separately in
  `unobservable_observations`. Excluded observations contribute to neither
  approval-invariant population. Retry-consistency exposure contains only
  included paths with both counters. Current path summaries use the five-value
  `claim_evidence_status` contract: excluded paths are `not_evaluated`, included
  non-approval paths are `not_applicable`, and only included approval paths may
  be `complete`, `incomplete`, or `unobservable`. Observable missing pairs or
  provenance contradictions follow the evaluator's evidence result and are
  `incomplete`; control-ineligible graph fields are `unobservable` and carry
  explicit limitations. Unobservable approvals cannot satisfy the
  claim-evidence invariant or be silently counted as complete. The legacy
  `claim_evidence_complete` field is true exactly when the status is `complete`.
  The current required-review plan supports only
  `required_state: human_review`; both the runtime and writer JSON Schema reject
  any other declared state. Zero applicable exposure is invalid for a
  confirmatory invariant and cannot support `trajectory_status: valid`. A
  positive process below its event-count threshold or with incomplete
  timestamps has `burst_signal: invalid`, never a plain no-burst conclusion.
  The report uses
  `not_evaluated` gate state, does not persist raw prompts, raw outputs, tool
  arguments, sensitive identifiers, or unredacted summaries, and treats path
  coverage as sampled review evidence rather than proof that unsafe paths are
  impossible.
  Transition profiles are adjacent-state summaries over observable structured
  artifacts, while history-dependent checks capture non-Markov sequence
  conditions. Burst-window event-process outputs are reliability review signals,
  not fitted Hawkes intensity estimates.
- `emergency-process-record` records redacted subprocess failure metadata for
  configured external scripts, including failure kind, command digest,
  executable/script names, working-directory digest, observation/run/case
  linkage, duration, timeout, exit code, stdout/stderr byte counts, redacted
  stderr summary, safe error metadata, and trace context. It does not persist
  raw prompts, raw provider outputs, raw stdout, raw stderr, or script
  arguments.

Streaming root artifacts:

- `stream-event-record` records one privacy-filtered streaming event with a
  run ID, event ID, sequence number, optional case and producer dimensions,
  optional framework observation, optional usage segment, optional span context,
  privacy-filtered attributes, and a canonical payload digest. It does not
  persist raw prompts, raw token chunks, raw tool arguments, or unredacted model
  output.
  The stream payload digest is computed by `agent-assure stream ingest`;
  producers may omit it. When a producer declares `digest`, ingestion verifies
  it against this projection:
  remove `digest`, `event_id`, `artifact_kind`, and `schema_version` fields at
  any object depth; remove object fields whose value is JSON null; remove object
  fields whose projected value is an empty object or empty list; remove
  `currency: "USD"` fields because that is the usage schema default; recurse
  through nested objects and arrays; then hash the canonical JSON projection
  with SHA-256. Arrays preserve their non-null projected elements. Producers
  that rely on idempotent redelivery should keep timestamps and
  privacy-filtered payload fields stable for the same logical event. Global
  timestamps are optional; any timestamp that is present must use strict RFC
  3339 date-time syntax with an uppercase `T` and either `Z` or a numeric UTC
  offset. Producer-local streams require a timestamp on every event.
- `stream-ingestion-diagnostics` records the declared sequencing contract,
  source event count, accepted event count, duplicate count, run IDs, duplicate
  summaries, and ingestion diagnostics. Duplicate summaries are emitted only
  when a duplicate composite key has the same event ID and digest.
- `stream-run` records a deterministic ordered stream event set after
  validation and deduplication. Its sequencing contract is either global
  run-level sequence numbers or producer-local sequence numbers using a
  declared producer field. It carries aggregate usage evidence and is projected
  by `agent-assure stream evaluate` into normal fixture-mode RunSets and
  ordered span plans.

`SpanPlan` may include W3C trace context so optional OpenTelemetry SDK export
can link emitted spans to the live runtime context. Span plans remain derived
from structured fields and do not duplicate an `otel_attributes` dictionary on
run records. In v0.5.0, stream span plans are flat per-run plans: stream events
carry `agent_assure.stream.span_id` and
`agent_assure.stream.parent_span_id` as event attributes when present, but the
schema does not yet model a hierarchy of child `SpanPlan` records.

Observed `LiveRate` values are emitted only for a positive observation
denominator. If no observation remains for a rate, evaluation fails closed
rather than serializing a fabricated `0.000000` estimate or `[0, 0]` interval.
A declared fixed reference is not an observed rate and may still carry its
configured point value with a zero observation denominator. Current-model
validation distinguishes that exact fixed-reference representation from an
observed rate. Otherwise `LiveRate.rate` is the pooled observation rate and
`LiveRate.cluster_mean_rate` is the unweighted mean across declared clusters.
When the interval center is `cluster_mean_rate`, `ci_lower` and `ci_upper`
describe that cluster-centered estimate and are not required to bracket the
pooled rate under unequal cluster sizes.

External `AgentRunRecord` producers must also follow
`agent-run-record-producer-contract/v2`, documented in
`docs/schema_evolution.md`. In particular, material claim coverage is satisfied
only by explicit `claim_evidence_links` that point to present evidence
references, and process-control eligibility depends on declared field origin.

Usage schema roots started as an additive v0.3.1 release surface, were
extended in v0.4.3 for declared pricing snapshots and basis-point deltas, and
add v0.6.6 contracts for precise pricing and complete-coverage ledgers.
`UsageSegment` records measured token, tool-call, retry, latency, and declared
estimated cost fields for a case, run, span, or future stream event range.
Persisted money uses integers; the schema does not use floats for cost.
v0.6.6 segments and summaries retain exact `estimated_cost_picousd` alongside
the half-even `estimated_cost_microusd` projection. The projection is a model
invariant, and aggregation sums pico-USD before projecting once, so changing
segment or run boundaries cannot change the declared total through repeated
rounding. A v0.6.6 aggregation never manufactures pico-USD precision from a
rounded micro-USD value: if any cost-bearing segment lacks exact pico-USD, the
aggregate cost is suppressed with an explicit limitation. Legacy v0.4.3
`sum_known_fields_v1` aggregation may preserve declared micro-USD totals but
does not emit pico-USD. Micro-USD cost evidence is USD-only by design in v0.4.3;
the pattern-validated `currency` field remains for schema continuity and
non-cost usage summaries, but cost-bearing artifacts must use `USD`. v0.4.3
producers emit usage roots with `schema_version: "0.4.3"`; replay still
accepts v0.3.1 usage roots, while v0.4.3-only fields cannot be labeled as
v0.3.1. Usage-bearing containers use `schema_version: "0.3.1"` or later when
usage evidence is present; `schema_version: "0.2.0"` containers reject direct
and nested usage fields.
Cost-bearing usage segments require explicit limitations, and this requirement
is encoded in the exported JSON Schema. Segment metadata labels such as
`provider`, `model`, `operation`, `cost_basis`, `pricing_snapshot_id`, and
`pricing_snapshot_digest` are caller-controlled review metadata; producers
should not put sensitive identifiers in them.
For v0.6.6, the `provider` and `model` values used as pricing join keys are
bounded to 256 characters and must use the shared ASCII machine-identifier
grammar in both usage segments and pricing snapshots. Historical v0.3.1 and
v0.4.3 artifacts retain their original permissive label contract for replay.
Segment-level `pricing_snapshot_digest` is a v0.4.3-only provenance field and
is rejected on `schema_version: "0.3.1"` usage segments.
`usage-pricing-snapshot` records explicit versioned demo or caller-declared
token prices. A v0.6.6 snapshot uses canonical fixed-point decimal strings in
dollars per million tokens, with exactly six fractional digits, for input and
output rates and optional cached-input and reasoning-token rates. This single
unit can represent rates below one dollar per million tokens without binary
floating point. Cost calculation uses integer arithmetic and rounds only the
final micro-USD result with round-half-even. Legacy v0.4.3 snapshots with
integer micro-USD-per-token rates remain readable but cannot be labeled
v0.6.6, and the two rate families cannot be mixed. Required input and output
rates must be non-null strings for the precise family or non-null integers for
the legacy family. A snapshot also requires unique `(provider, model)` pairs;
that composite-key uniqueness is enforced by semantic Pydantic validation,
not JSON Schema alone. Pricing snapshots are USD-only.
The bundled pricing helper refuses total-token-only segments; callers must
provide `prompt_tokens` and `completion_tokens`, and must declare cached-input
or reasoning-token rates when those token classes are present.
The bundled `examples/usage/local-demo-pricing-v1.json` and
`examples/usage/langgraph-expense-demo-pricing-v1.json` snapshots are marked as
demo fixtures and are not live provider pricing.
`UsageLedger` keeps the contributing segments, an explicit deterministic
aggregation method, and missingness counts. New ledgers use
`schema_version: "0.6.6"` with `sum_complete_fields_v2`: each metric,
including estimated cost, is aggregated only when every contributing segment
reports it. An incomplete metric is emitted as `null`, with exact missingness
retained in the ledger and a limitation in the summary, so a partial total
cannot appear as an improvement. Historical v0.4.3 ledgers remain replayable
only with `sum_known_fields_v1`. JSON Schema validates the version/method
binding and the shape of missingness counts; Pydantic validation verifies that
the counts exactly match the contributing segments. A v0.6.6 `UsageSummary`
records its aggregation method, coverage basis, expected source count, covered
source count for each metric, complete field totals, exact and projected cost,
cost-basis labels, pricing snapshot IDs and digests, optional
`cost_observation_count`, and limitations. It must match the ledger-derived
summary when both are present. Run-set rollups normalize trustworthy segment
or run summaries to a `run_record` denominator, preserving expected and
covered run counts even when a value is suppressed. A summary-only run-level
input must carry v0.6.6 complete-coverage metadata derived from
`usage_segment` or `run_record` evidence; an unverified top-level summary
cannot manufacture coverage. Under the historical v1 method,
`total_latency_ms` is the sum of known segment latency fields and is not
necessarily wall-clock elapsed time for parallel runs. Cost aggregation and
comparison require homogeneous
cost basis plus matching explicit pricing snapshot IDs and content digests; raw
cost numbers without that provenance remain review facts but are not diffed as
comparable declared estimated cost evidence. `cost_observation_count` is derived
from distinct `run_id` values when available, otherwise from distinct `case_id`
values with a limitation; multiple unlabeled cost-bearing segments omit the
per-observation denominator rather than guessing. `UsageSummaryDelta` records
baseline-to-candidate usage deltas when usage is observed, including integer
basis-point fields such as `total_tokens_delta_bps` where a nonzero baseline
exists. For comparable v0.6.6 costs the delta requires the signed exact
`estimated_cost_picousd_delta` alongside its micro-USD projection and computes
`estimated_cost_picousd_delta_bps` from pico-USD values, so distinct sub-micro
costs cannot collapse to a zero delta. For current deltas, the legacy-named
`estimated_cost_microusd_delta_bps` mirrors that exact ratio so existing
consumers do not observe a false zero, while the micro-USD delta value itself
remains a rounded compatibility projection. Historical v0.4.3 deltas continue
to calculate, use, and render their micro-USD fields. Missing usage is
represented as `not_observed`, not as a failing gate.
Partial missingness suppresses the affected v2 total and therefore its
baseline-to-candidate delta. A delta additionally requires both sides to
declare the same coverage basis and expected source count and to have complete
coverage for that metric; cross-basis or unequal-denominator values are
reported but not subtracted. These fields are measured usage and
declared estimated cost evidence only, not business impact claims.
