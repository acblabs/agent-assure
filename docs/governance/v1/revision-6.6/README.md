# Verifying a development integration

The [development integration decision](../../../adr/0026-v1-development-integration-and-writer-acceptance.md) defines the operations covered by the verifier. [Eligibility](eligibility.json) identifies the work packages and inputs available to the controller. The initial [owner state](owner-state.json) is proposed and selects no batches.

## Record a batch

The owner can adopt a measured policy and, in the same or a later authenticated decision, select the exact operations in a batch. A hosted merge can record the decision when repository rules enforce the owner's approval of the resulting bytes. The controller checks the current authenticated owner state and revocation status. Isolated work can start as soon as this check verifies its grant and baseline. The hosted workflow rehearses evidence collection during ordinary rollout. Verify its handoff when an integration first relies on that evidence.

Place the reviewed dependencies and verifier on the protected branch before selecting the batch. Its base commit must be an ancestor of both the protected head and the tested candidate. Use the full Git commit and tree identities. For a push, the subject is the pushed commit. For a PR, the subject is the merge commit actually tested by CI. A changed merge result needs a run on its new subject.

**Before the first owner grant.** Keep the owner's merge and administration credentials in a human-controlled session. Engineers and agents can prepare changes locally with read-only repository access. On GitHub, use an active repository ruleset for `main` that requires a pull request and blocks force pushes and deletion. Verify the effective rules, their bypass actors, and the ordinary agent session's access. A one-maintainer repository can require a PR with zero extra approving reviewers. Once deployed, select the `engineering checks` aggregate from its observed GitHub Actions source as the required PR check. Leave the post-CI `Engineering evidence / observe` job optional. A PR that changes the source CI workflow or exporter can pass engineering CI while the observer holds evidence until the reviewed bytes reach `main`.

The owner uses **Squash and merge** or **Create a merge commit** for a PR that changes the owner state. The verifier matches the commit that introduced the effective state on the first-parent history of `main` to GitHub's recorded merge SHA. Later unrelated commits preserve that match. Rebasing a multi-commit PR can put the state change before the recorded merge SHA.

The owner records the outcome of the access check in the decision PR and sets `owner_control_verified` to true only after confirming that the ordinary agent session cannot merge as the owner, administer protection, or use the owner's credentials. Leave it false while custody is unverified. Revoke the decision if that separation is lost. Branch metadata identifies the merging account. A human must verify which session controls it.

Compare the entire proposed eligibility file with the owner's selected export before merging, including reserved flags, dependencies and any other retained tickets. Structural validation of a candidate file alone cannot establish the owner's intended selection.

| Decision field | Contents |
| --- | --- |
| Owner | `isolated_policy_digest` for isolated dispatch and `policy_digest` for integration, effective time, accountable owner, and active or revoked status. A standing decision has no rolling time limit. |
| Batch | Batch identity, activity status, selection, baseline commit and tree, and exact dependency-lock file digests. |
| Grant | Ticket, eligible work package (null for an unsplit ticket), eligibility digest, execution scope, operation, settled design digests, permitted directories and installed-wheel requirement. |
| Interface evidence | For integration, map each consumed upstream ticket or package in `interface_checks` to technical probe IDs. In `outside_scope_inputs`, give each other input a specific applicability rationale. An open defect affecting a consumed invariant holds that use. |
| Checks | Integration grants specify a protected recipe path and digest, required technical probes and, for writers, the complete set of `(writer_ticket, writer, contract_id)` triples. An isolated-only grant can omit the recipe and probes. |
| Writer authority | Maintainer's documented schema competence, assigned contract IDs and accepted decision digests. For automatic verification, set the grant's `writer_consumer` and each writer's `record_path` to its accepted record under `docs/governance/v1/`. |

From the protected checkout, measure the executable policy and the selected eligibility entry with the locked environment. The policy digest binds verification code and the pinned runtime dependency subset. It is independent of editorial revisions to these instructions.

```text
python scripts/v1_development_policy.py policy-digest --operation both --commit <reviewed-commit>
python scripts/v1_development_eligibility.py ticket-digest --ticket <ticket>
```

For maintenance, measure the exact reviewed commit containing the changes. Once the owner has adopted a digest, update each affected digest in the same owner-reviewed PR as the implementation. A separate isolated digest keeps collector and integration-only dependencies out of the isolated verifier measurement. Each batch still checks its explicitly selected lock files on the candidate. Pin the locks the selected work actually consumes. If a batch selects the entire environment lock, changing it requires accepting the new input. A change to a shared verifier dependency requires review of both affected digests. A full-only selection remains tied to the full measurement until the owner explicitly selects an isolated digest. When changing the source CI workflow, regenerate affected integration recipes against its new bytes.

An engineer can preflight the permitted paths and scope against the local cached `origin/main`. The result is advisory. For a split ticket, add `--work-package <package>` to both the preflight and the dispatch command.

```text
python scripts/v1_development_policy.py preflight --repo <local-checkout> --batch <batch> --ticket <ticket> --scope <scope> --candidate <full-commit>
```

The trusted controller uses a separately maintained checkout and current `refs/remotes/origin/main`. For a GitHub-backed start, the following command verifies the live branch head, its PR protection and the owner's recorded merge of the effective state. It then checks the selected candidate offline. The hosted collector can read the active ruleset using its existing token. The classic branch protection endpoint requires a credential with Administration read access. [GitHub branch rules](https://docs.github.com/en/rest/repos/rules#get-rules-for-a-branch) · [Classic protection permissions](https://docs.github.com/en/rest/branches/branch-protection#get-branch-protection)

```text
python -m scripts.v1_development_owner_access --repo <object-store> isolated --batch <batch> --ticket <ticket> --scope <scope> --candidate <tested-commit>
```

Changes to a frozen oracle, golden result or live trust implementation use an explicitly owner-reviewed protected change. Record the underlying assumption, exact input or threshold, and focused review before a verdict or release relies on it. Select the resulting protected baseline when an integration consumes that change. Put ordinary engineering notes in the ticket PR or a documentation directory permitted by the grant.

## Establish the check recipe

An `agent-assure-development-recipe/1` record binds the exact reviewed CI workflow digest and the complete sorted set of aggregate job IDs. Each technical probe selects a required job and step. A matrix probe identifies its expanded native job name. Pin the technical references governing the result, such as exact oracle expectations, thresholds or a trusted test harness, in `reference_inputs`. New candidate test files are identified by the measured source tree. Changing an approved invariant or reference requires explicit review of the new recipe.

```text
python -m scripts.v1_development_recipe <probes.json> --pin-from <reviewed-commit> --reference <oracle-path> --output <new-recipe.json>
python -m scripts.v1_development_recipe <new-recipe.json>
```

The first command checks each probe against the reviewed workflow, fills in the workflow, job set and technical reference digests, and prints the recipe digest. Repeat `--reference` for each technical reference. For an integration relying on the retained wheel, include `"wheel_file":"installed.whl"` and select the installed-wheel probe as in this example.

```json
{
  "wheel_file": "installed.whl",
  "probes": {
    "wheel": {
      "job": "test",
      "job_name": "test (3.11)",
      "step": "Verify a fresh installed development wheel outside the source tree"
    }
  }
}
```

Include the installation probe's name (`wheel` in this example) in the grant's `required_checks`. The install and successful artifact upload must belong to that same native job in the source run and attempt. Before upload, the job compares the retained wheel's SHA-256 with pip's installation report. The collector independently hashes the downloaded wheel and records `installed_wheel_upload` after verifying the native upload step. Other jobs can supply independent technical checks. Use the expanded native job name for a matrix and the declared display name for a named job. The second command independently measures the saved recipe.

Writer recipes identify the wheel file and complete writer inventory. Schema and compatibility paths identify files in the measured source tree. The wheel, toolchain measurement, writer inventory, canonical projections, dependency graphs and emitted-record inventories name members of the reviewed CI job's `development-inputs-<run-id>-<attempt>` artifact. The inventory probe checks the writers present on the measured candidate. Its JSON `writers` array lists every `[writer_ticket, writer, contract_id]` triple in sorted order.

When the first implementation requiring a writer is selected, add its measurement producer to the reviewed CI job and exercise the emitted artifact at the production input boundary. The controller holds that writer integration while any required measurement is missing.

## Verify the hosted result

The CI aggregate exports `engineering-checks.json` in `engineering-checks-<run-id>-<attempt>`. It records the commit, tree, workflow and jobs. The protected evidence controller reads the completed CI run and obtains the native check results and exact artifacts for that attempt. Keep this collection outside candidate code execution. The report binds the selected policy, batch, work package, recipe, actual source, job outcomes, and installed artifact when applicable. An incomplete job or writer inventory, failed required check, altered source, or different workflow holds the integration.

The `Engineering evidence` workflow invokes the collector from the default branch with read access to Git objects, run metadata and artifacts. Each `development-evidence-<source-run-id>-<source-attempt>-collector-<collector-run-id>-<collector-attempt>` artifact belongs to one execution. Its `index.json` identifies the protected head, tested candidate, source CI occurrence and collector occurrence. Obtain the artifact from that authenticated GitHub run. Match its recorded workflow identity and revision to the issuing occurrence and check the decision digest before use. Each report is in `<report-sha256>/checks.json` with any corresponding wheel and writer measurements.

A branch push or pull request can exercise the proposed-state rehearsal. A confirmed tag push records its full source ref and `not_applicable_tag_push` with zero development decisions. The source run, workflow and tagged commit must agree. A branch with a version-like name follows the ordinary branch checks.

```text
python -m scripts.v1_development_report --run-id <run-id> --attempt <run-attempt> --output <new-directory>
```

The hosted controller invokes the final verifier for each eligible grant. A successful entry in `index.json` contains `decision_digest` and its directory contains `decision.json`. Check that digest, scope, authority head, and source identity before relying on the decision. The `held` list records unresolved uses. A report without a decision is available for inspection only. A stale protected head calls for a fresh decision.

To obtain wheel evidence from a new **source CI attempt**, choose **Re-run all jobs** on the source run. This repeats the Python 3.11 installation and upload under the new attempt number. A partial rerun can omit that job and its attempt-specific artifact. The upload uses GitHub's default successful-step condition, so a failed wheel comparison skips the upload. [GitHub status checks](https://docs.github.com/en/actions/reference/workflows-and-actions/expressions#status-check-functions)

For manual replay in a trusted controller checkout use `python scripts/v1_development_policy.py check` with the batch, ticket, scope, candidate and an independently verified `--trusted-head`. Add the following arguments for a consumer integration. Include `--wheel <installed-wheel>` when the selected run measures one.

```text
--operation integrate --checks <report.json> --trusted-checks-digest <controller-digest> --engineering-ci <engineering-checks.json>
```

## Qualify the Sprint 4 combined distribution

The [combined recipe](recipes/s4-dist-combined-distribution.json) covers EVID-01, TRUST-02, IO-01, NUM-02 and STAT-01. Prepare its workflow and eligibility in a protected review before requesting the separate `V1-DIST-01` combined grant. Keep the historical source and staging decisions with their original scopes. The expanded DIST input list changes the eligibility digest for future checks.

1. Select the exact candidate commit and tree as the new batch baseline. A candidate for preview publication must already carry the `1.0.0a4` package version. In the grant pin the candidate, workflow and recipe, the recipe's supporting inputs, and all five release lock digests. Map the five consumed tickets to their recipe checks, with the combined installed-suite check included for each, and require the wheel. Verify the granted start from the isolated controller against protected `main`. Use that exact commit and tree for the qualification and subsequent decision checks.
2. Use a successful native CI occurrence for the selected candidate. The `test (3.11)` job provisions two clean source checkouts and separate locked build environments. It compares wheel and sdist bytes before it clean-installs the reproduced wheel outside the source checkout. It checks all 42 frozen schema exports, runs the six staged suites, and uploads the evidence only after those checks pass. Retain the exact attempt's `development-inputs-<run-id>-<attempt>` artifact, including `installed.whl`, the sdist, both build manifests, the reproduction record, the installation report, the staged manifest, per-suite results, installed origin and byte checks, and the schema comparison.
3. Read the Security workflow occurrence for that exact subject from GitHub and retain its workflow digest, run ID, attempt, and native job results. Match its commit, tree and lock bytes to qualification. Require every combination of the five release locks, `ubuntu-24.04` and `windows-2025`, and Python 3.11 and 3.14. Require all 20 jobs and the `Release lock audits` aggregate to succeed.
4. Read the combined grant's `decision.json` from the protected collector artifact. Recompute its SHA-256 and compare it with `decision_digest` in the authenticated `index.json`. Match the grant, protected authority head, workflow, recipe, commit, tree, CI run ID and attempt to the selected qualification. Hash `checks.json` against the decision's `check_report_digest`, then match its `wheel_digest` to the retained wheel, reproduction and pip installation records. A workflow rehearsal is engineering evidence in `maintainer_development` and carries `NO_INDEPENDENT_REVIEW`.
5. Before publishing the preview, verify current BASE-06 applicability, exact SCHEMA-01D acceptance, and independently signed closures for the five consumed tickets. Obtain separate owner approval for the alpha publication path and exact wheel and sdist digests. After publication, independently fetch the approved files from GitHub and production PyPI and compare both channels' bytes by SHA-256 against the approved values.

## Verify all writer contracts

Each proposed decision covers one measured writer and contract and one or more permitted uses. A use identifies the consuming ticket, software entry point and execution scope. Obtain the actual entry point from the trusted caller. Where a wire contract carries a runtime consumer instance, verify its complete compiled projection.

```text
python -m scripts.v1_development_writer --measurements <measurements.json> --uses <uses.json> --output <proposed.json>
```

The command writes canonical decision bytes and prints their purpose-specific digest. In one protected change the maintainer can accept all final decision digests for the measured source, wheel and contract set. Use a successful immutable feature-branch push when the subsequent approval merge would move a PR merge ref.

To evaluate a later owner acceptance against those measurements, rerun **Engineering evidence** for the original successful source CI attempt. The collector reads the new owner head, preserves the original wheel and source identity, and writes a new artifact. GitHub permits reruns for up to 30 days after the initial run. The required source artifacts must also still be available. The original collector workflow, tested source CI workflow and exporter must match their applicable protected versions. If the replay window closes, an artifact expires or a bound workflow changes, obtain a fresh source CI occurrence and collector run. Recheck any affected acceptance against the fresh measurements. [GitHub workflow reruns](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/re-run-workflows-and-jobs)

Use `--operation integrate-writer`, the report and CI arguments above, `--wheel <installed-wheel>`, and `--consumer <actual-entry-point>`. Supply these three flags once per selected writer and contract, keeping each measurement aligned with its decision and its controller-confirmed digest.

```text
--writer-record <accepted.json> --measurements <measurements.json> --trusted-measurements-digest <controller-digest>
```

The consumer's acceptance applies only within the named development use. Independent evidence, product activation and publication use their own verifiers. An installed-wheel check establishes the tested package's behavior. Publishing additionally requires authorized artifacts and channel read-back.

## Check the procedure

Run `python scripts/v1_development_eligibility.py check` and the development policy, writer and CI tests under `tests/unit/governance/`. The governance tests construct their own authority and eligibility fixtures. The same tests apply before and after adoption. They exercise revoked authority, scoped mathematical checks, changed measurements, reserved packages, incomplete job and writer sets, and production rejection.

Verify a normally staged commit in a clean checkout. The development CI tests verify the recorded sizes, SHA-256 digests and Git staging behavior of the migration and ordering fixtures.

The engineering aggregate requires all 18 job definitions in `scripts/export_engineering_ci.py`. They include the installed schema checks, the separate Windows governance suite, and four release replays pinned to the annotated v0.7.0 tag. The schema job checks contract exports, compatibility, digests, migration, ordering and wire validation. Its result applies only to the tested workflow and its recorded inventory.

For the first hosted rehearsal, leave the owner state proposed and the eligibility registry empty. After a successful branch or pull-request CI run, retain the collector artifact and rerun the collector once. Verify that both artifacts are retrievable, both name the same source run and attempt, their collector attempts differ, and each index records a successful rehearsal with zero decisions. A later owner decision selects any engineering work.
