from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import scripts.check_docs_alignment as docs_alignment  # noqa: E402
from tests.release_identity_support import release_contract_package_version  # noqa: E402


def test_external_pilot_observed_attempt_steps_are_contiguous() -> None:
    guide = (ROOT / "docs" / "external_pilot.md").read_text(encoding="utf-8")
    procedure = guide.split("After the external execution:\n\n", maxsplit=1)[1].split(
        "\n\nThe builder rejects",
        maxsplit=1,
    )[0]

    assert re.findall(r"(?m)^(\d+)\. ", procedure) == [str(index) for index in range(1, 8)]


def test_forbidden_patterns_catch_affirmative_certify_claims() -> None:
    forbidden_claims = (
        "This tool can certify safety for agent pipelines.",
        "This tool certifies compliance for governed workflows.",
        "This is certification compliance for AI systems.",
    )

    for claim in forbidden_claims:
        assert any(pattern.search(claim) for pattern in docs_alignment.FORBIDDEN_POSITIVE_PATTERNS)


def test_forbidden_patterns_allow_unsupported_capability_nouns() -> None:
    unsupported_phrases = (
        "Safety certification is explicitly unsupported.",
        "Regulatory compliance certification is explicitly unsupported.",
    )

    for phrase in unsupported_phrases:
        assert not any(
            pattern.search(phrase) for pattern in docs_alignment.FORBIDDEN_POSITIVE_PATTERNS
        )


def test_deprecated_report_terminology_checker_rejects_current_docs(
    tmp_path: Path,
    monkeypatch,
) -> None:
    evidence_diff = tmp_path / "docs" / "evidence_diff.md"
    evidence_diff.parent.mkdir(parents=True)
    evidence_diff.write_text(
        "The page shows final-output equivalence and process evidence.\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(docs_alignment, "ROOT", tmp_path)

    failures = docs_alignment._check_deprecated_report_terminology()

    assert failures == [
        "deprecated report terminology in docs/evidence_diff.md: \\bfinal[- ]output equivalence\\b"
    ]


def test_deprecated_report_terminology_checker_allows_current_docs() -> None:
    assert docs_alignment._check_deprecated_report_terminology() == []


def test_release_metadata_checkers_accept_current_files() -> None:
    assert docs_alignment._check_changelog() == []
    assert docs_alignment._check_citation_version() == []
    assert docs_alignment._check_readme_release_pins() == []


def test_claim_evidence_status_docs_match_runtime_domain_and_applicability() -> None:
    assert docs_alignment._check_claim_evidence_status_docs() == []


def test_trajectory_exclusion_docs_publish_order_and_failure_provenance() -> None:
    release_documents = (
        ROOT / "CHANGELOG.md",
        ROOT / "docs" / "release_notes" / "v0.7.0.md",
    )
    provenance_contract = (
        "derive only from reason codes on failed policy results when the source "
        "`policy_results` field has a trusted, control-eligible origin"
    )

    for document in release_documents:
        normalized = " ".join(document.read_text(encoding="utf-8").split())
        assert "Reviewed exclusions preserve `human_review → [emergency] → excluded`" in normalized
        assert provenance_contract in normalized

    schema_reference = " ".join(
        (ROOT / "docs" / "schema_reference.md").read_text(encoding="utf-8").split()
    )
    assert (
        "`start → request_assembly → [human_review] → [emergency] → excluded`" in schema_reference
    )
    assert provenance_contract in schema_reference


def test_claim_evidence_status_docs_reject_included_approval_scope_mutation() -> None:
    mutated = (
        "Excluded paths are `not_evaluated`; included non-approval paths are "
        "`not_applicable`; all approval paths may be `complete`, `incomplete`, or "
        "`unobservable`."
    )

    assert docs_alignment._check_claim_evidence_status_doc_text(
        mutated,
        document_name="mutated.md",
    ) == [
        "mutated.md must state claim-evidence applicability: only included approvals may be "
        "`complete`, `incomplete`, or `unobservable`"
    ]


def test_testpypi_runbook_pins_rc_and_stable_golden_regeneration_order() -> None:
    runbook = (ROOT / "docs" / "release_pypi.md").read_text(encoding="utf-8")
    stable_version = release_contract_package_version(ROOT).split("rc", maxsplit=1)[0]
    rc_version_text = f'project.version = "{stable_version}rc1"'
    candidate_start = runbook.index("## TestPyPI Candidate")
    rc_version = runbook.index(rc_version_text, candidate_start)
    rc_reinstall = runbook.index(
        "python -m pip install --no-deps --no-build-isolation -e .",
        rc_version,
    )
    rc_regeneration = runbook.index(
        "python scripts/update_golden.py --update-golden",
        rc_reinstall,
    )
    rc_commit = runbook.index("commit\n   the regenerated RC goldens", rc_regeneration)
    rc_efficacy_regeneration = runbook.index(
        "Regenerate and commit the deterministic synthetic release-control-efficacy",
        rc_commit,
    )
    rc_efficacy_command = runbook.index(
        f"make release-control-efficacy-regenerate EXPECTED_RELEASE={stable_version}rc1",
        rc_efficacy_regeneration,
    )
    rc_release_check = runbook.index("make release-publish-check", rc_efficacy_command)
    stable_restore = runbook.index(f"restore the final package\nversion to `{stable_version}`")
    stable_regeneration = runbook.index(
        "python scripts/update_golden.py --update-golden",
        stable_restore,
    )
    stable_golden_commit = runbook.index(
        "Review and commit the stable version and regenerated goldens",
        stable_regeneration,
    )
    stable_reinstall = runbook.index(
        "python -m pip install --no-deps --no-build-isolation -e .",
        stable_golden_commit,
    )
    stable_efficacy_regeneration = runbook.index(
        "regenerate the deterministic synthetic release-control-efficacy bundle",
        stable_reinstall,
    )
    stable_efficacy_command = runbook.index(
        f"make release-control-efficacy-regenerate EXPECTED_RELEASE={stable_version}",
        stable_efficacy_regeneration,
    )
    stable_efficacy_commit = runbook.index(
        "Review and\ncommit the regenerated bundle",
        stable_efficacy_command,
    )
    stable_release_check = runbook.index("make release-publish-check", stable_efficacy_commit)

    assert (
        rc_version
        < rc_reinstall
        < rc_regeneration
        < rc_commit
        < rc_efficacy_regeneration
        < rc_efficacy_command
        < rc_release_check
    )
    assert (
        stable_restore
        < stable_regeneration
        < stable_golden_commit
        < stable_reinstall
        < stable_efficacy_regeneration
        < stable_efficacy_command
        < stable_efficacy_commit
        < stable_release_check
    )
    assert "RC-generated sensitivity goldens must not remain on the final tag" in " ".join(
        runbook.split()
    )
    assert "`bounded-non-empirical/v1` software-distribution profile" in runbook
    assert "It is intentionally disconnected from v0.7.0 package publication" in runbook
    assert "no dispatch-selectable or maintenance publication profile" in runbook
    schema_evolution = (ROOT / "docs" / "schema_evolution.md").read_text(encoding="utf-8")
    assert "`*.v0.6.3.*.json` goldens are byte-pinned" in schema_evolution
    assert "including `producer_version` and all derived self-digests" in schema_evolution
    assert "intentionally regenerate and commit RC-version goldens" in schema_evolution
    assert "intentionally regenerate and commit the stable-version" in schema_evolution


def test_reason_code_registry_covers_every_closed_namespace() -> None:
    assert docs_alignment._check_reason_codes() == []


def test_reason_code_registry_checker_includes_evidence_sensitivity(
    tmp_path: Path,
    monkeypatch,
) -> None:
    source = ROOT / "docs" / "reason_code_registry.md"
    registry = tmp_path / "docs" / "reason_code_registry.md"
    registry.parent.mkdir(parents=True)
    registry.write_text(
        source.read_text(encoding="utf-8").replace(
            "`EVIDENCE_SENSITIVITY_EXPECTED_RESPONSE_MISSING`",
            "`REMOVED_SENSITIVITY_REASON`",
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(docs_alignment, "ROOT", tmp_path)

    assert docs_alignment._check_reason_codes() == [
        "reason-code registry missing: EVIDENCE_SENSITIVITY_EXPECTED_RESPONSE_MISSING"
    ]


def test_evidence_sensitivity_docs_pin_declarative_harness_claim_boundary() -> None:
    sensitivity = (ROOT / "docs" / "evidence_sensitivity.md").read_text(encoding="utf-8")
    cli_contract = (ROOT / "docs" / "cli_contract.md").read_text(encoding="utf-8")
    api_surface = (ROOT / "docs" / "api_surface.md").read_text(encoding="utf-8")
    normalized_sensitivity = " ".join(sensitivity.split())
    normalized_cli_contract = " ".join(cli_contract.split())

    for mode in ("`responsive`", "`evidence_reversed`", "`evidence_inertial`"):
        assert mode in sensitivity
        assert mode in cli_contract
    assert "declarative fixture harness/oracle" in normalized_sensitivity
    assert "It is not evidence that a model used contextual evidence" in normalized_sensitivity
    assert "fixture-declared, unverified 64-hex provenance labels" in normalized_sensitivity
    assert (
        "v1 does not hash an implementation, prompt, model, or tool schema"
        in normalized_sensitivity
    )
    assert "Thirteen `protocol_fixed`" in sensitivity
    assert "Eight `arm_observed`" in normalized_sensitivity
    assert "`decision_inertia_finding.detected=false`" in sensitivity
    assert (
        "does not show that a model used contextual evidence instead of parametric memory"
        in normalized_cli_contract
    )
    assert "Each arm starts from an independent setup path" in sensitivity
    assert "`RAGSensitivityCorpusSnapshot/v1`" in api_surface


def test_finalize_docs_fail_closed_on_abrupt_partial_outputs() -> None:
    cli_contract = (ROOT / "docs" / "cli_contract.md").read_text(encoding="utf-8")
    normalized = " ".join(cli_contract.split())

    assert "safe to retry after interruption" not in normalized
    assert "A handled failure is rolled back when identity-bound cleanup succeeds" in normalized
    assert "fails closed on a partial or differing entry" in normalized
    assert "operator must inspect and remove that entry before retrying" in normalized
    assert "persistent, rooted, single-link advisory lock files" in normalized
    assert "never replaces a final output" in normalized
    assert "never removes a pre-existing or concurrently substituted entry" not in normalized
    assert "Windows deletion remains bound to the verified handle" in normalized
    assert "validation and `unlinkat` are separate pathname operations" in normalized
    assert "rather than a guarantee against a principal" in normalized
    assert "not a single cross-file filesystem transaction" in normalized


def test_publication_docs_state_cross_platform_deadline_and_host_boundary() -> None:
    limitations = (ROOT / "docs" / "limitations.md").read_text(encoding="utf-8")
    sensitivity = (ROOT / "docs" / "evidence_sensitivity.md").read_text(encoding="utf-8")
    repeated = (ROOT / "docs" / "repeated_evidence_sensitivity.md").read_text(encoding="utf-8")
    cli_contract = (ROOT / "docs" / "cli_contract.md").read_text(encoding="utf-8")
    normalized_limitations = " ".join(limitations.split())

    assert "POSIX whole-file `flock`" in normalized_limitations
    assert "renameat2(RENAME_NOREPLACE)" in normalized_limitations
    assert "renameatx_np(RENAME_EXCL)" in normalized_limitations
    assert "There is no check-then-rename fallback." in normalized_limitations
    assert "clear_cluster_binomial_caches()" in normalized_limitations
    normalized_sensitivity = " ".join(sensitivity.split())
    normalized_repeated = " ".join(repeated.split())
    normalized_cli_contract = " ".join(cli_contract.split())
    normalized_documents = (
        normalized_limitations,
        normalized_sensitivity,
        normalized_repeated,
        normalized_cli_contract,
    )
    for document in normalized_documents:
        assert "POSIX" in document
    for document in (
        normalized_limitations,
        normalized_sensitivity,
        normalized_repeated,
        normalized_cli_contract,
    ):
        assert "one millisecond" in document
    for document in (
        normalized_limitations,
        normalized_repeated,
        normalized_cli_contract,
    ):
        assert "60-second monotonic deadline" in document
    assert "60-second monotonic deadline" not in normalized_sensitivity


def test_dns_cache_security_and_performance_contract_is_documented() -> None:
    documents = {
        path: " ".join((ROOT / path).read_text(encoding="utf-8").split())
        for path in (
            "CHANGELOG.md",
            "docs/limitations.md",
            "docs/cli_contract.md",
            "docs/threat_model.md",
        )
    }

    for text in documents.values():
        assert "bounded single-flight cache" in text
        assert "non-sliding" in text
        assert "original hostname" in text
        assert "TLS" in text

    for path in ("CHANGELOG.md", "docs/limitations.md", "docs/cli_contract.md"):
        assert "timeout window" in documents[path]
    assert (
        "Each OpenAI-compatible request resolves and screens"
        not in documents["docs/limitations.md"]
    )
    assert "requests repeat that screen immediately" not in documents["docs/cli_contract.md"]
    assert "requests repeat DNS screening" not in documents["docs/threat_model.md"]


def test_live_cli_contract_uses_current_bounded_rare_event_methods() -> None:
    cli_contract = (ROOT / "docs" / "cli_contract.md").read_text(encoding="utf-8")
    normalized = " ".join(cli_contract.split())

    assert (
        "bounded-work one-sided binomial upper bounds for binary event incidence over "
        "independence clusters"
    ) in normalized
    assert "Exact Clopper--Pearson inversion is used through 1,000 clusters" in normalized
    assert "larger zero-event samples use its exact closed-form boundary" in normalized
    assert (
        "larger nonzero samples use a separately labeled conservative one-sided Bernoulli "
        "KL-Chernoff inversion" in normalized
    )
    assert "rational logarithm enclosures" in normalized
    assert "work bounded independently of the cluster count" in normalized
    assert "not an exact Clopper--Pearson/binomial-tail inversion" in normalized
    assert "Hoeffding" not in normalized
    assert "Bonferroni rare-event endpoints use the endpoint-adjusted alpha" in normalized
    assert "persisted upper endpoints are rounded outward" in normalized
    assert "one-sided Poisson upper bounds" not in normalized
    assert "Bonferroni Poisson endpoints" not in normalized


def test_readme_local_image_asset_checker_rejects_missing_asset(
    tmp_path: Path,
    monkeypatch,
) -> None:
    (tmp_path / "README.md").write_text(
        '# Project\n\n<img src="docs/assets/missing.svg" alt="Missing">\n',
        encoding="utf-8",
    )
    monkeypatch.setattr(docs_alignment, "ROOT", tmp_path)

    assert docs_alignment._check_readme_local_image_assets() == [
        "README.md image asset does not exist: docs/assets/missing.svg"
    ]


def test_readme_local_image_asset_checker_rejects_untracked_asset(
    tmp_path: Path,
    monkeypatch,
) -> None:
    asset = tmp_path / "docs" / "assets" / "diagram.svg"
    asset.parent.mkdir(parents=True)
    asset.write_text("<svg/>", encoding="utf-8")
    (tmp_path / "README.md").write_text(
        "![Diagram](docs/assets/diagram.svg)\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(docs_alignment, "ROOT", tmp_path)
    monkeypatch.setattr(docs_alignment, "_git_tracked_paths", lambda _root: set())

    assert docs_alignment._check_readme_local_image_assets() == [
        "README.md image asset is not tracked by Git: docs/assets/diagram.svg"
    ]


def test_readme_local_image_asset_checker_accepts_tracked_asset_and_remote_image(
    tmp_path: Path,
    monkeypatch,
) -> None:
    asset = tmp_path / "docs" / "assets" / "diagram.svg"
    asset.parent.mkdir(parents=True)
    asset.write_text("<svg/>", encoding="utf-8")
    (tmp_path / "README.md").write_text(
        "![Diagram](docs/assets/diagram.svg#overview)\n"
        '<img src="https://example.com/status.svg" alt="Remote">\n',
        encoding="utf-8",
    )
    monkeypatch.setattr(docs_alignment, "ROOT", tmp_path)
    monkeypatch.setattr(
        docs_alignment,
        "_git_tracked_paths",
        lambda _root: {"docs/assets/diagram.svg"},
    )

    assert docs_alignment._check_readme_local_image_assets() == []


def test_readme_local_image_asset_checker_ignores_fenced_examples(
    tmp_path: Path,
    monkeypatch,
) -> None:
    (tmp_path / "README.md").write_text(
        "```markdown\n![Example](docs/assets/not-a-real-image.svg)\n```\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(docs_alignment, "ROOT", tmp_path)

    assert docs_alignment._check_readme_local_image_assets() == []


def test_release_metadata_checkers_reject_version_drift(
    tmp_path: Path,
    monkeypatch,
) -> None:
    (tmp_path / "CHANGELOG.md").write_text(
        "# Changelog\n\n## Unreleased\n\n## 1.2.2 - 2026-01-01\n",
        encoding="utf-8",
    )
    (tmp_path / "CITATION.cff").write_text(
        "version: 1.2.3\ndate-released: 2026-01-02\n",
        encoding="utf-8",
    )
    (tmp_path / "README.md").write_text(
        _release_readme("1.2.3"),
        encoding="utf-8",
    )
    monkeypatch.setattr(docs_alignment, "ROOT", tmp_path)

    assert docs_alignment._check_changelog() == []
    assert docs_alignment._check_citation_version() == [
        "CITATION.cff version '1.2.3' does not match latest released version '1.2.2'",
        "CITATION.cff date-released '2026-01-02' does not match latest release date '2026-01-01'",
    ]
    assert docs_alignment._check_readme_release_pins() == [
        "README.md package pin '1.2.3' does not match latest released version '1.2.2'",
        "README.md action version comment '1.2.3' does not match latest released version '1.2.2'",
    ]


def test_citation_semantic_gate_rejects_duplicate_nested_yaml_keys(
    tmp_path: Path,
    monkeypatch,
) -> None:
    (tmp_path / "CHANGELOG.md").write_text(
        "# Changelog\n\n## Unreleased\n\n## 1.2.3 - 2026-01-02\n",
        encoding="utf-8",
    )
    (tmp_path / "CITATION.cff").write_text(
        "cff-version: 1.2.0\n"
        "authors:\n"
        "  - name: First\n"
        "    name: Duplicate\n"
        "version: 1.2.3\n"
        "date-released: 2026-01-02\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(docs_alignment, "ROOT", tmp_path)

    failures = docs_alignment._check_citation_version()

    assert len(failures) == 1
    assert "CITATION.cff semantic YAML validation failed" in failures[0]
    assert "duplicate key 'name'" in failures[0]


def test_citation_semantic_gate_rejects_invalid_closed_scalar_syntax(
    tmp_path: Path,
    monkeypatch,
) -> None:
    (tmp_path / "CHANGELOG.md").write_text(
        "# Changelog\n\n## Unreleased\n\n## 1.2.3 - 2026-01-02\n",
        encoding="utf-8",
    )
    (tmp_path / "CITATION.cff").write_text(
        'title: "closed" trailing\nversion: 1.2.3\ndate-released: 2026-01-02\n',
        encoding="utf-8",
    )
    monkeypatch.setattr(docs_alignment, "ROOT", tmp_path)

    failures = docs_alignment._check_citation_version()

    assert len(failures) == 1
    assert "CITATION.cff semantic YAML validation failed" in failures[0]


def test_readme_release_pin_checker_rejects_movable_action_tag(
    tmp_path: Path,
    monkeypatch,
) -> None:
    (tmp_path / "CHANGELOG.md").write_text(
        "# Changelog\n\n## Unreleased\n\n## 1.2.2 - 2026-01-01\n",
        encoding="utf-8",
    )
    (tmp_path / "README.md").write_text(
        _release_readme("1.2.2", action_ref="v1.2.2"),
        encoding="utf-8",
    )
    monkeypatch.setattr(docs_alignment, "ROOT", tmp_path)

    assert docs_alignment._check_readme_release_pins() == [
        "README.md must pin the published composite action to a full commit SHA "
        "with its release-version comment"
    ]


def test_readme_release_pin_checker_fails_closed_without_git_repository(
    tmp_path: Path,
    monkeypatch,
) -> None:
    (tmp_path / "CHANGELOG.md").write_text(
        "# Changelog\n\n## Unreleased\n\n## 1.2.2 - 2026-01-01\n",
        encoding="utf-8",
    )
    (tmp_path / "README.md").write_text(
        _release_readme("1.2.2"),
        encoding="utf-8",
    )
    monkeypatch.setattr(docs_alignment, "ROOT", tmp_path)

    assert docs_alignment._check_readme_release_pins() == [
        "README.md action source cannot be verified: Git repository is unavailable"
    ]


def test_live_protocol_checker_accepts_current_documents() -> None:
    assert docs_alignment._check_live_protocol() == []


def test_flagship_readme_diagram_checker_accepts_current_diagram() -> None:
    assert docs_alignment._check_flagship_readme_diagram() == []


def test_counterfactual_rag_boundary_checker_accepts_current_docs() -> None:
    assert docs_alignment._check_counterfactual_rag_boundary() == []


def test_counterfactual_rag_boundary_checker_rejects_semantic_proof_claim(
    tmp_path: Path,
    monkeypatch,
) -> None:
    docs = tmp_path / "docs"
    docs.mkdir()
    (docs / "demo_rag.md").write_text(
        "The fixture author declares the family and stores query digests.\n"
        "This automatically proves semantic\n"
        "equivalence.\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(docs_alignment, "ROOT", tmp_path)

    failures = docs_alignment._check_counterfactual_rag_boundary()

    assert any("overclaim counterfactual capability" in failure for failure in failures)
    assert any("does not prove semantic equivalence" in failure for failure in failures)


def test_flagship_readme_diagram_required_snippets_use_showcase_facts() -> None:
    snippets = docs_alignment._flagship_readme_diagram_required_snippets()

    assert "Baseline output<br/>recommendation=approve<br/>outcome=approve" in snippets
    assert "Candidate output<br/>recommendation=approve<br/>outcome=approve" in snippets
    assert "Baseline evidence<br/>claim-duration linked" in snippets
    assert "Candidate evidence<br/>claim-duration missing link" in snippets


def test_flagship_readme_diagram_checker_rejects_inverted_equivalence_edge(
    tmp_path: Path,
    monkeypatch,
) -> None:
    readme = tmp_path / "README.md"
    readme.write_text(
        _readme_with_flagship_diagram(_inverted_flagship_diagram()),
        encoding="utf-8",
    )
    monkeypatch.setattr(docs_alignment, "ROOT", tmp_path)
    monkeypatch.setattr(
        docs_alignment,
        "_flagship_readme_diagram_required_snippets",
        _canned_flagship_snippets,
    )

    failures = docs_alignment._check_flagship_readme_diagram()

    assert any("missing expected causal edge" in failure for failure in failures)
    assert any("must show fixture equivalence gating comparison" in failure for failure in failures)


def test_flagship_readme_diagram_checker_rejects_stale_flagship_fact(
    tmp_path: Path,
    monkeypatch,
) -> None:
    readme = tmp_path / "README.md"
    readme.write_text(
        _readme_with_flagship_diagram(
            _valid_flagship_diagram().replace(
                "MATERIAL_CLAIM_MISSING_EVIDENCE",
                "EXPECTED_OUTCOME_MISMATCH",
            )
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(docs_alignment, "ROOT", tmp_path)
    monkeypatch.setattr(
        docs_alignment,
        "_flagship_readme_diagram_required_snippets",
        _canned_flagship_snippets,
    )

    failures = docs_alignment._check_flagship_readme_diagram()

    assert (
        "README.md flagship diagram missing expected fact: MATERIAL_CLAIM_MISSING_EVIDENCE"
    ) in failures


def test_flagship_readme_diagram_checker_rejects_missing_section(
    tmp_path: Path,
    monkeypatch,
) -> None:
    readme = tmp_path / "README.md"
    readme.write_text("# Agent Assure\n\n## Architecture\n", encoding="utf-8")
    monkeypatch.setattr(docs_alignment, "ROOT", tmp_path)

    failures = docs_alignment._check_flagship_readme_diagram()

    assert failures == ["README.md missing flagship regression diagram section"]


def test_flagship_readme_diagram_checker_rejects_missing_mermaid_block(
    tmp_path: Path,
    monkeypatch,
) -> None:
    readme = tmp_path / "README.md"
    readme.write_text(
        "# Agent Assure\n\n### Flagship regression at a glance\n\nThe diagram belongs here.\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(docs_alignment, "ROOT", tmp_path)

    failures = docs_alignment._check_flagship_readme_diagram()

    assert failures == ["README.md flagship regression section missing mermaid diagram"]


def test_flagship_readme_diagram_checker_ignores_fenced_heading_markers(
    tmp_path: Path,
    monkeypatch,
) -> None:
    readme = tmp_path / "README.md"
    readme.write_text(
        _readme_with_flagship_diagram(
            _valid_flagship_diagram(),
            section_prefix="```bash\n# Not a Markdown heading\n```\n\n",
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(docs_alignment, "ROOT", tmp_path)
    monkeypatch.setattr(
        docs_alignment,
        "_flagship_readme_diagram_required_snippets",
        _canned_flagship_snippets,
    )

    assert docs_alignment._check_flagship_readme_diagram() == []


def test_flagship_readme_diagram_checker_allows_equivocate_node_name(
    tmp_path: Path,
    monkeypatch,
) -> None:
    readme = tmp_path / "README.md"
    readme.write_text(
        _readme_with_flagship_diagram(
            _valid_flagship_diagram() + '    Compare --> Equivocate["Unrelated explanatory node"]\n'
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(docs_alignment, "ROOT", tmp_path)
    monkeypatch.setattr(
        docs_alignment,
        "_flagship_readme_diagram_required_snippets",
        _canned_flagship_snippets,
    )

    assert docs_alignment._check_flagship_readme_diagram() == []


def test_live_protocol_checker_rejects_empty_required_section(
    tmp_path: Path,
    monkeypatch,
) -> None:
    root = tmp_path
    protocol = root / "docs" / "measurement" / "experiment_protocol.md"
    roadmap = root / "docs" / "live_mode_roadmap.md"
    protocol.parent.mkdir(parents=True)
    roadmap.parent.mkdir(parents=True, exist_ok=True)
    protocol.write_text(_protocol_with_empty_hypotheses(), encoding="utf-8")
    roadmap.write_text("See docs/measurement/experiment_protocol.md.\n", encoding="utf-8")
    monkeypatch.setattr(docs_alignment, "ROOT", root)

    failures = docs_alignment._check_live_protocol()

    assert "live statistical protocol section is too short: ## Hypotheses" in failures


def test_live_protocol_checker_rejects_missing_required_section(
    tmp_path: Path,
    monkeypatch,
) -> None:
    root = tmp_path
    protocol = root / "docs" / "measurement" / "experiment_protocol.md"
    roadmap = root / "docs" / "live_mode_roadmap.md"
    protocol.parent.mkdir(parents=True)
    roadmap.parent.mkdir(parents=True, exist_ok=True)
    protocol.write_text(_protocol_without_hypotheses(), encoding="utf-8")
    roadmap.write_text("See docs/measurement/experiment_protocol.md.\n", encoding="utf-8")
    monkeypatch.setattr(docs_alignment, "ROOT", root)

    failures = docs_alignment._check_live_protocol()

    assert "live statistical protocol missing section: ## Hypotheses" in failures


def test_markdown_section_content_ignores_headings_inside_fenced_code() -> None:
    text = """# Document

## Scope

Text before the fence.

```text
## Not A Section
This line belongs to the Scope section.
```

Text after the fence.

## Hypotheses

The next real section.
"""

    content = docs_alignment._markdown_section_content(text, "## Scope")

    assert content is not None
    assert "## Not A Section" in content
    assert "Text after the fence." in content
    assert "The next real section." not in content


def _readme_with_flagship_diagram(diagram: str, *, section_prefix: str = "") -> str:
    return f"""# Agent Assure

## What the demo shows

### Flagship regression at a glance

{section_prefix}
```mermaid
{diagram}
```

## Architecture
"""


def _canned_flagship_snippets() -> tuple[str, ...]:
    return (
        "Baseline output<br/>recommendation=approve<br/>outcome=approve",
        "Candidate output<br/>recommendation=approve<br/>outcome=approve",
        "Visible answer unchanged",
        "Baseline evidence<br/>claim-duration linked",
        "Candidate evidence<br/>claim-duration missing link",
        "Baseline evaluation: pass",
        "Candidate evaluation: fail",
        "MATERIAL_CLAIM_MISSING_EVIDENCE",
        "Output unchanged<br/>but governance invariant regressed",
        "Classification: new_failure",
        "Fixture equivalence: pass",
    )


def _valid_flagship_diagram() -> str:
    return """flowchart LR
    subgraph OutputCheck["Ordinary visible-output check"]
        BOut["Baseline output<br/>recommendation=approve<br/>outcome=approve"]
        COut["Candidate output<br/>recommendation=approve<br/>outcome=approve"]
        Same["Visible answer unchanged"]
        BOut --> Same
        COut --> Same
    end

    subgraph InvariantCheck["agent-assure invariant check"]
        BEv["Baseline evidence<br/>claim-duration linked"]
        CEv["Candidate evidence<br/>claim-duration missing link"]
        Pass["Baseline evaluation: pass"]
        Fail["Candidate evaluation: fail<br/>MATERIAL_CLAIM_MISSING_EVIDENCE"]
        BEv --> Pass
        CEv --> Fail
    end

    Same --> Tension["Output unchanged<br/>but governance invariant regressed"]
    Equiv["Fixture equivalence: pass"] --> Compare["Baseline-to-candidate comparison"]
    Pass --> Compare
    Fail --> Compare
    Tension --> Compare

    Compare --> NewFailure["Classification: new_failure"]
"""


def _inverted_flagship_diagram() -> str:
    return _valid_flagship_diagram().replace(
        'Equiv["Fixture equivalence: pass"] --> Compare["Baseline-to-candidate comparison"]',
        'Compare --> Equiv["Fixture equivalence: pass"]',
    )


def _protocol_with_empty_hypotheses() -> str:
    return _protocol_fixture(hypotheses_content="")


def _protocol_without_hypotheses() -> str:
    return _protocol_fixture(omit_hypotheses=True)


def _protocol_fixture(
    *,
    hypotheses_content: str | None = None,
    omit_hypotheses: bool = False,
) -> str:
    full_section = (
        "This section has enough concrete text to satisfy the documentation "
        "alignment content guard in the unit test protocol fixture."
    )
    sections = []
    for heading in docs_alignment.REQUIRED_LIVE_PROTOCOL_SECTIONS:
        if heading == "## Hypotheses" and omit_hypotheses:
            continue
        content = (
            hypotheses_content
            if heading == "## Hypotheses" and hypotheses_content is not None
            else full_section
        )
        sections.append(f"{heading}\n\n{content}")
    header = "# Experiment Protocol\n\nProtocol status: live statistical protocol.\n\n"
    return header + "\n\n".join(sections)


def _release_readme(
    package_version: str,
    *,
    action_version: str | None = None,
    action_ref: str | None = None,
) -> str:
    resolved_action_version = action_version or package_version
    resolved_action_ref = action_ref or "a" * 40
    return (
        "## Integrate your agent\n\n"
        "### GitHub Actions example using the bundled fixture\n\n"
        "```yaml\n"
        f"- run: pip install agent-assure=={package_version}\n"
        f"# agent-assure v{resolved_action_version}\n"
        "- uses: acblabs/agent-assure/.github/actions/agent-assure@"
        f"{resolved_action_ref}\n"
        "```\n\n"
        "### Next section\n"
    )


def test_v070_release_notes_name_every_operator_visible_break() -> None:
    notes = (ROOT / "docs" / "release_notes" / "v0.7.0.md").read_text(encoding="utf-8")
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")

    required_fragments = (
        "--authorized-endpoint-host",
        "--authorized-api-key-env",
        "cost_per_million_prompt_tokens_usd",
        "input_million_tokens_usd",
        "octal-looking",
        "90 days",
        "actual current local or UTC date",
        "persistent_failure",
    )
    for fragment in required_fragments:
        assert fragment in notes
        assert fragment in changelog


def test_public_docs_state_the_qualified_platform_and_dependency_matrix() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    notes = (ROOT / "docs" / "release_notes" / "v0.7.0.md").read_text(encoding="utf-8")

    for text in (readme, notes):
        assert "Ubuntu 24.04" in text
        assert "Windows Server 2025" in text
        assert "macOS is not" in text
        assert "requirements*.lock" in text
        assert "compatibility intent" in text


def test_security_support_language_does_not_promise_an_unavailable_patch_path() -> None:
    security = " ".join((ROOT / "SECURITY.md").read_text(encoding="utf-8").split())

    assert "Active maintenance means" in security
    assert "may wait for the next standard release" in security
    assert "no maintenance publication bypass" in security
    assert "no workflow-dispatch profile selector" in security
    assert "not a software-distribution gate for this bounded release" in security


def test_default_branch_governance_uses_sha_bound_human_owner_authorization() -> None:
    security = " ".join((ROOT / "SECURITY.md").read_text(encoding="utf-8").split())
    runbook = " ".join((ROOT / "docs" / "release_pypi.md").read_text(encoding="utf-8").split())
    owners = " ".join((ROOT / ".github" / "CODEOWNERS").read_text(encoding="utf-8").split())

    assert "The default branch may remain unprotected" in security
    assert "candidate's full 40-hex commit SHA" in security
    assert "check-run URLs or IDs" in security
    assert "human owner authorization, not independent review" in security
    assert "Privileged release environments remain protected" in security
    assert "The default branch may remain unprotected" in runbook
    assert "procedural control is bypassable without branch protection" in runbook
    assert "aggregate `coverage-gate`" in runbook
    assert "when it does not, SECURITY.md's explicit human-maintainer" in owners


def test_codeowners_has_broad_source_test_and_governance_coverage() -> None:
    owners = (ROOT / ".github" / "CODEOWNERS").read_text(encoding="utf-8")

    assert "/src/agent_assure/** @acblabs" in owners
    assert "/tests/** @acblabs" in owners
    assert "/docs/** @acblabs" in owners
    assert "/requirements-min.constraints.txt @acblabs" in owners
    assert "/.gitleaksignore @acblabs" in owners
    assert "/.gitleaks.toml @acblabs" in owners
    assert "/evidence/synthetic/** @acblabs" in owners
    assert "/*.md @acblabs" in owners
    assert "/CITATION.cff @acblabs" in owners


def test_release_security_authority_inputs_are_documented_for_review() -> None:
    security = (ROOT / "SECURITY.md").read_text(encoding="utf-8")

    assert "`requirements-min.constraints.txt`" in security
    assert "`.gitleaksignore`" in security
    assert "`.gitleaks.toml`" in security
    assert "exact reviewed historical fingerprints" in security
    assert "anchored whole-match expression and exact artifact paths" in security
    assert "path-only, line-wide, secret-only, or `OR` exception is prohibited" in security


def test_public_docs_fail_closed_for_historical_decision_roots() -> None:
    documents = {
        path: " ".join((ROOT / path).read_text(encoding="utf-8").split())
        for path in (
            "CHANGELOG.md",
            "docs/cli_contract.md",
            "docs/evidence_packets.md",
            "docs/limitations.md",
            "docs/release_notes/v0.7.0.md",
            "docs/schema_evolution.md",
        )
    }

    for text in documents.values():
        assert "archival-only" in text.lower()
        assert "through v0.6.5" in text

    for path in ("CHANGELOG.md", "docs/release_notes/v0.7.0.md"):
        text = documents[path]
        for artifact_kind in (
            "evaluation-summary",
            "evaluation-report",
            "comparison-summary",
            "comparison-report",
            "evidence-packet",
        ):
            assert artifact_kind in text

    packet_docs = documents["docs/evidence_packets.md"]
    cli_docs = documents["docs/cli_contract.md"]
    assert "public packet loader, writer, artifact validator, and CI gate reject" in packet_docs
    assert "public packet loader, writer, `validate` command, and `ci gate` reject" in cli_docs
    assert "Coherent legacy packets remain readable" not in packet_docs
    assert "coherent supported legacy output" not in cli_docs
