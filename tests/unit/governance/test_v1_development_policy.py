"""Exercise the actual offline dispatch entry point using synthetic, temporary Git objects."""

import json
import subprocess
from datetime import UTC, datetime
from fractions import Fraction
from pathlib import Path
from typing import Any

import pytest

from scripts import v1_development_policy as policy
from scripts import v1_development_writer as writer
from scripts.v1_development_eligibility import ticket_digest
from scripts.v1_development_integration import CheckReport, EngineeringCI
from scripts.v1_development_recipe import INSTALLED_WHEEL, WHEEL_MEMBER, WHEEL_UPLOAD_CHECK, Recipe
from scripts.v1_development_wire import canonical_bytes

JANUARY_7 = datetime(2027, 1, 7, 12, tzinfo=UTC)
LOCK = b"synthetic pinned dependency\n"
DESIGN = b"synthetic settled interface contract\n"
UPSTREAM = "V1-INPUT-01"
WRITERS = [
    policy.WriterScope(
        writer_ticket="V1-STAT-99", writer="statistics.close", contract_id="close/v1"
    ),
    policy.WriterScope(
        writer_ticket="V1-STAT-99", writer="statistics.drain", contract_id="drain/v1"
    ),
]
PROBES = {
    "V1-NUM-99": "exact-boundaries",
    "V1-TRUST-99": "signed-self-report",
    "V1-STAT-99": "schema-roundtrip",
}
ENTRIES = {ticket: {"inputs": [UPSTREAM], "packages": {}} for ticket in PROBES}
ENTRIES["V1-STAT-99"]["packages"] = {
    "STAT-99A": {"development": True, "inputs": []},
    "STAT-99B": {"development": False, "inputs": []},
}


def write_recipes(repo: Path) -> None:
    for ticket, probe in PROBES.items():
        if ticket == "V1-TRUST-99":
            continue  # The isolated-only ticket has no CI recipe or measurements.
        value: dict[str, Any] = {
            "format": "agent-assure-development-recipe/1",
            "workflow_digest": policy.digest((repo / ".github/workflows/ci.yml").read_bytes()),
            "expected_jobs": ["fixture-job", "regressions", "test"],
            "probes": {probe: {"job": "fixture-job", "step": probe}},
            "reference_inputs": {"design.txt": policy.digest(DESIGN)},
        }
        if ticket == "V1-STAT-99":
            value["probes"]["installed"] = INSTALLED_WHEEL.model_dump()
            value.update(
                wheel_file=WHEEL_MEMBER,
                inventory_file="inventory.json",
                toolchain_file="toolchain.json",
                writers=[
                    {
                        **identity.model_dump(exclude={"record_path"}),
                        "schema_version": "1.0.0rc1",
                        "schema_file": "schema.json",
                        "projection_file": "projection.json",
                        "graph_file": "graph.json",
                        "compatibility_file": "compatibility.json",
                        "emissions_file": "emissions.json",
                        "inventory_probe": probe,
                    }
                    for identity in WRITERS
                ],
            )
        (repo / f"{ticket}.recipe.json").write_bytes(canonical_bytes(value))


def local_git(repo: Path, *args: str) -> str:
    return subprocess.check_output(
        [
            "git",
            "-C",
            str(repo),
            "-c",
            "user.email=fixture@example.invalid",
            "-c",
            "user.name=Test Fixture",
            "-c",
            "commit.gpgSign=false",
            "-c",
            "core.autocrlf=false",
            "-c",
            "core.hooksPath=.no-hooks",
            *args,
        ],
        text=True,
    ).strip()


def commit(repo: Path, subject: str) -> str:
    local_git(repo, "add", "--all")
    local_git(repo, "commit", "--quiet", "-m", subject)
    return local_git(repo, "rev-parse", "HEAD")


@pytest.fixture
def authority_repo(tmp_path: Path) -> tuple[Path, str, str]:
    repo = tmp_path / "synthetic-repo"
    repo.mkdir()
    local_git(repo, "init", "--quiet")
    # Exercise the real verifier with authority and eligibility owned by this fixture.
    for name in (*policy.POLICY_FILES, ".github/workflows/ci.yml", "requirements.lock"):
        target = repo / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((policy.ROOT / name).read_bytes())
    proposed = policy.OwnerState(
        format="agent-assure-development-authority/1",
        revision="6.6",
        status="proposed",
        owner=None,
        owner_control_verified=False,
        effective_at=None,
        policy_digest=None,
        isolated_policy_digest=None,
        schema_competence_evidence=None,
        writer_contracts=[],
        accepted_writer_digests=[],
        batches=[],
    )
    owner_path = repo / policy.OWNER_STATE
    owner_path.parent.mkdir(parents=True, exist_ok=True)
    owner_path.write_bytes(canonical_bytes(proposed.model_dump()))
    workflow = repo / ".github/workflows/ci.yml"
    with workflow.open("ab") as output:
        output.write(
            b"\n  fixture-job:\n    runs-on: ubuntu-latest\n    steps:\n"
            b"      - name: Source job fixture-job\n        run: 'true'\n"
            b"      - name: exact-boundaries\n        run: 'true'\n"
            b"      - name: schema-roundtrip\n        run: 'true'\n"
        )
    (repo / "subject.lock").write_bytes(LOCK)
    (repo / "design.txt").write_bytes(DESIGN)
    (repo / policy.ELIGIBILITY).write_bytes(
        canonical_bytes(
            {
                "format": "agent-assure-development-eligibility/1",
                "tickets": ENTRIES,
            }
        )
    )
    write_recipes(repo)
    base = commit(repo, "Synthetic candidate")
    local_git(repo, "update-ref", policy.PROTECTED_REF, base)
    return repo, base, local_git(repo, "rev-parse", "HEAD^{tree}")


def select(repo: Path, state: policy.OwnerState) -> str:
    (repo / policy.OWNER_STATE).write_bytes(state.model_dump_json(indent=2).encode())
    head = commit(repo, "Synthetic protected decision")
    local_git(repo, "update-ref", policy.PROTECTED_REF, head)
    return head


def adopted(repo: Path, base: str, tree: str) -> policy.OwnerState:
    def fields(ticket: str) -> dict[str, Any]:
        recipe = f"{ticket}.recipe.json"
        selected = Recipe.read(policy.committed(repo, base, recipe))
        return {
            "eligibility_digest": ticket_digest(ticket, ENTRIES[ticket]),
            "check_recipe": recipe,
            "check_recipe_digest": selected.identity(),
            "required_checks": list(selected.probes),
            "interface_checks": {UPSTREAM: [PROBES[ticket]]},
            "outside_scope_inputs": {},
        }

    grants = [
        policy.Grant(
            ticket="V1-NUM-99",
            scope="enclosures",
            integration="consumer",
            design_inputs={"design.txt": policy.digest(DESIGN)},
            change_roots=["src/math", "tests/numeric"],
            work_package=None,
            writers=[],
            wheel_required=False,
            **fields("V1-NUM-99"),
        ),
        policy.Grant(
            ticket="V1-TRUST-99",
            scope="synthetic-eligibility",
            integration="none",
            design_inputs={"design.txt": policy.digest(DESIGN)},
            change_roots=["tests/trust"],
            work_package=None,
            eligibility_digest=ticket_digest("V1-TRUST-99", ENTRIES["V1-TRUST-99"]),
        ),
        policy.Grant(
            ticket="V1-STAT-99",
            scope="registry",
            integration="development_writer",
            design_inputs={"design.txt": policy.digest(DESIGN)},
            change_roots=["tests/registry"],
            work_package="STAT-99A",
            writers=[scope.model_copy() for scope in WRITERS],
            wheel_required=True,
            **fields("V1-STAT-99"),
        ),
    ]
    batch = policy.Batch(
        id="fixture-batch",
        sprint=4,
        status="active",
        base_commit=base,
        base_tree=tree,
        dependency_locks={"subject.lock": policy.digest(LOCK)},
        grants=grants,
    )
    return policy.OwnerState(
        format="agent-assure-development-authority/1",
        revision="6.6",
        status="adopted",
        owner="acblabs",
        owner_control_verified=True,
        effective_at=datetime(2027, 1, 1, tzinfo=UTC),
        policy_digest=policy.policy_digest(repo, base),
        isolated_policy_digest=policy.policy_digest(repo, base, isolated=True),
        schema_competence_evidence=None,
        writer_contracts=[],
        accepted_writer_digests=[],
        batches=[batch],
    )


def arguments(repo: Path, head: str, base: str, ticket: str, scope: str) -> list[str]:
    return [
        "check",
        "--repo",
        str(repo),
        "--trusted-head",
        head,
        "--candidate",
        base,
        "--batch",
        "fixture-batch",
        "--ticket",
        ticket,
        "--scope",
        scope,
    ]


def checks(
    path: Path,
    state: policy.OwnerState,
    grant: policy.Grant,
    base: str,
    tree: str,
    passed: bool,
    wheel_digest: str | None = None,
    writer_measurements: dict[str, str] | None = None,
) -> list[str]:
    # The owner-selected CI runner in this test is an entirely local fixture.
    repo = path.parent / "synthetic-repo"
    workflow = ".github/workflows/ci.yml"
    observed = (
        EngineeringCI(
            format="agent-assure-engineering-ci/1",
            authorization_effect="none",
            repository="acblabs/agent-assure",
            event="pull_request",
            commit=base,
            tree=tree,
            workflow_sha=base,
            workflow_ref=f"acblabs/agent-assure/{workflow}@refs/pull/1/merge",
            workflow_file_digest=policy.digest(policy.committed(repo, base, workflow)),
            run_id="1",
            run_attempt="1",
            jobs={"fixture-job": "success", "regressions": "success", "test": "success"},
            checks={"combined_source_ci": "passed"},
        )
        .model_dump_json()
        .encode()
    )
    artifact = path.with_suffix(".engineering.json")
    artifact.write_bytes(observed)
    raw = (
        CheckReport(
            format="agent-assure-development-checks/1",
            policy_digest=state.policy_digest or "",
            ticket=grant.ticket,
            scope=grant.scope,
            work_package=grant.work_package,
            batch="fixture-batch",
            commit=base,
            tree=tree,
            wheel_digest=wheel_digest,
            check_recipe_digest=grant.recipe_binding()[1],
            writer_measurement_digests=writer_measurements or {},
            combined_ci_digest=policy.digest(observed),
            checks={
                "combined_source_ci": "passed",
                **{name: "passed" if passed else "failed" for name in grant.required_checks},
                **({WHEEL_UPLOAD_CHECK: "passed"} if wheel_digest is not None else {}),
            },
        )
        .model_dump_json()
        .encode()
    )
    path.write_bytes(raw)
    return [
        "--checks",
        str(path),
        "--trusted-checks-digest",
        policy.digest(raw),
        "--engineering-ci",
        str(artifact),
    ]


def test_january_7_isolation_integration_and_revocation(
    authority_repo: tuple[Path, str, str], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo, base, tree = authority_repo
    numeric = ["--operation", "isolated"]
    pending = arguments(repo, base, base, "V1-NUM-99", "enclosures")
    assert policy.main(pending + numeric, now=JANUARY_7) == 1
    state = adopted(repo, base, tree)
    head = select(repo, state)
    args = arguments(repo, head, base, "V1-NUM-99", "enclosures")
    trust = arguments(repo, head, base, "V1-TRUST-99", "synthetic-eligibility")
    assert policy.main(args + numeric, now=JANUARY_7) == 0
    integration = args + ["--operation", "integrate"]
    assert policy.main(integration, now=JANUARY_7) == 1
    report = tmp_path / "numeric.json"
    grant = state.batches[0].grants[0]
    # 1/3 is strictly between adjacent millionths. The same lower endpoint is
    # exact for 333333/1000000 but would give a false upper bound for 1/3.
    lower = Fraction(333333, 1000000)
    for upper, expected in ((lower, 1), (Fraction(333334, 1000000), 0)):
        passed = all(lower <= value <= upper for value in (lower, Fraction(1, 3)))
        evidence = checks(report, state, grant, base, tree, passed)
        capsys.readouterr()
        assert policy.main(integration + evidence, now=JANUARY_7) == expected
    output = json.loads(capsys.readouterr().out)
    assert output["trusted_head"] == head
    assert output["check_report_digest"] == policy.digest(report.read_bytes())
    passing = json.loads(report.read_bytes())
    for replacement in (
        {"checks": {"exact-boundaries": "passed"}},
        {"check_recipe_digest": policy.digest(b"different check recipe")},
        {"work_package": "UNRELATED"},
        {
            "writer_measurement_digests": {
                policy.digest(b"unexpected writer"): policy.digest(b"unexpected measurement")
            }
        },
    ):
        changed = json.dumps({**passing, **replacement}).encode()
        report.write_bytes(changed)
        assert (
            policy.main(
                integration
                + [
                    "--checks",
                    str(report),
                    "--trusted-checks-digest",
                    policy.digest(changed),
                    "--engineering-ci",
                    evidence[-1],
                ],
                now=JANUARY_7,
            )
            == 1
        )
    assert policy.main(trust + numeric, now=JANUARY_7) == 0
    assert policy.main(trust + ["--operation", "integrate"] + evidence, now=JANUARY_7) == 1
    # A correctly hashed report still needs the right workflow, all jobs and the same tree.
    ci_path = Path(evidence[-1])
    original_ci = json.loads(ci_path.read_bytes())
    for replacement in (
        {"tree": "e" * 40},
        {"jobs": {"fixture-job": "success"}},
        {"workflow_file_digest": policy.digest(b"weaker CI workflow")},
    ):
        wrong_ci = json.dumps({**original_ci, **replacement}).encode()
        ci_path.write_bytes(wrong_ci)
        wrong_report = json.dumps(
            {**passing, "combined_ci_digest": policy.digest(wrong_ci)}
        ).encode()
        report.write_bytes(wrong_report)
        assert (
            policy.main(
                integration
                + [
                    "--checks",
                    str(report),
                    "--trusted-checks-digest",
                    policy.digest(wrong_report),
                    "--engineering-ci",
                    str(ci_path),
                ],
                now=JANUARY_7,
            )
            == 1
        )
    report.write_bytes(report.read_bytes() + b" ")
    assert policy.main(integration + evidence, now=JANUARY_7) == 1
    evidence = checks(report, state, grant, base, tree, True)
    # Technical evidence is portable only to the same measured source and scope.
    assert (
        policy.main(
            arguments(repo, head, head, grant.ticket, grant.scope)
            + ["--operation", "integrate"]
            + evidence,
            now=JANUARY_7,
        )
        == 1
    )
    state.batches[0].status = "revoked"
    revoked = select(repo, state)
    assert policy.main(integration + evidence, now=JANUARY_7) == 1  # old protected head
    assert (
        policy.main(
            arguments(repo, revoked, base, grant.ticket, grant.scope)
            + ["--operation", "integrate"]
            + evidence,
            now=JANUARY_7,
        )
        == 1
    )
    state.batches[0].status = "active"
    state.status = "revoked"
    revoked_policy = select(repo, state)
    assert (
        policy.main(
            arguments(repo, revoked_policy, base, grant.ticket, grant.scope)
            + ["--operation", "integrate"]
            + evidence,
            now=JANUARY_7,
        )
        == 1
    )


def test_collector_maintenance_preserves_existing_isolated_work(
    authority_repo: tuple[Path, str, str], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo, base, tree = authority_repo
    state = adopted(repo, base, tree)
    grant = state.batches[0].grants[0]
    batches = state.model_dump()["batches"]
    select(repo, state)
    collector = repo / ".github/workflows/engineering-evidence.yml"
    with collector.open("ab") as stream:
        stream.write(b"\n# synthetic collector maintenance\n")
    lock = repo / "requirements.lock"
    lock.write_bytes(lock.read_bytes().replace(b"pyyaml==", b"pyyaml==1!", 1))
    head = commit(repo, "Synthetic collector and integration parser maintenance")
    local_git(repo, "update-ref", policy.PROTECTED_REF, head)

    def request(at: str, operation: str, evidence: list[str] | None = None) -> int:
        args = arguments(repo, at, base, grant.ticket, grant.scope)
        return policy.main(args + ["--operation", operation] + (evidence or []), now=JANUARY_7)

    assert (
        policy.main(["policy-digest", "--repo", str(repo), "--commit", head, "--operation", "both"])
        == 0
    )
    measured = json.loads(capsys.readouterr().out)
    assert measured["isolated_policy_digest"] == state.isolated_policy_digest
    assert measured["policy_digest"] != state.policy_digest
    prior = checks(tmp_path / "prior.json", state, grant, base, tree, True)
    assert request(head, "isolated") == 0
    assert request(head, "integrate", prior) == 1
    # A selection made with only the full digest cannot implicitly opt in to the smaller subject.
    full_only = select(repo, state.model_copy(update={"isolated_policy_digest": None}))
    assert request(full_only, "isolated") == 1

    state.policy_digest = measured["policy_digest"]
    updated = select(repo, state)
    assert request(updated, "integrate", prior) == 1
    current = checks(tmp_path / "current.json", state, grant, base, tree, True)
    assert request(updated, "integrate", current) == 0
    assert request(updated, "isolated") == 0
    assert policy.trusted_state(repo, updated, JANUARY_7).model_dump()["batches"] == batches

    # Shared verifier dependencies remain an explicit owner decision for both operations.
    lock.write_bytes(lock.read_bytes().replace(b"pydantic==", b"pydantic==1!", 1))
    shared_change = commit(repo, "Synthetic core dependency maintenance")
    local_git(repo, "update-ref", policy.PROTECTED_REF, shared_change)
    assert request(shared_change, "isolated") == 1
    assert request(shared_change, "integrate", current) == 1


def test_first_dispatch_requires_explicit_owner_control_confirmation(
    authority_repo: tuple[Path, str, str], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo, base, tree = authority_repo
    state = adopted(repo, base, tree)
    grant = state.batches[0].grants[0]
    evidence = checks(tmp_path / "integration.json", state, grant, base, tree, True)
    unchanged = state.model_dump(mode="json", exclude={"owner_control_verified"})
    for finding, expected in (
        ({}, 1),
        ({"owner_control_verified": False}, 1),
        ({"owner_control_verified": True}, 0),
    ):
        (repo / policy.OWNER_STATE).write_bytes(canonical_bytes({**unchanged, **finding}))
        head = commit(repo, "Synthetic owner control finding")
        local_git(repo, "update-ref", policy.PROTECTED_REF, head)
        args = arguments(repo, head, base, grant.ticket, grant.scope)
        assert policy.main(args + ["--operation", "isolated"], now=JANUARY_7) == expected
        assert (
            policy.main(args + ["--operation", "integrate"] + evidence, now=JANUARY_7) == expected
        )
        if expected == 1:
            assert capsys.readouterr().err.count("has not confirmed control") == 2
    with pytest.raises(ValueError, match="valid boolean"):
        policy.OwnerState.read(canonical_bytes({**unchanged, "owner_control_verified": "true"}))


def test_owner_may_select_isolation_before_an_integration_verifier(
    authority_repo: tuple[Path, str, str],
) -> None:
    repo, base, tree = authority_repo
    state = adopted(repo, base, tree)
    state.policy_digest = None
    head = select(repo, state)
    args = arguments(repo, head, base, "V1-NUM-99", "enclosures")
    assert policy.main(args + ["--operation", "isolated"], now=JANUARY_7) == 0
    with pytest.raises(policy.PolicyError, match="adopted policy differs"):
        policy.trusted_state(repo, head, JANUARY_7)
    state.isolated_policy_digest = None
    with pytest.raises(ValueError, match="adoption requires"):
        policy.OwnerState.read(state.model_dump_json().encode())


def test_writer_requires_pinned_wheel_and_protected_owner_decision(
    authority_repo: tuple[Path, str, str], tmp_path: Path
) -> None:
    repo, base, tree = authority_repo
    state = adopted(repo, base, tree)
    wheel = tmp_path / "synthetic.whl"
    wheel.write_bytes(b"synthetic wheel identity for policy exercise")
    wheel_digest = policy.digest(wheel.read_bytes())
    grant = state.batches[0].grants[2]
    value = {
        "schema_version": "1.0.0rc1",
        "source_commit": base,
        "source_tree": tree,
        "wheel_digest": wheel_digest,
        "verification_result": "passed",
    }
    for field in (
        "dependency_lock_digest",
        "toolchain_digest",
        "schema_bytes_digest",
        "canonical_projection_digest",
        "dependency_graph_digest",
        "compatibility_entry_digest",
        "emitted_record_inventory_digest",
        "verification_evidence_digest",
    ):
        value[field] = policy.digest(field.encode())
    value["dependency_lock_digest"] = policy.digest(
        canonical_bytes(state.batches[0].dependency_locks)
    )
    use = writer.DevelopmentUse(
        ticket=grant.ticket, consumer="statistics.registry", execution_path=grant.scope
    )
    grant.writer_consumer = use.consumer
    options = []
    approved = []
    inventory = {}
    for idx, identity in enumerate(grant.writers):
        raw = json.dumps({**value, **identity.model_dump(exclude={"record_path"})}).encode()
        measurements = tmp_path / f"measurements-{idx}.json"
        measurements.write_bytes(raw)
        record = writer.build_writer_record(writer.WriterMeasurements.read(raw), (use,))
        record_file = tmp_path / f"writer-{idx}.json"
        record_file.write_bytes(record)
        if idx == 0:
            identity.record_path = policy.DIRECTORY + "writer-acceptance.json"
            (repo / identity.record_path).write_bytes(record)
        inventory[identity.measurement_key()] = policy.digest(raw)
        options.append(
            [
                "--writer-record",
                str(record_file),
                "--measurements",
                str(measurements),
                "--trusted-measurements-digest",
                policy.digest(raw),
            ]
        )
        approved.append(writer.writer_record_digest(record))
    inputs = [
        "--operation",
        "integrate-writer",
        "--work-package",
        "STAT-99A",
        "--wheel",
        str(wheel),
        "--consumer",
        use.consumer,
    ] + checks(
        tmp_path / "writer-checks.json", state, grant, base, tree, True, wheel_digest, inventory
    )
    full = inputs + options[0] + options[1]
    without_record = select(repo, state)
    assert (
        policy.main(
            arguments(repo, without_record, base, grant.ticket, grant.scope) + full, now=JANUARY_7
        )
        == 1
    )
    state.schema_competence_evidence = policy.digest(b"synthetic competence evidence")
    state.writer_contracts = [identity.contract_id for identity in grant.writers]
    state.accepted_writer_digests = approved
    head = select(repo, state)
    args = arguments(repo, head, base, grant.ticket, grant.scope)
    assert policy.main(args + full, now=JANUARY_7) == 0
    # Even a trusted report with the expected wheel digest must attest the upload.
    original = Path(full[full.index("--checks") + 1]).read_bytes()
    unobserved = json.loads(original)
    del unobserved["checks"][WHEEL_UPLOAD_CHECK]
    incomplete_path = tmp_path / "unobserved-upload.json"
    incomplete = canonical_bytes(unobserved)
    incomplete_path.write_bytes(incomplete)
    missing_upload = full.copy()
    missing_upload[full.index("--checks") + 1] = str(incomplete_path)
    missing_upload[full.index("--trusted-checks-digest") + 1] = policy.digest(incomplete)
    assert policy.main(args + missing_upload, now=JANUARY_7) == 1
    other_consumer = full.copy()
    other_consumer[other_consumer.index("--consumer") + 1] = "another.registry"
    assert policy.main(args + other_consumer, now=JANUARY_7) == 1
    assert policy.main(args + inputs + options[0], now=JANUARY_7) == 1
    assert policy.main(args + inputs + options[0] * 2, now=JANUARY_7) == 1
    assert policy.main(args + ["--operation", "integrate"] + full[2:], now=JANUARY_7) == 1
    wheel_bytes = wheel.read_bytes()
    wheel.write_bytes(b"different wheel")
    assert policy.main(args + full, now=JANUARY_7) == 1
    wheel.write_bytes(wheel_bytes)
    pinned = grant.writers[0].record_path
    assert pinned is not None
    (repo / pinned).write_bytes(b"{}")
    changed = commit(repo, "Different governed writer record")
    local_git(repo, "update-ref", policy.PROTECTED_REF, changed)
    current = arguments(repo, changed, base, grant.ticket, grant.scope)
    assert policy.main(current + full, now=JANUARY_7) == 1


def test_package_and_interface_eligibility_follow_the_protected_selection(
    authority_repo: tuple[Path, str, str],
) -> None:
    repo, base, tree = authority_repo
    state = adopted(repo, base, tree)
    grant = state.batches[0].grants[2]
    numeric = state.batches[0].grants[0]
    head = select(repo, state)

    def request(at: str, package: str | None) -> int:
        command = arguments(repo, at, base, grant.ticket, grant.scope) + ["--operation", "isolated"]
        if package:
            command += ["--work-package", package]
        return policy.main(command, now=JANUARY_7)

    assert request(head, "STAT-99A") == 0
    assert request(head, None) == 1
    assert request(head, "STAT-99B") == 1
    grant.work_package = "STAT-99B"
    head = select(repo, state)
    assert request(head, "STAT-99B") == 1
    grant.work_package = "STAT-99A"
    grant.interface_checks.clear()
    head = select(repo, state)
    assert request(head, "STAT-99A") == 1
    grant.outside_scope_inputs[UPSTREAM] = (
        "This isolated registry slice consumes only its synthetic fixture."
    )
    head = select(repo, state)
    assert request(head, "STAT-99A") == 0

    registry_file = repo / policy.ELIGIBILITY
    changed = json.loads(registry_file.read_bytes())
    changed["tickets"][grant.ticket]["packages"]["STAT-99A"]["inputs"] = ["INPUT-99A"]
    registry_file.write_bytes(canonical_bytes(changed))
    (repo / "AGENTS.md").write_bytes(b"An editorial clarification.")
    head = commit(repo, "Change one ticket and editorial instructions")
    local_git(repo, "update-ref", policy.PROTECTED_REF, head)
    assert request(head, "STAT-99A") == 1
    assert (
        policy.main(
            arguments(repo, head, base, numeric.ticket, numeric.scope)
            + ["--operation", "isolated"],
            now=JANUARY_7,
        )
        == 0
    )


def test_an_unmerged_topic_cannot_be_used_as_a_shared_baseline(
    authority_repo: tuple[Path, str, str],
) -> None:
    repo, common, _ = authority_repo
    (repo / "ancestor.txt").write_bytes(b"reviewed input")
    topic = commit(repo, "Unlanded topic")
    tree = local_git(repo, "rev-parse", "HEAD^{tree}")
    state = adopted(repo, topic, tree)
    local_git(repo, "checkout", "-q", "--detach", common)
    head = select(repo, state)
    local_git(repo, "merge", "--no-edit", topic)
    merged = local_git(repo, "rev-parse", "HEAD")
    grant = state.batches[0].grants[0]
    op = ["--operation", "isolated"]
    assert (
        policy.main(arguments(repo, head, merged, grant.ticket, grant.scope) + op, now=JANUARY_7)
        == 1
    )
    local_git(repo, "update-ref", policy.PROTECTED_REF, merged)
    assert (
        policy.main(arguments(repo, merged, merged, grant.ticket, grant.scope) + op, now=JANUARY_7)
        == 0
    )


def test_local_preflight_reports_cached_scope_without_granting_authority(
    authority_repo: tuple[Path, str, str], capsys: pytest.CaptureFixture[str]
) -> None:
    repo, base, tree = authority_repo
    command = [
        "preflight",
        "--repo",
        str(repo),
        "--candidate",
        base,
        "--batch",
        "fixture-batch",
        "--ticket",
        "V1-NUM-99",
        "--scope",
        "enclosures",
    ]
    assert policy.main(command, now=JANUARY_7) == 1
    state = adopted(repo, base, tree)
    head = select(repo, state)
    assert policy.main(command, now=JANUARY_7) == 0
    assert json.loads(capsys.readouterr().out) == {
        "authorization_effect": "none",
        "cached_head": head,
        "candidate": base,
        "status": "within_cached_scope",
    }
    isolated = ["--operation", "isolated"]
    check = arguments(repo, head, base, "V1-NUM-99", "enclosures")
    assert policy.main(check + isolated, now=JANUARY_7) == 0
    assert json.loads(capsys.readouterr().out) == {
        "effect": "isolated",
        "ticket": "V1-NUM-99",
        "scope": "enclosures",
        "work_package": None,
        "candidate": base,
        "tree": tree,
        "trusted_head": head,
    }
    invalid_head = "synthetic-invalid-head"
    rejected = arguments(repo, invalid_head, base, "V1-NUM-99", "enclosures")
    assert policy.main(rejected + isolated, now=JANUARY_7) == 1
    rejected_output = capsys.readouterr()
    assert rejected_output.out == ""
    assert invalid_head not in rejected_output.err
    state.batches[0].status = "revoked"
    select(repo, state)
    assert policy.main(command, now=JANUARY_7) == 1
    (repo / policy.OWNER_STATE).write_bytes(b'{"status":')
    malformed = commit(repo, "Malformed state")
    local_git(repo, "update-ref", policy.PROTECTED_REF, malformed)
    assert policy.main(command, now=JANUARY_7) == 1


def test_ordinary_change_areas_allow_new_tests_and_preserve_protected_boundaries(
    authority_repo: tuple[Path, str, str],
) -> None:
    repo, base, tree = authority_repo
    state = adopted(repo, base, tree)
    grant = state.batches[0].grants[0]
    grant.change_roots.append("docs")
    head = select(repo, state)
    test_dir = repo / "tests/numeric"
    test_dir.mkdir(parents=True)
    (test_dir / "novel.py").write_text("# a new file in an approved area\n", encoding="utf-8")
    candidate = commit(repo, "Synthetic ordinary test")
    op = ["--operation", "isolated"]
    assert (
        policy.main(arguments(repo, head, candidate, grant.ticket, grant.scope) + op, now=JANUARY_7)
        == 0
    )
    assert (
        policy.main(
            arguments(repo, head, candidate, "V1-TRUST-99", "synthetic-eligibility") + op,
            now=JANUARY_7,
        )
        == 1
    )
    # Restore the *exact* pre-batch bytes after a newer protected decision.
    # Comparing only the batch-base delta would hide this rollback.
    (repo / policy.OWNER_STATE).write_bytes(policy.committed(repo, base, policy.OWNER_STATE))
    candidate = commit(repo, "Synthetic candidate attempts to change protected input")
    assert (
        policy.main(arguments(repo, head, candidate, grant.ticket, grant.scope) + op, now=JANUARY_7)
        == 1
    )
