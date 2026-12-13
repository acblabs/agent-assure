"""Verify the evidence used by an authorized development integration."""

from __future__ import annotations

import argparse
import hashlib
from pathlib import Path
from typing import Annotated, Literal

from pydantic import Field

from scripts.v1_development_policy import (
    Batch,
    Digest,
    Grant,
    Name,
    Oid,
    OwnerState,
    PolicyError,
    Record,
    WriterScope,
    committed,
    digest,
)
from scripts.v1_development_recipe import WHEEL_UPLOAD_CHECK, Recipe
from scripts.v1_development_wire import canonical_bytes
from scripts.v1_development_writer import (
    DevelopmentUse,
    WriterMeasurements,
    verify_writer_acceptance,
)


class CheckReport(Record):
    format: Literal["agent-assure-development-checks/1"]
    policy_digest: Digest
    batch: Name
    ticket: Name
    scope: Name
    work_package: Name | None
    commit: Oid
    tree: Oid
    wheel_digest: Digest | None
    check_recipe_digest: Digest
    combined_ci_digest: Digest
    writer_measurement_digests: dict[Digest, Digest]
    checks: dict[Name, Literal["passed", "failed", "unobserved"]]


class EngineeringCI(Record):
    format: Literal["agent-assure-engineering-ci/1"]
    authorization_effect: Literal["none"]
    repository: Literal["acblabs/agent-assure"]
    commit: Oid
    tree: Oid
    event: Literal["push", "pull_request"]
    workflow_ref: str
    workflow_sha: Oid
    workflow_file_digest: Digest
    run_id: Annotated[str, Field(pattern=r"^[1-9][0-9]*$")]
    run_attempt: Annotated[str, Field(pattern=r"^[1-9][0-9]*$")]
    jobs: Annotated[dict[str, Literal["success"]], Field(min_length=1)]
    checks: dict[Literal["combined_source_ci"], Literal["passed"]]


def check_combined_ci(args: argparse.Namespace, report: CheckReport, recipe: Recipe) -> None:
    if args.engineering_ci is None:
        raise PolicyError("combined engineering CI artifact required")
    raw = Path(args.engineering_ci).read_bytes()
    if digest(raw) != report.combined_ci_digest:
        raise PolicyError("combined engineering artifact differs from trusted check report")
    observation = EngineeringCI.read(raw)
    recipe.verify_ci(observation.workflow_file_digest, observation.jobs)
    if (observation.commit, observation.tree) != (report.commit, report.tree):
        raise PolicyError("combined engineering result belongs to another candidate")
    workflow = ".github/workflows/ci.yml"
    repo = Path(args.repo)
    approved = digest(committed(repo, args.trusted_head, workflow))
    observed = digest(committed(repo, observation.workflow_sha, workflow))
    if (
        approved != observed
        or observation.workflow_file_digest != observed
        or not observation.workflow_ref.startswith(f"{observation.repository}/{workflow}@refs/")
        or observation.checks.get("combined_source_ci") != "passed"
    ):
        raise PolicyError("combined engineering result lacks the trusted workflow or pass")


def check_writers(
    args: argparse.Namespace,
    state: OwnerState,
    grant: Grant,
    report: CheckReport,
    locks: dict[str, str],
) -> dict[str, str]:
    if not all(
        (
            args.writer_record,
            args.measurements,
            args.trusted_measurements_digest,
            args.consumer,
            report.wheel_digest,
            state.schema_competence_evidence,
        )
    ):
        raise PolicyError(
            "writer integration requires a scoped issuer, measured wheel and evidence"
        )
    expected = {writer.measurement_key(): writer for writer in grant.writers}
    if report.writer_measurement_digests.keys() != expected.keys():
        raise PolicyError("observed writer inventory differs from the selected scope")
    if not (
        len(args.writer_record)
        == len(args.measurements)
        == len(args.trusted_measurements_digest)
        == len(expected)
    ):
        raise PolicyError("one acceptance and measurement is required for every selected writer")
    lock_digest = digest(canonical_bytes(locks))
    if grant.writer_consumer is not None and grant.writer_consumer != args.consumer:
        raise PolicyError("writer consumer differs from the selected integration")
    use = DevelopmentUse(ticket=args.ticket, consumer=args.consumer, execution_path=args.scope)
    accepted: dict[str, str] = {}
    for path, measured_path, measured_digest in zip(
        args.writer_record, args.measurements, args.trusted_measurements_digest, strict=True
    ):
        raw = Path(measured_path).read_bytes()
        measured = WriterMeasurements.read(raw)
        key = WriterScope(
            writer_ticket=measured.writer_ticket,
            writer=measured.writer,
            contract_id=measured.contract_id,
        ).measurement_key()
        if (
            key in accepted
            or report.writer_measurement_digests.get(key) != measured_digest
            or digest(raw) != measured_digest
        ):
            raise PolicyError("duplicate, unlisted or changed writer measurement")
        if measured.contract_id not in state.writer_contracts:
            raise PolicyError("contract outside the issuer's recorded schema competence scope")
        if measured.dependency_lock_digest != lock_digest:
            raise PolicyError("writer lock manifest differs from the batch's verified locks")
        if (measured.source_commit, measured.source_tree, measured.wheel_digest) != (
            report.commit,
            report.tree,
            report.wheel_digest,
        ):
            raise PolicyError(
                "writer measurement source or wheel differs from integration candidate"
            )
        record = Path(path).read_bytes()
        record_path = expected[key].record_path
        if (
            record_path is not None
            and committed(Path(args.repo), args.trusted_head, record_path) != record
        ):
            raise PolicyError("writer acceptance differs from the selected protected record")
        accepted[key] = verify_writer_acceptance(
            record,
            measured,
            accepted_record_digests=frozenset(state.accepted_writer_digests),
            consumer=use,
            operation="development_integration",
        )
    return accepted


def check_integration(
    args: argparse.Namespace,
    state: OwnerState,
    batch: Batch,
    grant: Grant,
    candidate: str,
    tree: str,
) -> dict[str, object]:
    repo = Path(args.repo)
    decision: dict[str, object] = {}
    expected_operation = {"consumer": "integrate", "development_writer": "integrate-writer"}
    if expected_operation.get(grant.integration) != args.operation:
        raise PolicyError("operation outside the selected integration scope")
    if args.checks is None or args.trusted_checks_digest is None:
        raise PolicyError("trusted CI check evidence required")
    raw = Path(args.checks).read_bytes()
    report_digest = digest(raw)
    if report_digest != args.trusted_checks_digest:
        raise PolicyError("CI report differs from the trusted job output digest")
    report = CheckReport.read(raw)
    bindings = (state.policy_digest, batch.id, grant.ticket, grant.scope, candidate, tree)
    if (
        report.policy_digest,
        report.batch,
        report.ticket,
        report.scope,
        report.commit,
        report.tree,
    ) != bindings:
        raise PolicyError("check evidence belongs to a different policy, scope or candidate")
    recipe_path, recipe_identity = grant.recipe_binding()
    if report.check_recipe_digest != recipe_identity:
        raise PolicyError("evidence was produced with a different check recipe")
    if report.work_package != grant.work_package:
        raise PolicyError("integration evidence belongs to another work package")
    recipe = Recipe.read(committed(repo, args.trusted_head, recipe_path))
    recipe.verify(recipe_identity, grant.required_checks)
    recipe.verify_workflow(committed(repo, args.trusted_head, ".github/workflows/ci.yml"))
    if {w.key() for w in recipe.writers} != {w.key() for w in grant.writers}:
        raise PolicyError("selected writer set differs from the controlled recipe")
    recipe.verify_references(lambda path: committed(repo, candidate, path))
    check_combined_ci(args, report, recipe)
    if {"combined_source_ci", *grant.required_checks} - report.checks.keys() or any(
        outcome != "passed" for outcome in report.checks.values()
    ):
        raise PolicyError("a required interface or affected regression is missing or unpassed")
    if (
        grant.wheel_required
        or recipe.wheel_file is not None
        or args.wheel is not None
        or report.wheel_digest is not None
    ):
        if recipe.wheel_file is None or report.checks.get(WHEEL_UPLOAD_CHECK) != "passed":
            raise PolicyError(
                "installed wheel requires its selected recipe and native upload check"
            )
        if args.wheel is None:
            raise PolicyError("installed wheel bytes required")
        with Path(args.wheel).open("rb") as stream:
            wheel_digest = "sha256:" + hashlib.file_digest(stream, "sha256").hexdigest()
        if wheel_digest != report.wheel_digest:
            raise PolicyError("installed wheel identity mismatch")
    decision["check_report_digest"] = report_digest
    if args.operation == "integrate-writer":
        decision["writer_acceptance_digests"] = check_writers(
            args, state, grant, report, batch.dependency_locks
        )
    elif report.writer_measurement_digests:
        raise PolicyError("writer integration requires a writer grant")
    return decision
