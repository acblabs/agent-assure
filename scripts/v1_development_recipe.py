"""Reproducible technical checks for a selected engineering integration."""

from __future__ import annotations

import argparse
import hashlib
import re
import sys
from collections.abc import Callable, Iterator, Mapping, Sequence
from pathlib import Path
from typing import Annotated, Any, Literal, Self

from pydantic import Field, model_validator

from scripts.v1_development_wire import FrozenStrictModel, canonical_bytes, json_object
from scripts.v1_development_wire import relative_file as relative_file

Digest = Annotated[str, Field(pattern=r"^sha256:[0-9a-f]{64}$")]
Name = Annotated[str, Field(min_length=1, max_length=200)]


def sha(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


class Probe(FrozenStrictModel):
    job: Name
    step: Name
    # Matrix entries have expanded native job names, e.g. "test (3.11)".
    job_name: Name | None = None

    @property
    def native_name(self) -> str:
        return self.job_name or self.job


INSTALLED_WHEEL = Probe(
    job="test",
    job_name="test (3.11)",
    step="Verify a fresh installed development wheel outside the source tree",
)
WHEEL_UPLOAD = Probe(
    job="test", job_name="test (3.11)", step="Retain the wheel used by the installed checks"
)
WHEEL_MEMBER = "installed.whl"
WHEEL_ARTIFACT = "development-inputs-${{ github.run_id }}-${{ github.run_attempt }}"
WHEEL_UPLOAD_CHECK = "installed_wheel_upload"


def workflow_document(raw: bytes) -> dict[Any, Any]:
    # Only the reviewed workflow is parsed. Isolated dispatch needs no YAML dependency.
    import yaml

    class UniqueLoader(yaml.SafeLoader):  # type: ignore[misc]
        def construct_mapping(self, node: Any, deep: bool = False) -> dict[Any, Any]:
            mapping = super().construct_mapping(node, deep=deep)
            if len(mapping) != len(node.value):
                raise ValueError("duplicate workflow key")
            return dict(mapping)

    try:
        workflow = yaml.load(raw, Loader=UniqueLoader)
    except (yaml.YAMLError, RecursionError) as exc:
        raise ValueError("invalid reviewed workflow YAML") from exc
    if not isinstance(workflow, dict) or not isinstance(workflow.get("jobs"), dict):
        raise ValueError("reviewed workflow must declare jobs")
    return dict(workflow)


def _native_names(job_id: str, job: dict[str, Any]) -> dict[str, dict[str, str]]:
    """Support literal single jobs and the single-axis matrices exposed by this workflow."""
    label = job.get("name", job_id)
    if not isinstance(label, str) or "${{" in label:
        raise ValueError(f"unsupported dynamic native job name: {job_id}")
    strategy = job.get("strategy", {})
    if not isinstance(strategy, dict):
        raise ValueError(f"expected static workflow strategy for {job_id}")
    if "matrix" not in strategy:
        return {label: {}}
    matrix = strategy["matrix"]
    if (
        not isinstance(matrix, dict)
        or len(matrix) != 1
        or "include" in matrix
        or "exclude" in matrix
        or "name" in job
    ):
        raise ValueError(f"unsupported native matrix names for {job_id}")
    axis, values = next(iter(matrix.items()))
    if (
        not isinstance(values, list)
        or not values
        or not all(isinstance(value, str) and "${{" not in value for value in values)
    ):
        raise ValueError(f"expected a literal string matrix for {job_id}")
    names = {f"{job_id} ({value})": {axis: value} for value in values}
    if len(names) != len(values):
        raise ValueError(f"ambiguous native matrix names for {job_id}")
    return names


def _can_run(
    step: dict[str, Any], matrix: Mapping[str, str], *, allow_file_guard: bool = False
) -> bool:
    """Resolve the literal conditions used by supported probe steps."""
    condition = step.get("if", True)
    if isinstance(condition, bool):
        return condition
    if not isinstance(condition, str):
        return False
    expression = condition.strip()
    if expression.startswith("${{") and expression.endswith("}}"):
        expression = expression[3:-2].strip()
    if expression in {"true", "success()", "always()"}:
        return True
    if allow_file_guard:
        guard = re.fullmatch(r"hashFiles\('([A-Za-z0-9_./-]+)'\) != ''", expression)
        if guard is not None:
            relative_file(guard[1])
            # File presence only permits the native step to start. The collector
            # still requires the reviewed step to report native success.
            return step.get("continue-on-error", False) is False
    match = re.fullmatch(r"matrix\.([A-Za-z0-9_-]+)\s*(==|!=)\s*'([^']*)'", expression)
    if match is None or match[1] not in matrix:
        return False
    equal = matrix[match[1]].casefold() == match[3].casefold()
    return equal if match[2] == "==" else not equal


class WriterInputs(FrozenStrictModel):
    writer_ticket: Name
    writer: Name
    contract_id: Name
    schema_version: Name
    schema_file: Name
    projection_file: Name
    graph_file: Name
    compatibility_file: Name
    emissions_file: Name
    inventory_probe: Name

    def key(self) -> tuple[str, str, str]:
        return self.writer_ticket, self.writer, self.contract_id


class Recipe(FrozenStrictModel):
    format: Literal["agent-assure-development-recipe/1"]
    workflow_digest: Digest
    expected_jobs: Annotated[list[Name], Field(min_length=1)]
    probes: Annotated[dict[Name, Probe], Field(min_length=1)]
    reference_inputs: Annotated[dict[str, Digest], Field(min_length=1)]
    wheel_file: Name | None = None
    toolchain_file: Name | None = None
    inventory_file: Name | None = None
    writers: list[WriterInputs] = Field(default_factory=list)

    @model_validator(mode="after")
    def coherent(self) -> Self:
        if self.expected_jobs != sorted(set(self.expected_jobs)):
            raise ValueError("expected jobs must be unique and sorted")
        if {"combined_source_ci", WHEEL_UPLOAD_CHECK} & self.probes.keys() or any(
            probe.job not in self.expected_jobs or probe.step.startswith("Source job ")
            for probe in self.probes.values()
        ):
            raise ValueError("probe must name a required job and a distinct technical check")
        if self.writers and (
            not self.wheel_file or not self.inventory_file or not self.toolchain_file
        ):
            raise ValueError(
                "writer recipe requires a measured wheel, toolchain and complete inventory"
            )
        if self.wheel_file is not None and (
            self.wheel_file != WHEEL_MEMBER or INSTALLED_WHEEL not in self.probes.values()
        ):
            raise ValueError("retain installed.whl with the installation probe from test (3.11)")
        keys = [writer.key() for writer in self.writers]
        if keys != sorted(set(keys)):
            raise ValueError("writer identities must be unique and sorted")
        paths = [*self.reference_inputs, self.wheel_file, self.inventory_file, self.toolchain_file]
        for writer in self.writers:
            if writer.inventory_probe not in self.probes:
                raise ValueError("writer inventory must be checked by a named probe")
            paths.extend(
                (
                    writer.schema_file,
                    writer.projection_file,
                    writer.graph_file,
                    writer.compatibility_file,
                    writer.emissions_file,
                )
            )
        for path in paths:
            if path is not None:
                relative_file(path)
        return self

    @classmethod
    def read(cls, raw: bytes) -> Self:
        return cls.model_validate_json(canonical_bytes(json_object(raw, label="check recipe")))

    def identity(self) -> str:
        return sha(b"agent-assure:development-recipe/v1\0" + canonical_bytes(self.model_dump()))

    def verify(self, expected_digest: str, required_checks: Sequence[str]) -> None:
        if self.identity() != expected_digest or set(self.probes) != set(required_checks):
            raise ValueError("selected recipe identity or technical check set differs")

    def verify_ci(self, workflow_digest: str, results: Mapping[str, str]) -> None:
        if self.workflow_digest != workflow_digest or set(self.expected_jobs) != set(results):
            raise ValueError("CI workflow or complete required job set differs from the recipe")
        if any(result != "success" for result in results.values()):
            raise ValueError("a required CI job did not succeed")

    def _required_probes(self) -> Iterator[tuple[str, Probe]]:
        yield from self.probes.items()
        if self.wheel_file is not None:
            yield WHEEL_UPLOAD_CHECK, WHEEL_UPLOAD

    def verify_workflow(self, raw: bytes) -> None:
        if sha(raw) != self.workflow_digest:
            raise ValueError("probe workflow differs from the pinned revision")
        jobs = workflow_document(raw)["jobs"]
        for check, probe in self._required_probes():
            job = jobs.get(probe.job)
            if not isinstance(job, dict) or not isinstance(job.get("steps"), list):
                raise ValueError(f"{check}: job {probe.job} does not expose probe steps")
            steps = [step for step in job["steps"] if isinstance(step, dict)]
            markers = [step for step in steps if step.get("name") == f"Source job {probe.job}"]
            if len(markers) != 1:
                raise ValueError(f"{check}: missing or ambiguous source marker for {probe.job}")
            selected = [step for step in steps if step.get("name") == probe.step]
            if len(selected) != 1 or "${{" in probe.step:
                raise ValueError(f"{check}: expected one literal step named {probe.step!r}")
            choices = _native_names(probe.job, job)
            if probe.native_name not in choices:
                raise ValueError(f"{check}: job_name must be one of {sorted(choices)}")
            matrix = choices[probe.native_name]
            if not (
                _can_run(job, matrix)
                and _can_run(markers[0], matrix)
                and _can_run(selected[0], matrix, allow_file_guard=True)
            ):
                raise ValueError(
                    f"{check}: unsupported or inactive condition for {probe.native_name}"
                )
            if self.wheel_file is not None and probe in (INSTALLED_WHEEL, WHEEL_UPLOAD):
                if any(
                    item.get("continue-on-error", False) is not False for item in (job, selected[0])
                ):
                    raise ValueError("installed wheel checks must propagate failures")
            if self.wheel_file is not None and probe == WHEEL_UPLOAD:
                upload = selected[0]
                settings = upload.get("with", {})
                action = upload.get("uses")
                if (
                    not isinstance(action, str)
                    or not re.fullmatch(r"actions/upload-artifact@[0-9a-f]{40}", action)
                    or not isinstance(settings, dict)
                    or settings.get("name") != WHEEL_ARTIFACT
                    or settings.get("path") != "${{ runner.temp }}/development-inputs/"
                    or settings.get("if-no-files-found") != "error"
                    or settings.get("overwrite", False) is not False
                    or INSTALLED_WHEEL.step
                    not in [step.get("name") for step in steps[: steps.index(upload)]]
                ):
                    raise ValueError(
                        "the selected job must retain the installed wheel for this attempt"
                    )

    def verify_probes(self, native_steps: Mapping[str, set[str]]) -> dict[str, Literal["passed"]]:
        outcomes: dict[str, Literal["passed"]] = {}
        for check, probe in self._required_probes():
            observed = native_steps.get(probe.native_name, set())
            if not {probe.step, f"Source job {probe.job}"} <= observed:
                raise ValueError(f"required native check did not pass: {check}")
            outcomes[check] = "passed"
        return outcomes

    def verify_references(self, read_blob: Callable[[str], bytes]) -> None:
        for path, expected in self.reference_inputs.items():
            if sha(read_blob(path)) != expected:
                raise ValueError(f"pinned technical reference changed: {path}")


def pin_recipe(raw: bytes, repo: Path, commit: str, references: list[str]) -> Recipe:
    """Measure a proposed recipe from one reviewed revision without running its code."""
    from scripts import export_engineering_ci as exporter
    from scripts.v1_development_policy import committed

    fields = json_object(raw, label="recipe")
    if fields.keys() & {"workflow_digest", "expected_jobs", "reference_inputs"}:
        raise ValueError("omit measured fields when preparing a new recipe")
    if not references or len(set(references)) != len(references):
        raise ValueError("specify each technical reference exactly once")
    if (
        committed(repo, commit, "scripts/export_engineering_ci.py")
        != Path(exporter.__file__).read_bytes()
    ):
        raise ValueError("use the reviewed exporter for the selected revision")
    workflow = committed(repo, commit, ".github/workflows/ci.yml")
    fields.setdefault("format", "agent-assure-development-recipe/1")
    fields.update(
        workflow_digest=sha(workflow),
        expected_jobs=sorted(exporter.REQUIRED_JOBS),
        reference_inputs={
            path: sha(committed(repo, commit, relative_file(path))) for path in references
        },
    )
    recipe = Recipe.read(canonical_bytes(fields))
    recipe.verify_workflow(workflow)
    return recipe


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("recipe", type=Path)
    parser.add_argument(
        "--pin-from", metavar="COMMIT", help="measure a proposed recipe using Git blobs"
    )
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    parser.add_argument("--reference", action="append", default=[], metavar="PATH")
    parser.add_argument(
        "--output", type=Path, help="write a new canonical recipe without overwriting"
    )
    args = parser.parse_args(argv)
    try:
        raw = args.recipe.read_bytes()
        if args.pin_from:
            if args.output is None:
                raise ValueError("pinning a recipe requires a new output path")
            recipe = pin_recipe(raw, args.repo, args.pin_from, args.reference)
            with args.output.open("xb") as output:
                output.write(canonical_bytes(recipe.model_dump()))
        else:
            if args.reference or args.output:
                raise ValueError("reference and output options require --pin-from")
            recipe = Recipe.read(raw)
        print(recipe.identity())
    except (OSError, ValueError) as error:
        print(str(error), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
