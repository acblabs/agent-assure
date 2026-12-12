"""Produce scoped engineering observations from a completed GitHub Actions run.

Run from reviewed code on the protected default branch. Candidate objects and
downloaded artifact members are read as data. No candidate process is launched.
"""

from __future__ import annotations

import argparse
import io
import json
import os
import re
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any
from zipfile import BadZipFile, ZipFile

from scripts import v1_development_policy as policy
from scripts.export_engineering_ci import REQUIRED_JOBS
from scripts.v1_development_integration import CheckReport, EngineeringCI
from scripts.v1_development_owner_access import verify_hosted_owner_access
from scripts.v1_development_recipe import Recipe, relative_file, sha
from scripts.v1_development_wire import canonical_bytes, json_object
from scripts.v1_development_writer import WriterMeasurements

WORKFLOW = ".github/workflows/ci.yml"
COLLECTOR = ".github/workflows/engineering-evidence.yml"
REPOSITORY = "acblabs/agent-assure"
PREFIX = f"repos/{REPOSITORY}/actions"
MAX_ARTIFACT = 128 * 1024 * 1024
PROBE_STEP = "Test development dispatch, writer scope and workflow routing"


def api(path: str) -> bytes:
    return subprocess.check_output(["gh", "api", "--hostname", "github.com", path])


def workflow_id(path: str) -> int:
    workflow = json.loads(api(f"{PREFIX}/workflows/{Path(path).name}"))
    identifier = workflow.get("id")
    if workflow.get("path") != path or type(identifier) is not int or identifier <= 0:
        raise ValueError("workflow occurrence has an invalid registered workflow")
    return identifier


def collector_provenance(
    repo: Path, head: str, source_id: str, source_attempt: str
) -> dict[str, str | int]:
    """Bind the running collector, its triggering occurrence and its executable workflow."""
    run_id = os.environ["GITHUB_RUN_ID"]
    attempt = os.environ["GITHUB_RUN_ATTEMPT"]
    workflow_sha = policy.oid(os.environ["GITHUB_WORKFLOW_SHA"])
    workflow_ref = f"{REPOSITORY}/{COLLECTOR}@refs/heads/main"
    if (
        not all(re.fullmatch(r"[1-9][0-9]{0,19}", value) for value in (run_id, attempt))
        or os.environ["GITHUB_EVENT_NAME"] != "workflow_run"
        or os.environ["GITHUB_WORKFLOW_REF"] != workflow_ref
    ):
        raise ValueError("unexpected running collector identity")
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_bytes())
    if (
        event.get("action") != "completed"
        or str(event["workflow_run"]["id"]) != source_id
        or str(event["workflow_run"]["run_attempt"]) != source_attempt
    ):
        raise ValueError("source occurrence differs from the collector's triggering event")
    registered_id = workflow_id(COLLECTOR)
    run = json.loads(api(f"{PREFIX}/runs/{run_id}/attempts/{attempt}"))
    if (
        type(run.get("workflow_id")) is not int
        or run["workflow_id"] != registered_id
        or run["repository"]["full_name"] != REPOSITORY
        or str(run["id"]) != run_id
        or str(run["run_attempt"]) != attempt
        or run["event"] != "workflow_run"
        or run["status"] != "in_progress"
        or run["head_branch"] != "main"
        or run["head_sha"] != workflow_sha
        or run["path"] not in (COLLECTOR, f"{COLLECTOR}@main", f"{COLLECTOR}@refs/heads/main")
    ):
        raise ValueError("native occurrence differs from the executing collector")
    policy.git(repo, "merge-base", "--is-ancestor", workflow_sha, head)
    executed = policy.committed(repo, workflow_sha, COLLECTOR)
    if executed != policy.committed(repo, head, COLLECTOR):
        raise ValueError("executing collector workflow differs from the protected workflow")
    return {
        "source_run_id": source_id,
        "source_run_attempt": source_attempt,
        "collector_run_id": run_id,
        "collector_run_attempt": attempt,
        "collector_workflow_id": registered_id,
        "collector_workflow_ref": workflow_ref,
        "collector_workflow_sha": workflow_sha,
        "collector_workflow_digest": sha(executed),
    }


def attempt_jobs(run_id: str, attempt: str) -> list[dict[str, Any]]:
    pages = json.loads(
        subprocess.check_output(
            [
                "gh",
                "api",
                "--hostname",
                "github.com",
                "--paginate",
                "--slurp",
                f"{PREFIX}/runs/{run_id}/attempts/{attempt}/jobs?per_page=100",
            ]
        )
    )
    rows = [job for page in pages for job in page["jobs"]]
    if not pages or len(rows) != pages[0]["total_count"]:
        raise ValueError("incomplete GitHub job listing")
    return rows


def fetch_artifact(run_id: str, name: str) -> bytes:
    listing = json.loads(api(f"{PREFIX}/runs/{run_id}/artifacts?name={name}"))
    artifacts = listing["artifacts"]
    if listing["total_count"] != 1 or len(artifacts) != 1:
        raise ValueError(f"one exact retained artifact is required: {name}")
    artifact = artifacts[0]
    if (
        artifact["expired"]
        or artifact["name"] != name
        or not 0 < artifact["size_in_bytes"] <= MAX_ARTIFACT
        or str(artifact["workflow_run"]["id"]) != run_id
        or not str(artifact["id"]).isdecimal()
    ):
        raise ValueError("invalid artifact identity, size or retention")
    raw = api(f"{PREFIX}/artifacts/{artifact['id']}/zip")
    if len(raw) > MAX_ARTIFACT or sha(raw) != artifact["digest"]:
        raise ValueError("downloaded artifact differs from GitHub's digest")
    return raw


def member(archive: bytes, name: str, limit: int = MAX_ARTIFACT) -> bytes:
    relative_file(name)
    if len(archive) > MAX_ARTIFACT:
        raise ValueError("artifact exceeds the size limit")
    with ZipFile(io.BytesIO(archive)) as handle:
        matches = [entry for entry in handle.infolist() if entry.filename == name]
        if len(matches) != 1 or matches[0].is_dir() or not 0 < matches[0].file_size <= limit:
            raise ValueError(f"expected one nonempty bounded artifact member: {name}")
        return handle.read(matches[0])


def checked_jobs(jobs: list[dict[str, Any]], run_id: str, attempt: str) -> dict[str, set[str]]:
    """Index only successful native steps on this exact workflow run attempt."""
    successful: dict[str, set[str]] = {}
    for job in jobs:
        if (
            str(job["run_id"]) != run_id
            or str(job.get("run_attempt", attempt)) != attempt
            or job["status"] != "completed"
            or job["conclusion"] != "success"
            or job["name"] in successful
        ):
            raise ValueError("ambiguous, incomplete, failed or mismatched native CI job")
        steps = job["steps"]
        passed = {step["name"] for step in steps if step["conclusion"] == "success"}
        for step in steps:
            if sum(item["name"] == step["name"] for item in steps) > 1:
                passed.discard(step["name"])
        successful[job["name"]] = passed
    if "Retain engineering observations for this run attempt" not in successful.get(
        "engineering checks", set()
    ):
        raise ValueError("the native engineering aggregate did not complete its upload")
    return successful


def source_for_run(repo: Path, head: str, run: dict[str, Any], observation: EngineeringCI) -> str:
    """Match the exact push subject or current PR test-merge against native metadata."""
    subject = policy.oid(observation.commit)
    event = run["event"]
    if (
        type(run.get("workflow_id")) is not int
        or run["workflow_id"] != workflow_id(WORKFLOW)
        or run["repository"]["full_name"] != REPOSITORY
        or run["status"] != "completed"
        or run["conclusion"] != "success"
        or event != observation.event
        or str(run["id"]) != observation.run_id
        or str(run["run_attempt"]) != observation.run_attempt
    ):
        raise ValueError("artifact and native workflow occurrence differ")
    # The API can return a bare workflow path or qualify it with the ref.
    # The event-specific checks below authenticate this same ref independently.
    prefix = f"{REPOSITORY}/{WORKFLOW}@"
    ref = observation.workflow_ref.removeprefix(prefix)
    short = ref.removeprefix("refs/")
    tag_push = event == "push" and observation.workflow_ref.startswith(f"{prefix}refs/tags/")
    if event == "push":
        short = ref.removeprefix("refs/tags/") if tag_push else run["head_branch"]
    if run["path"] not in (WORKFLOW, f"{WORKFLOW}@{ref}", f"{WORKFLOW}@{short}"):
        raise ValueError("workflow attempt path or ref differs from the tested workflow")
    if event == "push":
        if subject != run["head_sha"] or run["head_repository"]["full_name"] != REPOSITORY:
            raise ValueError("push result belongs to a different commit or repository")
        source = subject
        if tag_push:
            # Native runs can omit the short branch name for a tag push.
            if run["head_branch"] not in (None, short, ref):
                raise ValueError("push evidence names another tag")
            policy.git(repo, "check-ref-format", ref)
            source = ref
        elif (
            not isinstance(short, str)
            or not short
            or observation.workflow_ref != f"{prefix}refs/heads/{short}"
        ):
            raise ValueError("push evidence names another branch")
        policy.git(repo, "fetch", "--no-tags", "--no-recurse-submodules", "origin", source)
        if policy.git(repo, "rev-parse", "FETCH_HEAD^{commit}").decode().strip() != subject:
            raise ValueError("pushed ref no longer identifies the tested commit")
    else:
        match = re.fullmatch(
            re.escape(f"{REPOSITORY}/{WORKFLOW}@refs/pull/") + r"([1-9][0-9]*)/merge",
            observation.workflow_ref,
        )
        if match is None:
            raise ValueError("missing PR merge ref")
        pr_number = match[1]
        pr = json.loads(api(f"repos/{REPOSITORY}/pulls/{pr_number}"))
        policy.git(
            repo,
            "fetch",
            "--no-tags",
            "--no-recurse-submodules",
            "origin",
            f"refs/pull/{pr_number}/merge",
        )
        if policy.git(repo, "rev-parse", "FETCH_HEAD").decode().strip() != subject:
            raise ValueError("PR merge result has changed; rerun CI for its current subject")
        parents = policy.git(repo, "show", "-s", "--format=%P", subject).decode().split()
        if (
            pr["base"]["repo"]["full_name"] != REPOSITORY
            or len(parents) != 2
            or parents[1] != pr["head"]["sha"]
            or run["head_sha"] not in (subject, parents[1])
            or pr["head"]["repo"]["full_name"] != run["head_repository"]["full_name"]
        ):
            raise ValueError("native pull request and tested merge parent disagree")
        if run["head_sha"] != subject and not any(
            str(link["number"]) == pr_number
            and link["base"]["sha"] == parents[0]
            and link["head"]["sha"] == parents[1]
            for link in run.get("pull_requests", [])
        ):
            raise ValueError("workflow attempt does not identify the tested PR merge parents")
    if policy.git(repo, "rev-parse", subject + "^{tree}").decode().strip() != observation.tree:
        raise ValueError("CI tree differs from tested source")
    for path in (WORKFLOW, "scripts/export_engineering_ci.py"):
        if policy.committed(repo, subject, path) != policy.committed(repo, head, path):
            raise ValueError("tested workflow or evidence exporter differs from protected version")
    if sha(
        policy.committed(repo, head, WORKFLOW)
    ) != observation.workflow_file_digest or policy.committed(
        repo, observation.workflow_sha, WORKFLOW
    ) != policy.committed(repo, head, WORKFLOW):
        raise ValueError("workflow file or object identity differs")
    return subject


def build_report(
    repo: Path,
    recipe: Recipe,
    grant: policy.Grant,
    batch: policy.Batch,
    policy_digest: str,
    ci_bytes: bytes,
    jobs: dict[str, set[str]],
    inputs: bytes | None,
) -> tuple[CheckReport, dict[str, bytes], bytes | None]:
    ci = EngineeringCI.read(ci_bytes)
    _, recipe_digest = grant.recipe_binding()
    recipe.verify(recipe_digest, grant.required_checks)
    recipe.verify_ci(ci.workflow_file_digest, ci.jobs)
    recipe.verify_workflow(policy.committed(repo, ci.commit, WORKFLOW))
    recipe.verify_references(lambda path: policy.committed(repo, ci.commit, path))
    passed_probes = recipe.verify_probes(jobs)
    expected = sorted((item.writer_ticket, item.writer, item.contract_id) for item in grant.writers)
    if sorted(item.key() for item in recipe.writers) != expected:
        raise ValueError("grant and recipe specify different writer sets")
    archive = inputs or b""
    wheel = member(archive, recipe.wheel_file) if recipe.wheel_file else None
    wheel_digest = sha(wheel) if wheel else None
    if grant.wheel_required and wheel is None:
        raise ValueError("the selected checks require the installed wheel bytes")
    observations = {
        "ci": sha(ci_bytes),
        "recipe": recipe.identity(),
        "native_probes": {key: probe.model_dump() for key, probe in recipe.probes.items()},
        "candidate": ci.commit,
        "tree": ci.tree,
    }
    measurements: dict[str, bytes] = {}
    if recipe.writers:
        assert recipe.inventory_file and recipe.toolchain_file and wheel_digest
        inventory_bytes = member(archive, recipe.inventory_file, 1024 * 1024)
        toolchain = sha(member(archive, recipe.toolchain_file, 1024 * 1024))
        inventory = json_object(inventory_bytes, label="observed writer inventory")
        if inventory != {"writers": [list(item) for item in expected]}:
            raise ValueError("observed emitted writer inventory differs from the complete grant")
        for item in recipe.writers:
            measured = WriterMeasurements(
                writer_ticket=item.writer_ticket,
                writer=item.writer,
                contract_id=item.contract_id,
                schema_version=item.schema_version,
                source_commit=ci.commit,
                source_tree=ci.tree,
                dependency_lock_digest=sha(canonical_bytes(batch.dependency_locks)),
                toolchain_digest=toolchain,
                wheel_digest=wheel_digest,
                schema_bytes_digest=sha(policy.committed(repo, ci.commit, item.schema_file)),
                canonical_projection_digest=sha(member(archive, item.projection_file)),
                dependency_graph_digest=sha(member(archive, item.graph_file)),
                compatibility_entry_digest=sha(
                    policy.committed(repo, ci.commit, item.compatibility_file)
                ),
                emitted_record_inventory_digest=sha(member(archive, item.emissions_file)),
                verification_evidence_digest=sha(
                    canonical_bytes({**observations, "writer_inventory": sha(inventory_bytes)})
                ),
                verification_result="passed",
            )
            measurements[sha(canonical_bytes(list(item.key())))] = canonical_bytes(
                measured.model_dump()
            )
    report = CheckReport(
        format="agent-assure-development-checks/1",
        policy_digest=policy_digest,
        batch=batch.id,
        ticket=grant.ticket,
        scope=grant.scope,
        work_package=grant.work_package,
        commit=ci.commit,
        tree=ci.tree,
        wheel_digest=wheel_digest,
        check_recipe_digest=recipe.identity(),
        combined_ci_digest=sha(ci_bytes),
        checks={"combined_source_ci": "passed", **passed_probes},
        writer_measurement_digests={key: sha(value) for key, value in measurements.items()},
    )
    return report, measurements, wheel


def verify_final_use(
    selection: argparse.Namespace,
    grant: policy.Grant,
    directory: Path,
    report: CheckReport,
    report_digest: str,
    now: datetime,
) -> dict[str, object]:
    """Use the same dispatcher as the CLI with controller-supplied evidence."""
    args = argparse.Namespace(**vars(selection))
    args.operation = "integrate"
    args.checks = directory / "checks.json"
    args.trusted_checks_digest = report_digest
    args.engineering_ci = directory.parent / "engineering-checks.json"
    args.wheel = directory / "installed.whl" if report.wheel_digest else None
    if grant.integration == "consumer":
        return policy.dispatch(args, now=now)
    if grant.integration != "development_writer" or not grant.writer_consumer:
        raise ValueError("writer integration requires a consumer selected in the protected grant")
    args.operation = "integrate-writer"
    args.consumer = grant.writer_consumer
    args.writer_record = []
    args.measurements = []
    args.trusted_measurements_digest = []
    # Inputs for the acceptance verifier are read from the authenticated head.
    # Never publish arbitrary owner-selected file contents as evidence.
    with TemporaryDirectory() as scratch:
        for writer in grant.writers:
            if not writer.record_path:
                raise ValueError("the selected writer has no protected acceptance record path")
            key = writer.measurement_key()
            name = f"{key.split(':')[1]}.json"
            record = Path(scratch) / name
            record.write_bytes(policy.committed(args.repo, args.trusted_head, writer.record_path))
            args.writer_record.append(record)
            args.measurements.append(directory / name)
            args.trusted_measurements_digest.append(report.writer_measurement_digests[key])
        return policy.dispatch(args, now=now)


def collect(repo: Path, output: Path, run_id: str, attempt: str) -> None:
    if not all(re.fullmatch(r"[1-9][0-9]{0,19}", value) for value in (run_id, attempt)):
        raise ValueError("invalid run ID or attempt")
    head = policy.git(repo, "rev-parse", "HEAD").decode().strip()
    tip = policy.git(repo, "rev-parse", policy.PROTECTED_REF).decode().strip()
    if tip != head:
        raise ValueError("execute the protected controller at the fetched default branch tip")
    provenance = collector_provenance(repo, head, run_id, attempt)
    run = json.loads(api(f"{PREFIX}/runs/{run_id}/attempts/{attempt}"))
    ci_name = f"engineering-checks-{run_id}-{attempt}"
    ci_bytes = member(fetch_artifact(run_id, ci_name), "engineering-checks.json", 1024 * 1024)
    ci = EngineeringCI.read(ci_bytes)
    if (ci.run_id, ci.run_attempt) != (run_id, attempt):
        raise ValueError("CI evidence differs from the triggering source occurrence")
    subject = source_for_run(repo, head, run, ci)
    native = attempt_jobs(run_id, attempt)
    jobs = checked_jobs(native, run_id, attempt)
    output.mkdir(exist_ok=False, parents=True)
    (output / "engineering-checks.json").write_bytes(ci_bytes)
    (output / "native-jobs.json").write_bytes(canonical_bytes(native))
    index: dict[str, Any] = {
        "authorization_effect": "none",
        "trusted_head": head,
        "candidate": subject,
        "hosted_provenance": provenance,
        "reports": [],
        "held": [],
    }
    if ci.workflow_ref.startswith(f"{REPOSITORY}/{WORKFLOW}@refs/tags/"):
        index.update(rehearsal="not_applicable_tag_push", source_workflow_ref=ci.workflow_ref)
        (output / "index.json").write_bytes(canonical_bytes(index))
        return
    # Exercise the branch/PR handoff even before an owner selects a batch.
    # This rehearsal only observes the existing engineering test job.
    reference = "scripts/export_engineering_ci.py"
    rehearsal = Recipe.read(
        canonical_bytes(
            {
                "format": "agent-assure-development-recipe/1",
                "workflow_digest": sha(policy.committed(repo, head, WORKFLOW)),
                "expected_jobs": sorted(REQUIRED_JOBS),
                "reference_inputs": {reference: sha(policy.committed(repo, head, reference))},
                "probes": {
                    "rehearsal": {
                        "job": "development-policy",
                        "job_name": "Revision 6.6 development contract checks",
                        "step": PROBE_STEP,
                    }
                },
            }
        )
    )
    fixture_digest = sha(b"synthetic evidence handoff; no owner decision")
    fixture = policy.Grant(
        ticket="FIXTURE",
        scope="handoff",
        work_package=None,
        eligibility_digest=fixture_digest,
        integration="consumer",
        design_inputs=rehearsal.reference_inputs,
        change_roots=["tests"],
        interface_checks={},
        outside_scope_inputs={},
        writers=[],
        check_recipe="synthetic.json",
        check_recipe_digest=rehearsal.identity(),
        required_checks=["rehearsal"],
        wheel_required=False,
    )
    fixture_batch = policy.Batch(
        id="rehearsal",
        sprint=4,
        status="active",
        base_commit=subject,
        base_tree=ci.tree,
        dependency_locks=rehearsal.reference_inputs,
        grants=[fixture],
    )
    example, _, _ = build_report(
        repo, rehearsal, fixture, fixture_batch, fixture_digest, ci_bytes, jobs, None
    )
    (output / "rehearsal.json").write_bytes(canonical_bytes(example.model_dump()))
    index["rehearsal"] = "passed"
    state = policy.OwnerState.read(policy.committed(repo, head, policy.OWNER_STATE))
    if state.status == "adopted":
        now = datetime.now(UTC)
        gate = "owner_authority"
        try:
            verify_hosted_owner_access(repo, head, api)
            if not state.owner_control_verified:
                raise policy.PolicyError(
                    "the owner has not confirmed control of the authorization channel"
                )
            index[gate] = {"status": "verified"}
            gate = "integration_authority"
            state = policy.trusted_state(repo, head, now)
        except (ValueError, KeyError, TypeError, OSError, subprocess.CalledProcessError) as exc:
            index[gate] = {"status": "held", "reason": str(exc)}
            (output / "index.json").write_bytes(canonical_bytes(index))
            return
        index[gate] = {"status": "verified"}
        assert state.policy_digest
        inputs = None
        for batch in state.batches:
            if batch.status != "active":
                continue
            for grant in batch.grants:
                if grant.integration == "none":
                    continue
                args = argparse.Namespace(
                    repo=repo,
                    trusted_head=head,
                    batch=batch.id,
                    ticket=grant.ticket,
                    scope=grant.scope,
                    work_package=grant.work_package,
                    candidate=subject,
                )
                try:
                    policy.check_selected_candidate(
                        repo, head, subject, batch, grant, grant.work_package
                    )
                except policy.PolicyError:
                    # Different source, changed paths or unselected scope: grant no evidence.
                    continue
                try:
                    path, _ = grant.recipe_binding()
                    recipe = Recipe.read(policy.committed(repo, head, path))
                    if recipe.wheel_file and inputs is None:
                        inputs = fetch_artifact(run_id, f"development-inputs-{run_id}-{attempt}")
                    report, measured, wheel = build_report(
                        repo, recipe, grant, batch, state.policy_digest, ci_bytes, jobs, inputs
                    )
                except (ValueError, KeyError, BadZipFile, subprocess.CalledProcessError) as exc:
                    index["held"].append(
                        {
                            "batch": batch.id,
                            "ticket": grant.ticket,
                            "scope": grant.scope,
                            "reason": str(exc),
                        }
                    )
                    continue
                raw = canonical_bytes(report.model_dump())
                directory = output / sha(raw).split(":")[1]
                directory.mkdir()
                (directory / "checks.json").write_bytes(raw)
                for key, data in measured.items():
                    (directory / f"{key.split(':')[1]}.json").write_bytes(data)
                if wheel is not None:
                    (directory / "installed.whl").write_bytes(wheel)
                entry = {
                    "batch": batch.id,
                    "ticket": grant.ticket,
                    "scope": grant.scope,
                    "digest": sha(raw),
                }
                index["reports"].append(entry)
                try:
                    decision = verify_final_use(
                        args, grant, directory, report, entry["digest"], now
                    )
                except (ValueError, KeyError, OSError, subprocess.CalledProcessError) as exc:
                    index["held"].append({**entry, "reason": str(exc)})
                    continue
                decision_bytes = canonical_bytes({**decision, "hosted_provenance": provenance})
                (directory / "decision.json").write_bytes(decision_bytes)
                entry["decision_digest"] = sha(decision_bytes)
    (output / "index.json").write_bytes(canonical_bytes(index))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--attempt", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        collect(Path.cwd(), args.output, args.run_id, args.attempt)
    except (BadZipFile, KeyError, OSError, ValueError, subprocess.CalledProcessError) as exc:
        parser.exit(1, f"engineering observations unavailable: {exc}\n")
