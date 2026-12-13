"""Protected observation handoff for synthetic grants; candidate files are only Git data."""

import io
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from zipfile import ZipFile

import pytest

from scripts import v1_development_policy as policy
from scripts import v1_development_report as producer
from scripts import v1_development_writer as writer
from scripts.v1_development_integration import EngineeringCI
from scripts.v1_development_recipe import (
    INSTALLED_WHEEL,
    WHEEL_MEMBER,
    WHEEL_UPLOAD,
    WHEEL_UPLOAD_CHECK,
    Recipe,
    sha,
    workflow_document,
)
from scripts.v1_development_recipe import main as recipe_main
from tests.unit.governance import test_v1_development_policy as fixtures

authority_repo = fixtures.authority_repo


def test_recipe_cli_pins_workflow_jobs_and_technical_references(
    authority_repo: tuple[Path, str, str], tmp_path: Path
) -> None:
    repo, base, _ = authority_repo
    source = tmp_path / "probes.json"
    source.write_text(
        json.dumps(
            {
                "probes": {
                    "installed": {
                        "job": "test",
                        "job_name": "test (3.11)",
                        "step": (
                            "Verify a fresh installed development wheel outside the source tree"
                        ),
                    }
                }
            }
        )
    )
    output = tmp_path / "reviewed.json"
    arguments = [
        str(source),
        "--pin-from",
        base,
        "--repo",
        str(repo),
        "--reference",
        "design.txt",
        "--output",
        str(output),
    ]
    assert recipe_main(arguments) == 0
    measured = output.read_bytes()
    recipe = Recipe.read(measured)
    assert set(recipe.expected_jobs) == producer.REQUIRED_JOBS
    assert recipe.reference_inputs == {
        "design.txt": sha(policy.committed(repo, base, "design.txt"))
    }
    assert recipe.workflow_digest == sha(policy.committed(repo, base, ".github/workflows/ci.yml"))
    assert recipe_main([str(output)]) == 0
    assert recipe_main(arguments) == 1
    assert output.read_bytes() == measured


def native_job(name: str, step: str) -> dict:
    return {
        "name": name,
        "status": "completed",
        "conclusion": "success",
        "run_id": 1,
        "run_attempt": 1,
        "steps": [
            {"name": step, "conclusion": "success"},
            {"name": f"Source job {name}", "conclusion": "success"},
        ],
    }


def wheel_job() -> dict:
    job = native_job(INSTALLED_WHEEL.native_name, INSTALLED_WHEEL.step)
    job["steps"] += [
        {"conclusion": "success", "name": "Source job test"},
        {"conclusion": "success", "name": WHEEL_UPLOAD.step},
    ]
    return job


def archive(data: dict[str, bytes]) -> bytes:
    output = io.BytesIO()
    with ZipFile(output, "w") as handle:
        for name, raw in data.items():
            handle.writestr(name, raw)
    return output.getvalue()


def test_protected_consumer_report_round_trip(
    authority_repo: tuple[Path, str, str], tmp_path: Path
) -> None:
    repo, base, tree = authority_repo
    state = fixtures.adopted(repo, base, tree)
    head = fixtures.select(repo, state)
    batch = state.batches[0]
    grant = batch.grants[0]
    recipe = Recipe.read(policy.committed(repo, head, grant.check_recipe))
    path = tmp_path / "report.json"
    evidence = fixtures.checks(path, state, grant, base, tree, True)
    observation = Path(evidence[-1]).read_bytes()
    jobs = producer.checked_jobs(
        [
            native_job(
                "engineering checks", "Retain engineering observations for this run attempt"
            ),
            native_job("fixture-job", "exact-boundaries"),
        ],
        "1",
        "1",
    )
    report, measurements, wheel = producer.build_report(
        repo, recipe, grant, batch, state.policy_digest, observation, jobs, None
    )
    assert measurements == {} and wheel is None
    raw = policy.canonical_bytes(report.model_dump())
    path.write_bytes(raw)
    args = fixtures.arguments(repo, head, base, grant.ticket, grant.scope)
    assert (
        policy.main(
            args
            + [
                "--operation",
                "integrate",
                "--checks",
                str(path),
                "--trusted-checks-digest",
                sha(raw),
                "--engineering-ci",
                evidence[-1],
            ],
            now=fixtures.JANUARY_7,
        )
        == 0
    )
    partial = json.loads(observation)
    partial["jobs"].pop("regressions")
    with pytest.raises(ValueError, match="complete required job set"):
        producer.build_report(
            repo,
            recipe,
            grant,
            batch,
            state.policy_digest,
            json.dumps(partial).encode(),
            jobs,
            None,
        )
    with pytest.raises(ValueError, match="native check"):
        producer.build_report(
            repo, recipe, grant, batch, state.policy_digest, observation, {}, None
        )
    # Formatting a recipe does not change its identity. Changing trusted reference bytes does.
    assert Recipe.read(recipe.model_dump_json(indent=2).encode()).identity() == recipe.identity()
    with pytest.raises(ValueError, match="reference changed"):
        recipe.verify_references(lambda path: b"new threshold")


def test_writer_roster_is_measured_from_candidate_outputs(
    authority_repo: tuple[Path, str, str], tmp_path: Path
) -> None:
    repo, base, tree = authority_repo
    state = fixtures.adopted(repo, base, tree)
    batch, grant = state.batches[0], state.batches[0].grants[-1]
    recipe = Recipe.read(policy.committed(repo, base, grant.check_recipe))
    recipe = recipe.model_copy(
        update={
            "writers": [
                item.model_copy(
                    update={"schema_file": "design.txt", "compatibility_file": "subject.lock"}
                )
                for item in recipe.writers
            ]
        }
    )
    grant.check_recipe_digest = recipe.identity()
    values = {
        WHEEL_MEMBER: b"observed synthetic wheel",
        "projection.json": b"canonical projection",
        "graph.json": b"dependency graph",
        "toolchain.json": b"interpreter and packages",
        "emissions.json": b"full field and emitted file inventory",
        "inventory.json": json.dumps(
            {"writers": [list(item.key()) for item in recipe.writers]}
        ).encode(),
    }
    evidence = fixtures.checks(tmp_path / "report.json", state, grant, base, tree, True)
    ci = Path(evidence[-1]).read_bytes()
    jobs = producer.checked_jobs(
        [
            native_job(
                "engineering checks", "Retain engineering observations for this run attempt"
            ),
            native_job("fixture-job", "schema-roundtrip"),
            wheel_job(),
        ],
        "1",
        "1",
    )
    report, data, wheel = producer.build_report(
        repo, recipe, grant, batch, state.policy_digest, ci, jobs, archive(values)
    )
    assert wheel == values[WHEEL_MEMBER]
    assert report.wheel_digest == sha(values[WHEEL_MEMBER])
    assert report.checks[WHEEL_UPLOAD_CHECK] == "passed"
    # Evidence from a different matrix entry cannot complete the producer's evidence.
    for step in (WHEEL_UPLOAD.step, INSTALLED_WHEEL.step):
        split_jobs = {
            **jobs,
            INSTALLED_WHEEL.native_name: jobs[INSTALLED_WHEEL.native_name] - {step},
            "test (3.12)": {"Source job test", step},
        }
        with pytest.raises(ValueError, match="required native check did not pass"):
            producer.build_report(
                repo, recipe, grant, batch, state.policy_digest, ci, split_jobs, archive(values)
            )
    assert set(report.writer_measurement_digests) == {
        writer.measurement_key() for writer in grant.writers
    }
    for key, raw in data.items():
        assert sha(raw) == report.writer_measurement_digests[key]
        assert json.loads(raw)["toolchain_digest"] == sha(values["toolchain.json"])
    values["inventory.json"] = json.dumps({"writers": [list(recipe.writers[0].key())]}).encode()
    with pytest.raises(ValueError, match="observed emitted writer inventory"):
        producer.build_report(
            repo, recipe, grant, batch, state.policy_digest, ci, jobs, archive(values)
        )


def test_controller_is_read_only_and_never_executes_the_candidate() -> None:
    workflow = workflow_document(
        (policy.ROOT / ".github/workflows/engineering-evidence.yml").read_bytes()
    )
    assert workflow["permissions"] == {
        "actions": "read",
        "contents": "read",
        "pull-requests": "read",
    }
    assert workflow.get("on", workflow.get(True)) == {
        "workflow_run": {"workflows": ["ci"], "types": ["completed"]}
    }
    steps = workflow["jobs"]["observe"]["steps"]
    assert steps[0]["with"] == {"ref": "main", "fetch-depth": 0, "persist-credentials": False}
    commands = [s["run"] for s in steps if "run" in s]
    assert (
        len(commands) == 2
        and commands[0] == "python -m pip install --require-hashes -r requirements.lock"
    )
    assert commands[1].startswith("python -m scripts.v1_development_report --run-id")
    assert len([s for s in steps if "GH_TOKEN" in s.get("env", {})]) == 1
    assert steps[-1]["with"]["name"] == (
        "development-evidence-${{ github.event.workflow_run.id }}-"
        "${{ github.event.workflow_run.run_attempt }}-collector-"
        "${{ github.run_id }}-${{ github.run_attempt }}"
    )
    assert steps[-1]["with"].get("overwrite", False) is False


def test_native_identity_step_and_archive_fail_closed() -> None:
    agg = native_job("engineering checks", "Retain engineering observations for this run attempt")
    with pytest.raises(ValueError, match="mismatched"):
        producer.checked_jobs([agg], "1", "2")
    job = native_job("probe", "check bounds")
    job["steps"][0]["conclusion"] = "skipped"
    assert "check bounds" not in producer.checked_jobs([agg, job], "1", "1")["probe"]
    with pytest.raises(ValueError, match="one nonempty"):
        producer.member(archive({"real": b"data"}), "unlisted")
    with pytest.raises(ValueError, match="literal"):
        producer.member(archive({"real": b"data"}), "../unlisted")


def test_pr_observation_binds_the_actual_merge_and_its_run(
    authority_repo: tuple[Path, str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, base, _ = authority_repo
    fixtures.local_git(repo, "switch", "-c", "feature")
    (repo / "feature.txt").write_text("feature")
    topic = fixtures.commit(repo, "Feature fixture")
    fixtures.local_git(repo, "checkout", "--detach", base)
    (repo / "base.txt").write_text("base")
    protected = fixtures.commit(repo, "Target fixture")
    fixtures.local_git(repo, "merge", "--no-ff", "feature", "-m", "Merge fixture")
    merged = fixtures.local_git(repo, "rev-parse", "HEAD")
    fixtures.local_git(repo, "update-ref", "refs/pull/7/merge", merged)
    fixtures.local_git(repo, "remote", "add", "origin", str(repo))
    repository = {"full_name": producer.REPOSITORY}
    pr = {"base": {"repo": repository}, "head": {"repo": repository, "sha": topic}}
    routes = {
        f"{producer.PREFIX}/workflows/ci.yml": {"id": 54, "path": producer.WORKFLOW},
        f"repos/{producer.REPOSITORY}/pulls/7": pr,
    }
    monkeypatch.setattr(producer, "api", lambda path: json.dumps(routes[path]).encode())
    linked_pr = {"number": 7, "base": {"sha": protected}, "head": {"sha": topic}}
    run = {
        "id": 10,
        "workflow_id": 54,
        "run_attempt": 1,
        "path": producer.WORKFLOW,
        "event": "pull_request",
        "status": "completed",
        "conclusion": "success",
        "repository": repository,
        "head_sha": topic,
        "head_repository": repository,
        "pull_requests": [linked_pr],
    }
    observation = EngineeringCI(
        format="agent-assure-engineering-ci/1",
        authorization_effect="none",
        repository="acblabs/agent-assure",
        commit=merged,
        tree=fixtures.local_git(repo, "rev-parse", "HEAD^{tree}"),
        event="pull_request",
        workflow_ref=f"{producer.REPOSITORY}/{producer.WORKFLOW}@refs/pull/7/merge",
        workflow_sha=merged,
        workflow_file_digest=sha(policy.committed(repo, merged, producer.WORKFLOW)),
        run_id="10",
        run_attempt="1",
        jobs=dict.fromkeys(producer.REQUIRED_JOBS, "success"),
        checks={"combined_source_ci": "passed"},
    )
    for suffix in ("", "@refs/pull/7/merge", "@pull/7/merge"):
        assert (
            producer.source_for_run(
                repo, protected, {**run, "path": producer.WORKFLOW + suffix}, observation
            )
            == merged
        )
    for suffix in ("@refs/heads/main", "@pull/8/merge", "@refs/pull/7/head"):
        with pytest.raises(ValueError, match="path or ref"):
            producer.source_for_run(
                repo, protected, {**run, "path": producer.WORKFLOW + suffix}, observation
            )
    with pytest.raises(ValueError, match="workflow occurrence"):
        producer.source_for_run(repo, protected, {**run, "workflow_id": 55}, observation)
    workflow_record = routes[f"{producer.PREFIX}/workflows/ci.yml"]
    with monkeypatch.context() as invalid_identity:
        invalid_identity.setitem(workflow_record, "path", ".github/workflows/other.yml")
        with pytest.raises(ValueError, match="workflow occurrence"):
            producer.source_for_run(repo, protected, run, observation)
    with pytest.raises(ValueError, match="does not identify"):
        producer.source_for_run(repo, protected, {**run, "pull_requests": []}, observation)
    mismatched = {**linked_pr, "base": {"sha": base}}
    with pytest.raises(ValueError, match="does not identify"):
        producer.source_for_run(
            repo, protected, {**run, "pull_requests": [mismatched]}, observation
        )
    # Some native records identify the tested merge directly.
    assert (
        producer.source_for_run(repo, protected, {**run, "head_sha": merged}, observation) == merged
    )
    fixtures.local_git(repo, "update-ref", "refs/pull/7/merge", topic)
    with pytest.raises(ValueError, match="merge result has changed"):
        producer.source_for_run(repo, protected, run, observation)


def hosted_fixture_selection(repo: Path) -> tuple[policy.OwnerState, str, str]:
    for path in repo.glob("*.recipe.json"):
        data = json.loads(path.read_bytes())
        data["expected_jobs"] = sorted(producer.REQUIRED_JOBS)
        for probe in data["probes"].values():
            if probe == INSTALLED_WHEEL.model_dump():
                continue
            probe.update(
                job="development-policy",
                job_name="Revision 6.6 development contract checks",
                step=producer.PROBE_STEP,
            )
        for item in data.get("writers", []):
            item.update(schema_file="design.txt", compatibility_file="subject.lock")
        path.write_bytes(policy.canonical_bytes(data))
    base = fixtures.commit(repo, "Select synthetic technical probes")
    tree = fixtures.local_git(repo, "rev-parse", "HEAD^{tree}")
    state = fixtures.adopted(repo, base, tree)
    state.effective_at = datetime(2020, 1, 1, tzinfo=UTC)
    selected_writer = state.batches[0].grants[-1]
    selected_writer.writer_consumer = "synthetic.registry"
    selected_writer.writers = [
        item.model_copy(
            update={"record_path": f"docs/governance/v1/revision-6.6/{item.writer}.json"}
        )
        for item in selected_writer.writers
    ]
    state.writer_contracts = [item.contract_id for item in selected_writer.writers]
    state.schema_competence_evidence = sha(b"synthetic owner competence evidence")
    return state, base, tree


def collector_fixture(monkeypatch: pytest.MonkeyPatch, repo: Path) -> dict[str, Any]:
    executing = fixtures.local_git(repo, "rev-parse", "HEAD")
    event = repo.parent / "collector-event.json"
    event.write_text(
        json.dumps({"action": "completed", "workflow_run": {"id": 1, "run_attempt": 1}})
    )
    for key, value in {
        "GITHUB_RUN_ID": "80",
        "GITHUB_RUN_ATTEMPT": "1",
        "GITHUB_EVENT_NAME": "workflow_run",
        "GITHUB_EVENT_PATH": str(event),
        "GITHUB_WORKFLOW_REF": f"{producer.REPOSITORY}/{producer.COLLECTOR}@refs/heads/main",
        "GITHUB_WORKFLOW_SHA": executing,
    }.items():
        monkeypatch.setenv(key, value)
    run = {
        "id": 80,
        "run_attempt": 1,
        "workflow_id": 79,
        "event": "workflow_run",
        "status": "in_progress",
        "path": producer.COLLECTOR,
        "repository": {"full_name": producer.REPOSITORY},
        "head_sha": executing,
        "head_branch": "main",
    }
    return {
        f"{producer.PREFIX}/workflows/engineering-evidence.yml": {
            "id": 79,
            "path": producer.COLLECTOR,
        },
        f"{producer.PREFIX}/runs/80/attempts/1": run,
        f"{producer.PREFIX}/runs/80/attempts/2": {**run, "run_attempt": 2},
    }


def test_collector_requires_its_native_attempt_and_reviewed_workflow(
    authority_repo: tuple[Path, str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, head, _ = authority_repo
    routes = collector_fixture(monkeypatch, repo)
    monkeypatch.setattr(producer, "api", lambda path: json.dumps(routes[path]).encode())
    run = routes[f"{producer.PREFIX}/runs/80/attempts/1"]
    for path in (
        producer.COLLECTOR,
        f"{producer.COLLECTOR}@main",
        f"{producer.COLLECTOR}@refs/heads/main",
    ):
        run["path"] = path
        record = producer.collector_provenance(repo, head, "1", "1")
        assert record["collector_workflow_sha"] == head
        assert record["collector_workflow_digest"] == sha(
            policy.committed(repo, head, producer.COLLECTOR)
        )
    for field, invalid in {
        "path": producer.WORKFLOW,
        "id": 1,
        "run_attempt": 2,
        "workflow_id": 54,
        "head_branch": "topic",
        "head_sha": "a" * 40,
        "event": "push",
        "status": "completed",
        "repository": {"full_name": "another/repo"},
    }.items():
        with monkeypatch.context() as wrong:
            wrong.setitem(run, field, invalid)
            with pytest.raises(ValueError, match="native occurrence"):
                producer.collector_provenance(repo, head, "1", "1")
    with pytest.raises(ValueError, match="triggering event"):
        producer.collector_provenance(repo, head, "1", "2")
    with monkeypatch.context() as wrong:
        wrong.setenv(
            "GITHUB_WORKFLOW_REF", f"{producer.REPOSITORY}/{producer.COLLECTOR}@refs/heads/topic"
        )
        with pytest.raises(ValueError, match="running collector identity"):
            producer.collector_provenance(repo, head, "1", "1")
    with (repo / producer.COLLECTOR).open("ab") as handle:
        handle.write(b"\n# updated controller workflow\n")
    updated = fixtures.commit(repo, "Review new controller workflow")
    with pytest.raises(ValueError, match="differs from the protected workflow"):
        producer.collector_provenance(repo, updated, "1", "1")


def install_push_transport(
    monkeypatch: pytest.MonkeyPatch,
    repo: Path,
    base: str,
    tree: str,
    selected_writer: policy.Grant,
    source_ref: str = "refs/heads/topic",
) -> dict[str, Any]:
    workflow = producer.WORKFLOW
    short_name = source_ref.split("/", 2)[-1]
    ci = EngineeringCI(
        format="agent-assure-engineering-ci/1",
        authorization_effect="none",
        repository=producer.REPOSITORY,
        commit=base,
        tree=tree,
        event="push",
        workflow_ref=f"{producer.REPOSITORY}/{workflow}@{source_ref}",
        workflow_sha=base,
        workflow_file_digest=sha(policy.committed(repo, base, workflow)),
        run_id="1",
        run_attempt="1",
        jobs=dict.fromkeys(producer.REQUIRED_JOBS, "success"),
        checks={"combined_source_ci": "passed"},
    )
    ci_zip = archive({"engineering-checks.json": ci.model_dump_json().encode()})
    inputs_zip = archive(
        {
            WHEEL_MEMBER: b"observed synthetic wheel",
            "projection.json": b"canonical projection",
            "graph.json": b"dependency graph",
            "toolchain.json": b"interpreter and packages",
            "emissions.json": b"emitted inventory",
            "inventory.json": json.dumps(
                {"writers": [list(item.key()) for item in selected_writer.writers]}
            ).encode(),
        }
    )
    run = {
        "id": 1,
        "workflow_id": 54,
        "run_attempt": 1,
        "status": "completed",
        "conclusion": "success",
        "path": f"{workflow}@{short_name}",
        "event": "push",
        "repository": {"full_name": producer.REPOSITORY},
        "head_sha": base,
        "head_repository": {"full_name": producer.REPOSITORY},
        "head_branch": short_name,
    }

    collector_routes = collector_fixture(monkeypatch, repo)

    def transport(path: str) -> bytes:
        if path in collector_routes:
            return json.dumps(collector_routes[path]).encode()
        if path == f"{producer.PREFIX}/workflows/ci.yml":
            return json.dumps({"id": 54, "path": workflow}).encode()
        if path == f"{producer.PREFIX}/runs/1/attempts/1":
            return json.dumps(run).encode()
        for name, identifier, data in (
            ("engineering-checks-1-1", 17, ci_zip),
            ("development-inputs-1-1", 18, inputs_zip),
        ):
            if path.endswith(f"/artifacts/{identifier}/zip"):
                return data
            if not path.endswith(f"/runs/1/artifacts?name={name}"):
                continue
            return json.dumps(
                {
                    "total_count": 1,
                    "artifacts": [
                        {
                            "id": identifier,
                            "expired": False,
                            "name": name,
                            "size_in_bytes": len(data),
                            "workflow_run": {"id": 1},
                            "digest": sha(data),
                        }
                    ],
                }
            ).encode()
        raise AssertionError(f"unexpected route {path}")

    selected = native_job("Revision 6.6 development contract checks", producer.PROBE_STEP)
    selected["steps"].append({"conclusion": "success", "name": "Source job development-policy"})
    native = [
        native_job("engineering checks", "Retain engineering observations for this run attempt"),
        selected,
        wheel_job(),
    ]
    monkeypatch.setattr(producer, "api", transport)
    monkeypatch.setattr(producer, "attempt_jobs", lambda run, attempt: native)
    return run


def test_only_confirmed_tag_pushes_produce_a_neutral_observation(
    authority_repo: tuple[Path, str, str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, _, _ = authority_repo
    state, base, tree = hosted_fixture_selection(repo)
    head = fixtures.select(repo, state)
    grant = state.batches[0].grants[-1]
    fixtures.local_git(repo, "remote", "add", "origin", str(repo))
    monkeypatch.setattr(
        producer, "verify_hosted_owner_access", lambda *_: pytest.fail("tag dispatch")
    )
    for tag, options in (("v1.2", ()), ("release/v1.2", ("-a", "-m", "Release fixture"))):
        fixtures.local_git(repo, "tag", *options, tag, base)
        tag_ref = f"refs/tags/{tag}"
        run = install_push_transport(monkeypatch, repo, base, tree, grant, tag_ref)
        if options:
            run["head_branch"] = None  # GitHub can omit the branch name on a tag push.
            run["path"] = f"{producer.WORKFLOW}@{tag_ref}"
        out = tmp_path / tag
        producer.collect(repo, out, "1", "1")
        index = json.loads((out / "index.json").read_bytes())
        assert index["rehearsal"] == "not_applicable_tag_push"
        assert (
            index["source_workflow_ref"] == f"{producer.REPOSITORY}/{producer.WORKFLOW}@{tag_ref}"
        )
        assert index["authorization_effect"] == "none" and index["candidate"] == base
        assert index["reports"] == index["held"] == [] and "owner_authority" not in index
        assert not (out / "rehearsal.json").exists() and not list(out.rglob("decision.json"))

    run["head_branch"] = "different"
    run["path"] = producer.WORKFLOW
    with pytest.raises(ValueError, match="another tag"):
        producer.collect(repo, tmp_path / "different", "1", "1")
    run["head_branch"] = tag
    fixtures.local_git(repo, "tag", "-f", tag, head)
    with pytest.raises(ValueError, match="no longer identifies"):
        producer.collect(repo, tmp_path / "moved", "1", "1")
    for invalid in ("refs/other/v1.2", "refs/tags/invalid..tag"):
        install_push_transport(monkeypatch, repo, base, tree, grant, invalid)
        with pytest.raises(ValueError, match="another branch|check-ref-format"):
            producer.collect(repo, tmp_path / "invalid", "1", "1")

    # A branch can have the same short name as a tag, even at the same commit.
    fixtures.local_git(repo, "branch", "v1.2", base)
    run = install_push_transport(monkeypatch, repo, base, tree, grant, "refs/heads/v1.2")
    monkeypatch.setattr(producer, "verify_hosted_owner_access", lambda *_: None)
    branch = tmp_path / "branch"
    producer.collect(repo, branch, "1", "1")
    assert json.loads((branch / "index.json").read_bytes())["rehearsal"] == "passed"
    assert list(branch.rglob("decision.json"))
    run.update(path=producer.WORKFLOW, head_branch=None)
    with pytest.raises(ValueError, match="another branch"):
        producer.collect(repo, tmp_path / "unknown-branch", "1", "1")


def test_native_push_handoff_isolates_scopes(
    authority_repo: tuple[Path, str, str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The network and hosted access-control service are the only test doubles.
    repo, _, _ = authority_repo
    state, base, tree = hosted_fixture_selection(repo)
    state.isolated_policy_digest = sha(b"superseded isolated policy")
    selected_writer = state.batches[0].grants[-1]
    head = fixtures.select(repo, state)
    numeric = state.batches[0].grants[0]
    isolated = fixtures.arguments(repo, head, base, numeric.ticket, numeric.scope)
    assert policy.main([*isolated, "--operation", "isolated"], now=fixtures.JANUARY_7) == 1
    fixtures.local_git(repo, "remote", "add", "origin", str(repo))
    run = install_push_transport(monkeypatch, repo, base, tree, selected_writer)
    monkeypatch.setattr(producer, "verify_hosted_owner_access", lambda repo, head, api: None)
    out = tmp_path / "out"
    producer.collect(repo, out, "1", "1")
    index = json.loads((out / "index.json").read_bytes())
    assert index["authorization_effect"] == "none" and index["rehearsal"] == "passed"
    assert index["trusted_head"] == head and index["candidate"] == base
    provenance = index["hosted_provenance"]
    assert provenance == {
        "source_run_id": "1",
        "source_run_attempt": "1",
        "collector_run_id": "80",
        "collector_run_attempt": "1",
        "collector_workflow_id": 79,
        "collector_workflow_ref": f"{producer.REPOSITORY}/{producer.COLLECTOR}@refs/heads/main",
        "collector_workflow_sha": head,
        "collector_workflow_digest": sha(policy.committed(repo, head, producer.COLLECTOR)),
    }
    assert [item["ticket"] for item in index["held"]] == ["V1-STAT-99"]
    report, writer_entry = index["reports"]
    assert "decision_digest" not in writer_entry
    measured = out / report["digest"].split(":")[1] / "checks.json"
    assert sha(measured.read_bytes()) == report["digest"]
    decision = measured.with_name("decision.json").read_bytes()
    assert sha(decision) == report["decision_digest"]
    assert json.loads(decision) == {
        "effect": "integrate",
        "ticket": report["ticket"],
        "scope": report["scope"],
        "work_package": None,
        "candidate": base,
        "tree": tree,
        "trusted_head": head,
        "check_report_digest": report["digest"],
        "hosted_provenance": provenance,
    }
    assert (out / "rehearsal.json").is_file()
    # A later protected acceptance of the same immutable push requires no rebuild.
    uses = (
        writer.DevelopmentUse(
            ticket=selected_writer.ticket,
            consumer="synthetic.registry",
            execution_path=selected_writer.scope,
        ),
    )
    writer_dir = out / writer_entry["digest"].split(":")[1]
    for item in selected_writer.writers:
        observation = writer.WriterMeasurements.read(
            (writer_dir / f"{item.measurement_key()[7:]}.json").read_bytes()
        )
        record = writer.build_writer_record(observation, uses)
        assert item.record_path
        (repo / item.record_path).write_bytes(record)
        state.accepted_writer_digests.append(writer.writer_record_digest(record))
    accepted_head = fixtures.select(repo, state)
    replay = tmp_path / "accepted"
    run["path"] = f"{producer.WORKFLOW}@refs/heads/topic"
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "2")
    producer.collect(repo, replay, "1", "1")
    accepted = json.loads((replay / "index.json").read_bytes())
    assert accepted["held"] == [] and accepted["owner_authority"]["status"] == "verified"
    _, writer_entry2 = accepted["reports"]
    assert writer_entry2["digest"] == writer_entry["digest"]
    writer_decision = (replay / writer_dir.name / "decision.json").read_bytes()
    assert sha(writer_decision) == writer_entry2["decision_digest"]
    result = json.loads(writer_decision)
    assert accepted["hosted_provenance"] == {**provenance, "collector_run_attempt": "2"}
    assert result["hosted_provenance"] == accepted["hosted_provenance"]
    assert result["effect"] == "integrate-writer" and result["candidate"] == base
    assert result["trusted_head"] == accepted_head and result["tree"] == tree
    assert result["check_report_digest"] == writer_entry["digest"]
    assert set(result["writer_acceptance_digests"].values()) == set(state.accepted_writer_digests)

    def deny_access(repo, head, api):
        raise ValueError("owner merge evidence unavailable")

    denied = tmp_path / "denied"
    with monkeypatch.context() as unavailable:
        unavailable.setattr(producer, "verify_hosted_owner_access", deny_access)
        producer.collect(repo, denied, "1", "1")
    held = json.loads((denied / "index.json").read_bytes())
    assert held["rehearsal"] == "passed" and held["reports"] == []
    assert held["owner_authority"] == {
        "status": "held",
        "reason": "owner merge evidence unavailable",
    }
    assert not list(denied.rglob("decision.json"))
    # A native owner merge alone cannot establish the recorded custody finding.
    state.owner_control_verified = False
    fixtures.select(repo, state)
    unconfirmed = tmp_path / "unconfirmed"
    producer.collect(repo, unconfirmed, "1", "1")
    held = json.loads((unconfirmed / "index.json").read_bytes())
    assert held["owner_authority"]["status"] == "held"
    assert "owner has not confirmed" in held["owner_authority"]["reason"]
    assert "integration_authority" not in held and held["reports"] == []
    proposed = policy.OwnerState.read(policy.committed(repo, base, policy.OWNER_STATE))
    assert proposed.status == "proposed" and not proposed.batches
    fixtures.select(repo, proposed)
    rehearsal = tmp_path / "proposed"
    producer.collect(repo, rehearsal, "1", "1")
    pending = json.loads((rehearsal / "index.json").read_bytes())
    assert pending["rehearsal"] == "passed" and pending["authorization_effect"] == "none"
    assert pending["reports"] == pending["held"] == [] and "owner_authority" not in pending
    assert not list(rehearsal.rglob("decision.json"))
    run["path"] = f"{producer.WORKFLOW}@refs/heads/another"
    with pytest.raises(ValueError, match="path or ref"):
        producer.collect(repo, tmp_path / "wrong-ref", "1", "1")
    # A fresh native occurrence for another source cannot attest this same archive.
    run["path"] = producer.WORKFLOW
    run["head_sha"] = head
    with pytest.raises(ValueError, match="different commit"):
        producer.collect(repo, tmp_path / "wrong", "1", "1")


@pytest.mark.parametrize("integration_digest", [None, sha(b"superseded integration policy")])
def test_missing_integration_authority_preserves_rehearsal_and_isolated_dispatch(
    authority_repo: tuple[Path, str, str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    integration_digest: str | None,
) -> None:
    repo, _, _ = authority_repo
    state, base, tree = hosted_fixture_selection(repo)
    state.policy_digest = integration_digest
    head = fixtures.select(repo, state)
    fixtures.local_git(repo, "remote", "add", "origin", str(repo))
    install_push_transport(monkeypatch, repo, base, tree, state.batches[0].grants[-1])
    monkeypatch.setattr(producer, "verify_hosted_owner_access", lambda repo, head, api: None)
    output = tmp_path / "observed"
    producer.collect(repo, output, "1", "1")
    index = json.loads((output / "index.json").read_bytes())
    assert index["authorization_effect"] == "none" and index["rehearsal"] == "passed"
    assert index["owner_authority"]["status"] == "verified"
    assert index["integration_authority"]["status"] == "held"
    assert index["reports"] == [] and not list(output.rglob("decision.json"))
    grant = state.batches[0].grants[0]
    selected = fixtures.arguments(repo, head, base, grant.ticket, grant.scope)
    assert policy.main([*selected, "--operation", "isolated"], now=fixtures.JANUARY_7) == 0
