"""Export the CI runner's observations for one engineering workflow run."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from collections.abc import Mapping
from pathlib import Path

REQUIRED_JOBS = frozenset(
    {
        "test",
        "historical-release-gate",
        "dependency-lower-bounds",
        "composite-action-smoke",
        "composite-action-strict-smoke",
        "historical-contract-replay",
        "historical-consumer-replay",
        "historical-reviewed-lane-replay",
        "coverage-shards",
        "coverage-gate",
        "windows-containment",
        "s4-io-windows",
        "schema-immutability",
        "windows-governance",
        "langgraph-smoke",
        "adk-smoke",
        "otel-contract",
        "schema-contracts",
        "development-policy",
    }
)


def export(environment: Mapping[str, str]) -> Path:
    repo = Path(environment["GITHUB_WORKSPACE"])
    commit, tree = subprocess.check_output(
        ["git", "--no-replace-objects", "-C", str(repo), "rev-parse", "HEAD", "HEAD^{tree}"],
        text=True,
    ).splitlines()
    if commit != environment["GITHUB_SHA"]:
        raise ValueError("checkout differs from the workflow run's commit")

    needs = json.loads(environment["ENGINEERING_JOB_RESULTS"])
    results = {name: job["result"] for name, job in needs.items()}
    if set(results) != REQUIRED_JOBS or any(value != "success" for value in results.values()):
        raise ValueError("every required engineering job must have succeeded")
    workflow_ref = environment["GITHUB_WORKFLOW_REF"]
    repository = environment["GITHUB_REPOSITORY"]
    if not workflow_ref.startswith(f"{repository}/.github/workflows/ci.yml@"):
        raise ValueError("unexpected engineering workflow identity")
    workflow_sha = environment["GITHUB_WORKFLOW_SHA"]
    workflow_bytes = subprocess.check_output(
        [
            "git",
            "--no-replace-objects",
            "-C",
            str(repo),
            "cat-file",
            "blob",
            f"{workflow_sha}:.github/workflows/ci.yml",
        ]
    )
    report = {
        "format": "agent-assure-engineering-ci/1",
        "authorization_effect": "none",
        "repository": repository,
        "commit": commit,
        "tree": tree,
        "event": environment["GITHUB_EVENT_NAME"],
        "workflow_ref": workflow_ref,
        "workflow_sha": workflow_sha,
        "workflow_file_digest": "sha256:" + hashlib.sha256(workflow_bytes).hexdigest(),
        "run_id": environment["GITHUB_RUN_ID"],
        "run_attempt": environment["GITHUB_RUN_ATTEMPT"],
        "jobs": results,
        "checks": {"combined_source_ci": "passed"},
    }
    target = Path(environment["RUNNER_TEMP"]) / "engineering-checks.json"
    with target.open("x", encoding="utf-8", newline="\n") as output:
        json.dump(report, output, sort_keys=True, separators=(",", ":"))
        output.write("\n")
    return target


if __name__ == "__main__":
    print(export(os.environ))
