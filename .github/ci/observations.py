"""Observe CI transport on main. This format can never issue an authorization."""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import stat
import subprocess
import zipfile
from pathlib import Path
from typing import Any

REPOSITORY = "acblabs/agent-assure"
CI = ".github/workflows/ci.yml"
OBSERVER = ".github/workflows/engineering-evidence.yml"
MAIN = "refs/heads/main"
SINGLE = frozenset(
    {
        "composite-action-smoke",
        "composite-action-strict-smoke",
        "coverage-gate",
        "schema-immutability",
        "langgraph-smoke",
        "adk-smoke",
        "otel-contract",
        "development-policy",
    }
)
REQUIRED_JOBS = SINGLE | {
    "test",
    "dependency-lower-bounds",
    "coverage-shards",
    "windows-containment",
}
NATIVE_JOBS = SINGLE | {
    *(f"test (3.{minor})" for minor in range(11, 15)),
    *(f"dependency lower bounds / Python {v}" for v in ("3.11", "3.14")),
    *(f"windows-containment ({v})" for v in ("3.11", "3.14")),
    *(f"coverage / {s}" for s in ("unit-a", "unit-b1", "unit-b2", "unit-top", "integration")),
    "engineering checks",
}
LIMIT = 65536


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def require_success(needs: dict[str, dict[str, str]]) -> None:
    require(set(needs) == REQUIRED_JOBS, "unexpected CI inventory")
    require(all(job.get("result") == "success" for job in needs.values()), "incomplete CI")


def verify_jobs(jobs: list[dict[str, Any]]) -> None:
    by_name = {job["name"]: job for job in jobs}
    require(len(jobs) == len(by_name) and set(by_name) == NATIVE_JOBS, "unexpected native jobs")
    for job in jobs:
        require(job["status"] == "completed" and job["conclusion"] == "success", "job failed")
    for name, step in (
        ("development-policy", "Test observation boundaries"),
        ("engineering checks", "Export observations"),
        ("engineering checks", "Upload observations"),
    ):
        matches = [s for s in by_name[name]["steps"] if s["name"] == step]
        require(len(matches) == 1, "missing or repeated observation step")
        require(
            matches[0]["status"] == "completed" and matches[0]["conclusion"] == "success",
            "incomplete observation step",
        )


def sha(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def verify_archive(blob: bytes, digest: str, expected: bytes) -> None:
    require(len(blob) <= LIMIT and sha(blob) == digest, "artifact digest or size mismatch")
    with zipfile.ZipFile(io.BytesIO(blob)) as archive:
        require(archive.namelist() == ["source.json"], "unexpected archive members")
        member = archive.infolist()[0]
        require(
            member.file_size == len(expected) <= LIMIT
            and stat.S_IFMT(member.external_attr >> 16) in (0, stat.S_IFREG),
            "unexpected member type or size",
        )
        # Compare the exact canonical bytes. Never extract or interpret uploaded content.
        require(archive.read(member) == expected, "source report mismatch")


def git(*args: str) -> str:
    return subprocess.check_output(["git", "--no-replace-objects", *args], text=True).strip()


def encode(value: object) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def source(run: int, attempt: int, commit: str, event: str, ref: str) -> bytes:
    require(re.fullmatch("[0-9a-f]{40}", commit) is not None, "invalid source commit")
    return encode(
        {
            "format": "ci-rehearsal/v1",
            "authorization_effect": "none",
            "repository": os.environ["GITHUB_REPOSITORY"],
            "event": event,
            "ref": ref,
            "run_id": run,
            "attempt": attempt,
            "commit": commit,
            "tree": git("rev-parse", commit + "^{tree}"),
            "workflow": CI,
            "workflow_blob": git("rev-parse", f"{commit}:{CI}"),
            "jobs": dict.fromkeys(REQUIRED_JOBS, "success"),
        }
    )


def export() -> None:
    env = os.environ
    require_success(json.loads(env["JOB_RESULTS"]))
    commit = git("rev-parse", "HEAD")
    require(commit == env["GITHUB_SHA"] == env["GITHUB_WORKFLOW_SHA"], "wrong source checkout")
    ref = env["GITHUB_REF"]
    require(env["GITHUB_WORKFLOW_REF"] == f"{env['GITHUB_REPOSITORY']}/{CI}@{ref}", "wrong CI")
    report = source(
        int(env["GITHUB_RUN_ID"]),
        int(env["GITHUB_RUN_ATTEMPT"]),
        commit,
        env["GITHUB_EVENT_NAME"],
        ref,
    )
    with (Path(env["RUNNER_TEMP"]) / "source.json").open("xb") as out:
        out.write(report)


def fetch(endpoint: str) -> bytes:
    return subprocess.check_output(
        ["gh", "api", f"repos/{REPOSITORY}/actions/{endpoint}"], timeout=60
    )


def api(endpoint: str) -> dict[str, Any]:
    result = json.loads(fetch(endpoint))
    require(isinstance(result, dict), "invalid API response")
    return dict(result)


def observe() -> None:
    env = os.environ
    controller = git("rev-parse", "HEAD")
    require(
        env["GITHUB_REPOSITORY"] == REPOSITORY
        and env["GITHUB_EVENT_NAME"] == "workflow_run"
        and env["GITHUB_WORKFLOW_REF"] == f"{REPOSITORY}/{OBSERVER}@{MAIN}"
        and controller == env["GITHUB_WORKFLOW_SHA"],
        "wrong observer",
    )
    run, attempt = int(env["SOURCE_RUN_ID"]), int(env["SOURCE_ATTEMPT"])
    route = f"runs/{run}/attempts/{attempt}"
    record = api(route)
    require(
        record["id"] == run
        and record["run_attempt"] == attempt
        and record["repository"]["full_name"] == REPOSITORY
        and record["head_repository"]["full_name"] == REPOSITORY
        and record["event"] == "push"
        and record["head_branch"] == "main"
        and record["status"] == "completed"
        and record["conclusion"] == "success"
        and record["path"] in (CI, f"{CI}@{MAIN}")
        and record["workflow_id"] == api("workflows/ci.yml")["id"],
        "unexpected source attempt",
    )
    commit = record["head_sha"]
    expected = source(run, attempt, commit, "push", MAIN)
    git("merge-base", "--is-ancestor", commit, controller)
    git("diff", "--exit-code", "--quiet", commit, controller, "--", CI, OBSERVER, ".github/ci")
    jobs = api(f"{route}/jobs?per_page=100")
    require(jobs["total_count"] == len(jobs["jobs"]), "incomplete job inventory")
    require(
        all(
            job["run_id"] == run and job["run_attempt"] == attempt and job["head_sha"] == commit
            for job in jobs["jobs"]
        ),
        "job belongs to another source attempt",
    )
    verify_jobs(jobs["jobs"])
    name = f"ci-rehearsal-{run}-{attempt}"
    entries = api(f"runs/{run}/artifacts?name={name}")
    require(entries["total_count"] == len(entries["artifacts"]) == 1, "ambiguous artifact")
    item = entries["artifacts"][0]
    require(
        item["name"] == name
        and item["expired"] is False
        and 0 < item["size_in_bytes"] <= LIMIT
        and item["workflow_run"]["id"] == run
        and item["workflow_run"]["head_sha"] == commit,
        "wrong artifact origin or size",
    )
    artifact_id = int(item["id"])
    blob = fetch(f"artifacts/{artifact_id}/zip")
    require(len(blob) == item["size_in_bytes"], "incomplete artifact")
    verify_archive(blob, item["digest"], expected)
    index = {
        "format": "ci-observation/v1",
        "authorization_effect": "none",
        "decisions": [],
        "source": json.loads(expected),
        "source_artifact_id": artifact_id,
        "source_archive_digest": sha(blob),
        "collector_commit": controller,
        "collector_run_id": int(env["GITHUB_RUN_ID"]),
        "collector_attempt": int(env["GITHUB_RUN_ATTEMPT"]),
        "native_jobs": sorted(NATIVE_JOBS),
    }
    output = Path(env["RUNNER_TEMP"]) / "observation"
    output.mkdir()
    (output / "index.json").write_bytes(encode(index))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("export", "observe"))
    if parser.parse_args().command == "export":
        export()
    else:
        observe()
