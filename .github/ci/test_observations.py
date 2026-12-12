"""Offline checks for the job inventory and retained source observation."""

import hashlib
import io
import json
import os
import tempfile
import unittest
import warnings
import zipfile
from pathlib import Path
from unittest.mock import patch

import observations as obs

SINGLE = {
    "composite-action-smoke",
    "composite-action-strict-smoke",
    "coverage-gate",
    "schema-immutability",
    "langgraph-smoke",
    "adk-smoke",
    "otel-contract",
    "development-policy",
}
MATRIX = {"test", "dependency-lower-bounds", "coverage-shards", "windows-containment"}
EDGES = ("3.11", "3.14")
SHARDS = ("unit-a", "unit-b1", "unit-b2", "unit-top", "integration")
STEPS = {
    "development-policy": ("Test observation boundaries",),
    "engineering checks": ("Export observations", "Upload observations"),
}
SUCCESS = {"status": "completed", "conclusion": "success"}
SOURCE = b'{"sample":1}\n'


def job(name: str, skipped: str = "") -> dict[str, object]:
    steps = [
        {"name": step, **SUCCESS, "conclusion": "skipped" if step == skipped else "success"}
        for step in STEPS.get(name, ())
    ]
    if name == "coverage-gate":
        steps.append({"name": "Failure only", "status": "completed", "conclusion": "skipped"})
    return {"name": name, **SUCCESS, "steps": steps}


def archive(*names: str) -> bytes:
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as output:
        for name in names:
            output.writestr(name, SOURCE)
    return stream.getvalue()


def digest(blob: bytes) -> str:
    return "sha256:" + hashlib.sha256(blob).hexdigest()


class ObservationTests(unittest.TestCase):
    def test_replay_observes_one_immutable_attempt(self) -> None:
        commit = obs.git("rev-parse", "HEAD")
        env = {
            "GITHUB_REPOSITORY": obs.REPOSITORY,
            "GITHUB_RUN_ID": "101",
            "GITHUB_RUN_ATTEMPT": "3",
            "GITHUB_SHA": commit,
            "GITHUB_WORKFLOW_SHA": commit,
            "GITHUB_EVENT_NAME": "push",
            "GITHUB_REF": obs.MAIN,
            "GITHUB_WORKFLOW_REF": f"{obs.REPOSITORY}/{obs.CI}@{obs.MAIN}",
            "JOB_RESULTS": json.dumps(dict.fromkeys(obs.REQUIRED_JOBS, {"result": "success"})),
        }
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, env, RUNNER_TEMP=tmp):
            obs.export()
            source = (Path(tmp) / "source.json").read_bytes()
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as output:
            output.writestr("source.json", source)
        blob = stream.getvalue()
        identity = {"run_id": 101, "run_attempt": 3, "head_sha": commit}
        jobs = [job(name) | identity for name in sorted(obs.NATIVE_JOBS)]
        run = {
            **SUCCESS,
            **identity,
            "id": 101,
            "event": "push",
            "head_branch": "main",
            "repository": {"full_name": obs.REPOSITORY},
            "head_repository": {"full_name": obs.REPOSITORY},
            "workflow_id": 9,
            "path": f"{obs.CI}@{obs.MAIN}",
        }
        artifact = {
            "id": 17,
            "name": "ci-rehearsal-101-3",
            "expired": False,
            "digest": digest(blob),
            "size_in_bytes": len(blob),
            "workflow_run": {"id": 101, "head_sha": commit},
        }
        responses = {
            "runs/101/attempts/3": run,
            "workflows/ci.yml": {"id": 9},
            "runs/101/attempts/3/jobs?per_page=100": {"total_count": 22, "jobs": jobs},
            "runs/101/artifacts?name=ci-rehearsal-101-3": {
                "total_count": 1,
                "artifacts": [artifact],
            },
        }
        env.update(
            SOURCE_RUN_ID="101",
            SOURCE_ATTEMPT="3",
            GITHUB_RUN_ID="202",
            GITHUB_EVENT_NAME="workflow_run",
            GITHUB_WORKFLOW_REF=f"{obs.REPOSITORY}/{obs.OBSERVER}@{obs.MAIN}",
        )
        with (
            patch.object(obs, "api", side_effect=responses.__getitem__),
            patch.object(obs, "fetch", side_effect={"artifacts/17/zip": blob}.__getitem__),
        ):
            for attempt in (1, 2):
                with (
                    tempfile.TemporaryDirectory() as tmp,
                    patch.dict(os.environ, env, RUNNER_TEMP=tmp, GITHUB_RUN_ATTEMPT=str(attempt)),
                ):
                    obs.observe()
                    index = json.loads((Path(tmp) / "observation/index.json").read_bytes())
                    self.assertEqual(index["source"], json.loads(source))
                    self.assertEqual(index["collector_attempt"], attempt)
                    self.assertEqual(index["decisions"], [])
                    self.assertEqual(index["authorization_effect"], "none")
            with (
                patch.dict(os.environ, env),
                patch.dict(run, workflow_id=99),
                self.assertRaises(ValueError),
            ):
                obs.observe()
            with (
                patch.dict(os.environ, env),
                patch.dict(jobs[0], run_attempt=1),
                self.assertRaises(ValueError),
            ):
                obs.observe()

    def test_exact_dependencies(self) -> None:
        names = SINGLE | MATRIX
        self.assertEqual(obs.REQUIRED_JOBS, names)
        needs = {name: {"result": "success"} for name in names}
        obs.require_success(needs)
        missing = {name: result for name, result in needs.items() if name != "test"}
        for bad in (missing, needs | {"extra": needs["test"]}, missing | {"Test": needs["test"]}):
            with self.assertRaises(ValueError):
                obs.require_success(bad)
        for result in ("skipped", "failure", "cancelled"):
            with self.assertRaises(ValueError):
                obs.require_success(needs | {"test": {"result": result}})

    def test_exact_native_occurrences(self) -> None:
        names = SINGLE | {"engineering checks"}
        names.update(f"test (3.{minor})" for minor in range(11, 15))
        names.update(f"windows-containment ({version})" for version in EDGES)
        names.update(f"dependency lower bounds / Python {version}" for version in EDGES)
        names.update(f"coverage / {shard}" for shard in SHARDS)
        self.assertEqual(obs.NATIVE_JOBS, names)
        jobs = [job(name) for name in sorted(names)]
        obs.verify_jobs(jobs)
        failed = jobs[0] | {"conclusion": "failure"}
        active = jobs[0] | {"status": "in_progress"}
        for replacement in ([], [jobs[1]], [job("ADK-smoke")], [failed], [active]):
            with self.assertRaises(ValueError):
                obs.verify_jobs(replacement + jobs[1:])
        for extra in (jobs[0], job("extra")):
            with self.assertRaises(ValueError):
                obs.verify_jobs([*jobs, extra])
        for required in STEPS.values():
            for step in required:
                with self.subTest(step=step), self.assertRaises(ValueError):
                    obs.verify_jobs([job(item, step) for item in names])

    def test_exact_archive(self) -> None:
        blob = archive("source.json")
        obs.verify_archive(blob, digest(blob), SOURCE)
        with self.assertRaises(ValueError):
            obs.verify_archive(blob, digest(SOURCE), SOURCE)
        with self.assertRaises(ValueError):
            obs.verify_archive(blob, digest(blob), SOURCE.replace(b"1", b"2"))
        with warnings.catch_warnings():
            warnings.filterwarnings("ignore", "Duplicate name", UserWarning)
            duplicate = archive("source.json", "source.json")
        for bad in (duplicate, archive(), archive("Source.json"), archive("source.json", "extra")):
            with self.assertRaises(ValueError):
                obs.verify_archive(bad, digest(bad), SOURCE)
