"""Regression checks for the workflow lint gate and its scoped exception."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from unittest.mock import Mock

import pytest
import yaml

from scripts.check_actions_workflows import check_workflows

_ROOT = Path(__file__).resolve().parents[3]
_RELEASE = ".github/workflows/release.yml"
_KNOWN = {
    "message": (
        'unexpected key "queue" for "concurrency" section. '
        'expected one of "cancel-in-progress", "group"'
    ),
    "filepath": _RELEASE,
    "line": 4,
    "column": 3,
    "kind": "syntax-check",
    "snippet": "  queue: max\n  ^~~~~~",
    "end_column": 8,
}
_RELEASE_YAML = (
    "name: release\n"
    "concurrency:\n"
    "  group: release\n"
    "  queue: max\n"
    "  cancel-in-progress: false\n"
    "jobs: {}\n"
)


@pytest.fixture
def workflow_repo(tmp_path: Path) -> Path:
    (tmp_path / ".github/workflows").mkdir(parents=True)
    (tmp_path / _RELEASE).write_text(_RELEASE_YAML, encoding="utf-8")
    (tmp_path / ".github/workflows/security.yaml").write_bytes(b"jobs: {}\n")
    (tmp_path / ".github/workflows/workflow-lint.yml").write_bytes(b"jobs: {}\n")
    (tmp_path / ".github/actionlint.yaml").write_bytes(b"candidate-controlled configuration\n")
    return tmp_path


def test_clean_workflow_inventory_uses_supplied_config(
    workflow_repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        config = Path(command[command.index("-config-file") + 1])
        assert config.read_bytes() == b"{}\n"
        assert kwargs["cwd"] == workflow_repo
        assert command[-3:] == [
            ".github/workflows/release.yml",
            ".github/workflows/security.yaml",
            ".github/workflows/workflow-lint.yml",
        ]
        return subprocess.CompletedProcess(command, 0, b"[]\n", b"")

    monkeypatch.setattr("scripts.check_actions_workflows.subprocess.run", Mock(side_effect=run))
    assert check_workflows(workflow_repo, workflow_repo / "actionlint")


@pytest.mark.parametrize(
    ("returncode", "stdout", "stderr", "expected"),
    [
        (1, [_KNOWN], b"", True),
        (1, [_KNOWN, {**_KNOWN, "kind": "expression"}], b"", False),
        (1, [_KNOWN, _KNOWN], b"", False),
        (1, [{**_KNOWN, "filepath": ".github/workflows/security.yaml"}], b"", False),
        (1, [{**_KNOWN, "message": "different syntax error"}], b"", False),
        (0, [_KNOWN], b"", False),
        (2, [_KNOWN], b"", False),
        (1, [_KNOWN], b"another failure\n", False),
        (1, [], b"", False),
        (0, b"unstructured output", b"", False),
    ],
)
def test_only_the_sole_release_queue_diagnostic_is_accepted(
    workflow_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    returncode: int,
    stdout: bytes | list[dict[str, object]],
    stderr: bytes,
    expected: bool,
) -> None:
    data = stdout if isinstance(stdout, bytes) else json.dumps(stdout).encode("utf-8")
    result = subprocess.CompletedProcess([], returncode, data, stderr)
    monkeypatch.setattr("scripts.check_actions_workflows.subprocess.run", Mock(return_value=result))
    assert check_workflows(workflow_repo, workflow_repo / "actionlint") is expected
    captured = capsys.readouterr()
    if expected:
        assert '"kind": "syntax-check"' in captured.out
        assert _RELEASE in captured.out
    else:
        assert captured.err


@pytest.mark.parametrize(
    "release_source",
    [
        _RELEASE_YAML.replace("cancel-in-progress: false", "cancel-in-progress: true"),
        _RELEASE_YAML.replace("queue: max", "queue: single"),
        _RELEASE_YAML.replace("concurrency:", "other:"),
        _RELEASE_YAML.replace(
            "  cancel-in-progress: false\n", "other:\n  cancel-in-progress: false\n"
        ),
    ],
)
def test_release_queue_diagnostic_is_bound_to_the_source(
    workflow_repo: Path, monkeypatch: pytest.MonkeyPatch, release_source: str
) -> None:
    (workflow_repo / _RELEASE).write_text(release_source, encoding="utf-8")
    result = subprocess.CompletedProcess([], 1, json.dumps([_KNOWN]).encode("utf-8"), b"")
    monkeypatch.setattr("scripts.check_actions_workflows.subprocess.run", Mock(return_value=result))
    assert not check_workflows(workflow_repo, workflow_repo / "actionlint")


@pytest.mark.parametrize(
    ("lint_status", "diagnostics", "wrapper_status"),
    [
        (0, [], 0),
        (1, [_KNOWN], 0),
        (1, [_KNOWN, {**_KNOWN, "kind": "expression"}], 1),
    ],
    ids=["clean", "documented-exception", "unexpected-diagnostic"],
)
def test_workflow_lint_cli_propagates_exit_status(
    workflow_repo: Path,
    lint_status: int,
    diagnostics: list[dict[str, object]],
    wrapper_status: int,
) -> None:
    # Run the real entry point in a child process with a platform-independent linter stand-in.
    entry_point = """
import runpy
import subprocess
import sys
from unittest.mock import patch

script, linter, lint_status, diagnostics = sys.argv[1:]
sys.argv = [script, linter]
result = subprocess.CompletedProcess([], int(lint_status), diagnostics.encode("utf-8"), b"")
with patch.object(subprocess, "run", return_value=result):
    runpy.run_path(script, run_name="__main__")
"""
    result = subprocess.run(
        [
            sys.executable,
            "-I",
            "-B",
            "-c",
            entry_point,
            str(_ROOT / "scripts/check_actions_workflows.py"),
            str(workflow_repo / "actionlint"),
            str(lint_status),
            json.dumps(diagnostics),
        ],
        cwd=workflow_repo,
        capture_output=True,
        check=False,
        text=True,
        timeout=30,
    )
    assert result.returncode == wrapper_status, (result.stdout, result.stderr)
    if wrapper_status:
        assert "Actionlint check failed" in result.stderr


def test_workflow_verifies_pinned_actionlint_before_execution() -> None:
    path = _ROOT / ".github/workflows/workflow-lint.yml"
    workflow = yaml.load(path.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)
    assert "pull_request" in workflow["on"]
    assert "pull_request_target" not in workflow["on"]
    assert workflow["permissions"] == {"contents": "read"}
    job = workflow["jobs"]["workflow-lint"]
    checkout, lint = job["steps"]
    for configuration in (job, checkout, lint):
        assert "if" not in configuration and "continue-on-error" not in configuration
    assert checkout["uses"] == "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"
    assert checkout["with"] == {"persist-credentials": "false"}
    assert lint["shell"] == "bash"
    command = lint["run"]
    lines = command.rstrip().splitlines()
    assert lines[0] == "set -euo pipefail"
    assert lines[-1] == 'python3 -I -B scripts/check_actions_workflows.py "$lint_dir/actionlint"'
    assert "/v1.7.12/actionlint_1.7.12_linux_amd64.tar.gz" in command
    assert "8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8" in command
    assert command.index("sha256sum --check") < command.index("tar -xzf")
    assert command.index("tar -xzf") < command.index("scripts/check_actions_workflows.py")
