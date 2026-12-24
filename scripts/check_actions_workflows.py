"""Run pinned Actionlint over the workflow inventory with one documented exception."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

_RELEASE_WORKFLOW = ".github/workflows/release.yml"
_RELEASE_QUEUE_MESSAGE = (
    'unexpected key "queue" for "concurrency" section. '
    'expected one of "cancel-in-progress", "group"'
)
_RELEASE_QUEUE_LINE = "  queue: max"


def _is_release_queue_diagnostic(repo: Path, diagnostic: object) -> bool:
    if not isinstance(diagnostic, dict):
        return False
    line = diagnostic.get("line")
    if type(line) is not int or diagnostic != {
        "message": _RELEASE_QUEUE_MESSAGE,
        "filepath": _RELEASE_WORKFLOW,
        "line": line,
        "column": 3,
        "kind": "syntax-check",
        "snippet": f"{_RELEASE_QUEUE_LINE}\n  ^~~~~~",
        "end_column": 8,
    }:
        return False

    # Actionlint v1.7.12 does not recognize this workflow syntax. GitHub allows queue: max
    # with cancel-in-progress: false. Check that this exact key sits in the
    # top-level concurrency map before accepting the diagnostic.
    lines = (repo / _RELEASE_WORKFLOW).read_text(encoding="utf-8").splitlines()
    concurrency = [index for index, text in enumerate(lines) if text == "concurrency:"]
    if len(concurrency) != 1:
        return False
    start = concurrency[0]
    end = next(
        (
            index
            for index, text in enumerate(lines[start + 1 :], start=start + 1)
            if text and not text[0].isspace() and not text.startswith("#")
        ),
        len(lines),
    )
    return (
        start < line - 1 < end
        and lines[line - 1] == _RELEASE_QUEUE_LINE
        and "  cancel-in-progress: false" in lines[start + 1 : end]
    )


def check_workflows(repo: Path, actionlint: Path) -> bool:
    workflows = sorted(
        path for path in (repo / ".github/workflows").iterdir() if path.suffix in {".yml", ".yaml"}
    )
    if not workflows or any(path.is_symlink() or not path.is_file() for path in workflows):
        raise ValueError("expected a nonempty inventory of regular workflow files")

    # Supply our own configuration so repository-side paths.*.ignore entries
    # cannot suppress diagnostics.
    with tempfile.TemporaryDirectory(prefix="actionlint-config-") as temporary:
        config = Path(temporary) / "actionlint.yaml"
        config.write_bytes(b"{}\n")
        result = subprocess.run(
            [
                str(actionlint.resolve()),
                "-config-file",
                str(config.resolve()),
                "-shellcheck=",
                "-pyflakes=",
                "-format",
                "{{json .}}",
                *(path.relative_to(repo).as_posix() for path in workflows),
            ],
            cwd=repo,
            capture_output=True,
            check=False,
        )
    try:
        diagnostics = json.loads(result.stdout)
    except ValueError:
        print(f"Invalid Actionlint output: {result.stdout!r}", file=sys.stderr)
        diagnostics = None
    if diagnostics:
        print(f"Actionlint diagnostics: {json.dumps(diagnostics, ensure_ascii=True)}")
    if result.stderr:
        print(f"Actionlint stderr: {result.stderr!r}", file=sys.stderr)
        return False
    if result.returncode == 0 and diagnostics == []:
        print(f"Actionlint checked {len(workflows)} workflows.")
        return True
    if (
        result.returncode == 1
        and isinstance(diagnostics, list)
        and len(diagnostics) == 1
        and _is_release_queue_diagnostic(repo, diagnostics[0])
    ):
        print(f"Actionlint checked {len(workflows)} workflows. Documented release queue accepted.")
        return True
    print(f"Actionlint check failed (exit {result.returncode}).", file=sys.stderr)
    return False


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("actionlint", type=Path, help="Path to the verified Actionlint binary")
    args = parser.parse_args()
    try:
        return 0 if check_workflows(Path.cwd(), args.actionlint) else 1
    except (OSError, ValueError) as exc:
        print(f"Actionlint check failed: {str(exc)!r}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
