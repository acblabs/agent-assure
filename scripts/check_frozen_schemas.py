from __future__ import annotations

import argparse
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agent_assure.onboarding.diagnostics import bounded_text  # noqa: E402
from agent_assure.schema.base import SCHEMA_VERSION  # noqa: E402
from agent_assure.schema.export import SchemaExportError, export_json_schemas  # noqa: E402
from agent_assure.schema.v1_base import V1_WRITER_SCHEMA_VERSION  # noqa: E402
from scripts.schema_versions import (  # noqa: E402
    PREVIEW_SCHEMA_DIRECTORY,
    active_schema_dir,
    schema_packaging_failures,
    validate_preview_resources,
)

DEFAULT_SCHEMA_DIR = active_schema_dir()


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv if argv is not None else sys.argv[1:])
    failures = [
        *check_frozen_schema_dir(
            _resolve_path(args.schema_dir), writer_schema_version=args.writer_schema_version
        ),
        *schema_packaging_failures(),
    ]
    if failures:
        for failure in failures:
            print(f"frozen-schemas: {bounded_text(failure)}", file=sys.stderr)
        if args.writer_schema_version == SCHEMA_VERSION:
            print(
                "frozen-schemas: run `make schemas` to refresh the release snapshot",
                file=sys.stderr,
            )
        else:
            print(
                "frozen-schemas: regenerate and review the preview resources and matrix",
                file=sys.stderr,
            )
        return 1
    print(f"frozen-schemas: ok ({_display_path(_resolve_path(args.schema_dir))})")
    return 0


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Verify frozen release schemas match the current schema exporter."
    )
    parser.add_argument(
        "--writer-schema-version",
        choices=(SCHEMA_VERSION, V1_WRITER_SCHEMA_VERSION),
        default=SCHEMA_VERSION,
        help="Exact registered writer version. The default remains the legacy writer.",
    )
    parser.add_argument(
        "--schema-dir",
        type=Path,
        default=None,
        help=(
            "Frozen schema directory to compare. Defaults to the legacy active directory "
            "or schemas/v1.0.0rc1 for the explicit preview writer."
        ),
    )
    args = parser.parse_args(argv)
    if args.schema_dir is None:
        args.schema_dir = (
            DEFAULT_SCHEMA_DIR
            if args.writer_schema_version == SCHEMA_VERSION
            else ROOT / "schemas" / PREVIEW_SCHEMA_DIRECTORY
        )
    return args


def check_frozen_schema_dir(
    schema_dir: Path, *, writer_schema_version: str = SCHEMA_VERSION
) -> list[str]:
    if type(writer_schema_version) is not str or writer_schema_version not in {
        SCHEMA_VERSION,
        V1_WRITER_SCHEMA_VERSION,
    }:
        raise SchemaExportError(
            "unsupported writer schema version; expected an exact registered version"
        )
    if not schema_dir.exists():
        return [f"missing schema directory: {_display_path(schema_dir)}"]
    if not schema_dir.is_dir():
        return [f"schema path is not a directory: {_display_path(schema_dir)}"]

    if writer_schema_version == V1_WRITER_SCHEMA_VERSION:
        # Bind the requested preview directory itself, not a valid sibling.
        schema_dir = schema_dir.absolute()
        if schema_dir.name != PREVIEW_SCHEMA_DIRECTORY:
            return [f"preview frozen directory must be named {PREVIEW_SCHEMA_DIRECTORY}"]
        try:
            validate_preview_resources(schema_dir.parent)
        except (OSError, ValueError) as exc:
            return [f"preview frozen resources invalid: {bounded_text(str(exc))}"]
        return []

    with tempfile.TemporaryDirectory(prefix="agent-assure-frozen-schemas-") as temp:
        expected_dir = Path(temp) / "schemas"
        export_json_schemas(expected_dir, writer_schema_version=writer_schema_version)
        return compare_schema_dirs(expected_dir, schema_dir)


def compare_schema_dirs(expected_dir: Path, actual_dir: Path) -> list[str]:
    expected = _schema_files(expected_dir)
    actual = _schema_files(actual_dir)
    failures: list[str] = []
    for relative_path in sorted(expected - actual):
        failures.append(f"missing frozen schema: {relative_path}")
    for relative_path in sorted(actual - expected):
        failures.append(f"stale frozen schema: {relative_path}")
    for relative_path in sorted(expected & actual):
        expected_path = expected_dir / relative_path
        actual_path = actual_dir / relative_path
        if expected_path.read_bytes() != actual_path.read_bytes():
            failures.append(f"frozen schema drift: {relative_path}")
    return failures


def _schema_files(root: Path) -> set[Path]:
    return {path.relative_to(root) for path in root.rglob("*.schema.json") if path.is_file()}


def _resolve_path(path: Path) -> Path:
    if path.is_absolute():
        return path
    return ROOT / path


def _display_path(path: Path) -> str:
    try:
        candidate = path.relative_to(ROOT)
    except ValueError:
        candidate = path
    return bounded_text(candidate, fallback="<schema-path>")


if __name__ == "__main__":
    raise SystemExit(main())
