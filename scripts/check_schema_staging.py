from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from agent_assure.onboarding.diagnostics import bounded_text, display_path  # noqa: E402
from agent_assure.schema.base import SCHEMA_VERSION  # noqa: E402
from agent_assure.schema.export import SchemaExportError, export_json_schemas  # noqa: E402
from agent_assure.schema.v1_base import V1_WRITER_SCHEMA_VERSION  # noqa: E402

DEFAULT_OUT = ROOT / "schemas" / "unreleased"


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv if argv is not None else sys.argv[1:])
    try:
        written = export_json_schemas(args.out, writer_schema_version=args.writer_schema_version)
    except SchemaExportError as exc:
        print(f"schema-staging: {bounded_text(str(exc))}", file=sys.stderr)
        return 1
    schema_files = tuple(path for path in written if path.name.endswith(".schema.json"))
    if not schema_files:
        print(
            f"schema-staging: no schema files exported to {display_path(args.out)}",
            file=sys.stderr,
        )
        return 1
    print(
        "schema-staging: ok "
        f"({len(schema_files)} schemas exported to {display_path(args.out)}; "
        "drift is not checked)"
    )
    return 0


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Export development JSON Schemas to schemas/unreleased as a smoke check. "
            "This intentionally does not enforce drift for unreleased schemas."
        )
    )
    parser.add_argument(
        "--writer-schema-version",
        choices=(SCHEMA_VERSION, V1_WRITER_SCHEMA_VERSION),
        default=SCHEMA_VERSION,
        help="Exact registered writer version. The default remains the legacy writer.",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help=(
            "Development schema export directory. Defaults to schemas/unreleased for the "
            "legacy writer, or its v1.0.0rc1 child for the explicit preview writer."
        ),
    )
    args = parser.parse_args(argv)
    if args.out is None:
        args.out = (
            DEFAULT_OUT
            if args.writer_schema_version == SCHEMA_VERSION
            else DEFAULT_OUT / f"v{V1_WRITER_SCHEMA_VERSION}"
        )
    return args


if __name__ == "__main__":
    raise SystemExit(main())
