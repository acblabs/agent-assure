from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import stat
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_ROOT = ROOT / "schemas"
PYPROJECT = ROOT / "pyproject.toml"
SCHEMA_BASE = ROOT / "src" / "agent_assure" / "schema" / "base.py"
DEVELOPMENT_PACKAGE_VERSION = "1.0.0a3.dev0"
ALPHA_PACKAGE_VERSION = "1.0.0a4"
PREVIEW_PACKAGE_VERSIONS = (DEVELOPMENT_PACKAGE_VERSION, ALPHA_PACKAGE_VERSION)
RESERVED_PREVIEW_PACKAGE_VERSION = "1.0.0a3"
PREVIEW_SCHEMA_DIRECTORY = "v1.0.0rc1"
PREVIEW_MATRIX_FILENAME = "compatibility-matrix.json"
PACKAGE_CATALOG_DIRECTORY = "schema_resources/package"
ALPHA_MATRIX_RESOURCE = (
    f"{PACKAGE_CATALOG_DIRECTORY}/{ALPHA_PACKAGE_VERSION}/{PREVIEW_MATRIX_FILENAME}"
)
PREVIEW_CONTRACT_INVENTORY = ROOT / "docs/governance/v1/sprint2/wire-contract-inventory.json"
PREVIEW_SCHEMA_BASE = ROOT / "src/agent_assure/schema/v1_base.py"
PACKAGE_ROOT = ROOT / "src/agent_assure"

_FROZEN_VERSION_PATTERN = re.compile(r"^v(\d+)\.(\d+)\.(\d+)(?:rc(\d+))?$")
_HISTORICAL_MATRIX_SHA256 = "871646cd5e417b21bcd811610c3c4d69d5a1f5e669ab2e69c8f9632e7600aff0"
_HISTORICAL_MATRIX_SIZE = 411_321


def frozen_schema_versions(schema_root: Path = SCHEMA_ROOT) -> tuple[str, ...]:
    if not schema_root.is_dir():
        return ()
    versions = [
        path.name
        for path in schema_root.iterdir()
        if path.is_dir()
        and _FROZEN_VERSION_PATTERN.fullmatch(path.name)
        and any(path.glob("*.schema.json"))
    ]
    return tuple(sorted(versions, key=_version_key))


def latest_frozen_schema_version(schema_root: Path = SCHEMA_ROOT) -> str:
    versions = frozen_schema_versions(schema_root)
    if not versions:
        raise ValueError(f"no frozen schema versions found under {schema_root}")
    return versions[-1]


def active_schema_version(schema_base: Path = SCHEMA_BASE) -> str:
    module = ast.parse(schema_base.read_text(encoding="utf-8"), filename=str(schema_base))
    for node in module.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "SCHEMA_VERSION":
                    value = ast.literal_eval(node.value)
                    if isinstance(value, str) and value:
                        return value
    raise ValueError(f"{schema_base} is missing SCHEMA_VERSION")


def preview_writer_schema_version(schema_base: Path = PREVIEW_SCHEMA_BASE) -> str:
    module = ast.parse(schema_base.read_text(encoding="utf-8"), filename=str(schema_base))
    for node in module.body:
        if (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and node.target.id == "V1_WRITER_SCHEMA_VERSION"
            and node.value is not None
        ):
            value = ast.literal_eval(node.value)
            if isinstance(value, str) and value:
                return value
    raise ValueError(f"{schema_base} is missing V1_WRITER_SCHEMA_VERSION")


def preview_contract_ids(inventory: Path = PREVIEW_CONTRACT_INVENTORY) -> tuple[str, ...]:
    payload = json.loads(
        inventory.read_text(encoding="utf-8"),
        object_pairs_hook=_reject_duplicate_json_keys,
    )
    if not isinstance(payload, dict):
        raise ValueError("preview contract inventory is not an object")
    ids = payload.get("production_wire_schema_contract_ids")
    if (
        not isinstance(ids, list)
        or len(ids) != 42
        or any(
            not isinstance(contract, str)
            or re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*/v1", contract) is None
            for contract in ids
        )
        or ids != sorted(set(ids))
    ):
        raise ValueError("preview contract inventory must contain exactly 42 unique ordered IDs")
    return tuple(ids)


def preview_writer_contract_ids(schema_base: Path = PREVIEW_SCHEMA_BASE) -> tuple[str, ...]:
    module = ast.parse(schema_base.read_text(encoding="utf-8"), filename=str(schema_base))
    for node in module.body:
        if (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and node.target.id == "V1_SCHEMA_CONTRACT_IDS"
            and node.value is not None
        ):
            ids = ast.literal_eval(node.value)
            if isinstance(ids, tuple) and all(isinstance(item, str) for item in ids):
                return ids
    raise ValueError(f"{schema_base} is missing a literal V1_SCHEMA_CONTRACT_IDS roster")


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("preview compatibility matrix contains duplicate JSON keys")
        result[key] = value
    return result


def validate_preview_resources(
    schema_root: Path = SCHEMA_ROOT,
    *,
    inventory: Path = PREVIEW_CONTRACT_INVENTORY,
    writer_base: Path = PREVIEW_SCHEMA_BASE,
    package_root: Path = PACKAGE_ROOT,
    expected_package_version: str | None = None,
) -> tuple[str, ...]:
    """Require the complete, exact source inventory and its preview matrix binding."""
    preview_dir = schema_root / PREVIEW_SCHEMA_DIRECTORY
    if not preview_dir.is_dir():
        raise ValueError(f"preview writer schema directory missing: {preview_dir}")
    contracts = preview_contract_ids(inventory)
    if preview_writer_schema_version(writer_base) != PREVIEW_SCHEMA_DIRECTORY.removeprefix("v"):
        raise ValueError("preview writer code version differs from the preview schema directory")
    if preview_writer_contract_ids(writer_base) != contracts:
        raise ValueError("preview writer code roster differs from the accepted 42 contracts")
    kinds = tuple(contract.removesuffix("/v1") for contract in contracts)
    expected = {*(f"{kind}.schema.json" for kind in kinds), PREVIEW_MATRIX_FILENAME}
    actual: set[str] = set()
    portable_names: set[str] = set()
    with os.scandir(preview_dir) as entries:
        for entry in entries:
            if len(actual) == len(expected):
                observed_extra = sorted((actual | {entry.name}) - expected)
                raise ValueError(
                    "preview resources require exactly 42 schemas and the matrix; "
                    f"more than {len(expected)} entries, observed extra={observed_extra}"
                )
            path = preview_dir / entry.name
            metadata = path.lstat()
            if not stat.S_ISREG(metadata.st_mode) or path.is_symlink():
                raise ValueError(f"preview resource is not a regular file: {path}")
            portable_name = path.name.casefold()
            if portable_name in portable_names:
                raise ValueError(f"preview resource has a portable filename collision: {path}")
            portable_names.add(portable_name)
            actual.add(path.name)
    missing = sorted(expected - actual)
    extra = sorted(actual - expected)
    if missing or extra:
        raise ValueError(
            f"preview resources require exactly 42 schemas and the matrix; "
            f"missing={missing}, extra={extra}"
        )
    # The source gate must use the checked-out models, never an installed
    # package with the same name that could supply a counterfeit projection.
    source_parent = ROOT / "src"
    if str(source_parent) not in sys.path:
        sys.path.insert(0, str(source_parent))
    import agent_assure
    from agent_assure.io_limits import read_file_bounded_at
    from agent_assure.schema import export as schema_export
    from agent_assure.schema.v1_base import V1_SCHEMA_CONTRACT_IDS, V1_WRITER_SCHEMA_VERSION

    source_init = ROOT / "src/agent_assure/__init__.py"
    module_file = agent_assure.__file__
    if module_file is None or Path(module_file).resolve() != source_init.resolve():
        raise ValueError("preview schema model source is not the checked-out package")
    if tuple(V1_SCHEMA_CONTRACT_IDS) != contracts:
        raise ValueError("loaded preview writer roster differs from the accepted contracts")
    if V1_WRITER_SCHEMA_VERSION != PREVIEW_SCHEMA_DIRECTORY.removeprefix("v"):
        raise ValueError("loaded preview writer version differs from the preview schema directory")
    package_version = agent_assure.__version__
    if package_version not in PREVIEW_PACKAGE_VERSIONS or (
        expected_package_version is not None and package_version != expected_package_version
    ):
        raise ValueError("preview resources require the exact preview package identity")
    historical_matrix = f"{PREVIEW_SCHEMA_DIRECTORY}/{PREVIEW_MATRIX_FILENAME}"
    if package_version == ALPHA_PACKAGE_VERSION:
        historical = read_file_bounded_at(
            schema_root,
            historical_matrix,
            max_bytes=_HISTORICAL_MATRIX_SIZE,
            label="historical compatibility matrix",
        ).data
        if hashlib.sha256(historical).hexdigest() != _HISTORICAL_MATRIX_SHA256:
            raise ValueError("historical compatibility matrix differs from its reviewed bytes")

    try:
        matrix = schema_export.build_preview_compatibility_matrix(schema_root=schema_root)
        expected_matrix = schema_export.compatibility_matrix_json_bytes(matrix)
    except ValueError as exc:
        raise ValueError(f"preview resource projection failed: {exc}") from exc
    matrix_root, matrix_path = (
        (package_root, ALPHA_MATRIX_RESOURCE)
        if package_version == ALPHA_PACKAGE_VERSION
        else (schema_root, historical_matrix)
    )
    raw_matrix = read_file_bounded_at(
        matrix_root,
        matrix_path,
        max_bytes=len(expected_matrix),
        label="preview compatibility matrix",
    ).data
    if raw_matrix != expected_matrix:
        raise ValueError("preview compatibility matrix differs from canonical source projection")
    return tuple(sorted(expected))


def preview_resource_archive_paths(
    inventory: Path = PREVIEW_CONTRACT_INVENTORY,
    *,
    source: bool = False,
) -> tuple[str, ...]:
    root = "schemas" if source else "agent_assure/schema_resources"
    names = tuple(
        f"{contract.removesuffix('/v1')}.schema.json"
        for contract in preview_contract_ids(inventory)
    )
    return tuple(
        f"{root}/{PREVIEW_SCHEMA_DIRECTORY}/{name}" for name in (*names, PREVIEW_MATRIX_FILENAME)
    )


def active_schema_dir(
    *,
    schema_root: Path = SCHEMA_ROOT,
    schema_base: Path = SCHEMA_BASE,
) -> Path:
    return schema_root / f"v{active_schema_version(schema_base)}"


def schema_resource_archive_paths(
    *,
    schema_root: Path = SCHEMA_ROOT,
    schema_versions: tuple[str, ...] | None = None,
) -> tuple[str, ...]:
    versions = frozen_schema_versions(schema_root) if schema_versions is None else schema_versions
    paths: list[str] = []
    for version in versions:
        version_dir = schema_root / version
        if version == PREVIEW_SCHEMA_DIRECTORY:
            filenames = validate_preview_resources(schema_root)
        else:
            filenames = tuple(path.name for path in sorted(version_dir.glob("*.schema.json")))
        paths.extend(f"agent_assure/schema_resources/{version}/{name}" for name in filenames)
    return tuple(paths)


def expected_schema_force_includes(
    schema_root: Path = SCHEMA_ROOT,
) -> dict[str, str]:
    return {
        f"schemas/{version}": f"agent_assure/schema_resources/{version}"
        for version in frozen_schema_versions(schema_root)
    }


def pyproject_schema_force_includes(pyproject: Path = PYPROJECT) -> dict[str, str]:
    payload = tomllib.loads(pyproject.read_text(encoding="utf-8"))
    force_include = (
        payload.get("tool", {})
        .get("hatch", {})
        .get("build", {})
        .get("targets", {})
        .get("wheel", {})
        .get("force-include", {})
    )
    if not isinstance(force_include, dict):
        return {}
    return {
        str(source): str(target)
        for source, target in force_include.items()
        if str(source).startswith("schemas/v")
        or str(target).startswith("agent_assure/schema_resources/v")
    }


def schema_packaging_failures(
    *,
    schema_root: Path = SCHEMA_ROOT,
    pyproject: Path = PYPROJECT,
) -> list[str]:
    expected = expected_schema_force_includes(schema_root)
    actual = pyproject_schema_force_includes(pyproject)
    failures: list[str] = []
    for source, target in sorted(expected.items()):
        if actual.get(source) != target:
            failures.append(
                "missing schema force-include: "
                f"{source!r} = {target!r} in {_display_path(pyproject)}"
            )
    for source, target in sorted(actual.items()):
        if source not in expected:
            failures.append(
                f"stale schema force-include: {source!r} = {target!r} in {_display_path(pyproject)}"
            )
    return failures


def _version_key(version: str) -> tuple[int, int, int, int]:
    match = _FROZEN_VERSION_PATTERN.fullmatch(version)
    if match is None:
        raise ValueError(f"invalid frozen schema version: {version}")
    major, minor, patch, rc = match.groups()
    return (int(major), int(minor), int(patch), int(rc) if rc else 1_000_000)


def _display_path(path: Path) -> str:
    try:
        return str(path.relative_to(ROOT))
    except ValueError:
        return str(path)
