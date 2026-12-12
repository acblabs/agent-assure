"""Keep release-contract assertions separate from the selected development identity."""

from __future__ import annotations

import subprocess
import tomllib
from pathlib import Path

from agent_assure import __version__
from agent_assure.schema.common import LEGACY_UNSUPPORTED_DEVELOPMENT_PACKAGE

# Immutable baseline identifiers recorded by ADR 0016, section 2.
_BASELINE_TAG = "refs/tags/v0.7.0"
_BASELINE_TAG_OBJECT = "ea4b50bd461efd817b7dc2fa5591d06ed9599a6e"
_BASELINE_COMMIT = "3b060f4da94f4d0d80e7ae507580fce82ef9bf96"


def _git(root: Path, *args: str) -> bytes:
    result = subprocess.run(
        ["git", "--no-replace-objects", "-C", str(root), *args],
        check=True,
        capture_output=True,
        timeout=20,
    )
    return result.stdout


def release_contract_package_version(root: Path) -> str:
    """Return the package version applicable to existing release-contract tests.

    Exactly the adopted development-only package is distinct from the retained
    released contract. Resolve the historically pinned local tag and commit,
    not a fabricated current producer or an unverified latest tag. No fallback
    to a guessed release is permitted when that historical pin is unavailable.
    Other package identities retain the original current-project assertions.
    """
    project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    version = project["project"]["version"]
    assert isinstance(version, str)
    if version != LEGACY_UNSUPPORTED_DEVELOPMENT_PACKAGE:
        return version

    assert __version__ == version == "1.0.0a3.dev0"
    assert _git(root, "rev-parse", "--verify", _BASELINE_TAG).strip().decode("ascii") == (
        _BASELINE_TAG_OBJECT
    )
    assert (
        _git(root, "rev-parse", "--verify", _BASELINE_TAG + "^{commit}").strip().decode("ascii")
        == _BASELINE_COMMIT
    )
    baseline = tomllib.loads(
        _git(root, "show", _BASELINE_COMMIT + ":pyproject.toml").decode("utf-8")
    )
    historical = baseline["project"]["version"]
    assert isinstance(historical, str) and historical == "0.7.0"
    return historical
