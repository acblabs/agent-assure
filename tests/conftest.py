from __future__ import annotations

import tomllib
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import Any

import pytest

_SKIPPED_NODE_IDS: set[str] = set()
_HISTORICAL_NODE_IDS: tuple[str, ...] = ()


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption(
        "--fail-on-skip",
        action="store_true",
        default=False,
        help="Return a failing exit status if any selected test is skipped.",
    )
    parser.addoption(
        "--s3e3-development-lane",
        action="store_true",
        default=False,
        help=(
            "Run the registered preview package lane. Transfer only exact reviewed "
            "historical-release tests to the mandatory pinned replay."
        ),
    )


def pytest_configure(config: pytest.Config) -> None:
    del config
    _SKIPPED_NODE_IDS.clear()
    global _HISTORICAL_NODE_IDS
    _HISTORICAL_NODE_IDS = ()


@pytest.hookimpl(tryfirst=True)
def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    if not config.getoption("--s3e3-development-lane"):
        return
    from agent_assure import __version__
    from agent_assure.schema.v1_package_identity import PREVIEW_PACKAGE_VERSIONS
    from scripts import s3e3_test_lanes

    root = Path(config.rootpath)
    try:
        project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
        if not (
            project["project"]["version"] == version("agent-assure") == __version__
            and __version__ in PREVIEW_PACKAGE_VERSIONS
        ):
            raise s3e3_test_lanes.LaneError("exact development package identity mismatch")
        manifest = s3e3_test_lanes.load_manifest(root)
        manifest.verify_source(root)
        expected = manifest.expected_for_args(root, Path(config.invocation_params.dir), config.args)
        _, historical = manifest.partition((item.nodeid for item in items), expected)
    except (OSError, ValueError, SyntaxError, KeyError, TypeError, PackageNotFoundError) as exc:
        raise pytest.UsageError(f"S3E.3 test lane identity not established: {exc}") from exc
    global _HISTORICAL_NODE_IDS
    _HISTORICAL_NODE_IDS = historical
    moved = frozenset(historical)
    transferred = [item for item in items if item.nodeid in moved]
    items[:] = [item for item in items if item.nodeid not in moved]
    if transferred:
        config.hook.pytest_deselected(items=transferred)


def pytest_terminal_summary(terminalreporter: Any, config: pytest.Config) -> None:
    if config.getoption("--s3e3-development-lane"):
        terminalreporter.write_sep(
            "=",
            f"S3E.3 development lane: {len(_HISTORICAL_NODE_IDS)} exact cases "
            "transferred to required v0.7.0 historical replay (not passed, skipped, or waived)",
        )


def pytest_runtest_logreport(report: Any) -> None:
    if report.skipped:
        _SKIPPED_NODE_IDS.add(str(report.nodeid))


def pytest_collectreport(report: Any) -> None:
    if report.skipped:
        _SKIPPED_NODE_IDS.add(str(report.nodeid))


@pytest.hookimpl(trylast=True)
def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    del exitstatus
    if session.config.getoption("--fail-on-skip") and _SKIPPED_NODE_IDS:
        reporter = session.config.pluginmanager.get_plugin("terminalreporter")
        if reporter is not None:
            reporter.write_sep(
                "=",
                "fail-on-skip: " + ", ".join(sorted(_SKIPPED_NODE_IDS)),
            )
        session.exitstatus = pytest.ExitCode.TESTS_FAILED
