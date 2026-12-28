"""Regression checks for the installed-wheel evidence gate."""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from scripts.verify_s4_installed_wheel import _check_install_report, _check_junit

_SUITE = "tests/unit/synthetic/test_fixture.py"
_CLASSNAME = "tests.unit.synthetic.test_fixture"


@pytest.mark.parametrize("issue", [None, "omitted", "duplicate", "other-suite", "skipped"])
def test_junit_requires_the_complete_successful_suite(tmp_path: Path, issue: str | None) -> None:
    root = ET.Element("testsuites")
    suite = ET.SubElement(root, "testsuite", tests="2", failures="0", errors="0", skipped="0")
    ET.SubElement(suite, "testcase", name="test_first", classname=_CLASSNAME)
    if issue != "omitted":
        second = ET.SubElement(
            suite,
            "testcase",
            name="test_first" if issue == "duplicate" else "test_second",
            classname="elsewhere" if issue == "other-suite" else _CLASSNAME,
        )
        if issue == "skipped":
            ET.SubElement(second, "skipped")
    path = tmp_path / "junit.xml"
    ET.ElementTree(root).write(path)
    if issue is None:
        _check_junit(path, _SUITE, 2)
    else:
        with pytest.raises(ValueError, match="exactly 2 distinct successful cases"):
            _check_junit(path, _SUITE, 2)


def test_install_report_binds_wheel_and_package_version() -> None:
    digest = "a" * 64
    report = json.dumps(
        {
            "version": "1",
            "install": [
                {
                    "metadata": {"name": "agent-assure", "version": "1.0.0a3.dev0"},
                    "download_info": {"archive_info": {"hashes": {"sha256": digest}}},
                }
            ],
        }
    ).encode()
    _check_install_report(report, f"sha256:{digest}", "1.0.0a3.dev0")
    with pytest.raises(ValueError, match="does not match"):
        _check_install_report(report, "sha256:" + "b" * 64, "1.0.0a3.dev0")
    with pytest.raises(ValueError, match="does not match"):
        _check_install_report(report, f"sha256:{digest}", "1.0.0a4")
