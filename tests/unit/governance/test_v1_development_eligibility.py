from copy import deepcopy
from typing import Any

import pytest

from scripts import v1_development_eligibility as eligibility


@pytest.fixture
def registry() -> dict[str, Any]:
    return {
        "format": "agent-assure-development-eligibility/1",
        "tickets": {
            "V1-EXAMPLE-01": {
                "inputs": ["V1-INPUT-01"],
                "packages": {
                    "EXAMPLE-01A": {"inputs": [], "development": True},
                    "EXAMPLE-01B": {"inputs": ["EXAMPLE-01A"], "development": False},
                },
            },
        },
    }


def test_selection_identity_binds_only_the_selected_ticket(registry: dict[str, Any]) -> None:
    name = "V1-EXAMPLE-01"
    row = registry["tickets"][name]
    expected = eligibility.ticket_digest(name, row)
    registry["tickets"]["V1-EXAMPLE-02"] = {"inputs": [name], "packages": {}}
    eligibility.validate(registry)
    assert eligibility.ticket_digest(name, row) == expected
    assert eligibility.ticket_digest("V1-EXAMPLE-02", row) != expected
    altered = deepcopy(row)
    altered["packages"]["EXAMPLE-01B"]["development"] = True
    assert eligibility.ticket_digest(name, altered) != expected
    altered = deepcopy(row)
    altered["inputs"].clear()
    assert eligibility.ticket_digest(name, altered) != expected


def test_reject_duplicate_and_ambiguous_dependencies(registry: dict[str, Any]) -> None:
    name = "V1-EXAMPLE-01"
    row = registry["tickets"][name]
    for inputs in ([name], ["V1-INPUT-01", "V1-INPUT-01"]):
        row["inputs"] = inputs
        with pytest.raises(ValueError, match="ticket dependency"):
            eligibility.validate(registry)
    row["inputs"] = []
    package = row["packages"]["EXAMPLE-01A"]
    for inputs in (["EXAMPLE-01A"], ["OTHER-01A", "OTHER-01A"]):
        package["inputs"] = inputs
        with pytest.raises(ValueError, match="package dependency"):
            eligibility.validate(registry)
    package["inputs"] = []
    registry["tickets"]["V1-EXAMPLE-02"] = deepcopy(row)
    with pytest.raises(ValueError, match="assigned to multiple tickets"):
        eligibility.validate(registry)


def test_empty_registry_is_valid_and_cannot_name_a_selection() -> None:
    eligibility.validate({"format": "agent-assure-development-eligibility/1", "tickets": {}})
    with pytest.raises(ValueError):
        eligibility.validate({"format": "agent-assure-development-eligibility/1", "tickets": []})
