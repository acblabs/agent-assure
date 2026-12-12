"""Ordinary local configuration spelling check, independent of legacy emission."""

from __future__ import annotations

from pathlib import Path

from agent_assure.artifact_io import file_sha256
from agent_assure.onboarding.controls_mutation import (
    CONFIG_FILENAME,
    load_controls_mutation_config_snapshot,
    load_controls_mutation_input_binding,
)
from tests.historical_scaffold_support import write_scaffold_consumer_fixture


def test_config_snapshot_and_input_binding_accept_equivalent_local_spelling(tmp_path: Path) -> None:
    workflow = tmp_path / "ordinary-workflow"
    write_scaffold_consumer_fixture(workflow)
    config_path = workflow / CONFIG_FILENAME
    local_directory = tmp_path / "ordinary-sibling"
    local_directory.mkdir()
    equivalent_config_path = local_directory / ".." / workflow.name / CONFIG_FILENAME

    assert equivalent_config_path.resolve(strict=True) == config_path.resolve(strict=True)
    config, contents = load_controls_mutation_config_snapshot(config_path)
    equivalent, equivalent_contents = load_controls_mutation_config_snapshot(equivalent_config_path)
    assert equivalent == config
    assert equivalent_contents.data == contents.data
    assert equivalent_contents.sha256 == contents.sha256 == file_sha256(config_path)
    binding = load_controls_mutation_input_binding(config, root=config_path.parent)
    equivalent_binding = load_controls_mutation_input_binding(
        equivalent, root=equivalent_config_path.parent
    )
    assert equivalent_binding.suite_path.resolve() == binding.suite_path.resolve()
    assert equivalent_binding.runset_path.resolve() == binding.runset_path.resolve()
    assert equivalent_binding.suite_digest == binding.suite_digest
    assert equivalent_binding.source_digest == binding.source_digest
