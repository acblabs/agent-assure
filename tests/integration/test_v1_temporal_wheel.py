"""Opt-in installed-wheel probe for the approved temporal method-local profiles.

Run from outside checkout with <clean-python> -I <this-file> <checkout>.
Only the pinned fixture is read from source. Compiler, schema models, and both
approved schema resources must resolve to the actual installed package.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tomllib
from dataclasses import replace
from importlib.metadata import version
from importlib.resources import files
from pathlib import Path

FIXTURE_SHA256 = "sha256:6000d32dc08ad2672d222c13645755b367d15f2786b2398a75ca7473ab2c6462"
AST_SCHEMA_SHA256 = "sha256:f192ae8310e891347eef0abf8091e745f550b7a747c70ac85083ab703a418748"
IR_SCHEMA_SHA256 = "sha256:85d54c4c1de3c27eb6c1731dc4e7c5c446055492f92e36797c348adcf4844ef4"
D = "sha256:" + "ab" * 32


def _digest(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def installed_probe(checkout: Path) -> dict[str, object]:
    from jsonschema import Draft202012Validator

    from agent_assure.authoring import v1_temporal as compiler
    from agent_assure.canonical import v1_temporal as projection
    from agent_assure.schema import v1_temporal as schema

    checkout = checkout.resolve(strict=True)
    module_paths = [
        Path(module.__file__).resolve(strict=True) for module in (compiler, projection, schema)
    ]
    assert all(path.is_relative_to(Path(sys.prefix).resolve()) for path in module_paths)
    assert all(not path.is_relative_to(checkout) for path in module_paths)
    assert not Path.cwd().resolve().is_relative_to(checkout)
    project = tomllib.loads((checkout / "pyproject.toml").read_text(encoding="utf-8"))
    selected_version = project["project"]["version"]
    assert selected_version in {"1.0.0a3.dev0", "1.0.0a4"}
    assert version("agent-assure") == selected_version
    fixture = (checkout / "tests/fixtures/v1/temporal/TEMP-01A-vectors.json").read_bytes()
    assert _digest(fixture) == FIXTURE_SHA256
    seeds = {row["seed_id"]: row["reference"] for row in json.loads(fixture)["seed_vectors"]}
    resources = compiler.verify_temporal_schema_resources()
    assert [(item.contract_id, item.raw_sha256) for item in resources] == [
        ("temporal-ast/v1", AST_SCHEMA_SHA256),
        ("temporal-monitor-ir/v1", IR_SCHEMA_SHA256),
    ]
    resource_dir = files("agent_assure.schema_resources").joinpath("temporal", "v1")
    ast_schema = json.loads(resource_dir.joinpath("temporal-ast.schema.json").read_bytes())
    ir_schema = json.loads(resource_dir.joinpath("temporal-monitor-ir.schema.json").read_bytes())

    registry = schema.TemporalPredicateRegistry.model_validate(
        {
            "registry_profile_id": "temporal-predicate-registry/v1",
            "definitions": [
                {
                    "predicate_id": name,
                    "value_kind": "boolean",
                    "unit": None,
                    "definition_digest": D,
                    "observation_contract_id": "synthetic-installed-readback/v1",
                }
                for name in ("p", "q", "review_complete")
            ],
        }
    )
    context = compiler.ExpectedTemporalContext(
        source_digest=FIXTURE_SHA256,
        scope_digest=D,
        observation_policy_digest=D,
        predicate_registry_digest=schema.temporal_registry_digest(registry),
        macro_profile_digest=D,
        compiler_profile_digest=D,
        required_order_model="complete_total_order",
        supported_order_models=("complete_total_order",),
        include_aborted=True,
        maximum_reference_word_positions=4096,
    )
    bindings = {
        "schema_version": "1",
        "profile_id": "bounded-temporal-authoring/v1",
        "scope_digest": context.scope_digest,
        "observation_policy_digest": context.observation_policy_digest,
        "source_digest": context.source_digest,
        "macro_profile_id": "stable-temporal-macros/v1",
        "macro_profile_digest": context.macro_profile_digest,
        "compiler_profile_id": "typed-temporal-compiler/v1",
        "compiler_profile_digest": context.compiler_profile_digest,
        "predicate_registry": registry.model_dump(mode="json"),
        "predicate_registry_digest": context.predicate_registry_digest,
        "required_order_model": "complete_total_order",
        "supported_order_models": ["complete_total_order"],
        "include_aborted": True,
        "maximum_reference_word_positions": 4096,
        "contract_id": "temporal-ast/v1",
    }
    response_macro = {
        "macro": "response",
        "trigger": {"kind": "atom", "predicate_id": "p"},
        "response": {"kind": "atom", "predicate_id": "q"},
    }
    ast_data = {
        **bindings,
        "authoring": {"surface": "stable", "macro": response_macro},
    }
    Draft202012Validator(ast_schema).validate(ast_data)
    ast = schema.TemporalAst.model_validate(ast_data)
    original = compiler.serialize_temporal_ast(ast, expected_context=context)
    compiled = compiler.compile_temporal_ast(original, expected_context=context)
    Draft202012Validator(ir_schema).validate(json.loads(compiled.ir_original))
    independently_pinned = replace(
        context,
        expected_ast_original_sha256=_digest(original),
        expected_ast_projection_digest=_digest(b"agent-assure:temporal-ast/v1\0" + original),
    )
    assert (
        compiler.read_compiled_temporal_ir(
            compiled.ir_original,
            source_ast_original=original,
            expected_context=independently_pinned,
        )
        == compiled
    )

    word = [{"p": {"kind": "boolean", "value": True}, "q": {"kind": "boolean", "value": True}}]
    assert compiler.evaluate_finite_reference(
        compiled,
        word,
        expected_context=independently_pinned,
        reference_order_model="complete_total_order",
    ).truth

    # The retained seed TEMP-020 requires strong next false at the final
    # position, despite a true proposition in that position.
    seed = seeds["TEMP-020"]
    assert seed["input"]["ast"] == {"X": {"atom": "p"}}
    expert = schema.TemporalAst.model_validate(
        {
            **bindings,
            "authoring": {
                "surface": "expert_total_order",
                "formula": {
                    "op": "X",
                    "operand": {
                        "op": "predicate",
                        "predicate": {"kind": "atom", "predicate_id": "p"},
                    },
                },
            },
        }
    )
    expert_original = compiler.serialize_temporal_ast(expert, expected_context=context)
    expert_compiled = compiler.compile_temporal_ast(expert_original, expected_context=context)
    seed_word = [
        {name: {"kind": "boolean", "value": value} for name, value in row.items()}
        for row in seed["input"]["word"]
    ]
    reference = compiler.evaluate_finite_reference(
        expert_compiled,
        seed_word,
        expected_context=context,
        reference_order_model="complete_total_order",
    )
    assert reference.truth is seed["expected"]["truth"]
    assert reference.authorization_effect == "none"
    assert reference.observation_eligibility == "not_evaluated"

    partial_context = replace(
        context, required_order_model="partial_order", supported_order_models=("partial_order",)
    )
    partial_ast = schema.TemporalAst.model_validate(
        {
            **ast_data,
            "required_order_model": "partial_order",
            "supported_order_models": ["partial_order"],
        }
    )
    partial = compiler.compile_temporal_ast(
        compiler.serialize_temporal_ast(partial_ast, expected_context=partial_context),
        expected_context=partial_context,
    )
    assert partial.ir_model.model_dump(mode="json")["instruction"] == {
        "instruction_kind": "deferred_macro",
        "evaluation_status": "requires_admitted_macro_evaluator",
        "macro": response_macro,
    }
    try:
        compiler.evaluate_finite_reference(
            partial,
            word,
            expected_context=partial_context,
            reference_order_model="complete_total_order",
        )
    except ValueError as exc:
        assert str(exc) == compiler.TEMPORAL_ORDER_MODEL_UNSUPPORTED
    else:
        raise AssertionError("partial-order input was evaluated as a complete order")
    return {
        "status": "passed",
        "installed_package_version": version("agent-assure"),
        "module_paths": [str(path) for path in module_paths],
        "fixture_sha256": FIXTURE_SHA256,
        "ast_schema_sha256": AST_SCHEMA_SHA256,
        "ir_schema_sha256": IR_SCHEMA_SHA256,
        "ast_original_sha256": compiled.ast.projection.original_sha256,
        "ast_projection_digest": compiled.ast.projection.projection_digest,
        "ir_original_sha256": compiled.ir_projection.original_sha256,
        "ir_projection_digest": compiled.ir_projection.projection_digest,
        "same_position_response_reference": True,
        "TEMP-020_reference_truth": reference.truth,
        "partial_order": "deferred",
        "observation_eligibility": "not_evaluated",
        "authorization_effect": "none",
    }


def test_v1_temporal_clean_installed_wheel() -> None:
    import pytest

    selected = os.environ.get("AGENT_ASSURE_TEMPORAL_INSTALLED_PYTHON")
    if selected is None:
        pytest.skip("requires an independently supplied clean installed-wheel runtime")
    python = Path(selected).resolve(strict=True)
    checkout = Path(__file__).parents[2].resolve(strict=True)
    assert not python.is_relative_to(checkout)
    result = subprocess.run(
        [str(python), "-I", str(Path(__file__).resolve()), str(checkout)],
        cwd=python.parent,
        capture_output=True,
        check=True,
        timeout=120,
    )
    assert len(result.stdout) <= 64 * 1024
    assert json.loads(result.stdout)["status"] == "passed"


if __name__ == "__main__":
    assert len(sys.argv) == 2
    print(json.dumps(installed_probe(Path(sys.argv[1])), sort_keys=True))
