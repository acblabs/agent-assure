"""Independent finite reference tests; no qualification or authorization."""

from __future__ import annotations

import json
from fractions import Fraction
from itertools import combinations, permutations, product
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from agent_assure.canonical.jcs import canonical_bytes
from agent_assure.streaming.v1_evidence_serialization import evaluate_ascii_subprobe
from agent_assure.streaming.v1_temporal_oracle import (
    Edge,
    Execution,
    Grant,
    MatchingProblem,
    OracleLimits,
    OracleResourceLimit,
    UnitCapacityResult,
    evaluate_box,
    finite_word_truth,
    first_precedence_reference,
    unit_capacity_reference,
)

FIXTURE_PATH = Path(__file__).resolve().parents[2] / "fixtures/v1/evid-03a-cases.json"
FIXTURES = json.loads(FIXTURE_PATH.read_bytes())
SEEDS = FIXTURES["seed_cases"]


def _grant(row: dict[str, Any]) -> Grant:
    return Grant(
        row["id"],
        Fraction(row["issued_at"]),
        Fraction(row["valid_from"]),
        Fraction(row["valid_until"]),
        frozenset(row["compatible_executions"]) if "compatible_executions" in row else None,
    )


def _execution(row: dict[str, Any]) -> Execution:
    return Execution(row["id"], Fraction(row["time"]), row.get("consumed_approval_id"))


@pytest.mark.parametrize("case", SEEDS, ids=[case["id"] for case in SEEDS])
def test_every_assigned_normative_seed(case: dict[str, Any]) -> None:
    inputs, expected = case["input"], case["expected"]
    if case["family"] == "temporal":
        if "ast" in inputs:
            assert (
                finite_word_truth(inputs["ast"], tuple(inputs["word"]), declared_atoms=("p",))
                == (expected["truth"])
            )
        else:
            word = tuple(
                (event["kind"] == "approval" and event["eligible"], event["kind"] == "execution")
                for event in inputs["events"]
            )
            observed = first_precedence_reference(
                word,
                required_history_closed=inputs["required_history_closed"],
                observation_closed=inputs["observation_closed"],
            )
            assert observed == expected["conclusion"]
            if "limitation" in expected:
                assert expected["limitation"] == "Not the action-bound universal approval macro."
            else:
                assert observed == "inconclusive"
    else:
        observed_result = unit_capacity_reference(
            tuple(_grant(row) for row in inputs["approvals"]),
            tuple(_execution(row) for row in inputs["executions"]),
            semantics=inputs["approval_use_semantics"],
            history_closed=inputs["history_closed"],
        )
        assert observed_result.authorization_effect == "none"
        if "execution_status" in expected:
            assert observed_result == UnitCapacityResult(
                None, expected["execution_status"], reason=expected["reason"]
            )
        else:
            assert observed_result.status == "valid"
            assert observed_result.conclusion == expected["conclusion"]
            if "matching" in expected:
                assert dict(observed_result.matching) == expected["matching"]
        if "edge_monotone_subprobes" in expected:
            independent = {v["id"]: v["result"] for v in expected["edge_monotone_subprobes"]}
            assert len(independent) == 6
            for row in inputs["edge_monotone_subprobes"]:
                assert evaluate_ascii_subprobe(row) == independent[row["id"]]


@pytest.mark.parametrize(
    "case",
    FIXTURES["six_reference_cases"],
    ids=[case["input"]["id"] for case in FIXTURES["six_reference_cases"]],
)
def test_retained_reference_history_controls(case: dict[str, Any]) -> None:
    inputs, expected = case["input"], case["independent_recomputation"]
    approvals = {label: canonical_bytes(["approval", label]) for label in inputs["approval_ids"]}
    actions = {label: canonical_bytes(["action", label]) for label in inputs["action_ids"]}
    keys = approvals | actions
    labels = {key: label for label, key in keys.items()}
    problem = MatchingProblem(
        tuple(approvals.values()),
        tuple(actions.values()),
        tuple((keys[a], keys[e]) for a, e in inputs["fixed_non_order_eligible_pairs"]),
        tuple((keys[a], keys[e]) for a, e in inputs["happens_before"]),
        True,
    )
    actual = evaluate_box(problem)
    observed_histories = {
        tuple(labels[key] for key in h.order): (
            {tuple(labels[key] for key in edge) for edge in h.edges},
            h.passes,
        )
        for h in actual.histories
    }
    expected_histories = {
        tuple(h["order"]): ({tuple(row) for row in h["active_pairs"]}, h["saturates_actions"])
        for h in expected["legal_histories"]
    }
    assert observed_histories == expected_histories
    assert sum(h.passes for h in actual.histories) == expected["passing_histories"]
    assert sum(not h.passes for h in actual.histories) == expected["failing_histories"]
    assert {tuple(labels[key] for key in row) for row in actual.must} == {
        tuple(pair) for pair in expected["must_pairs"]
    }
    assert {tuple(labels[key] for key in row) for row in actual.may} == {
        tuple(pair) for pair in expected["may_pairs"]
    }
    assert (
        sum(h.edges == actual.must for h in actual.histories)
        == expected["histories_realizing_must"]
    )
    assert (
        sum(h.edges == actual.may for h in actual.histories) == expected["histories_realizing_may"]
    )
    assert evaluate_ascii_subprobe(inputs) == expected["result"]
    # Reorder each source array independently; canonical diagnostic bytes cannot drift.
    shuffled = dict(inputs)
    for name in ("approval_ids", "action_ids", "fixed_non_order_eligible_pairs", "happens_before"):
        shuffled[name] = list(reversed(shuffled[name]))
    assert canonical_bytes(evaluate_ascii_subprobe(shuffled)) == canonical_bytes(
        evaluate_ascii_subprobe(inputs)
    )


APPROVALS = (b"a", b"b")
ACTIONS = (b"x", b"y")
VERTICES = APPROVALS + ACTIONS
POSSIBLE_ORDER = tuple(combinations(VERTICES, 2))
POSSIBLE_PAIRS = tuple(product(APPROVALS, ACTIONS))


def _assignments(edges: set[Edge]) -> set[tuple[Edge, ...]]:
    """Independent exhaustive subset oracle; not the production vector solver."""
    rows = tuple(sorted(edges, key=lambda e: (e[1], e[0])))
    result = set()
    for size in range(len(rows) + 1):
        for subset in combinations(rows, size):
            if len({a for a, _ in subset}) == size and len({e for _, e in subset}) == size:
                result.add(subset)
    return result


def _vector_key(subset: tuple[Edge, ...]) -> tuple[int, tuple[int, ...]]:
    consumed = {e: a for a, e in subset}
    vector = tuple(APPROVALS.index(consumed[e]) if e in consumed else 2 for e in ACTIONS)
    return (-len(subset), vector)


@settings(max_examples=60, deadline=None, derandomize=True)
@given(
    st.permutations(VERTICES),
    st.sets(st.integers(min_value=0, max_value=5)),
    st.sets(st.integers(min_value=0, max_value=3)),
)
def test_differential_all_orders_and_injective_subsets(
    order: tuple[bytes, ...] | list[bytes],
    edge_indices: set[int],
    pair_indices: set[int],
) -> None:
    # Various DAGs, including incomparable and reverse-direction order relationships.
    candidates = tuple(combinations(order, 2))
    precedence = tuple(sorted(candidates[i] for i in edge_indices))
    pairs = tuple(POSSIBLE_PAIRS[i] for i in sorted(pair_indices))
    mathematical_histories: dict[tuple[bytes, ...], set[Edge]] = {}
    for linear in permutations(VERTICES):
        rank = {v: i for i, v in enumerate(linear)}
        if all(rank[a] < rank[e] for a, e in precedence):
            mathematical_histories[linear] = {(a, e) for a, e in pairs if rank[a] < rank[e]}
    must = set.intersection(*mathematical_histories.values())
    may = set.union(*mathematical_histories.values())
    problem = MatchingProblem(APPROVALS, ACTIONS, pairs, precedence, True)
    actual = evaluate_box(problem)
    assert {history.order: history.edges for history in actual.histories} == mathematical_histories
    assert actual.must == must and actual.may == may
    assert actual.must_matching.edges == min(_assignments(must), key=_vector_key)
    assert actual.may_matching.edges == min(_assignments(may), key=_vector_key)
    for actual_history in actual.histories:
        assert actual_history.passes == any(
            len(m) == 2 for m in _assignments(mathematical_histories[actual_history.order])
        )
    for obstruction, graph in ((actual.must_deficiency, must), (actual.may_deficiency, may)):
        if obstruction is not None:
            neighbors = tuple(sorted({a for a, e in graph if e in obstruction.actions}))
            assert obstruction.neighbors == neighbors
            assert obstruction.deficiency == len(obstruction.actions) - len(neighbors) > 0
        else:
            assert max(map(len, _assignments(graph))) == len(ACTIONS)
    expected_must = min(
        (h for h, graph in mathematical_histories.items() if graph == must), default=None
    )
    expected_may = min(
        (h for h, graph in mathematical_histories.items() if graph == may), default=None
    )
    assert actual.must_order == expected_must and actual.may_order == expected_may
    for cycle, augment in (
        (actual.must_cycle, {(e, a) for a, e in may - must}),
        (actual.may_cycle, may - must),
    ):
        if cycle:
            assert cycle[0] == cycle[-1] == min(cycle[:-1])
            assert len(cycle[:-1]) == len(set(cycle[:-1]))
            assert set(zip(cycle[:-1], cycle[1:], strict=True)) <= set(precedence) | augment
    if actual.conclusion == "supported":
        assert all(h.passes for h in actual.histories)
    elif actual.conclusion == "violated":
        assert not any(h.passes for h in actual.histories)
    else:
        assert actual.completeness == (
            "mixed_exact"
            if any(h.passes for h in actual.histories)
            and any(not h.passes for h in actual.histories)
            else "incomplete"
        )
    assert actual.authorization_effect == "none"
    assert actual == evaluate_box(
        MatchingProblem(
            tuple(reversed(APPROVALS)),
            tuple(reversed(ACTIONS)),
            tuple(reversed(pairs)),
            tuple(reversed(precedence)),
            True,
        )
    )


def test_empty_problem_is_only_mathematical_support_and_no_grants_deficiency() -> None:
    result = evaluate_box(MatchingProblem((), (), (), (), True))
    assert (result.conclusion, result.histories[0].order, result.authorization_effect) == (
        "supported",
        (),
        "none",
    )
    result = evaluate_box(MatchingProblem((), ACTIONS, (), (), True))
    assert result.conclusion == "violated"
    assert result.may_deficiency is not None
    assert result.may_deficiency.actions == ACTIONS
    assert result.may_deficiency.neighbors == ()
    assert result.may_deficiency.deficiency == 2


@pytest.mark.parametrize(
    "arguments",
    [
        (APPROVALS, ACTIONS, (), (), False),
        ([b"a"], ACTIONS, (), (), True),
        ((b"a", b"a"), ACTIONS, (), (), True),
        ((b"",), ACTIONS, (), (), True),
        ((b"a" * 16_385,), ACTIONS, (), (), True),
        (APPROVALS, ACTIONS, ((b"x", b"a"),), (), True),
        (APPROVALS, ACTIONS, ((b"a", b"z"),), (), True),
        (APPROVALS, ACTIONS, ((b"a", b"x"), (b"a", b"x")), (), True),
        (APPROVALS, ACTIONS, (), ((b"a", b"a"),), True),
        (APPROVALS, ACTIONS, (), ((b"z", b"a"),), True),
        (APPROVALS, ACTIONS, (), ((b"a", b"x"), (b"a", b"x")), True),
    ],
)
def test_reject_unfixed_or_malformed_problem(arguments: tuple[Any, ...]) -> None:
    with pytest.raises(ValueError):
        MatchingProblem(*arguments)


def test_cyclic_domain_is_invalid() -> None:
    problem = MatchingProblem(APPROVALS, ACTIONS, (), ((b"a", b"x"), (b"x", b"a")), True)
    with pytest.raises(ValueError, match="cyclic"):
        evaluate_box(problem)


@pytest.mark.parametrize(
    "limits",
    [OracleLimits(vertices=3), OracleLimits(histories=2), OracleLimits(assignments_per_graph=2)],
)
def test_exhausted_resource_profiles_emit_no_result(limits: OracleLimits) -> None:
    with pytest.raises(OracleResourceLimit, match="cap"):
        evaluate_box(MatchingProblem(APPROVALS, ACTIONS, (), (), True), limits)


@pytest.mark.parametrize(
    "kwargs",
    [{"vertices": True}, {"vertices": 0}, {"histories": 721}, {"assignments_per_graph": 2049}],
)
def test_resource_profile_limit_validation(kwargs: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        OracleLimits(**kwargs)


@pytest.mark.parametrize(
    "ast,word,truth",
    [
        (True, (), True),
        (False, (), False),
        ({"atom": "p"}, (), False),
        ({"not": {"atom": "p"}}, (), True),
        ({"and": [True, False]}, (), False),
        ({"or": [True, False]}, (), True),
        ({"implies": [True, False]}, (), False),
        ({"F": {"atom": "p"}}, ({"p": False}, {"p": True}), True),
        ({"G": {"atom": "p"}}, ({"p": True}, {"p": False}), False),
        ({"X": {"atom": "p"}}, ({"p": True}, {"p": False}), False),
        ({"Xw": {"atom": "p"}}, ({"p": False}, {"p": True}), True),
        ({"U": [True, {"atom": "p"}]}, (), False),
        ({"W": [True, {"atom": "p"}]}, (), True),
        ({"U": [True, {"atom": "p"}]}, ({"p": False}, {"p": True}), True),
        ({"U": [False, {"atom": "p"}]}, ({"p": False}, {"p": True}), False),
        ({"W": [True, {"atom": "p"}]}, ({"p": False},), True),
        ({"W": [False, {"atom": "p"}]}, ({"p": False},), False),
    ],
)
def test_reference_finite_language(
    ast: object, word: tuple[dict[str, bool], ...], truth: bool
) -> None:
    assert finite_word_truth(ast, word, declared_atoms=("p",)) is truth


@pytest.mark.parametrize(
    "ast,word,atoms",
    [
        ({"atom": "missing"}, (), ("p",)),
        ({"invalid": True}, (), ("p",)),
        ({"and": [True]}, (), ("p",)),
        ({"X": True, "G": False}, (), ("p",)),
        (2, (), ("p",)),
        (True, ({"p": 1},), ("p",)),
        (True, ({},), ("p",)),
        (True, (), ("p", "p")),
    ],
)
def test_reference_language_rejects_unknown_nonclosed_values(
    ast: object,
    word: tuple[dict[str, bool], ...],
    atoms: tuple[str, ...],
) -> None:
    with pytest.raises(ValueError):
        finite_word_truth(ast, word, declared_atoms=atoms)


def test_reference_finite_temporal_caps() -> None:
    with pytest.raises(OracleResourceLimit):
        finite_word_truth(True, ({},) * 33, declared_atoms=())
    deep: object = True
    for _ in range(17):
        deep = {"not": deep}
    with pytest.raises(OracleResourceLimit):
        finite_word_truth(deep, (), declared_atoms=())


@pytest.mark.parametrize(
    "kwargs,word,expected",
    [
        (
            {"required_history_closed": False, "observation_closed": False},
            ((True, False),),
            "inconclusive",
        ),
        (
            {"required_history_closed": True, "observation_closed": False},
            ((True, True),),
            "supported",
        ),
        (
            {"required_history_closed": True, "observation_closed": True},
            ((False, True),),
            "violated",
        ),
        (
            {"required_history_closed": True, "observation_closed": False},
            ((False, False),),
            "inconclusive",
        ),
        ({"required_history_closed": True, "observation_closed": True}, (), "supported"),
    ],
)
def test_non_strict_legacy_first_precedence(
    kwargs: dict[str, bool],
    word: tuple[tuple[bool, bool], ...],
    expected: str,
) -> None:
    assert first_precedence_reference(word, **kwargs) == expected


def test_legacy_reference_precedence_input_boundaries() -> None:
    with pytest.raises(ValueError):
        first_precedence_reference(
            ((True, 1),),
            required_history_closed=True,  # type: ignore
            observation_closed=True,
        )
    with pytest.raises(OracleResourceLimit):
        first_precedence_reference(
            ((True, True),) * 33, required_history_closed=True, observation_closed=True
        )


def test_unit_capacity_reference_negative_inputs_and_unavailable_grant() -> None:
    grant = Grant("a", Fraction(0), Fraction(0), Fraction(1))
    execution = Execution("x", Fraction(2))
    result = unit_capacity_reference(
        (grant,), (execution,), semantics="declared_allocator", history_closed=True
    )
    assert result.conclusion == "violated"
    for grants, executions in (
        ((grant,) * 8, (execution,)),
        ((grant, grant), (execution,)),
        ((Grant("a", Fraction(0), Fraction(-1), Fraction(1)),), (execution,)),
        (
            (Grant("a", Fraction(0), Fraction(0), Fraction(1), frozenset({"unknown"})),),
            (execution,),
        ),
        ((Grant("a", Fraction(0), Fraction(0), Fraction(2**4097)),), (execution,)),
    ):
        with pytest.raises(ValueError):
            unit_capacity_reference(
                grants, executions, semantics="allocation_feasibility", history_closed=True
            )


@pytest.mark.parametrize("history_closed", [True, False])
def test_known_observed_consumption_violation_overrides_open_history(
    history_closed: bool,
) -> None:
    grant = Grant("a", Fraction(0), Fraction(0), Fraction(10))
    valid = Execution("x", Fraction(1), "a")
    for executions in (
        (valid, Execution("y", Fraction(2), "a")),
        (Execution("x", Fraction(11), "a"),),
        (Execution("x", Fraction(-1), "a"),),
        (Execution("x", Fraction(0), "a"),),
        (Execution("x", Fraction(1)), Execution("y", Fraction(11), "a")),
    ):
        assert (
            unit_capacity_reference(
                (grant,),
                executions,
                semantics="observed_consumption",
                history_closed=history_closed,
            ).conclusion
            == "violated"
        )
    unknown = unit_capacity_reference(
        (grant,),
        (Execution("x", Fraction(1), "absent"),),
        semantics="observed_consumption",
        history_closed=history_closed,
    )
    assert unknown.conclusion == ("violated" if history_closed else "inconclusive")
    assert unit_capacity_reference(
        (grant,),
        (valid,),
        semantics="observed_consumption",
        history_closed=history_closed,
    ).conclusion == ("supported" if history_closed else "inconclusive")


def test_declared_allocator_domain_rejection_does_not_depend_on_closure() -> None:
    grant = Grant("a", Fraction(0), Fraction(0), Fraction(10), frozenset({"x"}))
    execution = Execution("x", Fraction(1))
    result = unit_capacity_reference(
        (grant,),
        (execution,),
        semantics="declared_allocator",
        history_closed=False,
    )
    assert result == UnitCapacityResult(None, "invalid", reason="ALLOCATOR_DOMAIN_UNSUPPORTED")


def test_hard_problem_roster_bounds_before_conversion() -> None:
    with pytest.raises(OracleResourceLimit, match="vertex work cap"):
        MatchingProblem((b"a",) * 9, (), (), (), True)
    with pytest.raises(OracleResourceLimit, match="edge work cap"):
        MatchingProblem(APPROVALS, ACTIONS, ((b"a", b"x"),) * 65, (), True)


def test_open_declared_and_unresolved_feasibility() -> None:
    grant = Grant("a", Fraction(0), Fraction(0), Fraction(10))
    execution = Execution("x", Fraction(1))
    for semantics in ("declared_allocator", "allocation_feasibility"):
        result = unit_capacity_reference(
            (grant,), (execution,), semantics=semantics, history_closed=False
        )
        assert result.conclusion == "inconclusive" and result.authorization_effect == "none"


def test_declared_allocator_does_not_invent_tie_order() -> None:
    grant = Grant("a", Fraction(0), Fraction(0), Fraction(10))
    execution = Execution("x", Fraction(1))
    for grants, executions in (
        ((grant,), (execution, Execution("y", Fraction(1)))),
        ((grant, Grant("b", Fraction(0), Fraction(0), Fraction(10))), (execution,)),
        ((grant,), (Execution("x", Fraction(0)),)),
    ):
        assert unit_capacity_reference(
            grants, executions, semantics="declared_allocator", history_closed=True
        ) == UnitCapacityResult(None, "invalid", reason="ALLOCATOR_DOMAIN_UNSUPPORTED")
