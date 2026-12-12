"""Bounded mathematical reference oracle; no production verifier or authority.

The input is a *hypothesized*, completely fixed strict-precedence domain. Vertex
keys are canonical bytes supplied by a typed or reference-only adapter. Every
linear extension and every assignment vector is enumerated independently of
the production monitor. The only conclusions are about these supplied facts.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from fractions import Fraction
from itertools import product
from typing import Final, Literal, TypeAlias, cast

Vertex: TypeAlias = bytes
Edge: TypeAlias = tuple[Vertex, Vertex]
Order: TypeAlias = tuple[Vertex, ...]
WitnessClass: TypeAlias = Literal["failing", "passing"]
Conclusion: TypeAlias = Literal["supported", "violated", "inconclusive"]
Graph: TypeAlias = frozenset[Edge]

MAX_VERTICES: Final = 8
MAX_HISTORIES: Final = 720
MAX_ASSIGNMENTS: Final = 2048
MAX_VERTEX_BYTES: Final = 16_384
MAX_WORD_POSITIONS: Final = 32
MAX_FORMULA_NODES: Final = 64
MAX_FORMULA_DEPTH: Final = 16


class OracleResourceLimit(ValueError):
    """Evaluation has no result: the supplied finite-work profile was exhausted."""


@dataclass(frozen=True)
class OracleLimits:
    vertices: int = MAX_VERTICES
    histories: int = MAX_HISTORIES
    assignments_per_graph: int = MAX_ASSIGNMENTS

    def __post_init__(self) -> None:
        for value, maximum in (
            (self.vertices, MAX_VERTICES),
            (self.histories, MAX_HISTORIES),
            (self.assignments_per_graph, MAX_ASSIGNMENTS),
        ):
            if type(value) is not int or not 1 <= value <= maximum:
                raise ValueError("invalid oracle limit")


DEFAULT_LIMITS: Final = OracleLimits()


@dataclass(frozen=True)
class MatchingProblem:
    """Complete fixed pairing and strict order; no claim facts have been admitted."""

    approval_keys: tuple[Vertex, ...]
    action_keys: tuple[Vertex, ...]
    fixed_pairs: tuple[Edge, ...]
    precedence: tuple[Edge, ...]
    # No default: scope and completeness cannot be inferred from an absent value.
    omitted_pairs_fixed_ineligible: bool

    def __post_init__(self) -> None:
        if self.omitted_pairs_fixed_ineligible is not True:
            raise ValueError("a complete, fixed pair universe is required")
        if any(
            type(rows) is not tuple
            for rows in (self.approval_keys, self.action_keys, self.fixed_pairs, self.precedence)
        ):
            raise ValueError("oracle inputs require immutable tuples")
        if len(self.approval_keys) + len(self.action_keys) > MAX_VERTICES:
            raise OracleResourceLimit("vertex work cap exhausted; no conclusion")
        vertices = self.approval_keys + self.action_keys
        if any(
            type(vertex) is not bytes or not 0 < len(vertex) <= MAX_VERTEX_BYTES
            for vertex in vertices
        ):
            raise ValueError("invalid canonical vertex key")
        if len(set(vertices)) != len(vertices):
            raise ValueError("duplicate canonical vertex key")
        # Bound rows before walking them.
        if len(self.fixed_pairs) > MAX_VERTICES**2 or len(self.precedence) > MAX_VERTICES**2:
            raise OracleResourceLimit("edge work cap exhausted; no conclusion")
        for rows, first, second in (
            (self.fixed_pairs, set(self.approval_keys), set(self.action_keys)),
            (self.precedence, set(vertices), set(vertices)),
        ):
            if any(
                type(row) is not tuple
                or len(row) != 2
                or any(type(v) is not bytes for v in row)
                or row[0] not in first
                or row[1] not in second
                or row[0] == row[1]
                for row in rows
            ):
                raise ValueError("invalid edge or pair endpoints")
            if len(set(rows)) != len(rows):
                raise ValueError("duplicate edge or pair")

    @property
    def vertices(self) -> Order:
        return tuple(sorted(self.approval_keys + self.action_keys))


@dataclass(frozen=True)
class MaximumMatching:
    edges: tuple[Edge, ...]
    cardinality: int


@dataclass(frozen=True)
class HallCertificate:
    actions: tuple[Vertex, ...]
    neighbors: tuple[Vertex, ...]
    deficiency: int


@dataclass(frozen=True)
class HistoryResult:
    order: Order
    edges: Graph
    passes: bool


@dataclass(frozen=True)
class BoxResult:
    conclusion: Conclusion
    basis: Literal["must-saturation", "may-deficiency", "unresolved-middle"]
    completeness: Literal["one_sided_exact", "mixed_exact", "incomplete"]
    completion_oracle_conclusion: Conclusion  # reference-only, never a wire field
    must: Graph
    may: Graph
    must_matching: MaximumMatching
    may_matching: MaximumMatching
    must_deficiency: HallCertificate | None
    may_deficiency: HallCertificate | None
    histories: tuple[HistoryResult, ...]
    must_order: Order | None
    may_order: Order | None
    must_cycle: Order | None
    may_cycle: Order | None
    authorization_effect: Literal["none"] = "none"


def canonical_pair_order(edges: Iterable[Edge]) -> tuple[Edge, ...]:
    """Normative pair order is action key first, then approval key."""
    return tuple(sorted(edges, key=lambda row: (row[1], row[0])))


def _adjacency(vertices: Order, edges: Graph) -> dict[Vertex, set[Vertex]]:
    result: dict[Vertex, set[Vertex]] = {v: set() for v in vertices}
    for left, right in edges:
        result[left].add(right)
    return result


def _kahn(vertices: Order, edges: Graph) -> Order | None:
    """Lexicographically least topological order, if one exists."""
    children = _adjacency(vertices, edges)
    remaining = set(vertices)
    output: list[Vertex] = []
    while remaining:
        blocked = {child for parent in remaining for child in children[parent]}
        ready = remaining - blocked
        if not ready:
            return None
        vertex = min(ready)
        remaining.remove(vertex)
        output.append(vertex)
    return tuple(output)


def _ordered_cycle(vertices: Order, edges: Graph) -> Order | None:
    """First gray edge in ordered DFS; least rotation, never reversal."""
    children = _adjacency(vertices, edges)
    stack: list[Vertex] = []
    completed: set[Vertex] = set()

    def visit(vertex: Vertex) -> Order | None:
        if vertex in stack:
            cycle = stack[stack.index(vertex) :]
            offset = cycle.index(min(cycle))
            rotation = cycle[offset:] + cycle[:offset]
            return tuple(rotation + [rotation[0]])
        if vertex in completed:
            return None
        stack.append(vertex)
        for child in sorted(children[vertex]):
            result = visit(child)
            if result is not None:
                return result
        stack.pop()
        completed.add(vertex)
        return None

    for vertex in vertices:
        result = visit(vertex)
        if result is not None:
            return result
    return None


def _all_histories(vertices: Order, edges: Graph, limit: int) -> Iterator[Order]:
    """Exhaust all linear extensions (no hidden filter)."""
    parents = {vertex: {a for a, b in edges if b == vertex} for vertex in vertices}
    count = 0

    def walk(prefix: Order, remaining: frozenset[Vertex]) -> Iterator[Order]:
        nonlocal count
        if not remaining:
            count += 1
            if count > limit:
                raise OracleResourceLimit("linear-extension work cap exhausted; no conclusion")
            yield prefix
        else:
            for vertex in sorted(remaining):
                if not parents[vertex] & remaining:
                    yield from walk(prefix + (vertex,), remaining - {vertex})

    if _kahn(vertices, edges) is None:
        raise ValueError("accepted precedence is cyclic; no completion domain")
    yield from walk((), frozenset(vertices))


def _maximum_matching(
    approvals: Order, actions: Order, edges: Graph, limit: int
) -> MaximumMatching:
    """Exhaust all vectors: each action gets one sorted approval or UNMATCHED last."""
    if (len(approvals) + 1) ** len(actions) > limit:
        raise OracleResourceLimit("assignment-vector work cap exhausted; no conclusion")
    best: tuple[Edge, ...] = ()
    best_count = -1
    for vector in product((*approvals, None), repeat=len(actions)):
        assigned = tuple(
            (approval, action)
            for action, approval in zip(actions, vector, strict=True)
            if approval is not None
        )
        if len({a for a, _ in assigned}) != len(assigned):
            continue
        if not set(assigned) <= edges:
            continue
        if len(assigned) > best_count:
            best, best_count = assigned, len(assigned)
    if best_count < 0:
        raise AssertionError("the all-unmatched vector is always feasible")
    return MaximumMatching(best, best_count)


def _hall(actions: Order, edges: Graph, matching: MaximumMatching) -> HallCertificate | None:
    if matching.cardinality == len(actions):
        return None
    action_match = {action: approval for approval, action in matching.edges}
    approval_match = {approval: action for approval, action in matching.edges}
    reachable_actions = set(actions) - set(action_match)
    reachable_approvals: set[Vertex] = set()
    pending = list(sorted(reachable_actions))
    while pending:
        action = pending.pop()
        for approval, endpoint in edges:
            if (
                endpoint != action
                or action_match.get(action) == approval
                or approval in reachable_approvals
            ):
                continue
            reachable_approvals.add(approval)
            matched = approval_match.get(approval)
            if matched is not None and matched not in reachable_actions:
                reachable_actions.add(matched)
                pending.append(matched)
    neighbors = {approval for approval, action in edges if action in reachable_actions}
    deficiency = len(reachable_actions) - len(neighbors)
    if neighbors != reachable_approvals or deficiency <= 0:
        raise AssertionError("independent exhaustive maximum matching failed Hall theorem")
    return HallCertificate(tuple(sorted(reachable_actions)), tuple(sorted(neighbors)), deficiency)


def _reachability(vertices: Order, edges: Graph) -> dict[Vertex, set[Vertex]]:
    closure = _adjacency(vertices, edges)
    for intermediate in vertices:
        for source in vertices:
            if intermediate in closure[source]:
                closure[source].update(closure[intermediate])
    return closure


def evaluate_box(problem: MatchingProblem, limits: OracleLimits = DEFAULT_LIMITS) -> BoxResult:
    """Independently enumerate completions; then apply the restricted monotone theorem.

    Even if every actual history violates, a middle box lacking both witness
    classes remains method-incomplete/inconclusive. The exact completion oracle
    conclusion is diagnostic reference data only. Exhaustion raises without
    returning a partial or favorable result.
    """
    if type(problem) is not MatchingProblem or type(limits) is not OracleLimits:
        raise ValueError("explicit immutable finite problem and limits required")
    vertices = problem.vertices
    if len(vertices) > limits.vertices:
        raise OracleResourceLimit("vertex work cap exhausted; no conclusion")
    approvals, actions = tuple(sorted(problem.approval_keys)), tuple(sorted(problem.action_keys))
    fixed = frozenset(problem.fixed_pairs)
    order = frozenset(problem.precedence)
    cache: dict[Graph, MaximumMatching] = {}

    def solve(edges: Graph) -> MaximumMatching:
        if edges not in cache:
            cache[edges] = _maximum_matching(
                approvals, actions, edges, limits.assignments_per_graph
            )
        return cache[edges]

    histories: list[HistoryResult] = []
    must, may = fixed, frozenset[Edge]()
    for history in _all_histories(vertices, order, limits.histories):
        rank = {vertex: index for index, vertex in enumerate(history)}
        active = frozenset((a, e) for a, e in fixed if rank[a] < rank[e])
        must, may = must & active, may | active
        histories.append(HistoryResult(history, active, solve(active).cardinality == len(actions)))

    # Independent characterization; these should agree with enumerated extrema.
    closure = _reachability(vertices, order)
    if must != frozenset((a, e) for a, e in fixed if e in closure[a]) or may != frozenset(
        (a, e) for a, e in fixed if a not in closure[e]
    ):
        raise AssertionError("linear-extension and reachability extrema disagree")
    must_matching, may_matching = solve(must), solve(may)
    must_deficiency, may_deficiency = (
        _hall(actions, must, must_matching),
        _hall(actions, may, may_matching),
    )
    unresolved = may - must
    must_augmented = order | frozenset((e, a) for a, e in unresolved)
    may_augmented = order | unresolved
    must_order, may_order = _kahn(vertices, must_augmented), _kahn(vertices, may_augmented)
    must_cycle, may_cycle = (
        None if must_order is not None else _ordered_cycle(vertices, must_augmented),
        None if may_order is not None else _ordered_cycle(vertices, may_augmented),
    )
    if (must_order is None) != (must_cycle is not None) or (may_order is None) != (
        may_cycle is not None
    ):
        raise AssertionError("topological and DFS certificate results differ")
    if any(
        (extremum in {h.edges for h in histories}) != (witness is not None)
        for extremum, witness in ((must, must_order), (may, may_order))
    ):
        raise AssertionError("extremal augmented DAG disagrees with history enumeration")
    passes = sum(history.passes for history in histories)
    completion: Conclusion
    if passes == len(histories):
        completion = "supported"
    elif not passes:
        completion = "violated"
    else:
        completion = "inconclusive"
    conclusion: Conclusion
    basis: Literal["must-saturation", "may-deficiency", "unresolved-middle"]
    completeness: Literal["one_sided_exact", "mixed_exact", "incomplete"]
    if must_deficiency is None:
        conclusion, basis, completeness = "supported", "must-saturation", "one_sided_exact"
    elif may_deficiency is not None:
        conclusion, basis, completeness = "violated", "may-deficiency", "one_sided_exact"
    else:
        conclusion, basis = "inconclusive", "unresolved-middle"
        completeness = "mixed_exact" if 0 < passes < len(histories) else "incomplete"
    return BoxResult(
        conclusion,
        basis,
        completeness,
        completion,
        must,
        may,
        must_matching,
        may_matching,
        must_deficiency,
        may_deficiency,
        tuple(histories),
        must_order,
        may_order,
        must_cycle,
        may_cycle,
    )


@dataclass(frozen=True)
class _Formula:
    operator: str
    atom: str | None = None
    literal: bool | None = None
    children: tuple[_Formula, ...] = ()


def finite_word_truth(
    ast: object, word: tuple[dict[str, bool], ...], *, declared_atoms: tuple[str, ...]
) -> bool:
    """Reference-only finite-word truth, explicitly not a trace monitor or admission."""
    if type(word) is not tuple or len(word) > MAX_WORD_POSITIONS:
        raise OracleResourceLimit("finite word bound exceeded")
    if (
        type(declared_atoms) is not tuple
        or len(declared_atoms) > MAX_FORMULA_NODES
        or any(type(atom) is not str or not 0 < len(atom) <= 128 for atom in declared_atoms)
        or len(set(declared_atoms)) != len(declared_atoms)
    ):
        raise ValueError("invalid finite-word predicate registry")
    known = set(declared_atoms)
    for row in word:
        if (
            type(row) is not dict
            or len(row) != len(known)
            or set(row) != known
            or any(type(value) is not bool for value in row.values())
        ):
            raise ValueError("finite word requires exact declared boolean predicates")
    nodes = 0

    def parse(value: object, depth: int) -> _Formula:
        nonlocal nodes
        nodes += 1
        if nodes > MAX_FORMULA_NODES or depth > MAX_FORMULA_DEPTH:
            raise OracleResourceLimit("finite formula bound exceeded")
        if type(value) is bool:
            return _Formula("literal", literal=value)
        if type(value) is not dict or len(value) != 1:
            raise ValueError("finite formula requires exactly one operator")
        operator, expression = next(iter(cast(dict[object, object], value).items()))
        if operator == "atom" and type(expression) is str and expression in known:
            return _Formula("atom", atom=expression)
        if operator in ("not", "X", "Xw", "F", "G"):
            return _Formula(str(operator), children=(parse(expression, depth + 1),))
        if (
            operator in ("and", "or", "implies", "U", "W")
            and type(expression) is list
            and (len(expression) == 2)
        ):
            return _Formula(str(operator), children=tuple(parse(v, depth + 1) for v in expression))
        raise ValueError("unknown operator, atom or arity")

    formula = parse(ast, 1)
    cache: dict[tuple[_Formula, int], bool] = {}

    def truth(node: _Formula, position: int) -> bool:
        key = (node, position)
        if key not in cache:
            cache[key] = evaluate(node, position)
        return cache[key]

    def evaluate(node: _Formula, position: int) -> bool:
        op, children = node.operator, node.children
        remaining = range(position, len(word))
        if op == "literal":
            assert node.literal is not None
            return node.literal
        if op == "atom":
            assert node.atom is not None
            return position < len(word) and word[position][node.atom]
        if op == "not":
            return not truth(children[0], position)
        if op == "and":
            return truth(children[0], position) and truth(children[1], position)
        if op == "or":
            return truth(children[0], position) or truth(children[1], position)
        if op == "implies":
            return not truth(children[0], position) or truth(children[1], position)
        if op in ("X", "Xw"):
            return op == "Xw" if position + 1 >= len(word) else truth(children[0], position + 1)
        if op == "F":
            return any(truth(children[0], index) for index in remaining)
        if op == "G":
            return all(truth(children[0], index) for index in remaining)
        until = any(
            truth(children[1], index)
            and all(truth(children[0], earlier) for earlier in range(position, index))
            for index in remaining
        )
        return until or (op == "W" and all(truth(children[0], i) for i in remaining))

    return truth(formula, 0)


def first_precedence_reference(
    word: tuple[tuple[bool, bool], ...],
    *,
    required_history_closed: bool,
    observation_closed: bool,
) -> Conclusion:
    """Legacy non-strict first precedence; not an action-authorization predicate.

    A pair is (approval-present, action-present) at a qualified abstract position.
    An unclosed required prefix does not establish precedence; observed approval
    at a verified prefix settles the non-strict formula even if observation is open.
    """
    if type(word) is not tuple or len(word) > MAX_WORD_POSITIONS:
        raise OracleResourceLimit("finite first-precedence word bound exceeded")
    if (
        type(required_history_closed) is not bool
        or type(observation_closed) is not bool
        or any(
            type(row) is not tuple or len(row) != 2 or any(type(v) is not bool for v in row)
            for row in word
        )
    ):
        raise ValueError("explicit finite first-precedence flags required")
    if not required_history_closed:
        return "inconclusive"
    for approval, action in word:
        if approval:
            return "supported"
        if action:
            return "violated"
    return "supported" if observation_closed else "inconclusive"


@dataclass(frozen=True)
class Grant:
    identifier: str
    issued: Fraction
    start: Fraction
    end: Fraction
    compatible: frozenset[str] | None = None


@dataclass(frozen=True)
class Execution:
    identifier: str
    instant: Fraction
    consumed: str | None = None


@dataclass(frozen=True)
class UnitCapacityResult:
    conclusion: Conclusion | None
    status: Literal["valid", "invalid"]
    matching: tuple[tuple[str, str], ...] = ()
    reason: str | None = None
    authorization_effect: Literal["none"] = "none"


def unit_capacity_reference(
    grants: tuple[Grant, ...],
    executions: tuple[Execution, ...],
    *,
    semantics: Literal["declared_allocator", "allocation_feasibility", "observed_consumption"],
    history_closed: bool,
) -> UnitCapacityResult:
    """Finite qualified-total-order reference for the eight simple MATCH seeds.

    Timestamps are exact rationals provided by the synthetic adapter, not evidence
    of actual order. Missing consumption is not rematched. This reference does not
    recognize arbitrary allocation domains or prove a production admission.
    """
    if type(grants) is not tuple or type(executions) is not tuple:
        raise ValueError("immutable finite tuples required")
    if len(grants) + len(executions) > MAX_VERTICES:
        raise OracleResourceLimit("unit-capacity vertex bound exceeded")
    if semantics not in ("declared_allocator", "allocation_feasibility", "observed_consumption"):
        raise ValueError("unknown unit-capacity semantics")
    if type(history_closed) is not bool:
        raise ValueError("explicit history closure required")
    if any(type(g) is not Grant for g in grants) or any(
        type(e) is not Execution for e in executions
    ):
        raise ValueError("typed grant and execution data required")
    ids = tuple(g.identifier for g in grants) + tuple(e.identifier for e in executions)
    if any(type(i) is not str or not 0 < len(i) <= 128 or not i.isascii() for i in ids) or len(
        set(ids)
    ) != len(ids):
        raise ValueError("invalid finite reference identity")
    numbers = [v for g in grants for v in (g.issued, g.start, g.end)] + [
        e.instant for e in executions
    ]
    if any(
        type(n) is not Fraction or max(n.numerator.bit_length(), n.denominator.bit_length()) > 4096
        for n in numbers
    ):
        raise ValueError("finite times require bounded exact rationals")
    execution_ids = {e.identifier for e in executions}
    if any(
        g.start < g.issued
        or g.end < g.start
        or (
            g.compatible is not None
            and (type(g.compatible) is not frozenset or not g.compatible <= execution_ids)
        )
        for g in grants
    ):
        raise ValueError("invalid grant interval or compatibility")
    if any(
        e.consumed is not None and (type(e.consumed) is not str or len(e.consumed) > 128)
        for e in executions
    ):
        raise ValueError("invalid recorded consumption identity")

    def eligible(grant: Grant, execution: Execution) -> bool:
        return (
            grant.issued < execution.instant
            and grant.start <= execution.instant <= grant.end
            and (grant.compatible is None or execution.identifier in grant.compatible)
        )

    if semantics == "declared_allocator":
        if (
            any(g.compatible is not None for g in grants)
            or len({e.instant for e in executions}) != len(executions)
            or len({(g.end, g.issued) for g in grants}) != len(grants)
            or any(g.issued == e.instant for g in grants for e in executions)
        ):
            return UnitCapacityResult(None, "invalid", reason="ALLOCATOR_DOMAIN_UNSUPPORTED")
        if not history_closed:
            return UnitCapacityResult("inconclusive", "valid")
        remaining = set(grants)
        matched: list[tuple[str, str]] = []
        for execution in sorted(executions, key=lambda e: (e.instant, e.identifier)):
            candidates = [g for g in remaining if eligible(g, execution)]
            if not candidates:
                return UnitCapacityResult("violated", "valid", tuple(matched))
            chosen = min(candidates, key=lambda g: (g.end, g.issued, g.identifier))
            remaining.remove(chosen)
            matched.append((execution.identifier, chosen.identifier))
        return UnitCapacityResult("supported", "valid", tuple(matched))
    if semantics == "observed_consumption":
        by_id = {g.identifier: g for g in grants}
        seen: set[str] = set()
        missing = False
        for execution in executions:
            if execution.consumed is None:
                missing = True
                continue
            grant = by_id.get(execution.consumed)
            if grant is None:
                if history_closed:
                    return UnitCapacityResult("violated", "valid")
                missing = True
                continue
            if grant.identifier in seen or not eligible(grant, execution):
                return UnitCapacityResult("violated", "valid")
            seen.add(grant.identifier)
        return UnitCapacityResult(
            "inconclusive" if missing or not history_closed else "supported", "valid"
        )

    if not history_closed:
        return UnitCapacityResult("inconclusive", "valid")
    approval_keys = tuple(sorted(g.identifier.encode("ascii") for g in grants))
    action_keys = tuple(sorted(e.identifier.encode("ascii") for e in executions))
    pairs = frozenset(
        (g.identifier.encode("ascii"), e.identifier.encode("ascii"))
        for g, e in product(grants, executions)
        if eligible(g, e)
    )
    matching = _maximum_matching(approval_keys, action_keys, pairs, MAX_ASSIGNMENTS)
    return UnitCapacityResult(
        "supported" if matching.cardinality == len(executions) else "violated",
        "valid",
        tuple((e.decode("ascii"), a.decode("ascii")) for a, e in matching.edges),
    )
