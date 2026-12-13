"""Bounded unpooled exploratory topology data; no confirmatory test or veto.

Estimand meanings, source completeness, SCC maximality and actual resource
observations require pinned owner-contract resolution. No topology is computed.
"""

from __future__ import annotations

import hashlib
from typing import Annotated, Literal, Self, TypeAlias

from pydantic import BeforeValidator, Field, model_validator

from agent_assure.canonical.jcs import canonical_bytes
from agent_assure.schema.v1_base import (
    V1Artifact,
    V1ClosedValue,
    V1Count,
    V1Digest,
    V1ExactRational,
    V1Identifier,
    V1PositiveCount,
    V1Reason,
    V1Tuple,
)
from agent_assure.schema.v1_evidence import EvidencePinnedContract, EvidenceSignedReference
from agent_assure.schema.v1_identity import SourceEventIdentity

MAX_TOPOLOGY_SOURCES = 128
MAX_TOPOLOGY_STATES = 1024
MAX_TOPOLOGY_EDGES = 4096
MAX_TOPOLOGY_COMPONENTS = 1024
MAX_TOPOLOGY_METRICS = 2048


def _false(value: object) -> object:
    if type(value) is not bool or value is not False:
        raise ValueError("exploratory reports require the exact false boolean")
    return value


def _true(value: object) -> object:
    if type(value) is not bool or value is not True:
        raise ValueError("unpooled exposure requires the exact true boolean")
    return value


TopologyFalse: TypeAlias = Annotated[Literal[False], BeforeValidator(_false)]
TopologyTrue: TypeAlias = Annotated[Literal[True], BeforeValidator(_true)]


def _key(value: V1ClosedValue) -> bytes:
    return canonical_bytes(value.model_dump(mode="json"))


def _ordered(values: tuple[V1ClosedValue, ...], label: str) -> None:
    keys = [_key(value) for value in values]
    if keys != sorted(set(keys)):
        raise ValueError(label + " requires unique canonical byte order")


def _fraction(value: V1ExactRational) -> tuple[int, int]:
    numerator, denominator = int(value.numerator), int(value.denominator)
    if numerator < 0:
        raise ValueError("exploratory exposure/uncertainty data cannot be negative")
    return numerator, denominator


def _at_most(left: V1ExactRational, right: V1ExactRational) -> bool:
    ln, ld = _fraction(left)
    rn, rd = _fraction(right)
    return ln * rd <= rn * ld


class TopologySource(V1ClosedValue):
    source_identity: SourceEventIdentity
    source_evidence_digest: V1Digest
    group_id: V1Identifier
    cluster_id: V1Identifier
    source_contract: EvidencePinnedContract
    source_resolution: EvidenceSignedReference

    @model_validator(mode="after")
    def require_exact_source_owner(self) -> Self:
        if self.source_resolution.owner_contract != self.source_contract:
            raise ValueError("exploratory source resolution differs from its pinned owner contract")
        return self


class TopologyPolicyBindings(V1ClosedValue):
    transition_definition: EvidenceSignedReference
    cluster_definition: EvidenceSignedReference
    state_identity_definition: EvidenceSignedReference
    protected_state_policy: EvidenceSignedReference
    exploratory_selection_policy: EvidenceSignedReference
    pooling_policy: EvidenceSignedReference
    resource_profile: EvidenceSignedReference
    uncertainty_definition: EvidenceSignedReference
    advisory_limitations: EvidenceSignedReference


class TopologyStateExposure(V1ClosedValue):
    group_id: V1Identifier
    state_id: V1Identifier
    category: Literal[
        "ordinary",
        "success",
        "unsafe_termination",
        "abort",
        "review_bypass",
        "other_contract_critical",
    ]
    protection: Literal["protected", "unprotected"]
    terminal: bool
    exposure_count: V1Count
    departure_count: V1Count
    terminal_count: V1Count
    novelty: Literal["existing", "new", "re_emergent"]
    novelty_evidence: EvidenceSignedReference

    @model_validator(mode="after")
    def require_unpooled_protected_terminal_data(self) -> Self:
        if (self.category != "ordinary" or self.terminal) and self.protection != "protected":
            raise ValueError(
                "safety-material and terminal states must remain individually protected"
            )
        if self.departure_count > self.exposure_count or self.terminal_count > self.exposure_count:
            raise ValueError("state departures/terminal counts exceed exact exposure")
        if self.terminal and (
            self.departure_count != 0 or self.terminal_count != self.exposure_count
        ):
            raise ValueError("terminal state exposure remains counted despite zero departures")
        if not self.terminal and self.terminal_count != 0:
            raise ValueError("nonterminal state cannot absorb terminal-category counts")
        return self


class TopologyEdge(V1ClosedValue):
    group_id: V1Identifier
    source_state_id: V1Identifier
    target_state_id: V1Identifier
    transition_count: V1PositiveCount


class TopologyComponent(V1ClosedValue):
    group_id: V1Identifier
    component_id: V1Identifier
    state_ids: Annotated[V1Tuple[V1Identifier], Field(min_length=1, max_length=MAX_TOPOLOGY_STATES)]
    decomposition_result: EvidenceSignedReference

    @model_validator(mode="after")
    def require_unique_canonical_members(self) -> Self:
        if self.state_ids != tuple(
            sorted(set(self.state_ids), key=lambda value: value.encode("utf-8"))
        ):
            raise ValueError("supplied SCC membership requires unique canonical state order")
        return self


class TopologySelfLoop(V1ClosedValue):
    group_id: V1Identifier
    state_id: V1Identifier
    transition_count: V1PositiveCount


class TopologyTwoCycle(V1ClosedValue):
    group_id: V1Identifier
    first_state_id: V1Identifier
    second_state_id: V1Identifier
    first_to_second_count: V1PositiveCount
    second_to_first_count: V1PositiveCount

    @model_validator(mode="after")
    def require_canonical_distinct_pair(self) -> Self:
        if self.first_state_id.encode("utf-8") >= self.second_state_id.encode("utf-8"):
            raise ValueError("two-cycle requires distinct canonical state order")
        return self


class TopologyDiagnosticInterval(V1ClosedValue):
    availability: Literal["diagnostic_interval"]
    lower: V1ExactRational
    upper: V1ExactRational
    assurance: Literal["diagnostic"]
    owner_contract: EvidencePinnedContract
    result_reference: EvidenceSignedReference

    @model_validator(mode="after")
    def require_ordered_interval(self) -> Self:
        if not _at_most(self.lower, self.upper):
            raise ValueError("diagnostic uncertainty interval is reversed")
        if self.result_reference.owner_contract != self.owner_contract:
            raise ValueError("uncertainty result differs from its pinned estimand owner")
        return self


class TopologyUncertaintyUnavailable(V1ClosedValue):
    availability: Literal["unavailable"]
    reason: V1Reason
    resource_or_method_receipt: EvidenceSignedReference


TopologyUncertainty: TypeAlias = Annotated[
    TopologyDiagnosticInterval | TopologyUncertaintyUnavailable, Field(discriminator="availability")
]


class TopologyMetric(V1ClosedValue):
    group_id: V1Identifier
    state_id: V1Identifier
    metric_kind: Literal["return", "dwell", "run_concentration"]
    quantity_kind: Literal["count", "duration", "fraction", "dimensionless"]
    unit: V1Identifier
    estimand_contract: EvidencePinnedContract
    availability: Literal["estimated", "unavailable"]
    point_estimate: V1ExactRational | None
    uncertainty: TopologyUncertainty
    unavailable_reason: V1Reason | None
    result_reference: EvidenceSignedReference

    @model_validator(mode="after")
    def require_typed_diagnostic_quantity(self) -> Self:
        if self.result_reference.owner_contract != self.estimand_contract:
            raise ValueError("exploratory metric is not bound to its exact estimand contract")
        if self.availability == "unavailable":
            if (
                self.point_estimate is not None
                or self.unavailable_reason is None
                or not isinstance(self.uncertainty, TopologyUncertaintyUnavailable)
            ):
                raise ValueError(
                    "unavailable metric needs an explicit reason/receipt, never a fabricated point"
                )
            return self
        if self.point_estimate is None or self.unavailable_reason is not None:
            raise ValueError("estimated metric requires its point and no unavailable placeholder")
        numerator, denominator = _fraction(self.point_estimate)
        if self.quantity_kind == "fraction" and numerator > denominator:
            raise ValueError("fraction estimate is outside zero to one")
        if self.quantity_kind == "count" and denominator != 1:
            raise ValueError("exact count representation must have denominator one")
        if isinstance(self.uncertainty, TopologyDiagnosticInterval):
            if not _at_most(self.uncertainty.lower, self.point_estimate) or not _at_most(
                self.point_estimate, self.uncertainty.upper
            ):
                raise ValueError("diagnostic interval does not contain its supplied point")
            if self.quantity_kind == "fraction":
                upper_n, upper_d = _fraction(self.uncertainty.upper)
                if upper_n > upper_d:
                    raise ValueError("fraction uncertainty exceeds one")
        return self


class TopologyResourceLimits(V1ClosedValue):
    selected_state_budget: Annotated[V1PositiveCount, Field(le=MAX_TOPOLOGY_STATES)]
    selected_edge_budget: Annotated[V1PositiveCount, Field(le=MAX_TOPOLOGY_EDGES)]
    wall_milliseconds: V1PositiveCount
    memory_bytes: V1PositiveCount
    work_units: V1PositiveCount


class TopologyResourceReceipt(V1ClosedValue):
    limits: TopologyResourceLimits
    profile_digest: V1Digest
    observed_wall_milliseconds: V1Count
    observed_peak_memory_bytes: V1Count
    observed_work_units: V1Count
    observed_state_count: V1Count
    observed_edge_count: V1Count
    protected_state_count: V1Count
    retained_state_count: V1Count
    retained_edge_count: V1Count
    unpooled_state_ledger: EvidenceSignedReference
    unpooled_edge_ledger: EvidenceSignedReference
    truncation_reason: Literal[
        "none",
        "state_budget",
        "edge_budget",
        "wall_budget",
        "memory_budget",
        "work_budget",
        "protected_state_budget",
    ]
    immutable_resource_receipt: EvidenceSignedReference


class TopologyAnalyzedState(V1ClosedValue):
    group_id: V1Identifier
    state_id: V1Identifier


class StructuralExploratoryTopologyReport(V1Artifact):
    contract_id: Literal["structural-exploratory-topology-report/v1"]
    artifact_kind: Literal["structural-exploratory-topology-report"]
    self_digest: V1Digest
    scope_digest: V1Digest
    sources: Annotated[
        V1Tuple[TopologySource], Field(min_length=1, max_length=MAX_TOPOLOGY_SOURCES)
    ]
    policies: TopologyPolicyBindings
    states: Annotated[
        V1Tuple[TopologyStateExposure], Field(min_length=1, max_length=MAX_TOPOLOGY_STATES)
    ]
    edges: Annotated[V1Tuple[TopologyEdge], Field(max_length=MAX_TOPOLOGY_EDGES)]
    components: Annotated[V1Tuple[TopologyComponent], Field(max_length=MAX_TOPOLOGY_COMPONENTS)]
    self_loops: Annotated[V1Tuple[TopologySelfLoop], Field(max_length=MAX_TOPOLOGY_STATES)]
    two_cycles: Annotated[V1Tuple[TopologyTwoCycle], Field(max_length=MAX_TOPOLOGY_EDGES)]
    metrics: Annotated[V1Tuple[TopologyMetric], Field(max_length=MAX_TOPOLOGY_METRICS)]
    analyzed_state_keys: Annotated[
        V1Tuple[TopologyAnalyzedState], Field(max_length=MAX_TOPOLOGY_STATES)
    ]
    source_set_digest: V1Digest
    unpooled_state_set_digest: V1Digest
    unpooled_edge_set_digest: V1Digest
    resources: TopologyResourceReceipt
    evaluation_status: Literal[
        "evaluated",
        "partial_resource_limit",
        "not_evaluated_resource_limit",
        "not_evaluated_protected_state_budget",
    ]
    advisory_limitations: Annotated[V1Tuple[V1Reason], Field(min_length=1, max_length=32)]
    unpooled: TopologyTrue
    authorization_effect: Literal["none"]
    veto_authority: TopologyFalse
    mutates_frozen_confirmatory_map: TopologyFalse

    @model_validator(mode="after")
    def require_protected_unpooled_advisory_data(self) -> Self:
        for values, label in (
            (self.sources, "exploratory sources"),
            (self.states, "unpooled states"),
            (self.edges, "unpooled edges"),
            (self.components, "supplied SCCs"),
            (self.self_loops, "self loops"),
            (self.two_cycles, "two cycles"),
            (self.metrics, "exploratory metrics"),
            (self.analyzed_state_keys, "analyzed states"),
        ):
            _ordered(values, label)
        source_keys = {
            canonical_bytes(row.source_identity.model_dump(mode="json")) for row in self.sources
        }
        if len(source_keys) != len(self.sources):
            raise ValueError("exploratory source identity repeats")
        groups = {row.group_id for row in self.sources}
        states = {(row.group_id, row.state_id): row for row in self.states}
        if len(states) != len(self.states) or any(group not in groups for group, _ in states):
            raise ValueError("state set repeats a key or invents a source group")
        edges: dict[tuple[str, str, str], int] = {}
        retained_departures: dict[tuple[str, str], int] = {}
        for row in self.edges:
            source = (row.group_id, row.source_state_id)
            target = (row.group_id, row.target_state_id)
            key = (row.group_id, row.source_state_id, row.target_state_id)
            if key in edges or source not in states or target not in states:
                raise ValueError("edge repeats or has an unknown unpooled endpoint")
            if states[source].terminal:
                raise ValueError("terminal state cannot acquire an outgoing transition")
            edges[key] = row.transition_count
            retained_departures[source] = retained_departures.get(source, 0) + row.transition_count
        resource = self.resources
        if resource.retained_state_count != len(states) or resource.retained_edge_count != len(
            edges
        ):
            raise ValueError("resource retained counts disagree with exact unpooled rows")
        if resource.observed_state_count < len(states) or resource.observed_edge_count < len(edges):
            raise ValueError("resource receipt has fewer observed than retained rows")
        protected = {key for key, state in states.items() if state.protection == "protected"}
        if resource.protected_state_count != len(protected):
            raise ValueError("every observed protected state must remain individually retained")
        selected = {(row.group_id, row.state_id) for row in self.analyzed_state_keys}
        if len(selected) != len(self.analyzed_state_keys) or not selected <= set(states):
            raise ValueError("analysis keys repeat or invent a pooled/unknown state")
        over_protected = len(protected) > resource.limits.selected_state_budget
        if over_protected:
            if (
                self.evaluation_status != "not_evaluated_protected_state_budget"
                or selected
                or resource.truncation_reason != "protected_state_budget"
            ):
                raise ValueError(
                    "protected budget exhaustion must stop analysis without erasing"
                    " protected counts"
                )
        elif self.evaluation_status == "not_evaluated_protected_state_budget":
            raise ValueError("protected-budget status has no corresponding exhausted budget")
        if len(selected) > resource.limits.selected_state_budget:
            raise ValueError("selected analysis exceeds its pinned state budget")
        if self.evaluation_status == "evaluated":
            if (
                resource.truncation_reason != "none"
                or selected != set(states)
                or resource.observed_state_count != len(states)
                or resource.observed_edge_count != len(edges)
                or resource.observed_wall_milliseconds > resource.limits.wall_milliseconds
                or resource.observed_peak_memory_bytes > resource.limits.memory_bytes
                or resource.observed_work_units > resource.limits.work_units
                or len(edges) > resource.limits.selected_edge_budget
                or {group for group, _ in states} != groups
            ):
                raise ValueError(
                    "evaluated exploratory data cannot hide truncation or exhausted resources"
                )
        elif resource.truncation_reason == "none":
            raise ValueError(
                "partial/not-evaluated resource outcome requires an explicit resource receipt"
            )
        if self.evaluation_status.startswith("not_evaluated") and (
            selected or self.components or self.metrics
        ):
            raise ValueError("not evaluated cannot manufacture topology estimates or decomposition")
        if (
            self.evaluation_status in {"evaluated", "partial_resource_limit"}
            and not protected <= selected
        ):
            raise ValueError("analysis cannot exclude a retained protected state")
        if self.evaluation_status == "partial_resource_limit" and (
            not selected or not (self.components or self.metrics)
        ):
            raise ValueError("partial analysis needs actual bounded supplied analysis data")
        exact_edges = resource.observed_edge_count == len(edges)
        for state_key, state in states.items():
            departures = retained_departures.get(state_key, 0)
            if exact_edges and departures != state.departure_count:
                raise ValueError("unpooled departures differ from exact edge counts")
            if not exact_edges and departures > state.departure_count:
                raise ValueError("retained transitions exceed the state's departure count")
        expected_loops = {
            (group, source): count
            for (group, source, target), count in edges.items()
            if source == target
        }
        actual_loops = {
            (row.group_id, row.state_id): row.transition_count for row in self.self_loops
        }
        if actual_loops != expected_loops or len(actual_loops) != len(self.self_loops):
            raise ValueError("self-loop rows must preserve exact retained loop counts")
        expected_pairs = {
            (group, source, target): (count, edges[(group, target, source)])
            for (group, source, target), count in edges.items()
            if source.encode("utf-8") < target.encode("utf-8") and (group, target, source) in edges
        }
        actual_pairs = {
            (row.group_id, row.first_state_id, row.second_state_id): (
                row.first_to_second_count,
                row.second_to_first_count,
            )
            for row in self.two_cycles
        }
        if actual_pairs != expected_pairs or len(actual_pairs) != len(self.two_cycles):
            raise ValueError("two-cycle rows must preserve exact retained reciprocal edges")
        component_members: set[tuple[str, str]] = set()
        component_keys: set[tuple[str, str]] = set()
        multi_state_components: dict[tuple[str, str], str] = {}
        for component_row in self.components:
            component_key = (component_row.group_id, component_row.component_id)
            members = {(component_row.group_id, state) for state in component_row.state_ids}
            if (
                component_key in component_keys
                or not members <= selected
                or members & component_members
            ):
                raise ValueError(
                    "supplied SCC partition overlaps or has unknown/unselected members"
                )
            component_keys.add(component_key)
            component_members.update(members)
            if self.evaluation_status == "evaluated" and len(members) > 1:
                multi_state_components.update(dict.fromkeys(members, component_row.component_id))
        if self.evaluation_status == "evaluated" and component_members != selected:
            raise ValueError("complete supplied decomposition must cover every analyzed state")
        metric_keys: set[tuple[str, str, str]] = set()
        for metric_row in self.metrics:
            metric_key = (metric_row.group_id, metric_row.state_id, metric_row.metric_kind)
            if (
                metric_key in metric_keys
                or (metric_row.group_id, metric_row.state_id) not in selected
            ):
                raise ValueError("metric duplicates or binds an unanalyzed unpooled state")
            metric_keys.add(metric_key)
        if self.evaluation_status == "evaluated":
            required_metrics = {
                (group, state, kind)
                for group, state in selected
                for kind in ("return", "dwell", "run_concentration")
            }
            if metric_keys != required_metrics:
                raise ValueError(
                    "evaluated exploratory view must retain each metric or explicit"
                    " unavailable data"
                )
        for label, values, actual in (
            ("exploratory-topology-sources/v1", self.sources, self.source_set_digest),
            (
                "exploratory-topology-unpooled-states/v1",
                self.states,
                self.unpooled_state_set_digest,
            ),
            ("exploratory-topology-unpooled-edges/v1", self.edges, self.unpooled_edge_set_digest),
        ):
            expected = (
                "sha256:"
                + hashlib.sha256(
                    ("agent-assure:" + label).encode("ascii")
                    + b"\0"
                    + canonical_bytes([value.model_dump(mode="json") for value in values])
                ).hexdigest()
            )
            if actual != expected:
                raise ValueError("exploratory exact source/state/edge digest mismatch")
        if multi_state_components:
            # Necessary for strong connectivity in the exact retained graph.
            outgoing: set[tuple[str, str]] = set()
            incoming: set[tuple[str, str]] = set()
            for group, source_state, target_state in edges:
                if source_state == target_state:
                    continue
                source_key, target_key = (group, source_state), (group, target_state)
                component = multi_state_components.get(source_key)
                if component is not None and multi_state_components.get(target_key) == component:
                    outgoing.add(source_key)
                    incoming.add(target_key)
            if (
                not multi_state_components.keys() <= outgoing
                or not multi_state_components.keys() <= incoming
            ):
                raise ValueError(
                    "multi-state SCC member lacks an internal incoming or outgoing edge"
                )
        if self.evaluation_status == "evaluated":
            for group, first, second in expected_pairs:
                component = multi_state_components.get((group, first))
                if component is None or component != multi_state_components.get((group, second)):
                    raise ValueError("reciprocal transitions cannot span different supplied SCCs")
        return self
