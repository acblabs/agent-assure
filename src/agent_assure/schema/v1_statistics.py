"""Closed statistical wire data; no allocator, numeric method or writer."""

from __future__ import annotations

from fractions import Fraction
from typing import Annotated, Literal, Self, TypeAlias

from pydantic import Field, model_validator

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
    V1UtcTime,
)
from agent_assure.schema.v1_identity import SourceEventIdentity

MAX_STAT_ENDPOINTS = 64
MAX_STAT_POSITIONS = 4096
MAX_STAT_CONSUMERS = 256
StatPosition: TypeAlias = Annotated[int, Field(strict=True, ge=1, le=MAX_STAT_POSITIONS)]
StatPrefix: TypeAlias = Annotated[int, Field(strict=True, ge=0, le=MAX_STAT_POSITIONS)]
StatBinary: TypeAlias = Annotated[int, Field(strict=True, ge=0, le=1)]


def _ratio(value: V1ExactRational) -> Fraction:
    # All strings passed the bounded canonical representation before conversion.
    return Fraction(int(value.numerator), int(value.denominator))


class StatisticalScope(V1ClosedValue):
    family_root_digest: V1Digest
    family_root_creation_receipt_digest: V1Digest
    program_decision_digest: V1Digest
    required_claim_namespace_digest: V1Digest
    population_frame_digest: V1Digest
    policy_lineage_digest: V1Digest
    horizon_closure_policy_digest: V1Digest
    tenant_id: V1Identifier


class StatisticalProtocolBindings(V1ClosedValue):
    sampling_design_id: Literal["iid-superpopulation-draw/v1"]
    sampling_design_digest: V1Digest
    frozen_probability_distribution_digest: V1Digest
    cluster_derivation_digest: V1Digest
    reducer_digest: V1Digest
    within_draw_protocol_digest: V1Digest
    full_filtration_contract_digest: V1Digest
    model_identity_requirement_digest: V1Digest
    stationarity_assumption_digest: V1Digest
    quarantine_protocol_digest: V1Digest
    retry_protocol_digest: V1Digest
    missingness_protocol_digest: V1Digest
    retry_attempt_limit: Annotated[int, Field(strict=True, ge=1, le=64)]
    draw_timeout_seconds: Annotated[int, Field(strict=True, ge=1, le=86_400)]


class StatisticalWorkProfile(V1ClosedValue):
    work_profile_digest: V1Digest
    arithmetic_profile_digest: V1Digest
    maximum_digits: Annotated[int, Field(strict=True, ge=1, le=1024)]
    maximum_operations: Annotated[int, Field(strict=True, ge=1, le=10_000_000)]
    maximum_precision_bits: Annotated[int, Field(strict=True, ge=1, le=16_384)]
    maximum_wall_seconds: Annotated[int, Field(strict=True, ge=1, le=1800)]
    maximum_memory_bytes: Annotated[int, Field(strict=True, ge=1, le=2_147_483_648)]


class FixedStatisticalSchedule(V1ClosedValue):
    predictable_update_protocol_id: Literal["fixed-batch-boundary/v1"]
    batch_schedule_parameters_digest: V1Digest
    batch_assignment_digest: V1Digest
    horizon: StatPosition
    first_batch_size: StatPosition
    batch_size: StatPosition
    maximum_in_flight: StatPosition
    analysis_order: Literal["registered_position_order"]
    next_batch_gate: Literal["all_launched_positions_terminal"]

    @model_validator(mode="after")
    def _check_fixed_schedule(self) -> Self:
        if self.first_batch_size != min(self.batch_size, self.horizon):
            raise ValueError("first fixed batch must equal min(batch size, horizon)")
        if self.maximum_in_flight > min(self.batch_size, self.horizon):
            raise ValueError("fixed schedule in-flight count exceeds a batch")
        return self


class RampStatisticalSchedule(V1ClosedValue):
    predictable_update_protocol_id: Literal["geometric-batch-ramp/v1"]
    batch_schedule_parameters_digest: V1Digest
    batch_assignment_digest: V1Digest
    horizon: StatPosition
    first_batch_size: Annotated[int, Field(strict=True, ge=1, le=1)]
    batch_size_cap: StatPosition
    growth_factor: Annotated[int, Field(strict=True, ge=2, le=2)]
    maximum_in_flight: StatPosition
    analysis_order: Literal["registered_position_order"]
    next_batch_gate: Literal["all_launched_positions_terminal"]

    @model_validator(mode="after")
    def _check_ramp_schedule(self) -> Self:
        if type(self.first_batch_size) is not int:
            raise ValueError("ramp first-batch size requires integer one, not boolean")
        if self.maximum_in_flight > min(self.batch_size_cap, self.horizon):
            raise ValueError("ramp schedule in-flight count exceeds its cap")
        return self


StatisticalSchedule: TypeAlias = Annotated[
    FixedStatisticalSchedule | RampStatisticalSchedule,
    Field(discriminator="predictable_update_protocol_id"),
]


def _registered_batch_ranges(schedule: StatisticalSchedule) -> tuple[tuple[int, int], ...]:
    """Bounded declared schedule expansion; no sample allocation or execution."""
    ranges: list[tuple[int, int]] = []
    first = 1
    size = schedule.batch_size if isinstance(schedule, FixedStatisticalSchedule) else 1
    while first <= schedule.horizon:
        last = min(first + size - 1, schedule.horizon)
        ranges.append((first, last))
        first = last + 1
        if isinstance(schedule, RampStatisticalSchedule):
            size = min(size * schedule.growth_factor, schedule.batch_size_cap)
    return tuple(ranges)


def _require_declared_bet(
    direction: str, margin: V1ExactRational, bet_value: V1ExactRational
) -> None:
    margin_value, bet = _ratio(margin), _ratio(bet_value)
    lower = -Fraction(1, 2) / (1 - margin_value) if direction == "PASS" else Fraction(0)
    upper = Fraction(0) if direction == "PASS" else Fraction(1, 2) / margin_value
    if not lower <= bet <= upper:
        raise ValueError("declared D1 bet exceeds its registered directional half-cap")


class StatisticalDirectionRegistration(V1ClosedValue):
    direction: Literal["PASS", "FAIL"]
    method_id: Literal["bounded-mean-directional-e/v1"]
    method_version_digest: V1Digest
    decision_adapter_digest: V1Digest
    method_admission_digest: V1Digest
    qualification_digest: V1Digest
    # UNSIGNED proposed required-null branch for reserved/voided-unactivated.
    effective_alpha: V1ExactRational | None
    allocation_receipt_digest: V1Digest | None
    endpoint_weight: V1ExactRational

    @model_validator(mode="after")
    def _check_direction_allocation(self) -> Self:
        if (self.effective_alpha is None) != (self.allocation_receipt_digest is None):
            raise ValueError("direction alpha and allocation receipt must appear together")
        if self.effective_alpha is not None and not 0 < _ratio(self.effective_alpha) < 1:
            raise ValueError("active direction alpha must be strictly inside (0,1)")
        if not 0 < _ratio(self.endpoint_weight) <= 1:
            raise ValueError("active direction endpoint weight must lie in (0,1]")
        if self.direction == "PASS" and _ratio(self.endpoint_weight) != 1:
            raise ValueError("mandatory-AND PASS uses the full registration allocation")
        return self


class StatisticalReportingRegistration(V1ClosedValue):
    method_id: Literal["uniform-beta-binomial/v1"]
    method_version_digest: V1Digest
    method_admission_digest: V1Digest
    qualification_digest: V1Digest
    reporting_allocation: V1ExactRational
    coverage_policy_digest: V1Digest
    use: Literal["reporting_only"]

    @model_validator(mode="after")
    def _check_reporting_allocation(self) -> Self:
        if not 0 < _ratio(self.reporting_allocation) < 1:
            raise ValueError("B1 reporting allocation must lie strictly inside (0,1)")
        return self


class StatisticalEndpointRegistration(V1ClosedValue):
    endpoint_id: V1Identifier
    endpoint_definition_digest: V1Digest
    endpoint_protocol_digest: V1Digest
    normalized_lower: V1ExactRational
    normalized_upper: V1ExactRational
    registered_margin: V1ExactRational | None
    mandatory_pass: bool
    pass_direction: StatisticalDirectionRegistration | None
    fail_veto_direction: StatisticalDirectionRegistration | None
    reporting: StatisticalReportingRegistration | None

    @model_validator(mode="after")
    def _check_endpoint_roles(self) -> Self:
        if _ratio(self.normalized_lower) != 0 or _ratio(self.normalized_upper) != 1:
            raise ValueError("initial endpoint profile requires exact normalized [0,1]")
        has_d1 = self.pass_direction is not None or self.fail_veto_direction is not None
        if has_d1 != (self.registered_margin is not None):
            raise ValueError("margin is required exactly for instantiated D1 directions")
        if self.registered_margin is not None and not 0 < _ratio(self.registered_margin) < 1:
            raise ValueError("registered D1 margin must lie strictly inside (0,1)")
        if self.mandatory_pass != (self.pass_direction is not None):
            raise ValueError("only mandatory PASS directions are instantiated")
        if self.pass_direction is not None and self.pass_direction.direction != "PASS":
            raise ValueError("PASS field contains a different direction")
        if self.fail_veto_direction is not None and self.fail_veto_direction.direction != "FAIL":
            raise ValueError("FAIL-veto field contains a different direction")
        if (
            self.pass_direction is None
            and self.fail_veto_direction is None
            and self.reporting is None
        ):
            raise ValueError("endpoint has no registered process")
        return self


class StatisticalActivation(V1ClosedValue):
    registration_index: V1PositiveCount
    activation_receipt_digest: V1Digest
    activation_preview_digest: V1Digest
    preview_signature_receipt_digest: V1Digest
    expected_family_head_digest: V1Digest
    activated_statistical_identity_digest: V1Digest
    family_head_subject_binding: Literal["frozen_statistical_identity_and_allocation_record"]
    committed_family_head_digest: V1Digest
    alpha_spend_receipt_digest: V1Digest
    activated_at_utc: V1UtcTime
    informed_cost_acknowledgment_digest: V1Digest | None

    @model_validator(mode="after")
    def _require_prospective_activation_context(self) -> Self:
        if self.expected_family_head_digest == self.committed_family_head_digest:
            raise ValueError("activation must advance the exact expected family head")
        if self.registration_index >= 5 and self.informed_cost_acknowledgment_digest is None:
            raise ValueError(
                "registration index at least five requires informed-cost acknowledgment"
            )
        return self


class StatisticalRegistration(V1Artifact):
    contract_id: Literal["statistical-registration/v1"]
    artifact_kind: Literal["statistical-registration"]
    self_digest: V1Digest
    scope: StatisticalScope
    reservation_id: V1Identifier
    lifecycle: Literal["reserved", "activated", "closed", "voided_unactivated"]
    lifecycle_ledger_entry_digest: V1Digest
    lifecycle_ledger_subject_kind: Literal["frozen_statistical_identity"]
    lifecycle_ledger_subject_digest: V1Digest
    predecessor_ledger_entry_digest: V1Digest
    registration_index: V1PositiveCount | None
    activation: StatisticalActivation | None
    candidate_manifest_digest: V1Digest
    baseline_manifest_digest: V1Digest | None
    required_claim_manifest_digest: V1Digest
    model_identity_digest: V1Digest
    statistical_identity_digest: V1Digest
    protocol: StatisticalProtocolBindings
    schedule: StatisticalSchedule
    work_profile: StatisticalWorkProfile
    family_alpha_pass: V1ExactRational
    family_alpha_fail: V1ExactRational
    registration_weight_rule: Literal["telescoping_1_over_k_k_plus_one"]
    registration_weight: V1ExactRational | None
    endpoint_set_digest: V1Digest
    endpoints: Annotated[
        V1Tuple[StatisticalEndpointRegistration], Field(min_length=1, max_length=MAX_STAT_ENDPOINTS)
    ]
    combination_rule: Literal["mandatory_and_with_enabled_fail_veto"]
    precedence: Literal["CONFLICT>FAIL>PASS>OPEN"]
    close_policy: Literal["close-on-first-decisive-crossing/v1"]
    consumer_registry_digest: V1Digest
    qualification_envelope_digest: V1Digest
    future_position_generator_digest: V1Digest
    continuation_policy_digest: V1Digest
    issued_at_utc: V1UtcTime
    signer_id: V1Identifier
    authorization_effect: Literal["none"]

    @model_validator(mode="after")
    def _check_registration_structure(self) -> Self:
        allocated = self.lifecycle in ("activated", "closed")
        if allocated != (self.registration_index is not None):
            raise ValueError("only allocated lifecycle states carry a registration index")
        if allocated != (self.activation is not None) or allocated != (
            self.registration_weight is not None
        ):
            raise ValueError("allocation index, activation and exact weight must appear together")
        if self.lifecycle_ledger_subject_digest != self.statistical_identity_digest:
            raise ValueError(
                "lifecycle ledger must bind frozen identity rather than its own"
                " future registration payload"
            )
        for endpoint in self.endpoints:
            for direction in (endpoint.pass_direction, endpoint.fail_veto_direction):
                if direction is not None and (
                    allocated != (direction.allocation_receipt_digest is not None)
                    or allocated != (direction.effective_alpha is not None)
                ):
                    raise ValueError(
                        "allocation receipt and effective alpha exist exactly after allocation"
                    )
        if (
            self.activation is not None
            and self.activation.activated_statistical_identity_digest
            != self.statistical_identity_digest
        ):
            raise ValueError(
                "activation family head binds a different frozen registration identity"
            )
        alpha_pass, alpha_fail = _ratio(self.family_alpha_pass), _ratio(self.family_alpha_fail)
        if not 0 < alpha_pass < 1 or not 0 < alpha_fail < 1:
            raise ValueError("both family alpha budgets must lie strictly inside (0,1)")
        identifiers = tuple(endpoint.endpoint_id for endpoint in self.endpoints)
        if len(identifiers) != len(set(identifiers)):
            raise ValueError("ordered endpoint vector repeats an endpoint")
        rational_inputs = [self.family_alpha_pass, self.family_alpha_fail]
        for endpoint in self.endpoints:
            rational_inputs.extend((endpoint.normalized_lower, endpoint.normalized_upper))
            if endpoint.registered_margin is not None:
                rational_inputs.append(endpoint.registered_margin)
            if endpoint.reporting is not None:
                rational_inputs.append(endpoint.reporting.reporting_allocation)
            for direction in (endpoint.pass_direction, endpoint.fail_veto_direction):
                if direction is not None:
                    rational_inputs.append(direction.endpoint_weight)
                    if direction.effective_alpha is not None:
                        rational_inputs.append(direction.effective_alpha)
        if self.registration_weight is not None:
            rational_inputs.append(self.registration_weight)
        maximum_digits = self.work_profile.maximum_digits
        if any(
            max(len(value.numerator.removeprefix("-")), len(value.denominator)) > maximum_digits
            for value in rational_inputs
        ):
            raise ValueError("registration rational exceeds its declared digit profile")
        active_fail_weights = tuple(
            endpoint.fail_veto_direction.endpoint_weight
            for endpoint in self.endpoints
            if endpoint.fail_veto_direction is not None
        )
        distinct_denominators = {value.denominator for value in active_fail_weights}
        if (
            distinct_denominators
            and sum(len(value) for value in distinct_denominators)
            + len(str(len(active_fail_weights)))
            > maximum_digits
        ):
            raise ValueError(
                "declared digit profile cannot bound structural FAIL-weight accumulation"
            )
        fail_weights = sum(
            (
                _ratio(endpoint.fail_veto_direction.endpoint_weight)
                for endpoint in self.endpoints
                if endpoint.fail_veto_direction is not None
            ),
            Fraction(0),
        )
        if fail_weights > 1:
            raise ValueError("enabled FAIL-veto endpoint weights exceed one")
        if self.activation is not None and self.registration_weight is not None:
            index = self.activation.registration_index
            if index != self.registration_index:
                raise ValueError("activation allocates a different registration index")
            weight = Fraction(1, index * (index + 1))
            if _ratio(self.registration_weight) != weight:
                raise ValueError("registration weight differs from the exact telescoping rule")
            for endpoint in self.endpoints:
                for direction in (endpoint.pass_direction, endpoint.fail_veto_direction):
                    if direction is not None:
                        family_alpha = alpha_pass if direction.direction == "PASS" else alpha_fail
                        family_value = (
                            self.family_alpha_pass
                            if direction.direction == "PASS"
                            else self.family_alpha_fail
                        )
                        if (
                            len(family_value.denominator)
                            + len(self.registration_weight.denominator)
                            + len(direction.endpoint_weight.denominator)
                            > maximum_digits
                            or len(family_value.numerator)
                            + len(self.registration_weight.numerator)
                            + len(direction.endpoint_weight.numerator)
                            > maximum_digits
                        ):
                            raise ValueError(
                                "declared digit profile cannot bound structural allocation products"
                            )
                        expected = family_alpha * weight * _ratio(direction.endpoint_weight)
                        if direction.effective_alpha is None:
                            raise ValueError(
                                "allocated direction requires an exact effective alpha"
                            )
                        if _ratio(direction.effective_alpha) != expected:
                            raise ValueError(
                                "direction allocation does not match its exact family spend"
                            )
        return self


def _first_asserted_bundle_decision(
    rows: tuple[tuple[bool, bool, str, int | None], ...],
) -> tuple[str, int] | None:
    """Check declared prefix precedence only; never calculate a crossing."""
    candidates: list[tuple[int, str]] = []
    for _, fail_enabled, state, prefix in rows:
        if state == "CONFLICT" and prefix is not None:
            candidates.append((prefix, "CONFLICT"))
        elif fail_enabled and state == "FAIL" and prefix is not None:
            candidates.append((prefix, "FAIL"))
    mandatory = tuple(row for row in rows if row[0])
    if mandatory and all(
        state == "PASS" and prefix is not None for _, _, state, prefix in mandatory
    ):
        candidates.append(
            (max(int(prefix) for _, _, _, prefix in mandatory if prefix is not None), "PASS")
        )
    if not candidates:
        return None
    first = min(prefix for prefix, _ in candidates)
    states = {state for prefix, state in candidates if prefix == first}
    conclusion = "CONFLICT" if "CONFLICT" in states else "FAIL" if "FAIL" in states else "PASS"
    return conclusion, first


class StatisticalNumericResult(V1ClosedValue):
    """Asserted exact/enclosed result data; no certificate is trusted by parsing."""

    assurance: Literal["exact", "certified_enclosure"]
    lower: V1ExactRational
    upper: V1ExactRational
    algorithm_id: V1Identifier
    algorithm_version_digest: V1Digest
    source_digest: V1Digest
    protocol_digest: V1Digest
    arithmetic_profile_digest: V1Digest
    precision_bits: Annotated[int, Field(strict=True, ge=1, le=16_384)]
    rounding_policy_digest: V1Digest
    work_profile_digest: V1Digest
    work_status: Literal["completed", "NUMERIC_RESOLUTION_INSUFFICIENT", "resource_exhausted"]
    platform_dependency_profile_digest: V1Digest
    randomization_identity_digest: V1Digest | None
    enclosure_certificate_digest: V1Digest | None

    @model_validator(mode="after")
    def _check_numeric_representation(self) -> Self:
        if _ratio(self.lower) > _ratio(self.upper):
            raise ValueError("numeric enclosure endpoints are reversed")
        if self.assurance == "exact":
            if self.lower != self.upper or self.enclosure_certificate_digest is not None:
                raise ValueError(
                    "exact result uses identical bounds and explicit null enclosure proof"
                )
        elif self.enclosure_certificate_digest is None:
            raise ValueError("asserted enclosure requires its certificate reference")
        return self


class StatisticalBatchBet(V1ClosedValue):
    batch_ordinal: V1PositiveCount
    first_position: StatPosition
    last_position: StatPosition
    committed_last_position: StatPosition
    checkpoint_tick: V1Count
    checkpoint_evidence_digest: V1Digest
    bet: V1ExactRational

    @model_validator(mode="after")
    def _check_batch_range(self) -> Self:
        if not self.first_position <= self.last_position <= self.committed_last_position:
            raise ValueError("applied bet prefix must lie inside its immutable committed batch")
        return self


class StatisticalCrossing(V1ClosedValue):
    prefix: StatPosition
    atomic_update_tick: V1Count
    crossing_certificate_digest: V1Digest


def _record_atomic_crossing_tick(
    ticks_by_prefix: dict[int, int], crossing: StatisticalCrossing
) -> None:
    previous = ticks_by_prefix.setdefault(crossing.prefix, crossing.atomic_update_tick)
    if previous != crossing.atomic_update_tick:
        raise ValueError("crossings at one registered position must share an atomic update tick")


def _require_crossings_in_registered_order(ticks_by_prefix: dict[int, int]) -> None:
    previous_tick = 0
    for prefix in sorted(ticks_by_prefix):
        tick = ticks_by_prefix[prefix]
        if tick < previous_tick:
            raise ValueError("crossing ticks reverse registered position order")
        previous_tick = tick


class DirectionalReplayState(V1ClosedValue):
    direction: Literal["PASS", "FAIL"]
    consumed_values: Annotated[V1Tuple[V1ExactRational], Field(max_length=MAX_STAT_POSITIONS)]
    batch_bets: Annotated[V1Tuple[StatisticalBatchBet], Field(max_length=MAX_STAT_POSITIONS)]
    current_wealth: StatisticalNumericResult
    historical_maximum: StatisticalNumericResult
    first_crossing: StatisticalCrossing | None

    @model_validator(mode="after")
    def _check_complete_ordered_replay_shape(self) -> Self:
        if any(not 0 <= _ratio(value) <= 1 for value in self.consumed_values):
            raise ValueError("directional values must lie in normalized [0,1]")
        next_position = 1
        previous_tick = -1
        for ordinal, batch in enumerate(self.batch_bets, start=1):
            if batch.batch_ordinal != ordinal:
                raise ValueError("replay batch ordinals must preserve complete source order")
            if batch.checkpoint_tick <= previous_tick:
                raise ValueError("successive batch commitments require increasing checkpoint ticks")
            previous_tick = batch.checkpoint_tick
            if (
                ordinal < len(self.batch_bets)
                and batch.last_position != batch.committed_last_position
            ):
                raise ValueError("only final applied batch may end at a frozen decision prefix")
            if batch.first_position != next_position:
                raise ValueError("replay batch bets have a gap, overlap or source-order change")
            next_position = batch.last_position + 1
            bet = _ratio(batch.bet)
            if (self.direction == "PASS" and bet > 0) or (self.direction == "FAIL" and bet < 0):
                raise ValueError("directional bet has the wrong sign")
        if next_position != len(self.consumed_values) + 1:
            raise ValueError("replay bets do not cover the complete consumed value vector")
        if self.first_crossing is not None and self.first_crossing.prefix > len(
            self.consumed_values
        ):
            raise ValueError("first crossing lies beyond consumed history")
        if _ratio(self.current_wealth.lower) < 0 or _ratio(self.historical_maximum.lower) < 0:
            raise ValueError("nonnegative e-process cannot declare negative lower wealth")
        if _ratio(self.historical_maximum.upper) < max(
            Fraction(1), _ratio(self.current_wealth.lower)
        ):
            raise ValueError("historical maximum cannot exclude initial or current wealth")
        if not self.consumed_values and any(
            _ratio(result.lower) != 1 or _ratio(result.upper) != 1
            for result in (self.current_wealth, self.historical_maximum)
        ):
            raise ValueError("empty e-process history starts with exact wealth one")
        if self.first_crossing is not None and any(
            result.work_status != "completed"
            for result in (self.current_wealth, self.historical_maximum)
        ):
            raise ValueError(
                "incomplete numeric work cannot support a favorable crossing assertion"
            )
        return self


class B1ReplayState(V1ClosedValue):
    method_id: Literal["uniform-beta-binomial/v1"]
    ordered_binary_values: Annotated[V1Tuple[StatBinary], Field(max_length=MAX_STAT_POSITIONS)]
    historical_exclusion_certificate_digests: Annotated[
        V1Tuple[V1Digest], Field(max_length=MAX_STAT_POSITIONS)
    ]
    retained_cover_certificate_digest: V1Digest
    reporting_result_digest: V1Digest
    use: Literal["reporting_only"]


class D1ReplayState(V1ClosedValue):
    method_id: Literal["bounded-mean-directional-e/v1"]
    registered_margin: V1ExactRational
    pass_state: DirectionalReplayState | None
    fail_state: DirectionalReplayState | None

    @model_validator(mode="after")
    def _check_direction_binding(self) -> Self:
        if not 0 < _ratio(self.registered_margin) < 1:
            raise ValueError("D1 replay margin must lie strictly inside (0,1)")
        if self.pass_state is None and self.fail_state is None:
            raise ValueError("D1 replay requires at least one instantiated direction")
        for state, expected in ((self.pass_state, "PASS"), (self.fail_state, "FAIL")):
            if state is not None and state.direction != expected:
                raise ValueError("D1 replay direction and field differ")
            if state is not None:
                margin = _ratio(self.registered_margin)
                all_zero_bets = True
                for batch in state.batch_bets:
                    bet = _ratio(batch.bet)
                    all_zero_bets = all_zero_bets and bet == 0
                    lower = -Fraction(1, 2) / (1 - margin) if expected == "PASS" else Fraction(0)
                    upper = Fraction(0) if expected == "PASS" else Fraction(1, 2) / margin
                    if not lower <= bet <= upper:
                        raise ValueError("D1 declared bet exceeds its frozen half-cap")
                if state.batch_bets and _ratio(state.batch_bets[0].bet) != 0:
                    raise ValueError("the complete first D1 batch must have zero bet")
                if (
                    state.first_crossing is not None
                    and state.batch_bets
                    and state.first_crossing.prefix <= state.batch_bets[0].committed_last_position
                ):
                    raise ValueError(
                        "zero-bet first batch cannot have an interior threshold crossing"
                    )
                if state.batch_bets and all_zero_bets:
                    if state.first_crossing is not None:
                        raise ValueError("all-zero D1 replay bets cannot produce a crossing")
                    # Every wealth factor is exactly one, including under wide or incomplete bounds.
                    if any(
                        not _ratio(result.lower) <= 1 <= _ratio(result.upper)
                        for result in (state.current_wealth, state.historical_maximum)
                    ):
                        raise ValueError(
                            "all-zero D1 replay bets require wealth bounds containing one"
                        )
        return self


class StatisticalEndpointReplay(V1ClosedValue):
    endpoint_id: V1Identifier
    endpoint_protocol_digest: V1Digest
    d1: D1ReplayState | None
    b1: B1ReplayState | None
    endpoint_state: Literal["OPEN", "PASS", "FAIL", "CONFLICT"]
    frozen_decision_prefix: StatPrefix | None
    endpoint_close_evidence_digest: V1Digest | None

    @model_validator(mode="after")
    def _require_registered_process(self) -> Self:
        if self.d1 is None and self.b1 is None:
            raise ValueError("endpoint replay has no process state")
        frozen = self.endpoint_state != "OPEN"
        if frozen != (self.frozen_decision_prefix is not None):
            raise ValueError("terminal endpoint must bind its frozen decision prefix")
        if frozen != (self.endpoint_close_evidence_digest is not None):
            raise ValueError("terminal endpoint must bind endpoint-local close evidence")
        pass_crossing = (
            None
            if self.d1 is None or self.d1.pass_state is None
            else self.d1.pass_state.first_crossing
        )
        fail_crossing = (
            None
            if self.d1 is None or self.d1.fail_state is None
            else self.d1.fail_state.first_crossing
        )
        if pass_crossing is not None and fail_crossing is not None:
            if (pass_crossing.prefix, pass_crossing.atomic_update_tick) != (
                fail_crossing.prefix,
                fail_crossing.atomic_update_tick,
            ):
                raise ValueError(
                    "endpoint cannot append an opposite crossing after its frozen decisive update"
                )
            expected, prefix = "CONFLICT", pass_crossing.prefix
        elif pass_crossing is not None:
            expected, prefix = "PASS", pass_crossing.prefix
        elif fail_crossing is not None:
            expected, prefix = "FAIL", fail_crossing.prefix
        else:
            expected, prefix = "OPEN", None
        if self.endpoint_state != expected or self.frozen_decision_prefix != prefix:
            raise ValueError("endpoint state/prefix must equal its exact first declared crossing")
        return self


class StatisticalCommittedNextBet(V1ClosedValue):
    endpoint_id: V1Identifier
    direction: Literal["PASS", "FAIL"]
    bet: V1ExactRational


class StatisticalCommittedNextBatch(V1ClosedValue):
    """Future-position bet commitment, with no future draw/result backreference."""

    batch_ordinal: V1PositiveCount
    first_position: StatPosition
    last_position: StatPosition
    checkpoint_tick: V1Count
    assignment_digest: V1Digest
    terminal_prior_batch_evidence_digest: V1Digest | None
    bets: Annotated[V1Tuple[StatisticalCommittedNextBet], Field(max_length=2 * MAX_STAT_ENDPOINTS)]

    @model_validator(mode="after")
    def _check_commitment_shape(self) -> Self:
        if self.first_position > self.last_position:
            raise ValueError("next-batch position range is reversed")
        if (self.batch_ordinal == 1) != (self.terminal_prior_batch_evidence_digest is None):
            raise ValueError("only first batch has no prior-batch terminal evidence")
        keys = tuple((row.endpoint_id, row.direction) for row in self.bets)
        if len(keys) != len(set(keys)):
            raise ValueError("next batch repeats an endpoint-direction bet")
        return self


class StatisticalClusterIdentity(V1ClosedValue):
    cluster_contract_id: Literal["verifier-scheduled-draw-cluster/v1"]
    sampling_design_digest: V1Digest
    position: StatPosition
    signed_draw_receipt_digest: V1Digest
    reset_isolation_receipt_digest: V1Digest
    case_lineage_digest: V1Digest


class StatisticalClusterReference(V1ClosedValue):
    position: StatPosition
    cluster_identity: StatisticalClusterIdentity
    source_identity: SourceEventIdentity
    source_evidence_digest: V1Digest
    draw_receipt_digest: V1Digest
    terminal_disposition_digest: V1Digest
    committed_checkpoint_digest: V1Digest
    checkpoint_tick: V1Count
    draw_issued_tick: V1Count
    execution_start_tick: V1Count
    terminal_tick: V1Count
    batch_ordinal: V1PositiveCount
    endpoint_set_digest: V1Digest
    within_draw_protocol_digest: V1Digest
    batch_assignment_digest: V1Digest
    rng_root_digest: V1Digest
    execution_context_digest: V1Digest

    @model_validator(mode="after")
    def _bind_draw_identity_and_ticks(self) -> Self:
        if (
            self.position != self.cluster_identity.position
            or self.draw_receipt_digest != self.cluster_identity.signed_draw_receipt_digest
        ):
            raise ValueError("draw position/receipt differs from complete registered cluster key")
        if (
            not self.checkpoint_tick
            < self.draw_issued_tick
            <= self.execution_start_tick
            <= self.terminal_tick
        ):
            raise ValueError(
                "draw receipt does not prove the declared checkpoint-before-execution order"
            )
        return self


class StatisticalCheckpointPublicationIntent(V1ClosedValue):
    """Prepublication subject only; current commit/readback proof is external."""

    transaction_id: V1Identifier
    family_root_digest: V1Digest
    statistical_identity_digest: V1Digest
    registration_index: V1PositiveCount
    expected_checkpoint_head_digest: V1Digest
    checkpoint_ordinal: V1Count
    checkpoint_tick: V1Count
    consumed_prefix_head_digest: V1Digest
    writer_lease_receipt_digest: V1Digest


class StatisticalCheckpoint(V1Artifact):
    contract_id: Literal["statistical-checkpoint/v1"]
    artifact_kind: Literal["statistical-checkpoint"]
    self_digest: V1Digest
    scope: StatisticalScope
    registration_digest: V1Digest
    registration_index: V1PositiveCount
    statistical_identity_digest: V1Digest
    registration_lifecycle: Literal["activated", "closed"]
    registration_stop_status: Literal["OPEN", "DECISIVE_CLOSED", "HORIZON_EXHAUSTED"]
    endpoint_registrations: Annotated[
        V1Tuple[StatisticalEndpointRegistration], Field(min_length=1, max_length=MAX_STAT_ENDPOINTS)
    ]
    endpoint_set_digest: V1Digest
    protocol: StatisticalProtocolBindings
    schedule: StatisticalSchedule
    work_profile: StatisticalWorkProfile
    predecessor_checkpoint_digest: V1Digest | None
    checkpoint_ordinal: V1Count
    checkpoint_tick: V1Count
    issued_at_utc: V1UtcTime
    signer_id: V1Identifier
    writer_lease_receipt_digest: V1Digest
    expected_head_digest: V1Digest
    atomic_publication_intent: StatisticalCheckpointPublicationIntent
    ordered_source_ledger_digest: V1Digest
    consumed_prefix_head_digest: V1Digest
    consumed_prefix: StatPrefix
    ordered_clusters: Annotated[
        V1Tuple[StatisticalClusterReference], Field(max_length=MAX_STAT_POSITIONS)
    ]
    endpoints: Annotated[
        V1Tuple[StatisticalEndpointReplay], Field(min_length=1, max_length=MAX_STAT_ENDPOINTS)
    ]
    schedule_parameters_digest: V1Digest
    batch_assignment_digest: V1Digest
    predictable_update_protocol_id: Literal["fixed-batch-boundary/v1", "geometric-batch-ramp/v1"]
    full_filtration_contract_digest: V1Digest
    allocation_context_digest: V1Digest
    close_policy: Literal["close-on-first-decisive-crossing/v1"]
    committed_next_batch: StatisticalCommittedNextBatch | None
    predecessor_registration_projection_digest: V1Digest
    authorization_effect: Literal["none"]

    @model_validator(mode="after")
    def _require_complete_replay_vectors(self) -> Self:
        if (self.checkpoint_ordinal == 0) != (self.predecessor_checkpoint_digest is None):
            raise ValueError("only initial checkpoint ordinal zero has a null predecessor")
        if self.checkpoint_ordinal == 0 and self.consumed_prefix != 0:
            raise ValueError("initial checkpoint precedes all source draws")
        if self.predecessor_checkpoint_digest == self.self_digest:
            raise ValueError("checkpoint cannot reference itself as predecessor")
        if tuple(row.position for row in self.ordered_clusters) != tuple(
            range(1, self.consumed_prefix + 1)
        ):
            raise ValueError("ordered cluster vector must exactly cover consumed positions")
        keys = tuple(
            (
                row.source_identity.run_id,
                row.source_identity.producer_id,
                row.source_identity.producer_epoch,
                row.source_identity.event_id,
            )
            for row in self.ordered_clusters
        )
        if len(keys) != len(set(keys)):
            raise ValueError("ordered cluster vector repeats a full source identity")
        if len({row.draw_receipt_digest for row in self.ordered_clusters}) != len(
            self.ordered_clusters
        ):
            raise ValueError("same scheduled draw cannot be retried as a fresh cluster position")
        if self.consumed_prefix > self.schedule.horizon:
            raise ValueError("checkpoint consumed prefix exceeds registered horizon")
        if (
            self.schedule.batch_schedule_parameters_digest != self.schedule_parameters_digest
            or self.schedule.batch_assignment_digest != self.batch_assignment_digest
            or self.schedule.predictable_update_protocol_id != self.predictable_update_protocol_id
            or self.protocol.full_filtration_contract_digest != self.full_filtration_contract_digest
        ):
            raise ValueError("checkpoint changes frozen schedule/filtration bindings")
        intent = self.atomic_publication_intent
        if (
            intent.family_root_digest,
            intent.statistical_identity_digest,
            intent.registration_index,
            intent.expected_checkpoint_head_digest,
            intent.checkpoint_ordinal,
            intent.checkpoint_tick,
            intent.consumed_prefix_head_digest,
            intent.writer_lease_receipt_digest,
        ) != (
            self.scope.family_root_digest,
            self.statistical_identity_digest,
            self.registration_index,
            self.expected_head_digest,
            self.checkpoint_ordinal,
            self.checkpoint_tick,
            self.consumed_prefix_head_digest,
            self.writer_lease_receipt_digest,
        ):
            raise ValueError("checkpoint publication intent differs from its exact subject")
        ranges = _registered_batch_ranges(self.schedule)
        previous_cluster: StatisticalClusterReference | None = None
        maximum_terminal_tick = 0
        terminal_prefix_ticks: list[int] = []
        committed_batch_digests: set[str] = set()
        for cluster in self.ordered_clusters:
            if cluster.batch_ordinal > len(ranges):
                raise ValueError("draw batch ordinal exceeds frozen schedule")
            first, last = ranges[cluster.batch_ordinal - 1]
            if (
                not first <= cluster.position <= last
                or cluster.cluster_identity.sampling_design_digest
                != self.protocol.sampling_design_digest
                or cluster.endpoint_set_digest != self.endpoint_set_digest
                or cluster.within_draw_protocol_digest != self.protocol.within_draw_protocol_digest
                or cluster.batch_assignment_digest != self.batch_assignment_digest
                or cluster.terminal_tick > self.checkpoint_tick
                or cluster.committed_checkpoint_digest == self.self_digest
            ):
                raise ValueError(
                    "draw context/range/tick is not bound to the earlier registered commitment"
                )
            # The validated position order and disjoint batch ranges make each batch contiguous.
            if previous_cluster is None or cluster.batch_ordinal != previous_cluster.batch_ordinal:
                if cluster.checkpoint_tick < maximum_terminal_tick:
                    raise ValueError(
                        "batch checkpoint cannot precede a prior batch's terminal disposition"
                    )
                if cluster.committed_checkpoint_digest in committed_batch_digests:
                    raise ValueError(
                        "one checkpoint digest cannot commit multiple registered batches"
                    )
                committed_batch_digests.add(cluster.committed_checkpoint_digest)
            elif (
                cluster.committed_checkpoint_digest != previous_cluster.committed_checkpoint_digest
                or cluster.checkpoint_tick != previous_cluster.checkpoint_tick
            ):
                raise ValueError("draws in one registered batch must bind the same checkpoint")
            maximum_terminal_tick = max(maximum_terminal_tick, cluster.terminal_tick)
            terminal_prefix_ticks.append(maximum_terminal_tick)
            previous_cluster = cluster
        endpoint_ids = tuple(endpoint.endpoint_id for endpoint in self.endpoints)
        if len(endpoint_ids) != len(set(endpoint_ids)):
            raise ValueError("checkpoint repeats an endpoint process")
        if endpoint_ids != tuple(endpoint.endpoint_id for endpoint in self.endpoint_registrations):
            raise ValueError(
                "checkpoint endpoint order/set differs from frozen registration vector"
            )
        crossing_ticks: dict[int, int] = {}
        for endpoint, registered in zip(self.endpoints, self.endpoint_registrations, strict=True):
            for allocated_direction in (registered.pass_direction, registered.fail_veto_direction):
                if allocated_direction is not None and (
                    allocated_direction.effective_alpha is None
                    or allocated_direction.allocation_receipt_digest is None
                ):
                    raise ValueError(
                        "checkpoint registered directions require allocated alpha and receipt"
                    )
            if endpoint.endpoint_protocol_digest != registered.endpoint_protocol_digest:
                raise ValueError("replay endpoint protocol differs from frozen registration")
            has_d1 = (
                registered.pass_direction is not None or registered.fail_veto_direction is not None
            )
            if has_d1 != (endpoint.d1 is not None) or (registered.reporting is not None) != (
                endpoint.b1 is not None
            ):
                raise ValueError("checkpoint instantiates or removes an unregistered process")
            if endpoint.d1 is not None and (
                endpoint.d1.registered_margin != registered.registered_margin
                or (endpoint.d1.pass_state is not None) != (registered.pass_direction is not None)
                or (endpoint.d1.fail_state is not None)
                != (registered.fail_veto_direction is not None)
            ):
                raise ValueError("checkpoint D1 margin/direction roles differ from registration")
            target_prefix = self.consumed_prefix
            if endpoint.frozen_decision_prefix is not None:
                target_prefix = endpoint.frozen_decision_prefix
                if target_prefix > self.consumed_prefix:
                    raise ValueError("frozen endpoint prefix exceeds consumed source history")
            states = () if endpoint.d1 is None else (endpoint.d1.pass_state, endpoint.d1.fail_state)
            for state in states:
                if state is not None and len(state.consumed_values) != target_prefix:
                    raise ValueError("directional replay omits consumed source positions")
                if state is not None:
                    for result in (state.current_wealth, state.historical_maximum):
                        if (
                            result.work_profile_digest != self.work_profile.work_profile_digest
                            or result.arithmetic_profile_digest
                            != self.work_profile.arithmetic_profile_digest
                            or result.precision_bits > self.work_profile.maximum_precision_bits
                        ):
                            raise ValueError(
                                "numeric replay result exceeds or changes registered work profile"
                            )
                    values = (
                        tuple(state.consumed_values)
                        + tuple(batch.bet for batch in state.batch_bets)
                        + (
                            state.current_wealth.lower,
                            state.current_wealth.upper,
                            state.historical_maximum.lower,
                            state.historical_maximum.upper,
                        )
                    )
                    if any(
                        max(len(value.numerator.removeprefix("-")), len(value.denominator))
                        > self.work_profile.maximum_digits
                        for value in values
                    ):
                        raise ValueError(
                            "replay numeric representation exceeds registered digit bound"
                        )
                    for batch in state.batch_bets:
                        if (
                            batch.batch_ordinal > len(ranges)
                            or (batch.first_position, batch.committed_last_position)
                            != ranges[batch.batch_ordinal - 1]
                        ):
                            raise ValueError(
                                "replay bet changed its immutable registered batch range"
                            )
                        for cluster in self.ordered_clusters[
                            batch.first_position - 1 : batch.last_position
                        ]:
                            if (
                                cluster.batch_ordinal,
                                cluster.checkpoint_tick,
                                cluster.committed_checkpoint_digest,
                            ) != (
                                batch.batch_ordinal,
                                batch.checkpoint_tick,
                                batch.checkpoint_evidence_digest,
                            ):
                                raise ValueError(
                                    "replay bet does not bind the draw signed checkpoint"
                                )
                    if state.first_crossing is not None:
                        crossing = state.first_crossing
                        _record_atomic_crossing_tick(crossing_ticks, crossing)
                        if (
                            not terminal_prefix_ticks[crossing.prefix - 1]
                            <= crossing.atomic_update_tick
                            <= self.checkpoint_tick
                        ):
                            raise ValueError(
                                "crossing tick is outside its completed source/checkpoint order"
                            )
                        direction = (
                            registered.pass_direction
                            if state.direction == "PASS"
                            else registered.fail_veto_direction
                        )
                        if direction is None or direction.effective_alpha is None:
                            raise AssertionError(
                                "validated checkpoint direction lost its allocation"
                            )
                        # A prior certified strict crossing must fit inside this upper bound.
                        if (
                            _ratio(state.historical_maximum.upper)
                            * _ratio(direction.effective_alpha)
                            <= 1
                        ):
                            raise ValueError(
                                "D1 crossing contradicts the historical maximum upper bound"
                            )
            if endpoint.b1 is not None and len(endpoint.b1.ordered_binary_values) != target_prefix:
                raise ValueError("B1 replay omits consumed source positions")
        _require_crossings_in_registered_order(crossing_ticks)
        asserted = _first_asserted_bundle_decision(
            tuple(
                (
                    registered.mandatory_pass,
                    registered.fail_veto_direction is not None,
                    endpoint.endpoint_state,
                    endpoint.frozen_decision_prefix,
                )
                for endpoint, registered in zip(
                    self.endpoints, self.endpoint_registrations, strict=True
                )
            )
        )
        if asserted is not None:
            if (
                self.registration_stop_status != "DECISIVE_CLOSED"
                or self.consumed_prefix != asserted[1]
            ):
                raise ValueError(
                    "registration must freeze at its first declared decisive bundle prefix"
                )
        elif self.registration_stop_status == "DECISIVE_CLOSED":
            raise ValueError("decisive stop lacks a declared endpoint-vector crossing")
        if self.registration_lifecycle == "closed" and self.registration_stop_status == "OPEN":
            raise ValueError("closed lifecycle cannot assert an open statistical stop state")
        if (
            self.registration_stop_status != "OPEN" or self.registration_lifecycle == "closed"
        ) and self.committed_next_batch is not None:
            raise ValueError("closed/stopped registration cannot commit a next batch")
        if (
            self.registration_stop_status == "HORIZON_EXHAUSTED"
            and self.consumed_prefix != self.schedule.horizon
        ):
            raise ValueError("horizon stop requires the exact full registered prefix")
        if (
            self.registration_stop_status == "OPEN"
            and self.consumed_prefix == self.schedule.horizon
        ):
            raise ValueError("exhausted horizon cannot remain open for another batch")
        if self.committed_next_batch is not None:
            next_batch = self.committed_next_batch
            if (
                next_batch.batch_ordinal > len(ranges)
                or (next_batch.first_position, next_batch.last_position)
                != ranges[next_batch.batch_ordinal - 1]
            ):
                raise ValueError("next batch range/ordinal differs from frozen schedule")
            if next_batch.first_position != self.consumed_prefix + 1:
                raise ValueError("next batch must start immediately after the consumed prefix")
            if next_batch.checkpoint_tick != self.checkpoint_tick:
                raise ValueError("next-batch bets must be committed at this checkpoint tick")
            if next_batch.assignment_digest != self.batch_assignment_digest:
                raise ValueError("next batch changes its frozen assignment")
            expected = tuple(
                (endpoint.endpoint_id, state.direction)
                for endpoint in self.endpoints
                if endpoint.endpoint_state == "OPEN"
                for state in (
                    () if endpoint.d1 is None else (endpoint.d1.pass_state, endpoint.d1.fail_state)
                )
                if state is not None
            )
            actual = tuple((row.endpoint_id, row.direction) for row in next_batch.bets)
            if actual != expected:
                raise ValueError(
                    "next-batch bets must cover every open registered direction in order"
                )
            registration_by_id = {row.endpoint_id: row for row in self.endpoint_registrations}
            for row in next_batch.bets:
                if (
                    max(len(row.bet.numerator.removeprefix("-")), len(row.bet.denominator))
                    > self.work_profile.maximum_digits
                ):
                    raise ValueError("next-batch bet exceeds the registered digit bound")
                margin = registration_by_id[row.endpoint_id].registered_margin
                if margin is None:
                    raise ValueError("next D1 bet lacks a registered margin")
                _require_declared_bet(row.direction, margin, row.bet)
                if next_batch.batch_ordinal == 1 and _ratio(row.bet) != 0:
                    raise ValueError("entire first committed D1 batch must have zero bet")
        return self


class StatisticalEndpointClose(V1ClosedValue):
    endpoint_id: V1Identifier
    mandatory_pass: bool
    fail_veto_enabled: bool
    state: Literal["PASS", "FAIL", "CONFLICT", "OPEN"]
    pass_crossing: StatisticalCrossing | None
    fail_crossing: StatisticalCrossing | None
    decision_prefix: StatPrefix
    result_artifact_digest: V1Digest

    @model_validator(mode="after")
    def _require_consistent_asserted_crossings(self) -> Self:
        if self.pass_crossing is not None and not self.mandatory_pass:
            raise ValueError("uninstantiated PASS direction cannot declare a crossing")
        if self.fail_crossing is not None and not self.fail_veto_enabled:
            raise ValueError("disabled veto direction cannot declare a crossing")
        if self.pass_crossing is not None and self.fail_crossing is not None:
            if (self.pass_crossing.prefix, self.pass_crossing.atomic_update_tick) != (
                self.fail_crossing.prefix,
                self.fail_crossing.atomic_update_tick,
            ):
                raise ValueError("first-crossing endpoint cannot add a later opposite crossing")
            expected = "CONFLICT"
        elif self.fail_crossing is not None:
            expected = "FAIL"
        elif self.pass_crossing is not None:
            expected = "PASS"
        else:
            expected = "OPEN"
        if self.state != expected:
            raise ValueError("endpoint state differs from its explicit crossing assertions")
        for crossing in (self.pass_crossing, self.fail_crossing):
            if crossing is not None and crossing.prefix != self.decision_prefix:
                raise ValueError("closed endpoint freezes exactly at its first crossing prefix")
        return self


class StatisticalConsumerInstance(V1ClosedValue):
    consumer_instance_id: V1Identifier
    claim_id: V1Identifier
    consumer_id: V1Identifier
    requirement_id: V1Identifier
    endpoint_id: V1Identifier | None
    obligation_id: V1Identifier | None
    nullable_projection_contract_digest: V1Digest
    consumer_kind: Literal["statistical", "temporal", "integrity", "structural", "advisory"]
    compiler_derivation_digest: V1Digest
    consumer_contract_digest: V1Digest


class StatisticalClosePublicationIntent(V1ClosedValue):
    """Atomic-close subject only, without a reference to its future receipt bytes."""

    transaction_id: V1Identifier
    statistical_identity_digest: V1Digest
    registration_index: V1PositiveCount
    expected_lifecycle_ledger_entry_digest: V1Digest
    final_checkpoint_digest: V1Digest
    close_tick: V1Count
    no_next_batch_gate_digest: V1Digest
    operation: Literal["close_registration_without_next_batch"]


class StatisticalBundleCloseReceipt(V1Artifact):
    contract_id: Literal["statistical-bundle-close-receipt/v1"]
    artifact_kind: Literal["statistical-bundle-close-receipt"]
    self_digest: V1Digest
    scope: StatisticalScope
    registration_digest: V1Digest
    registration_index: V1PositiveCount
    statistical_identity_digest: V1Digest
    registration_lifecycle_at_decision: Literal["activated"]
    endpoint_set_digest: V1Digest
    endpoint_registrations: Annotated[
        V1Tuple[StatisticalEndpointRegistration], Field(min_length=1, max_length=MAX_STAT_ENDPOINTS)
    ]
    final_checkpoint_digest: V1Digest
    predecessor_ledger_entry_digest: V1Digest
    atomic_close_publication_intent: StatisticalClosePublicationIntent
    close_tick: V1Count
    issued_at_utc: V1UtcTime
    signer_id: V1Identifier
    terminal_reason: Literal["decisive_crossing", "horizon_exhausted_review"]
    conclusion: Literal["PASS", "FAIL", "CONFLICT", "REVIEW"]
    registration_decision_prefix: StatPrefix
    horizon: StatPosition
    launched_position_set_digest: V1Digest
    launched_positions: Annotated[V1Tuple[StatPosition], Field(max_length=MAX_STAT_POSITIONS)]
    endpoint_vector: Annotated[
        V1Tuple[StatisticalEndpointClose], Field(min_length=1, max_length=MAX_STAT_ENDPOINTS)
    ]
    compiler_consumer_registry_digest: V1Digest
    consumer_instances: Annotated[
        V1Tuple[StatisticalConsumerInstance], Field(min_length=1, max_length=MAX_STAT_CONSUMERS)
    ]
    no_next_batch_gate_digest: V1Digest
    drain_state: Literal["PENDING_LAUNCHED_EVIDENCE_DRAIN"]
    close_policy: Literal["close-on-first-decisive-crossing/v1"]
    authorization_effect: Literal["none"]
    limitations: Annotated[V1Tuple[V1Reason], Field(max_length=64)]

    @model_validator(mode="after")
    def _require_consistent_close_structure(self) -> Self:
        if self.final_checkpoint_digest == self.self_digest:
            raise ValueError("close receipt cannot use itself as final checkpoint")
        intent = self.atomic_close_publication_intent
        if (
            intent.statistical_identity_digest,
            intent.registration_index,
            intent.expected_lifecycle_ledger_entry_digest,
            intent.final_checkpoint_digest,
            intent.close_tick,
            intent.no_next_batch_gate_digest,
        ) != (
            self.statistical_identity_digest,
            self.registration_index,
            self.predecessor_ledger_entry_digest,
            self.final_checkpoint_digest,
            self.close_tick,
            self.no_next_batch_gate_digest,
        ):
            raise ValueError("atomic-close intent differs from exact close subject")
        if self.launched_positions != tuple(sorted(set(self.launched_positions))):
            raise ValueError("launched positions must be a unique canonical set")
        if any(position > self.horizon for position in self.launched_positions):
            raise ValueError("launched position lies beyond the frozen horizon")
        if self.launched_positions != tuple(range(1, len(self.launched_positions) + 1)):
            raise ValueError("launched positions omit a member of the launched prefix")
        if self.registration_decision_prefix > self.horizon:
            raise ValueError("decision prefix exceeds the frozen horizon")
        if self.registration_decision_prefix > len(self.launched_positions):
            raise ValueError("decision prefix exceeds the launched prefix")
        endpoints = tuple(row.endpoint_id for row in self.endpoint_vector)
        if len(endpoints) != len(set(endpoints)):
            raise ValueError("close vector repeats an endpoint")
        if endpoints != tuple(row.endpoint_id for row in self.endpoint_registrations):
            raise ValueError("close vector must preserve every registered endpoint in order")
        for closed, registered in zip(
            self.endpoint_vector, self.endpoint_registrations, strict=True
        ):
            for allocated_direction in (registered.pass_direction, registered.fail_veto_direction):
                if allocated_direction is not None and (
                    allocated_direction.effective_alpha is None
                    or allocated_direction.allocation_receipt_digest is None
                ):
                    raise ValueError(
                        "close registered directions require allocated alpha and receipt"
                    )
            if closed.mandatory_pass != registered.mandatory_pass or closed.fail_veto_enabled != (
                registered.fail_veto_direction is not None
            ):
                raise ValueError(
                    "close vector changes mandatory-PASS or enabled-veto registration roles"
                )
        consumers = tuple(row.consumer_instance_id for row in self.consumer_instances)
        if consumers != tuple(sorted(set(consumers), key=lambda value: value.encode("utf-8"))):
            raise ValueError("consumer instances must be unique and canonically ordered")
        consumer_projections = tuple(
            (row.consumer_id, row.requirement_id, row.claim_id, row.endpoint_id, row.obligation_id)
            for row in self.consumer_instances
        )
        if len(consumer_projections) != len(set(consumer_projections)):
            raise ValueError("renamed consumer ID cannot duplicate a compiler-derived projection")
        if any(
            row.consumer_kind == "statistical" and row.endpoint_id not in endpoints
            for row in self.consumer_instances
        ):
            raise ValueError("statistical consumer requires an exact registered endpoint")
        asserted = _first_asserted_bundle_decision(
            tuple(
                (
                    row.mandatory_pass,
                    row.fail_veto_enabled,
                    row.state,
                    row.decision_prefix if row.state != "OPEN" else None,
                )
                for row in self.endpoint_vector
            )
        )
        if asserted is None:
            expected, prefix = "REVIEW", self.horizon
        else:
            expected, prefix = asserted
        if expected != self.conclusion or prefix != self.registration_decision_prefix:
            raise ValueError(
                "bundle must close at its first declared decisive prefix with exact precedence"
            )
        if (self.terminal_reason == "horizon_exhausted_review") != (expected == "REVIEW"):
            raise ValueError("only an unresolved exhausted horizon closes as review")
        crossing_ticks: dict[int, int] = {}
        for row in self.endpoint_vector:
            if row.state == "OPEN" and row.decision_prefix != self.registration_decision_prefix:
                raise ValueError(
                    "still-open endpoint must retain every position through the bundle prefix"
                )
            if row.decision_prefix > self.registration_decision_prefix:
                raise ValueError("endpoint cannot add a crossing after the bundle closed")
            for crossing in (row.pass_crossing, row.fail_crossing):
                if crossing is not None:
                    _record_atomic_crossing_tick(crossing_ticks, crossing)
                    if crossing.atomic_update_tick > self.close_tick:
                        raise ValueError(
                            "endpoint crossing cannot follow the atomic bundle-close tick"
                        )
        _require_crossings_in_registered_order(crossing_ticks)
        return self
