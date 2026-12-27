"""Finite read-back and ordered replay for the selected synthetic STAT fixtures."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from fractions import Fraction
from hashlib import sha256
from itertools import islice
from math import comb
from typing import Annotated, ClassVar, Literal, Self, TypeVar

from pydantic import Field, model_validator

from agent_assure.canonical.jcs import canonical_bytes
from agent_assure.canonical.v1 import v1_root_digest
from agent_assure.io_limits import load_json_bytes_bounded
from agent_assure.schema.v1_base import (
    V1Artifact,
    V1ClosedValue,
    V1Digest,
    V1ExactRational,
    V1Identifier,
    V1Tuple,
    V1UtcTime,
)
from agent_assure.schema.v1_evidence import (
    EvidenceConsumerDrainCompletion,
    EvidenceConsumerInstance,
    EvidenceStatisticalContext,
)
from agent_assure.schema.v1_statistics import (
    DirectionalReplayState,
    StatisticalBundleCloseReceipt,
    StatisticalCheckpoint,
    StatisticalConsumerInstance,
    StatisticalDirectionRegistration,
    StatisticalEndpointRegistration,
    StatisticalRegistration,
    StatPosition,
    _ratio,
    _registered_batch_ranges,
)

_MAX_ENDPOINTS = 16
_MAX_POSITIONS = 64
_MAX_CONSUMERS = 8
_MAX_CELLS = _MAX_POSITIONS * _MAX_CONSUMERS
_MAX_COMPILER_REGISTRY_FILE_BYTES = 64 * 1024
_MAX_CLOSE_FIXTURE_FILE_BYTES = 1024 * 1024
_MAX_MEAN_BRIDGE_FILE_BYTES = 16 * 1024
_MAX_RATIO_COMPONENT = 1024
_MAX_D1_REPLAY_BITS = 8192
_Artifact = TypeVar("_Artifact", bound=V1Artifact)


class FixtureMethodAssumptionsUnsatisfied(ValueError):
    """A synthetic fixture request has no exact registered method binding."""

    reason_code: ClassVar[Literal["METHOD_ASSUMPTIONS_UNSATISFIED"]] = (
        "METHOD_ASSUMPTIONS_UNSATISFIED"
    )
    authorization_effect: ClassVar[Literal["none"]] = "none"


class FixtureMethodDecisionAdapterUnadmitted(ValueError):
    """Stable mean-threshold use requires a registered directional decision adapter."""

    reason_code: ClassVar[Literal["METHOD_DECISION_ADAPTER_UNADMITTED"]] = (
        "METHOD_DECISION_ADAPTER_UNADMITTED"
    )
    authorization_effect: ClassVar[Literal["none"]] = "none"


@dataclass(frozen=True)
class FixtureDirectionalAdvisory:
    current_wealth: Fraction
    historical_maximum: Fraction
    first_crossing: int | None


class FixtureEstimandTranslationUnsatisfied(ValueError):
    """The registered D1 fixture lacks an applicable common-conditional-mean bridge."""

    reason_code: ClassVar[Literal["ESTIMAND_TRANSLATION_UNSATISFIED"]] = (
        "ESTIMAND_TRANSLATION_UNSATISFIED"
    )
    authorization_decision: ClassVar[Literal["REVIEW"]] = "REVIEW"
    authorization_supported: ClassVar[Literal[False]] = False
    authorization_effect: ClassVar[Literal["none"]] = "none"

    def __init__(self, advisory: FixtureDirectionalAdvisory | None) -> None:
        super().__init__("stable D1 requires the exact admissible estimand bridge")
        self.advisory = advisory

    @property
    def historical_crossing_role(self) -> Literal["reporting_only"] | None:
        if self.advisory is not None and self.advisory.first_crossing is not None:
            return "reporting_only"
        return None


_ModelIdentityTier = Literal[
    "immutable_local_artifact",
    "provider_attested_immutable_revision",
    "provider_resolved_nonimmutable_version",
    "mutable_alias",
]


class FixtureMeanBridgePin(V1ClosedValue):
    """The verifier's independent selection of one reviewed synthetic bridge."""

    bridge_file_sha256: V1Digest
    admission_subject_digest: V1Digest


class FixtureEstimandVerifierContext(V1ClosedValue):
    """Preregistered claim and evidence selections from the synthetic fixture verifier."""

    estimand_digest: V1Digest
    estimand_kind: V1Identifier
    model_identity_tier: _ModelIdentityTier
    evaluated_at_utc: V1UtcTime
    bridge_pin: FixtureMeanBridgePin | None = None
    checkpoint_digest: V1Digest | None = None


class FixtureMeanBridgeBinding(V1ClosedValue):
    """Exact subject of the synthetic common-conditional-mean assumption."""

    registration_digest: V1Digest
    statistical_identity_digest: V1Digest
    model_identity_digest: V1Digest
    model_identity_tier: _ModelIdentityTier
    endpoint_id: V1Identifier
    endpoint_definition_digest: V1Digest
    endpoint_protocol_digest: V1Digest
    direction: Literal["PASS", "FAIL"]
    method_version_digest: V1Digest
    decision_adapter_digest: V1Digest
    registered_margin: V1ExactRational
    effective_alpha: V1ExactRational
    allocation_receipt_digest: V1Digest
    estimand_digest: V1Digest
    estimand_kind: V1Identifier
    population_frame_digest: V1Digest
    frozen_probability_distribution_digest: V1Digest
    sampling_design_id: V1Identifier
    sampling_design_digest: V1Digest
    reducer_digest: V1Digest
    within_draw_protocol_digest: V1Digest
    full_filtration_contract_digest: V1Digest


class FixtureMeanBridgeAdmission(V1ClosedValue):
    """Reviewed evidence for a bounded synthetic fixture, with its validity interval."""

    bridge_id: V1Identifier
    admission_subject_digest: V1Digest
    valid_from_utc: V1UtcTime
    valid_until_utc: V1UtcTime
    binding: FixtureMeanBridgeBinding


@dataclass(frozen=True)
class BinaryReplay:
    current_wealth: Fraction | None
    historical_maximum: Fraction | None
    first_crossing: int | None
    reason_code: Literal["REPLAY_STATE_INSUFFICIENT"] | None
    authorization_effect: Literal["none"] = "none"


class FixtureCompilerRegistryPin(V1ClosedValue):
    """One verifier-manifest entry for the exact registration and compiler registry."""

    registration_digest: V1Digest
    compiler_registry_digest: V1Digest
    registry_file_sha256: V1Digest


class FixtureLaunchInventoryPin(V1ClosedValue):
    """Verifier-selected registration and commitment to its exact launched rows."""

    registration_digest: V1Digest
    launched_positions: Annotated[
        V1Tuple[StatPosition], Field(min_length=1, max_length=_MAX_POSITIONS)
    ]
    launched_position_set_digest: V1Digest

    @model_validator(mode="after")
    def _require_ordered_positions(self) -> Self:
        if self.launched_positions != tuple(sorted(set(self.launched_positions))):
            raise ValueError("launch inventory positions must be unique and ordered")
        return self


class FixtureCompilerRegistry(V1ClosedValue):
    """Exact roster contents and protected identifiers for one fixture registration."""

    registration_digest: V1Digest
    compiler_registry_digest: V1Digest
    consumer_instances: Annotated[
        V1Tuple[EvidenceConsumerInstance], Field(min_length=1, max_length=_MAX_CONSUMERS)
    ]

    @model_validator(mode="after")
    def _require_unique_consumers(self) -> Self:
        identities = {row.consumer_instance_id for row in self.consumer_instances}
        if len(identities) != len(self.consumer_instances):
            raise ValueError("compiler registry repeats a consumer identity")
        return self


def _read_compiler_registry(raw: bytes, *, expected_file_sha256: str) -> FixtureCompilerRegistry:
    if type(raw) is not bytes or not 0 < len(raw) <= _MAX_COMPILER_REGISTRY_FILE_BYTES:
        raise ValueError("compiler registry requires bounded nonempty bytes")
    if "sha256:" + sha256(raw).hexdigest() != expected_file_sha256:
        raise ValueError("compiler registry file differs from the trusted SHA-256")
    value = load_json_bytes_bounded(
        raw, max_bytes=_MAX_COMPILER_REGISTRY_FILE_BYTES, label="compiler registry"
    )
    return FixtureCompilerRegistry.model_validate(value)


@dataclass(frozen=True)
class CloseDrainValidation:
    registration_decision_prefix: int
    launched_position_count: int
    drain_completion: Literal["terminal_complete", "terminal_complete_with_veto"] | None
    authorization_effect: Literal["none"] = "none"


def _validate_ratio(value: Fraction, field: str) -> None:
    if (
        type(value) is not Fraction
        or not 0 < value.numerator < value.denominator <= _MAX_RATIO_COMPONENT
    ):
        raise ValueError(f"{field} requires an interior exact Fraction bounded by 1024")


def _binary_ledger(positions: Sequence[tuple[int, int]]) -> tuple[tuple[int, int], ...]:
    if not isinstance(positions, Sequence) or len(positions) > _MAX_POSITIONS:
        raise ValueError("binary history requires a bounded ordered sequence")
    ledger = tuple(islice(positions, _MAX_POSITIONS + 1))
    if len(ledger) > _MAX_POSITIONS:
        raise ValueError("binary history exceeds the selected position limit")
    for index, row in enumerate(ledger, start=1):
        if not isinstance(row, (tuple, list)) or len(row) != 2:
            raise ValueError("each binary history row must contain a position and a value")
        position, value = row
        if type(position) is not int or position != index or type(value) is not int:
            raise ValueError("binary history positions must be ordered exact integers")
        if value not in (0, 1):
            raise ValueError("binary history values must be zero or one")
    return tuple((position, value) for position, value in ledger)


def replay_binary_history(
    positions: Sequence[tuple[int, int]] | None,
    *,
    mean: Fraction,
    alpha: Fraction,
    registered_positions: Sequence[tuple[int, int]],
    moments: tuple[int, int, int] | None = None,
) -> BinaryReplay:
    """Replay exact B1 wealth over the selected, fully supplied ordered history."""
    _validate_ratio(mean, "mean")
    _validate_ratio(alpha, "alpha")
    selected = _binary_ledger(registered_positions)
    supplied = None if positions is None else _binary_ledger(positions)
    if supplied is not None and supplied != selected[: len(supplied)]:
        raise ValueError("ordered history differs from registered positions or values")
    if moments is not None:
        total = sum(value for _, value in selected)
        if (
            type(moments) is not tuple
            or len(moments) != 3
            or any(type(component) is not int for component in moments)
            or moments != (len(selected), total, total)
        ):
            raise ValueError("binary moments differ from the selected consumed history")
    if supplied is None or len(supplied) != len(selected):
        return BinaryReplay(None, None, None, "REPLAY_STATE_INSUFFICIENT")

    threshold = 1 / alpha
    wealth = maximum = Fraction(1)
    first_crossing = None
    successes = 0
    for prefix, value in supplied:
        successes += value
        likelihood = mean**successes * (1 - mean) ** (prefix - successes)
        wealth = 1 / ((prefix + 1) * comb(prefix, successes) * likelihood)
        maximum = max(maximum, wealth)
        if first_crossing is None and wealth > threshold:
            first_crossing = prefix
    return BinaryReplay(wealth, maximum, first_crossing, None)


def _read_fixture(
    raw: Mapping[str, object], model: type[_Artifact], **array_limits: int
) -> _Artifact:
    for field, limit in array_limits.items():
        value = raw.get(field)
        if isinstance(value, (list, tuple)) and len(value) > limit:
            raise ValueError(f"{field} exceeds the selected fixture limit of {limit}")
    artifact = model.model_validate(dict(raw))
    wire = artifact.model_dump(mode="json")
    if wire["self_digest"] != v1_root_digest(wire["contract_id"], wire):
        raise ValueError("fixture self digest differs from its protected projection")
    return artifact


def _select_fixture_method(
    registration: Mapping[str, object],
    *,
    endpoint_id: str,
    method_id: str,
    role: str,
    endpoint_protocol_digest: str,
) -> tuple[StatisticalRegistration, StatisticalEndpointRegistration]:
    if not isinstance(role, str):
        raise ValueError("fixture method role must be a string")
    registered = _read_fixture(registration, StatisticalRegistration, endpoints=_MAX_ENDPOINTS)
    for endpoint in registered.endpoints:
        if (endpoint.endpoint_id, endpoint.endpoint_protocol_digest) != (
            endpoint_id,
            endpoint_protocol_digest,
        ):
            continue
        direction = {"PASS": endpoint.pass_direction, "FAIL": endpoint.fail_veto_direction}.get(
            role
        )
        selection = endpoint.reporting if role == "reporting_only" else direction
        if selection is not None and selection.method_id == method_id:
            return registered, endpoint
    raise FixtureMethodAssumptionsUnsatisfied(
        "method, role and protocol must match the exact registered endpoint"
    )


def validate_fixture_method(
    registration: Mapping[str, object],
    *,
    endpoint_id: str,
    method_id: str,
    role: str,
    endpoint_protocol_digest: str,
) -> StatisticalRegistration:
    """Bind a fixture method and role to one exact registered endpoint and protocol."""
    registered, _ = _select_fixture_method(
        registration,
        endpoint_id=endpoint_id,
        method_id=method_id,
        role=role,
        endpoint_protocol_digest=endpoint_protocol_digest,
    )
    return registered


def _read_mean_bridge(raw: bytes, *, pin: FixtureMeanBridgePin) -> FixtureMeanBridgeAdmission:
    if type(raw) is not bytes or not 0 < len(raw) <= _MAX_MEAN_BRIDGE_FILE_BYTES:
        raise ValueError("mean bridge requires bounded nonempty bytes")
    if "sha256:" + sha256(raw).hexdigest() != pin.bridge_file_sha256:
        raise ValueError("mean bridge file differs from the trusted SHA-256")
    value = load_json_bytes_bounded(
        raw, max_bytes=_MAX_MEAN_BRIDGE_FILE_BYTES, label="synthetic mean bridge"
    )
    bridge = FixtureMeanBridgeAdmission.model_validate(value)
    if canonical_bytes(bridge.model_dump(mode="json")) != raw:
        raise ValueError("mean bridge file must be canonical JSON")
    return bridge


def _expected_mean_bridge_binding(
    registered: StatisticalRegistration,
    endpoint: StatisticalEndpointRegistration,
    direction: StatisticalDirectionRegistration,
    context: FixtureEstimandVerifierContext,
) -> FixtureMeanBridgeBinding:
    alpha = direction.effective_alpha
    allocation = direction.allocation_receipt_digest
    margin = endpoint.registered_margin
    if alpha is None or allocation is None or margin is None:
        raise FixtureMethodAssumptionsUnsatisfied(
            "stable D1 requires an allocated direction and its registered margin"
        )
    protocol = registered.protocol
    return FixtureMeanBridgeBinding(
        registration_digest=registered.self_digest,
        statistical_identity_digest=registered.statistical_identity_digest,
        model_identity_digest=registered.model_identity_digest,
        model_identity_tier=context.model_identity_tier,
        endpoint_id=endpoint.endpoint_id,
        endpoint_definition_digest=endpoint.endpoint_definition_digest,
        endpoint_protocol_digest=endpoint.endpoint_protocol_digest,
        direction=direction.direction,
        method_version_digest=direction.method_version_digest,
        decision_adapter_digest=direction.decision_adapter_digest,
        registered_margin=margin,
        effective_alpha=alpha,
        allocation_receipt_digest=allocation,
        estimand_digest=context.estimand_digest,
        estimand_kind=context.estimand_kind,
        population_frame_digest=registered.scope.population_frame_digest,
        frozen_probability_distribution_digest=protocol.frozen_probability_distribution_digest,
        sampling_design_id=protocol.sampling_design_id,
        sampling_design_digest=protocol.sampling_design_digest,
        reducer_digest=protocol.reducer_digest,
        within_draw_protocol_digest=protocol.within_draw_protocol_digest,
        full_filtration_contract_digest=protocol.full_filtration_contract_digest,
    )


def _bridge_covers_evaluation(
    bridge: FixtureMeanBridgeAdmission,
    registered: StatisticalRegistration,
    evaluated_at_utc: str,
) -> bool:
    valid_from = datetime.fromisoformat(bridge.valid_from_utc)
    valid_until = datetime.fromisoformat(bridge.valid_until_utc)
    issued = datetime.fromisoformat(registered.issued_at_utc)
    evaluated = datetime.fromisoformat(evaluated_at_utc)
    return valid_from <= issued <= evaluated < valid_until and (
        registered.activation is None
        or valid_from <= datetime.fromisoformat(registered.activation.activated_at_utc) <= evaluated
    )


def validate_fixture_estimand_translation(
    registration: Mapping[str, object],
    *,
    endpoint_id: str,
    method_id: str,
    role: str,
    endpoint_protocol_digest: str,
    verifier_context: FixtureEstimandVerifierContext,
    bridge_bytes: bytes | None = None,
    checkpoint: Mapping[str, object] | None = None,
) -> StatisticalRegistration:
    """Validate applicability for a registered synthetic D1 mean-threshold fixture.

    The fixture verifier supplies its preregistered claim, clock and evidence pins
    from an independent trusted selection. The registration and evidence payloads
    are checked against those selections. A successful result is the complete
    protected registration with authorization_effect=none.
    """
    registered, endpoint = _select_fixture_method(
        registration,
        endpoint_id=endpoint_id,
        method_id=method_id,
        role=role,
        endpoint_protocol_digest=endpoint_protocol_digest,
    )
    if method_id == "uniform-beta-binomial/v1":
        raise FixtureMethodDecisionAdapterUnadmitted(
            "B1 reporting is registered without a stable threshold decision adapter"
        )

    context = FixtureEstimandVerifierContext.model_validate(verifier_context)
    direction = endpoint.pass_direction if role == "PASS" else endpoint.fail_veto_direction
    assert direction is not None
    binding = _expected_mean_bridge_binding(registered, endpoint, direction, context)
    advisory = _read_directional_advisory(
        registered,
        binding,
        checkpoint,
        expected_digest=context.checkpoint_digest,
        evaluated_at_utc=context.evaluated_at_utc,
    )
    pin = context.bridge_pin
    if pin is None or bridge_bytes is None:
        raise FixtureEstimandTranslationUnsatisfied(advisory)

    bridge = _read_mean_bridge(bridge_bytes, pin=pin)
    if (
        bridge.bridge_id != "iid-full-filtration-common-mean/v1"
        or bridge.admission_subject_digest != pin.admission_subject_digest
        or context.estimand_kind != "common_conditional_mean"
        or context.model_identity_tier
        not in ("immutable_local_artifact", "provider_attested_immutable_revision")
        or bridge.binding != binding
        or not _bridge_covers_evaluation(bridge, registered, context.evaluated_at_utc)
    ):
        raise FixtureEstimandTranslationUnsatisfied(advisory)
    return registered


def _close_consumer_projection(consumer: EvidenceConsumerInstance) -> StatisticalConsumerInstance:
    projection = consumer.projection
    return StatisticalConsumerInstance(
        consumer_instance_id=consumer.consumer_instance_id,
        claim_id=projection.claim_id,
        consumer_id=projection.consumer_id,
        requirement_id=projection.requirement_id,
        endpoint_id=projection.endpoint_id,
        obligation_id=projection.obligation_id,
        nullable_projection_contract_digest=consumer.consumer_type.type_policy_digest,
        consumer_kind=consumer.consumer_type.consumer_kind,
        compiler_derivation_digest=consumer.compiler_receipt.artifact_digest,
        consumer_contract_digest=consumer.consumer_type.owner_contract.contract_revision_digest,
    )


def _registration_subject(registered: StatisticalRegistration) -> tuple[object, ...]:
    return (
        registered.scope,
        registered.self_digest,
        registered.registration_index,
        registered.statistical_identity_digest,
        registered.endpoint_set_digest,
        registered.endpoints,
        registered.close_policy,
    )


def _checkpoint_subject(checkpoint: StatisticalCheckpoint) -> tuple[object, ...]:
    return (
        checkpoint.scope,
        checkpoint.registration_digest,
        checkpoint.registration_index,
        checkpoint.statistical_identity_digest,
        checkpoint.endpoint_set_digest,
        checkpoint.endpoint_registrations,
        checkpoint.close_policy,
    )


def _checkpoint_uses_registered_configuration(
    registered: StatisticalRegistration, checkpoint: StatisticalCheckpoint
) -> bool:
    return (
        checkpoint.registration_lifecycle == registered.lifecycle
        and checkpoint.protocol == registered.protocol
        and checkpoint.schedule == registered.schedule
        and checkpoint.work_profile == registered.work_profile
    )


def _read_fixture_checkpoint(raw: Mapping[str, object]) -> StatisticalCheckpoint:
    return _read_fixture(
        raw,
        StatisticalCheckpoint,
        endpoint_registrations=_MAX_ENDPOINTS,
        endpoints=_MAX_ENDPOINTS,
        ordered_clusters=_MAX_POSITIONS,
    )


def _bind_close(
    registered: StatisticalRegistration,
    checkpoint: StatisticalCheckpoint,
    close: StatisticalBundleCloseReceipt,
    compiler_registry: FixtureCompilerRegistry,
) -> None:
    subject = _registration_subject(registered)
    if subject != _checkpoint_subject(checkpoint) or subject != (
        close.scope,
        close.registration_digest,
        close.registration_index,
        close.statistical_identity_digest,
        close.endpoint_set_digest,
        close.endpoint_registrations,
        close.close_policy,
    ):
        raise ValueError("checkpoint and close must preserve the exact registration and endpoints")
    if (
        registered.lifecycle != close.registration_lifecycle_at_decision
        or not _checkpoint_uses_registered_configuration(registered, checkpoint)
        or close.predecessor_ledger_entry_digest != registered.lifecycle_ledger_entry_digest
        or close.compiler_consumer_registry_digest != registered.consumer_registry_digest
        or close.horizon != registered.schedule.horizon
    ):
        raise ValueError("close changes the registered lifecycle, protocol, schedule or registry")
    if (compiler_registry.registration_digest, compiler_registry.compiler_registry_digest) != (
        registered.self_digest,
        registered.consumer_registry_digest,
    ):
        raise ValueError("compiler registry context differs from the registration")
    expected_consumers = tuple(
        sorted(
            map(_close_consumer_projection, compiler_registry.consumer_instances),
            key=lambda consumer: consumer.consumer_instance_id,
        )
    )
    if close.consumer_instances != expected_consumers:
        raise ValueError("close consumer registry differs from the registered compiler projection")

    expected_stop = "HORIZON_EXHAUSTED" if close.conclusion == "REVIEW" else "DECISIVE_CLOSED"
    if (
        close.final_checkpoint_digest != checkpoint.self_digest
        or close.registration_decision_prefix != checkpoint.consumed_prefix
        or close.close_tick < checkpoint.checkpoint_tick
        or checkpoint.registration_stop_status != expected_stop
    ):
        raise ValueError("close must bind the exact final checkpoint and decision prefix")
    # A decision may leave positions in its batch to drain, but closes the next-batch gate.
    final_batch = checkpoint.ordered_clusters[-1].batch_ordinal
    _, final_batch_end = _registered_batch_ranges(registered.schedule)[final_batch - 1]
    if close.launched_positions[-1] > final_batch_end:
        raise ValueError("close includes a launch after the final batch")
    for replay, endpoint in zip(checkpoint.endpoints, close.endpoint_vector, strict=True):
        pass_state = None if replay.d1 is None else replay.d1.pass_state
        fail_state = None if replay.d1 is None else replay.d1.fail_state
        if (
            endpoint.endpoint_id != replay.endpoint_id
            or endpoint.state != replay.endpoint_state
            or endpoint.pass_crossing != (None if pass_state is None else pass_state.first_crossing)
            or endpoint.fail_crossing != (None if fail_state is None else fail_state.first_crossing)
            or (
                replay.frozen_decision_prefix is not None
                and endpoint.decision_prefix != replay.frozen_decision_prefix
            )
        ):
            raise ValueError("close endpoint state or crossing differs from the final checkpoint")


def _bind_drain(
    registered: StatisticalRegistration,
    checkpoint: StatisticalCheckpoint,
    close: StatisticalBundleCloseReceipt,
    close_bytes: bytes,
    drain: EvidenceConsumerDrainCompletion,
    compiler_registry: FixtureCompilerRegistry,
) -> None:
    reference = drain.statistical_close_receipt
    if (
        reference.artifact_digest != close.self_digest
        or reference.exact_file_sha256 != "sha256:" + sha256(close_bytes).hexdigest()
        or reference.subject_digest != close.statistical_identity_digest
        or reference.scope_digest != drain.scope_digest
        or reference.signer_person_id != close.signer_id
        or drain.registration_digest != registered.self_digest
        or drain.required_claim_manifest_digest != registered.required_claim_manifest_digest
        or drain.registration_decision_prefix != close.registration_decision_prefix
    ):
        raise ValueError("drain must reference the exact close and its registered decision prefix")
    launched = {row.position: row for row in drain.launched_positions}
    if (
        tuple(sorted(launched)) != close.launched_positions
        or drain.launched_position_set_digest != close.launched_position_set_digest
    ):
        raise ValueError("drain must include the exact launched positions, including after close")
    final_batch = checkpoint.ordered_clusters[-1].batch_ordinal
    if any(
        row.position > close.registration_decision_prefix and row.batch_round != final_batch
        for row in drain.launched_positions
    ):
        raise ValueError("drain post-prefix launch differs from the final batch")
    for cluster in checkpoint.ordered_clusters:
        position = launched[cluster.position]
        if (
            position.source_identity != cluster.source_identity
            or position.source_evidence_digest != cluster.source_evidence_digest
            or position.batch_round != cluster.batch_ordinal
        ):
            raise ValueError("drain substitutes a consumed position identity or batch")

    expected_consumers = {
        row.consumer_instance_id: row for row in compiler_registry.consumer_instances
    }
    if {row.consumer_instance_id: row for row in drain.consumer_registry} != expected_consumers:
        raise ValueError("drain consumer registry differs from the registered compiler records")

    frozen_prefixes = {
        endpoint.endpoint_id: endpoint.frozen_decision_prefix for endpoint in checkpoint.endpoints
    }
    for row in drain.latest_dispositions:
        if isinstance(row.context, EvidenceStatisticalContext):
            endpoint_id = row.consumer.projection.endpoint_id
            if (
                endpoint_id is None
                or row.context.endpoint_first_crossing_prefix != frozen_prefixes[endpoint_id]
            ):
                raise ValueError("drain endpoint crossing differs from the final checkpoint")


def _require_d1_replay_budget(*values: Fraction) -> None:
    if any(
        max(value.numerator.bit_length(), value.denominator.bit_length()) > _MAX_D1_REPLAY_BITS
        for value in values
    ):
        raise ValueError("D1 exact replay exceeds the fixture arithmetic bound")


def _verify_directional_history(
    state: DirectionalReplayState, *, margin: Fraction, alpha: Fraction
) -> FixtureDirectionalAdvisory:
    threshold = 1 / alpha
    summary = state.historical_maximum
    if state.first_crossing is not None and _ratio(summary.lower) <= threshold:
        raise ValueError("D1 historical lower bound must strictly exceed the crossing threshold")

    # Center the pseudoweight at the registered margin. The common factor
    # (n + 1) cancels from the ratio of deviation sum to centered square sum.
    deviation_sum = Fraction(0)
    centered_squares = margin * (1 - margin)
    wealth = historical_maximum = Fraction(1)
    first_crossing = None
    half = Fraction(1, 2)
    for batch in state.batch_bets:
        unconstrained = deviation_sum / centered_squares
        if state.direction == "PASS":
            bet = max(-half / (1 - margin), min(Fraction(0), unconstrained))
        else:
            bet = min(half / margin, max(Fraction(0), unconstrained))
        if bet != _ratio(batch.bet):
            raise ValueError("D1 declared bet differs from exact replay at the pre-batch boundary")
        batch_values = state.consumed_values[batch.first_position - 1 : batch.last_position]
        for position, value in enumerate(batch_values, start=batch.first_position):
            deviation = _ratio(value) - margin
            wealth *= 1 + bet * deviation
            historical_maximum = max(historical_maximum, wealth)
            if first_crossing is None and wealth > threshold:
                first_crossing = position
            deviation_sum += deviation
            centered_squares += deviation**2
            _require_d1_replay_budget(wealth, deviation_sum, centered_squares)

    if not _ratio(state.current_wealth.lower) <= wealth <= _ratio(state.current_wealth.upper):
        raise ValueError("D1 current wealth differs from exact replay of the consumed history")
    if not _ratio(summary.lower) <= historical_maximum <= _ratio(summary.upper):
        raise ValueError("D1 historical maximum differs from exact replay of the consumed history")
    claimed = None if state.first_crossing is None else state.first_crossing.prefix
    if claimed != first_crossing:
        raise ValueError("D1 first crossing differs from exact replay of the consumed history")
    return FixtureDirectionalAdvisory(wealth, historical_maximum, first_crossing)


def _read_directional_advisory(
    registered: StatisticalRegistration,
    binding: FixtureMeanBridgeBinding,
    raw: Mapping[str, object] | None,
    *,
    expected_digest: str | None,
    evaluated_at_utc: str,
) -> FixtureDirectionalAdvisory | None:
    if raw is None:
        if expected_digest is not None:
            raise ValueError("the verifier-selected advisory checkpoint is required")
        return None

    checkpoint = _read_fixture_checkpoint(raw)
    if checkpoint.self_digest != expected_digest:
        raise ValueError("advisory checkpoint differs from the exact verifier selection")
    if _checkpoint_subject(checkpoint) != _registration_subject(
        registered
    ) or not _checkpoint_uses_registered_configuration(registered, checkpoint):
        raise ValueError("advisory checkpoint differs from the exact registration")

    checkpoint_time = datetime.fromisoformat(checkpoint.issued_at_utc)
    activation = registered.activation
    if not (
        datetime.fromisoformat(registered.issued_at_utc)
        <= checkpoint_time
        <= datetime.fromisoformat(evaluated_at_utc)
    ) or (
        activation is not None
        and checkpoint_time < datetime.fromisoformat(activation.activated_at_utc)
    ):
        raise ValueError("advisory checkpoint issuance falls outside the selected evaluation")

    endpoint = next(row for row in checkpoint.endpoints if row.endpoint_id == binding.endpoint_id)
    d1 = endpoint.d1
    assert d1 is not None
    state = d1.pass_state if binding.direction == "PASS" else d1.fail_state
    assert state is not None
    return _verify_directional_history(
        state, margin=_ratio(binding.registered_margin), alpha=_ratio(binding.effective_alpha)
    )


def _verify_checkpoint_directional_history(
    registered: StatisticalRegistration, checkpoint: StatisticalCheckpoint
) -> None:
    for enrollment, endpoint in zip(registered.endpoints, checkpoint.endpoints, strict=True):
        if endpoint.d1 is None:
            continue
        margin = _ratio(endpoint.d1.registered_margin)
        for direction, state in (
            (enrollment.pass_direction, endpoint.d1.pass_state),
            (enrollment.fail_veto_direction, endpoint.d1.fail_state),
        ):
            if state is None:
                continue
            if direction is None or direction.effective_alpha is None:
                raise ValueError("D1 fixture replay requires the registered directional allocation")
            _verify_directional_history(
                state, margin=margin, alpha=_ratio(direction.effective_alpha)
            )


def validate_fixture_close_and_drain(
    registration: Mapping[str, object],
    checkpoint: Mapping[str, object],
    close: Mapping[str, object] | bytes,
    drain: Mapping[str, object] | None = None,
    *,
    compiler_registry_bytes: bytes,
    compiler_registry_pin: FixtureCompilerRegistryPin,
    launch_inventory_pin: FixtureLaunchInventoryPin,
) -> CloseDrainValidation:
    """Validate bounded canonical close/drain fixtures and replay their arithmetic.

    A pending close may be supplied as a mapping. Checking a drain requires
    the original canonical close bytes for the exact-file reference.

    Supply the pin selected by exact registration and compiler registry digest
    from a separately authenticated verifier-owned manifest. The fixture harness
    authenticates its manifest by pinning the manifest file's own SHA-256.
    The registry file commitment covers the full roster and both identifiers.
    Select the launch inventory pin independently from the verifier's
    authenticated launch ledger. The set digest commits to full launched rows
    and the drain wire check recomputes it. The close numbers and digest must
    both match the selected pin.

    D1 arithmetic is replayed exactly for the bounded fixture history. A
    completed crossing requires the reported lower bound to clear the
    threshold and replay to confirm its prefix. Observation and certificate
    authentication, method qualification, and authorization require separate
    verification.
    """
    pin = FixtureCompilerRegistryPin.model_validate(compiler_registry_pin)
    inventory = FixtureLaunchInventoryPin.model_validate(launch_inventory_pin)
    registered = _read_fixture(registration, StatisticalRegistration, endpoints=_MAX_ENDPOINTS)
    if inventory.registration_digest != registered.self_digest:
        raise ValueError("launch inventory pin differs from the registration")
    if (pin.registration_digest, pin.compiler_registry_digest) != (
        registered.self_digest,
        registered.consumer_registry_digest,
    ):
        raise ValueError("compiler registry pin differs from the registration")
    compiler_registry = _read_compiler_registry(
        compiler_registry_bytes, expected_file_sha256=pin.registry_file_sha256
    )
    final = _read_fixture_checkpoint(checkpoint)
    close_bytes: bytes | None
    close_wire: Mapping[str, object]
    if isinstance(close, bytes):
        if type(close) is not bytes:
            raise ValueError("statistical close fixture requires exact bytes")
        close_bytes = close
        close_wire = load_json_bytes_bounded(
            close, max_bytes=_MAX_CLOSE_FIXTURE_FILE_BYTES, label="statistical close fixture"
        )
    else:
        if drain is not None:
            raise ValueError("drain validation requires the original close receipt bytes")
        close_bytes = None
        close_wire = close
    closed = _read_fixture(
        close_wire,
        StatisticalBundleCloseReceipt,
        endpoint_registrations=_MAX_ENDPOINTS,
        endpoint_vector=_MAX_ENDPOINTS,
        launched_positions=_MAX_POSITIONS,
        consumer_instances=_MAX_CONSUMERS,
    )
    if close_bytes is not None and canonical_bytes(closed.model_dump(mode="json")) != close_bytes:
        raise ValueError("statistical close fixture original bytes must be canonical JSON")
    _bind_close(registered, final, closed, compiler_registry)

    completion = None
    if drain is not None:
        drained = _read_fixture(
            drain,
            EvidenceConsumerDrainCompletion,
            consumer_registry=_MAX_CONSUMERS,
            consumer_counts=_MAX_CONSUMERS,
            launched_positions=_MAX_POSITIONS,
            latest_dispositions=_MAX_CELLS,
            terminal_result_registry=2 * _MAX_CELLS,
            matrix=_MAX_CELLS,
        )
        assert close_bytes is not None
        _bind_drain(registered, final, closed, close_bytes, drained, compiler_registry)
        completion = drained.completion
    if (
        closed.launched_positions != inventory.launched_positions
        or closed.launched_position_set_digest != inventory.launched_position_set_digest
    ):
        raise ValueError("close differs from the trusted launched-position inventory")
    _verify_checkpoint_directional_history(registered, final)
    return CloseDrainValidation(
        closed.registration_decision_prefix, len(closed.launched_positions), completion
    )
