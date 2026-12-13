"""Bounded declared dependency graphs; no default payload or ancestry trust."""

from __future__ import annotations

from collections import deque
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Annotated, Final, Literal, Protocol, Self, TypeAlias

from pydantic import AfterValidator, Field, model_validator

from agent_assure.canonical.jcs import canonical_bytes
from agent_assure.schema.v1_base import (
    V1_SCHEMA_CONTRACT_IDS,
    V1ClosedValue,
    V1Count,
    V1Digest,
    V1Identifier,
    V1Tuple,
)

MAX_DIGEST_NODES: Final = 1024
MAX_DIGEST_EDGES: Final = 8192
MAX_NODE_DEPENDENCIES: Final = 2048
MAX_LINEAGE_POSITIONS: Final = 16

_CURRENT_DEPENDENCIES: Final[Mapping[str, frozenset[str]]] = MappingProxyType(
    {
        "approval-allocation-proof-bundle/v1": frozenset(("source-event-identity/v1",)),
        "approval-receipt/v1": frozenset(("source-event-identity/v1",)),
        "assurance-head-commit-proof/v1": frozenset(
            (
                "assurance-registry-descriptor/v1",
                "assurance-release-head/v1",
            )
        ),
        "assurance-registry-descriptor/v1": frozenset(),
        "assurance-release-head/v1": frozenset(
            (
                "candidate-equivalence-transfer/v1",
                "candidate-install-verification/v1",
                "channel-publication-receipt/v1",
                "pilot-bundle/v1",
                "product-gate-record/v1",
                "profile-lifecycle-transition/v1",
                "qualification-bundle/v1",
                "release-candidate-manifest/v1",
                "required-claim-manifest/v1",
            )
        ),
        "authorization-artifact/v1": frozenset(
            (
                "assurance-head-commit-proof/v1",
                "assurance-release-head/v1",
                "evidence-consumer-drain-completion/v1",
                "required-claim-manifest/v1",
                "statistical-bundle-close-receipt/v1",
                "veto-record/v1",
            )
        ),
        "authorization-capability-preflight/v1": frozenset(
            (
                "model-identity/v1",
                "required-claim-manifest/v1",
            )
        ),
        "candidate-equivalence-transfer/v1": frozenset(("release-candidate-manifest/v1",)),
        "candidate-install-verification/v1": frozenset(("release-candidate-manifest/v1",)),
        "channel-artifact-manifest/v1": frozenset(("release-candidate-manifest/v1",)),
        "channel-publication-receipt/v1": frozenset(
            (
                "channel-artifact-manifest/v1",
                "release-candidate-manifest/v1",
            )
        ),
        "dispatch-context/v1": frozenset(),
        "evidence-consumer-disposition/v1": frozenset(
            (
                "required-claim-manifest/v1",
                "source-event-identity/v1",
            )
        ),
        "evidence-consumer-drain-completion/v1": frozenset(
            (
                "evidence-consumer-disposition/v1",
                "required-claim-manifest/v1",
                "statistical-bundle-close-receipt/v1",
            )
        ),
        "exceptional-deployment-authorization/v1": frozenset(
            (
                "assurance-registry-descriptor/v1",
                "assurance-release-head/v1",
                "authorization-artifact/v1",
                "statistical-checkpoint/v1",
            )
        ),
        "model-identity/v1": frozenset(),
        "optional-train-start-threshold-evaluation/v1": frozenset(
            (
                "product-evidence-snapshot/v1",
                "product-exposure-floor-evaluation/v1",
                "product-threshold-definition/v1",
            )
        ),
        "pilot-bundle/v1": frozenset(
            (
                "pilot-readiness/v1",
                "qualification-bundle/v1",
                "release-candidate-manifest/v1",
            )
        ),
        "pilot-readiness/v1": frozenset(
            (
                "qualification-bundle/v1",
                "release-candidate-manifest/v1",
            )
        ),
        "preview-publication/v1": frozenset(
            (
                "candidate-install-verification/v1",
                "channel-artifact-manifest/v1",
                "channel-publication-receipt/v1",
            )
        ),
        "product-evidence-snapshot/v1": frozenset(("product-threshold-definition/v1",)),
        "product-exposure-floor-evaluation/v1": frozenset(
            (
                "product-evidence-snapshot/v1",
                "product-threshold-definition/v1",
            )
        ),
        "product-gate-generation/v1": frozenset(("product-gate-record/v1",)),
        "product-gate-producer-consumer-binding/v1": frozenset(),
        "product-gate-record/v1": frozenset(
            (
                "optional-train-start-threshold-evaluation/v1",
                "product-evidence-snapshot/v1",
                "product-exposure-floor-evaluation/v1",
                "product-gate-producer-consumer-binding/v1",
                "product-gate-trusted-time-order/v1",
                "product-threshold-definition/v1",
            )
        ),
        "product-gate-sequence-head/v1": frozenset(
            (
                "product-gate-generation/v1",
                "product-gate-series-controller/v1",
            )
        ),
        "product-gate-series-controller/v1": frozenset(("product-gate-generation/v1",)),
        "product-gate-trusted-time-order/v1": frozenset(("product-threshold-definition/v1",)),
        "product-threshold-definition/v1": frozenset(),
        "profile-lifecycle-transition/v1": frozenset(("release-candidate-manifest/v1",)),
        "qualification-bundle/v1": frozenset(
            (
                "model-identity/v1",
                "release-candidate-manifest/v1",
            )
        ),
        "release-candidate-manifest/v1": frozenset(("model-identity/v1",)),
        "required-claim-manifest/v1": frozenset(),
        "rollback-consumption-receipt/v1": frozenset(
            (
                "exceptional-deployment-authorization/v1",
                "rollback-nonce-state/v1",
            )
        ),
        "rollback-nonce-state/v1": frozenset(("exceptional-deployment-authorization/v1",)),
        "signature-envelope/v1": frozenset(),
        "source-event-identity/v1": frozenset(),
        "statistical-bundle-close-receipt/v1": frozenset(
            (
                "statistical-checkpoint/v1",
                "statistical-registration/v1",
            )
        ),
        "statistical-checkpoint/v1": frozenset(("statistical-registration/v1",)),
        "statistical-registration/v1": frozenset(
            (
                "model-identity/v1",
                "release-candidate-manifest/v1",
                "required-claim-manifest/v1",
            )
        ),
        "structural-exploratory-topology-report/v1": frozenset(("source-event-identity/v1",)),
        "veto-record/v1": frozenset(("required-claim-manifest/v1",)),
    }
)

_HISTORICAL_BINDINGS: Final[frozenset[tuple[str, str, str]]] = frozenset(
    (
        (
            "candidate-equivalence-transfer/v1",
            "release-candidate-manifest/v1",
            "source_candidate",
        ),
        (
            "assurance-release-head/v1",
            "assurance-release-head/v1",
            "expected_predecessor",
        ),
        (
            "product-evidence-snapshot/v1",
            "assurance-release-head/v1",
            "committed_predecessor_release_basis",
        ),
        (
            "product-gate-generation/v1",
            "product-gate-generation/v1",
            "parent_generation",
        ),
        (
            "product-gate-series-controller/v1",
            "product-gate-series-controller/v1",
            "expected_predecessor",
        ),
        (
            "product-gate-trusted-time-order/v1",
            "assurance-head-commit-proof/v1",
            "already_committed_basis_time",
        ),
        (
            "profile-lifecycle-transition/v1",
            "profile-lifecycle-transition/v1",
            "signed_predecessor_state",
        ),
        (
            "rollback-nonce-state/v1",
            "rollback-nonce-state/v1",
            "expected_store_predecessor",
        ),
        (
            "statistical-checkpoint/v1",
            "statistical-checkpoint/v1",
            "accepted_predecessor_checkpoint",
        ),
    )
)

# Only these roles have a frozen scope kind. Other historical roles still need
# authenticated scope and ancestry checks from the resolver.
_HISTORICAL_SCOPE_KINDS: Final[
    Mapping[tuple[str, str, str], Literal["series", "family", "registry"]]
] = MappingProxyType(
    {
        (
            "assurance-release-head/v1",
            "assurance-release-head/v1",
            "expected_predecessor",
        ): "registry",
        (
            "product-gate-generation/v1",
            "product-gate-generation/v1",
            "parent_generation",
        ): "series",
        (
            "product-gate-series-controller/v1",
            "product-gate-series-controller/v1",
            "expected_predecessor",
        ): "series",
        (
            "statistical-checkpoint/v1",
            "statistical-checkpoint/v1",
            "accepted_predecessor_checkpoint",
        ): "family",
    }
)


def _registered_contract(value: str) -> str:
    if value not in V1_SCHEMA_CONTRACT_IDS:
        raise ValueError("digest reference has an unknown production contract")
    return value


V1ContractId: TypeAlias = Annotated[
    V1Identifier,
    AfterValidator(_registered_contract),
    Field(json_schema_extra={"enum": list(V1_SCHEMA_CONTRACT_IDS)}),
]
ExternalKind: TypeAlias = Literal["policy", "trust", "schema", "build", "method", "source-ledger"]
HistoricalRole: TypeAlias = Literal[
    "source_candidate",
    "expected_predecessor",
    "committed_predecessor_release_basis",
    "parent_generation",
    "already_committed_basis_time",
    "signed_predecessor_state",
    "expected_store_predecessor",
    "accepted_predecessor_checkpoint",
]
ProjectionId: TypeAlias = Literal[
    "complete-pair-universe/v1",
    "matching-graph/v1",
    "matching-history-projection/v1",
    "matching-witness-candidate-set/v1",
]


class V1ContractReference(V1ClosedValue):
    kind: Literal["contract"]
    contract_id: V1ContractId
    instance_id: V1Identifier
    digest: V1Digest


class V1ProjectionReference(V1ClosedValue):
    kind: Literal["projection"]
    projection_id: ProjectionId
    digest: V1Digest


class V1ExternalReference(V1ClosedValue):
    kind: Literal["external"]
    dependency_kind: ExternalKind
    instance_id: V1Identifier
    digest: V1Digest
    digest_basis: Literal["exact-file-bytes", "domain-separated-projection"]
    projection_domain: V1Identifier | None

    @model_validator(mode="after")
    def require_explicit_digest_basis(self) -> Self:
        if (self.digest_basis == "exact-file-bytes") != (self.projection_domain is None):
            raise ValueError("external digest basis and projection domain differ")
        if self.projection_domain is not None and any(
            not 0x21 <= ord(character) <= 0x7E for character in self.projection_domain
        ):
            raise ValueError("external projection domains require printable ASCII without NUL")
        return self


V1DigestReference: TypeAlias = Annotated[
    V1ContractReference | V1ProjectionReference | V1ExternalReference,
    Field(discriminator="kind"),
]


class V1CurrentSubjectReference(V1ClosedValue):
    """The current subject has no own digest inside its embedded graph."""

    kind: Literal["subject"]


V1DependencySource: TypeAlias = Annotated[
    V1CurrentSubjectReference | V1ContractReference | V1ProjectionReference | V1ExternalReference,
    Field(discriminator="kind"),
]


class V1LineageScope(V1ClosedValue):
    scope_kind: Literal["series", "family", "registry"]
    scope_id: V1Identifier


class V1LineagePosition(V1ClosedValue):
    scope: V1LineageScope
    index: V1Count


class V1CurrentDependency(V1ClosedValue):
    kind: Literal["current"]
    target: V1ContractReference


class V1ProjectionDependency(V1ClosedValue):
    kind: Literal["projection"]
    target: Annotated[V1ContractReference | V1ProjectionReference, Field(discriminator="kind")]


class V1ExternalDependency(V1ClosedValue):
    kind: Literal["external"]
    target: V1ExternalReference
    binding_role: ExternalKind

    @model_validator(mode="after")
    def require_exact_external_role(self) -> Self:
        if self.binding_role != self.target.dependency_kind:
            raise ValueError("external dependency role differs from its target")
        return self


class V1HistoricalDependency(V1ClosedValue):
    kind: Literal["historical"]
    target: V1ContractReference
    binding_role: HistoricalRole
    scope: V1LineageScope
    source_index: V1Count
    target_index: V1Count
    ancestry_proof: V1ExternalReference

    @model_validator(mode="after")
    def require_declared_earlier_position(self) -> Self:
        if self.target_index >= self.source_index:
            raise ValueError("historical dependency is not strictly earlier")
        if self.ancestry_proof.dependency_kind != "source-ledger":
            raise ValueError("historical dependency requires a source-ledger ancestry proof")
        return self


V1DependencyBinding: TypeAlias = Annotated[
    V1CurrentDependency | V1ProjectionDependency | V1ExternalDependency | V1HistoricalDependency,
    Field(discriminator="kind"),
]
Dependencies: TypeAlias = Annotated[
    V1Tuple[V1DependencyBinding],
    Field(
        max_length=MAX_NODE_DEPENDENCIES,
        json_schema_extra={"uniqueItems": True, "maxItems": MAX_NODE_DEPENDENCIES},
    ),
]
LineagePositions: TypeAlias = Annotated[
    V1Tuple[V1LineagePosition],
    Field(
        max_length=MAX_LINEAGE_POSITIONS,
        json_schema_extra={"uniqueItems": True, "maxItems": MAX_LINEAGE_POSITIONS},
    ),
]


def _key(value: V1ClosedValue) -> bytes:
    return canonical_bytes(value.model_dump(mode="json"))


def _ordered_unique(values: tuple[V1ClosedValue, ...]) -> None:
    keys = [_key(value) for value in values]
    if keys != sorted(set(keys)):
        raise ValueError("digest graph sets require unique canonical byte order")


class V1DigestSubject(V1ClosedValue):
    contract_id: V1ContractId
    instance_id: V1Identifier
    scope_digest: V1Digest
    lineage_positions: LineagePositions
    dependencies: Dependencies


class V1DigestNode(V1ClosedValue):
    reference: V1DigestReference
    scope_digest: V1Digest | None
    lineage_positions: LineagePositions
    dependencies: Dependencies

    @model_validator(mode="after")
    def require_subject_scope(self) -> Self:
        if self.reference.kind != "external" and self.scope_digest is None:
            raise ValueError("artifact and projection nodes require an exact scope digest")
        return self


class V1DependencyEdge(V1ClosedValue):
    source: V1DependencySource
    dependency: V1DependencyBinding


@dataclass(frozen=True)
class _PayloadDependencyOccurrence:
    """Internal payload inventory; neither a wire model nor verification evidence.

    Paths distinguish physical occurrences even when graph targets coalesce.
    Only a closed payload extractor may supply these records to the comparator.
    """

    source: V1DependencySource
    source_path: tuple[str | int, ...]
    path: tuple[str | int, ...]
    role: str
    dependency: V1DependencyBinding


class V1DigestResolver(Protocol):
    """Caller-owned verifier must recompute payloads/references and authenticate ancestry."""

    def verify_subject(self, subject: V1DigestSubject) -> object: ...

    def verify_node(self, node: V1DigestNode) -> object: ...

    def verify_historical(
        self,
        source: V1DigestSubject | V1DigestNode,
        target: V1DigestNode,
        ancestry_proof: V1DigestNode,
        binding: V1HistoricalDependency,
    ) -> object: ...


_PROJECTION_TARGETS: Final[Mapping[str, frozenset[str]]] = MappingProxyType(
    {
        "complete-pair-universe/v1": frozenset(("source-event-identity/v1",)),
        "matching-graph/v1": frozenset(("source-event-identity/v1", "complete-pair-universe/v1")),
        "matching-history-projection/v1": frozenset(
            ("source-event-identity/v1", "complete-pair-universe/v1")
        ),
        "matching-witness-candidate-set/v1": frozenset(
            ("matching-history-projection/v1", "complete-pair-universe/v1")
        ),
    }
)
_SUBJECT_KEY: Final = b""


class V1DigestGraph(V1ClosedValue):
    """Complete declared instance graph; structural validity is not authentication."""

    subject: V1DigestSubject
    nodes: Annotated[
        V1Tuple[V1DigestNode],
        Field(max_length=MAX_DIGEST_NODES, json_schema_extra={"maxItems": MAX_DIGEST_NODES}),
    ]
    edges: Annotated[
        V1Tuple[V1DependencyEdge],
        Field(
            max_length=MAX_DIGEST_EDGES,
            json_schema_extra={"uniqueItems": True, "maxItems": MAX_DIGEST_EDGES},
        ),
    ]

    def assert_subject(self, *, contract_id: str, instance_id: str, scope_digest: str) -> None:
        if (
            self.subject.contract_id != contract_id
            or self.subject.instance_id != instance_id
            or self.subject.scope_digest != scope_digest
        ):
            raise ValueError("dependency graph is bound to a different subject")

    def _registry(self) -> dict[bytes, V1DigestNode]:
        return {_key(node.reference): node for node in self.nodes}

    def _source_key(self, source: V1DependencySource) -> bytes:
        return _SUBJECT_KEY if source.kind == "subject" else _key(source)

    def _source_data(
        self, source: V1DependencySource, registry: dict[bytes, V1DigestNode]
    ) -> V1DigestSubject | V1DigestNode:
        return self.subject if source.kind == "subject" else registry[_key(source)]

    def _source_contract(self, source: V1DependencySource) -> str | None:
        if source.kind == "subject":
            return self.subject.contract_id
        return source.contract_id if source.kind == "contract" else None

    def _require_unique_positions(self, source: V1DigestSubject | V1DigestNode) -> None:
        _ordered_unique(source.lineage_positions)
        scopes = {
            (position.scope.scope_kind, position.scope.scope_id)
            for position in source.lineage_positions
        }
        if len(scopes) != len(source.lineage_positions):
            raise ValueError("digest graph repeats a lineage scope")

    @staticmethod
    def _lineage_index(source: V1DigestSubject | V1DigestNode, scope: V1LineageScope) -> int | None:
        for position in source.lineage_positions:
            if (
                position.scope.scope_kind == scope.scope_kind
                and position.scope.scope_id == scope.scope_id
            ):
                return position.index
        return None

    def _adjacency(self) -> dict[bytes, set[bytes]]:
        adjacency: dict[bytes, set[bytes]] = {
            _SUBJECT_KEY: set(),
            **{key: set() for key in self._registry()},
        }
        for edge in self.edges:
            adjacency[self._source_key(edge.source)].add(_key(edge.dependency.target))
        return adjacency

    @staticmethod
    def _reaches_any(
        adjacency: Mapping[bytes, set[bytes]], source: bytes, targets: set[bytes]
    ) -> bool:
        pending = [source]
        visited = {source}
        while pending:
            current = pending.pop()
            if current in targets:
                return True
            unseen = adjacency[current] - visited
            visited.update(unseen)
            pending.extend(unseen)
        return False

    def require_no_future_head_proof(self) -> None:
        self._reject_own_future_dependencies(
            "assurance-release-head/v1", frozenset(("assurance-head-commit-proof/v1",))
        )

    def require_no_future_nonce_consumption(self) -> None:
        self._reject_own_future_dependencies(
            "exceptional-deployment-authorization/v1",
            frozenset(("rollback-nonce-state/v1", "rollback-consumption-receipt/v1")),
        )

    def _reject_own_future_dependencies(
        self, owner_contract: str, future_contracts: frozenset[str]
    ) -> None:
        owners: dict[str, bytes] = {}
        if self.subject.contract_id == owner_contract:
            owners[self.subject.instance_id] = _SUBJECT_KEY
        for node in self.nodes:
            reference = node.reference
            if reference.kind == "contract" and reference.contract_id == owner_contract:
                owners[reference.instance_id] = _key(reference)
        if not owners:
            return

        future_by_owner: dict[str, set[bytes]] = {}
        for node in self.nodes:
            reference = node.reference
            if reference.kind != "contract" or reference.contract_id not in future_contracts:
                continue
            bound_owners = {
                binding.target.instance_id
                for binding in node.dependencies
                if binding.target.kind == "contract"
                and binding.target.contract_id == owner_contract
                and binding.target.instance_id in owners
            }
            if bound_owners:
                key = _key(reference)
                for instance in bound_owners:
                    future_by_owner.setdefault(instance, set()).add(key)
        if not future_by_owner:
            return

        adjacency = self._adjacency()
        for instance, targets in future_by_owner.items():
            if self._reaches_any(adjacency, owners[instance], targets):
                raise ValueError("subject reaches its own future proof or nonce consumption")

    def _require_phase_inputs(self, source: V1DigestSubject | V1DigestNode) -> None:
        if isinstance(source, V1DigestSubject):
            contract = source.contract_id
        elif source.reference.kind == "contract":
            contract = source.reference.contract_id
        else:
            return
        requirements = {
            "assurance-head-commit-proof/v1": (
                "assurance-release-head/v1",
                "assurance-registry-descriptor/v1",
            ),
            "rollback-nonce-state/v1": ("exceptional-deployment-authorization/v1",),
            "rollback-consumption-receipt/v1": (
                "exceptional-deployment-authorization/v1",
                "rollback-nonce-state/v1",
            ),
        }
        for required in requirements.get(contract, ()):
            count = sum(
                isinstance(binding, V1CurrentDependency) and binding.target.contract_id == required
                for binding in source.dependencies
            )
            if count != 1:
                raise ValueError("phase record must bind exactly one required predecessor subject")

    @model_validator(mode="after")
    def require_complete_declared_structure(self) -> Self:
        registry = self._registry()
        node_keys = [_key(node.reference) for node in self.nodes]
        if node_keys != sorted(set(node_keys)):
            raise ValueError("digest registry requires unique canonical reference order")
        _ordered_unique(self.edges)
        immutable: set[tuple[str, str]] = set()
        for node in self.nodes:
            reference = node.reference
            if reference.kind == "contract":
                identity = (reference.contract_id, reference.instance_id)
                if identity in immutable or identity == (
                    self.subject.contract_id,
                    self.subject.instance_id,
                ):
                    raise ValueError("duplicate immutable instance or current-subject alias")
                immutable.add(identity)
            self._require_unique_positions(node)
        self._require_unique_positions(self.subject)
        expected = {_SUBJECT_KEY: {_key(value) for value in self.subject.dependencies}}
        _ordered_unique(self.subject.dependencies)
        for key, node in registry.items():
            _ordered_unique(node.dependencies)
            expected[key] = {_key(value) for value in node.dependencies}
        actual: dict[bytes, set[bytes]] = {key: set() for key in expected}
        for edge in self.edges:
            source_key = self._source_key(edge.source)
            if source_key not in expected or _key(edge.dependency.target) not in registry:
                raise ValueError("dangling digest graph source or target")
            actual[source_key].add(_key(edge.dependency))
            self._validate_edge(edge, registry)
        if actual != expected:
            raise ValueError("declared references and dependency edges differ")
        for source_key in expected:
            source = self.subject if source_key == _SUBJECT_KEY else registry[source_key]
            source_reference = (
                None if source_key == _SUBJECT_KEY else registry[source_key].reference
            )
            if source_reference is None or source_reference.kind != "external":
                if not any(
                    isinstance(value, V1ExternalDependency) and value.binding_role == "schema"
                    for value in source.dependencies
                ):
                    raise ValueError("subject/artifact/projection requires its exact schema node")
            self._require_phase_inputs(source)
        adjacency = self._adjacency()
        reachable: set[bytes] = set()
        pending: list[bytes] = [_SUBJECT_KEY]
        while pending:
            source_key = pending.pop()
            if source_key not in reachable:
                reachable.add(source_key)
                pending.extend(adjacency[source_key] - reachable)
        if len(reachable) != len(adjacency):
            raise ValueError("digest registry contains an unrelated or unreachable node")
        self.require_no_future_head_proof()
        self.require_no_future_nonce_consumption()
        indegree = {key: 0 for key in adjacency}
        for targets in adjacency.values():
            for target in targets:
                indegree[target] += 1
        ready = deque(sorted(key for key, degree in indegree.items() if degree == 0))
        consumed = 0
        while ready:
            source_key = ready.popleft()
            consumed += 1
            for target in sorted(adjacency[source_key]):
                indegree[target] -= 1
                if indegree[target] == 0:
                    ready.append(target)
        if consumed != len(adjacency):
            raise ValueError("digest graph contains an instance cycle")
        return self

    def _validate_edge(self, edge: V1DependencyEdge, registry: dict[bytes, V1DigestNode]) -> None:
        binding = edge.dependency
        source_contract = self._source_contract(edge.source)
        if isinstance(binding, V1CurrentDependency):
            if source_contract is None or (
                binding.target.contract_id not in _CURRENT_DEPENDENCIES[source_contract]
            ):
                raise ValueError("unregistered current-subject contract edge")
        elif isinstance(binding, V1ProjectionDependency):
            target = binding.target
            target_id = target.contract_id if target.kind == "contract" else target.projection_id
            if source_contract == "approval-allocation-proof-bundle/v1":
                allowed = set(_PROJECTION_TARGETS)
            elif edge.source.kind == "projection":
                allowed = set(_PROJECTION_TARGETS[edge.source.projection_id])
            else:
                allowed = set()
            if target_id not in allowed:
                raise ValueError("unregistered projection edge")
        elif isinstance(binding, V1HistoricalDependency):
            target = binding.target
            if (
                source_contract is None
                or (source_contract, target.contract_id, binding.binding_role)
                not in _HISTORICAL_BINDINGS
            ):
                raise ValueError("unregistered historical type or binding role")
            expected_scope_kind = _HISTORICAL_SCOPE_KINDS.get(
                (source_contract, target.contract_id, binding.binding_role)
            )
            if expected_scope_kind is not None and binding.scope.scope_kind != expected_scope_kind:
                raise ValueError("historical binding has incorrect lineage scope kind")
            source = self._source_data(edge.source, registry)
            if (
                self._lineage_index(source, binding.scope) != binding.source_index
                or self._lineage_index(registry[_key(target)], binding.scope)
                != binding.target_index
            ):
                raise ValueError("historical binding differs from declared scoped positions")
            proof_binding = V1ExternalDependency(
                kind="external", target=binding.ancestry_proof, binding_role="source-ledger"
            )
            if (
                _key(binding.ancestry_proof) not in registry
                or proof_binding not in source.dependencies
            ):
                raise ValueError("historical ancestry proof is not a graph dependency")
            if binding.binding_role == "source_candidate" and any(
                isinstance(value, V1CurrentDependency) and value.target == target
                for value in source.dependencies
            ):
                raise ValueError("equivalence source candidate is its own target")
        # External edge role/type is closed by V1ExternalDependency itself.

    def _require_payload_dependency_occurrences(
        self,
        occurrences: tuple[_PayloadDependencyOccurrence, ...],
        *,
        projection_sources: tuple[V1ProjectionReference, ...],
    ) -> None:
        """Compare a closed extractor's inventory, without authenticating anything.

        An occurrence ledger cannot replace original bytes, a schema/profile,
        target resolution, signatures, method truth, ancestry or currentness.
        Projection schema/policy inputs remain separate verifier obligations;
        this helper invents no payload paths for those absent fields.
        """
        registry = self._registry()
        declared_by_source = {
            _SUBJECT_KEY: {_key(value) for value in self.subject.dependencies},
            **{key: {_key(value) for value in node.dependencies} for key, node in registry.items()},
        }
        expected: dict[bytes, set[bytes]] = {_SUBJECT_KEY: set()}
        projected: dict[bytes, set[bytes]] = {}
        seen: set[tuple[bytes, tuple[str | int, ...], tuple[str | int, ...], str]] = set()
        for occurrence in occurrences:
            source_key = self._source_key(occurrence.source)
            identity = (
                source_key,
                occurrence.source_path,
                occurrence.path,
                occurrence.role,
            )
            if identity in seen:
                raise ValueError("payload occurrence repeats the same source/path/role")
            seen.add(identity)
            if source_key != _SUBJECT_KEY and source_key not in registry:
                raise ValueError("payload occurrence source is absent from the declared graph")
            target = registry.get(_key(occurrence.dependency.target))
            if target is None:
                raise ValueError("payload occurrence target is absent from the declared graph")
            source = self.subject if source_key == _SUBJECT_KEY else registry[source_key]
            if source.scope_digest != self.subject.scope_digest or (
                target.reference.kind != "external"
                and target.scope_digest != self.subject.scope_digest
            ):
                raise ValueError("payload occurrence source or target has the wrong scope")
            binding_key = _key(occurrence.dependency)
            if binding_key not in declared_by_source[source_key]:
                raise ValueError("declared graph omits an actual payload dependency occurrence")
            expected.setdefault(source_key, set()).add(binding_key)
            if isinstance(occurrence.dependency, V1ProjectionDependency):
                projected.setdefault(source_key, set()).add(binding_key)
        if expected[_SUBJECT_KEY] != declared_by_source[_SUBJECT_KEY]:
            raise ValueError("payload-derived subject bindings and declared graph differ")
        for source_key in {_key(reference) for reference in projection_sources}:
            projection_source = registry.get(source_key)
            if (
                projection_source is None
                or projection_source.scope_digest != self.subject.scope_digest
            ):
                raise ValueError("embedded projection source is absent or has the wrong scope")
            required = projected.get(source_key, set())
            declared = {
                _key(value)
                for value in projection_source.dependencies
                if isinstance(value, V1ProjectionDependency)
            }
            if required != declared:
                raise ValueError(
                    "embedded projection payload and declared projection bindings differ"
                )

    def require_resolved(self, verifier: V1DigestResolver) -> None:
        """Require exact payload/reference and authenticated ancestry verification."""
        if verifier.verify_subject(self.subject) is not None:
            raise ValueError("subject resolver must raise on failure, never return a flag")
        registry = self._registry()
        for node in self.nodes:
            if verifier.verify_node(node) is not None:
                raise ValueError("node resolver must raise on failure, never return a flag")
        for edge in self.edges:
            binding = edge.dependency
            if isinstance(binding, V1HistoricalDependency):
                if (
                    verifier.verify_historical(
                        self._source_data(edge.source, registry),
                        registry[_key(binding.target)],
                        registry[_key(binding.ancestry_proof)],
                        binding,
                    )
                    is not None
                ):
                    raise ValueError("ancestry verifier must raise on failure, never return a flag")
