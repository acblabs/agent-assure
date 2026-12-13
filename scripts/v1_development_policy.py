"""Offline Revision 6.6 development dispatch against an independently selected owner head."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Literal, Self

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.v1_development_eligibility import ticket_digest, validate  # noqa: E402
from scripts.v1_development_wire import (  # noqa: E402
    canonical_bytes,
    json_object,
    relative_file,
    runtime_lock_digest,
)

DIRECTORY = "docs/governance/v1/revision-6.6/"
OWNER_STATE = DIRECTORY + "owner-state.json"
ELIGIBILITY = DIRECTORY + "eligibility.json"
PROTECTED_REF = "refs/remotes/origin/main"
ISOLATED_POLICY_FILES = (
    "scripts/__init__.py",
    "scripts/v1_development_wire.py",
    "scripts/v1_development_policy.py",
    "scripts/v1_development_eligibility.py",
    "scripts/v1_development_owner_access.py",
)
POLICY_FILES = (
    *ISOLATED_POLICY_FILES,
    ".github/workflows/engineering-evidence.yml",
    "scripts/export_engineering_ci.py",
    "scripts/v1_development_recipe.py",
    "scripts/v1_development_report.py",
    "scripts/v1_development_integration.py",
    "scripts/v1_development_writer.py",
)
PROTECTED_ROOTS = (
    *POLICY_FILES,
    OWNER_STATE,
    ELIGIBILITY,
    "AGENTS.md",
    "CLAUDE.md",
    ".github",
    ".githooks",
    ".gitattributes",
    "SECURITY.md",
    "docs/adr",
    "docs/governance/v1",
    "src/agent_assure/release_trust",
    "tests/fixtures/historical",
    "tests/golden",
    "tests/vectors",
    "src/agent_assure/streaming/v1_temporal_oracle.py",
    "scripts/check_frozen_schemas.py",
)
OID_PATTERN = r"^[0-9a-f]{40}$"
Digest = Annotated[str, Field(pattern=r"^sha256:[0-9a-f]{64}$")]
Oid = Annotated[str, Field(pattern=OID_PATTERN)]
Name = Annotated[str, Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_./:-]{0,127}$")]


class PolicyError(ValueError):
    """The requested operation has no verified development grant."""


class Record(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    @classmethod
    def read(cls, data: bytes) -> Self:
        fields = json_object(data, label=cls.__name__)
        return cls.model_validate_json(canonical_bytes(fields))


class WriterScope(Record):
    writer_ticket: Name
    writer: Name
    contract_id: Name
    record_path: str | None = None

    @model_validator(mode="after")
    def protected_record(self) -> Self:
        if self.record_path is not None and not relative_file(self.record_path).startswith(
            "docs/governance/v1/"
        ):
            raise ValueError("writer record must be in the protected governance directory")
        return self

    def key(self) -> tuple[str, str, str]:
        return self.writer_ticket, self.writer, self.contract_id

    def measurement_key(self) -> str:
        return digest(canonical_bytes(list(self.key())))


class Grant(Record):
    ticket: Name
    scope: Name
    work_package: Name | None
    eligibility_digest: Digest
    integration: Literal["none", "consumer", "development_writer"]
    design_inputs: Annotated[dict[str, Digest], Field(min_length=1)]
    change_roots: Annotated[list[Name], Field(min_length=1)]
    interface_checks: dict[Name, Annotated[list[Name], Field(min_length=1)]] = Field(
        default_factory=dict
    )
    outside_scope_inputs: dict[Name, Annotated[str, Field(min_length=1)]] = Field(
        default_factory=dict
    )
    writers: list[WriterScope] = Field(default_factory=list)
    writer_consumer: Name | None = None
    check_recipe: str | None = None
    check_recipe_digest: Digest | None = None
    required_checks: list[Name] = Field(default_factory=list)
    wheel_required: bool = False

    def recipe_binding(self) -> tuple[str, str]:
        if self.check_recipe is None or self.check_recipe_digest is None:
            raise PolicyError("integration requires a protected recipe and its digest")
        return relative_file(self.check_recipe), self.check_recipe_digest

    @model_validator(mode="after")
    def scope_is_unambiguous(self) -> Self:
        if self.integration == "development_writer" and (
            not self.writers or not self.wheel_required
        ):
            raise ValueError("a writer grant requires its complete writer set and installed wheel")
        if (
            self.writers or self.writer_consumer is not None
        ) and self.integration != "development_writer":
            raise ValueError("writers require a development writer grant")
        if len({writer.key() for writer in self.writers}) != len(self.writers):
            raise ValueError("duplicate writer identity")
        if self.interface_checks.keys() & self.outside_scope_inputs.keys():
            raise ValueError("an input cannot be both consumed and excluded")
        if any(not reason.strip() for reason in self.outside_scope_inputs.values()):
            raise ValueError("an excluded input requires an applicability rationale")
        if any(
            not set(checks) <= set(self.required_checks) or "combined_source_ci" in checks
            for checks in self.interface_checks.values()
        ):
            raise ValueError("a consumed interface requires named technical checks in this grant")
        if self.integration != "none":
            self.recipe_binding()
            if not self.required_checks:
                raise ValueError("integration requires at least one named technical check")
        return self


class Batch(Record):
    id: Name
    sprint: Annotated[int, Field(ge=1)]
    status: Literal["active", "revoked"]
    base_commit: Oid
    base_tree: Oid
    dependency_locks: Annotated[dict[str, Digest], Field(min_length=1)]
    grants: Annotated[list[Grant], Field(min_length=1)]


class OwnerState(Record):
    format: Literal["agent-assure-development-authority/1"]
    revision: Literal["6.6"]
    status: Literal["proposed", "adopted", "revoked"]
    owner: Literal["acblabs"] | None
    owner_control_verified: bool = False
    policy_digest: Digest | None
    isolated_policy_digest: Digest | None = None
    effective_at: AwareDatetime | None
    schema_competence_evidence: Digest | None
    writer_contracts: list[Name]
    accepted_writer_digests: list[Digest]
    batches: list[Batch]

    @model_validator(mode="after")
    def coherent(self) -> Self:
        if self.status == "adopted" and (
            self.owner is None
            or self.effective_at is None
            or (self.policy_digest is None and self.isolated_policy_digest is None)
        ):
            raise ValueError("adoption requires an owner, policy identity and effective time")
        if self.accepted_writer_digests and (
            self.schema_competence_evidence is None or not self.writer_contracts
        ):
            raise ValueError("writer decisions require the owner's scoped competence evidence")
        if len({batch.id for batch in self.batches}) != len(self.batches):
            raise ValueError("duplicate batch identity")
        for batch in self.batches:
            if len({(g.ticket, g.scope) for g in batch.grants}) != len(batch.grants):
                raise ValueError("duplicate grant in batch")
            for grant in batch.grants:
                for root in grant.change_roots:
                    if any(part in {"", ".", ".."} for part in root.split("/")) or ":" in root:
                        raise ValueError("change roots must be repository-relative path prefixes")
        return self


def digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def git(repo: Path, *args: str) -> bytes:
    result = subprocess.run(
        ["git", "--no-replace-objects", "-C", str(repo), *args],
        capture_output=True,
        check=False,
    )
    if result.returncode:
        raise PolicyError(f"required Git object or ancestry unavailable ({args[0]})")
    return result.stdout


def oid(value: str) -> str:
    if not re.fullmatch(OID_PATTERN, value):
        raise PolicyError("expected a full lowercase Git commit ID")
    return value


def committed(repo: Path, commit: str, path: str) -> bytes:
    return git(repo, "cat-file", "blob", f"{oid(commit)}:{path}")


def changed_paths(repo: Path, ancestor: str, candidate: str) -> set[bytes]:
    names = git(
        repo,
        "diff",
        "--name-only",
        "--no-renames",
        "--no-ext-diff",
        "-z",
        ancestor,
        candidate,
        "--",
    )
    return set(names.split(b"\0")) - {b""}


def within(path: str, roots: list[str] | tuple[str, ...]) -> bool:
    return any(path == root or path.startswith(root + "/") for root in roots)


def check_change_scope(repo: Path, base: str, head: str, candidate: str, grant: Grant) -> None:
    # An approved baseline on shared ancestry distinguishes inherited inputs
    # from work performed by this topic, including after merging main into it.
    git(repo, "merge-base", "--is-ancestor", base, head)
    git(repo, "merge-base", "--is-ancestor", base, candidate)
    forks = git(repo, "merge-base", "--all", head, candidate).decode().splitlines()
    if len(forks) != 1:
        raise PolicyError("an unambiguous common protected ancestor is required")
    for raw in changed_paths(repo, forks[0], candidate) & changed_paths(repo, head, candidate):
        path = raw.decode("utf-8")
        if within(path, PROTECTED_ROOTS) or path.startswith("schemas/v0."):
            raise PolicyError(f"change to protected input requires its own authority: {path}")
        if not within(path, grant.change_roots):
            raise PolicyError(f"candidate change outside selected areas: {path}")


def policy_digest(repo: Path, commit: str, *, isolated: bool = False) -> str:
    files = ISOLATED_POLICY_FILES if isolated else POLICY_FILES
    bindings = {path: digest(committed(repo, commit, path)) for path in files}
    bindings["verifier-runtime"] = runtime_lock_digest(
        committed(repo, commit, "requirements.lock"), integration=not isolated
    )
    purpose = b"isolated" if isolated else b"integration"
    return digest(
        b"agent-assure:development-policy/6.6/" + purpose + b"\0" + canonical_bytes(bindings)
    )


def trusted_state(
    repo: Path, expected_head: str, now: datetime, *, isolated: bool = False
) -> OwnerState:
    # The caller supplies the current protected head from outside the proposed change.
    tip = git(repo, "rev-parse", "--verify", PROTECTED_REF + "^{commit}").decode().strip()
    if tip != oid(expected_head):
        raise PolicyError("protected head differs from the independently selected current head")
    state = OwnerState.read(committed(repo, tip, OWNER_STATE))
    if state.status != "adopted" or state.effective_at is None or now < state.effective_at:
        raise PolicyError("successor authority is absent, revoked or not yet effective")
    if not state.owner_control_verified:
        raise PolicyError("the owner has not confirmed control of the authorization channel")
    # An older full-only selection remains restricted to its exact full verifier.
    # Only the owner's explicit isolated selection may use the smaller closure.
    separate_isolated = isolated and state.isolated_policy_digest is not None
    expected = state.isolated_policy_digest if separate_isolated else state.policy_digest
    if expected is None or expected != policy_digest(repo, tip, isolated=separate_isolated):
        raise PolicyError("adopted policy differs from the protected policy bytes")
    return state


def check_eligibility(repo: Path, head: str, grant: Grant, work_package: str | None) -> None:
    inventory = json_object(committed(repo, head, ELIGIBILITY), label="eligible scopes")
    validate(inventory)
    entry = inventory["tickets"].get(grant.ticket)
    if entry is None or ticket_digest(grant.ticket, entry) != grant.eligibility_digest:
        raise PolicyError("the ticket's selected eligibility is absent or has changed")
    if grant.work_package != work_package:
        raise PolicyError("work package differs from the selected scope")
    packages = entry["packages"]
    inputs = set(entry["inputs"])
    if packages or work_package is not None:
        package = packages.get(work_package)
        if package is None or package["development"] is not True:
            raise PolicyError("an eligible development work package is required")
        inputs.update(package["inputs"])
    if (
        grant.integration != "none"
        and inputs != grant.interface_checks.keys() | grant.outside_scope_inputs.keys()
    ):
        raise PolicyError(
            "every upstream interface needs a named check or an applicability disposition"
        )


def check_selected_candidate(
    repo: Path, head: str, candidate: str, batch: Batch, grant: Grant, work_package: str | None
) -> str:
    """Return the eligible candidate tree for a grant from the authenticated active batch."""
    check_eligibility(repo, head, grant, work_package)
    if git(repo, "cat-file", "-t", oid(candidate)).strip() != b"commit":
        raise PolicyError("candidate must identify a commit")
    base_tree = git(repo, "rev-parse", batch.base_commit + "^{tree}").decode().strip()
    if base_tree != batch.base_tree:
        raise PolicyError("batch baseline tree mismatch")
    check_change_scope(repo, batch.base_commit, head, candidate, grant)
    for path, expected in (*grant.design_inputs.items(), *batch.dependency_locks.items()):
        if digest(committed(repo, candidate, path)) != expected:
            raise PolicyError(f"candidate differs from selected design or dependency lock: {path}")
    return git(repo, "rev-parse", candidate + "^{tree}").decode().strip()


def dispatch(args: argparse.Namespace, *, now: datetime) -> dict[str, object]:
    repo = Path(args.repo)
    state = trusted_state(repo, args.trusted_head, now, isolated=args.operation == "isolated")
    batch = next((b for b in state.batches if b.id == args.batch), None)
    if batch is None or batch.status != "active":
        raise PolicyError("batch absent or revoked")
    grant = next(
        (g for g in batch.grants if (g.ticket, g.scope) == (args.ticket, args.scope)), None
    )
    if grant is None:
        raise PolicyError("ticket and scope not selected by owner")
    candidate = args.candidate
    tree = check_selected_candidate(
        repo, args.trusted_head, candidate, batch, grant, args.work_package
    )

    decision: dict[str, object] = {
        "effect": args.operation,
        "ticket": grant.ticket,
        "scope": grant.scope,
        "work_package": grant.work_package,
        "candidate": candidate,
        "tree": tree,
    }
    if args.operation != "isolated":
        from scripts.v1_development_integration import check_integration

        decision.update(check_integration(args, state, batch, grant, candidate, tree))
    current_head = oid(
        git(repo, "rev-parse", "--verify", PROTECTED_REF + "^{commit}").decode().strip()
    )
    if current_head != args.trusted_head:
        raise PolicyError("protected owner head changed during verification")
    decision["trusted_head"] = current_head
    return decision


def main(argv: list[str] | None = None, *, now: datetime | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    identity = sub.add_parser("policy-digest", help="measure the policy at a committed revision")
    identity.add_argument("--repo", type=Path, default=ROOT)
    identity.add_argument("--commit", required=True)
    identity.add_argument(
        "--operation", choices=("integration", "isolated", "both"), default="integration"
    )
    check = sub.add_parser("check", help="offline check against trusted runner inputs")
    preflight = sub.add_parser(
        "preflight", help="advisory local scope check using cached origin/main"
    )
    for operation in (check, preflight):
        operation.add_argument("--repo", type=Path, default=ROOT)
        for arg in ("batch", "ticket", "scope", "candidate"):
            operation.add_argument("--" + arg, required=True)
        operation.add_argument("--work-package")
    preflight.set_defaults(operation="isolated")
    check.add_argument("--trusted-head", required=True)
    check.add_argument(
        "--operation", choices=("isolated", "integrate", "integrate-writer"), required=True
    )
    check.add_argument("--checks", type=Path)
    check.add_argument("--engineering-ci", type=Path)
    check.add_argument("--trusted-checks-digest")
    check.add_argument("--wheel", type=Path)
    check.add_argument("--writer-record", type=Path, action="append")
    check.add_argument("--measurements", type=Path, action="append")
    check.add_argument("--trusted-measurements-digest", action="append")
    check.add_argument("--consumer")
    args = parser.parse_args(argv)
    try:
        if args.command == "policy-digest":
            if args.operation == "both":
                print(
                    json.dumps(
                        {
                            "isolated_policy_digest": policy_digest(
                                args.repo, args.commit, isolated=True
                            ),
                            "policy_digest": policy_digest(args.repo, args.commit),
                        },
                        sort_keys=True,
                    )
                )
            else:
                print(policy_digest(args.repo, args.commit, isolated=args.operation == "isolated"))
        elif args.command == "preflight":
            cached_head = oid(
                git(args.repo, "rev-parse", "--verify", PROTECTED_REF + "^{commit}")
                .decode()
                .strip()
            )
            args.trusted_head = cached_head
            dispatch(args, now=now or datetime.now(UTC))
            print(
                json.dumps(
                    {
                        "authorization_effect": "none",
                        "cached_head": cached_head,
                        "candidate": args.candidate,
                        "status": "within_cached_scope",
                    },
                    sort_keys=True,
                )
            )
        else:
            print(json.dumps(dispatch(args, now=now or datetime.now(UTC)), sort_keys=True))
    except (OSError, ValueError, KeyError) as exc:
        print(f"development check denied: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
