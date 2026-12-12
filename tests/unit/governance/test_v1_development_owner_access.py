"""Exercise the owner-merge check with real Git history and native API shapes."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

from scripts import v1_development_owner_access as access
from scripts import v1_development_policy as policy
from tests.unit.governance import test_v1_development_policy as fixtures


@pytest.fixture
def owner_merge(tmp_path: Path) -> tuple[Path, str, dict[str, Any]]:
    repo = tmp_path / "repo"
    repo.mkdir()
    fixtures.local_git(repo, "init", "--quiet", "--initial-branch=main")
    state = repo / policy.OWNER_STATE
    state.parent.mkdir(parents=True)
    state.write_text("proposed owner fixture")
    base = fixtures.commit(repo, "Initial state")
    fixtures.local_git(repo, "switch", "-c", "decision")
    state.write_text("measured owner decision fixture")
    fixtures.commit(repo, "Prepare decision")
    fixtures.local_git(repo, "switch", "main")
    fixtures.local_git(repo, "merge", "--no-ff", "decision", "-m", "Merge owner decision")
    merged = fixtures.local_git(repo, "rev-parse", "HEAD")
    (repo / "other.txt").write_text("unrelated maintenance")
    head = fixtures.commit(repo, "Unrelated change after owner decision")
    assert base != merged != head
    linked = {"number": 8, "merged_at": "2026-12-10T12:00:00Z", "merge_commit_sha": merged}
    return (
        repo,
        head,
        {
            access.BRANCH_API: {"name": "main", "protected": True, "commit": {"sha": head}},
            f"repos/{access.REPOSITORY}/rules/branches/main": [{"type": "pull_request"}],
            f"repos/{access.REPOSITORY}/commits/{merged}/pulls?per_page=100": [linked],
            f"repos/{access.REPOSITORY}/pulls/8": {
                **linked,
                "merged": True,
                "merged_by": {"login": "acblabs"},
                "base": {"ref": "main", "repo": {"full_name": access.REPOSITORY}},
            },
        },
    )


def test_owner_merge_survives_unrelated_commits_and_supports_classic_protection(
    owner_merge: tuple[Path, str, dict[str, Any]],
) -> None:
    repo, head, responses = owner_merge

    def api(path: str) -> bytes:
        return json.dumps(responses[path]).encode()

    access.verify_hosted_owner_access(repo, head, api)
    responses[f"repos/{access.REPOSITORY}/rules/branches/main"] = []
    responses[access.BRANCH_API + "/protection"] = {
        "required_pull_request_reviews": {"required_approving_review_count": 0},
        "enforce_admins": {"enabled": True},
    }
    access.verify_hosted_owner_access(repo, head, api)
    responses[access.BRANCH_API + "/protection"]["enforce_admins"]["enabled"] = False
    with pytest.raises(ValueError, match="pull-request rule"):
        access.verify_hosted_owner_access(repo, head, api)


@pytest.mark.parametrize("problem", ["unprotected", "stale", "other-owner", "other-base", "direct"])
def test_requires_effective_owner_change_on_protected_branch(
    owner_merge: tuple[Path, str, dict[str, Any]], problem: str
) -> None:
    repo, head, responses = owner_merge
    pr = responses[f"repos/{access.REPOSITORY}/pulls/8"]
    if problem == "unprotected":
        responses[access.BRANCH_API]["protected"] = False
    elif problem == "stale":
        responses[access.BRANCH_API]["commit"]["sha"] = "f" * 40
    elif problem == "other-owner":
        pr["merged_by"]["login"] = "other"
    elif problem == "other-base":
        pr["base"]["ref"] = "other"
    else:
        (repo / policy.OWNER_STATE).write_text("direct change with no associated merge")
        head = fixtures.commit(repo, "Change state directly")
        responses[access.BRANCH_API]["commit"]["sha"] = head
        responses[f"repos/{access.REPOSITORY}/commits/{head}/pulls?per_page=100"] = []
    with pytest.raises(ValueError, match="unprotected|owner-merged"):
        access.verify_hosted_owner_access(
            repo, head, lambda path: json.dumps(responses[path]).encode()
        )


def test_owner_branch_moving_during_readback_holds_dispatch(
    owner_merge: tuple[Path, str, dict[str, Any]],
) -> None:
    repo, head, responses = owner_merge
    branch_reads = 0

    def api(path: str) -> bytes:
        nonlocal branch_reads
        if path == access.BRANCH_API:
            branch_reads += 1
            if branch_reads == 2:
                return json.dumps({"protected": True, "commit": {"sha": "a" * 40}}).encode()
        return json.dumps(responses[path]).encode()

    with pytest.raises(ValueError, match="changed during verification"):
        access.verify_hosted_owner_access(repo, head, api)


@pytest.mark.parametrize("protected", [False, True])
def test_isolated_controller_checks_owner_source_before_checking_scope(
    owner_merge: tuple[Path, str, dict[str, Any]], monkeypatch: pytest.MonkeyPatch, protected: bool
) -> None:
    repo, head, responses = owner_merge
    fixtures.local_git(repo, "update-ref", policy.PROTECTED_REF, head)
    responses[access.BRANCH_API]["protected"] = protected
    original = access.verify_hosted_owner_access
    monkeypatch.setattr(
        access,
        "verify_hosted_owner_access",
        lambda repo, head, api: original(
            repo, head, lambda path: json.dumps(responses[path]).encode()
        ),
    )
    scope = [
        "--batch",
        "batch",
        "--ticket",
        "ticket",
        "--scope",
        "local",
        "--candidate",
        head,
        "--work-package",
        "pkg",
    ]
    monkeypatch.setattr(sys, "argv", ["owner-access", "--repo", str(repo), "isolated", *scope])
    calls: list[list[str]] = []

    def dispatch(args: list[str]) -> int:
        calls.append(args)
        return 0

    monkeypatch.setattr(policy, "main", dispatch)
    assert access.main() == (0 if protected else 1)
    expected = [
        "check",
        "--repo",
        str(repo),
        "--trusted-head",
        head,
        "--operation",
        "isolated",
        *scope,
    ]
    assert calls == ([expected] if protected else [])
