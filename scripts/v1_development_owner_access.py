"""Verify the GitHub source of a development owner decision using read-only metadata."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

from scripts import v1_development_policy as policy

REPOSITORY = "acblabs/agent-assure"
BRANCH = "main"
BRANCH_API = f"repos/{REPOSITORY}/branches/{BRANCH}"


def verify_hosted_owner_access(repo: Path, head: str, api: Callable[[str], bytes]) -> None:
    """Require a protected current head and the owner's merge of the effective state.

    The controller and owner credential must already be under separate custody.
    GitHub identifies the account that merged a PR; it cannot identify the person
    using a shared credential.
    """
    head = policy.oid(head)
    branch = json.loads(api(BRANCH_API))
    if (
        branch.get("name") != BRANCH
        or branch.get("protected") is not True
        or branch["commit"]["sha"] != head
    ):
        raise ValueError("owner branch is unprotected or its current head differs")
    rules = json.loads(api(f"repos/{REPOSITORY}/rules/branches/{BRANCH}"))
    if not any(rule.get("type") == "pull_request" for rule in rules):
        classic = json.loads(api(BRANCH_API + "/protection"))
        if (
            not isinstance(classic.get("required_pull_request_reviews"), dict)
            or classic.get("enforce_admins", {}).get("enabled") is not True
        ):
            raise ValueError("owner branch requires an enforced pull-request rule")

    change = (
        policy.git(repo, "rev-list", "-1", "--first-parent", head, "--", policy.OWNER_STATE)
        .decode()
        .strip()
    )
    if not change or policy.committed(repo, change, policy.OWNER_STATE) != policy.committed(
        repo, head, policy.OWNER_STATE
    ):
        raise ValueError("effective owner-state change unavailable on protected ancestry")
    pulls = json.loads(api(f"repos/{REPOSITORY}/commits/{change}/pulls?per_page=100"))
    for item in pulls:
        if item.get("merge_commit_sha") != change or not item.get("merged_at"):
            continue
        number = item.get("number")
        if type(number) is not int or number < 1:
            continue
        pr = json.loads(api(f"repos/{REPOSITORY}/pulls/{number}"))
        if (
            pr.get("number") == number
            and pr.get("merged") is True
            and pr.get("merge_commit_sha") == change
            and pr["base"]["ref"] == BRANCH
            and pr["base"]["repo"]["full_name"] == REPOSITORY
            and (pr.get("merged_by") or {}).get("login") == "acblabs"
        ):
            latest = json.loads(api(BRANCH_API))
            if latest.get("protected") is not True or latest["commit"]["sha"] != head:
                raise ValueError("owner branch changed during verification")
            return
    raise ValueError("the effective owner state has no matching owner-merged pull request")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("head", help="read back the current authenticated owner head")
    isolated = commands.add_parser("isolated", help="check an isolated selection at that head")
    for field in ("batch", "ticket", "scope", "candidate"):
        isolated.add_argument("--" + field, required=True)
    isolated.add_argument("--work-package")
    args = parser.parse_args()
    try:
        head = policy.git(args.repo, "rev-parse", "--verify", policy.PROTECTED_REF + "^{commit}")
        current = head.decode().strip()
        verify_hosted_owner_access(
            args.repo,
            current,
            lambda path: subprocess.check_output(["gh", "api", "--hostname", "github.com", path]),
        )
        if args.action == "isolated":
            check = [
                "check",
                "--repo",
                str(args.repo),
                "--trusted-head",
                current,
                "--operation",
                "isolated",
                "--batch",
                args.batch,
                "--ticket",
                args.ticket,
                "--scope",
                args.scope,
                "--candidate",
                args.candidate,
            ]
            if args.work_package is not None:
                check.extend(["--work-package", args.work_package])
            return policy.main(check)
        print(current)
    except (OSError, KeyError, TypeError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"owner head unavailable: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
