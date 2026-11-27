"""Scope enforcement for short lived CI credentials."""

from __future__ import annotations

import secrets
from typing import Any, Mapping

DEFAULT_TTL_SECONDS = 900
MAX_TTL_SECONDS = 3600


def _text(value: Any) -> str:
    """Return a stripped string for a text field, otherwise an empty string."""
    if isinstance(value, str):
        return value.strip()
    return ""


def _repo_key(value: Any) -> str:
    """Normalise a repository full name for comparison."""
    return _text(value).casefold()


def _branch_name(value: Any) -> str:
    """Strip the refs/heads/ prefix from a branch reference."""
    name = _text(value)
    if name.startswith("refs/heads/"):
        name = name[len("refs/heads/") :]
    return name


def _is_number(value: Any) -> bool:
    """Return whether a value is a real number usable as a timestamp."""
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _reject(reason: str) -> dict:
    """Build a rejected issuance result."""
    return {"issued": False, "reason": reason, "credential": None}


def parse_request(ctx: Mapping[str, Any]) -> dict:
    """Parse a pipeline request context into a normalised request dictionary."""
    if not isinstance(ctx, Mapping):
        raise TypeError("request context must be a mapping")
    repo = _text(ctx.get("repo")) or _text(ctx.get("repository"))
    if not repo:
        raise ValueError("request context requires a repository")
    branch = _branch_name(ctx.get("branch") or ctx.get("ref"))
    event = _text(ctx.get("event")).casefold()
    head_repo = _text(ctx.get("head_repo")) or _text(ctx.get("head_repository"))
    fork = bool(ctx.get("fork")) or (
        bool(head_repo) and _repo_key(head_repo) != _repo_key(repo)
    )
    return {
        "repo": repo,
        "branch": branch,
        "event": event,
        "fork": fork,
        "head_repo": head_repo or repo,
        "pipeline": _text(ctx.get("pipeline")),
    }


def check_repo(ctx: Mapping[str, Any], scope: Mapping[str, Any]) -> bool:
    """Return whether the request belongs to the repository named by the scope."""
    if not isinstance(ctx, Mapping) or not isinstance(scope, Mapping):
        return False
    repo = _repo_key(ctx.get("repo"))
    wanted = _repo_key(scope.get("repo"))
    if not repo or not wanted:
        return False
    return repo == wanted


def check_branch(ctx: Mapping[str, Any], scope: Mapping[str, Any]) -> bool:
    """Return whether the request branch is allowed by the scope."""
    if not isinstance(ctx, Mapping) or not isinstance(scope, Mapping):
        return False
    branch = _branch_name(ctx.get("branch"))
    allowed = scope.get("branches")
    if not branch:
        return False
    if not allowed:
        return True
    if not isinstance(allowed, (list, tuple)):
        return False
    for item in allowed:
        candidate = _branch_name(item)
        if candidate and branch == candidate:
            return True
    return False


def check_fork(ctx: Mapping[str, Any], policy: Mapping[str, Any]) -> bool:
    """Return whether a request may proceed past the fork policy."""
    if not isinstance(ctx, Mapping):
        return False
    if bool(ctx.get("fork")):
        return False
    return True


def check_ttl(
    credential: Mapping[str, Any],
    now: float,
    policy: Mapping[str, Any],
) -> bool:
    """Return whether a credential lifetime is still usable at the given time."""
    if not isinstance(credential, Mapping) or not isinstance(policy, Mapping):
        return False
    issued = credential.get("issued_at")
    expires = credential.get("expires_at")
    if not _is_number(issued) or not _is_number(expires) or not _is_number(now):
        return False
    if expires <= issued:
        return False
    if now < issued or now >= expires:
        return False
    ttl = expires - issued
    max_ttl = policy.get("max_ttl", MAX_TTL_SECONDS)
    if not _is_number(max_ttl) or max_ttl <= 0:
        return False
    return ttl <= max_ttl


def issue(
    ctx: Mapping[str, Any],
    scope: Mapping[str, Any],
    now: float,
    policy: Mapping[str, Any],
) -> dict:
    """Issue a credential for a request when the scope and policy allow it."""
    scope_map = scope if isinstance(scope, Mapping) else {}
    policy_map = policy if isinstance(policy, Mapping) else {}
    request = parse_request(ctx)
    if not check_repo(request, scope_map):
        return _reject("repo")
    if not check_fork(request, policy_map):
        return _reject("fork")
    if not check_branch(request, scope_map):
        return _reject("branch")
    if not _is_number(now):
        return _reject("time")
    ttl = scope_map.get("ttl_seconds", policy_map.get("ttl_seconds", DEFAULT_TTL_SECONDS))
    max_ttl = policy_map.get("max_ttl", MAX_TTL_SECONDS)
    if not _is_number(ttl) or ttl <= 0:
        return _reject("ttl")
    if not _is_number(max_ttl) or max_ttl <= 0 or ttl > max_ttl:
        return _reject("ttl")
    requested = scope_map.get("permissions")
    if not isinstance(requested, (list, tuple)):
        return _reject("permissions")
    permissions = sorted({_text(item) for item in requested if _text(item)})
    if not permissions:
        return _reject("permissions")
    credential = {
        "id": "cred-" + secrets.token_hex(12),
        "repo": request["repo"],
        "branch": request["branch"],
        "pipeline": request["pipeline"],
        "issued_at": now,
        "expires_at": now + ttl,
        "permissions": permissions,
    }
    audit = policy_map.get("audit")
    if isinstance(audit, list):
        audit.append(
            {
                "credential": credential["id"],
                "repo": credential["repo"],
                "branch": credential["branch"],
                "pipeline": credential["pipeline"],
                "issued_at": credential["issued_at"],
                "expires_at": credential["expires_at"],
                "permissions": list(permissions),
            }
        )
    return {"issued": True, "reason": "", "credential": credential}


def validate_scope(scope: Mapping[str, Any]) -> list[str]:
    """Return a list of scope problems, empty when the scope is usable."""
    if not isinstance(scope, Mapping):
        return ["scope must be a mapping"]
    problems: list[str] = []
    if not _repo_key(scope.get("repo")):
        problems.append("scope requires a repository")
    branches = scope.get("branches")
    if not isinstance(branches, (list, tuple)) or not branches:
        problems.append("scope requires at least one branch")
    else:
        for item in branches:
            name = _branch_name(item)
            if not name:
                problems.append("scope contains an empty branch")
                break
            if "*" in name or "?" in name:
                problems.append("scope branches must not use wildcards")
                break
    ttl = scope.get("ttl_seconds")
    if not _is_number(ttl) or ttl <= 0:
        problems.append("scope requires a positive ttl_seconds")
    return problems


def credential_batch(
    requests: list[Mapping[str, Any]],
    scope: Mapping[str, Any],
    now: float,
) -> dict:
    """Issue credentials for a batch of pipeline requests."""
    scope_map = scope if isinstance(scope, Mapping) else {}
    policy = scope_map.get("policy")
    if not isinstance(policy, Mapping):
        policy = {}
    results: list[dict] = []
    for request in requests:
        pipeline = ""
        if isinstance(request, Mapping):
            pipeline = _text(request.get("pipeline"))
        try:
            outcome = issue(request, scope_map, now, policy)
        except (TypeError, ValueError):
            outcome = _reject("request")
        results.append(
            {
                "pipeline": pipeline,
                "issued": bool(outcome.get("issued")),
                "reason": outcome.get("reason", ""),
                "credential": outcome.get("credential"),
            }
        )
    issued = sum(1 for item in results if item["issued"])
    return {"results": results, "issued": issued, "rejected": len(results) - issued}