"""Public behaviour tests for scoped CI credentials."""

from cicred import (
    check_branch,
    check_repo,
    credential_batch,
    issue,
    parse_request,
)


def _scope(**overrides):
    scope = {
        "repo": "acme/api",
        "branches": ["main"],
        "ttl_seconds": 900,
        "permissions": ["contents:read"],
    }
    scope.update(overrides)
    return scope


def _policy(**overrides):
    policy = {"max_ttl": 3600, "audit": []}
    policy.update(overrides)
    return policy


def test_parse_request_normalises_branch_and_detects_fork():
    request = parse_request(
        {
            "repo": "acme/api",
            "branch": "refs/heads/main",
            "event": "pull_request",
            "head_repo": "mallory/api",
        }
    )

    assert request["repo"] == "acme/api"
    assert request["branch"] == "main"
    assert request["fork"] is True


def test_repo_scope_rejects_foreign_repository():
    scope = _scope()

    assert check_repo({"repo": "acme/api", "branch": "main"}, scope) is True
    assert check_repo({"repo": "other/api", "branch": "main"}, scope) is False


def test_branch_scope_is_exact():
    scope = _scope()

    assert check_branch({"branch": "main"}, scope) is True
    assert check_branch({"branch": "main-preview"}, scope) is False


def test_issue_binds_expiry_permissions_and_audit():
    policy = _policy()
    outcome = issue(
        {"repo": "acme/api", "branch": "main", "pipeline": "build"},
        _scope(),
        1_800,
        policy,
    )
    credential = outcome["credential"]

    assert outcome["issued"] is True
    assert credential["issued_at"] == 1_800
    assert credential.get("expires_at") == 1_800 + 900
    assert credential["permissions"] == ["contents:read"]
    assert len(policy["audit"]) == 1
    assert policy["audit"][0]["credential"] == credential["id"]


def test_batch_keeps_two_pipelines_independent():
    requests = [
        {"repo": "acme/api", "branch": "main", "pipeline": "build"},
        {"repo": "acme/api", "branch": "release", "pipeline": "publish"},
    ]

    result = credential_batch(requests, _scope(), 2_000)

    assert [item["issued"] for item in result["results"]] == [True, False]
    assert result["results"][0]["credential"]["branch"] == "main"
    assert result["results"][1]["credential"] is None
    assert result["issued"] == 1
    assert result["rejected"] == 1