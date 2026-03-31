package gate.policy_test

import future.keywords.if

# Test that a production deployment from a feature branch is denied.
test_prod_feature_branch_denied if {
    deny["Production: deployments must come from main branch or a version tag, got 'refs/heads/feature-xyz'"] with input as {
        "signing_identity": "https://github.com/owner/repo/.github/workflows/build.yml@refs/heads/feature-xyz",
        "signing_issuer": "https://token.actions.githubusercontent.com",
        "source_ref": "refs/heads/feature-xyz",
        "source_repo": "github.com/owner/repo",
        "source_commit": "abc123",
        "target_env": "production",
        "critical_cves": 0,
        "allowed_issuers": ["https://token.actions.githubusercontent.com"],
        "allowed_repos": [],
        "requester": "github-actions"
    }
}

# Test that a production deployment from main is allowed (no prod-specific denials).
test_prod_main_branch_allowed if {
    not deny["Production: deployments must come from main branch or a version tag, got 'refs/heads/main'"] with input as {
        "signing_identity": "https://github.com/owner/repo/.github/workflows/build.yml@refs/heads/main",
        "signing_issuer": "https://token.actions.githubusercontent.com",
        "source_ref": "refs/heads/main",
        "source_repo": "github.com/owner/repo",
        "source_commit": "abc123",
        "target_env": "production",
        "critical_cves": 0,
        "allowed_issuers": ["https://token.actions.githubusercontent.com"],
        "allowed_repos": [],
        "requester": "github-actions"
    }
}

# Test that critical CVEs block production.
test_prod_critical_cves_denied if {
    deny["Production: zero critical CVEs required, found 3"] with input as {
        "signing_identity": "https://github.com/owner/repo/.github/workflows/build.yml@refs/heads/main",
        "signing_issuer": "https://token.actions.githubusercontent.com",
        "source_ref": "refs/heads/main",
        "source_repo": "github.com/owner/repo",
        "source_commit": "abc123",
        "target_env": "production",
        "critical_cves": 3,
        "allowed_issuers": ["https://token.actions.githubusercontent.com"],
        "allowed_repos": [],
        "requester": "github-actions"
    }
}

# Test that a version tag is allowed in production.
test_prod_version_tag_allowed if {
    not deny["Production: deployments must come from main branch or a version tag, got 'refs/tags/v1.2.3'"] with input as {
        "signing_identity": "https://github.com/owner/repo/.github/workflows/release.yml@refs/tags/v1.2.3",
        "signing_issuer": "https://token.actions.githubusercontent.com",
        "source_ref": "refs/tags/v1.2.3",
        "source_repo": "github.com/owner/repo",
        "source_commit": "abc123",
        "target_env": "production",
        "critical_cves": 0,
        "allowed_issuers": ["https://token.actions.githubusercontent.com"],
        "allowed_repos": [],
        "requester": "github-actions"
    }
}
