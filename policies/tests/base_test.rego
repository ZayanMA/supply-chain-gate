package gate.policy_test

import future.keywords.if

# Test that an image with no signing identity is denied.
test_no_signature_denied if {
    deny["Image has no valid cosign signature from an approved identity"] with input as {
        "signing_identity": "",
        "signing_issuer": "",
        "source_ref": "",
        "source_repo": "",
        "source_commit": "",
        "target_env": "dev",
        "critical_cves": 0,
        "allowed_issuers": ["https://token.actions.githubusercontent.com"],
        "allowed_repos": [],
        "requester": "test"
    }
}

# Test that a valid GitHub Actions identity is approved (no deny reasons for base rules).
test_valid_gha_identity_approved if {
    not deny["Image has no valid cosign signature from an approved identity"] with input as {
        "signing_identity": "https://github.com/owner/repo/.github/workflows/build.yml@refs/heads/main",
        "signing_issuer": "https://token.actions.githubusercontent.com",
        "source_ref": "refs/heads/main",
        "source_repo": "github.com/owner/repo",
        "source_commit": "abc123",
        "target_env": "dev",
        "critical_cves": 0,
        "allowed_issuers": ["https://token.actions.githubusercontent.com"],
        "allowed_repos": [],
        "requester": "test"
    }
}

# Test that a non-GHA issuer is denied.
test_unknown_issuer_denied if {
    count(deny) > 0 with input as {
        "signing_identity": "https://github.com/owner/repo/.github/workflows/build.yml@refs/heads/main",
        "signing_issuer": "https://evil.example.com",
        "source_ref": "refs/heads/main",
        "source_repo": "github.com/owner/repo",
        "source_commit": "abc123",
        "target_env": "dev",
        "critical_cves": 0,
        "allowed_issuers": ["https://token.actions.githubusercontent.com"],
        "allowed_repos": [],
        "requester": "test"
    }
}
