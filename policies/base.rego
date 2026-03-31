package gate.policy

import future.keywords.in
import future.keywords.if

# Base policy: shared rules applied across all environments.
# Deny reasons are collected as a set; an empty set means ALLOW.

# deny is the union of all deny rules from this package and environment packages.
# Environment packages extend this by adding their own deny rules.

# --- Core signing requirement ---
deny contains msg if {
    input.signing_identity == ""
    msg := "Image has no valid cosign signature from an approved identity"
}

deny contains msg if {
    input.signing_identity != ""
    not approved_issuer(input.signing_issuer)
    msg := sprintf("Signing issuer '%v' is not in the approved issuers list", [input.signing_issuer])
}

# --- Source repository requirement ---
deny contains msg if {
    input.signing_identity != ""
    not from_approved_workflow(input.signing_identity)
    msg := sprintf("Signing identity '%v' does not match any approved workflow pattern", [input.signing_identity])
}

# --- Helper rules ---

# approved_issuer checks whether the signing issuer is in the allowed list.
approved_issuer(issuer) if {
    count(input.allowed_issuers) == 0  # no restriction: allow any
}

approved_issuer(issuer) if {
    count(input.allowed_issuers) > 0
    issuer in input.allowed_issuers
}

# GitHub Actions issuer shortcut
approved_issuer(issuer) if {
    issuer == "https://token.actions.githubusercontent.com"
}

# from_approved_workflow checks whether the signing identity looks like a GitHub Actions workflow.
# A signing identity from keyless GitHub Actions signing looks like:
#   https://github.com/<owner>/<repo>/.github/workflows/<file>.yml@refs/heads/<branch>
from_approved_workflow(identity) if {
    startswith(identity, "https://github.com/")
    contains(identity, "/.github/workflows/")
}

from_approved_workflow(identity) if {
    count(input.allowed_repos) == 0  # no restriction set
}
