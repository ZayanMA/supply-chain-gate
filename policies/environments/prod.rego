package gate.policy

import future.keywords.in
import future.keywords.if

# Production environment policy: strict.
# Requires:
#   1. Valid cosign signature from an approved GitHub Actions identity
#   2. Source ref must be refs/heads/main or a semver tag
#   3. Zero critical CVEs (when scan attestation is present)
#   4. Signing must be from the canonical build workflow file

deny contains msg if {
    input.target_env == "production"
    input.signing_identity == ""
    msg := "Production: image must have a valid cosign signature"
}

deny contains msg if {
    input.target_env == "production"
    input.signing_identity != ""
    input.source_ref != ""
    not prod_allowed_ref(input.source_ref)
    msg := sprintf("Production: deployments must come from main branch or a version tag, got '%v'", [input.source_ref])
}

deny contains msg if {
    input.target_env == "production"
    input.critical_cves > 0
    msg := sprintf("Production: zero critical CVEs required, found %v", [input.critical_cves])
}

deny contains msg if {
    input.target_env == "production"
    input.signing_identity != ""
    not from_canonical_build_workflow(input.signing_identity)
    msg := sprintf("Production: signing identity must be from the canonical build workflow, got '%v'", [input.signing_identity])
}

prod_allowed_ref(ref) if {
    ref == "refs/heads/main"
}

prod_allowed_ref(ref) if {
    startswith(ref, "refs/tags/v")
}

prod_allowed_ref(ref) if {
    ref == ""  # provenance unavailable; base signing check still applies
}

# from_canonical_build_workflow checks that the identity is from a .github/workflows/ path.
# Customize this to require a specific workflow file if needed.
from_canonical_build_workflow(identity) if {
    contains(identity, "/.github/workflows/")
    contains(identity, "build")
}

from_canonical_build_workflow(identity) if {
    contains(identity, "/.github/workflows/")
    contains(identity, "release")
}
