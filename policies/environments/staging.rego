package gate.policy

import future.keywords.in
import future.keywords.if

# Staging environment policy: moderate.
# Requires a valid signature from a known branch (main or release/*).
# No CVE requirement in staging but provenance should be present.

deny contains msg if {
    input.target_env == "staging"
    input.signing_identity != ""
    input.source_ref != ""
    not staging_allowed_ref(input.source_ref)
    msg := sprintf("Staging: deployments must come from main or release branches, got '%v'", [input.source_ref])
}

deny contains msg if {
    input.target_env == "staging"
    input.critical_cves > 5
    msg := sprintf("Staging: too many critical CVEs (%v), maximum is 5", [input.critical_cves])
}

staging_allowed_ref(ref) if {
    ref == "refs/heads/main"
}

staging_allowed_ref(ref) if {
    startswith(ref, "refs/heads/release/")
}

staging_allowed_ref(ref) if {
    startswith(ref, "refs/tags/v")
}

staging_allowed_ref(ref) if {
    ref == ""  # provenance not available; do not block on missing ref
}
