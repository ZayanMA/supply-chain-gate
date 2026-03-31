package gate.policy

import future.keywords.in
import future.keywords.if

# Dev environment policy: permissive.
# Requires a valid signature but allows any branch and any workflow.
# No provenance requirement.

deny contains msg if {
    input.target_env == "dev"
    input.signing_identity == ""
    msg := "Dev: image must have a valid cosign signature"
}

# Dev is otherwise permissive: no branch restrictions, no CVE requirements.
