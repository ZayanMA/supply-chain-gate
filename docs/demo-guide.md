# Demo Guide

Step-by-step script for demonstrating the supply chain gate in 5 minutes.

## Prerequisites

- Gate service running (`make dev`)
- A legitimately signed image in GHCR (from `build-and-attest.yml` workflow)
- Terminal + browser open

## Scene 1: The Attack (30 seconds)

**Narrate:** "Let me show you what happens when someone tries to bypass your supply chain controls. I'll build an image locally — the way a developer or attacker might — and push it directly to the registry without going through CI."

```bash
make demo-attack
```

**Show:** The terminal output showing:
```
❌ DENIED — No valid cosign signature from an approved identity
```

**Point out:** The gate blocked it with a specific, actionable reason. It knows the difference between "image exists in registry" and "image has cryptographic proof it came from approved CI."

## Scene 2: The Legitimate Build (1 minute)

**Narrate:** "Now let's see what a legitimate deployment looks like. This image was built by GitHub Actions, signed with a keyless cosign signature using GitHub's OIDC token, and attested with SLSA provenance."

```bash
./gatectl verify ghcr.io/owner/demo-app:latest --env production
```

**Show:** The terminal output showing:
```
✓ APPROVED  ghcr.io/owner/demo-app:latest
  Decision ID: dec_...
  Evidence:
    Signing identity: https://github.com/owner/repo/.github/workflows/build.yml@refs/heads/main
    Source commit:    abc123def456
    Policy version:   1234567890
```

**Point out:** The signing identity encodes the exact workflow file AND the branch. It's not just "signed" — it's signed by a specific automated process.

## Scene 3: Policy (1 minute)

**Narrate:** "The policy is version-controlled Rego. Let me show you what happens when I add a rule."

Open `policies/environments/prod.rego`. Add:
```rego
deny contains msg if {
    input.target_env == "production"
    contains(input.image_ref, "demo")
    msg := "Production: demo images are not permitted"
}
```

Save. The gate hot-reloads (or restart). Rerun the verify command.

**Show:** The same previously-approved image is now denied with the exact policy reason.

**Point out:** Policy changes don't require code changes. OPA keeps mechanism separate from policy. Every policy change goes through Git review.

## Scene 4: Audit (30 seconds)

**Narrate:** "Every decision is persisted to a tamper-evident audit log."

```bash
./gatectl audit --last 10
```

Open browser to `http://localhost:8080/ui`

**Point out:** "This is your evidence that every production deployment was vetted. You can answer: 'What ran in production on Tuesday and what proof existed that it came from approved CI?'"

## Wow Moments

1. Show the Rekor entry: visit `https://rekor.sigstore.dev` — the signature is publicly logged and verifiable by anyone, forever.
2. Show the GHCR package page: the `.sig` and `.att` OCI artifacts sit alongside the image.
3. Show the policy being 20 lines of human-readable Rego, not hardcoded service logic.
