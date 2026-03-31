# Architecture

## Overview

The Supply Chain Gate is a cryptographic trust checkpoint that must approve every container deployment. It verifies that:

1. The container image was signed by a GitHub Actions OIDC identity (not a human or a script)
2. The signing identity is from an approved workflow file and branch
3. The SLSA provenance attests to the exact source commit and build configuration
4. Policy-as-code rules (OPA/Rego) are satisfied for the target environment

## Component Diagram

```
GitHub Actions CI Pipeline
        │
        │ POST /v1/verify
        ▼
┌───────────────────────────────────┐
│         Gate Service (Go)         │
│                                   │
│  1. cosign.VerifyImageSignatures  │◄─── GHCR (image + .sig + .att)
│  2. Fetch SLSA provenance         │◄─── Rekor (transparency log)
│  3. OPA policy evaluation         │◄─── policies/*.rego
│  4. Audit log write               │
│  5. Return allow/deny + evidence  │
└──────────┬────────────────────────┘
           │
           ├──► SQLite audit DB
           ├──► Prometheus metrics
           └──► Web dashboard (/ui)
```

## Trust Chain

```
Developer commits code
        │
        ▼
GitHub Actions runner requests OIDC token
        │  (JWT signed by GitHub's OIDC issuer)
        ▼
cosign contacts Fulcio CA with OIDC token
        │  Fulcio verifies JWT, issues short-lived X.509 cert
        │  Cert SAN = "https://github.com/owner/repo/.github/workflows/build.yml@refs/heads/main"
        ▼
cosign signs image digest with ephemeral key
        │  Signature stored in GHCR as .sig OCI artifact
        ▼
Signing record appended to Rekor transparency log
        │  Immutable, RFC 3161 timestamped
        ▼
Gate fetches signature, verifies against Rekor
        │  Extracts signing identity from Fulcio cert
        ▼
Gate evaluates OPA policy with signing identity + provenance
        │
        ▼
Deployment allowed or denied
```

## Key Design Decisions

- **Go library for cosign**: Using `sigstore/cosign/v2/pkg/cosign` as a library (not shelling out) gives stable, testable verification logic.
- **OPA embedded**: Embedding OPA as a library keeps the gate as a single binary while maintaining policy/mechanism separation.
- **SQLite for audit**: Append-mostly workload, single instance, zero external dependencies. WAL mode handles concurrent reads.
- **Fail-closed**: If Rekor is unavailable or policy evaluation fails, the gate returns 503, not a false approval.
