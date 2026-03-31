# Supply Chain Gate

A cryptographic trust checkpoint for container deployments. Before any image is allowed to deploy, the gate verifies it carries a valid cosign signature and SLSA provenance attestation from an approved GitHub Actions workflow, then evaluates configurable OPA policy rules.

```
POST /v1/verify  →  cosign verify  →  SLSA provenance  →  OPA policy  →  allow/deny
```

## Why This Exists

Container registries are not trust boundaries. An image tagged `myapp:main` could have been:
- Built on a developer's laptop and pushed manually
- Built from a compromised branch
- A legitimate-looking tag pointing to a maliciously swapped digest

This gate closes that gap by requiring every deployment to present a cryptographic chain of custody: the image digest must be signed by an identity that can only exist inside a GitHub Actions workflow (via OIDC), from an approved repository and workflow file, satisfying per-environment policy rules.

## Architecture

```
GitHub Actions Pipeline
      │
      │ POST /v1/verify
      ▼
┌─────────────────────────┐
│    Gate Service (Go)    │
│  1. cosign verify sig   │◄── GHCR (.sig artifact)
│  2. SLSA provenance     │◄── GHCR (.att artifact)
│  3. OPA policy eval     │◄── policies/*.rego
│  4. Audit log write     │
│  5. allow/deny response │
└──────────┬──────────────┘
           │
           ├──► SQLite (audit log)
           ├──► /metrics (Prometheus)
           └──► /ui (dashboard)
```

**Sigstore Public Infrastructure:**
- **Fulcio CA**: Issues short-lived X.509 certs to GitHub Actions OIDC tokens
- **Rekor**: Immutable transparency log for all signing events

## Quick Start

```bash
# Clone and build
git clone https://github.com/user/supply-chain-gate
cd supply-chain-gate

# Start the gate (Docker Compose)
make dev

# In another terminal, run the attack demo
make demo-attack

# Verify a signed image
./gatectl verify ghcr.io/your-org/your-app:latest --env production

# View audit dashboard
open http://localhost:8080/ui
```

## API

### `POST /v1/verify`

Request a deployment approval.

```json
{
  "image":           "ghcr.io/owner/app@sha256:abc123",
  "target_env":      "production",
  "requester":       "github-actions",
  "workflow_run_url": "https://github.com/owner/repo/actions/runs/999",
  "commit_sha":      "deadbeef"
}
```

Response (approved):
```json
{
  "approved":    true,
  "decision_id": "dec_1a2b3c",
  "reasons":     [],
  "evidence": {
    "signing_identity": "https://github.com/owner/repo/.github/workflows/build.yml@refs/heads/main",
    "source_commit":    "deadbeef",
    "policy_version":   "1711111111",
    "verified_at":      "2026-03-22T10:00:00Z"
  }
}
```

Response (denied, HTTP 403):
```json
{
  "approved":    false,
  "decision_id": "dec_4d5e6f",
  "reasons": [
    "Image has no valid cosign signature from an approved identity",
    "No SLSA provenance attestation found"
  ],
  "evidence": {}
}
```

### `GET /v1/audit`

Query the decision history.

```
GET /v1/audit?limit=50&approved=false&env=production
```

### `GET /healthz` · `GET /metrics` · `GET /ui`

Health check, Prometheus metrics, and web dashboard.

## Policy

Policies are OPA Rego files in `policies/`. Environment-specific rules extend the base rules:

| Environment | Policy file | Rules |
|-------------|-------------|-------|
| dev | `environments/dev.rego` | Signature required; any branch |
| staging | `environments/staging.rego` | main or release branch; ≤5 critical CVEs |
| production | `environments/prod.rego` | main or version tag; 0 CVEs; canonical build workflow |

Example production rule:
```rego
deny contains msg if {
    input.target_env == "production"
    not prod_allowed_ref(input.source_ref)
    msg := sprintf("Production requires main branch or version tag, got '%v'", [input.source_ref])
}
```

Run OPA unit tests:
```bash
opa test policies/ -v
```

## CI Integration

The `build-and-attest.yml` workflow:
1. Builds the Docker image → `ghcr.io/owner/app@sha256:digest`
2. Signs it with cosign (keyless, no long-lived keys)
3. Generates SLSA provenance via `actions/attest-build-provenance`
4. Calls `POST /v1/verify` before the deploy step

The `deploy-prod.yml` workflow blocks on gate approval:
```yaml
- name: Call Supply Chain Gate
  run: |
    RESPONSE=$(curl -sf -X POST "$GATE_URL/v1/verify" \
      -H "Content-Type: application/json" \
      -d '{"image": "...", "target_env": "production", ...}')
    if [ "$(echo $RESPONSE | jq -r '.approved')" != "true" ]; then
      echo "::error::Gate denied: $(echo $RESPONSE | jq -r '.reasons | join(", ")')"
      exit 1
    fi
```

## Demo: Unsigned Image Gets Blocked

```bash
make demo-attack
```

This builds an image locally (simulating an attacker), pushes it without signing, and shows the gate blocking it:

```
[2/4] Building image locally (no CI, no signing)...
[3/4] Attempting to deploy unsigned image through gate...
[4/4] Result:
  ✅ BLOCKED: Gate correctly denied the unsigned image
     • Image has no valid cosign signature from an approved identity
     • No SLSA provenance attestation found
```

## CLI: gatectl

```bash
# Verify an image
gatectl verify ghcr.io/owner/app:latest --env production

# Query audit history
gatectl audit --last 20 --env production

# Local signature check (no gate service needed)
gatectl check ghcr.io/owner/app:latest
```

## Configuration

| Environment variable | Default | Description |
|---------------------|---------|-------------|
| `GATE_LISTEN_ADDR` | `:8080` | HTTP listen address |
| `GATE_POLICY_DIR` | `./policies` | OPA policy directory |
| `GATE_DATABASE_PATH` | `./gate.db` | SQLite database path |
| `GATE_ALLOWED_ISSUERS` | `https://token.actions.githubusercontent.com` | Comma-separated allowed OIDC issuers |
| `GATE_ALLOWED_IDENTITIES` | _(any)_ | Comma-separated allowed signing identity regexps |
| `GATE_FAIL_CLOSED` | `true` | Return 503 (not false-approve) on verification errors |
| `REGISTRY_USERNAME` | — | Registry credentials for private images |
| `REGISTRY_PASSWORD` | — | Registry credentials for private images |

## Threat Model

**Mitigated:**
- Manual image push to registry (no OIDC token → no valid signature → blocked)
- Deploy from unapproved branch to production (ref encoded in signing identity → OPA denies)
- Tag mutation attack (gate resolves tag→digest at request time, compares to claimed digest)
- Tampered image after signing (cosign verifies against exact digest; any layer change = new digest)

**Not mitigated:**
- Compromised GitHub Actions runner via malicious dependency (attacker still gets OIDC token)
- Developer with write access pushes malicious code to main (gate verifies provenance, not code quality)
- Compromised Sigstore infrastructure (Rekor transparency makes equivocation detectable but not impossible)

## Project Structure

```
supply-chain-gate/
├── cmd/gate/          # Gate service binary
├── cmd/gatectl/       # Operator CLI
├── internal/
│   ├── server/        # HTTP server, routing, handlers
│   ├── verifier/      # cosign signature verification
│   ├── provenance/    # SLSA attestation fetch and parse
│   ├── policy/        # OPA engine wrapper
│   ├── audit/         # SQLite audit log
│   └── config/        # Configuration
├── policies/          # OPA Rego policies + tests
├── demo-app/          # Trivial deployable app (the "subject")
├── .github/workflows/ # CI/CD workflows
├── deploy/            # Docker Compose + Kubernetes manifests
├── docs/              # Architecture, threat model, demo guide
└── scripts/           # demo-attack.sh, local-setup.sh
```

## Tech Stack

- **Go 1.22** — gate service and CLI
- **Sigstore cosign v2** — keyless container signing (OIDC + Fulcio + Rekor)
- **SLSA / in-toto** — build provenance attestations
- **OPA (Open Policy Agent)** — embedded policy-as-code engine
- **SQLite** — tamper-evident audit log (WAL mode)
- **Prometheus** — metrics
- **GHCR** — container registry with OCI referrers support
- **GitHub Actions** — CI/CD pipeline and OIDC token source
