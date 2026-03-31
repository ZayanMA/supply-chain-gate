#!/usr/bin/env bash
# local-setup.sh — Bootstrap local development environment.
set -euo pipefail

echo "Setting up supply-chain-gate development environment..."

# Check prerequisites
check_cmd() {
    if ! command -v "$1" &> /dev/null; then
        echo "❌ Required tool not found: $1 ($2)"
        MISSING=1
    else
        echo "✓ $1"
    fi
}

MISSING=0
check_cmd docker "https://docs.docker.com/get-docker/"
check_cmd go "https://go.dev/dl/"
check_cmd git "https://git-scm.com/"

if [ "${MISSING}" -eq 1 ]; then
    echo ""
    echo "Please install the missing tools and run this script again."
    exit 1
fi

# Optional tools
echo ""
echo "Optional tools:"
command -v cosign &>/dev/null && echo "✓ cosign" || echo "  cosign (optional) — https://docs.sigstore.dev/cosign/installation/"
command -v opa &>/dev/null && echo "✓ opa" || echo "  opa (optional) — https://www.openpolicyagent.org/docs/latest/#1-download-opa"
command -v gh &>/dev/null && echo "✓ gh" || echo "  gh (optional) — https://cli.github.com/"

echo ""
echo "Building Go module..."
go mod download

echo ""
echo "Building binaries..."
CGO_ENABLED=1 go build -o gate ./cmd/gate/ 2>&1 || echo "Note: gate binary requires CGO (sqlite3)"
CGO_ENABLED=0 go build -o gatectl ./cmd/gatectl/

echo ""
echo "Running tests..."
go test ./... -count=1 2>&1 || echo "Note: some tests may require external services"

echo ""
echo "✅ Setup complete!"
echo ""
echo "Start the gate service:"
echo "  make dev"
echo ""
echo "Or run it directly:"
echo "  GATE_POLICY_DIR=./policies GATE_DATABASE_PATH=./gate.db ./gate"
echo ""
