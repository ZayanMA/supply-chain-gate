#!/usr/bin/env bash
# demo-attack.sh — Demonstrates that unsigned images are blocked by the gate.
# Usage: ./scripts/demo-attack.sh [gate-url]

set -euo pipefail

GATE_URL="${1:-http://localhost:8080}"
REGISTRY="${REGISTRY:-ghcr.io}"
IMAGE_NAME="${IMAGE_NAME:-user/supply-chain-gate/demo-app}"
ATTACK_TAG="evil-$(date +%s)"

echo ""
echo "╔══════════════════════════════════════════════════════════╗"
echo "║     Supply Chain Gate — Attack Simulation Demo          ║"
echo "╚══════════════════════════════════════════════════════════╝"
echo ""
echo "Gate URL: $GATE_URL"
echo ""

# Step 1: Check gate is running
echo "[1/4] Checking gate health..."
if ! curl -sf "$GATE_URL/healthz" > /dev/null; then
    echo "❌ Gate is not running at $GATE_URL"
    echo "   Start it with: make dev"
    exit 1
fi
echo "✓ Gate is running"
echo ""

# Step 2: Build image locally (simulating attacker building outside CI)
echo "[2/4] Building image locally (no CI, no signing)..."
docker build -t "$REGISTRY/$IMAGE_NAME:$ATTACK_TAG" ./demo-app 2>&1 | tail -3
echo "✓ Image built: $REGISTRY/$IMAGE_NAME:$ATTACK_TAG"
echo ""

# Step 3: Try to verify unsigned image against gate
echo "[3/4] Attempting to deploy unsigned image through gate..."
echo ""
echo "  POST $GATE_URL/v1/verify"
echo ""

RESPONSE=$(curl -s \
    -X POST "$GATE_URL/v1/verify" \
    -H "Content-Type: application/json" \
    -d "{
        \"image\": \"$REGISTRY/$IMAGE_NAME:$ATTACK_TAG\",
        \"target_env\": \"production\",
        \"requester\": \"attacker-simulation\",
        \"commit_sha\": \"deadbeef\"
    }")

echo "Response:"
echo "$RESPONSE" | python3 -m json.tool 2>/dev/null || echo "$RESPONSE"
echo ""

APPROVED=$(echo "$RESPONSE" | python3 -c "import sys,json; d=json.load(sys.stdin); print(str(d.get('approved',False)).lower())" 2>/dev/null || echo "false")

# Step 4: Show result
echo "[4/4] Result:"
echo ""
if [ "$APPROVED" == "true" ]; then
    echo "  ❌ SECURITY FAILURE: Gate approved unsigned image!"
    echo "     This should not happen. Check your policy configuration."
    exit 1
else
    echo "  ✅ BLOCKED: Gate correctly denied the unsigned image"
    echo ""
    REASONS=$(echo "$RESPONSE" | python3 -c "import sys,json; d=json.load(sys.stdin); [print('     •', r) for r in d.get('reasons',[])]" 2>/dev/null || echo "     (see response above)")
    echo "  Denial reasons:"
    echo "$REASONS"
fi

echo ""
echo "══════════════════════════════════════════════════════════"
echo ""
echo "Now try with a legitimately signed image:"
echo "  make verify IMAGE=$REGISTRY/$IMAGE_NAME:latest ENV=production"
echo ""
