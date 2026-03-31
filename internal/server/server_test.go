package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/user/supply-chain-gate/internal/audit"
	"github.com/user/supply-chain-gate/internal/config"
	"github.com/user/supply-chain-gate/internal/policy"
	"github.com/user/supply-chain-gate/internal/provenance"
	"github.com/user/supply-chain-gate/internal/verifier"
)

func newTestServer(t *testing.T, v verifier.Interface, p provenance.Fetcher, pol policy.Evaluator) *Server {
	t.Helper()
	dbPath := t.TempDir() + "/test.db"
	auditWriter, err := audit.New(dbPath)
	if err != nil {
		t.Fatalf("failed to create test audit db: %v", err)
	}
	t.Cleanup(func() { auditWriter.Close() })

	cfg := config.FromEnv()
	cfg.FailClosed = false
	return New(cfg, v, p, pol, auditWriter)
}

func TestHealthEndpoint(t *testing.T) {
	srv := newTestServer(t,
		&verifier.MockVerifier{Result: &verifier.VerificationResult{Verified: true, Identity: &verifier.SigningIdentity{SubjectAlternativeName: "https://github.com/owner/repo/.github/workflows/build.yml@refs/heads/main", Issuer: "https://token.actions.githubusercontent.com"}}},
		&provenance.MockFetcher{Result: &provenance.ProvenanceResult{Found: true, SourceRef: "refs/heads/main", SourceCommit: "abc123", SourceRepo: "github.com/owner/repo"}},
		&policy.MockEvaluator{Result: &policy.EvaluationResult{Allow: true, DenyReasons: nil}},
	)

	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}

	var resp map[string]string
	json.NewDecoder(w.Body).Decode(&resp)
	if resp["status"] != "ok" {
		t.Errorf("expected status=ok, got %v", resp)
	}
}

func TestVerifyApproved(t *testing.T) {
	srv := newTestServer(t,
		&verifier.MockVerifier{Result: &verifier.VerificationResult{
			Verified: true,
			Identity: &verifier.SigningIdentity{
				SubjectAlternativeName: "https://github.com/owner/repo/.github/workflows/build.yml@refs/heads/main",
				Issuer:                 "https://token.actions.githubusercontent.com",
			},
		}},
		&provenance.MockFetcher{Result: &provenance.ProvenanceResult{
			Found:        true,
			SourceRef:    "refs/heads/main",
			SourceCommit: "abc123",
			SourceRepo:   "github.com/owner/repo",
		}},
		&policy.MockEvaluator{Result: &policy.EvaluationResult{Allow: true, DenyReasons: nil, PolicyVersion: "v1"}},
	)

	body, _ := json.Marshal(map[string]string{
		"image":      "ghcr.io/owner/repo@sha256:abc123",
		"target_env": "dev",
		"requester":  "test",
	})
	req := httptest.NewRequest(http.MethodPost, "/v1/verify", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var resp VerifyResponse
	json.NewDecoder(w.Body).Decode(&resp)
	if !resp.Approved {
		t.Errorf("expected approved=true, got reasons: %v", resp.Reasons)
	}
	if resp.DecisionID == "" {
		t.Error("expected non-empty decision ID")
	}
}

func TestVerifyDeniedNoSignature(t *testing.T) {
	srv := newTestServer(t,
		&verifier.MockVerifier{Result: &verifier.VerificationResult{
			Verified: false,
			Error:    "no valid cosign signature found",
		}},
		&provenance.MockFetcher{Result: &provenance.ProvenanceResult{
			Found: false,
			Error: "no attestation found",
		}},
		&policy.MockEvaluator{Result: &policy.EvaluationResult{Allow: false, DenyReasons: []string{"Image has no valid cosign signature"}}},
	)

	body, _ := json.Marshal(map[string]string{
		"image":      "ghcr.io/attacker/evil:latest",
		"target_env": "production",
		"requester":  "attacker",
	})
	req := httptest.NewRequest(http.MethodPost, "/v1/verify", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusForbidden {
		t.Errorf("expected 403, got %d", w.Code)
	}

	var resp VerifyResponse
	json.NewDecoder(w.Body).Decode(&resp)
	if resp.Approved {
		t.Error("expected approved=false for unsigned image")
	}
	if len(resp.Reasons) == 0 {
		t.Error("expected denial reasons to be populated")
	}
}

func TestVerifyMissingImage(t *testing.T) {
	srv := newTestServer(t,
		&verifier.MockVerifier{},
		&provenance.MockFetcher{},
		&policy.MockEvaluator{},
	)

	body, _ := json.Marshal(map[string]string{"target_env": "dev"})
	req := httptest.NewRequest(http.MethodPost, "/v1/verify", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", w.Code)
	}
}

func TestAuditEndpoint(t *testing.T) {
	srv := newTestServer(t,
		&verifier.MockVerifier{Result: &verifier.VerificationResult{Verified: true, Identity: &verifier.SigningIdentity{}}},
		&provenance.MockFetcher{Result: &provenance.ProvenanceResult{Found: true}},
		&policy.MockEvaluator{Result: &policy.EvaluationResult{Allow: true}},
	)

	// Submit a verify request to create an audit record
	body, _ := json.Marshal(map[string]string{"image": "ghcr.io/test/app:v1", "target_env": "dev"})
	req := httptest.NewRequest(http.MethodPost, "/v1/verify", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	srv.ServeHTTP(httptest.NewRecorder(), req)

	// Now query the audit log
	req = httptest.NewRequest(http.MethodGet, "/v1/audit?limit=10", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}

	var resp map[string]interface{}
	json.NewDecoder(w.Body).Decode(&resp)
	decisions, ok := resp["decisions"].([]interface{})
	if !ok || len(decisions) == 0 {
		t.Error("expected at least one decision in audit log")
	}
}

func TestDashboardEndpoint(t *testing.T) {
	srv := newTestServer(t,
		&verifier.MockVerifier{},
		&provenance.MockFetcher{},
		&policy.MockEvaluator{},
	)

	req := httptest.NewRequest(http.MethodGet, "/ui", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
	if w.Header().Get("Content-Type") != "text/html; charset=utf-8" {
		t.Errorf("expected HTML content type, got %s", w.Header().Get("Content-Type"))
	}
}

func init() {
	// Suppress log output during tests
	_ = os.Setenv("GATE_FAIL_CLOSED", "false")
}

// Ensure MockEvaluator satisfies the Evaluator interface with zero-value result.
var _ policy.Evaluator = (*policy.MockEvaluator)(nil)

// contextKey for request context (prevents test leaks).
var _ = context.Background
