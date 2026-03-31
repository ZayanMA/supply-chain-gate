package server

import (
	"encoding/json"
	"log"
	"net/http"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/user/supply-chain-gate/internal/audit"
	"github.com/user/supply-chain-gate/internal/config"
	"github.com/user/supply-chain-gate/internal/policy"
	"github.com/user/supply-chain-gate/internal/provenance"
	"github.com/user/supply-chain-gate/internal/verifier"
)

var (
	decisionsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "gate_decisions_total",
		Help: "Total number of gate decisions",
	}, []string{"result", "env"})

	verificationDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "gate_verification_duration_seconds",
		Help:    "Time spent verifying images",
		Buckets: prometheus.DefBuckets,
	}, []string{"step"})
)

func init() {
	prometheus.MustRegister(decisionsTotal, verificationDuration)
}

// Server is the gate HTTP server.
type Server struct {
	cfg       *config.Config
	verifier  verifier.Interface
	provFetch provenance.Fetcher
	policy    policy.Evaluator
	audit     *audit.Writer
	mux       *http.ServeMux
}

// New creates a new gate server.
func New(cfg *config.Config, v verifier.Interface, p provenance.Fetcher, pol policy.Evaluator, a *audit.Writer) *Server {
	s := &Server{
		cfg:       cfg,
		verifier:  v,
		provFetch: p,
		policy:    pol,
		audit:     a,
		mux:       http.NewServeMux(),
	}
	s.routes()
	return s
}

func (s *Server) routes() {
	s.mux.HandleFunc("GET /healthz", s.handleHealth)
	s.mux.HandleFunc("POST /v1/verify", s.handleVerify)
	s.mux.HandleFunc("GET /v1/audit", s.handleAudit)
	s.mux.HandleFunc("GET /metrics", promhttp.Handler().ServeHTTP)
	s.mux.HandleFunc("GET /ui", s.handleUI)
	s.mux.HandleFunc("GET /", s.handleUI)
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "time": time.Now().UTC().Format(time.RFC3339)})
}

// VerifyRequest is the POST /v1/verify request body.
type VerifyRequest struct {
	Image          string `json:"image"`
	TargetEnv      string `json:"target_env"`
	Requester      string `json:"requester"`
	WorkflowRunURL string `json:"workflow_run_url,omitempty"`
	CommitSHA      string `json:"commit_sha,omitempty"`
}

// VerifyResponse is the POST /v1/verify response body.
type VerifyResponse struct {
	Approved   bool                   `json:"approved"`
	DecisionID string                 `json:"decision_id"`
	Reasons    []string               `json:"reasons,omitempty"`
	Evidence   map[string]interface{} `json:"evidence"`
}

func (s *Server) handleVerify(w http.ResponseWriter, r *http.Request) {
	start := time.Now()

	var req VerifyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body: " + err.Error()})
		return
	}

	if req.Image == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "image field is required"})
		return
	}
	if req.TargetEnv == "" {
		req.TargetEnv = "dev"
	}
	if req.Requester == "" {
		req.Requester = "unknown"
	}

	ctx := r.Context()
	evidence := map[string]interface{}{
		"image_ref":    req.Image,
		"target_env":   req.TargetEnv,
		"verified_at":  time.Now().UTC().Format(time.RFC3339),
	}

	// Step 1: Verify cosign signature
	t := time.Now()
	sigResult, err := s.verifier.VerifySignature(ctx, req.Image, s.cfg.AllowedIdentities, s.cfg.AllowedIssuers)
	verificationDuration.WithLabelValues("cosign").Observe(time.Since(t).Seconds())

	if err != nil {
		log.Printf("signature verification error for %s: %v", req.Image, err)
		if s.cfg.FailClosed {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "verification service unavailable: " + err.Error()})
			return
		}
		sigResult = &verifier.VerificationResult{Verified: false, Error: err.Error()}
	}

	if sigResult.Verified && sigResult.Identity != nil {
		evidence["signing_identity"] = sigResult.Identity.SubjectAlternativeName
		evidence["signing_issuer"] = sigResult.Identity.Issuer
		if sigResult.RekorUUID != "" {
			evidence["rekor_uuid"] = sigResult.RekorUUID
		}
	}

	// Step 2: Fetch SLSA provenance
	t = time.Now()
	provResult, err := s.provFetch.FetchProvenance(ctx, req.Image)
	verificationDuration.WithLabelValues("provenance").Observe(time.Since(t).Seconds())

	if err != nil {
		log.Printf("provenance fetch error for %s: %v", req.Image, err)
	}

	sourceRepo := ""
	sourceCommit := ""
	sourceRef := ""
	workflowID := ""

	if provResult != nil && provResult.Found {
		sourceRepo = provResult.SourceRepo
		sourceCommit = provResult.SourceCommit
		sourceRef = provResult.SourceRef
		workflowID = provResult.WorkflowID
		evidence["source_repo"] = sourceRepo
		evidence["source_commit"] = sourceCommit
		evidence["source_ref"] = sourceRef
		evidence["workflow_id"] = workflowID
	}

	// Override source commit if provided in request and provenance not available
	if req.CommitSHA != "" && sourceCommit == "" {
		sourceCommit = req.CommitSHA
		evidence["source_commit"] = sourceCommit
	}

	// Step 3: OPA policy evaluation
	t = time.Now()
	policyInput := &policy.EvaluationInput{
		ImageRef:        req.Image,
		ImageDigest:     extractDigest(req.Image),
		SigningIdentity: signingIdentity(sigResult),
		SigningIssuer:   signingIssuer(sigResult),
		SourceRepo:      sourceRepo,
		SourceCommit:    sourceCommit,
		SourceRef:       sourceRef,
		WorkflowID:      workflowID,
		TargetEnv:       req.TargetEnv,
		Requester:       req.Requester,
		CriticalCVEs:    0,
		AllowedRepos:    []string{},
		AllowedIssuers:  s.cfg.AllowedIssuers,
	}

	// If signature verification failed, set empty identity
	if !sigResult.Verified {
		policyInput.SigningIdentity = ""
		policyInput.SigningIssuer = ""
	}

	policyResult, err := s.policy.Evaluate(ctx, policyInput)
	verificationDuration.WithLabelValues("opa").Observe(time.Since(t).Seconds())

	if err != nil {
		log.Printf("policy evaluation error: %v", err)
		if s.cfg.FailClosed {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "policy evaluation failed: " + err.Error()})
			return
		}
		policyResult = &policy.EvaluationResult{Allow: false, DenyReasons: []string{"policy evaluation failed: " + err.Error()}}
	}

	evidence["policy_version"] = policyResult.PolicyVersion

	// Merge deny reasons from signature failure and policy
	allReasons := []string{}
	if !sigResult.Verified {
		allReasons = append(allReasons, "signature verification failed: "+sigResult.Error)
	}
	if provResult != nil && !provResult.Found {
		allReasons = append(allReasons, "SLSA provenance not found: "+provResult.Error)
	}
	allReasons = append(allReasons, policyResult.DenyReasons...)

	approved := sigResult.Verified && (provResult == nil || provResult.Found) && policyResult.Allow
	// Relax provenance requirement if not found but policy still allows
	approved = sigResult.Verified && len(allReasons) == 0

	decisionID := newDecisionID()

	// Step 4: Write audit log
	evidenceJSON, _ := json.Marshal(evidence)
	auditDecision := &audit.Decision{
		ID:             decisionID,
		Timestamp:      time.Now().UTC(),
		ImageRef:       req.Image,
		ImageDigest:    extractDigest(req.Image),
		TargetEnv:      req.TargetEnv,
		Requester:      req.Requester,
		Approved:       approved,
		DenyReasons:    allReasons,
		Evidence:       evidenceJSON,
		PolicyVersion:  policyResult.PolicyVersion,
		WorkflowRunURL: req.WorkflowRunURL,
		CommitSHA:      req.CommitSHA,
	}
	if err := s.audit.Write(auditDecision); err != nil {
		log.Printf("failed to write audit log: %v", err)
	}

	// Update metrics
	result := "approved"
	if !approved {
		result = "denied"
	}
	decisionsTotal.WithLabelValues(result, req.TargetEnv).Inc()

	log.Printf("decision=%s image=%s env=%s decision_id=%s duration=%s",
		result, req.Image, req.TargetEnv, decisionID, time.Since(start))

	resp := VerifyResponse{
		Approved:   approved,
		DecisionID: decisionID,
		Reasons:    allReasons,
		Evidence:   evidence,
	}

	status := http.StatusOK
	if !approved {
		status = http.StatusForbidden
	}
	writeJSON(w, status, resp)
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	opts := audit.QueryOptions{}

	if l := q.Get("limit"); l != "" {
		if n, err := strconv.Atoi(l); err == nil {
			opts.Limit = n
		}
	}
	if approved := q.Get("approved"); approved != "" {
		b := approved == "true"
		opts.Approved = &b
	}
	if digest := q.Get("digest"); digest != "" {
		opts.ImageDigest = digest
	}
	if env := q.Get("env"); env != "" {
		opts.Env = env
	}

	decisions, err := s.audit.List(opts)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	stats, _ := s.audit.Stats()
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"decisions": decisions,
		"stats":     stats,
	})
}

func (s *Server) handleUI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	w.Write([]byte(dashboardHTML))
}

func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func extractDigest(imageRef string) string {
	for i, c := range imageRef {
		if c == '@' {
			return imageRef[i+1:]
		}
	}
	return ""
}

func signingIdentity(r *verifier.VerificationResult) string {
	if r == nil || r.Identity == nil {
		return ""
	}
	return r.Identity.SubjectAlternativeName
}

func signingIssuer(r *verifier.VerificationResult) string {
	if r == nil || r.Identity == nil {
		return ""
	}
	return r.Identity.Issuer
}

var idCounter atomic.Uint64

func newDecisionID() string {
	n := idCounter.Add(1)
	return "dec_" + strconv.FormatInt(time.Now().UnixNano(), 36) + strconv.FormatUint(n, 36)
}
