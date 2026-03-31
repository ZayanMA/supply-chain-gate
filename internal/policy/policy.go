package policy

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/open-policy-agent/opa/rego"
)

// Input to OPA policy evaluation.
type EvaluationInput struct {
	ImageRef        string   `json:"image_ref"`
	ImageDigest     string   `json:"image_digest"`
	SigningIdentity string   `json:"signing_identity"`
	SigningIssuer   string   `json:"signing_issuer"`
	SourceRepo      string   `json:"source_repo"`
	SourceCommit    string   `json:"source_commit"`
	SourceRef       string   `json:"source_ref"`
	WorkflowID      string   `json:"workflow_id"`
	TargetEnv       string   `json:"target_env"`
	Requester       string   `json:"requester"`
	CriticalCVEs    int      `json:"critical_cves"`
	AllowedRepos    []string `json:"allowed_repos"`
	AllowedIssuers  []string `json:"allowed_issuers"`
}

// Result of policy evaluation.
type EvaluationResult struct {
	Allow         bool
	DenyReasons   []string
	PolicyVersion string
}

// Evaluator is the OPA policy engine interface.
type Evaluator interface {
	Evaluate(ctx context.Context, input *EvaluationInput) (*EvaluationResult, error)
	PolicyVersion() string
}

// OPAEvaluator evaluates Rego policies using embedded OPA.
type OPAEvaluator struct {
	policyDir     string
	policyVersion string
}

func New(policyDir string) (*OPAEvaluator, error) {
	e := &OPAEvaluator{
		policyDir: policyDir,
	}
	if err := e.loadPolicies(); err != nil {
		return nil, err
	}
	return e, nil
}

func (e *OPAEvaluator) loadPolicies() error {
	// Check policy directory exists
	if _, err := os.Stat(e.policyDir); os.IsNotExist(err) {
		return fmt.Errorf("policy directory does not exist: %s", e.policyDir)
	}
	// Set a simple version based on modification time of directory
	info, err := os.Stat(e.policyDir)
	if err == nil {
		e.policyVersion = fmt.Sprintf("%d", info.ModTime().Unix())
	}
	return nil
}

func (e *OPAEvaluator) PolicyVersion() string {
	return e.policyVersion
}

func (e *OPAEvaluator) Evaluate(ctx context.Context, input *EvaluationInput) (*EvaluationResult, error) {
	// Determine environment-specific policy file
	envPolicyFile := filepath.Join(e.policyDir, "environments", input.TargetEnv+".rego")
	basePolicyFile := filepath.Join(e.policyDir, "base.rego")

	// Collect policy files to load
	policyFiles := []string{}
	if _, err := os.Stat(basePolicyFile); err == nil {
		policyFiles = append(policyFiles, basePolicyFile)
	}
	if _, err := os.Stat(envPolicyFile); err == nil {
		policyFiles = append(policyFiles, envPolicyFile)
	}

	if len(policyFiles) == 0 {
		return nil, fmt.Errorf("no policy files found in %s", e.policyDir)
	}

	// Load policy files
	regoFiles := make([]func(*rego.Rego), 0, len(policyFiles)+1)
	for _, f := range policyFiles {
		content, err := os.ReadFile(f)
		if err != nil {
			return nil, fmt.Errorf("failed to read policy file %s: %v", f, err)
		}
		regoFiles = append(regoFiles, rego.Module(f, string(content)))
	}

	regoFiles = append(regoFiles, rego.Query("data.gate.policy.deny"))
	regoFiles = append(regoFiles, rego.Input(inputToMap(input)))

	r := rego.New(regoFiles...)

	rs, err := r.Eval(ctx)
	if err != nil {
		return nil, fmt.Errorf("OPA policy evaluation failed: %v", err)
	}

	denyReasons := []string{}
	if len(rs) > 0 && len(rs[0].Expressions) > 0 {
		if reasons, ok := rs[0].Expressions[0].Value.([]interface{}); ok {
			for _, r := range reasons {
				if s, ok := r.(string); ok {
					denyReasons = append(denyReasons, s)
				}
			}
		}
		// Handle set type
		if reasons, ok := rs[0].Expressions[0].Value.(map[string]interface{}); ok {
			_ = reasons // sets come back as maps in OPA Go API
		}
	}

	return &EvaluationResult{
		Allow:         len(denyReasons) == 0,
		DenyReasons:   denyReasons,
		PolicyVersion: e.policyVersion,
	}, nil
}

func inputToMap(input *EvaluationInput) map[string]interface{} {
	return map[string]interface{}{
		"image_ref":        input.ImageRef,
		"image_digest":     input.ImageDigest,
		"signing_identity": input.SigningIdentity,
		"signing_issuer":   input.SigningIssuer,
		"source_repo":      input.SourceRepo,
		"source_commit":    input.SourceCommit,
		"source_ref":       input.SourceRef,
		"workflow_id":      input.WorkflowID,
		"target_env":       input.TargetEnv,
		"requester":        input.Requester,
		"critical_cves":    input.CriticalCVEs,
		"allowed_repos":    input.AllowedRepos,
		"allowed_issuers":  input.AllowedIssuers,
	}
}

// MockEvaluator for testing.
type MockEvaluator struct {
	Result *EvaluationResult
	Err    error
}

func (m *MockEvaluator) Evaluate(ctx context.Context, input *EvaluationInput) (*EvaluationResult, error) {
	return m.Result, m.Err
}

func (m *MockEvaluator) PolicyVersion() string {
	return "mock-v1"
}
