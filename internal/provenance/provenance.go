package provenance

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/google/go-containerregistry/pkg/crane"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

// SLSAPredicate represents a SLSA provenance predicate (simplified).
type SLSAPredicate struct {
	BuildType  string         `json:"buildType"`
	Builder    Builder        `json:"builder"`
	Invocation Invocation     `json:"invocation"`
	Metadata   *BuildMetadata `json:"metadata,omitempty"`
}

type Builder struct {
	ID string `json:"id"`
}

type Invocation struct {
	ConfigSource ConfigSource    `json:"configSource"`
	Parameters   json.RawMessage `json:"parameters,omitempty"`
	Environment  json.RawMessage `json:"environment,omitempty"`
}

type ConfigSource struct {
	URI    string            `json:"uri"`
	Digest map[string]string `json:"digest"`
	// GitHub Actions specific: entryPoint is the workflow file path
	EntryPoint string `json:"entryPoint,omitempty"`
}

type BuildMetadata struct {
	InvocationID string `json:"invocationID,omitempty"`
	StartedOn    string `json:"startedOn,omitempty"`
	FinishedOn   string `json:"finishedOn,omitempty"`
}

// GHASProvenance is the GitHub Actions specific provenance structure
type GHASProvenance struct {
	Ref        string `json:"ref"`
	SHA        string `json:"sha"`
	Repository string `json:"repository"`
	Workflow   string `json:"workflow"`
	Actor      string `json:"actor"`
}

// Result from provenance verification.
type ProvenanceResult struct {
	Found        bool
	Predicate    *SLSAPredicate
	GHAS         *GHASProvenance // GitHub Actions specific fields
	SourceRepo   string
	SourceCommit string
	SourceRef    string
	WorkflowID   string
	Error        string
}

// DSSEEnvelope wraps the signed payload.
type DSSEEnvelope struct {
	PayloadType string    `json:"payloadType"`
	Payload     string    `json:"payload"` // base64-encoded
	Signatures  []DSSESig `json:"signatures"`
}

type DSSESig struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
}

// IntotoStatement wraps the predicate.
type IntotoStatement struct {
	Type          string          `json:"_type"`
	PredicateType string          `json:"predicateType"`
	Subject       []Subject       `json:"subject"`
	Predicate     json.RawMessage `json:"predicate"`
}

type Subject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

// Fetcher defines the provenance fetching interface.
type Fetcher interface {
	FetchProvenance(ctx context.Context, imageRef string) (*ProvenanceResult, error)
}

// OCI fetches provenance from GHCR/OCI registries.
type OCIFetcher struct {
	username string
	password string
}

func New(username, password string) *OCIFetcher {
	return &OCIFetcher{username: username, password: password}
}

func (f *OCIFetcher) FetchProvenance(ctx context.Context, imageRef string) (*ProvenanceResult, error) {
	ref, err := name.ParseReference(imageRef)
	if err != nil {
		return &ProvenanceResult{
			Found: false,
			Error: fmt.Sprintf("invalid image reference: %v", err),
		}, nil
	}

	// Fetch the image manifest to get the digest
	opts := []remote.Option{remote.WithContext(ctx)}
	if f.username != "" && f.password != "" {
		// TODO: add auth
		_ = f.username
		_ = f.password
	}

	img, err := remote.Image(ref, opts...)
	if err != nil {
		return &ProvenanceResult{
			Found: false,
			Error: fmt.Sprintf("failed to fetch image: %v", err),
		}, nil
	}

	digest, err := img.Digest()
	if err != nil {
		return &ProvenanceResult{
			Found: false,
			Error: fmt.Sprintf("failed to get image digest: %v", err),
		}, nil
	}

	// Build the attestation reference: <registry>/<repo>:<alg>-<hex>.att
	registry := ref.Context().RegistryStr()
	repo := ref.Context().RepositoryStr()
	attRef := fmt.Sprintf("%s/%s:%s", registry, repo, digestToTag(digest))

	attImage, err := crane.Pull(attRef)
	if err != nil {
		return &ProvenanceResult{
			Found: false,
			Error: fmt.Sprintf("no attestation found at %s: %v", attRef, err),
		}, nil
	}

	return parseAttestationImage(attImage)
}

func digestToTag(digest v1.Hash) string {
	return digest.Algorithm + "-" + digest.Hex + ".att"
}

func parseAttestationImage(img v1.Image) (*ProvenanceResult, error) {
	layers, err := img.Layers()
	if err != nil {
		return nil, fmt.Errorf("failed to get attestation layers: %v", err)
	}
	if len(layers) == 0 {
		return &ProvenanceResult{
			Found: false,
			Error: "attestation image has no layers",
		}, nil
	}

	rc, err := layers[0].Uncompressed()
	if err != nil {
		return nil, fmt.Errorf("failed to read attestation layer: %v", err)
	}
	defer rc.Close()

	var envelope DSSEEnvelope
	if err := json.NewDecoder(rc).Decode(&envelope); err != nil {
		return nil, fmt.Errorf("failed to decode DSSE envelope: %v", err)
	}

	// Decode the base64-encoded payload
	payloadBytes, err := base64.StdEncoding.DecodeString(envelope.Payload)
	if err != nil {
		payloadBytes, err = base64.URLEncoding.DecodeString(envelope.Payload)
		if err != nil {
			return nil, fmt.Errorf("failed to base64-decode DSSE payload: %v", err)
		}
	}

	// Parse the in-toto statement
	var statement IntotoStatement
	if err := json.Unmarshal(payloadBytes, &statement); err != nil {
		return nil, fmt.Errorf("failed to parse in-toto statement: %v", err)
	}

	// Parse the SLSA predicate
	var predicate SLSAPredicate
	if err := json.Unmarshal(statement.Predicate, &predicate); err != nil {
		return nil, fmt.Errorf("failed to parse SLSA predicate: %v", err)
	}

	result := &ProvenanceResult{
		Found:     true,
		Predicate: &predicate,
	}

	// Extract source info from ConfigSource URI.
	// GitHub Actions format: git+https://github.com/owner/repo@refs/heads/main
	uri := predicate.Invocation.ConfigSource.URI
	if strings.HasPrefix(uri, "git+https://github.com/") {
		bare := strings.TrimPrefix(uri, "git+https://")
		parts := strings.SplitN(bare, "@", 2)
		if len(parts) == 2 {
			result.SourceRepo = parts[0]
			result.SourceRef = parts[1]
		} else {
			result.SourceRepo = bare
		}
	}

	// Source commit from the digest map
	if sha1 := predicate.Invocation.ConfigSource.Digest["sha1"]; sha1 != "" {
		result.SourceCommit = sha1
	}
	if gitCommit := predicate.Invocation.ConfigSource.Digest["gitCommit"]; gitCommit != "" {
		result.SourceCommit = gitCommit
	}

	result.WorkflowID = predicate.Invocation.ConfigSource.EntryPoint

	// Try to parse GHAS extensions from environment field
	var envMap map[string]interface{}
	if len(predicate.Invocation.Environment) > 0 {
		_ = json.Unmarshal(predicate.Invocation.Environment, &envMap)
		if v, ok := envMap["github"].(map[string]interface{}); ok {
			ghas := &GHASProvenance{}
			ghas.Ref, _ = v["ref"].(string)
			ghas.SHA, _ = v["sha"].(string)
			ghas.Repository, _ = v["repository"].(string)
			ghas.Workflow, _ = v["workflow"].(string)
			ghas.Actor, _ = v["actor"].(string)
			result.GHAS = ghas
			if ghas.SHA != "" {
				result.SourceCommit = ghas.SHA
			}
			if ghas.Ref != "" {
				result.SourceRef = ghas.Ref
			}
			if ghas.Repository != "" {
				result.SourceRepo = "github.com/" + ghas.Repository
			}
		}
	}

	return result, nil
}

// MockFetcher for testing.
type MockFetcher struct {
	Result *ProvenanceResult
	Err    error
}

func (m *MockFetcher) FetchProvenance(ctx context.Context, imageRef string) (*ProvenanceResult, error) {
	return m.Result, m.Err
}
