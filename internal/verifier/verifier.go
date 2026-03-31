package verifier

import (
	"context"
	"fmt"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/sigstore/cosign/v2/pkg/cosign"
)

// SigningIdentity contains verified signer information.
type SigningIdentity struct {
	SubjectAlternativeName string // e.g. "https://github.com/owner/repo/.github/workflows/build.yml@refs/heads/main"
	Issuer                 string // e.g. "https://token.actions.githubusercontent.com"
}

// Result from signature verification.
type VerificationResult struct {
	Verified  bool
	Identity  *SigningIdentity
	RekorUUID string
	Error     string
}

// Interface defines the verifier contract (enables mocking in tests).
type Interface interface {
	VerifySignature(ctx context.Context, imageRef string, allowedIdentities, allowedIssuers []string) (*VerificationResult, error)
}

// CosignVerifier uses the cosign library for real signature verification.
type CosignVerifier struct{}

func New() *CosignVerifier {
	return &CosignVerifier{}
}

func (v *CosignVerifier) VerifySignature(ctx context.Context, imageRef string, allowedIdentities, allowedIssuers []string) (*VerificationResult, error) {
	ref, err := name.ParseReference(imageRef)
	if err != nil {
		return &VerificationResult{
			Verified: false,
			Error:    fmt.Sprintf("invalid image reference: %v", err),
		}, nil
	}

	co := &cosign.CheckOpts{
		IgnoreSCT:  false,
		IgnoreTlog: false,
	}

	// Set identity constraints if provided
	if len(allowedIdentities) > 0 || len(allowedIssuers) > 0 {
		identities := make([]cosign.Identity, 0)
		for _, id := range allowedIdentities {
			for _, issuer := range allowedIssuers {
				identities = append(identities, cosign.Identity{
					SubjectRegExp: id,
					IssuerRegExp:  issuer,
				})
			}
		}
		if len(identities) > 0 {
			co.Identities = identities
		}
	}

	sigs, _, err := cosign.VerifyImageSignatures(ctx, ref, co)
	if err != nil {
		return &VerificationResult{
			Verified: false,
			Error:    fmt.Sprintf("signature verification failed: %v", err),
		}, nil
	}

	if len(sigs) == 0 {
		return &VerificationResult{
			Verified: false,
			Error:    "no valid signatures found",
		}, nil
	}

	// Extract identity from the first valid signature
	sig := sigs[0]
	payload, err := sig.Payload()
	if err != nil {
		return &VerificationResult{
			Verified: false,
			Error:    fmt.Sprintf("failed to get signature payload: %v", err),
		}, nil
	}
	_ = payload

	result := &VerificationResult{
		Verified: true,
		Identity: &SigningIdentity{},
	}

	// Try to extract cert-based identity
	cert, err := sig.Cert()
	if err == nil && cert != nil {
		if len(cert.URIs) > 0 {
			result.Identity.SubjectAlternativeName = cert.URIs[0].String()
		}
		result.Identity.Issuer = cert.Issuer.CommonName
		// Try to get OIDC issuer from extensions
		for _, ext := range cert.Extensions {
			// OID 1.3.6.1.4.1.57264.1.1 is the Fulcio OIDC issuer
			if ext.Id.String() == "1.3.6.1.4.1.57264.1.1" {
				result.Identity.Issuer = string(ext.Value)
			}
		}
	}

	return result, nil
}

// MockVerifier for testing.
type MockVerifier struct {
	Result *VerificationResult
	Err    error
}

func (m *MockVerifier) VerifySignature(ctx context.Context, imageRef string, allowedIdentities, allowedIssuers []string) (*VerificationResult, error) {
	return m.Result, m.Err
}
