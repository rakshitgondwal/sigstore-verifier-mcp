package verify

import (
	"context"
	"crypto"
	"encoding/json"
	"fmt"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/sigstore/cosign/v2/pkg/cosign"
	"github.com/sigstore/cosign/v2/pkg/policy"
	cosignsig "github.com/sigstore/cosign/v2/pkg/signature"

	"github.com/rakshitgondwal/sigstore-verifier-mcp/internal/trust"
)

// Attestation is a single verified in-toto attestation matching the requested
// predicate type. Statement is the full in-toto Statement JSON.
type Attestation struct {
	PredicateType string          `json:"predicateType"`
	Statement     json.RawMessage `json:"statement"`
}

// AttestationResult is the structured outcome of verify_attestation.
type AttestationResult struct {
	Verified       bool          `json:"verified"`
	BundleVerified bool          `json:"bundleVerified"`
	Mode           string        `json:"mode"`
	Image          string        `json:"image"`
	PredicateType  string        `json:"requestedPredicateType,omitempty"`
	Count          int           `json:"matchCount"`
	Attestations   []Attestation `json:"attestations,omitempty"`
}

// predicateType accepts a cosign short name ("slsaprovenance", "spdxjson",
// "cyclonedx", "vuln", "link", "custom") which is mapped to a predicate URI, or
// a full predicate-type URI used verbatim. Only matching attestations are
// returned.

// AttestationKeyless verifies an image's in-toto attestations against
// public-good Sigstore and returns those matching predicateType (decoded).
func AttestationKeyless(ctx context.Context, tr *trust.PublicGood, imageRef, predicateType string, id Identity) (*AttestationResult, error) {
	ref, err := name.ParseReference(imageRef)
	if err != nil {
		return nil, fmt.Errorf("parsing ref %q: %w", imageRef, err)
	}
	co := &cosign.CheckOpts{
		RootCerts:         tr.RootCerts,
		IntermediateCerts: tr.IntermediateCerts,
		RekorPubKeys:      tr.RekorPubKeys,
		CTLogPubKeys:      tr.CTLogPubKeys,
		Identities: []cosign.Identity{{
			Subject:       id.Subject,
			SubjectRegExp: id.SubjectRegExp,
			Issuer:        id.Issuer,
			IssuerRegExp:  id.IssuerRegExp,
		}},
	}
	return verifyAttestations(ctx, ref, imageRef, predicateType, co, "keyless")
}

// AttestationKeyed verifies an image's in-toto attestations with a public key.
func AttestationKeyed(ctx context.Context, tr *trust.PublicGood, imageRef, predicateType, keyRef string, requireTlog bool) (*AttestationResult, error) {
	ref, err := name.ParseReference(imageRef)
	if err != nil {
		return nil, fmt.Errorf("parsing ref %q: %w", imageRef, err)
	}
	verifier, err := cosignsig.VerifierForKeyRef(ctx, keyRef, crypto.SHA256)
	if err != nil {
		return nil, fmt.Errorf("loading key %q: %w", keyRef, err)
	}
	co := &cosign.CheckOpts{
		SigVerifier: verifier,
		IgnoreTlog:  !requireTlog,
	}
	if requireTlog {
		co.RekorPubKeys = tr.RekorPubKeys
	}
	return verifyAttestations(ctx, ref, imageRef, predicateType, co, "keyed")
}

func verifyAttestations(ctx context.Context, ref name.Reference, imageRef, predicateType string, co *cosign.CheckOpts, mode string) (*AttestationResult, error) {
	atts, bundleVerified, err := cosign.VerifyImageAttestations(ctx, ref, co)
	if err != nil {
		return &AttestationResult{Verified: false, Mode: mode, Image: imageRef, PredicateType: predicateType},
			fmt.Errorf("verify attestations: %w", err)
	}

	out := &AttestationResult{
		Verified:       len(atts) > 0,
		BundleVerified: bundleVerified,
		Mode:           mode,
		Image:          imageRef,
		PredicateType:  predicateType,
	}
	for _, att := range atts {
		payload, gotType, err := policy.AttestationToPayloadJSON(ctx, predicateType, att)
		if err != nil {
			return out, fmt.Errorf("decoding attestation: %w", err)
		}
		if len(payload) == 0 {
			continue // predicate type did not match this attestation
		}
		out.Attestations = append(out.Attestations, Attestation{
			PredicateType: gotType,
			Statement:     json.RawMessage(payload),
		})
	}
	out.Count = len(out.Attestations)
	return out, nil
}
