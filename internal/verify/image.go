// Package verify performs in-process cosign-style verification of OCI image
// signatures and attestations against public-good Sigstore.
package verify

import (
	"context"
	"crypto"
	"crypto/x509"
	"fmt"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/sigstore/cosign/v2/pkg/cosign"
	"github.com/sigstore/cosign/v2/pkg/oci"
	cosignsig "github.com/sigstore/cosign/v2/pkg/signature"
	fulciocert "github.com/sigstore/fulcio/pkg/certificate"
	"github.com/sigstore/sigstore/pkg/cryptoutils"

	"github.com/rakshitgondwal/sigstore-verifier-mcp/internal/trust"
)

// SigSummary is a display-oriented summary of a single verified signature.
// The cryptographic policy (identity/issuer match, tlog inclusion) is already
// enforced by cosign during verification; these fields are for human/agent
// reporting, not a second gate.
type SigSummary struct {
	CertSubject    string `json:"certSubject,omitempty"` // SAN identity (email/URI/otherName)
	CertIssuer     string `json:"certIssuer,omitempty"`  // OIDC issuer (Fulcio extension)
	CertNotBefore  string `json:"certNotBefore,omitempty"`
	CertNotAfter   string `json:"certNotAfter,omitempty"`
	HasRekorBundle bool   `json:"hasRekorBundle"`
	HasRFC3161Time bool   `json:"hasRFC3161Timestamp"`
}

// ImageResult is the structured outcome of verify_image.
type ImageResult struct {
	Verified       bool         `json:"verified"`
	BundleVerified bool         `json:"bundleVerified"` // offline Rekor bundle / SET validated
	Mode           string       `json:"mode"`           // "keyless" | "keyed"
	Image          string       `json:"image"`
	Count          int          `json:"signatureCount"`
	Signatures     []SigSummary `json:"signatures,omitempty"`
}

// Identity describes the certificate identity to require for keyless
// verification. Exactly one of Subject/SubjectRegExp and one of
// Issuer/IssuerRegExp should be set; empty fields are ignored by cosign.
type Identity struct {
	Subject       string
	SubjectRegExp string
	Issuer        string
	IssuerRegExp  string
}

// ImageKeyless verifies an image's cosign signature against public-good
// Sigstore, requiring the given certificate identity. cosign v2 mandates a
// non-empty identity for keyless verification, so id must specify a subject
// (exact or regexp) and an issuer (exact or regexp).
func ImageKeyless(ctx context.Context, tr *trust.PublicGood, imageRef string, id Identity) (*ImageResult, error) {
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
		// For public-good keyless, tlog inclusion and SCT checks are required;
		// do not set IgnoreTlog/IgnoreSCT here.
	}

	sigs, bundleVerified, err := cosign.VerifyImageSignatures(ctx, ref, co)
	if err != nil {
		return &ImageResult{Verified: false, Mode: "keyless", Image: imageRef}, fmt.Errorf("keyless verify: %w", err)
	}
	return summarize(imageRef, sigs, bundleVerified, "keyless"), nil
}

// ImageKeyed verifies an image with a public key. keyRef may be a local path,
// a KMS URI (gcpkms://, awskms://, hashivault://, ...), or k8s://. When
// requireTlog is true the signature's Rekor entry is also checked.
func ImageKeyed(ctx context.Context, tr *trust.PublicGood, imageRef, keyRef string, requireTlog bool) (*ImageResult, error) {
	ref, err := name.ParseReference(imageRef)
	if err != nil {
		return nil, fmt.Errorf("parsing ref %q: %w", imageRef, err)
	}
	verifier, err := cosignsig.VerifierForKeyRef(ctx, keyRef, crypto.SHA256)
	if err != nil {
		return nil, fmt.Errorf("loading key %q: %w", keyRef, err)
	}

	co := &cosign.CheckOpts{
		SigVerifier: verifier, // selects the keyed path
		IgnoreTlog:  !requireTlog,
	}
	if requireTlog {
		co.RekorPubKeys = tr.RekorPubKeys
	}

	sigs, bundleVerified, err := cosign.VerifyImageSignatures(ctx, ref, co)
	if err != nil {
		return &ImageResult{Verified: false, Mode: "keyed", Image: imageRef}, fmt.Errorf("keyed verify: %w", err)
	}
	return summarize(imageRef, sigs, bundleVerified, "keyed"), nil
}

func summarize(imageRef string, sigs []oci.Signature, bundleVerified bool, mode string) *ImageResult {
	res := &ImageResult{
		Verified:       len(sigs) > 0,
		BundleVerified: bundleVerified,
		Mode:           mode,
		Image:          imageRef,
		Count:          len(sigs),
	}
	for _, s := range sigs {
		var sum SigSummary
		if cert, err := s.Cert(); err == nil && cert != nil {
			sum.CertSubject = certSubject(cert)
			sum.CertIssuer = certIssuer(cert)
			sum.CertNotBefore = cert.NotBefore.UTC().Format("2006-01-02T15:04:05Z")
			sum.CertNotAfter = cert.NotAfter.UTC().Format("2006-01-02T15:04:05Z")
		}
		if bnd, err := s.Bundle(); err == nil && bnd != nil {
			sum.HasRekorBundle = true
		}
		if ts, err := s.RFC3161Timestamp(); err == nil && ts != nil {
			sum.HasRFC3161Time = true
		}
		res.Signatures = append(res.Signatures, sum)
	}
	return res
}

// certSubject returns the first Subject Alternative Name (email, URI, or the
// Fulcio "otherName" build identity) on the signing certificate.
func certSubject(cert *x509.Certificate) string {
	if sans := cryptoutils.GetSubjectAlternateNames(cert); len(sans) > 0 {
		return sans[0]
	}
	return cert.Subject.String()
}

// certIssuer reads the OIDC issuer from the Fulcio certificate extensions.
func certIssuer(cert *x509.Certificate) string {
	if ext, err := fulciocert.ParseExtensions(cert.Extensions); err == nil && ext.Issuer != "" {
		return ext.Issuer
	}
	return ""
}
