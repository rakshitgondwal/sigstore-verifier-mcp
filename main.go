// Command sigstore-verifier-mcp is an MCP server that exposes Sigstore artifact
// verification (cosign image signatures, in-toto attestations) and Rekor
// transparency-log inspection as agent-callable tools, verified in-process
// against public-good Sigstore.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/rakshitgondwal/sigstore-verifier-mcp/internal/rekorinspect"
	"github.com/rakshitgondwal/sigstore-verifier-mcp/internal/trust"
	"github.com/rakshitgondwal/sigstore-verifier-mcp/internal/verify"
)

const version = "0.1.0"

// VerifyImageArgs is the input schema for verify_image.
type VerifyImageArgs struct {
	Image         string `json:"image" jsonschema:"OCI image reference, tag or digest (e.g. cgr.dev/chainguard/static:latest)"`
	Keyless       bool   `json:"keyless,omitempty" jsonschema:"true for keyless Fulcio verification (default); false to verify with a key"`
	Subject       string `json:"subject,omitempty" jsonschema:"exact certificate identity (SAN) to require, keyless mode"`
	SubjectRegExp string `json:"subjectRegExp,omitempty" jsonschema:"regexp for the certificate identity, keyless mode"`
	Issuer        string `json:"issuer,omitempty" jsonschema:"exact OIDC issuer to require, keyless mode"`
	IssuerRegExp  string `json:"issuerRegExp,omitempty" jsonschema:"regexp for the OIDC issuer, keyless mode"`
	KeyRef        string `json:"keyRef,omitempty" jsonschema:"public key path or KMS URI for keyed mode"`
	RequireTlog   bool   `json:"requireTlog,omitempty" jsonschema:"keyed mode: also require a Rekor transparency-log entry"`
}

// VerifyAttestationArgs is the input schema for verify_attestation.
type VerifyAttestationArgs struct {
	Image         string `json:"image" jsonschema:"OCI image reference, tag or digest"`
	PredicateType string `json:"predicateType" jsonschema:"predicate to match: short name (slsaprovenance, spdxjson, cyclonedx, vuln, link, custom) or a full predicate-type URI"`
	Keyless       bool   `json:"keyless,omitempty" jsonschema:"true for keyless Fulcio verification (default)"`
	Subject       string `json:"subject,omitempty" jsonschema:"exact certificate identity (SAN), keyless mode"`
	SubjectRegExp string `json:"subjectRegExp,omitempty" jsonschema:"regexp for the certificate identity, keyless mode"`
	Issuer        string `json:"issuer,omitempty" jsonschema:"exact OIDC issuer, keyless mode"`
	IssuerRegExp  string `json:"issuerRegExp,omitempty" jsonschema:"regexp for the OIDC issuer, keyless mode"`
	KeyRef        string `json:"keyRef,omitempty" jsonschema:"public key path or KMS URI for keyed mode"`
	RequireTlog   bool   `json:"requireTlog,omitempty" jsonschema:"keyed mode: also require a Rekor transparency-log entry"`
}

// InspectRekorArgs is the input schema for inspect_rekor_entry.
type InspectRekorArgs struct {
	ID       string `json:"id" jsonschema:"Rekor entry UUID (64/80 hex chars) or a decimal log index"`
	RekorURL string `json:"rekorURL,omitempty" jsonschema:"Rekor instance URL (default https://rekor.sigstore.dev)"`
}

func main() {
	ctx := context.Background()

	// Assemble public-good trust material once at startup (first call fetches
	// and caches TUF metadata).
	tr, err := trust.Load(ctx)
	if err != nil {
		log.Fatalf("sigstore-verifier-mcp: loading Sigstore trust roots: %v", err)
	}

	s := mcp.NewServer(&mcp.Implementation{Name: "sigstore-verifier-mcp", Version: version}, nil)

	mcp.AddTool(s, &mcp.Tool{
		Name:        "verify_image",
		Description: "Verify an OCI image's cosign signature against public-good Sigstore. Keyless mode requires a certificate identity (subject + issuer, exact or regexp). Keyed mode verifies against a public key or KMS URI.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, a VerifyImageArgs) (*mcp.CallToolResult, any, error) {
		keyless := a.Keyless || a.KeyRef == ""
		if keyless {
			res, err := verify.ImageKeyless(ctx, tr, a.Image, identityFromImage(a))
			return jsonResult(res, err)
		}
		res, err := verify.ImageKeyed(ctx, tr, a.Image, a.KeyRef, a.RequireTlog)
		return jsonResult(res, err)
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "verify_attestation",
		Description: "Verify in-toto attestations attached to an OCI image against public-good Sigstore and return those matching the requested predicate type (e.g. SLSA provenance, SPDX/CycloneDX SBOM).",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, a VerifyAttestationArgs) (*mcp.CallToolResult, any, error) {
		keyless := a.Keyless || a.KeyRef == ""
		if keyless {
			res, err := verify.AttestationKeyless(ctx, tr, a.Image, a.PredicateType, identityFromAttestation(a))
			return jsonResult(res, err)
		}
		res, err := verify.AttestationKeyed(ctx, tr, a.Image, a.PredicateType, a.KeyRef, a.RequireTlog)
		return jsonResult(res, err)
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "inspect_rekor_entry",
		Description: "Fetch and decode a Rekor transparency-log entry by UUID or log index. Reports kind, integrated time, log ID, the decoded body, and whether an inclusion proof / SignedEntryTimestamp is present.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, a InspectRekorArgs) (*mcp.CallToolResult, any, error) {
		res, err := rekorinspect.Inspect(ctx, a.RekorURL, a.ID)
		return jsonResult(res, err)
	})

	if err := s.Run(ctx, &mcp.StdioTransport{}); err != nil {
		log.Fatalf("sigstore-verifier-mcp: %v", err)
	}
}

func identityFromImage(a VerifyImageArgs) verify.Identity {
	return verify.Identity{Subject: a.Subject, SubjectRegExp: a.SubjectRegExp, Issuer: a.Issuer, IssuerRegExp: a.IssuerRegExp}
}

func identityFromAttestation(a VerifyAttestationArgs) verify.Identity {
	return verify.Identity{Subject: a.Subject, SubjectRegExp: a.SubjectRegExp, Issuer: a.Issuer, IssuerRegExp: a.IssuerRegExp}
}

// jsonResult renders a result as a single JSON TextContent block. Verification
// failures are surfaced as tool errors (IsError) so the model sees the reason
// rather than the call failing at the transport layer.
func jsonResult(v any, err error) (*mcp.CallToolResult, any, error) {
	if err != nil {
		return &mcp.CallToolResult{
			IsError: true,
			Content: []mcp.Content{&mcp.TextContent{Text: err.Error()}},
		}, nil, nil
	}
	b, mErr := json.MarshalIndent(v, "", "  ")
	if mErr != nil {
		return &mcp.CallToolResult{
			IsError: true,
			Content: []mcp.Content{&mcp.TextContent{Text: fmt.Sprintf("marshalling result: %v", mErr)}},
		}, nil, nil
	}
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(b)}}}, nil, nil
}
