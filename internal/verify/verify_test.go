package verify_test

import (
	"context"
	"testing"

	"github.com/rakshitgondwal/sigstore-verifier-mcp/internal/trust"
	"github.com/rakshitgondwal/sigstore-verifier-mcp/internal/verify"
)

const (
	distrolessImage   = "gcr.io/distroless/static:latest"
	distrolessSubject = "keyless@distroless.iam.gserviceaccount.com"
	distrolessIssuer  = "https://accounts.google.com"
)

// TestImageKeylessDistroless verifies a real keyless-signed public image
// (network + TUF required).
func TestImageKeylessDistroless(t *testing.T) {
	ctx := context.Background()
	tr, err := trust.Load(ctx)
	if err != nil {
		t.Fatalf("trust load: %v", err)
	}
	res, err := verify.ImageKeyless(ctx, tr, distrolessImage, verify.Identity{
		Subject: distrolessSubject,
		Issuer:  distrolessIssuer,
	})
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if !res.Verified || res.Count == 0 {
		t.Fatalf("expected verified signature, got %+v", res)
	}
	got := res.Signatures[0]
	if got.CertSubject != distrolessSubject {
		t.Errorf("subject = %q, want %q", got.CertSubject, distrolessSubject)
	}
	if got.CertIssuer != distrolessIssuer {
		t.Errorf("issuer = %q, want %q", got.CertIssuer, distrolessIssuer)
	}
	t.Logf("verified: mode=%s count=%d bundleVerified=%v subject=%s issuer=%s notAfter=%s",
		res.Mode, res.Count, res.BundleVerified, got.CertSubject, got.CertIssuer, got.CertNotAfter)
}

// TestImageKeylessWrongIssuer ensures verification fails when the required
// identity does not match.
func TestImageKeylessWrongIssuer(t *testing.T) {
	ctx := context.Background()
	tr, err := trust.Load(ctx)
	if err != nil {
		t.Fatalf("trust load: %v", err)
	}
	res, err := verify.ImageKeyless(ctx, tr, distrolessImage, verify.Identity{
		Subject: distrolessSubject,
		Issuer:  "https://wrong-issuer.example.com",
	})
	if err == nil && res != nil && res.Verified {
		t.Fatalf("expected rejection for wrong issuer, got verified result %+v", res)
	}
	t.Logf("correctly rejected wrong identity: err=%v", err)
}
