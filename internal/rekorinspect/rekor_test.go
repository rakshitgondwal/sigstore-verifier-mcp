package rekorinspect_test

import (
	"context"
	"testing"

	"github.com/rakshitgondwal/sigstore-verifier-mcp/internal/rekorinspect"
)

// TestInspectByIndex hits the public Rekor instance (network required).
func TestInspectByIndex(t *testing.T) {
	ctx := context.Background()
	res, err := rekorinspect.Inspect(ctx, "", "1")
	if err != nil {
		t.Fatalf("inspect index 1: %v", err)
	}
	if res.LogIndex != 1 {
		t.Fatalf("expected logIndex 1, got %d", res.LogIndex)
	}
	if res.Kind == "" {
		t.Fatalf("expected non-empty kind for entry 1")
	}
	if len(res.Body) == 0 {
		t.Fatalf("expected decoded body for entry 1")
	}
	t.Logf("entry 1: kind=%s apiVersion=%s integratedTime=%s inclusionProof=%v set=%v uuid=%s",
		res.Kind, res.APIVersion, res.IntegratedTimeRFC3339, res.HasInclusionProof, res.HasSignedEntryTimestamp, res.UUID)
}
