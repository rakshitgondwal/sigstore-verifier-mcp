// Package trust assembles the trusted material needed to verify artifacts
// against the public-good Sigstore deployment.
package trust

import (
	"context"
	"crypto/x509"
	"fmt"

	"github.com/sigstore/cosign/v2/pkg/cosign"
	"github.com/sigstore/sigstore/pkg/fulcioroots"
)

// PublicGood holds the four pieces of public-good trust material that cosign's
// CheckOpts needs for keyless verification. Build it once and reuse it; the
// underlying helpers hit the network and the TUF cache on first use.
type PublicGood struct {
	RootCerts         *x509.CertPool
	IntermediateCerts *x509.CertPool
	RekorPubKeys      *cosign.TrustedTransparencyLogPubKeys
	CTLogPubKeys      *cosign.TrustedTransparencyLogPubKeys
}

// Load assembles trust material from the public-good Sigstore TUF root.
//
// First-run behavior: with no local TUF cache the helpers initialize TUF from
// the embedded root and fetch the trusted_root targets from
// https://tuf-repo-cdn.sigstore.dev, writing a cache under ~/.sigstore/root/
// (override via the SIGSTORE_* / TUF_ROOT env vars). The first call is
// therefore network-dependent; later calls are served from cache. In a
// long-running server call this once at startup, not per request.
func Load(ctx context.Context) (*PublicGood, error) {
	roots, err := fulcioroots.Get()
	if err != nil {
		return nil, fmt.Errorf("fulcio roots: %w", err)
	}
	intermediates, err := fulcioroots.GetIntermediates()
	if err != nil {
		return nil, fmt.Errorf("fulcio intermediates: %w", err)
	}
	rekorPubs, err := cosign.GetRekorPubs(ctx)
	if err != nil {
		return nil, fmt.Errorf("rekor pubkeys: %w", err)
	}
	ctPubs, err := cosign.GetCTLogPubs(ctx)
	if err != nil {
		return nil, fmt.Errorf("ct log pubkeys: %w", err)
	}
	return &PublicGood{
		RootCerts:         roots,
		IntermediateCerts: intermediates,
		RekorPubKeys:      rekorPubs,
		CTLogPubKeys:      ctPubs,
	}, nil
}
