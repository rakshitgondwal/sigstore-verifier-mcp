// Package rekorinspect fetches and decodes entries from a Rekor transparency
// log (the public-good instance by default).
package rekorinspect

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/go-openapi/runtime"

	rekorclient "github.com/sigstore/rekor/pkg/client"
	"github.com/sigstore/rekor/pkg/generated/client/entries"
	"github.com/sigstore/rekor/pkg/generated/models"

	// Side-effect imports register entry kinds so their bodies can be decoded.
	// Legacy kinds (rekord, intoto) still exist on the public log.
	_ "github.com/sigstore/rekor/pkg/types/dsse"
	_ "github.com/sigstore/rekor/pkg/types/dsse/v0.0.1"
	_ "github.com/sigstore/rekor/pkg/types/hashedrekord"
	_ "github.com/sigstore/rekor/pkg/types/hashedrekord/v0.0.1"
	_ "github.com/sigstore/rekor/pkg/types/intoto"
	_ "github.com/sigstore/rekor/pkg/types/intoto/v0.0.1"
	_ "github.com/sigstore/rekor/pkg/types/intoto/v0.0.2"
	_ "github.com/sigstore/rekor/pkg/types/rekord"
	_ "github.com/sigstore/rekor/pkg/types/rekord/v0.0.1"
)

// PublicRekor is the public-good Rekor transparency log.
const PublicRekor = "https://rekor.sigstore.dev"

// Result describes a single decoded Rekor log entry.
type Result struct {
	UUID                    string          `json:"uuid"`
	LogIndex                int64           `json:"logIndex"`
	IntegratedTime          int64           `json:"integratedTime"`
	IntegratedTimeRFC3339   string          `json:"integratedTimeRFC3339,omitempty"`
	LogID                   string          `json:"logID,omitempty"`
	Kind                    string          `json:"kind,omitempty"`
	APIVersion              string          `json:"apiVersion,omitempty"`
	HasInclusionProof       bool            `json:"hasInclusionProof"`
	HasSignedEntryTimestamp bool            `json:"hasSignedEntryTimestamp"`
	Body                    json.RawMessage `json:"body,omitempty"` // decoded entry body JSON
}

// Inspect fetches a Rekor entry by entry UUID or by decimal log index from the
// given Rekor instance (use PublicRekor for the default). It reports the
// presence of an inclusion proof and SignedEntryTimestamp but does not
// cryptographically verify them.
func Inspect(ctx context.Context, rekorURL, idOrIndex string) (*Result, error) {
	if rekorURL == "" {
		rekorURL = PublicRekor
	}
	rc, err := rekorclient.GetRekorClient(rekorURL)
	if err != nil {
		return nil, fmt.Errorf("creating rekor client: %w", err)
	}

	var (
		uuid string
		anon models.LogEntryAnon
	)

	if idx, perr := strconv.ParseInt(idOrIndex, 10, 64); perr == nil && idx >= 0 && !looksLikeUUID(idOrIndex) {
		p := entries.NewGetLogEntryByIndexParamsWithContext(ctx).WithLogIndex(idx)
		resp, err := rc.Entries.GetLogEntryByIndex(p)
		if err != nil {
			return nil, fmt.Errorf("GetLogEntryByIndex(%d): %w", idx, err)
		}
		uuid, anon, err = firstEntry(resp.GetPayload())
		if err != nil {
			return nil, err
		}
	} else {
		p := entries.NewGetLogEntryByUUIDParamsWithContext(ctx).WithEntryUUID(idOrIndex)
		resp, err := rc.Entries.GetLogEntryByUUID(p)
		if err != nil {
			return nil, fmt.Errorf("GetLogEntryByUUID(%s): %w", idOrIndex, err)
		}
		uuid, anon, err = firstEntry(resp.GetPayload())
		if err != nil {
			return nil, err
		}
	}
	return build(uuid, anon)
}

func looksLikeUUID(s string) bool {
	if len(s) != 64 && len(s) != 80 {
		return false
	}
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func firstEntry(le models.LogEntry) (string, models.LogEntryAnon, error) {
	for k, v := range le { // LogEntry is map[string]LogEntryAnon with a single entry
		return k, v, nil
	}
	return "", models.LogEntryAnon{}, fmt.Errorf("empty Rekor log entry response")
}

func build(uuid string, anon models.LogEntryAnon) (*Result, error) {
	res := &Result{UUID: uuid}
	if anon.LogIndex != nil {
		res.LogIndex = *anon.LogIndex
	}
	if anon.IntegratedTime != nil {
		res.IntegratedTime = *anon.IntegratedTime
		res.IntegratedTimeRFC3339 = time.Unix(*anon.IntegratedTime, 0).UTC().Format(time.RFC3339)
	}
	if anon.LogID != nil {
		res.LogID = *anon.LogID
	}
	if anon.Verification != nil {
		res.HasInclusionProof = anon.Verification.InclusionProof != nil
		res.HasSignedEntryTimestamp = len(anon.Verification.SignedEntryTimestamp) > 0
	}

	bodyStr, ok := anon.Body.(string) // Body is `any`; dynamic type is a base64 string
	if !ok {
		return nil, fmt.Errorf("entry body is not a base64 string, got %T", anon.Body)
	}
	rawBody, err := base64.StdEncoding.DecodeString(bodyStr)
	if err != nil {
		return nil, fmt.Errorf("base64-decoding body: %w", err)
	}

	pe, err := models.UnmarshalProposedEntry(strings.NewReader(string(rawBody)), runtime.JSONConsumer())
	if err != nil {
		return nil, fmt.Errorf("unmarshalling proposed entry: %w", err)
	}
	res.Kind = pe.Kind()
	res.APIVersion = apiVersion(pe)

	var buf bytes.Buffer
	if json.Compact(&buf, rawBody) == nil {
		res.Body = json.RawMessage(buf.Bytes())
	} else {
		res.Body = json.RawMessage(rawBody)
	}
	return res, nil
}

func apiVersion(pe models.ProposedEntry) string {
	switch m := pe.(type) {
	case *models.Hashedrekord:
		if m.APIVersion != nil {
			return *m.APIVersion
		}
	case *models.Intoto:
		if m.APIVersion != nil {
			return *m.APIVersion
		}
	case *models.DSSE:
		if m.APIVersion != nil {
			return *m.APIVersion
		}
	case *models.Rekord:
		if m.APIVersion != nil {
			return *m.APIVersion
		}
	}
	return ""
}
