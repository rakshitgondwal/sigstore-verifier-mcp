# sigstore-verifier-mcp

An [MCP](https://modelcontextprotocol.io) server that exposes **Sigstore artifact
verification** as agent-callable tools. It verifies cosign image signatures and
in-toto attestations, and inspects Rekor transparency-log entries — all
**in-process** against public-good Sigstore, using the real
[`sigstore/cosign`](https://github.com/sigstore/cosign) and
[`sigstore/rekor`](https://github.com/sigstore/rekor) Go libraries (no shelling
out to the `cosign` CLI).

## Why

Plenty of Go projects verify Sigstore signatures internally — ToolHive and
`docker/mcp-gateway` both use `cosign/v2` as deploy-/pull-time admission
control — but they bury verification inside the tool and expose **zero**
verification tools to an agent. The adjacent security-MCP ecosystem
(trivy-mcp, osv-scanner, grype, syft) is all *scanning*, never signature
verification.

`sigstore-verifier-mcp` makes verification itself the product: ask an agent "is this
image really signed by who it claims?" and it can answer, with the transparency
log and certificate identity to back it up.

## Tools

| Tool | Description |
|------|-------------|
| `verify_image` | Verify an OCI image's cosign signature. **Keyless** (Fulcio certificate identity + OIDC issuer, exact or regexp) or **keyed** (public key file / KMS URI). |
| `verify_attestation` | Verify in-toto attestations on an image and return those matching a predicate type (`slsaprovenance`, `spdxjson`, `cyclonedx`, `vuln`, … or a full predicate-type URI). |
| `inspect_rekor_entry` | Fetch and decode a Rekor transparency-log entry by UUID or log index. Reports kind, integrated time, log ID, decoded body, and inclusion-proof / SignedEntryTimestamp presence. |

> **Scope note:** `inspect_rekor_entry` reports the *presence* of an inclusion
> proof and SignedEntryTimestamp; it does not cryptographically re-verify them.
> `verify_image` / `verify_attestation` do perform full cryptographic
> verification (signature, certificate chain, SCT, and Rekor inclusion for
> keyless).

## Requirements

- Go 1.25+ (the dependency set declares `go 1.25.0`; with `GOTOOLCHAIN=auto` the
  toolchain is fetched automatically on first build).
- Network access on first run: trust material is bootstrapped from the
  public-good Sigstore [TUF](https://github.com/sigstore/root-signing) root
  (`tuf-repo-cdn.sigstore.dev`) and cached under `~/.sigstore/`.

## Build

```sh
go build -o sigstore-verifier-mcp .
```

## Use with Claude Code

```sh
claude mcp add sigstore-verifier -- /absolute/path/to/sigstore-verifier-mcp
```

Or add it to your MCP client config (e.g. `~/.claude.json` / `claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "sigstore-verifier": {
      "command": "/absolute/path/to/sigstore-verifier-mcp"
    }
  }
}
```

The server speaks JSON-RPC over stdio.

## Examples

Verify a keyless-signed image (the canonical distroless example):

```jsonc
// tools/call verify_image
{
  "image": "gcr.io/distroless/static:latest",
  "keyless": true,
  "subject": "keyless@distroless.iam.gserviceaccount.com",
  "issuer": "https://accounts.google.com"
}
```

```jsonc
// result
{
  "verified": true,
  "bundleVerified": true,
  "mode": "keyless",
  "image": "gcr.io/distroless/static:latest",
  "signatureCount": 1,
  "signatures": [{
    "certSubject": "keyless@distroless.iam.gserviceaccount.com",
    "certIssuer": "https://accounts.google.com",
    "hasRekorBundle": true
  }]
}
```

Use a regexp identity (e.g. images signed by a GitHub Actions workflow):

```jsonc
{
  "image": "ghcr.io/owner/image:tag",
  "keyless": true,
  "subjectRegExp": "^https://github.com/owner/repo/.+",
  "issuer": "https://token.actions.githubusercontent.com"
}
```

Verify a keyed signature:

```jsonc
{ "image": "registry.example.com/app:1.2.3", "keyRef": "cosign.pub" }
```

Inspect a Rekor entry by log index:

```jsonc
// tools/call inspect_rekor_entry
{ "id": "1" }
```

## Layout

```
main.go                       MCP server + tool wiring
internal/trust                public-good trust material (Fulcio/CT/Rekor)
internal/verify               image signature + attestation verification
internal/rekorinspect         Rekor entry fetch + decode
```

## Tests

The integration tests hit live public infrastructure (Rekor and a real signed
image), so they require network:

```sh
go test ./internal/...
```
