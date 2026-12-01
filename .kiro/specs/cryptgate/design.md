# Design — CryptGate

## Architecture

```
Kiro IDE / CLI / Kiro Crew
  app.json · agents/ · skills/ · crons/ · .kiro/{specs,steering,hooks,settings}
        │
        ├── Production MCP/Proxy: @keyrook/passhold-cli (passhold mcp / proxy)
        └── Local Demo MCP/Proxy: scripts/cryptgate-mcp.mjs · scripts/live-proxy-demo.mjs
                                        │
                                        ▼
                       @cryptgate/engine (Pure TS Kernel)
         policy · scrubber · approval · proxy-sim · totp · audit-chain
         mcp-trace · scanner · generator · scenarios
                         │                          │
                         ▼                          ▼
             @cryptgate/web (Static UI)   @cryptgate/crew-ui (/apps/cryptgate)
```

## Module Layout
- **`packages/engine`**: Pure TypeScript, zero runtime dependencies. Uses standard `URL`, `TextEncoder`, and WebCrypto (`SubtleCrypto`) so tests, CLI demo servers, the Crew UI panel, and the browser app execute identical security logic.
- **`web`**: Vite + React static application deployable to Cloudflare Pages or any static host. Supports Paper (warm archival `#f4efe6` + carbon ink `#171614` + vermilion `#c22e22`) and Ink (`#121210` matte black) themes on a 1px hairline grid with solid blackout redaction bars.
- **`ui`**: Embeddable Kiro Crew UI module (`ui/dist/index.mjs`) using the same archival paper/ink palette.
- **`scripts/`**:
  - `cryptgate-mcp.mjs`: stdio JSON-RPC 2.0 MCP server for zero-account local testing.
  - `live-proxy-demo.mjs`: loopback-only (`127.0.0.1:8787`) HTTP proxy (`agent: false`, no redirects) paired with a hostile echo/302 test server (`127.0.0.1:8788`).
  - `self-audit.mjs`: repository secret check invoked by `.kiro/hooks/secret-exorcist-on-save.json`.
  - `wire-kiro-crew.mjs`: dry-run / `--apply` helper for `.kiro/settings/mcp.json`.

## Security Properties Verified in Tests
1. Exact and wildcard host matching without suffix spoofing (`api.stripe.com.evil.com`).
2. Single and double percent-encoded traversal rejection (`%252e%252e`), null byte rejection, and backslash rejection.
3. Stripping `Authorization` and `Accept-Encoding` before upstream dispatch.
4. Blocking `301/302/303/307/308` redirect following.
5. Scrubbing 7 secret encodings across both headers and bodies.
6. RFC 6238 Appendix B SHA-1 TOTP vectors.
7. ECDSA P-256 audit chain integrity and single-field tamper detection.
8. End-to-end stdio JSON-RPC 2.0 MCP server behavior and root `app.json` / `.kiro/` manifest integrity.
