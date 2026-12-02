# Design — CryptGate

## Architecture

```
Kiro IDE / CLI / Kiro Crew / curl / SDK baseURL
  app.json · agents/ · skills/ · crons/ · .kiro/{specs,steering,hooks,settings}
        │
        ├── Live Edge Runtime:   worker/src/index.ts (Cloudflare Worker + SQLite Durable Object GateCoordinator)
        │     ├── POST /api/gates, GET /api/gates/:id/receipt, POST .../approvals/:tkt, .../revoke (operator-authed)
        │     ├── POST /g/:id/mcp   (Streamable HTTP MCP 2025-03-26 server)
        │     ├── ALL  /g/:id/*     (SSRF-guarded zero-secret HTTP proxy)
        │     └── POST /api/gate    (stateless server-isolated ECDSA receipt endpoint)
        ├── Self-Hosted / Local: bin/cryptgate.mjs serve · scripts/cryptgate-mcp.mjs · scripts/live-proxy-demo.mjs
        └── Production Vault:    @keyrook/passhold-cli (passhold mcp / proxy)
                                        │
                                        ▼
                       @cryptgate/engine (Pure TS Kernel, 0 deps)
         policy · scrubber · approval · proxy-sim · live-gate · edge-handler
         totp · audit-chain · mcp-trace · scanner · github-auditor · hijack-lab
                          │                          │
                          ▼                          ▼
              @cryptgate/web (Web Console)   @cryptgate/crew-ui (/apps/cryptgate)
```

## Module Layout
- **`packages/engine`**: Pure TypeScript, zero runtime dependencies. Uses standard `URL`, `TextEncoder`, and WebCrypto (`SubtleCrypto`) so Cloudflare Workers, Vitest, Node 22 CLI servers, the Crew UI panel, and the browser app execute identical security logic.
- **`worker/src/index.ts` & `wrangler.jsonc`**: Cloudflare Worker + SQLite-backed `GateCoordinator` Durable Object (`new_sqlite_classes`) persisting live gates, audit chains, and the ECDSA P-256 keypair across hibernation while serving static `web/dist` assets via `env.ASSETS`.
- **`web`**: Vite + React console in Paper (`#f4efe6` archival paper + `#171614` ink + `#c22e22` vermilion) and Ink (`#121210` matte carbon) themes across 4 tabs (`01 Live Gate`, `02 Arena`, `03 Scanner`, `04 Crew & Bridge`).
- **`ui`**: Embeddable Kiro Crew UI bundle (`ui/dist/index.mjs`) supporting live disposable gate minting/approval and offline invariant inspection.
- **`bin/cryptgate.mjs` & `scripts/`**:
  - `cryptgate serve`: standalone `127.0.0.1` server exposing the full web console + `/api/gates` + `/g/:id/mcp` + `/g/:id/*`.
  - `cryptgate verify-audit <receipt.json>`: independent offline ECDSA P-256 hash-chain verifier.
  - `cryptgate-mcp.mjs` & `live-proxy-demo.mjs`: local stdio MCP demo and `127.0.0.1` TCP hostile echo/302 test rig.
  - `self-audit.mjs` & `wire-kiro-crew.mjs`: save-time secret audit hook and `.kiro/settings/mcp.json` writer.

## Security Properties Verified in Tests
1. Exact and wildcard host matching without suffix spoofing (`api.stripe.com.evil.com`), plus SSRF denial for RFC1918, loopback, and cloud metadata IPs.
2. Single and double percent-encoded traversal rejection (`%252e%252e`), null byte rejection, and backslash rejection.
3. Stripping `Authorization`, `Accept-Encoding`, and internal `X-CryptGate-*` headers before upstream dispatch; blocking `301/302/303/307/308` redirects.
4. Scrubbing 7 secret encodings across HTTP headers, bodies, and `run_command` stdout/stderr.
5. Per-gate 256-bit `operatorToken` isolation blocking unauthenticated polling, revocation, receipt access, and agent self-approval (`401 OPERATOR_AUTH_REQUIRED`).
6. Durable Object SQLite persistence across cold restarts, preserving active gates, quotas, operator tokens, and continuous ECDSA P-256 hash chains.
7. RFC 6238 Appendix B SHA-1 TOTP vectors, ECDSA P-256 tamper detection, stdio & Streamable HTTP MCP compliance, and root `app.json` / `.kiro/` manifest integrity.
