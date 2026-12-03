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
- **`worker/src/index.ts` & `wrangler.jsonc`**: Cloudflare Worker + SQLite-backed `GateCoordinator` Durable Object (`new_sqlite_classes`) encrypting stored API keys and approval webhook URLs with AES-256-GCM at rest, purging expired secrets via DO `alarm()`, persisting live gates/policy edits/ECDSA keypairs across hibernation, and serving static `web/dist` assets via `env.ASSETS`.
- **`web`**: Vite + React console in minimal Light (`#f6f8fa` / `#ffffff`) and Dark (`#0d1117` / `#161b22`) themes across 4 tabs (`Proxies`, `Test cases`, `.env scanner`, `Kiro app`), including provider presets, method-scoped rules, approval countdown + `Y`/`S`/`N` shortcuts, live `Edit policy` / key rotation, filterable Request Inspector, offline receipt file verifier, SARIF export, and live embedded Kiro Crew UI preview.
- **`ui`**: Embeddable Kiro Crew UI bundle (`ui/dist/index.mjs`) with Light/Dark themes, 6 provider presets, auto-polling approvals, `Copy mcp.json`, `+15m` / `Pause` / `Revoke`, recent traffic log, and offline invariant inspection.
- **`bin/cryptgate.mjs` & `scripts/`**:
  - `cryptgate create` / `watch` / `extend` / `rotate` / `pause` / `resume` / `revoke`: terminal proxy lifecycle & interactive approval queue.
  - `cryptgate serve`: standalone `127.0.0.1` server exposing the full web console + `/api/gates` + `/g/:id/mcp` + `/g/:id/*`.
  - `cryptgate verify-audit <receipt.json>`: independent offline ECDSA P-256 hash-chain verifier.
  - `cryptgate scan <file> [--sanitize|--json|--sarif]`: local scanner with `passhold://` rewriting and SARIF v2.1.0 CI output.
  - `cryptgate-mcp.mjs` & `live-proxy-demo.mjs`: local stdio MCP demo and `127.0.0.1` TCP hostile echo/302 test rig.
  - `self-audit.mjs` & `wire-kiro-crew.mjs`: save-time secret audit hook and `.kiro/settings/mcp.json` writer.

## Security Properties Verified in Tests
1. Exact and wildcard host matching without suffix spoofing (`api.stripe.com.evil.com`), plus SSRF denial for RFC1918, loopback, and cloud metadata IPs on both upstream origins and approval webhooks.
2. Single and double percent-encoded traversal rejection (`%252e%252e`), null byte rejection, backslash rejection, read-only locks, and explicit `allowedMethods` enforcement.
3. Stripping `Authorization`, `Accept-Encoding`, colliding custom secret headers (`x-api-key`), and internal `X-CryptGate-*` headers before upstream dispatch; sanitized `staticHeaders`; blocking `301/302/303/307/308` redirects.
4. Scrubbing 8 secret encodings (including `json-escaped`) across HTTP headers, bodies, and `run_command` stdout/stderr.
5. Per-gate 256-bit `operatorToken` isolation blocking unauthenticated polling, policy edits, key rotation, revocation, receipt access, and agent self-approval (`401 OPERATOR_AUTH_REQUIRED`).
6. AES-256-GCM at-rest encryption for secrets and webhook URLs in Durable Object SQLite, instant shredding on revoke or DO `alarm()`, and persistence across cold restarts with intact ECDSA P-256 hash chains.
7. RFC 6238 Appendix B SHA-1 TOTP vectors, ECDSA P-256 tamper detection, SARIF v2.1.0 scanner export, stdio & Streamable HTTP MCP compliance, and root `app.json` / `.kiro/` manifest integrity.
