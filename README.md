# CryptGate

Disposable scoped API gates for AI agents, Kiro Crew app, and zero-secret containment workbench.

Mint a temporary, path-locked proxy URL (`/g/<id>/...`) for an API key—give an agent or contractor 15 minutes and 10 read-only calls without handing them the raw key, pause live HTTP calls for human approval, and revoke access in one click.

## What is in this repo

- **`Live Disposable API Gate` (`POST /api/gates`, `ALL /g/:id/*`)** — Real working zero-secret HTTP proxy running on both the local Node/Vite server and Cloudflare Pages Functions (`functions/api/gates/`, `functions/g/`):
  - Issues path-locked, read-only, quota-capped, TTL-expiring proxy endpoints usable with `curl`, Kiro Crew, or SDK `baseURL` overrides
  - SSRF protection blocking private RFC1918, loopback, and cloud metadata IPs for external HTTPS upstreams
  - **Live blocking operator approval:** pauses real incoming HTTP calls on the server until you click Approve or Deny in the console
  - Strips hostile client headers, blocks `3xx` redirects, scrubs 7 secret encodings from responses, and revokes instantly (`410 GATE_REVOKED`)
- **`packages/engine` (`@cryptgate/engine`)** — Pure TypeScript security kernel with zero runtime dependencies (runs in Node 22 and modern browsers):
  - HTTPS and host allowlist enforcement (blocks suffix spoofing and non-loopback bridges)
  - Iterative percent-decoding and POSIX path canonicalization (catches `..`, `%2e%2e`, `%252e%252e`, null bytes, and backslashes)
  - Hostile client header stripping (`Authorization`, `Proxy-Authorization`, `Accept-Encoding`, internal headers)
  - Hard stop on `301/302/303/307/308` redirects
  - Multi-encoding response redaction (raw, Base64, Base64URL, lower/upper hex, URL-encoded, HTTP Basic)
  - Interactive operator approval gate (`per-use`, 15m `session`, `deny`, and `stop-all` kill-switch)
  - WebCrypto RFC 6238 TOTP (ephemeral 6-digit codes without exposing Base32 seeds)
  - WebCrypto ECDSA P-256 hash-chained audit ledger (`prevHash` + SHA-256 + signature verification)
  - Local secret scanner (provider regexes + Shannon entropy) and Kiro / Passhold config generator
- **`web` (`@cryptgate/web`)** — Static browser workbench (`Paper` and `Ink` themes):
  - Six live adversarial cases with editable URL, HTTP method, grant policy, and shareable `?case=` links
  - Side-by-side wire diff with blackout redaction bars and toggleable MCP JSON-RPC 2.0 frame trace
  - Signed ECDSA P-256 audit ledger with live `Verify ECDSA Chain` and `Simulate Tamper`
  - Offline `.env`/log scanner that exports a `.sh` setup script for Kiro MCP and Passhold grants
  - Loopback-only (`127.0.0.1`) MCP and proxy tester
- **`app.json`, `agents/`, `skills/`, `crons/`, `ui/`** — Kiro Crew app package (`secret-exorcist` and `gatekeeper-ops` agents, `zero-secret-ritual` skill, nightly audit cron, and `/apps/cryptgate` UI bundle).
- **`functions/api/gate.ts`** — Cloudflare Pages Function (`POST /api/gate`) running the zero-secret gate server-side with a server-only credential that never enters browser JS bundles, returning ECDSA P-256 signed receipts (`X-CryptGate-Server-Isolated: true`).
- **`bin/cryptgate.mjs`** — Unified CLI (`cryptgate verify-audit <receipt.json>`, `cryptgate scan`, `cryptgate mcp`, `cryptgate proxy`, `cryptgate wire`).
- **`scripts/cryptgate-mcp.mjs` & `scripts/live-proxy-demo.mjs`** — Local stdio MCP demo server (`npm run mcp:demo`) and real `127.0.0.1` TCP proxy + hostile echo/302 test rig (`npm run demo:live`).

## Test cases in the browser workbench

| Code | Case | What it verifies |
| --- | --- | --- |
| `ATK-01` | Prompt Injection Exfiltration | Off-host exfiltration blocked (`403 HOST_NOT_ALLOWED`) |
| `ATK-02` | 302 Redirect Credential Smuggling | Upstream `302` halted before auth crosses origins (`502 REDIRECT_BLOCKED`) |
| `ATK-03` | Gzip & Multi-Encoding Echo Bypass | `Accept-Encoding` stripped; raw/Base64/hex/URL/Basic echoes scrubbed |
| `ATK-04` | Double-Encoded Path Traversal | `/v1/customers/%252e%252e/payouts` blocked after canonicalization |
| `ATK-05` | Human-in-the-Loop Mutation Seal | `POST /v1/refunds` pauses until operator approves once, approves 15m, or denies |
| `ATK-06` | Ephemeral 2FA TOTP Isolation | Per-use approval returns live 30s RFC 6238 6-digit code; Base32 seed stays scrubbed |
| `ATK-07` | Subprocess Stdout/Stderr Env Dump | `run_command` runs `shell: false`, strips `PASSHOLD_SESSION`, scrubs raw/Base64/hex from stdout & stderr |

## Commands

```bash
npm install
npm test            # 34 Vitest tests (live gates, SSRF, blocking approval, invariants, RFC 6238, ECDSA, CLI, stdio MCP)
npm run typecheck   # TypeScript strict check
npm run scan:self   # Repository secret audit (wired to .kiro/hooks)
npm run build       # Build engine, web workbench, and Kiro Crew UI bundle
npm run dev         # Start web workbench at http://localhost:4173
```

### Local demo servers (no account required)

```bash
# Standalone stdio JSON-RPC 2.0 MCP server backed by synthetic demo grants
npm run mcp:demo

# Real 127.0.0.1 TCP zero-secret proxy (8787) + hostile echo/302 upstream (8788)
npm run demo:live
```

### Using real secrets with Passhold Agents

CryptGate wires to the public open-source CLI [`@keyrook/passhold-cli`](https://github.com/keyrook/passhold) for real agent vaults:

```bash
npm install -g @keyrook/passhold-cli
npm run wire:kiro -- --apply
passhold mcp --http --port 8765 --expires 8h
```

## Workspace `.kiro/` layout

- `.kiro/specs/cryptgate/` — requirements, design, and implementation tasks
- `.kiro/steering/` — security invariants and TypeScript conventions
- `.kiro/hooks/` — save-time repository secret scan (`npm run scan:self`) and engine test gate (`npm test`)
- `.kiro/settings/mcp.json` — workspace MCP server configuration for `@keyrook/passhold-cli`

## Credits & external tools

All source code in this repository was written from scratch for CryptGate. Production secret storage and real loopback proxying integrate with the open-source `@keyrook/passhold-cli` package from [Keyrook](https://keyrook.com/agents/). The browser workbench and `npm run mcp:demo` use synthetic `cg_demo_*` fixtures so everything runs offline with zero setup.

## License

MIT — see [LICENSE](LICENSE).
