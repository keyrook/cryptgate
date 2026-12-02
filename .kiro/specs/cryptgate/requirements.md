# Requirements — CryptGate

## Context
Coding and operations agents running in Kiro IDE, Kiro CLI, and Kiro Crew often need to call external APIs, run shell tools, or use 2FA to complete work. Passing raw `.env` credentials into the agent's process exposes those keys to prompt injection, open redirects, verbose echo endpoints, subprocess env dumps, and log leaks.

CryptGate keeps credentials behind a scoped zero-secret gate—both as disposable live proxy/MCP URLs (`/g/:id/*`, `/g/:id/mcp`) and as a verifiable browser & CLI security workbench.

## Functional Requirements

### FR-1: Host Allowlist, SSRF Guard & HTTPS Enforcement
- Resolve and validate every target URL against the grant's `allowedHosts` before injecting credentials.
- Reject non-HTTPS remote URLs, embedded URL userinfo (`user:pass@host`), empty allowlists, and suffix-spoofed hostnames (`api.stripe.com.evil.com`).
- Block private RFC1918 networks, loopback interfaces, link-local ranges, and cloud metadata endpoints (`169.254.169.254`, `metadata.google.internal`) on live external HTTPS gates.

### FR-2: Method & Canonical Path Bounds
- Enforce read-only locks (`GET`, `HEAD`, `OPTIONS`) or explicit `allowedMethods`.
- Iteratively percent-decode the pathname (catching `%2e%2e` and `%252e%252e`), reject null bytes and backslashes, and block traversal or paths outside `allowedPaths`.

### FR-3: Header Hardening & No-Redirect Rule
- Strip `Authorization`, `Proxy-Authorization`, `Accept-Encoding`, hop-by-hop headers, and internal `X-Passhold-*` / `X-CryptGate-*` headers prior to credential injection.
- Refuse to follow `301`, `302`, `303`, `307`, and `308` responses automatically.

### FR-4: Multi-Encoding Secret Redaction & Subprocess Isolation
- Scrub raw plaintext, Base64, Base64URL, lowercase/uppercase hex, URL-encoded values, and HTTP Basic tokens from HTTP response headers, response bodies, and `run_command` stdout/stderr.
- Execute subprocesses without shell interpolation (`shell: false`) and strip `PASSHOLD_SESSION` from child environments.

### FR-5: Blocking Operator Approval Gate, Operator Auth & Kill-Switch
- Pause execution on `per-use` or `session` grants (and real incoming HTTP/MCP requests on live gates) until an operator chooses Approve or Deny, failing closed on timeout.
- Authenticate all live gate control-plane actions (`GET /api/gates/:id`, `Approve/Deny`, `Revoke`, `Receipt`) with a per-gate 256-bit `operatorToken` returned once at creation so agents holding `/g/:id/*` cannot self-approve or view other users' gates.
- Support instant revocation (`410 GATE_REVOKED`) and a global `stop-all` breaker.

### FR-6: Ephemeral 2FA & Cryptographically Signed Audit Receipts
- Derive 30-second RFC 6238 6-digit TOTP codes via WebCrypto without returning the Base32 seed.
- Hash-chain (`SHA-256`) and sign (`ECDSA P-256`) every arena and live-gate traffic event, exporting `cryptgate.signed-audit-ledger/v1` receipts verifiable in-browser or offline via `cryptgate verify-audit`.

### FR-7: Disposable Live Gates, Streamable HTTP MCP & Durable Persistence
- Mint temporary, quota-capped, TTL-expiring proxy endpoints (`/g/:id/*`) and matching Streamable HTTP MCP (`2025-03-26`) servers (`/g/:id/mcp`) exposing `http_request` and `gate_status`.
- Persist live gate state, quota counters, traffic logs, and the ECDSA P-256 signing keypair inside Cloudflare Durable Object SQLite (`ctx.storage.sql`) so active gates and hash chains survive hibernation.

### FR-8: Secret Scanner, GitHub Repo Auditor, CLI & Kiro Crew App
- Scan `.env`/log files locally with one-click `passhold://` sanitization and audit public GitHub repositories via `api.github.com`.
- Provide a unified CLI (`cryptgate serve`, `verify-audit`, `scan`, `mcp`, `proxy`, `wire`) and a root-level Kiro Crew app (`app.json`, `agents/`, `skills/`, `crons/`, `ui/`).
