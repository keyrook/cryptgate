# Requirements — CryptGate

## Context
Coding and operations agents running in Kiro IDE, Kiro CLI, and Kiro Crew often need to call external APIs or use 2FA to complete work. Passing raw `.env` credentials into the agent's process exposes those keys to prompt injection, open redirects, verbose echo endpoints, and log leaks.

CryptGate keeps credentials behind a scoped local gate and makes every security invariant testable in a browser or over local MCP/HTTP loopback.

## Functional Requirements

### FR-1: Host Allowlist & HTTPS Enforcement
- Resolve and validate every target URL against the grant's `allowedHosts` before injecting credentials.
- Reject non-HTTPS remote URLs, embedded URL userinfo (`user:pass@host`), empty allowlists, and suffix-spoofed hostnames (`api.stripe.com.evil.com`).

### FR-2: Method & Canonical Path Bounds
- Enforce `--read-only` (`GET`, `HEAD`, `OPTIONS`) or explicit `allowedMethods`.
- Iteratively percent-decode the pathname (catching `%2e%2e` and `%252e%252e`), reject null bytes and backslashes, and block traversal or paths outside `allowedPaths`.

### FR-3: Header Hardening & No-Redirect Rule
- Strip `Authorization`, `Proxy-Authorization`, `Accept-Encoding`, hop-by-hop headers, and `X-Passhold-*` / `X-CryptGate-*` headers prior to credential injection.
- Refuse to follow `301`, `302`, `303`, `307`, and `308` responses automatically.

### FR-4: Multi-Encoding Secret Redaction
- Scrub raw plaintext, Base64, Base64URL, lowercase/uppercase hex, URL-encoded values, and HTTP Basic tokens from response headers and bodies before returning output to the agent.

### FR-5: Operator Approval Gate & Kill-Switch
- Pause execution on `per-use` or `session` grants until an operator chooses Approve once, Approve 15m session, or Deny.
- Support a global `stop-all` breaker that immediately halts all grants.

### FR-6: Ephemeral 2FA & Signed Audit Chain
- Derive 30-second RFC 6238 6-digit TOTP codes locally via WebCrypto without returning the Base32 seed.
- Hash-chain (`SHA-256`) and sign (`ECDSA P-256`) every recorded audit event so tampering is detectable on demand.

### FR-7: Local Secret Scanner, Config Forge & Kiro Crew App
- Scan pasted `.env`, YAML, JSON, or logs locally in-browser and export `.kiro/settings/mcp.json`, Crew agent definitions, steering rules, and `passhold` grant commands.
- Package a root-level Kiro Crew app (`app.json`, `agents/`, `skills/`, `crons/`, `ui/`) plus a standalone stdio MCP demo server (`scripts/cryptgate-mcp.mjs`).
