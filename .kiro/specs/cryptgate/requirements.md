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

### FR-3: Header Hardening, Static Upstream Headers & No-Redirect Rule
- Strip `Authorization`, `Proxy-Authorization`, `Accept-Encoding`, hop-by-hop headers, client headers colliding with custom injected secret headers (`x-api-key`), and internal `X-Passhold-*` / `X-CryptGate-*` headers prior to credential injection.
- Support sanitized static upstream headers (e.g. `anthropic-version`, `X-GitHub-Api-Version`) without permitting overrides of `Host`, `Authorization`, `Cookie`, CRLF, or the injected secret header.
- Refuse to follow `301`, `302`, `303`, `307`, and `308` responses automatically.

### FR-4: Multi-Encoding Secret Redaction & Subprocess Isolation
- Scrub raw plaintext, Base64, Base64URL, lowercase/uppercase hex, URL-encoded values, JSON-escaped forms (`\/`, `\u002b`/`\u002f`/`\u003d`), and HTTP Basic tokens from HTTP response headers, response bodies, and `run_command` stdout/stderr.
- Execute subprocesses without shell interpolation (`shell: false`) and strip `PASSHOLD_SESSION` from child environments.

### FR-5: Blocking Operator Approval Gate, Hot Controls, Webhooks & Kill-Switch
- Pause execution on `per-use` or `session` grants (and real incoming HTTP/MCP requests on live gates) until an operator chooses Approve once (`Y`), Approve 15m (`S`), or Deny (`N`), failing closed on countdown timeout (`45s`).
- Support optional SSRF-guarded HTTPS approval alert webhooks (Slack/Discord/custom, encrypted at rest and never exposed in public snapshots) that emit zero-secret approval notices.
- Authenticate all live gate control-plane actions (`GET/PATCH /api/gates/:id`, `Approve/Deny`, `Revoke`, `Receipt`) with a per-gate 256-bit `operatorToken` returned once at creation so agents holding `/g/:id/*` cannot self-approve or view other users' gates.
- Support live hot policy updates (`PATCH /api/gates/:id`: pause/resume `HTTP 423`, path/method/quota edits, `+15m` TTL extension with DO alarm reschedule, 15m session reset, and hot API key rotation with `LIVE-ROTATE` audit signing) plus instant revocation (`410 GATE_REVOKED`) and secret shredding.

### FR-6: Ephemeral 2FA & Cryptographically Signed Audit Receipts
- Derive 30-second RFC 6238 6-digit TOTP codes via WebCrypto without returning the Base32 seed.
- Hash-chain (`SHA-256`) and sign (`ECDSA P-256`) every arena and live-gate traffic event, exporting `cryptgate.signed-audit-ledger/v1` receipts verifiable in-browser (including offline JSON file verification) or via `cryptgate verify-audit`.

### FR-7: Disposable Live Gates, Streamable HTTP MCP & Durable Persistence
- Mint temporary, quota-capped, TTL-expiring proxy endpoints (`/g/:id/*`) and matching Streamable HTTP MCP (`2025-03-26`) servers (`/g/:id/mcp`) exposing `http_request` and `gate_status`.
- Encrypt secrets and webhook URLs with AES-256-GCM at rest in Cloudflare Durable Object SQLite (`ctx.storage.sql`), shred them immediately on revoke or DO `alarm()` expiry, and persist active gates, policy edits, and the ECDSA P-256 signing keypair across hibernation.

### FR-8: Secret Scanner, SARIF Export, GitHub Repo Auditor, CLI & Kiro Crew App
- Scan `.env`/log files locally (covering Stripe, Anthropic, OpenAI, Google/Gemini, AWS, GitHub, npm, HuggingFace, Linear, Resend, Slack, PEM, DB URIs, JWTs, and high-entropy assignments) with one-click `passhold://` sanitization, SARIF v2.1.0 export, and live GitHub repo auditing via `api.github.com`.
- Provide a unified CLI (`cryptgate create`, `watch`, `extend`, `rotate`, `pause`, `resume`, `revoke`, `serve`, `verify-audit`, `scan [--sanitize|--json|--sarif]`, `mcp`, `proxy`, `wire`) and a root-level Kiro Crew app (`app.json`, `agents/`, `skills/`, `crons/`, `ui/` with live embedded preview).
