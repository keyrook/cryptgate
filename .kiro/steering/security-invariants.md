---
inclusion: always
---

# Security Invariants

All changes across `packages/engine`, `web`, `ui`, `scripts`, and `agents` must preserve these rules:

1. **Loopback only:** Local HTTP MCP or proxy bridges bind exclusively to `127.0.0.1` or `::1`, never `0.0.0.0`.
2. **Strip client auth and compression:** Remove `Authorization`, `Proxy-Authorization`, `Accept-Encoding`, `X-Passhold-*`, and `X-CryptGate-*` before injecting a real credential.
3. **No automatic redirects:** Halt on `301`, `302`, `303`, `307`, or `308` and return `REDIRECT_BLOCKED`.
4. **Canonicalize paths first:** Iteratively decode percent-escapes (`%2e%2e`, `%252e%252e`), reject null bytes and backslashes, then check path globs.
5. **Scrub every encoding:** Redact raw, Base64, Base64URL, hex (lower/upper), URL-encoded, and HTTP Basic forms across response headers and bodies.
6. **No real secrets in the repo:** Demo fixtures must use synthetic `cg_demo_*` values. Run `npm run scan:self` before committing.
7. **Fail closed:** Reject malformed URLs, expired grants, and empty host allowlists.
