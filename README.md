# CryptGate

Live demo: https://cryptgate.keyrook-labs.workers.dev

CryptGate is a temporary, path-locked HTTP proxy and Streamable HTTP MCP server for API keys. Instead of putting a raw Stripe, OpenAI, or GitHub key into `.env` for a coding agent, you store the key on the server and hand out a short-lived URL (`/g/<id>`) or MCP endpoint (`/g/<id>/mcp`).

Requests are checked against your allowed paths and HTTP methods, optionally paused on the server until you click Approve or Deny, stripped of leaked key copies on the way back, and logged into a signed ECDSA P-256 chain.

## Quick try

1. Open https://cryptgate.keyrook-labs.workers.dev.
2. Click **Run live walkthrough** to create a 15-minute read-only proxy, test blocked requests (`401` invalid operator token, `403` `%252e%252e` path traversal, `403` `DELETE`), approve a live paused MCP request, inspect the redacted response, and verify the ECDSA P-256 receipt.
3. Or click **Test with npm registry** to proxy a real HTTPS request to `registry.npmjs.org`.

## Architecture

- `packages/engine` (`@cryptgate/engine`): zero-dependency TypeScript core shared across Cloudflare Workers, Node 22, and the browser. Handles host/path allowlists, explicit HTTP method allowlists, iterative percent-decoding (`%252e%252e`), SSRF blocking (private IPs, loopback, cloud metadata) for upstreams and approval webhooks, redirect blocking (`3xx`), sanitized static upstream headers (e.g. `anthropic-version`, `X-GitHub-Api-Version`), hot policy updates (`PATCH /api/gates/:id` pause/resume, path/method/quota/TTL extension, hot key rotation), 8-encoding response redaction (raw, Base64, Base64URL, hex, URL-encoded, JSON-escaped, HTTP Basic), RFC 6238 TOTP, ECDSA P-256 hash-chained audit logs, and offline `.env` secret scanning with SARIF v2.1.0 export.
- `worker/src/index.ts` & `wrangler.jsonc`: Cloudflare Worker with a SQLite-backed Durable Object (`GateCoordinator`). Encrypts stored keys and approval webhook URLs with AES-256-GCM at rest, removes them immediately on revoke or Durable Object alarm expiry, holds live HTTP and MCP requests open while waiting for approval (optionally pinging Slack/Discord webhooks with zero secrets), requires a one-time 256-bit `operatorToken` for control-plane calls, and persists active proxies, policy edits, and signing keys across hibernation.
- `web` (`@cryptgate/web`): minimal light/dark browser console with 4 tabs (`Proxies`, `Test cases`, `.env scanner`, `Kiro app`), provider presets, method-scoped rules, approval countdown & keyboard shortcuts (`Y`/`S`/`N`), desktop notifications, live key rotation, filterable request inspector, offline receipt file verifier, SARIF export, and live embedded Kiro Crew UI preview.
- `app.json`, `agents/`, `skills/`, `crons/`, `ui/`: Kiro Crew app package (`gatekeeper-ops` and `secret-exorcist` agents, `zero-secret-ritual` skill, nightly audit cron, and embeddable Light/Dark UI panel with presets, auto-polling approvals, and request logs).
- `.kiro/`: specs (`specs/cryptgate/`), steering rules (`steering/`), hooks (`hooks/`), MCP config (`settings/mcp.json`), and workspace agents (`agents/` discovered by `kiro-cli agent list`).
- `bin/cryptgate.mjs`: CLI for creating proxies (`create`), live terminal approvals (`watch`), hot controls (`extend`, `rotate`, `pause`, `resume`, `revoke`), self-hosting (`serve`), offline receipt verification (`verify-audit`), scanning (`scan [--sanitize|--json|--sarif]`), and wiring Kiro/Passhold (`wire`, `mcp`, `proxy`).

## Local development

```bash
npm install
npm test            # 53 Vitest tests (Worker DO, AES-GCM, alarm purge, rate-limit, PATCH policy/TTL/rotate, webhooks, SARIF, 413 cap, MCP, SSRF, TOTP, ECDSA, CLI)
npm run typecheck   # TypeScript check across all workspaces
npm run scan:self   # Secret scan across the repo
npm run build       # Build engine, web app, and Kiro Crew UI
npm run dev         # Local dev server at http://localhost:4173
```

## CLI usage

Create a temporary proxy straight from your terminal without pasting secrets into a browser (reads the key from an environment variable, prints the proxy URL, MCP config, and private browser manage link):

```bash
node bin/cryptgate.mjs create --preset openai --secret-env OPENAI_API_KEY --ttl 15
node bin/cryptgate.mjs create --preset echo
node bin/cryptgate.mjs watch <gateId> --token <operatorToken>
node bin/cryptgate.mjs extend <gateId> --minutes 15 --token <operatorToken>
node bin/cryptgate.mjs rotate <gateId> --secret-env OPENAI_API_KEY_NEW --token <operatorToken>
node bin/cryptgate.mjs pause <gateId> --token <operatorToken>
node bin/cryptgate.mjs resume <gateId> --token <operatorToken>
node bin/cryptgate.mjs revoke <gateId> --token <operatorToken>
node bin/cryptgate.mjs scan .env --sarif > cryptgate.sarif
```

Self-host the built server locally (no Cloudflare account needed):

```bash
node bin/cryptgate.mjs serve --port 4173
```

Verify an exported receipt offline:

```bash
node bin/cryptgate.mjs verify-audit cryptgate-live-receipt.json
```

Run local stdio MCP or loopback proxy demos:

```bash
npm run mcp:demo
npm run demo:live
```

## Using with Passhold Agents

For local encrypted vaults on your own machine, CryptGate integrates with `@keyrook/passhold-cli` from [Keyrook](https://keyrook.com/agents/):

```bash
npm install -g @keyrook/passhold-cli
npm run wire:kiro -- --apply
passhold mcp --http --port 8765 --expires 8h
```

## Credits

All code in this repo was written from scratch for CryptGate. Production vault integration uses the open-source `@keyrook/passhold-cli` package. The hosted demo and local test commands use synthetic fixtures so anyone can test them without signing up.

## License

MIT. See [LICENSE](LICENSE).
