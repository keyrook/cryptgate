# Tasks — CryptGate

- [x] **1. Monorepo & `.kiro/` Setup**
  - [x] Initialize workspace (`packages/engine`, `web`, `ui`), TypeScript strict config, and Vitest.
  - [x] Add `.kiro/specs/cryptgate/`, `.kiro/steering/`, `.kiro/hooks/`, and `.kiro/settings/mcp.json`.
- [x] **2. Security Engine (`@cryptgate/engine`)**
  - [x] URL/host allowlist, method bounds, and iterative path canonicalization (`policy.ts`).
  - [x] Multi-encoding secret scrubber (`scrubber.ts`) and request pipeline (`proxy-sim.ts`).
  - [x] Operator approval state machine and global `stop-all` switch (`approval.ts`).
  - [x] WebCrypto RFC 6238 TOTP (`totp.ts`) and ECDSA P-256 hash-chained audit log (`audit-chain.ts`).
  - [x] MCP JSON-RPC trace builder (`mcp-trace.ts`), offline secret scanner (`scanner.ts`), and config forge (`generator.ts`).
  - [x] Adversarial, RFC 6238, ECDSA tamper, manifest integrity, and stdio MCP Vitest suites.
- [x] **3. Kiro Crew App & Local Servers**
  - [x] Root `app.json`, `agents/secret-exorcist.json`, `agents/gatekeeper-ops.json`, `skills/zero-secret-ritual/SKILL.md`, `crons/nightly-secret-audit.json`.
  - [x] Kiro Crew UI bundle (`ui/`) and local scripts (`cryptgate-mcp.mjs`, `live-proxy-demo.mjs`, `self-audit.mjs`, `wire-kiro-crew.mjs`).
- [x] **4. Browser Workbench (`@cryptgate/web`)**
  - [x] Paper & Ink 1px hairline grid UI, seismograph trace, blackout redaction wire diff, and MCP JSON-RPC toggle.
  - [x] Editable request bar, live Grant Policy editor, shareable `?case=` permalinks, and keyboard shortcuts (`1-6`, `R`, `K`).
  - [x] Live RFC 6238 30s TOTP ring, ECDSA Verify / Simulate Tamper ledger, Secret Scanner + `.sh` Forge, and loopback bridge tab.
