#!/usr/bin/env node
/**
 * Prints or writes the Kiro IDE / Kiro Crew MCP configuration wired to
 * `@keyrook/passhold-cli`. Runs in dry-run preview mode by default;
 * pass `--apply` to write `.kiro/settings/mcp.json`.
 */
import { mkdirSync, readFileSync, writeFileSync, existsSync } from 'node:fs';
import { dirname, resolve } from 'node:path';

const ROOT = resolve(new URL('..', import.meta.url).pathname);
const apply = process.argv.includes('--apply');
const targetPath = resolve(ROOT, '.kiro/settings/mcp.json');

const passholdEntry = {
  command: 'npx',
  args: ['-y', '@keyrook/passhold-cli', 'mcp'],
  env: {
    PASSHOLD_MACHINE_TOKEN: '${PASSHOLD_MACHINE_TOKEN}',
  },
  disabled: false,
  autoApprove: ['list_items', 'status'],
};

let existing = { mcpServers: {} };
if (existsSync(targetPath)) {
  try {
    existing = JSON.parse(readFileSync(targetPath, 'utf8'));
  } catch {
    existing = { mcpServers: {} };
  }
}

const nextConfig = {
  ...existing,
  mcpServers: {
    ...(existing.mcpServers ?? {}),
    passhold: passholdEntry,
  },
};

const formatted = JSON.stringify(nextConfig, null, 2) + '\n';

if (!apply) {
  console.log('[CryptGate Wire] Dry-run preview for .kiro/settings/mcp.json (pass --apply to write):');
  console.log(formatted);
  console.log('Next step for Kiro Crew:');
  console.log('  1. npm install -g @keyrook/passhold-cli');
  console.log('  2. passhold machine enroll --name "kiro-crew-workstation"');
  console.log('  3. passhold machine grant "kiro-crew-workstation" "Agents/stripe-billing" --hosts api.stripe.com --read-only --expires 24h');
  process.exit(0);
}

mkdirSync(dirname(targetPath), { recursive: true });
writeFileSync(targetPath, formatted, 'utf8');
console.log(`[CryptGate Wire] Updated ${targetPath}`);
