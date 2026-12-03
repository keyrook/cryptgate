#!/usr/bin/env node
/**
 * Prints or writes the Kiro IDE / Kiro Crew MCP configuration wired to
 * CryptGate (`npx -y cryptgate mcp`) and optional `@keyrook/passhold-cli`.
 * Runs in dry-run preview mode by default; pass `--apply` to write `.kiro/settings/mcp.json`.
 */
import { mkdirSync, readFileSync, writeFileSync, existsSync } from 'node:fs';
import { dirname, resolve } from 'node:path';

const ROOT = process.cwd();
const apply = process.argv.includes('--apply');
const targetPath = resolve(ROOT, '.kiro/settings/mcp.json');

const cryptgateEntry = {
  command: 'npx',
  args: ['-y', 'cryptgate', 'mcp'],
  disabled: false,
  autoApprove: ['list_items', 'scan_secrets', 'status'],
};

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
    cryptgate: cryptgateEntry,
    passhold: passholdEntry,
  },
};

const formatted = JSON.stringify(nextConfig, null, 2) + '\n';

if (!apply) {
  console.log('[CryptGate Wire] Dry-run preview for .kiro/settings/mcp.json (pass --apply to write):');
  console.log(formatted);
  console.log('Standalone CryptGate CLI:');
  console.log('  npx cryptgate serve                                # Local UI + /g/:id/* + /g/:id/mcp on 127.0.0.1:4173');
  console.log('  npx cryptgate create --preset stripe --secret-env STRIPE_KEY');
  console.log('Optional local vault bridge (@keyrook/passhold-cli):');
  console.log('  npm install -g @keyrook/passhold-cli && passhold machine enroll --name "kiro-crew-workstation"');
  process.exit(0);
}

mkdirSync(dirname(targetPath), { recursive: true });
writeFileSync(targetPath, formatted, 'utf8');
console.log(`[CryptGate Wire] Updated ${targetPath}`);
