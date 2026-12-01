#!/usr/bin/env node
/**
 * `cryptgate` CLI — unified entry point bridging the browser workbench,
 * local loopback servers, Kiro Crew MCP, and independent ECDSA audit verification.
 *
 * Commands:
 *   cryptgate verify-audit <receipt.json>   Independently verify a browser-exported ECDSA P-256 audit receipt
 *   cryptgate scan [path]                   Scan a file or directory for exposed secrets
 *   cryptgate mcp                           Start standalone stdio JSON-RPC 2.0 MCP demo server
 *   cryptgate proxy                         Start real 127.0.0.1 TCP zero-secret proxy + hostile test rig
 *   cryptgate wire [--apply]                Preview or write `.kiro/settings/mcp.json`
 */
import { existsSync, readFileSync, statSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { resolve } from 'node:path';
import {
  sanitizeEnvText,
  scanTextForSecrets,
  verifySignedReceipt,
} from '../packages/engine/dist/index.js';

const ROOT = resolve(new URL('..', import.meta.url).pathname);
const [cmd, ...args] = process.argv.slice(2);

function printHelp() {
  console.log(`cryptgate — Zero-Secret Containment CLI for Kiro Crew

Usage:
  cryptgate verify-audit <receipt.json>   Verify ECDSA P-256 hash-chained audit receipt
  cryptgate scan <file> [--sanitize]      Scan a file for exposed secrets (or emit passhold:// refs)
  cryptgate scan                          Run repository self-audit
  cryptgate mcp                           Run standalone stdio JSON-RPC 2.0 MCP demo server
  cryptgate proxy                         Run real 127.0.0.1 TCP proxy + hostile echo/302 rig
  cryptgate wire [--apply]                Preview or write .kiro/settings/mcp.json`);
}

if (!cmd || cmd === '-h' || cmd === '--help') {
  printHelp();
  process.exit(0);
}

if (cmd === 'verify-audit') {
  const filePath = args[0];
  if (!filePath || !existsSync(filePath)) {
    console.error('[cryptgate] Usage: cryptgate verify-audit <signed-receipt.json>');
    process.exit(2);
  }
  let parsed;
  try {
    parsed = JSON.parse(readFileSync(filePath, 'utf8'));
  } catch (err) {
    console.error('[cryptgate] Invalid JSON receipt:', err instanceof Error ? err.message : err);
    process.exit(1);
  }
  const result = await verifySignedReceipt(parsed);
  if (result.valid) {
    console.log(`[cryptgate] VERIFIED (${parsed.keyId}) — ${result.reason}`);
    process.exit(0);
  } else {
    console.error(`[cryptgate] TAMPER DETECTED — ${result.reason}`);
    process.exit(1);
  }
}

if (cmd === 'scan') {
  const target = args.find((a) => !a.startsWith('--'));
  const sanitize = args.includes('--sanitize');

  if (!target) {
    const res = spawnSync(process.execPath, [resolve(ROOT, 'scripts/self-audit.mjs')], {
      stdio: 'inherit',
    });
    process.exit(res.status ?? 0);
  }

  const full = resolve(target);
  if (!existsSync(full) || statSync(full).isDirectory()) {
    console.error(`[cryptgate] Pass a readable file path, or run 'cryptgate scan' for full repo scan.`);
    process.exit(2);
  }

  const text = readFileSync(full, 'utf8');
  if (sanitize) {
    const { sanitized } = sanitizeEnvText(text, 'Agents');
    process.stdout.write(sanitized + (sanitized.endsWith('\n') ? '' : '\n'));
    process.exit(0);
  }

  const report = scanTextForSecrets(text);
  if (report.verdict === 'CLEAN') {
    console.log(`[cryptgate] CLEAN — ${target} (${report.linesScanned} lines, 0 secrets)`);
    process.exit(0);
  }
  console.error(`[cryptgate] EXPOSED — ${report.findings.length} secret(s) found (risk ${report.riskScore}/100):`);
  for (const f of report.findings) {
    console.error(`  L${f.line} [${f.severity}] ${f.kind}: ${f.maskedValue} -> ${f.suggestedRef}`);
  }
  process.exit(1);
}

if (cmd === 'mcp') {
  const res = spawnSync(process.execPath, [resolve(ROOT, 'scripts/cryptgate-mcp.mjs')], {
    stdio: 'inherit',
  });
  process.exit(res.status ?? 0);
}

if (cmd === 'proxy') {
  const res = spawnSync(process.execPath, [resolve(ROOT, 'scripts/live-proxy-demo.mjs')], {
    stdio: 'inherit',
  });
  process.exit(res.status ?? 0);
}

if (cmd === 'wire') {
  const res = spawnSync(process.execPath, [resolve(ROOT, 'scripts/wire-kiro-crew.mjs'), ...args], {
    stdio: 'inherit',
  });
  process.exit(res.status ?? 0);
}

console.error(`[cryptgate] Unknown command: ${cmd}`);
printHelp();
process.exit(2);
