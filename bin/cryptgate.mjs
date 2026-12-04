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
import http from 'node:http';
import { createInterface } from 'node:readline/promises';
import { spawnSync } from 'node:child_process';
import { extname, join, resolve } from 'node:path';
import {
  LiveGateManager,
  exportScanReportSarif,
  handleServerGateRequest,
  sanitizeEnvText,
  scanTextForSecrets,
  verifySignedReceipt,
} from '../packages/engine/dist/index.js';

const ROOT = resolve(new URL('..', import.meta.url).pathname);
const [cmd, ...args] = process.argv.slice(2);

function printHelp() {
  console.log(`cryptgate - Scoped API proxy & MCP CLI

Usage:
  cryptgate create [options]              Create a temporary proxy on Cloudflare Workers (or --server)
    --preset <openai|anthropic|stripe|github|npm|echo>
    --upstream <https://...>              Custom HTTPS base URL
    --paths </v1/a,/v1/b>                 Comma-separated allowed paths
    --secret-env <ENV_VAR>                Read API key from an environment variable (never printed)
    --header <name> --prefix <prefix>     Custom auth header (default: Authorization / "Bearer ")
    --ttl <minutes> --max-calls <n>       Quota and expiry (default: 15m, 10 calls)
    --write                               Allow write requests (or combine with --methods GET,POST)
    --methods <GET,POST,...>              Explicit allowed HTTP methods (disables read-only)
    --webhook <https://...>               Optional Slack/Discord/HTTPS approval alert webhook
    --auto-approve                        Skip manual approval pause
    --server <url>                        Target server (default: https://cryptgate.keyrook-labs.workers.dev)
    --json                                Print raw JSON output
  cryptgate watch <id> --token <op>       Watch live traffic and approve/deny paused calls in terminal
  cryptgate extend <id> --token <op>      Extend proxy TTL by --minutes <n> (default: 15)
  cryptgate rotate <id> --secret-env <V>  Hot-rotate stored API key without changing proxy URL
  cryptgate pause <id> --token <op>       Temporarily pause a proxy (returns HTTP 423)
  cryptgate resume <id> --token <op>      Resume a paused proxy
  cryptgate revoke <id> --token <op>      Revoke a proxy and delete its stored key
  cryptgate serve [--port 4173]           Run standalone self-hosted CryptGate UI + /g/:id/* + /g/:id/mcp on 127.0.0.1
  cryptgate verify-audit <receipt.json>   Verify ECDSA P-256 hash-chained audit receipt
  cryptgate scan <file> [--sanitize|--json|--sarif]  Scan a file for exposed secrets (or emit passhold:// / JSON / SARIF)
  cryptgate scan                          Run repository self-audit
  cryptgate mcp                           Run standalone stdio JSON-RPC 2.0 MCP demo server
  cryptgate proxy                         Run real 127.0.0.1 TCP proxy + echo/302 test rig
  cryptgate wire [--apply]                Preview or write .kiro/settings/mcp.json`);
}

function getFlagValue(flagList, name) {
  const idx = flagList.indexOf(name);
  if (idx === -1 || idx + 1 >= flagList.length) return undefined;
  return flagList[idx + 1];
}

const CREATE_PRESETS = {
  openai: {
    label: 'OpenAI API proxy',
    upstreamKind: 'https-api',
    upstreamOrigin: 'https://api.openai.com',
    headerName: 'Authorization',
    headerPrefix: 'Bearer ',
    allowedPaths: ['/v1/models', '/v1/responses'],
    readOnly: false,
    allowedMethods: ['GET', 'POST'],
    requireApproval: true,
    maxCalls: 20,
  },
  anthropic: {
    label: 'Anthropic API proxy',
    upstreamKind: 'https-api',
    upstreamOrigin: 'https://api.anthropic.com',
    headerName: 'x-api-key',
    headerPrefix: '',
    staticHeaders: { 'anthropic-version': '2023-06-01' },
    allowedPaths: ['/v1/messages'],
    readOnly: false,
    allowedMethods: ['GET', 'POST'],
    requireApproval: true,
    maxCalls: 20,
  },
  stripe: {
    label: 'Stripe read-only proxy',
    upstreamKind: 'https-api',
    upstreamOrigin: 'https://api.stripe.com',
    headerName: 'Authorization',
    headerPrefix: 'Bearer ',
    allowedPaths: ['/v1/customers/*', '/v1/invoices/*'],
    readOnly: true,
    requireApproval: true,
    maxCalls: 15,
  },
  github: {
    label: 'GitHub API proxy',
    upstreamKind: 'https-api',
    upstreamOrigin: 'https://api.github.com',
    headerName: 'Authorization',
    headerPrefix: 'Bearer ',
    staticHeaders: {
      'X-GitHub-Api-Version': '2022-11-28',
      Accept: 'application/vnd.github+json',
    },
    allowedPaths: ['/repos/*', '/user'],
    readOnly: true,
    requireApproval: true,
    maxCalls: 15,
  },
  npm: {
    label: 'npm registry proxy',
    upstreamKind: 'https-api',
    upstreamOrigin: 'https://registry.npmjs.org',
    headerName: 'Authorization',
    headerPrefix: 'Bearer ',
    allowedPaths: ['/@keyrook/*'],
    readOnly: true,
    requireApproval: false,
    maxCalls: 10,
  },
  echo: {
    label: 'Customer API test proxy',
    upstreamKind: 'builtin-echo',
    headerName: 'Authorization',
    headerPrefix: 'Bearer ',
    allowedPaths: ['/v1/customers/*'],
    readOnly: true,
    requireApproval: true,
    maxCalls: 10,
  },
};

if (!cmd || cmd === '-h' || cmd === '--help') {
  printHelp();
  process.exit(0);
}

if (cmd === 'create') {
  const serverBase = (
    getFlagValue(args, '--server') || 'https://cryptgate.keyrook-labs.workers.dev'
  ).replace(/\/+$/, '');
  const presetName = getFlagValue(args, '--preset')?.toLowerCase();
  const preset = presetName ? CREATE_PRESETS[presetName] : undefined;
  if (presetName && !preset) {
    console.error(
      `[cryptgate] Unknown preset "${presetName}". Valid presets: ${Object.keys(CREATE_PRESETS).join(', ')}`,
    );
    process.exit(2);
  }

  const upstreamArg = getFlagValue(args, '--upstream');
  const pathsArg = getFlagValue(args, '--paths');
  const secretEnv = getFlagValue(args, '--secret-env');
  const headerArg = getFlagValue(args, '--header');
  const prefixArg = getFlagValue(args, '--prefix');
  const ttlArg = getFlagValue(args, '--ttl');
  const maxCallsArg = getFlagValue(args, '--max-calls');
  const labelArg = getFlagValue(args, '--label');
  const methodsArg = getFlagValue(args, '--methods');
  const webhookArg = getFlagValue(args, '--webhook');
  const writeMode = args.includes('--write') || Boolean(methodsArg);
  const autoApprove = args.includes('--auto-approve');
  const jsonOutput = args.includes('--json');

  let secretValue;
  if (secretEnv) {
    const val = process.env[secretEnv];
    if (!val || !val.trim()) {
      console.error(`[cryptgate] Environment variable ${secretEnv} is not set or empty.`);
      process.exit(2);
    }
    secretValue = val.trim();
  }

  const upstreamKind = upstreamArg
    ? 'https-api'
    : preset?.upstreamKind ?? 'builtin-echo';
  const upstreamOrigin = upstreamArg || preset?.upstreamOrigin;
  const allowedPaths = pathsArg
    ? pathsArg
        .split(',')
        .map((p) => p.trim())
        .filter(Boolean)
    : preset?.allowedPaths ?? ['/v1/customers/*'];

  const allowedMethods = methodsArg
    ? methodsArg
        .split(',')
        .map((m) => m.trim().toUpperCase())
        .filter(Boolean)
    : preset?.allowedMethods;

  const payload = {
    label: labelArg || preset?.label || (upstreamOrigin ? `Proxy (${upstreamOrigin})` : 'Temporary proxy'),
    upstreamKind,
    upstreamOrigin: upstreamKind === 'https-api' ? upstreamOrigin : undefined,
    secretValue,
    headerName: headerArg ?? preset?.headerName ?? 'Authorization',
    headerPrefix: prefixArg ?? preset?.headerPrefix ?? 'Bearer ',
    staticHeaders: preset?.staticHeaders,
    allowedPaths,
    readOnly: writeMode ? false : preset?.readOnly ?? true,
    allowedMethods,
    webhookUrl: webhookArg || undefined,
    maxCalls: maxCallsArg ? Number(maxCallsArg) || 10 : preset?.maxCalls ?? 10,
    ttlMinutes: ttlArg ? Number(ttlArg) || 15 : 15,
    requireApproval: autoApprove ? false : preset?.requireApproval ?? true,
  };

  const res = await fetch(`${serverBase}/api/gates`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  const data = await res.json();
  if (!res.ok) {
    console.error(`[cryptgate] Failed to create proxy (HTTP ${res.status}): ${data.error || JSON.stringify(data)}`);
    process.exit(1);
  }

  const proxyBase = `${serverBase}/g/${data.id}`;
  const mcpUrl = `${proxyBase}/mcp`;
  const manageUrl = `${serverBase}/#gate=${encodeURIComponent(data.id)}&op=${encodeURIComponent(data.operatorToken)}`;

  if (jsonOutput) {
    console.log(
      JSON.stringify(
        {
          id: data.id,
          proxyBase,
          mcpUrl,
          manageUrl,
          operatorToken: data.operatorToken,
          upstreamOrigin: data.upstreamOrigin,
          allowedPaths: data.allowedPaths,
          readOnly: data.readOnly,
          maxCalls: data.maxCalls,
          expiresAt: new Date(data.expiresAt).toISOString(),
        },
        null,
        2,
      ),
    );
    process.exit(0);
  }

  console.log(`[cryptgate] Created proxy ${data.id} (${data.label})`);
  console.log(`  Upstream:    ${data.upstreamOrigin}`);
  console.log(`  Paths:       ${data.allowedPaths.join(', ')} (${data.readOnly ? 'read-only' : 'read-write'}, ${data.requireApproval ? 'manual approval' : 'auto'})`);
  console.log(`  Quota / TTL: ${data.maxCalls} calls, expires ${new Date(data.expiresAt).toISOString()}`);
  console.log(`  Proxy URL:   ${proxyBase}`);
  console.log(`  MCP URL:     ${mcpUrl}`);
  console.log(`  Manage link: ${manageUrl}`);
  console.log('');
  console.log('Approve in terminal:');
  console.log(`  CRYPTGATE_OPERATOR_TOKEN="${data.operatorToken}" cryptgate watch ${data.id}${serverBase !== 'https://cryptgate.keyrook-labs.workers.dev' ? ` --server ${serverBase}` : ''}`);
  console.log('');
  console.log('Claude Code:');
  console.log(`  claude mcp add --transport http cryptgate-${data.id.slice(-4)} "${mcpUrl}"`);
  console.log('');
  console.log('Add to .kiro/settings/mcp.json:');
  console.log(
    JSON.stringify(
      {
        mcpServers: {
          [`cryptgate-${data.id.slice(-4)}`]: {
            type: 'http',
            url: mcpUrl,
          },
        },
      },
      null,
      2,
    ),
  );
  process.exit(0);
}

if (cmd === 'revoke') {
  const gateId = args.find((a) => !a.startsWith('--'));
  const token = getFlagValue(args, '--token') || process.env.CRYPTGATE_OPERATOR_TOKEN;
  const serverBase = (
    getFlagValue(args, '--server') || 'https://cryptgate.keyrook-labs.workers.dev'
  ).replace(/\/+$/, '');
  if (!gateId || !token) {
    console.error('[cryptgate] Usage: cryptgate revoke <gateId> --token <operatorToken> [--server <url>]');
    process.exit(2);
  }
  const res = await fetch(`${serverBase}/api/gates/${encodeURIComponent(gateId)}/revoke`, {
    method: 'POST',
    headers: { 'X-CryptGate-Operator-Token': token },
  });
  const data = await res.json();
  if (!res.ok) {
    console.error(`[cryptgate] Revoke failed (HTTP ${res.status}): ${data.error || JSON.stringify(data)}`);
    process.exit(1);
  }
  console.log(`[cryptgate] Revoked ${gateId} (stored key deleted, future calls return HTTP 410).`);
  process.exit(0);
}

if (cmd === 'rotate') {
  const gateId = args.find((a) => !a.startsWith('--'));
  const token = getFlagValue(args, '--token') || process.env.CRYPTGATE_OPERATOR_TOKEN;
  const secretEnv = getFlagValue(args, '--secret-env');
  const clearSecret = args.includes('--clear');
  const serverBase = (
    getFlagValue(args, '--server') || 'https://cryptgate.keyrook-labs.workers.dev'
  ).replace(/\/+$/, '');
  if (!gateId || !token || (!secretEnv && !clearSecret)) {
    console.error('[cryptgate] Usage: cryptgate rotate <gateId> --secret-env <ENV_VAR> --token <operatorToken> [--server <url>]');
    console.error('            Or pass --clear to remove the stored secret.');
    process.exit(2);
  }
  let nextSecret = '';
  if (!clearSecret && secretEnv) {
    const val = process.env[secretEnv];
    if (!val || !val.trim()) {
      console.error(`[cryptgate] Environment variable ${secretEnv} is not set or empty.`);
      process.exit(2);
    }
    nextSecret = val.trim();
  }
  const res = await fetch(`${serverBase}/api/gates/${encodeURIComponent(gateId)}`, {
    method: 'PATCH',
    headers: {
      'Content-Type': 'application/json',
      'X-CryptGate-Operator-Token': token,
    },
    body: JSON.stringify({ secretValue: nextSecret }),
  });
  const data = await res.json();
  if (!res.ok) {
    console.error(`[cryptgate] Rotate failed (HTTP ${res.status}): ${data.error || JSON.stringify(data)}`);
    process.exit(1);
  }
  console.log(
    clearSecret
      ? `[cryptgate] Cleared stored API key on ${gateId} (proxy URL unchanged).`
      : `[cryptgate] Rotated stored API key on ${gateId} (encrypted at rest, proxy URL unchanged).`,
  );
  process.exit(0);
}

if (cmd === 'extend') {
  const gateId = args.find((a) => !a.startsWith('--'));
  const token = getFlagValue(args, '--token') || process.env.CRYPTGATE_OPERATOR_TOKEN;
  const minutes = Number(getFlagValue(args, '--minutes') || '15') || 15;
  const serverBase = (
    getFlagValue(args, '--server') || 'https://cryptgate.keyrook-labs.workers.dev'
  ).replace(/\/+$/, '');
  if (!gateId || !token) {
    console.error('[cryptgate] Usage: cryptgate extend <gateId> [--minutes 15] --token <operatorToken> [--server <url>]');
    process.exit(2);
  }
  const res = await fetch(`${serverBase}/api/gates/${encodeURIComponent(gateId)}`, {
    method: 'PATCH',
    headers: {
      'Content-Type': 'application/json',
      'X-CryptGate-Operator-Token': token,
    },
    body: JSON.stringify({ extendMinutes: minutes }),
  });
  const data = await res.json();
  if (!res.ok) {
    console.error(`[cryptgate] Extend failed (HTTP ${res.status}): ${data.error || JSON.stringify(data)}`);
    process.exit(1);
  }
  console.log(
    `[cryptgate] Extended ${gateId} by +${minutes}m (now expires ${new Date(data.expiresAt).toISOString()}).`,
  );
  process.exit(0);
}

if (cmd === 'pause' || cmd === 'resume') {
  const gateId = args.find((a) => !a.startsWith('--'));
  const token = getFlagValue(args, '--token') || process.env.CRYPTGATE_OPERATOR_TOKEN;
  const serverBase = (
    getFlagValue(args, '--server') || 'https://cryptgate.keyrook-labs.workers.dev'
  ).replace(/\/+$/, '');
  if (!gateId || !token) {
    console.error(`[cryptgate] Usage: cryptgate ${cmd} <gateId> --token <operatorToken> [--server <url>]`);
    process.exit(2);
  }
  const paused = cmd === 'pause';
  const res = await fetch(`${serverBase}/api/gates/${encodeURIComponent(gateId)}`, {
    method: 'PATCH',
    headers: {
      'Content-Type': 'application/json',
      'X-CryptGate-Operator-Token': token,
    },
    body: JSON.stringify({ paused }),
  });
  const data = await res.json();
  if (!res.ok) {
    console.error(`[cryptgate] ${cmd} failed (HTTP ${res.status}): ${data.error || JSON.stringify(data)}`);
    process.exit(1);
  }
  console.log(
    paused
      ? `[cryptgate] Paused ${gateId} (incoming calls return HTTP 423 until resumed).`
      : `[cryptgate] Resumed ${gateId} (active, ${data.callsUsed}/${data.maxCalls} calls used).`,
  );
  process.exit(0);
}

if (cmd === 'watch') {
  const gateId = args.find((a) => !a.startsWith('--'));
  const token = getFlagValue(args, '--token') || process.env.CRYPTGATE_OPERATOR_TOKEN;
  const serverBase = (
    getFlagValue(args, '--server') || 'https://cryptgate.keyrook-labs.workers.dev'
  ).replace(/\/+$/, '');
  if (!gateId || !token) {
    console.error('[cryptgate] Usage: cryptgate watch <gateId> --token <operatorToken> [--server <url>]');
    console.error('            Or set CRYPTGATE_OPERATOR_TOKEN in your environment.');
    process.exit(2);
  }

  console.log(`[cryptgate] Watching ${gateId} on ${serverBase} (Ctrl+C to exit)...`);
  const seenEvents = new Set();
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  let stop = false;
  process.on('SIGINT', () => {
    stop = true;
    rl.close();
    console.log('\n[cryptgate] Stopped watching.');
    process.exit(0);
  });

  while (!stop) {
    try {
      const res = await fetch(`${serverBase}/api/gates/${encodeURIComponent(gateId)}`, {
        headers: { 'X-CryptGate-Operator-Token': token },
      });
      if (!res.ok) {
        const errBody = await res.text();
        console.error(`[cryptgate] Poll failed (HTTP ${res.status}): ${errBody}`);
        process.exit(1);
      }
      const snap = await res.json();

      // Print new traffic events in chronological order
      const freshEvents = [...(snap.events || [])].reverse().filter((ev) => !seenEvents.has(ev.id));
      for (const ev of freshEvents) {
        seenEvents.add(ev.id);
        const redNote = ev.totalRedactions > 0 ? ` (${ev.totalRedactions} redacted)` : '';
        console.log(
          `[${ev.timestamp}] ${ev.verdict.padEnd(8)} ${ev.httpStatus} ${ev.method} ${ev.path}${redNote} - ${ev.reasonCode}`,
        );
      }

      if (snap.revoked) {
        console.log(`[cryptgate] Proxy ${gateId} was revoked. Exiting.`);
        rl.close();
        process.exit(0);
      }
      if (snap.expiresAt <= Date.now()) {
        console.log(`[cryptgate] Proxy ${gateId} expired. Exiting.`);
        rl.close();
        process.exit(0);
      }

      // Prompt interactively for any pending approval ticket
      for (const ticket of snap.pendingApprovals || []) {
        const secsLeft = ticket.expiresAt
          ? Math.max(0, Math.ceil((ticket.expiresAt - Date.now()) / 1000))
          : 45;
        console.log('');
        console.log(`=== Approval required (${ticket.ticketId} · ${secsLeft}s left) ===`);
        console.log(`  Request: ${ticket.method} ${ticket.path}`);
        console.log(`  Reason:  ${ticket.reason}`);
        console.log(`  Caller:  ${ticket.clientAgent}`);
        if (ticket.bodyPreview) {
          console.log(`  Body:    ${ticket.bodyPreview}`);
        }
        const ans = (await rl.question('  [y] Approve once  [s] Approve 15m  [n] Deny (403) > '))
          .trim()
          .toLowerCase();
        const decision =
          ans === 's' || ans === 'session'
            ? 'approve-session'
            : ans === 'y' || ans === 'yes'
              ? 'approve'
              : 'deny';
        const decRes = await fetch(
          `${serverBase}/api/gates/${encodeURIComponent(gateId)}/approvals/${encodeURIComponent(ticket.ticketId)}`,
          {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              'X-CryptGate-Operator-Token': token,
            },
            body: JSON.stringify({ decision }),
          },
        );
        if (decRes.ok) {
          console.log(`  -> Sent decision: ${decision}`);
        } else {
          console.log(`  -> Ticket expired or already decided (HTTP ${decRes.status}).`);
        }
      }
    } catch (err) {
      if (!stop) {
        console.error(`[cryptgate] Poll error: ${err instanceof Error ? err.message : String(err)}`);
      }
    }
    await new Promise((r) => setTimeout(r, 900));
  }
  rl.close();
  process.exit(0);
}

if (cmd === 'serve') {
  const portFlag = args.indexOf('--port');
  const port = portFlag >= 0 ? Number(args[portFlag + 1]) || 4173 : 4173;
  const distDir = resolve(ROOT, 'web/dist');
  const manager = new LiveGateManager();
  const SERVER_SECRET = ['cg_selfhost_only', '9b7c5a3e1f2d', '+ServeVault/2026='].join('_');

  const MIME = {
    '.html': 'text/html; charset=utf-8',
    '.js': 'application/javascript; charset=utf-8',
    '.css': 'text/css; charset=utf-8',
    '.svg': 'image/svg+xml',
    '.png': 'image/png',
    '.ico': 'image/x-icon',
    '.txt': 'text/plain; charset=utf-8',
    '.json': 'application/json; charset=utf-8',
  };

  const readReqBody = async (req) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    return Buffer.concat(chunks).toString('utf8');
  };

  // Kiro Crew's dashboard runs on another loopback port and its CSP only lets app pages
  // connect to loopback, so the Crew panel talks to this server cross-origin. Allow CORS
  // on /api/* for loopback origins only; any public website stays blocked by the browser.
  const LOOPBACK_ORIGIN = /^https?:\/\/(?:localhost|127\.0\.0\.1|\[::1\]|[a-z0-9-]+\.localhost)(?::\d{1,5})?$/i;

  const server = http.createServer(async (req, res) => {
    const rawUrl = req.url || '/';
    const method = (req.method || 'GET').toUpperCase();

    const origin = typeof req.headers.origin === 'string' ? req.headers.origin : '';
    if (rawUrl.startsWith('/api/') && LOOPBACK_ORIGIN.test(origin)) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Vary', 'Origin');
      if (method === 'OPTIONS') {
        res.writeHead(204, {
          'Access-Control-Allow-Methods': 'GET, POST, PATCH, OPTIONS',
          'Access-Control-Allow-Headers':
            'Content-Type, X-CryptGate-Operator-Token, X-CryptGate-Operator-Tokens',
          'Access-Control-Max-Age': '600',
        });
        res.end();
        return;
      }
    }

    if (rawUrl === '/api/health' && method === 'GET') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, service: 'cryptgate', runtime: 'node-self-hosted', version: '1.0.0' }));
      return;
    }

    if (rawUrl === '/api/gate' && method === 'POST') {
      const body = JSON.parse((await readReqBody(req)) || '{}');
      const r = await handleServerGateRequest(body, SERVER_SECRET, 'node-server-bridge');
      res.writeHead(r.status, r.headers);
      res.end(JSON.stringify(r.payload, null, 2));
      return;
    }

    const getHeader = (name) => {
      const val = req.headers[name.toLowerCase()];
      return typeof val === 'string' ? val : Array.isArray(val) ? val.join(', ') : '';
    };

    const checkOp = (gateId) => {
      const auth = manager.verifyOperator(gateId, getHeader('x-cryptgate-operator-token'));
      if (auth === 'not_found') {
        res.writeHead(404, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'GATE_NOT_FOUND' }));
        return false;
      }
      if (auth === 'unauthorized') {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'OPERATOR_AUTH_REQUIRED' }));
        return false;
      }
      return true;
    };

    if (rawUrl === '/api/gates' && method === 'GET') {
      const tokens = getHeader('x-cryptgate-operator-tokens')
        .split(',')
        .map((t) => t.trim())
        .filter(Boolean);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ gates: manager.listSnapshotsForTokens(tokens) }, null, 2));
      return;
    }

    if (rawUrl === '/api/gates' && method === 'POST') {
      try {
        const created = manager.createGate(JSON.parse((await readReqBody(req)) || '{}'));
        res.writeHead(201, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(created, null, 2));
      } catch (err) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: err instanceof Error ? err.message : 'Invalid gate' }));
      }
      return;
    }

    const appM = rawUrl.match(/^\/api\/gates\/([^/?]+)\/approvals\/([^/?]+)$/);
    if (appM && method === 'POST') {
      if (!checkOp(appM[1])) return;
      const body = JSON.parse((await readReqBody(req)) || '{}');
      const decision =
        body.decision === 'approve-session'
          ? 'approve-session'
          : body.decision === 'approve'
            ? 'approve'
            : 'deny';
      const ok = manager.decideApproval(appM[1], appM[2], decision);
      res.writeHead(ok ? 200 : 404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(ok ? { ok: true, gate: manager.getSnapshot(appM[1]) } : { error: 'Not found' }));
      return;
    }

    const revM = rawUrl.match(/^\/api\/gates\/([^/?]+)\/revoke$/);
    if (revM && method === 'POST') {
      if (!checkOp(revM[1])) return;
      const snap = manager.revokeGate(revM[1]);
      res.writeHead(snap ? 200 : 404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(snap ?? { error: 'Not found' }));
      return;
    }

    const whTestM = rawUrl.match(/^\/api\/gates\/([^/?]+)\/webhook-test$/);
    if (whTestM && method === 'POST') {
      if (!checkOp(whTestM[1])) return;
      const result = await manager.testWebhook(whTestM[1]);
      res.writeHead(result.ok ? 200 : 400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(result, null, 2));
      return;
    }

    const recM = rawUrl.match(/^\/api\/gates\/([^/?]+)\/receipt$/);
    if (recM && method === 'GET') {
      if (!checkOp(recM[1])) return;
      const receipt = await manager.exportSignedReceipt(recM[1]);
      res.writeHead(receipt ? 200 : 404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(receipt ?? { error: 'Not found' }, null, 2));
      return;
    }

    const getM = rawUrl.match(/^\/api\/gates\/([^/?]+)$/);
    if (getM && method === 'GET') {
      if (!checkOp(getM[1])) return;
      const snap = manager.getSnapshot(getM[1]);
      res.writeHead(snap ? 200 : 404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(snap ?? { error: 'Not found' }));
      return;
    }

    if (getM && method === 'PATCH') {
      if (!checkOp(getM[1])) return;
      try {
        const patch = JSON.parse((await readReqBody(req)) || '{}');
        const snap = manager.updateGatePolicy(getM[1], {
          paused: typeof patch.paused === 'boolean' ? patch.paused : undefined,
          allowedPaths: Array.isArray(patch.allowedPaths)
            ? patch.allowedPaths.map((p) => String(p))
            : undefined,
          readOnly: typeof patch.readOnly === 'boolean' ? patch.readOnly : undefined,
          allowedMethods: Array.isArray(patch.allowedMethods)
            ? patch.allowedMethods.map((m) => String(m).toUpperCase())
            : undefined,
          requireApproval:
            typeof patch.requireApproval === 'boolean' ? patch.requireApproval : undefined,
          maxCalls: typeof patch.maxCalls === 'number' ? patch.maxCalls : undefined,
          extendMinutes: typeof patch.extendMinutes === 'number' ? patch.extendMinutes : undefined,
          staticHeaders:
            patch.staticHeaders && typeof patch.staticHeaders === 'object' && !Array.isArray(patch.staticHeaders)
              ? patch.staticHeaders
              : undefined,
          secretValue: typeof patch.secretValue === 'string' ? patch.secretValue : undefined,
          webhookUrl: typeof patch.webhookUrl === 'string' ? patch.webhookUrl : undefined,
          clearSessionApproval:
            typeof patch.clearSessionApproval === 'boolean'
              ? patch.clearSessionApproval
              : undefined,
        });
        res.writeHead(snap ? 200 : 404, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(snap ?? { error: 'Not found' }));
      } catch (err) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: err instanceof Error ? err.message : 'Invalid patch' }));
      }
      return;
    }

    const mcpM = rawUrl.match(/^\/g\/([^/?]+)\/mcp$/);
    if (mcpM && method === 'POST') {
      const headers = {};
      for (const [k, v] of Object.entries(req.headers)) if (typeof v === 'string') headers[k] = v;
      const r = await manager.handleMcpCall(mcpM[1], await readReqBody(req), headers);
      res.writeHead(r.status, r.headers);
      res.end(r.body);
      return;
    }

    const proxyM = rawUrl.match(/^\/g\/([^/?]+)(\/.*)?$/);
    if (proxyM) {
      const headers = {};
      for (const [k, v] of Object.entries(req.headers)) if (typeof v === 'string') headers[k] = v;
      const body = method === 'GET' || method === 'HEAD' ? undefined : await readReqBody(req);
      const r = await manager.handleProxyCall(proxyM[1], {
        method,
        rawPathAndQuery: proxyM[2] || '/',
        headers,
        body,
      });
      res.writeHead(r.status, r.headers);
      res.end(r.body);
      return;
    }

    const cleanPath = rawUrl.split('?')[0];
    const targetFile = join(distDir, cleanPath === '/' ? 'index.html' : cleanPath);
    const resolved = targetFile.startsWith(distDir) && existsSync(targetFile) && statSync(targetFile).isFile()
      ? targetFile
      : join(distDir, 'index.html');
    if (!existsSync(resolved)) {
      res.writeHead(404, { 'Content-Type': 'text/plain' });
      res.end('Run `npm run build` first so web/dist exists.');
      return;
    }
    res.writeHead(200, { 'Content-Type': MIME[extname(resolved)] || 'application/octet-stream' });
    res.end(readFileSync(resolved));
  });

  server.listen(port, '127.0.0.1', () => {
    console.log(`[cryptgate] Self-hosted zero-secret server running at http://127.0.0.1:${port}`);
    console.log(`[cryptgate] Endpoints: /api/gates, /g/<id>/*, /g/<id>/mcp (bound strictly to 127.0.0.1)`);
  });
  await new Promise(() => {});
} else if (cmd === 'verify-audit') {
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
  const asJson = args.includes('--json');
  const asSarif = args.includes('--sarif');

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
  if (asSarif) {
    console.log(JSON.stringify(exportScanReportSarif(report, target), null, 2));
    process.exit(report.findings.length > 0 ? 1 : 0);
  }
  if (asJson) {
    console.log(JSON.stringify(report, null, 2));
    process.exit(report.findings.length > 0 ? 1 : 0);
  }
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
