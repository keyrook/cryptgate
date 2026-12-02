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
import { spawnSync } from 'node:child_process';
import { extname, join, resolve } from 'node:path';
import {
  LiveGateManager,
  handleServerGateRequest,
  sanitizeEnvText,
  scanTextForSecrets,
  verifySignedReceipt,
} from '../packages/engine/dist/index.js';

const ROOT = resolve(new URL('..', import.meta.url).pathname);
const [cmd, ...args] = process.argv.slice(2);

function printHelp() {
  console.log(`cryptgate — Zero-Secret Containment CLI for Kiro Crew

Usage:
  cryptgate serve [--port 4173]           Run standalone self-hosted CryptGate UI + /g/:id/* + /g/:id/mcp server on 127.0.0.1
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
    '.json': 'application/json; charset=utf-8',
  };

  const readReqBody = async (req) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    return Buffer.concat(chunks).toString('utf8');
  };

  const server = http.createServer(async (req, res) => {
    const rawUrl = req.url || '/';
    const method = (req.method || 'GET').toUpperCase();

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
