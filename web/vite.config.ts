import { defineConfig, type Connect } from 'vite';
import react from '@vitejs/plugin-react';
import { resolve } from 'node:path';
import {
  LiveGateManager,
  handleServerGateRequest,
  type CreateLiveGateInput,
  type HttpMethod,
  type ServerGateRequestBody,
} from '../packages/engine/src/index.js';

const sharedLiveGates = new LiveGateManager();

async function readBody(req: Connect.IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  return Buffer.concat(chunks).toString('utf8');
}

function sendJson(res: { statusCode: number; setHeader: (k: string, v: string) => void; end: (b?: string) => void }, status: number, data: unknown): void {
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Cache-Control', 'no-store');
  res.end(JSON.stringify(data, null, 2));
}

/**
 * Local Node server middleware powering:
 * - POST /api/gate                            (stateless server-isolated scenario proof)
 * - POST /api/gates                           (mint a live disposable scoped proxy gate)
 * - GET  /api/gates                           (list live gates — secrets never returned)
 * - GET  /api/gates/:id                       (poll gate status, pending approvals, traffic)
 * - POST /api/gates/:id/revoke                (instant kill-switch for gate)
 * - POST /api/gates/:id/approvals/:ticketId   (approve or deny a paused live HTTP call)
 * - ALL  /g/:id/*                             (real zero-secret HTTP proxy endpoint!)
 */
function cryptGateServerMiddleware(): Connect.NextHandleFunction {
  const SERVER_ONLY_SECRET = [
    'cg_srv_isolated_only',
    '5e9a1c3f7b2d',
    '+LocalVault/2026=',
  ].join('_');

  return async (req, res, next) => {
    const rawUrl = req.url || '/';
    const method = (req.method || 'GET').toUpperCase() as HttpMethod;

    // 1. Stateless Arena server-isolated verification (`POST /api/gate`)
    if (rawUrl === '/api/gate' && method === 'POST') {
      try {
        const body = JSON.parse((await readBody(req)) || '{}') as ServerGateRequestBody;
        const result = await handleServerGateRequest(body, SERVER_ONLY_SECRET, 'node-server-bridge');
        res.statusCode = result.status;
        for (const [k, v] of Object.entries(result.headers)) res.setHeader(k, v);
        res.end(JSON.stringify(result.payload, null, 2));
      } catch (err) {
        sendJson(res, 400, { error: err instanceof Error ? err.message : 'Bad request' });
      }
      return;
    }

    // 2. Live Disposable Gate Management API (`/api/gates...`, operator-token protected)
    const getHeader = (name: string): string => {
      const val = req.headers[name.toLowerCase()];
      if (typeof val === 'string') return val;
      if (Array.isArray(val)) return val.join(', ');
      return '';
    };

    const enforceOperator = (gateId: string): boolean => {
      const auth = sharedLiveGates.verifyOperator(gateId, getHeader('x-cryptgate-operator-token'));
      if (auth === 'not_found') {
        sendJson(res, 404, { error: 'GATE_NOT_FOUND', message: 'Gate not found' });
        return false;
      }
      if (auth === 'unauthorized') {
        sendJson(res, 401, {
          error: 'OPERATOR_AUTH_REQUIRED',
          message: 'Valid X-CryptGate-Operator-Token required.',
        });
        return false;
      }
      return true;
    };

    if (rawUrl === '/api/gates' && method === 'GET') {
      const tokens = getHeader('x-cryptgate-operator-tokens')
        .split(',')
        .map((t) => t.trim())
        .filter(Boolean);
      sendJson(res, 200, { gates: sharedLiveGates.listSnapshotsForTokens(tokens) });
      return;
    }

    if (rawUrl === '/api/gates' && method === 'POST') {
      try {
        const input = JSON.parse((await readBody(req)) || '{}') as CreateLiveGateInput;
        const created = sharedLiveGates.createGate(input);
        sendJson(res, 201, created);
      } catch (err) {
        sendJson(res, 400, { error: err instanceof Error ? err.message : 'Invalid gate config' });
      }
      return;
    }

    const approvalMatch = rawUrl.match(/^\/api\/gates\/([^/?]+)\/approvals\/([^/?]+)$/);
    if (approvalMatch && method === 'POST') {
      if (!enforceOperator(approvalMatch[1]!)) return;
      try {
        const body = JSON.parse((await readBody(req)) || '{}') as {
          decision?: 'approve' | 'approve-session' | 'deny';
        };
        const decision =
          body.decision === 'approve-session'
            ? 'approve-session'
            : body.decision === 'approve'
              ? 'approve'
              : 'deny';
        const ok = sharedLiveGates.decideApproval(approvalMatch[1]!, approvalMatch[2]!, decision);
        if (!ok) {
          sendJson(res, 404, { error: 'Pending approval ticket not found or already decided.' });
          return;
        }
        sendJson(res, 200, { ok: true, gate: sharedLiveGates.getSnapshot(approvalMatch[1]!) });
      } catch (err) {
        sendJson(res, 400, { error: err instanceof Error ? err.message : 'Bad approval payload' });
      }
      return;
    }

    const revokeMatch = rawUrl.match(/^\/api\/gates\/([^/?]+)\/revoke$/);
    if (revokeMatch && method === 'POST') {
      if (!enforceOperator(revokeMatch[1]!)) return;
      const updated = sharedLiveGates.revokeGate(revokeMatch[1]!);
      if (!updated) {
        sendJson(res, 404, { error: 'Gate not found' });
        return;
      }
      sendJson(res, 200, updated);
      return;
    }

    const webhookTestMatch = rawUrl.match(/^\/api\/gates\/([^/?]+)\/webhook-test$/);
    if (webhookTestMatch && method === 'POST') {
      if (!enforceOperator(webhookTestMatch[1]!)) return;
      const result = await sharedLiveGates.testWebhook(webhookTestMatch[1]!);
      sendJson(res, result.ok ? 200 : 400, result);
      return;
    }

    const receiptMatch = rawUrl.match(/^\/api\/gates\/([^/?]+)\/receipt$/);
    if (receiptMatch && method === 'GET') {
      if (!enforceOperator(receiptMatch[1]!)) return;
      const receipt = await sharedLiveGates.exportSignedReceipt(receiptMatch[1]!);
      if (!receipt) {
        sendJson(res, 404, { error: 'Gate not found' });
        return;
      }
      sendJson(res, 200, receipt);
      return;
    }

    const getMatch = rawUrl.match(/^\/api\/gates\/([^/?]+)$/);
    if (getMatch && method === 'GET') {
      if (!enforceOperator(getMatch[1]!)) return;
      const snap = sharedLiveGates.getSnapshot(getMatch[1]!);
      if (!snap) {
        sendJson(res, 404, { error: 'Gate not found' });
        return;
      }
      sendJson(res, 200, snap);
      return;
    }

    if (getMatch && method === 'PATCH') {
      if (!enforceOperator(getMatch[1]!)) return;
      try {
        const patch = JSON.parse((await readBody(req)) || '{}') as Record<string, unknown>;
        const snap = sharedLiveGates.updateGatePolicy(getMatch[1]!, {
          paused: typeof patch.paused === 'boolean' ? patch.paused : undefined,
          allowedPaths: Array.isArray(patch.allowedPaths)
            ? patch.allowedPaths.map((p) => String(p))
            : undefined,
          readOnly: typeof patch.readOnly === 'boolean' ? patch.readOnly : undefined,
          allowedMethods: Array.isArray(patch.allowedMethods)
            ? (patch.allowedMethods.map((m) => String(m).toUpperCase()) as HttpMethod[])
            : undefined,
          requireApproval:
            typeof patch.requireApproval === 'boolean' ? patch.requireApproval : undefined,
          maxCalls: typeof patch.maxCalls === 'number' ? patch.maxCalls : undefined,
          extendMinutes: typeof patch.extendMinutes === 'number' ? patch.extendMinutes : undefined,
          staticHeaders:
            patch.staticHeaders && typeof patch.staticHeaders === 'object' && !Array.isArray(patch.staticHeaders)
              ? (patch.staticHeaders as Record<string, string>)
              : undefined,
          secretValue: typeof patch.secretValue === 'string' ? patch.secretValue : undefined,
          webhookUrl: typeof patch.webhookUrl === 'string' ? patch.webhookUrl : undefined,
          clearSessionApproval:
            typeof patch.clearSessionApproval === 'boolean'
              ? patch.clearSessionApproval
              : undefined,
        });
        if (!snap) {
          sendJson(res, 404, { error: 'Gate not found' });
          return;
        }
        sendJson(res, 200, snap);
      } catch (err) {
        sendJson(res, 400, { error: err instanceof Error ? err.message : 'Invalid policy patch' });
      }
      return;
    }

    // 3a. REAL LIVE DISPOSABLE MCP ENDPOINT (`/g/:gateId/mcp`)
    const mcpMatch = rawUrl.match(/^\/g\/([^/?]+)\/mcp$/);
    if (mcpMatch && method === 'POST') {
      const headers: Record<string, string> = {};
      for (const [k, v] of Object.entries(req.headers)) {
        if (typeof v === 'string') headers[k] = v;
        else if (Array.isArray(v)) headers[k] = v.join(', ');
      }
      const rawBody = await readBody(req);
      const result = await sharedLiveGates.handleMcpCall(mcpMatch[1]!, rawBody, headers);
      res.statusCode = result.status;
      for (const [k, v] of Object.entries(result.headers)) res.setHeader(k, v);
      res.end(result.body);
      return;
    }

    // 3b. REAL LIVE ZERO-SECRET PROXY ENDPOINT (`/g/:gateId/...`)
    const proxyMatch = rawUrl.match(/^\/g\/([^/?]+)(\/.*)?$/);
    if (proxyMatch) {
      const gateId = proxyMatch[1]!;
      const forwardPathAndQuery = proxyMatch[2] || '/';
      const headers: Record<string, string> = {};
      for (const [k, v] of Object.entries(req.headers)) {
        if (typeof v === 'string') headers[k] = v;
        else if (Array.isArray(v)) headers[k] = v.join(', ');
      }
      const body = method === 'GET' || method === 'HEAD' ? undefined : await readBody(req);
      const result = await sharedLiveGates.handleProxyCall(gateId, {
        method,
        rawPathAndQuery: forwardPathAndQuery,
        headers,
        body,
      });
      res.statusCode = result.status;
      for (const [k, v] of Object.entries(result.headers)) res.setHeader(k, v);
      res.end(result.body);
      return;
    }

    next();
  };
}

export default defineConfig({
  plugins: [
    react(),
    {
      name: 'cryptgate-server-gate-api',
      configureServer(server) {
        server.middlewares.use(cryptGateServerMiddleware());
      },
      configurePreviewServer(server) {
        server.middlewares.use(cryptGateServerMiddleware());
      },
    },
  ],
  resolve: {
    alias: {
      '@cryptgate/engine': resolve(__dirname, '../packages/engine/src/index.ts'),
    },
  },
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    sourcemap: false,
  },
});
