/**
 * Cloudflare Worker + Durable Object (`GateCoordinator`) entry point.
 *
 * Guarantees strongly-consistent state across global edge requests for:
 *   - POST /api/gate                         (stateless server-isolated verification)
 *   - GET/POST /api/gates                    (mint & list disposable scoped gates)
 *   - GET /api/gates/:id                     (poll gate state, pending approvals, traffic)
 *   - POST /api/gates/:id/approvals/:ticket  (unblock paused live HTTP / MCP calls!)
 *   - POST /api/gates/:id/revoke             (instant 410 GATE_REVOKED)
 *   - POST /g/:id/mcp                        (live Streamable HTTP MCP 2025-03-26 server)
 *   - ALL  /g/:id/*                          (live SSRF-guarded zero-secret HTTP proxy)
 *   - Static web/dist/* assets via env.ASSETS
 */
import {
  LiveGateManager,
  handleServerGateRequest,
  type CreateLiveGateInput,
  type HttpMethod,
  type ServerGateRequestBody,
} from '../../packages/engine/src/index.js';

interface DurableObjectStubLike {
  fetch(request: Request): Promise<Response>;
}

interface DurableObjectNamespaceLike {
  idFromName(name: string): unknown;
  get(id: unknown): DurableObjectStubLike;
}

interface FetcherLike {
  fetch(request: Request): Promise<Response>;
}

export interface WorkerEnv {
  GATE_COORDINATOR: DurableObjectNamespaceLike;
  ASSETS: FetcherLike;
  CRYPTGATE_DEMO_SECRET?: string;
}

function corsHeaders(): Record<string, string> {
  return {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, POST, PUT, PATCH, DELETE, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Accept, Mcp-Session-Id, MCP-Protocol-Version, X-CryptGate-Reason',
  };
}

function jsonResponse(status: number, data: unknown): Response {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      'Content-Type': 'application/json',
      'Cache-Control': 'no-store',
      ...corsHeaders(),
    },
  });
}

/**
 * Strongly-consistent Cloudflare Durable Object hosting live disposable gates
 * and holding real blocking HTTP / MCP approval promises across requests.
 */
export class GateCoordinator {
  private manager = new LiveGateManager();

  constructor(_ctx?: unknown, _env?: WorkerEnv) {}

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method.toUpperCase() as HttpMethod;

    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders() });
    }

    // 1. Live Gate Management API
    if (path === '/api/gates' && method === 'GET') {
      return jsonResponse(200, { gates: this.manager.listSnapshots() });
    }
    if (path === '/api/gates' && method === 'POST') {
      try {
        const input = (await request.json()) as CreateLiveGateInput;
        return jsonResponse(201, this.manager.createGate(input));
      } catch (err) {
        return jsonResponse(400, { error: err instanceof Error ? err.message : 'Invalid gate config' });
      }
    }

    const appMatch = path.match(/^\/api\/gates\/([^/]+)\/approvals\/([^/]+)$/);
    if (appMatch && method === 'POST') {
      const body = (await request.json().catch(() => ({}))) as { decision?: 'approve' | 'deny' };
      const ok = this.manager.decideApproval(
        appMatch[1]!,
        appMatch[2]!,
        body.decision === 'approve' ? 'approve' : 'deny',
      );
      if (!ok) return jsonResponse(404, { error: 'Approval ticket not found or already decided.' });
      return jsonResponse(200, { ok: true, gate: this.manager.getSnapshot(appMatch[1]!) });
    }

    const revMatch = path.match(/^\/api\/gates\/([^/]+)\/revoke$/);
    if (revMatch && method === 'POST') {
      const snap = this.manager.revokeGate(revMatch[1]!);
      return snap ? jsonResponse(200, snap) : jsonResponse(404, { error: 'Gate not found' });
    }

    const getMatch = path.match(/^\/api\/gates\/([^/]+)$/);
    if (getMatch && method === 'GET') {
      const snap = this.manager.getSnapshot(getMatch[1]!);
      return snap ? jsonResponse(200, snap) : jsonResponse(404, { error: 'Gate not found' });
    }

    // 2. Live Disposable Streamable HTTP MCP Endpoint (`/g/:id/mcp`)
    const mcpMatch = path.match(/^\/g\/([^/]+)\/mcp$/);
    if (mcpMatch) {
      if (method === 'GET') {
        return new Response(null, {
          status: 405,
          headers: { Allow: 'POST, DELETE, OPTIONS', ...corsHeaders() },
        });
      }
      if (method === 'DELETE') {
        return new Response(null, { status: 204, headers: corsHeaders() });
      }
      if (method === 'POST') {
        const headers: Record<string, string> = {};
        request.headers.forEach((v, k) => {
          headers[k] = v;
        });
        const rawBody = await request.text();
        const result = await this.manager.handleMcpCall(mcpMatch[1]!, rawBody, headers);
        return new Response(result.body, {
          status: result.status,
          headers: { ...corsHeaders(), ...result.headers },
        });
      }
    }

    // 3. Live Zero-Secret HTTP Proxy Endpoint (`/g/:id/*`)
    const proxyMatch = path.match(/^\/g\/([^/]+)(\/.*)?$/);
    if (proxyMatch) {
      const headers: Record<string, string> = {};
      request.headers.forEach((v, k) => {
        headers[k] = v;
      });
      const body = method === 'GET' || method === 'HEAD' ? undefined : await request.text();
      const result = await this.manager.handleProxyCall(proxyMatch[1]!, {
        method,
        rawPathAndQuery: `${proxyMatch[2] || '/'}${url.search}`,
        headers,
        body,
      });
      return new Response(result.body, {
        status: result.status,
        headers: { ...corsHeaders(), ...result.headers },
      });
    }

    return jsonResponse(404, { error: 'Route not handled by GateCoordinator' });
  }
}

export default {
  async fetch(request: Request, env: WorkerEnv): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname;

    // Stateless server-isolated proof (`POST /api/gate`)
    if (path === '/api/gate' && request.method === 'POST') {
      let body: ServerGateRequestBody;
      try {
        body = (await request.json()) as ServerGateRequestBody;
      } catch {
        return jsonResponse(400, { error: 'Invalid JSON request body' });
      }
      const serverSecret =
        env.CRYPTGATE_DEMO_SECRET ||
        ['cg_edge_isolated_only', '8f4c2a9e1b7d', '+EdgeVault/2026='].join('_');
      const result = await handleServerGateRequest(body, serverSecret, 'cloudflare-pages-edge');
      return new Response(JSON.stringify(result.payload, null, 2), {
        status: result.status,
        headers: result.headers,
      });
    }

    // Route all stateful Live Gate & MCP proxy calls to strongly-consistent Durable Object
    if (path.startsWith('/api/gates') || path.startsWith('/g/')) {
      const id = env.GATE_COORDINATOR.idFromName('cryptgate-coordinator-v1');
      const stub = env.GATE_COORDINATOR.get(id);
      return stub.fetch(request);
    }

    // Serve static web/dist assets
    return env.ASSETS.fetch(request);
  },
};
