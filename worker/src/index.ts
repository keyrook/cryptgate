/**
 * Cloudflare Worker + SQLite-backed Durable Object (`GateCoordinator`) entry point.
 *
 * Guarantees strongly-consistent, crash/hibernation-resilient state across global edge requests for:
 *   - POST /api/gate                         (stateless server-isolated verification)
 *   - GET/POST /api/gates                    (mint & list operator-scoped disposable gates)
 *   - GET /api/gates/:id                     (poll gate state — requires X-CryptGate-Operator-Token)
 *   - GET /api/gates/:id/receipt             (export ECDSA P-256 signed audit receipt)
 *   - POST /api/gates/:id/approvals/:ticket  (unblock paused live HTTP / MCP calls — operator-authed)
 *   - POST /api/gates/:id/revoke             (instant 410 GATE_REVOKED — operator-authed)
 *   - POST /g/:id/mcp                        (live Streamable HTTP MCP 2025-03-26 server)
 *   - ALL  /g/:id/*                          (live SSRF-guarded zero-secret HTTP proxy)
 *   - Static web/dist/* assets via env.ASSETS
 */
import {
  LiveGateManager,
  handleServerGateRequest,
  type CreateLiveGateInput,
  type HttpMethod,
  type LiveGatePersistenceAdapter,
  type PersistedLiveGateRecord,
  type SerializedAuditKeypair,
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

export interface SqlStorageCursorLike {
  toArray(): Array<Record<string, unknown>>;
}

export interface SqlStorageLike {
  exec(query: string, ...bindings: unknown[]): SqlStorageCursorLike;
}

export interface DurableObjectStateLike {
  storage?: {
    sql?: SqlStorageLike;
  };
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
    'Access-Control-Allow-Headers':
      'Content-Type, Accept, Mcp-Session-Id, MCP-Protocol-Version, X-CryptGate-Reason, X-CryptGate-Operator-Token, X-CryptGate-Operator-Tokens',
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

function createSqliteAdapter(sql: SqlStorageLike): LiveGatePersistenceAdapter {
  sql.exec(
    `CREATE TABLE IF NOT EXISTS live_gates (
      id TEXT PRIMARY KEY,
      expires_at INTEGER NOT NULL,
      payload TEXT NOT NULL
    )`,
  );
  sql.exec(
    `CREATE TABLE IF NOT EXISTS coordinator_meta (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL
    )`,
  );

  return {
    loadAll(): PersistedLiveGateRecord[] {
      const rows = sql.exec('SELECT payload FROM live_gates').toArray();
      const records: PersistedLiveGateRecord[] = [];
      for (const row of rows) {
        if (typeof row.payload !== 'string') continue;
        try {
          records.push(JSON.parse(row.payload) as PersistedLiveGateRecord);
        } catch {
          // Skip corrupted rows safely
        }
      }
      return records;
    },
    saveGate(record: PersistedLiveGateRecord): void {
      sql.exec(
        'INSERT OR REPLACE INTO live_gates (id, expires_at, payload) VALUES (?, ?, ?)',
        record.id,
        record.expiresAt,
        JSON.stringify(record),
      );
    },
    deleteGate(gateId: string): void {
      sql.exec('DELETE FROM live_gates WHERE id = ?', gateId);
    },
    loadAuditKeypair(): SerializedAuditKeypair | null {
      const rows = sql
        .exec("SELECT value FROM coordinator_meta WHERE key = 'audit_keypair_jwk'")
        .toArray();
      const first = rows[0];
      if (!first || typeof first.value !== 'string') return null;
      try {
        return JSON.parse(first.value) as SerializedAuditKeypair;
      } catch {
        return null;
      }
    },
    saveAuditKeypair(pair: SerializedAuditKeypair): void {
      sql.exec(
        "INSERT OR REPLACE INTO coordinator_meta (key, value) VALUES ('audit_keypair_jwk', ?)",
        JSON.stringify(pair),
      );
    },
  };
}

/**
 * Strongly-consistent Cloudflare Durable Object hosting live disposable gates,
 * persisting state + ECDSA P-256 signing keys to Durable Object SQLite, and
 * holding real blocking HTTP / MCP approval promises across requests.
 */
export class GateCoordinator {
  private manager: LiveGateManager;

  constructor(ctx?: DurableObjectStateLike, _env?: WorkerEnv) {
    const persistence = ctx?.storage?.sql ? createSqliteAdapter(ctx.storage.sql) : undefined;
    this.manager = new LiveGateManager({ persistence });
  }

  private checkOperator(gateId: string, request: Request): Response | null {
    const token = request.headers.get('X-CryptGate-Operator-Token');
    const auth = this.manager.verifyOperator(gateId, token);
    if (auth === 'not_found') {
      return jsonResponse(404, { error: 'GATE_NOT_FOUND', message: 'Gate not found.' });
    }
    if (auth === 'unauthorized') {
      return jsonResponse(401, {
        error: 'OPERATOR_AUTH_REQUIRED',
        message: 'Valid X-CryptGate-Operator-Token required. Agents cannot self-approve or control gates.',
      });
    }
    return null;
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method.toUpperCase() as HttpMethod;

    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders() });
    }

    // 1. Live Gate Control Plane API (strictly scoped by per-gate operatorToken)
    if (path === '/api/gates' && method === 'GET') {
      const rawTokens = request.headers.get('X-CryptGate-Operator-Tokens') || '';
      const tokens = rawTokens
        .split(',')
        .map((t) => t.trim())
        .filter(Boolean);
      return jsonResponse(200, { gates: this.manager.listSnapshotsForTokens(tokens) });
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
      const authErr = this.checkOperator(appMatch[1]!, request);
      if (authErr) return authErr;
      const body = (await request.json().catch(() => ({}))) as {
        decision?: 'approve' | 'approve-session' | 'deny';
      };
      const decision =
        body.decision === 'approve-session'
          ? 'approve-session'
          : body.decision === 'approve'
            ? 'approve'
            : 'deny';
      const ok = this.manager.decideApproval(appMatch[1]!, appMatch[2]!, decision);
      if (!ok) return jsonResponse(404, { error: 'Approval ticket not found or already decided.' });
      return jsonResponse(200, { ok: true, gate: this.manager.getSnapshot(appMatch[1]!) });
    }

    const revMatch = path.match(/^\/api\/gates\/([^/]+)\/revoke$/);
    if (revMatch && method === 'POST') {
      const authErr = this.checkOperator(revMatch[1]!, request);
      if (authErr) return authErr;
      const snap = this.manager.revokeGate(revMatch[1]!);
      return snap ? jsonResponse(200, snap) : jsonResponse(404, { error: 'Gate not found' });
    }

    const receiptMatch = path.match(/^\/api\/gates\/([^/]+)\/receipt$/);
    if (receiptMatch && method === 'GET') {
      const authErr = this.checkOperator(receiptMatch[1]!, request);
      if (authErr) return authErr;
      const receipt = await this.manager.exportSignedReceipt(receiptMatch[1]!);
      return receipt ? jsonResponse(200, receipt) : jsonResponse(404, { error: 'Gate not found' });
    }

    const getMatch = path.match(/^\/api\/gates\/([^/]+)$/);
    if (getMatch && method === 'GET') {
      const authErr = this.checkOperator(getMatch[1]!, request);
      if (authErr) return authErr;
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
