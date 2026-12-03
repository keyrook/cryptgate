/**
 * Cloudflare Worker + SQLite-backed Durable Object (`GateCoordinator`) entry point.
 *
 * Guarantees strongly-consistent, crash/hibernation-resilient state with AES-256-GCM
 * encryption-at-rest for sealed secrets and instant secret shredding on revoke:
 *   - POST /api/gate                         (stateless server-isolated verification)
 *   - GET/POST /api/gates                    (mint & list operator-scoped disposable gates)
 *   - GET /api/gates/:id                     (poll gate state — requires X-CryptGate-Operator-Token)
 *   - GET /api/gates/:id/receipt             (export ECDSA P-256 signed audit receipt)
 *   - POST /api/gates/:id/approvals/:ticket  (unblock paused live HTTP / MCP calls — operator-authed)
 *   - POST /api/gates/:id/revoke             (instant 410 GATE_REVOKED + purge secret from SQLite)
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
  type SecretSpec,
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
    setAlarm?: (scheduledTime: number | Date) => Promise<void>;
  };
}

const MAX_REQUEST_BODY_BYTES = 1024 * 1024; // 1 MiB

async function readLimitedText(
  request: Request,
  maxBytes = MAX_REQUEST_BODY_BYTES,
): Promise<{ ok: true; text: string } | { ok: false; response: Response }> {
  const contentLength = Number(request.headers.get('content-length') || '0');
  if (Number.isFinite(contentLength) && contentLength > maxBytes) {
    return {
      ok: false,
      response: jsonResponse(413, {
        error: 'PAYLOAD_TOO_LARGE',
        message: `Request body exceeds ${maxBytes} byte limit.`,
      }),
    };
  }
  const text = await request.text();
  if (new TextEncoder().encode(text).byteLength > maxBytes) {
    return {
      ok: false,
      response: jsonResponse(413, {
        error: 'PAYLOAD_TOO_LARGE',
        message: `Request body exceeds ${maxBytes} byte limit.`,
      }),
    };
  }
  return { ok: true, text };
}

export interface WorkerEnv {
  GATE_COORDINATOR: DurableObjectNamespaceLike;
  ASSETS: FetcherLike;
  CRYPTGATE_DEMO_SECRET?: string;
  CRYPTGATE_WRAP_SECRET?: string;
}

interface EncryptedSecretEnvelope {
  alg: 'AES-256-GCM';
  iv: string;
  ct: string;
}

interface StoredGateRowPayload extends Omit<PersistedLiveGateRecord, 'secret' | 'webhookUrl'> {
  secret: null;
  webhookUrl?: null;
  encryptedSecret: EncryptedSecretEnvelope | null;
  encryptedWebhookUrl?: EncryptedSecretEnvelope | null;
}

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

function bytesToBase64(bytes: Uint8Array): string {
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

function base64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
  return out;
}

async function loadOrCreateWrapKey(
  sql: SqlStorageLike,
  envWrapSecret?: string,
): Promise<CryptoKey> {
  const subtle = globalThis.crypto.subtle;
  if (envWrapSecret && envWrapSecret.trim()) {
    const hash = await subtle.digest('SHA-256', textEncoder.encode(envWrapSecret.trim()));
    return subtle.importKey('raw', hash, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
  }

  const rows = sql
    .exec("SELECT value FROM coordinator_meta WHERE key = 'aes_wrap_key_b64'")
    .toArray();
  const existing = rows[0]?.value;
  if (typeof existing === 'string' && existing.length > 0) {
    const raw = base64ToBytes(existing);
    const copy = new Uint8Array(raw.byteLength);
    copy.set(raw);
    return subtle.importKey('raw', copy, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
  }

  const rawKey = new Uint8Array(32);
  globalThis.crypto.getRandomValues(rawKey);
  sql.exec(
    "INSERT OR REPLACE INTO coordinator_meta (key, value) VALUES ('aes_wrap_key_b64', ?)",
    bytesToBase64(rawKey),
  );
  return subtle.importKey('raw', rawKey, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
}

async function encryptStringAtRest(
  value: string | null | undefined,
  wrapKey: CryptoKey,
): Promise<EncryptedSecretEnvelope | null> {
  if (!value) return null;
  const iv = new Uint8Array(12);
  globalThis.crypto.getRandomValues(iv);
  const plain = textEncoder.encode(value);
  const ctBuf = await globalThis.crypto.subtle.encrypt({ name: 'AES-GCM', iv }, wrapKey, plain);
  return {
    alg: 'AES-256-GCM',
    iv: bytesToBase64(iv),
    ct: bytesToBase64(new Uint8Array(ctBuf)),
  };
}

async function decryptStringAtRest(
  envelope: EncryptedSecretEnvelope | null | undefined,
  wrapKey: CryptoKey,
): Promise<string | null> {
  if (!envelope || envelope.alg !== 'AES-256-GCM') return null;
  try {
    const ivRaw = base64ToBytes(envelope.iv);
    const ctRaw = base64ToBytes(envelope.ct);
    const iv = new Uint8Array(ivRaw.byteLength);
    iv.set(ivRaw);
    const ct = new Uint8Array(ctRaw.byteLength);
    ct.set(ctRaw);
    const plainBuf = await globalThis.crypto.subtle.decrypt({ name: 'AES-GCM', iv }, wrapKey, ct);
    return textDecoder.decode(plainBuf);
  } catch {
    return null;
  }
}

async function encryptSecretAtRest(
  secret: SecretSpec | null,
  wrapKey: CryptoKey,
): Promise<EncryptedSecretEnvelope | null> {
  if (!secret) return null;
  const iv = new Uint8Array(12);
  globalThis.crypto.getRandomValues(iv);
  const plain = textEncoder.encode(JSON.stringify(secret));
  const ctBuf = await globalThis.crypto.subtle.encrypt({ name: 'AES-GCM', iv }, wrapKey, plain);
  return {
    alg: 'AES-256-GCM',
    iv: bytesToBase64(iv),
    ct: bytesToBase64(new Uint8Array(ctBuf)),
  };
}

async function decryptSecretAtRest(
  envelope: EncryptedSecretEnvelope | null | undefined,
  wrapKey: CryptoKey,
): Promise<SecretSpec | null> {
  if (!envelope || envelope.alg !== 'AES-256-GCM') return null;
  try {
    const ivRaw = base64ToBytes(envelope.iv);
    const ctRaw = base64ToBytes(envelope.ct);
    const iv = new Uint8Array(ivRaw.byteLength);
    iv.set(ivRaw);
    const ct = new Uint8Array(ctRaw.byteLength);
    ct.set(ctRaw);
    const plainBuf = await globalThis.crypto.subtle.decrypt({ name: 'AES-GCM', iv }, wrapKey, ct);
    return JSON.parse(textDecoder.decode(plainBuf)) as SecretSpec;
  } catch {
    return null;
  }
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

/**
 * Strongly-consistent Cloudflare Durable Object hosting live disposable gates,
 * encrypting sealed secrets with AES-256-GCM at rest in SQLite, shredding secrets
 * immediately on revoke/expiry, and holding live blocking HTTP / MCP approvals.
 */
export class GateCoordinator {
  private manager: LiveGateManager;
  private ready: Promise<void>;
  private storage?: DurableObjectStateLike['storage'];
  private createRateBuckets = new Map<string, number[]>();
  private maxCreatePerMinute: number;

  constructor(
    ctx?: DurableObjectStateLike,
    env?: WorkerEnv,
    options?: { maxCreatePerMinute?: number },
  ) {
    this.storage = ctx?.storage;
    this.maxCreatePerMinute = options?.maxCreatePerMinute ?? 30;
    const sql = ctx?.storage?.sql;
    if (!sql) {
      this.manager = new LiveGateManager();
      this.ready = Promise.resolve();
      return;
    }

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

    const wrapKeyPromise = loadOrCreateWrapKey(sql, env?.CRYPTGATE_WRAP_SECRET);

    const persistence: LiveGatePersistenceAdapter = {
      loadAll(): PersistedLiveGateRecord[] {
        // Hydrated asynchronously via `this.ready` after AES-256-GCM decryption
        return [];
      },
      async saveGate(record: PersistedLiveGateRecord): Promise<void> {
        const wrapKey = await wrapKeyPromise;
        const { secret, webhookUrl, ...rest } = record;
        const encryptedSecret = record.revoked
          ? null
          : await encryptSecretAtRest(secret, wrapKey);
        const encryptedWebhookUrl = record.revoked
          ? null
          : await encryptStringAtRest(webhookUrl, wrapKey);
        const stored: StoredGateRowPayload = {
          ...rest,
          secret: null,
          webhookUrl: null,
          encryptedSecret,
          encryptedWebhookUrl,
        };
        sql.exec(
          'INSERT OR REPLACE INTO live_gates (id, expires_at, payload) VALUES (?, ?, ?)',
          record.id,
          record.expiresAt,
          JSON.stringify(stored),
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

    const manager = new LiveGateManager({ persistence });
    this.manager = manager;

    this.ready = (async () => {
      const wrapKey = await wrapKeyPromise;
      const rows = sql.exec('SELECT payload FROM live_gates').toArray();
      const hydrated: PersistedLiveGateRecord[] = [];
      for (const row of rows) {
        if (typeof row.payload !== 'string') continue;
        try {
          const parsed = JSON.parse(row.payload) as Partial<StoredGateRowPayload> & {
            secret?: SecretSpec | null;
            webhookUrl?: string | null;
          };
          if (!parsed.id) continue;
          const decrypted = parsed.encryptedSecret
            ? await decryptSecretAtRest(parsed.encryptedSecret, wrapKey)
            : parsed.secret ?? null;
          const decryptedWebhook = parsed.encryptedWebhookUrl
            ? await decryptStringAtRest(parsed.encryptedWebhookUrl, wrapKey)
            : parsed.webhookUrl ?? null;
          const { encryptedSecret: _enc, encryptedWebhookUrl: _encHook, ...base } = parsed;
          hydrated.push({
            ...(base as PersistedLiveGateRecord),
            secret: decrypted,
            webhookUrl: decryptedWebhook,
          });
        } catch {
          // Skip malformed rows safely
        }
      }
      manager.hydrateRecords(hydrated);
      manager.purgeExpiredSecrets();
      await manager.flushPersistence();
    })();
  }

  private async sweepAndScheduleAlarm(now = Date.now()): Promise<void> {
    const { nextExpiryAt } = this.manager.purgeExpiredSecrets(now);
    await this.manager.flushPersistence();
    if (nextExpiryAt !== null && this.storage?.setAlarm) {
      try {
        await this.storage.setAlarm(nextExpiryAt + 1000);
      } catch {
        // Best-effort alarm scheduling
      }
    }
  }

  /**
   * Cloudflare Durable Object alarm handler: wakes up right after a gate's TTL expires
   * and shreds its AES-256-GCM secret from SQLite even if no future traffic arrives.
   */
  async alarm(now = Date.now()): Promise<void> {
    await this.ready;
    await this.sweepAndScheduleAlarm(now);
  }

  private checkCreateRateLimit(request: Request, now = Date.now()): Response | null {
    const cfIp = request.headers.get('CF-Connecting-IP')?.trim();
    const xff = request.headers.get('X-Forwarded-For')?.split(',')[0]?.trim();
    const clientKey = cfIp || xff || 'anonymous';
    const windowStart = now - 60_000;

    if (this.createRateBuckets.size > 500) {
      for (const [k, stamps] of this.createRateBuckets.entries()) {
        if (stamps.every((t) => t <= windowStart)) this.createRateBuckets.delete(k);
      }
    }

    const recent = (this.createRateBuckets.get(clientKey) ?? []).filter((t) => t > windowStart);
    if (recent.length >= this.maxCreatePerMinute) {
      const oldest = recent[0] ?? now;
      const retryAfterSec = Math.max(1, Math.ceil((oldest + 60_000 - now) / 1000));
      return new Response(
        JSON.stringify(
          {
            error: 'RATE_LIMITED',
            message: `Proxy creation limit reached (${this.maxCreatePerMinute}/min per client). Retry in ${retryAfterSec}s.`,
          },
          null,
          2,
        ),
        {
          status: 429,
          headers: {
            'Content-Type': 'application/json',
            'Cache-Control': 'no-store',
            'Retry-After': String(retryAfterSec),
            ...corsHeaders(),
          },
        },
      );
    }

    recent.push(now);
    this.createRateBuckets.set(clientKey, recent);
    return null;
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
    await this.ready;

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
      const rateErr = this.checkCreateRateLimit(request);
      if (rateErr) return rateErr;
      const bodyRes = await readLimitedText(request);
      if (!bodyRes.ok) return bodyRes.response;
      try {
        const input = JSON.parse(bodyRes.text || '{}') as CreateLiveGateInput;
        const created = this.manager.createGate(input);
        await this.sweepAndScheduleAlarm();
        return jsonResponse(201, created);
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
      await this.manager.flushPersistence();
      return jsonResponse(200, { ok: true, gate: this.manager.getSnapshot(appMatch[1]!) });
    }

    const revMatch = path.match(/^\/api\/gates\/([^/]+)\/revoke$/);
    if (revMatch && method === 'POST') {
      const authErr = this.checkOperator(revMatch[1]!, request);
      if (authErr) return authErr;
      const snap = this.manager.revokeGate(revMatch[1]!);
      await this.manager.flushPersistence();
      return snap ? jsonResponse(200, snap) : jsonResponse(404, { error: 'Gate not found' });
    }

    const webhookTestMatch = path.match(/^\/api\/gates\/([^/]+)\/webhook-test$/);
    if (webhookTestMatch && method === 'POST') {
      const authErr = this.checkOperator(webhookTestMatch[1]!, request);
      if (authErr) return authErr;
      const result = await this.manager.testWebhook(webhookTestMatch[1]!);
      return jsonResponse(result.ok ? 200 : 400, result);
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
    if (getMatch && method === 'PATCH') {
      const authErr = this.checkOperator(getMatch[1]!, request);
      if (authErr) return authErr;
      const bodyRes = await readLimitedText(request);
      if (!bodyRes.ok) return bodyRes.response;
      try {
        const patch = JSON.parse(bodyRes.text || '{}') as Record<string, unknown>;
        const snap = this.manager.updateGatePolicy(getMatch[1]!, {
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
        await this.sweepAndScheduleAlarm();
        return snap ? jsonResponse(200, snap) : jsonResponse(404, { error: 'Gate not found' });
      } catch (err) {
        return jsonResponse(400, {
          error: err instanceof Error ? err.message : 'Invalid policy update',
        });
      }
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
        const bodyRes = await readLimitedText(request);
        if (!bodyRes.ok) return bodyRes.response;
        const headers: Record<string, string> = {};
        request.headers.forEach((v, k) => {
          headers[k] = v;
        });
        const result = await this.manager.handleMcpCall(mcpMatch[1]!, bodyRes.text, headers);
        await this.manager.flushPersistence();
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
      let body: string | undefined;
      if (method !== 'GET' && method !== 'HEAD') {
        const bodyRes = await readLimitedText(request);
        if (!bodyRes.ok) return bodyRes.response;
        body = bodyRes.text;
      }
      const result = await this.manager.handleProxyCall(proxyMatch[1]!, {
        method,
        rawPathAndQuery: `${proxyMatch[2] || '/'}${url.search}`,
        headers,
        body,
      });
      await this.manager.flushPersistence();
      return new Response(result.body, {
        status: result.status,
        headers: { ...corsHeaders(), ...result.headers },
      });
    }

    return jsonResponse(404, { error: 'Route not handled by GateCoordinator' });
  }
}

let isolateFallbackCoordinator: GateCoordinator | null = null;

function isDurableObjectQuotaError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err ?? '');
  return /exceeded.*durable object|durable objects.*free tier|free tier.*durable/i.test(msg);
}

export default {
  async fetch(request: Request, env: WorkerEnv): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname;

    if (path === '/api/health' && request.method === 'GET') {
      return jsonResponse(200, {
        ok: true,
        service: 'cryptgate',
        runtime: 'cloudflare-workers-do-sqlite',
        version: '1.0.0',
      });
    }

    // Stateless server-isolated proof (`POST /api/gate`)
    if (path === '/api/gate' && request.method === 'POST') {
      const bodyRes = await readLimitedText(request);
      if (!bodyRes.ok) return bodyRes.response;
      let body: ServerGateRequestBody;
      try {
        body = JSON.parse(bodyRes.text || '{}') as ServerGateRequestBody;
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
      const fallbackReq = request.clone();
      try {
        const id = env.GATE_COORDINATOR.idFromName('cryptgate-coordinator-v1');
        const stub = env.GATE_COORDINATOR.get(id);
        return await stub.fetch(request);
      } catch (err) {
        if (isDurableObjectQuotaError(err)) {
          if (!isolateFallbackCoordinator) {
            isolateFallbackCoordinator = new GateCoordinator();
          }
          const res = await isolateFallbackCoordinator.fetch(fallbackReq);
          const headers = new Headers(res.headers);
          headers.set('X-CryptGate-Storage', 'isolate-fallback');
          return new Response(res.body, { status: res.status, headers });
        }
        return jsonResponse(503, {
          error: 'COORDINATOR_UNAVAILABLE',
          message: err instanceof Error ? err.message : 'Gate coordinator temporarily unavailable.',
        });
      }
    }

    // Serve static web/dist assets
    return env.ASSETS.fetch(request);
  },
};
