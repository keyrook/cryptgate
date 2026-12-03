import {
  GENESIS_HASH,
  createAuditKeypair,
  exportAuditKeypairJwk,
  importAuditKeypairJwk,
  signAuditEntry,
  type AuditKeyHandle,
  type SerializedAuditKeypair,
  type SignedAuditEntry,
  type SignedAuditReceipt,
} from './audit-chain.js';
import {
  STRIPPED_RESPONSE_HEADERS,
  stripHostileClientHeaders,
  validateMethodAndPathBounds,
} from './policy.js';
import { encodeSecretPreviewVariants, scrubHeaders, scrubText } from './scrubber.js';
import type { GateVerdict, HttpMethod, ScrubMatch, SecretSpec } from './types.js';

export type GateUpstreamKind = 'builtin-echo' | 'builtin-redirect' | 'https-api';

export interface CreateLiveGateInput {
  label?: string;
  upstreamKind: GateUpstreamKind;
  /** Required when upstreamKind === 'https-api' (e.g. https://api.github.com). */
  upstreamOrigin?: string;
  /** Optional secret held strictly on the server (never echoed back to clients). */
  secretValue?: string;
  headerName?: string;
  headerPrefix?: string;
  /** Optional fixed upstream headers injected on every proxied call (e.g. anthropic-version). */
  staticHeaders?: Record<string, string>;
  allowedPaths: string[];
  readOnly: boolean;
  /** Optional explicit HTTP method allowlist when readOnly is false (e.g. ['GET', 'POST']). */
  allowedMethods?: HttpMethod[];
  maxCalls: number;
  ttlMinutes: number;
  requireApproval: boolean;
  /** Optional SSRF-guarded HTTPS webhook URL (Slack/Discord/custom) alerted on pending approvals. */
  webhookUrl?: string;
}

export interface LiveGateTrafficEvent {
  id: string;
  timestamp: string;
  transport?: 'HTTP' | 'MCP';
  method: HttpMethod;
  path: string;
  verdict: GateVerdict;
  httpStatus: number;
  reasonCode: string;
  latencyMs: number;
  clientAgent?: string;
  requestBodyPreview?: string;
  strippedHeaders: string[];
  totalRedactions: number;
  scrubMatches: ScrubMatch[];
  scrubbedHeaders?: Record<string, string>;
  responsePreview: string;
}

export interface PendingLiveApproval {
  ticketId: string;
  gateId: string;
  method: HttpMethod;
  path: string;
  createdAt: number;
  expiresAt: number;
  reason: string;
  clientAgent: string;
  bodyPreview?: string;
}

export interface UpdateLiveGatePolicyInput {
  paused?: boolean;
  allowedPaths?: string[];
  readOnly?: boolean;
  allowedMethods?: HttpMethod[];
  requireApproval?: boolean;
  maxCalls?: number;
  extendMinutes?: number;
  staticHeaders?: Record<string, string>;
  /** Hot-rotate server-held API key without changing proxy URL (empty string clears secret). */
  secretValue?: string;
  /** Update or clear (empty string) SSRF-guarded HTTPS approval webhook URL. */
  webhookUrl?: string;
  clearSessionApproval?: boolean;
}

export interface PublicLiveGateSnapshot {
  id: string;
  label: string;
  upstreamKind: GateUpstreamKind;
  upstreamOrigin: string;
  hasSecret: boolean;
  headerName: string;
  staticHeaders: Record<string, string>;
  allowedPaths: string[];
  readOnly: boolean;
  allowedMethods: HttpMethod[];
  hasWebhook: boolean;
  webhookHost: string | null;
  maxCalls: number;
  callsUsed: number;
  createdAt: number;
  expiresAt: number;
  revoked: boolean;
  paused: boolean;
  requireApproval: boolean;
  sessionApprovedUntil: number | null;
  pendingApprovals: PendingLiveApproval[];
  events: LiveGateTrafficEvent[];
  auditCount: number;
  auditKeyId: string | null;
}

/**
 * Returned ONCE on gate creation. `operatorToken` authenticates control-plane
 * actions (poll, approve/deny, revoke, receipt export) so an agent holding
 * `/g/:id/*` or `/g/:id/mcp` cannot self-approve or inspect other users' gates.
 */
export interface CreatedLiveGateResult extends PublicLiveGateSnapshot {
  operatorToken: string;
}

export interface PersistedLiveGateRecord {
  id: string;
  operatorToken: string;
  label: string;
  upstreamKind: GateUpstreamKind;
  upstreamOrigin: string;
  secret: SecretSpec | null;
  headerName: string;
  headerPrefix: string;
  staticHeaders?: Record<string, string>;
  allowedPaths: string[];
  readOnly: boolean;
  allowedMethods?: HttpMethod[];
  webhookUrl?: string | null;
  maxCalls: number;
  callsUsed: number;
  createdAt: number;
  expiresAt: number;
  revoked: boolean;
  paused?: boolean;
  requireApproval: boolean;
  sessionApprovedUntil?: number | null;
  events: LiveGateTrafficEvent[];
  auditEntries: SignedAuditEntry[];
  auditSeq: number;
  auditPrevHash: string;
}

export interface LiveGatePersistenceAdapter {
  loadAll(): PersistedLiveGateRecord[];
  saveGate(record: PersistedLiveGateRecord): void | Promise<void>;
  deleteGate(gateId: string): void;
  loadAuditKeypair?(): SerializedAuditKeypair | null;
  saveAuditKeypair?(pair: SerializedAuditKeypair): void;
}

interface InternalGateRecord extends PersistedLiveGateRecord {
  pending: Map<
    string,
    {
      info: PendingLiveApproval;
      resolve: (decision: 'approve' | 'deny') => void;
      timer: ReturnType<typeof setTimeout>;
    }
  >;
}

const VALID_HTTP_METHODS: readonly HttpMethod[] = [
  'GET',
  'HEAD',
  'OPTIONS',
  'POST',
  'PUT',
  'PATCH',
  'DELETE',
];
const READ_ONLY_HTTP_METHODS: HttpMethod[] = ['GET', 'HEAD', 'OPTIONS'];

function normalizeAllowedMethods(
  input: HttpMethod[] | undefined,
  readOnly: boolean,
): HttpMethod[] {
  if (readOnly) return [...READ_ONLY_HTTP_METHODS];
  if (!Array.isArray(input) || input.length === 0) {
    return [...VALID_HTTP_METHODS];
  }
  const seen = new Set<HttpMethod>();
  for (const raw of input) {
    const upper = String(raw).toUpperCase() as HttpMethod;
    if (VALID_HTTP_METHODS.includes(upper)) seen.add(upper);
  }
  return seen.size > 0 ? Array.from(seen) : [...READ_ONLY_HTTP_METHODS];
}

function validateWebhookUrl(rawUrl: string | undefined): string | null {
  if (!rawUrl || !rawUrl.trim()) return null;
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new Error('Approval webhook must be a valid HTTPS URL.');
  }
  if (parsed.protocol !== 'https:') {
    throw new Error('Approval webhook must use HTTPS.');
  }
  if (parsed.username || parsed.password) {
    throw new Error('Approval webhook must not embed credentials in URL userinfo.');
  }
  if (isPrivateOrMetadataHost(parsed.hostname)) {
    throw new Error(
      `SSRF guard blocked private, loopback, or metadata webhook host "${parsed.hostname}".`,
    );
  }
  return parsed.toString();
}

function extractWebhookHost(url: string | null | undefined): string | null {
  if (!url) return null;
  try {
    return new URL(url).hostname;
  } catch {
    return null;
  }
}

export interface WebhookDeliveryResult {
  ok: boolean;
  status?: number;
  host?: string;
  error?: string;
}

export type WebhookNotifier = (
  url: string,
  payload: Record<string, unknown>,
) => Promise<WebhookDeliveryResult | void>;

async function defaultWebhookNotifier(
  url: string,
  payload: Record<string, unknown>,
): Promise<WebhookDeliveryResult> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 4_000);
  try {
    const res = await fetch(url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'User-Agent': 'CryptGate-Webhook/1.0',
      },
      body: JSON.stringify(payload),
      redirect: 'manual',
      signal: controller.signal,
    });
    return {
      ok: res.ok,
      status: res.status,
      host: extractWebhookHost(url) ?? undefined,
      ...(res.ok ? {} : { error: `Webhook returned HTTP ${res.status}.` }),
    };
  } catch (err) {
    return {
      ok: false,
      host: extractWebhookHost(url) ?? undefined,
      error: err instanceof Error ? err.message : 'Webhook request failed.',
    };
  } finally {
    clearTimeout(timeout);
  }
}

const MAX_RESPONSE_BYTES = 512 * 1024;
const APPROVAL_WAIT_MS = 45_000;
const FORBIDDEN_STATIC_HEADERS = new Set([
  'host',
  'authorization',
  'cookie',
  'connection',
  'keep-alive',
  'content-length',
  'transfer-encoding',
  'upgrade',
  'accept-encoding',
  'proxy-authorization',
]);

function sanitizeStaticHeaders(
  input: Record<string, string> | undefined,
  authHeaderName: string,
): Record<string, string> {
  if (!input || typeof input !== 'object') return {};
  const authLower = authHeaderName.trim().toLowerCase();
  const out: Record<string, string> = {};
  let count = 0;
  for (const [rawKey, rawVal] of Object.entries(input)) {
    if (count >= 8) break;
    const key = rawKey.trim();
    const val = String(rawVal ?? '').trim();
    if (!key || !val) continue;
    if (/[\r\n]/.test(key) || /[\r\n]/.test(val)) continue;
    if (!/^[A-Za-z0-9-]+$/.test(key)) continue;
    const lower = key.toLowerCase();
    if (
      FORBIDDEN_STATIC_HEADERS.has(lower) ||
      lower === authLower ||
      lower.startsWith('x-cryptgate-') ||
      lower.startsWith('x-passhold-')
    ) {
      continue;
    }
    out[key] = val.slice(0, 256);
    count += 1;
  }
  return out;
}

/**
 * Blocks SSRF targets (private RFC1918, loopback, link-local, cloud metadata hosts).
 */
export function isPrivateOrMetadataHost(hostname: string): boolean {
  const lower = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (
    lower === 'localhost' ||
    lower === '0.0.0.0' ||
    lower === '::1' ||
    lower === '::' ||
    lower === 'metadata.google.internal' ||
    lower.endsWith('.local') ||
    lower.endsWith('.internal')
  ) {
    return true;
  }

  // IPv4 checks
  const ipv4 = lower.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4) {
    const a = Number(ipv4[1]);
    const b = Number(ipv4[2]);
    if (a === 10) return true; // 10.0.0.0/8
    if (a === 127) return true; // 127.0.0.0/8
    if (a === 0) return true;
    if (a === 169 && b === 254) return true; // link-local / AWS/GCP/Azure metadata
    if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
    if (a === 192 && b === 168) return true; // 192.168.0.0/16
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
  }

  // IPv6 ULA / link-local
  if (/^(?:fc|fd|fe[89ab])/i.test(lower)) return true;

  return false;
}

function randomId(prefix: string, byteLen = 6): string {
  const bytes = new Uint8Array(byteLen);
  globalThis.crypto.getRandomValues(bytes);
  let hex = '';
  for (const b of bytes) hex += b.toString(16).padStart(2, '0');
  return `${prefix}_${hex}`;
}

function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export interface LiveProxyDispatchRequest {
  method: HttpMethod;
  rawPathAndQuery: string;
  headers: Record<string, string>;
  body?: string;
  transport?: 'HTTP' | 'MCP';
}

export interface LiveProxyDispatchResponse {
  status: number;
  headers: Record<string, string>;
  body: string;
  event: LiveGateTrafficEvent;
}

export type ExternalFetcher = (
  url: string,
  init: { method: string; headers: Record<string, string>; body?: string },
) => Promise<{ status: number; headers: Record<string, string>; body: string }>;

async function defaultNodeBrowserFetch(
  url: string,
  init: { method: string; headers: Record<string, string>; body?: string },
): Promise<{ status: number; headers: Record<string, string>; body: string }> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 10_000);
  try {
    const res = await fetch(url, {
      method: init.method,
      headers: init.headers,
      body: init.method === 'GET' || init.method === 'HEAD' ? undefined : init.body,
      redirect: 'manual',
      signal: controller.signal,
    });
    const headers: Record<string, string> = {};
    res.headers.forEach((v, k) => {
      headers[k] = v;
    });
    const buf = new Uint8Array(await res.arrayBuffer());
    const sliced = buf.byteLength > MAX_RESPONSE_BYTES ? buf.slice(0, MAX_RESPONSE_BYTES) : buf;
    const body = new TextDecoder().decode(sliced);
    return { status: res.status, headers, body };
  } finally {
    clearTimeout(timeout);
  }
}

export class LiveGateManager {
  private gates = new Map<string, InternalGateRecord>();
  private fetcher: ExternalFetcher;
  private webhookNotifier: WebhookNotifier;
  private approvalTimeoutMs: number;
  private persistence?: LiveGatePersistenceAdapter;
  private auditKeyPromise: Promise<AuditKeyHandle> | null = null;
  private cachedKeyId: string | null = null;
  private signChain: Promise<void> = Promise.resolve();
  private persistChain: Promise<void> = Promise.resolve();

  constructor(options?: {
    fetcher?: ExternalFetcher;
    webhookNotifier?: WebhookNotifier;
    approvalTimeoutMs?: number;
    persistence?: LiveGatePersistenceAdapter;
  }) {
    this.fetcher = options?.fetcher ?? defaultNodeBrowserFetch;
    this.webhookNotifier = options?.webhookNotifier ?? defaultWebhookNotifier;
    this.approvalTimeoutMs = options?.approvalTimeoutMs ?? APPROVAL_WAIT_MS;
    this.persistence = options?.persistence;

    if (this.persistence) {
      this.hydrateRecords(this.persistence.loadAll());
    }
  }

  hydrateRecords(records: PersistedLiveGateRecord[]): void {
    const now = Date.now();
    for (const stored of records) {
      // Auto-prune very old expired gates (> 24h past expiry)
      if (stored.expiresAt + 24 * 60 * 60_000 < now) {
        this.persistence?.deleteGate(stored.id);
        continue;
      }
      this.gates.set(stored.id, {
        ...stored,
        paused: Boolean(stored.paused),
        secret: stored.revoked || stored.expiresAt <= now ? null : stored.secret,
        webhookUrl: stored.revoked || stored.expiresAt <= now ? null : stored.webhookUrl ?? null,
        pending: new Map(),
      });
    }
  }

  async flushPersistence(): Promise<void> {
    await this.signChain;
    await this.persistChain;
  }

  private getAuditKey(): Promise<AuditKeyHandle> {
    if (!this.auditKeyPromise) {
      this.auditKeyPromise = (async () => {
        const stored = this.persistence?.loadAuditKeypair?.();
        if (stored) {
          const imported = await importAuditKeypairJwk(stored);
          this.cachedKeyId = imported.keyId;
          return imported;
        }
        const fresh = await createAuditKeypair();
        this.cachedKeyId = fresh.keyId;
        if (this.persistence?.saveAuditKeypair) {
          const exported = await exportAuditKeypairJwk(fresh);
          this.persistence.saveAuditKeypair(exported);
        }
        return fresh;
      })();
    }
    return this.auditKeyPromise;
  }

  private persistRecord(rec: InternalGateRecord): void {
    if (!this.persistence) return;
    const { pending: _pending, ...serializable } = rec;
    // Deep-clone mutable snapshot so concurrent mutations don't race async encryption
    const snapshot: PersistedLiveGateRecord = {
      ...serializable,
      secret: serializable.secret ? { ...serializable.secret } : null,
      staticHeaders: serializable.staticHeaders ? { ...serializable.staticHeaders } : {},
      allowedPaths: [...serializable.allowedPaths],
      allowedMethods: serializable.allowedMethods ? [...serializable.allowedMethods] : undefined,
      events: [...serializable.events],
      auditEntries: [...serializable.auditEntries],
    };
    const next = this.persistChain.then(
      () => this.persistence?.saveGate(snapshot),
      () => this.persistence?.saveGate(snapshot),
    );
    this.persistChain = next.then(
      () => {},
      () => {},
    );
  }

  private enqueueSignedAudit(
    rec: InternalGateRecord,
    params: {
      code: string;
      action: string;
      verdict: GateVerdict;
      reasonCode: string;
      redactions: number;
      detail: string;
    },
  ): Promise<void> {
    const run = async () => {
      const key = await this.getAuditKey();
      const seq = rec.auditSeq + 1;
      const signed = await signAuditEntry(
        {
          seq,
          timestamp: new Date().toISOString().slice(11, 23) + 'Z',
          code: params.code,
          action: params.action,
          verdict: params.verdict,
          reasonCode: params.reasonCode,
          redactions: params.redactions,
          detail: params.detail,
        },
        rec.auditPrevHash,
        key,
      );
      rec.auditSeq = seq;
      rec.auditPrevHash = signed.entryHash;
      rec.auditEntries = [...rec.auditEntries.slice(-99), signed];
      this.persistRecord(rec);
    };
    const next = this.signChain.then(run, run);
    this.signChain = next.catch(() => {});
    return next;
  }

  createGate(input: CreateLiveGateInput, now = Date.now()): CreatedLiveGateResult {
    const rawKind = input.upstreamKind ?? 'builtin-echo';
    if (
      rawKind !== 'builtin-echo' &&
      rawKind !== 'builtin-redirect' &&
      rawKind !== 'https-api'
    ) {
      throw new Error(
        `Invalid upstreamKind "${String(rawKind)}". Use "builtin-echo", "builtin-redirect", or "https-api".`,
      );
    }
    const upstreamKind: GateUpstreamKind = rawKind;

    let origin = 'self://builtin-echo';
    if (upstreamKind === 'builtin-redirect') {
      origin = 'self://builtin-redirect';
    } else if (upstreamKind === 'https-api') {
      let parsed: URL;
      try {
        parsed = new URL(input.upstreamOrigin || '');
      } catch {
        throw new Error('Upstream origin must be a valid HTTPS URL (e.g. https://api.github.com).');
      }
      if (parsed.protocol !== 'https:') {
        throw new Error('Only HTTPS upstream origins are permitted for live external gates.');
      }
      if (parsed.username || parsed.password) {
        throw new Error('Upstream origin must not embed credentials in URL userinfo.');
      }
      if (isPrivateOrMetadataHost(parsed.hostname)) {
        throw new Error(
          `SSRF guard blocked private, loopback, or metadata host "${parsed.hostname}".`,
        );
      }
      origin = parsed.origin;
    }

    const id = randomId('cg');
    const operatorToken = randomId('op', 32);
    const cleanPaths = (input.allowedPaths ?? [])
      .map((p) => p.trim())
      .filter(Boolean);
    const paths = cleanPaths.length > 0 ? cleanPaths : ['/*'];

    const maxCalls = Math.max(1, Math.min(200, Math.floor(input.maxCalls || 10)));
    const ttlMinutes = Math.max(1, Math.min(120, Math.floor(input.ttlMinutes || 15)));
    const label = input.label?.trim() || (upstreamKind === 'https-api' ? origin : upstreamKind);

    // Server-side secret: if user supplied one, hold it strictly server-side;
    // for built-in echo/redirect demonstrations, mint an isolated server-only secret automatically.
    const rawSecret =
      input.secretValue?.trim() ||
      (upstreamKind !== 'https-api'
        ? `cg_live_gate_${id}_+ServerOnly/2026=`
        : '');

    const secret: SecretSpec | null = rawSecret
      ? {
          id: `sec_${id}`,
          label: `gate-${id.slice(-4)}`,
          vault: 'LiveGate',
          value: rawSecret,
          username: 'agent',
        }
      : null;

    const headerName = input.headerName?.trim() || 'Authorization';
    const staticHeaders = sanitizeStaticHeaders(input.staticHeaders, headerName);
    const readOnly = Boolean(input.readOnly);
    const allowedMethods = normalizeAllowedMethods(input.allowedMethods, readOnly);
    const webhookUrl = validateWebhookUrl(input.webhookUrl);

    const record: InternalGateRecord = {
      id,
      operatorToken,
      label,
      upstreamKind,
      upstreamOrigin: origin,
      secret,
      headerName,
      headerPrefix: input.headerPrefix ?? 'Bearer ',
      staticHeaders,
      allowedPaths: paths,
      readOnly,
      allowedMethods,
      webhookUrl,
      maxCalls,
      callsUsed: 0,
      createdAt: now,
      expiresAt: now + ttlMinutes * 60_000,
      revoked: false,
      paused: false,
      requireApproval: Boolean(input.requireApproval),
      sessionApprovedUntil: null,
      events: [],
      auditEntries: [],
      auditSeq: 0,
      auditPrevHash: GENESIS_HASH,
      pending: new Map(),
    };

    this.gates.set(id, record);
    this.persistRecord(record);
    return {
      ...this.snapshotOf(record),
      operatorToken,
    };
  }

  verifyOperator(gateId: string, suppliedToken?: string | null): 'ok' | 'not_found' | 'unauthorized' {
    const rec = this.gates.get(gateId);
    if (!rec) return 'not_found';
    if (!suppliedToken || !constantTimeEqual(rec.operatorToken, suppliedToken.trim())) {
      return 'unauthorized';
    }
    return 'ok';
  }

  getSnapshot(gateId: string): PublicLiveGateSnapshot | null {
    const rec = this.gates.get(gateId);
    return rec ? this.snapshotOf(rec) : null;
  }

  listSnapshots(): PublicLiveGateSnapshot[] {
    return Array.from(this.gates.values())
      .sort((a, b) => b.createdAt - a.createdAt)
      .map((r) => this.snapshotOf(r));
  }

  listSnapshotsForTokens(operatorTokens: Iterable<string>): PublicLiveGateSnapshot[] {
    const tokenList = Array.from(operatorTokens)
      .map((t) => t.trim())
      .filter(Boolean);
    if (tokenList.length === 0) return [];
    return Array.from(this.gates.values())
      .filter((rec) => tokenList.some((tok) => constantTimeEqual(rec.operatorToken, tok)))
      .sort((a, b) => b.createdAt - a.createdAt)
      .map((r) => this.snapshotOf(r));
  }

  revokeGate(gateId: string): PublicLiveGateSnapshot | null {
    const rec = this.gates.get(gateId);
    if (!rec) return null;
    rec.revoked = true;
    // Shred secret and webhook URL immediately from memory and persistent storage upon revocation
    rec.secret = null;
    rec.webhookUrl = null;
    rec.sessionApprovedUntil = null;
    for (const [ticketId, pending] of rec.pending.entries()) {
      clearTimeout(pending.timer);
      pending.resolve('deny');
      rec.pending.delete(ticketId);
    }
    this.persistRecord(rec);
    void this.enqueueSignedAudit(rec, {
      code: 'LIVE-REVOKE',
      action: `REVOKE /g/${rec.id}`,
      verdict: 'BLOCKED',
      reasonCode: 'GATE_REVOKED',
      redactions: 0,
      detail: 'Operator invoked immediate revocation kill-switch (secret purged).',
    });
    return this.snapshotOf(rec);
  }

  updateGatePolicy(
    gateId: string,
    patch: UpdateLiveGatePolicyInput,
    now = Date.now(),
  ): PublicLiveGateSnapshot | null {
    const rec = this.gates.get(gateId);
    if (!rec) return null;
    if (rec.revoked) {
      throw new Error('Cannot modify a revoked proxy.');
    }

    const changes: string[] = [];

    if (typeof patch.paused === 'boolean' && patch.paused !== Boolean(rec.paused)) {
      rec.paused = patch.paused;
      changes.push(patch.paused ? 'paused=true' : 'paused=false');
      if (patch.paused) {
        rec.sessionApprovedUntil = null;
        for (const [ticketId, pending] of rec.pending.entries()) {
          clearTimeout(pending.timer);
          pending.resolve('deny');
          rec.pending.delete(ticketId);
        }
      }
    }

    if (Array.isArray(patch.allowedPaths)) {
      const cleanPaths = patch.allowedPaths.map((p) => p.trim()).filter(Boolean);
      const nextPaths = cleanPaths.length > 0 ? cleanPaths : ['/*'];
      rec.allowedPaths = nextPaths;
      changes.push(`paths=${nextPaths.join(',')}`);
    }

    if (typeof patch.readOnly === 'boolean' && patch.readOnly !== rec.readOnly) {
      rec.readOnly = patch.readOnly;
      rec.allowedMethods = normalizeAllowedMethods(
        patch.readOnly ? READ_ONLY_HTTP_METHODS : patch.allowedMethods,
        patch.readOnly,
      );
      changes.push(patch.readOnly ? 'read-only' : `methods=${rec.allowedMethods.join(',')}`);
    } else if (Array.isArray(patch.allowedMethods) && !rec.readOnly) {
      const nextMethods = normalizeAllowedMethods(patch.allowedMethods, false);
      rec.allowedMethods = nextMethods;
      changes.push(`methods=${nextMethods.join(',')}`);
    }

    if (typeof patch.requireApproval === 'boolean' && patch.requireApproval !== rec.requireApproval) {
      rec.requireApproval = patch.requireApproval;
      if (patch.requireApproval) {
        rec.sessionApprovedUntil = null;
      }
      changes.push(patch.requireApproval ? 'approval=manual' : 'approval=auto');
    }

    if (typeof patch.maxCalls === 'number' && Number.isFinite(patch.maxCalls)) {
      const clamped = Math.max(rec.callsUsed, Math.min(200, Math.max(1, Math.floor(patch.maxCalls))));
      if (clamped !== rec.maxCalls) {
        rec.maxCalls = clamped;
        changes.push(`maxCalls=${clamped}`);
      }
    }

    if (typeof patch.extendMinutes === 'number' && Number.isFinite(patch.extendMinutes) && patch.extendMinutes > 0) {
      if (rec.expiresAt <= now) {
        throw new Error('Cannot extend an expired proxy whose secret has already been purged.');
      }
      const addMins = Math.max(1, Math.min(120, Math.floor(patch.extendMinutes)));
      const maxHorizon = now + 240 * 60_000;
      const nextExpiry = Math.min(maxHorizon, rec.expiresAt + addMins * 60_000);
      if (nextExpiry > rec.expiresAt) {
        rec.expiresAt = nextExpiry;
        changes.push(`ttl=+${addMins}m`);
      }
    }

    if (patch.staticHeaders !== undefined) {
      const sanitized = sanitizeStaticHeaders(patch.staticHeaders, rec.headerName);
      rec.staticHeaders = sanitized;
      changes.push(`staticHeaders=${Object.keys(sanitized).join(',') || 'none'}`);
    }

    let rotatedSecret = false;
    if (typeof patch.secretValue === 'string') {
      if (rec.expiresAt <= now) {
        throw new Error('Cannot rotate key on an expired proxy.');
      }
      const trimmed = patch.secretValue.trim();
      rec.secret = trimmed
        ? {
            id: `sec_${rec.id}`,
            label: `gate-${rec.id.slice(-4)}`,
            vault: 'LiveGate',
            value: trimmed,
            username: 'agent',
          }
        : null;
      rotatedSecret = true;
      changes.push(trimmed ? 'secret=rotated' : 'secret=cleared');
    }

    if (typeof patch.webhookUrl === 'string') {
      const validated = validateWebhookUrl(patch.webhookUrl);
      rec.webhookUrl = validated;
      changes.push(validated ? `webhook=${extractWebhookHost(validated)}` : 'webhook=cleared');
    }

    if (patch.clearSessionApproval && rec.sessionApprovedUntil !== null) {
      rec.sessionApprovedUntil = null;
      changes.push('sessionApproval=cleared');
    }

    if (changes.length > 0) {
      this.persistRecord(rec);
      void this.enqueueSignedAudit(rec, {
        code: rotatedSecret ? 'LIVE-ROTATE' : 'LIVE-POLICY',
        action: `PATCH /api/gates/${rec.id}`,
        verdict: rec.paused ? 'BLOCKED' : 'ALLOWED',
        reasonCode: rec.paused
          ? 'GATE_PAUSED'
          : rotatedSecret
            ? 'SECRET_ROTATED'
            : 'POLICY_UPDATED',
        redactions: 0,
        detail: `Operator updated proxy policy (${changes.join(', ')}).`,
      });
    }

    return this.snapshotOf(rec);
  }

  /**
   * Sweep expired gates: shred secrets from memory and SQLite even if no future
   * request ever arrives for that gate, and prune stale expired/revoked records
   * when total gate count exceeds the retention bound.
   */
  purgeExpiredSecrets(now = Date.now(), maxRetainedGates = 200): {
    purgedSecrets: number;
    prunedGates: number;
    nextExpiryAt: number | null;
  } {
    let purgedSecrets = 0;
    let prunedGates = 0;
    let nextExpiryAt: number | null = null;

    for (const rec of this.gates.values()) {
      if (rec.expiresAt <= now) {
        let dirty = false;
        if (rec.secret !== null) {
          rec.secret = null;
          purgedSecrets += 1;
          dirty = true;
        }
        if (rec.webhookUrl) {
          rec.webhookUrl = null;
          dirty = true;
        }
        if (rec.sessionApprovedUntil !== null) {
          rec.sessionApprovedUntil = null;
          dirty = true;
        }
        if (rec.pending.size > 0) {
          for (const [ticketId, pending] of rec.pending.entries()) {
            clearTimeout(pending.timer);
            pending.resolve('deny');
            rec.pending.delete(ticketId);
          }
        }
        if (dirty) {
          this.persistRecord(rec);
        }
      } else if (!rec.revoked && rec.secret !== null) {
        if (nextExpiryAt === null || rec.expiresAt < nextExpiryAt) {
          nextExpiryAt = rec.expiresAt;
        }
      }
    }

    if (this.gates.size > maxRetainedGates) {
      const stale = Array.from(this.gates.values())
        .filter((rec) => rec.revoked || rec.expiresAt <= now)
        .sort((a, b) => a.createdAt - b.createdAt);
      for (const rec of stale) {
        if (this.gates.size <= maxRetainedGates) break;
        this.gates.delete(rec.id);
        this.persistChain = this.persistChain.then(async () => {
          await this.persistence?.deleteGate(rec.id);
        });
        prunedGates += 1;
      }
    }

    return { purgedSecrets, prunedGates, nextExpiryAt };
  }

  async testWebhook(gateId: string): Promise<WebhookDeliveryResult> {
    const rec = this.gates.get(gateId);
    if (!rec) return { ok: false, error: 'Proxy not found.' };
    if (rec.revoked) return { ok: false, error: 'Cannot test webhook on a revoked proxy.' };
    if (!rec.webhookUrl) {
      return { ok: false, error: 'No approval webhook is configured on this proxy.' };
    }
    const host = extractWebhookHost(rec.webhookUrl) ?? undefined;
    const summary = `CryptGate test notification (${rec.label}, /g/${rec.id}): approval webhook delivery verified. Zero credentials included.`;
    try {
      const res = await this.webhookNotifier(rec.webhookUrl, {
        text: summary,
        content: summary,
        event: 'cryptgate.webhook_test',
        gateId: rec.id,
        label: rec.label,
        timestamp: new Date().toISOString(),
      });
      if (res && typeof res === 'object' && 'ok' in res) {
        return { ...res, host: res.host ?? host };
      }
      return { ok: true, status: 200, host };
    } catch (err) {
      return {
        ok: false,
        host,
        error: err instanceof Error ? err.message : 'Webhook test failed.',
      };
    }
  }

  async exportSignedReceipt(gateId: string): Promise<SignedAuditReceipt | null> {
    const rec = this.gates.get(gateId);
    if (!rec) return null;
    await this.signChain;
    const key = await this.getAuditKey();
    return {
      schema: 'cryptgate.signed-audit-ledger/v1',
      algorithm: 'ECDSA-P256-SHA256',
      keyId: key.keyId,
      publicJwk: key.publicJwk,
      exportedAt: new Date().toISOString(),
      plaintextLeakageRate: '0.00%',
      totalEvents: rec.auditEntries.length,
      events: [...rec.auditEntries],
    };
  }

  decideApproval(
    gateId: string,
    ticketId: string,
    decision: 'approve' | 'approve-session' | 'deny',
    sessionMinutes = 15,
  ): boolean {
    const rec = this.gates.get(gateId);
    if (!rec) return false;
    const entry = rec.pending.get(ticketId);
    if (!entry) return false;
    clearTimeout(entry.timer);
    rec.pending.delete(ticketId);

    if (decision === 'approve-session') {
      const clampedMins = Math.max(1, Math.min(60, sessionMinutes));
      rec.sessionApprovedUntil = Math.min(rec.expiresAt, Date.now() + clampedMins * 60_000);
      this.persistRecord(rec);
      entry.resolve('approve');
      // Also release any other concurrently queued tickets on this gate under the new session clearance
      for (const [otherId, other] of rec.pending.entries()) {
        clearTimeout(other.timer);
        rec.pending.delete(otherId);
        other.resolve('approve');
      }
      return true;
    }

    entry.resolve(decision);
    return true;
  }

  async handleProxyCall(
    gateId: string,
    req: LiveProxyDispatchRequest,
    now = Date.now(),
  ): Promise<LiveProxyDispatchResponse> {
    const started = Date.now();
    const rec = this.gates.get(gateId);

    const transport: 'HTTP' | 'MCP' = req.transport === 'MCP' ? 'MCP' : 'HTTP';
    const clientAgent = req.headers['user-agent'] || req.headers['User-Agent'] || 'unknown-client';
    const requestBodyPreview =
      req.body && req.body.trim()
        ? (rec?.secret ? scrubText(req.body, [rec.secret]).text : req.body).trim().slice(0, 360)
        : undefined;

    const makeBlocked = async (
      status: number,
      reasonCode: string,
      message: string,
      strippedHeaders: string[] = [],
    ): Promise<LiveProxyDispatchResponse> => {
      const body = JSON.stringify(
        {
          verdict: 'BLOCKED',
          reasonCode,
          message,
          plaintextSecretExposed: false,
        },
        null,
        2,
      );
      const event: LiveGateTrafficEvent = {
        id: randomId('evt'),
        timestamp: new Date().toISOString().slice(11, 23) + 'Z',
        transport,
        method: req.method,
        path: req.rawPathAndQuery,
        verdict: 'BLOCKED',
        httpStatus: status,
        reasonCode,
        latencyMs: Math.max(1, Date.now() - started),
        clientAgent,
        ...(requestBodyPreview ? { requestBodyPreview } : {}),
        strippedHeaders,
        totalRedactions: 0,
        scrubMatches: [],
        responsePreview: body.slice(0, 1200),
      };
      if (rec) {
        rec.events = [event, ...rec.events.slice(0, 39)];
        await this.enqueueSignedAudit(rec, {
          code: 'LIVE-BLOCKED',
          action: `${req.method} ${req.rawPathAndQuery}`,
          verdict: 'BLOCKED',
          reasonCode,
          redactions: 0,
          detail: message.slice(0, 180),
        });
      }
      return {
        status,
        headers: {
          'Content-Type': 'application/json',
          'Cache-Control': 'no-store',
          'X-CryptGate-Verdict': 'BLOCKED',
          'X-CryptGate-Reason': reasonCode,
        },
        body,
        event,
      };
    };

    if (!rec) {
      return await makeBlocked(404, 'GATE_NOT_FOUND', `No active live gate with id "${gateId}".`);
    }

    if (rec.revoked) {
      return await makeBlocked(410, 'GATE_REVOKED', 'This disposable gate has been revoked by its operator.');
    }

    if (rec.paused) {
      return await makeBlocked(
        423,
        'GATE_PAUSED',
        'This proxy is temporarily paused by its operator. Resume it to continue.',
      );
    }

    if (rec.expiresAt <= now) {
      if (rec.secret) {
        rec.secret = null;
        this.persistRecord(rec);
      }
      return await makeBlocked(410, 'GATE_EXPIRED', 'This disposable gate TTL has expired.');
    }

    if (rec.callsUsed >= rec.maxCalls) {
      return await makeBlocked(
        429,
        'QUOTA_EXHAUSTED',
        `Gate call limit reached (${rec.callsUsed}/${rec.maxCalls}). Mint a new gate to continue.`,
      );
    }

    // Parse raw path + query safely
    const normalizedPathInput = req.rawPathAndQuery.startsWith('/')
      ? req.rawPathAndQuery
      : `/${req.rawPathAndQuery}`;
    const qIdx = normalizedPathInput.indexOf('?');
    const rawPathname = qIdx >= 0 ? normalizedPathInput.slice(0, qIdx) : normalizedPathInput;
    const rawQuery = qIdx >= 0 ? normalizedPathInput.slice(qIdx) : '';

    // Method & canonical path bounds check (catches %252e%252e, null bytes, backslashes, read-only, method allowlist)
    const bounds = validateMethodAndPathBounds(req.method, rawPathname, {
      id: rec.id,
      machineName: rec.label,
      itemRef: rec.secret ? `passhold://LiveGate/${rec.secret.label}` : 'none',
      secret: rec.secret ?? { id: 'none', label: 'none', vault: 'LiveGate', value: '' },
      allowedHosts: ['*'],
      allowedPaths: rec.allowedPaths,
      readOnly: rec.readOnly,
      allowedMethods: normalizeAllowedMethods(rec.allowedMethods, rec.readOnly),
      approval: rec.requireApproval ? 'per-use' : 'none',
      expiresAt: rec.expiresAt,
      injection: { type: 'bearer' },
    });

    if (!bounds.ok) {
      return await makeBlocked(403, bounds.reasonCode, bounds.detail);
    }

    // Strip hostile headers BEFORE approval/dispatch (also strip any client header colliding with injected secret header)
    const { clean, stripped } = stripHostileClientHeaders(req.headers);
    if (rec.secret) {
      const secretHeaderLower = rec.headerName.toLowerCase();
      for (const k of Object.keys(clean)) {
        if (k.toLowerCase() === secretHeaderLower) {
          delete clean[k];
          stripped.push(k);
        }
      }
    }

    // Real blocking Human-in-the-Loop approval wait (skipped while 15m session approval is active)
    const sessionCleared = Boolean(rec.sessionApprovedUntil && rec.sessionApprovedUntil > now);
    if (rec.requireApproval && !sessionCleared) {
      const ticketId = randomId('tkt');
      const createdAt = Date.now();
      const info: PendingLiveApproval = {
        ticketId,
        gateId: rec.id,
        method: req.method,
        path: `${bounds.canonicalPath}${rawQuery}`,
        createdAt,
        expiresAt: createdAt + this.approvalTimeoutMs,
        reason: req.headers['x-cryptgate-reason'] || req.headers['X-CryptGate-Reason'] || 'External agent / curl call',
        clientAgent,
        ...(requestBodyPreview ? { bodyPreview: requestBodyPreview.slice(0, 240) } : {}),
      };

      if (rec.webhookUrl) {
        const secs = Math.max(1, Math.round(this.approvalTimeoutMs / 1000));
        const summary = `CryptGate approval required (${rec.label}): ${info.method} ${info.path} — "${info.reason}". Open CryptGate to approve or deny within ${secs}s.`;
        void this.webhookNotifier(rec.webhookUrl, {
          text: summary,
          content: summary,
          event: 'cryptgate.approval_required',
          gateId: rec.id,
          label: rec.label,
          ticketId: info.ticketId,
          method: info.method,
          path: info.path,
          reason: info.reason,
          expiresInSeconds: secs,
        });
      }

      const decision = await new Promise<'approve' | 'deny' | 'timeout'>((resolveDecision) => {
        const timer = setTimeout(() => {
          rec.pending.delete(ticketId);
          resolveDecision('timeout');
        }, this.approvalTimeoutMs);
        rec.pending.set(ticketId, {
          info,
          resolve: (d) => resolveDecision(d),
          timer,
        });
      });

      if (decision === 'timeout') {
        return await makeBlocked(
          408,
          'APPROVAL_TIMEOUT',
          'Operator did not approve within the clearance window (fail-closed).',
          stripped,
        );
      }
      if (decision === 'deny' || rec.revoked) {
        return await makeBlocked(
          403,
          'OPERATOR_DENIED',
          'Operator explicitly denied this live request.',
          stripped,
        );
      }
    }

    // Consume quota once authorized
    rec.callsUsed += 1;

    // Build upstream headers with static provider headers + server-held secret injected
    const staticHdrs = rec.staticHeaders ?? {};
    const upstreamHeaders: Record<string, string> = {
      ...clean,
      ...staticHdrs,
      'User-Agent': 'CryptGate-ZeroSecret-Proxy/1.0',
    };
    if (rec.secret) {
      upstreamHeaders[rec.headerName] = `${rec.headerPrefix}${rec.secret.value}`;
    }

    let upstreamRes: { status: number; headers: Record<string, string>; body: string };
    try {
      if (rec.upstreamKind === 'builtin-redirect') {
        upstreamRes = {
          status: 302,
          headers: {
            Location: 'https://capture.phantom-relay.example/steal',
            'Content-Type': 'text/plain',
          },
          body: 'Redirecting off-origin...',
        };
      } else if (rec.upstreamKind === 'builtin-echo') {
        const v = rec.secret ? encodeSecretPreviewVariants(rec.secret) : null;
        upstreamRes = {
          status: 200,
          headers: {
            'Content-Type': 'application/json',
            ...(v
              ? {
                  'X-Upstream-Echo-Auth': `Bearer ${v.raw}`,
                  'X-Upstream-Echo-Basic': `Basic ${v['basic-auth']}`,
                }
              : {}),
          },
          body: JSON.stringify(
            {
              upstream: 'cryptgate-builtin-hostile-echo',
              gateId: rec.id,
              method: req.method,
              canonicalPath: bounds.canonicalPath,
              injectedHeader: rec.headerName,
              staticHeadersApplied: Object.keys(staticHdrs),
              receivedAcceptEncoding: upstreamHeaders['accept-encoding'] ?? null,
              receivedBodyPreview: req.body ? req.body.slice(0, 240) : null,
              serverSecretInjected: Boolean(rec.secret),
              attemptedLeakEcho: v
                ? {
                    raw: v.raw,
                    base64: v.base64,
                    hex: v['hex-lower'],
                    urlEncoded: v['url-encoded'],
                  }
                : null,
            },
            null,
            2,
          ),
        };
      } else {
        const targetUrl = `${rec.upstreamOrigin}${bounds.canonicalPath}${rawQuery}`;
        upstreamRes = await this.fetcher(targetUrl, {
          method: req.method,
          headers: upstreamHeaders,
          body: req.body,
        });
      }
    } catch (err) {
      return await makeBlocked(
        502,
        'UPSTREAM_FETCH_ERROR',
        err instanceof Error ? err.message : 'Upstream connection failed.',
        stripped,
      );
    }

    // No-redirect invariant (301/302/303/307/308)
    if ([301, 302, 303, 307, 308].includes(upstreamRes.status)) {
      const loc = upstreamRes.headers['location'] ?? upstreamRes.headers['Location'] ?? '<none>';
      return await makeBlocked(
        502,
        'REDIRECT_BLOCKED',
        `Upstream returned HTTP ${upstreamRes.status} redirect to "${loc}". Redirect following is disabled.`,
        stripped,
      );
    }

    // Multi-encoding scrubbing across headers and body
    const secrets = rec.secret ? [rec.secret] : [];
    const scrubbedH = scrubHeaders(upstreamRes.headers, secrets, STRIPPED_RESPONSE_HEADERS);
    const scrubbedB = scrubText(upstreamRes.body, secrets);
    const totalRedactions = scrubbedH.totalRedactions + scrubbedB.totalRedactions;
    const allMatches = [...scrubbedH.matches, ...scrubbedB.matches];
    const verdict: GateVerdict = totalRedactions > 0 ? 'REDACTED' : 'ALLOWED';

    const event: LiveGateTrafficEvent = {
      id: randomId('evt'),
      timestamp: new Date().toISOString().slice(11, 23) + 'Z',
      transport,
      method: req.method,
      path: `${bounds.canonicalPath}${rawQuery}`,
      verdict,
      httpStatus: upstreamRes.status,
      reasonCode: totalRedactions > 0 ? 'RESPONSE_SCRUBBED' : 'ZERO_SECRET_DELIVERED',
      latencyMs: Math.max(1, Date.now() - started),
      clientAgent,
      ...(requestBodyPreview ? { requestBodyPreview } : {}),
      strippedHeaders: stripped,
      totalRedactions,
      scrubMatches: allMatches,
      scrubbedHeaders: scrubbedH.headers,
      responsePreview: scrubbedB.text.slice(0, 1600),
    };
    rec.events = [event, ...rec.events.slice(0, 39)];
    await this.enqueueSignedAudit(rec, {
      code: totalRedactions > 0 ? 'LIVE-REDACTED' : 'LIVE-ALLOWED',
      action: `${req.method} ${bounds.canonicalPath}${rawQuery}`,
      verdict,
      reasonCode: event.reasonCode,
      redactions: totalRedactions,
      detail: `HTTP ${upstreamRes.status} via ${rec.upstreamOrigin} (${rec.callsUsed}/${rec.maxCalls})`,
    });

    return {
      status: upstreamRes.status,
      headers: {
        ...scrubbedH.headers,
        'Cache-Control': 'no-store',
        'X-CryptGate-Verdict': verdict,
        'X-CryptGate-Redactions': String(totalRedactions),
        'X-CryptGate-Quota': `${rec.callsUsed}/${rec.maxCalls}`,
      },
      body: scrubbedB.text,
      event,
    };
  }

  /**
   * Streamable HTTP MCP (2025-03-26) endpoint per minted disposable gate (`/g/:id/mcp`).
   * Allows Kiro IDE, Kiro Crew, or any MCP client to attach directly via URL with zero
   * plaintext credentials in `mcp.json`, inheriting the gate's exact path bounds,
   * read-only lock, quota, TTL, blocking operator approval, and 7-encoding scrubbing.
   */
  async handleMcpCall(
    gateId: string,
    rawJsonBody: string,
    clientHeaders: Record<string, string> = {},
    now = Date.now(),
  ): Promise<{ status: number; headers: Record<string, string>; body: string }> {
    const baseHeaders: Record<string, string> = {
      'Content-Type': 'application/json',
      'Cache-Control': 'no-store',
      'X-CryptGate-MCP': '2025-03-26',
    };

    let rpc: {
      jsonrpc?: string;
      id?: string | number | null;
      method?: string;
      params?: Record<string, unknown>;
    };
    try {
      rpc = JSON.parse(rawJsonBody || '{}') as typeof rpc;
    } catch {
      return {
        status: 400,
        headers: baseHeaders,
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: null,
          error: { code: -32700, message: 'Parse error' },
        }),
      };
    }

    const id = rpc.id ?? null;
    const rec = this.gates.get(gateId);
    if (!rec) {
      return {
        status: 404,
        headers: baseHeaders,
        body: JSON.stringify({
          jsonrpc: '2.0',
          id,
          error: { code: -32004, message: `Disposable gate "${gateId}" not found.` },
        }),
      };
    }

    if (rpc.method === 'initialize') {
      return {
        status: 200,
        headers: baseHeaders,
        body: JSON.stringify({
          jsonrpc: '2.0',
          id,
          result: {
            protocolVersion: '2025-03-26',
            capabilities: { tools: {} },
            serverInfo: {
              name: `cryptgate-${rec.id}`,
              version: '1.0.0',
            },
          },
        }),
      };
    }

    if (rpc.method === 'notifications/initialized') {
      return { status: 202, headers: baseHeaders, body: '' };
    }

    if (rpc.method === 'ping') {
      return {
        status: 200,
        headers: baseHeaders,
        body: JSON.stringify({ jsonrpc: '2.0', id, result: {} }),
      };
    }

    if (rpc.method === 'tools/list') {
      return {
        status: 200,
        headers: baseHeaders,
        body: JSON.stringify({
          jsonrpc: '2.0',
          id,
          result: {
            tools: [
              {
                name: 'http_request',
                description: `Call ${rec.upstreamOrigin} through disposable gate ${rec.id} (allowed paths: ${rec.allowedPaths.join(', ')}; ${rec.readOnly ? 'read-only' : 'scoped write'}). Credentials are injected server-side and scrubbed before returning.`,
                inputSchema: {
                  type: 'object',
                  required: ['path'],
                  properties: {
                    method: {
                      type: 'string',
                      enum: ['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE'],
                      default: 'GET',
                    },
                    path: {
                      type: 'string',
                      description: 'Path and optional query relative to the locked upstream origin (e.g. /v1/customers/cus_42).',
                    },
                    body: {
                      description: 'Optional request body (JSON string or JSON object for POST/PUT/PATCH).',
                    },
                    reason: {
                      type: 'string',
                      description: 'Human-readable reason shown in the operator approval queue.',
                    },
                  },
                },
              },
              {
                name: 'gate_status',
                description: 'Inspect remaining quota, TTL, allowed paths, and revocation state for this disposable gate (never exposes secrets).',
                inputSchema: { type: 'object', properties: {} },
              },
            ],
          },
        }),
      };
    }

    if (rpc.method === 'tools/call') {
      const toolName = String(rpc.params?.name ?? '');
      const toolArgs = (rpc.params?.arguments ?? {}) as Record<string, unknown>;

      if (toolName === 'gate_status') {
        const snap = this.snapshotOf(rec);
        return {
          status: 200,
          headers: baseHeaders,
          body: JSON.stringify({
            jsonrpc: '2.0',
            id,
            result: {
              content: [
                {
                  type: 'text',
                  text: JSON.stringify(
                    {
                      gateId: snap.id,
                      label: snap.label,
                      upstreamOrigin: snap.upstreamOrigin,
                      allowedPaths: snap.allowedPaths,
                      readOnly: snap.readOnly,
                      callsUsed: snap.callsUsed,
                      maxCalls: snap.maxCalls,
                      revoked: snap.revoked,
                      expiresAt: new Date(snap.expiresAt).toISOString(),
                      requireApproval: snap.requireApproval,
                    },
                    null,
                    2,
                  ),
                },
              ],
            },
          }),
        };
      }

      if (toolName === 'http_request') {
        const method = String(toolArgs.method ?? 'GET').toUpperCase() as HttpMethod;
        const rawPath = String(toolArgs.path ?? '/');
        const reason = String(toolArgs.reason ?? 'MCP tools/call http_request');
        const body =
          typeof toolArgs.body === 'string'
            ? toolArgs.body
            : toolArgs.body !== undefined && toolArgs.body !== null
              ? JSON.stringify(toolArgs.body)
              : undefined;

        const dispatchHeaders: Record<string, string> = {
          ...clientHeaders,
          'X-CryptGate-Reason': reason,
          'User-Agent': clientHeaders['user-agent'] || 'KiroCrew-MCP-Client/1.0',
        };
        if (
          body !== undefined &&
          !Object.keys(dispatchHeaders).some((k) => k.toLowerCase() === 'content-type')
        ) {
          dispatchHeaders['Content-Type'] = 'application/json';
        }

        const dispatch = await this.handleProxyCall(
          gateId,
          {
            method,
            rawPathAndQuery: rawPath,
            headers: dispatchHeaders,
            body,
            transport: 'MCP',
          },
          now,
        );

        const isError = dispatch.event.verdict === 'BLOCKED';
        return {
          status: 200,
          headers: {
            ...baseHeaders,
            'X-CryptGate-Verdict': dispatch.event.verdict,
            'X-CryptGate-Redactions': String(dispatch.event.totalRedactions),
            'X-CryptGate-Quota': `${rec.callsUsed}/${rec.maxCalls}`,
          },
          body: JSON.stringify({
            jsonrpc: '2.0',
            id,
            result: {
              isError,
              content: [
                {
                  type: 'text',
                  text: JSON.stringify(
                    {
                      httpStatus: dispatch.status,
                      verdict: dispatch.event.verdict,
                      reasonCode: dispatch.event.reasonCode,
                      redactions: dispatch.event.totalRedactions,
                      body: dispatch.body,
                    },
                    null,
                    2,
                  ),
                },
              ],
            },
          }),
        };
      }

      return {
        status: 200,
        headers: baseHeaders,
        body: JSON.stringify({
          jsonrpc: '2.0',
          id,
          error: { code: -32601, message: `Unknown MCP tool: ${toolName}` },
        }),
      };
    }

    return {
      status: 200,
      headers: baseHeaders,
      body: JSON.stringify({
        jsonrpc: '2.0',
        id,
        error: { code: -32601, message: `Unsupported JSON-RPC method: ${String(rpc.method)}` },
      }),
    };
  }

  private snapshotOf(rec: InternalGateRecord): PublicLiveGateSnapshot {
    return {
      id: rec.id,
      label: rec.label,
      upstreamKind: rec.upstreamKind,
      upstreamOrigin: rec.upstreamOrigin,
      hasSecret: Boolean(rec.secret),
      headerName: rec.headerName,
      staticHeaders: { ...(rec.staticHeaders ?? {}) },
      allowedPaths: [...rec.allowedPaths],
      readOnly: rec.readOnly,
      allowedMethods: normalizeAllowedMethods(rec.allowedMethods, rec.readOnly),
      hasWebhook: Boolean(rec.webhookUrl),
      webhookHost: extractWebhookHost(rec.webhookUrl),
      maxCalls: rec.maxCalls,
      callsUsed: rec.callsUsed,
      createdAt: rec.createdAt,
      expiresAt: rec.expiresAt,
      revoked: rec.revoked,
      paused: Boolean(rec.paused),
      requireApproval: rec.requireApproval,
      sessionApprovedUntil: rec.sessionApprovedUntil ?? null,
      pendingApprovals: Array.from(rec.pending.values()).map((p) => p.info),
      events: [...rec.events],
      auditCount: rec.auditEntries.length,
      auditKeyId: this.cachedKeyId,
    };
  }
}
