import { describe, expect, it } from 'vitest';
import worker, {
  GateCoordinator,
  type DurableObjectStateLike,
  type SqlStorageLike,
  type WorkerEnv,
} from '../../../worker/src/index.js';
import {
  importAuditPublicKey,
  verifyAuditChain,
  verifySignedReceipt,
  type SignedAuditEntry,
  type SignedAuditReceipt,
} from '../src/index.js';

/**
 * Minimal in-memory SQL mock emulating Cloudflare Durable Object `ctx.storage.sql`
 * for the `live_gates` and `coordinator_meta` tables across cold restarts.
 */
function createMockSqliteStorage(): SqlStorageLike & {
  dumpLiveGatePayloads(): Map<string, string>;
} {
  const liveGates = new Map<string, { id: string; expires_at: number; payload: string }>();
  const meta = new Map<string, string>();

  return {
    dumpLiveGatePayloads() {
      const out = new Map<string, string>();
      for (const [k, v] of liveGates.entries()) out.set(k, v.payload);
      return out;
    },
    exec(query: string, ...bindings: unknown[]) {
      const sql = query.trim().replace(/\s+/g, ' ');
      if (sql.startsWith('CREATE TABLE')) {
        return { toArray: () => [] };
      }
      if (sql === 'SELECT payload FROM live_gates') {
        return {
          toArray: () => Array.from(liveGates.values()).map((r) => ({ payload: r.payload })),
        };
      }
      if (sql.startsWith('INSERT OR REPLACE INTO live_gates')) {
        const [id, expiresAt, payload] = bindings as [string, number, string];
        liveGates.set(id, { id, expires_at: expiresAt, payload });
        return { toArray: () => [] };
      }
      if (sql.startsWith('DELETE FROM live_gates')) {
        const [id] = bindings as [string];
        liveGates.delete(id);
        return { toArray: () => [] };
      }
      const metaSelect = sql.match(/^SELECT value FROM coordinator_meta WHERE key = '([^']+)'/);
      if (metaSelect) {
        const val = meta.get(metaSelect[1]!);
        return { toArray: () => (val ? [{ value: val }] : []) };
      }
      const metaInsert = sql.match(
        /^INSERT OR REPLACE INTO coordinator_meta \(key, value\) VALUES \('([^']+)', \?\)/,
      );
      if (metaInsert) {
        const [value] = bindings as [string];
        meta.set(metaInsert[1]!, value);
        return { toArray: () => [] };
      }
      throw new Error(`Unsupported mock SQL: ${sql}`);
    },
  };
}

function createMockEnv(ctx?: DurableObjectStateLike): WorkerEnv {
  const coordinator = new GateCoordinator(ctx);
  return {
    GATE_COORDINATOR: {
      idFromName: (name: string) => name,
      get: () => coordinator,
    },
    ASSETS: {
      fetch: async (req: Request) =>
        new Response(`static:${new URL(req.url).pathname}`, {
          status: 200,
          headers: { 'Content-Type': 'text/plain' },
        }),
    },
  };
}

describe('Cloudflare Worker + SQLite-backed GateCoordinator Durable Object', () => {
  it('enforces operatorToken auth (blocks self-approval & enumeration), handles /g/:id/mcp, and signs ECDSA receipts', async () => {
    const env = createMockEnv();
    const secret = 'cg_worker_do_secret_5544+AB/CD=';

    // 1. Mint a live disposable gate — returns operatorToken ONCE
    const createRes = await worker.fetch(
      new Request('https://cryptgate.example/api/gates', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          label: 'Worker DO MCP Gate',
          upstreamKind: 'builtin-echo',
          secretValue: secret,
          allowedPaths: ['/v1/customers/*'],
          readOnly: true,
          maxCalls: 4,
          ttlMinutes: 15,
          requireApproval: true,
        }),
      }),
      env,
    );
    expect(createRes.status).toBe(201);
    const created = (await createRes.json()) as {
      id: string;
      hasSecret: boolean;
      operatorToken: string;
    };
    expect(created.id).toMatch(/^cg_/);
    expect(created.operatorToken).toMatch(/^op_[0-9a-f]{64}$/);
    expect(created.hasSecret).toBe(true);
    expect(JSON.stringify(created)).not.toContain(secret);

    // 2. Multi-tenant isolation: unauthenticated GET /api/gates returns empty list
    const anonList = await worker.fetch(
      new Request('https://cryptgate.example/api/gates', { method: 'GET' }),
      env,
    );
    expect(((await anonList.json()) as { gates: unknown[] }).gates).toHaveLength(0);

    const authedList = await worker.fetch(
      new Request('https://cryptgate.example/api/gates', {
        method: 'GET',
        headers: { 'X-CryptGate-Operator-Tokens': created.operatorToken },
      }),
      env,
    );
    const authedListJson = (await authedList.json()) as { gates: Array<{ id: string }> };
    expect(authedListJson.gates).toHaveLength(1);
    // Public snapshot must NEVER echo operatorToken back
    expect(JSON.stringify(authedListJson)).not.toContain(created.operatorToken);

    // Unauthenticated GET /api/gates/:id must fail 401
    const unauthedPoll = await worker.fetch(
      new Request(`https://cryptgate.example/api/gates/${created.id}`, { method: 'GET' }),
      env,
    );
    expect(unauthedPoll.status).toBe(401);

    // 3. Streamable HTTP MCP protocol checks: OPTIONS -> 204, GET -> 405
    const optRes = await worker.fetch(
      new Request(`https://cryptgate.example/g/${created.id}/mcp`, { method: 'OPTIONS' }),
      env,
    );
    expect(optRes.status).toBe(204);

    const getMcpRes = await worker.fetch(
      new Request(`https://cryptgate.example/g/${created.id}/mcp`, { method: 'GET' }),
      env,
    );
    expect(getMcpRes.status).toBe(405);

    // 4. Blocking MCP tools/call: agent attempting self-approval WITHOUT operatorToken gets 401!
    const pendingMcpPromise = worker.fetch(
      new Request(`https://cryptgate.example/g/${created.id}/mcp`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 2,
          method: 'tools/call',
          params: {
            name: 'http_request',
            arguments: {
              method: 'GET',
              path: '/v1/customers/cus_42',
              reason: 'Worker DO test check',
            },
          },
        }),
      }),
      env,
    );

    await new Promise((r) => setTimeout(r, 15));
    const pollRes = await worker.fetch(
      new Request(`https://cryptgate.example/api/gates/${created.id}`, {
        method: 'GET',
        headers: { 'X-CryptGate-Operator-Token': created.operatorToken },
      }),
      env,
    );
    expect(pollRes.status).toBe(200);
    const polled = (await pollRes.json()) as { pendingApprovals: Array<{ ticketId: string }> };
    expect(polled.pendingApprovals).toHaveLength(1);
    const ticketId = polled.pendingApprovals[0]!.ticketId;

    // Self-approval attempt by untrusted agent -> BLOCKED 401
    const selfApproveAttempt = await worker.fetch(
      new Request(`https://cryptgate.example/api/gates/${created.id}/approvals/${ticketId}`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-CryptGate-Operator-Token': 'op_forged_agent_token',
        },
        body: JSON.stringify({ decision: 'approve' }),
      }),
      env,
    );
    expect(selfApproveAttempt.status).toBe(401);

    // Legitimate operator approves with valid X-CryptGate-Operator-Token -> unblocks!
    const approveRes = await worker.fetch(
      new Request(`https://cryptgate.example/api/gates/${created.id}/approvals/${ticketId}`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-CryptGate-Operator-Token': created.operatorToken,
        },
        body: JSON.stringify({ decision: 'approve' }),
      }),
      env,
    );
    expect(approveRes.status).toBe(200);

    const mcpCallRes = await pendingMcpPromise;
    expect(mcpCallRes.status).toBe(200);
    expect(mcpCallRes.headers.get('X-CryptGate-Verdict')).toBe('REDACTED');
    const mcpBody = await mcpCallRes.text();
    expect(mcpBody).not.toContain(secret);
    expect(mcpBody).not.toContain(Buffer.from(secret).toString('base64'));

    // 5. Traversal attack over raw HTTP proxy returns 403 immediately
    const travRes = await worker.fetch(
      new Request(`https://cryptgate.example/g/${created.id}/v1/customers/%252e%252e/payouts`, {
        method: 'GET',
      }),
      env,
    );
    expect(travRes.status).toBe(403);
    expect(await travRes.text()).toContain('PATH_TRAVERSAL_BLOCKED');

    // 6. Export live ECDSA P-256 signed receipt (requires operatorToken) & verify cryptographically!
    const unauthedReceipt = await worker.fetch(
      new Request(`https://cryptgate.example/api/gates/${created.id}/receipt`, { method: 'GET' }),
      env,
    );
    expect(unauthedReceipt.status).toBe(401);

    const receiptRes = await worker.fetch(
      new Request(`https://cryptgate.example/api/gates/${created.id}/receipt`, {
        method: 'GET',
        headers: { 'X-CryptGate-Operator-Token': created.operatorToken },
      }),
      env,
    );
    expect(receiptRes.status).toBe(200);
    const receipt = (await receiptRes.json()) as SignedAuditReceipt;
    expect(receipt.events.length).toBeGreaterThanOrEqual(2);
    const receiptCheck = await verifySignedReceipt(receipt);
    expect(receiptCheck.valid).toBe(true);

    // 7. Unauthorized revoke gets 401; operator revoke returns 200 -> 410 GATE_REVOKED
    const badRevoke = await worker.fetch(
      new Request(`https://cryptgate.example/api/gates/${created.id}/revoke`, { method: 'POST' }),
      env,
    );
    expect(badRevoke.status).toBe(401);

    const revokeRes = await worker.fetch(
      new Request(`https://cryptgate.example/api/gates/${created.id}/revoke`, {
        method: 'POST',
        headers: { 'X-CryptGate-Operator-Token': created.operatorToken },
      }),
      env,
    );
    expect(revokeRes.status).toBe(200);

    const afterRevoke = await worker.fetch(
      new Request(`https://cryptgate.example/g/${created.id}/v1/customers/cus_42`, { method: 'GET' }),
      env,
    );
    expect(afterRevoke.status).toBe(410);
    expect(await afterRevoke.text()).toContain('GATE_REVOKED');
  });

  it('survives Durable Object hibernation/cold-restart via SQLite storage with intact quota and ECDSA chain', async () => {
    const sharedSql = createMockSqliteStorage();
    const doState: DurableObjectStateLike = { storage: { sql: sharedSql } };

    // Boot #1: mint gate and execute 1 live proxy call
    const env1 = createMockEnv(doState);
    const createRes = await worker.fetch(
      new Request('https://cryptgate.example/api/gates', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          label: 'Hibernation Durable Gate',
          upstreamKind: 'builtin-echo',
          allowedPaths: ['/v1/items/*'],
          readOnly: true,
          maxCalls: 2,
          ttlMinutes: 15,
          requireApproval: false,
        }),
      }),
      env1,
    );
    const created = (await createRes.json()) as { id: string; operatorToken: string };

    const call1 = await worker.fetch(
      new Request(`https://cryptgate.example/g/${created.id}/v1/items/1`, { method: 'GET' }),
      env1,
    );
    expect(call1.status).toBe(200);
    expect(call1.headers.get('X-CryptGate-Quota')).toBe('1/2');

    // Simulate full Durable Object eviction & cold restart (brand new GateCoordinator over same SQLite)
    const env2 = createMockEnv(doState);

    // Gate must still exist, quota must continue from 1/2 -> 2/2, third call must hit 429!
    const call2 = await worker.fetch(
      new Request(`https://cryptgate.example/g/${created.id}/v1/items/2`, { method: 'GET' }),
      env2,
    );
    expect(call2.status).toBe(200);
    expect(call2.headers.get('X-CryptGate-Quota')).toBe('2/2');

    const call3 = await worker.fetch(
      new Request(`https://cryptgate.example/g/${created.id}/v1/items/3`, { method: 'GET' }),
      env2,
    );
    expect(call3.status).toBe(429);

    // Exported ECDSA P-256 receipt across BOTH DO instances must verify 100% intact!
    const receiptRes = await worker.fetch(
      new Request(`https://cryptgate.example/api/gates/${created.id}/receipt`, {
        method: 'GET',
        headers: { 'X-CryptGate-Operator-Token': created.operatorToken },
      }),
      env2,
    );
    expect(receiptRes.status).toBe(200);
    const receipt = (await receiptRes.json()) as SignedAuditReceipt;
    expect(receipt.events).toHaveLength(3);
    const verified = await verifySignedReceipt(receipt);
    expect(verified.valid).toBe(true);
  });

  it('persists 15m session approval across Durable Object cold restarts, injects custom x-api-key header, and captures scrubbedHeaders', async () => {
    const sharedSql = createMockSqliteStorage();
    const doState: DurableObjectStateLike = { storage: { sql: sharedSql } };
    const env1 = createMockEnv(doState);

    const createRes = await worker.fetch(
      new Request('https://cryptgate.example/api/gates', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          label: 'Anthropic Scoped Write Gate',
          upstreamKind: 'builtin-echo',
          headerName: 'x-api-key',
          headerPrefix: '',
          allowedPaths: ['/v1/messages'],
          readOnly: false,
          maxCalls: 5,
          ttlMinutes: 15,
          requireApproval: true,
        }),
      }),
      env1,
    );
    const created = (await createRes.json()) as { id: string; operatorToken: string };

    // 1. Fire POST with JSON body -> pauses for clearance
    const pendingPost = worker.fetch(
      new Request(`https://cryptgate.example/g/${created.id}/v1/messages`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'triage', ticket: 409 }),
      }),
      env1,
    );
    await new Promise((r) => setTimeout(r, 15));
    const poll = await worker.fetch(
      new Request(`https://cryptgate.example/api/gates/${created.id}`, {
        headers: { 'X-CryptGate-Operator-Token': created.operatorToken },
      }),
      env1,
    );
    const pollJson = (await poll.json()) as { pendingApprovals: Array<{ ticketId: string }> };
    const ticketId = pollJson.pendingApprovals[0]!.ticketId;

    // 2. Operator stamps 15m Session approval!
    const approveSession = await worker.fetch(
      new Request(`https://cryptgate.example/api/gates/${created.id}/approvals/${ticketId}`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-CryptGate-Operator-Token': created.operatorToken,
        },
        body: JSON.stringify({ decision: 'approve-session' }),
      }),
      env1,
    );
    expect(approveSession.status).toBe(200);
    const postRes1 = await pendingPost;
    expect(postRes1.status).toBe(200);
    const body1 = await postRes1.text();
    expect(body1).toContain('"injectedHeader": "x-api-key"');
    expect(body1).toContain('\\"ticket\\":409');

    // Verify scrubbedHeaders are stored on the event (2 header redactions + 4 body = 6 total)
    const afterSnapRes = await worker.fetch(
      new Request(`https://cryptgate.example/api/gates/${created.id}`, {
        headers: { 'X-CryptGate-Operator-Token': created.operatorToken },
      }),
      env1,
    );
    const afterSnap = (await afterSnapRes.json()) as {
      sessionApprovedUntil: number | null;
      events: Array<{ scrubbedHeaders?: Record<string, string>; totalRedactions: number }>;
    };
    expect(afterSnap.sessionApprovedUntil).toBeGreaterThan(Date.now());
    expect(afterSnap.events[0]!.totalRedactions).toBe(6);
    expect(JSON.stringify(afterSnap.events[0]!.scrubbedHeaders)).toContain('[REDACTED:');

    // 3. Cold-restart Durable Object -> 2nd POST completes IMMEDIATELY without blocking!
    const env2 = createMockEnv(doState);
    const postRes2 = await worker.fetch(
      new Request(`https://cryptgate.example/g/${created.id}/v1/messages`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'follow-up' }),
      }),
      env2,
    );
    expect(postRes2.status).toBe(200);
    expect(postRes2.headers.get('X-CryptGate-Quota')).toBe('2/5');
  });

  it('encrypts secrets at-rest with AES-256-GCM in SQLite, survives restart, and shreds ciphertext on Revoke', async () => {
    const sharedSql = createMockSqliteStorage();
    const doState: DurableObjectStateLike = { storage: { sql: sharedSql } };
    const env1 = createMockEnv(doState);
    const sensitiveSecret = 'cg_aes_gcm_test_secret_778899+XYZ/00=';

    const createRes = await worker.fetch(
      new Request('https://cryptgate.example/api/gates', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          label: 'AES-GCM At-Rest Gate',
          upstreamKind: 'builtin-echo',
          secretValue: sensitiveSecret,
          allowedPaths: ['/v1/*'],
          readOnly: true,
          maxCalls: 5,
          ttlMinutes: 15,
          requireApproval: false,
        }),
      }),
      env1,
    );
    const created = (await createRes.json()) as { id: string; operatorToken: string; hasSecret: boolean };
    expect(created.hasSecret).toBe(true);

    // 1. Inspect RAW SQLite storage: plaintext secret MUST NEVER appear on disk, only AES-256-GCM envelope!
    const rawRowBefore = sharedSql.dumpLiveGatePayloads().get(created.id) ?? '';
    expect(rawRowBefore).not.toContain(sensitiveSecret);
    expect(rawRowBefore).toContain('"alg":"AES-256-GCM"');
    expect(rawRowBefore).toContain('"secret":null');

    // 2. Cold restart Durable Object -> decrypted secret still injects & scrubs cleanly!
    const env2 = createMockEnv(doState);
    const callAfterRestart = await worker.fetch(
      new Request(`https://cryptgate.example/g/${created.id}/v1/check`, { method: 'GET' }),
      env2,
    );
    expect(callAfterRestart.status).toBe(200);
    expect(callAfterRestart.headers.get('X-CryptGate-Verdict')).toBe('REDACTED');
    const bodyAfterRestart = await callAfterRestart.text();
    expect(bodyAfterRestart).not.toContain(sensitiveSecret);
    expect(bodyAfterRestart).toContain('[REDACTED:');

    // 3. Revoke gate -> secret ciphertext is SHREDDED immediately from SQLite & hasSecret becomes false!
    const revRes = await worker.fetch(
      new Request(`https://cryptgate.example/api/gates/${created.id}/revoke`, {
        method: 'POST',
        headers: { 'X-CryptGate-Operator-Token': created.operatorToken },
      }),
      env2,
    );
    expect(revRes.status).toBe(200);
    const revSnap = (await revRes.json()) as { revoked: boolean; hasSecret: boolean };
    expect(revSnap.revoked).toBe(true);
    expect(revSnap.hasSecret).toBe(false);

    const rawRowAfter = sharedSql.dumpLiveGatePayloads().get(created.id) ?? '';
    expect(rawRowAfter).not.toContain(sensitiveSecret);
    expect(rawRowAfter).toContain('"encryptedSecret":null');
    expect(rawRowAfter).toContain('"secret":null');
  });

  it('serves stateless /api/gate signed receipts and static ASSETS fallback', async () => {
    const env = createMockEnv();
    const res = await worker.fetch(
      new Request('https://cryptgate.example/api/gate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ scenarioId: 'ATK-03' }),
      }),
      env,
    );
    expect(res.status).toBe(200);
    expect(res.headers.get('X-CryptGate-Server-Isolated')).toBe('true');
    const data = (await res.json()) as {
      serverIsolated: boolean;
      serverPublicJwk: JsonWebKey;
      signedReceipt: SignedAuditEntry;
    };
    expect(data.serverIsolated).toBe(true);
    const pubKey = await importAuditPublicKey(data.serverPublicJwk);
    const verified = await verifyAuditChain([data.signedReceipt], pubKey);
    expect(verified.valid).toBe(true);

    const staticRes = await worker.fetch(new Request('https://cryptgate.example/index.html'), env);
    expect(staticRes.status).toBe(200);
    expect(await staticRes.text()).toBe('static:/index.html');
  });

  it('serves GET /api/health, rejects >1MiB bodies with 413, and shreds expired secrets on DO alarm()', async () => {
    const sharedSql = createMockSqliteStorage();
    let scheduledAlarm: number | Date | null = null;
    const doState = {
      storage: {
        sql: sharedSql,
        setAlarm: async (t: number | Date) => {
          scheduledAlarm = t;
        },
      },
    };
    const coordinator = new GateCoordinator(doState);
    const env = {
      GATE_COORDINATOR: {
        idFromName: () => 'default',
        get: () => ({ fetch: (req: Request) => coordinator.fetch(req) }),
      },
      ASSETS: { fetch: async () => new Response('ok') },
    };

    // 1. Health endpoint
    const healthRes = await worker.fetch(new Request('https://cryptgate.example/api/health'), env);
    expect(healthRes.status).toBe(200);
    const health = (await healthRes.json()) as { ok: boolean; service: string };
    expect(health.ok).toBe(true);
    expect(health.service).toBe('cryptgate');

    // 2. Oversized >1MiB request body rejected with 413 PAYLOAD_TOO_LARGE
    const hugeBody = 'x'.repeat(1024 * 1024 + 128);
    const tooBigRes = await worker.fetch(
      new Request('https://cryptgate.example/api/gates', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: hugeBody,
      }),
      env,
    );
    expect(tooBigRes.status).toBe(413);
    expect(await tooBigRes.text()).toContain('PAYLOAD_TOO_LARGE');

    // 3. Create 1-minute gate -> setAlarm scheduled -> alarm() after expiry shreds SQLite secret with zero traffic!
    const secret = 'sk_live_alarm_shred_99887766';
    const createRes = await worker.fetch(
      new Request('https://cryptgate.example/api/gates', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          label: 'Alarm TTL Gate',
          upstreamKind: 'builtin-echo',
          secretValue: secret,
          allowedPaths: ['/v1/*'],
          readOnly: true,
          maxCalls: 5,
          ttlMinutes: 1,
          requireApproval: false,
        }),
      }),
      env,
    );
    expect(createRes.status).toBe(201);
    const created = (await createRes.json()) as { id: string; expiresAt: number; operatorToken: string };
    expect(scheduledAlarm).not.toBeNull();
    expect(sharedSql.dumpLiveGatePayloads().get(created.id)).toContain('"alg":"AES-256-GCM"');

    // Trigger Durable Object alarm right after TTL expiry (zero proxy requests made!)
    await coordinator.alarm(created.expiresAt + 5000);
    const rowAfterAlarm = sharedSql.dumpLiveGatePayloads().get(created.id) ?? '';
    expect(rowAfterAlarm).toContain('"encryptedSecret":null');
    expect(rowAfterAlarm).toContain('"secret":null');
  });

  it('enforces operator auth on PATCH /api/gates/:id and persists paused/policy updates in SQLite', async () => {
    const sharedSql = createMockSqliteStorage();
    const doState: DurableObjectStateLike = { storage: { sql: sharedSql } };
    const env = createMockEnv(doState);

    const createRes = await worker.fetch(
      new Request('https://cryptgate.example/api/gates', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          label: 'Patchable DO Proxy',
          upstreamKind: 'builtin-echo',
          allowedPaths: ['/v1/customers/*'],
          readOnly: true,
          maxCalls: 5,
          ttlMinutes: 15,
          requireApproval: false,
        }),
      }),
      env,
    );
    const created = (await createRes.json()) as { id: string; operatorToken: string };

    // Unauthorized PATCH -> 401
    const unauthPatch = await worker.fetch(
      new Request(`https://cryptgate.example/api/gates/${created.id}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ paused: true }),
      }),
      env,
    );
    expect(unauthPatch.status).toBe(401);

    // Operator PATCH pause -> 200 and live proxy returns 423 GATE_PAUSED
    const pauseRes = await worker.fetch(
      new Request(`https://cryptgate.example/api/gates/${created.id}`, {
        method: 'PATCH',
        headers: {
          'Content-Type': 'application/json',
          'X-CryptGate-Operator-Token': created.operatorToken,
        },
        body: JSON.stringify({ paused: true, allowedPaths: ['/v1/customers/*', '/v1/orders/*'] }),
      }),
      env,
    );
    expect(pauseRes.status).toBe(200);
    const pausedSnap = (await pauseRes.json()) as { paused: boolean; allowedPaths: string[] };
    expect(pausedSnap.paused).toBe(true);
    expect(pausedSnap.allowedPaths).toEqual(['/v1/customers/*', '/v1/orders/*']);

    // Cold-restart Durable Object over same SQLite -> paused state persists!
    const envAfterRestart = createMockEnv(doState);
    const callWhilePaused = await worker.fetch(
      new Request(`https://cryptgate.example/g/${created.id}/v1/orders/ord_1`, { method: 'GET' }),
      envAfterRestart,
    );
    expect(callWhilePaused.status).toBe(423);
    expect(await callWhilePaused.text()).toContain('GATE_PAUSED');

    // Operator resumes -> /v1/orders/ord_1 succeeds!
    const resumeRes = await worker.fetch(
      new Request(`https://cryptgate.example/api/gates/${created.id}`, {
        method: 'PATCH',
        headers: {
          'Content-Type': 'application/json',
          'X-CryptGate-Operator-Token': created.operatorToken,
        },
        body: JSON.stringify({ paused: false }),
      }),
      envAfterRestart,
    );
    expect(resumeRes.status).toBe(200);

    const callAfterResume = await worker.fetch(
      new Request(`https://cryptgate.example/g/${created.id}/v1/orders/ord_1`, { method: 'GET' }),
      envAfterRestart,
    );
    expect(callAfterResume.status).toBe(200);
    expect(await callAfterResume.text()).toContain('ord_1');
  });

  it('persists PATCH extendMinutes + staticHeaders in SQLite and reschedules DO alarm', async () => {
    const sharedSql = createMockSqliteStorage();
    const alarms: number[] = [];
    const doState: DurableObjectStateLike = {
      storage: {
        sql: sharedSql,
        setAlarm: async (t: number | Date) => {
          alarms.push(typeof t === 'number' ? t : t.getTime());
        },
      },
    };
    const env = createMockEnv(doState);

    const createRes = await worker.fetch(
      new Request('https://cryptgate.example/api/gates', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          label: 'Extendable DO Proxy',
          upstreamKind: 'builtin-echo',
          allowedPaths: ['/v1/*'],
          readOnly: true,
          maxCalls: 5,
          ttlMinutes: 10,
          requireApproval: false,
        }),
      }),
      env,
    );
    const created = (await createRes.json()) as {
      id: string;
      operatorToken: string;
      expiresAt: number;
    };
    expect(alarms.length).toBe(1);

    const patchRes = await worker.fetch(
      new Request(`https://cryptgate.example/api/gates/${created.id}`, {
        method: 'PATCH',
        headers: {
          'Content-Type': 'application/json',
          'X-CryptGate-Operator-Token': created.operatorToken,
        },
        body: JSON.stringify({
          extendMinutes: 15,
          staticHeaders: { 'anthropic-version': '2023-06-01' },
        }),
      }),
      env,
    );
    expect(patchRes.status).toBe(200);
    const patched = (await patchRes.json()) as {
      expiresAt: number;
      staticHeaders: Record<string, string>;
    };
    expect(patched.expiresAt).toBe(created.expiresAt + 15 * 60_000);
    expect(patched.staticHeaders).toEqual({ 'anthropic-version': '2023-06-01' });
    expect(alarms.length).toBe(2);
    expect(alarms[1]).toBeGreaterThan(alarms[0]!);

    // Survives cold restart and echoes staticHeadersApplied
    const envAfterRestart = createMockEnv(doState);
    const echoRes = await worker.fetch(
      new Request(`https://cryptgate.example/g/${created.id}/v1/check`, { method: 'GET' }),
      envAfterRestart,
    );
    expect(echoRes.status).toBe(200);
    expect(await echoRes.text()).toContain('anthropic-version');
  });

  it('encrypts rotated secretValue and webhookUrl with AES-256-GCM in SQLite and enforces allowedMethods across restart', async () => {
    const sharedSql = createMockSqliteStorage();
    const doState: DurableObjectStateLike = { storage: { sql: sharedSql } };
    const env1 = createMockEnv(doState);

    const webhookSecretUrl = 'https://hooks.slack.com/services/T11/B22/DO_SECRET_PATH_999';
    const createRes = await worker.fetch(
      new Request('https://cryptgate.example/api/gates', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          label: 'Method + Rotate DO Proxy',
          upstreamKind: 'builtin-echo',
          secretValue: 'cg_do_secret_v1_old',
          allowedPaths: ['/v1/messages'],
          readOnly: false,
          allowedMethods: ['GET', 'POST'],
          webhookUrl: webhookSecretUrl,
          maxCalls: 5,
          ttlMinutes: 15,
          requireApproval: false,
        }),
      }),
      env1,
    );
    expect(createRes.status).toBe(201);
    const created = (await createRes.json()) as {
      id: string;
      operatorToken: string;
      allowedMethods: string[];
      hasWebhook: boolean;
      webhookHost: string | null;
    };
    expect(created.allowedMethods).toEqual(['GET', 'POST']);
    expect(created.hasWebhook).toBe(true);
    expect(created.webhookHost).toBe('hooks.slack.com');
    expect(JSON.stringify(created)).not.toContain('DO_SECRET_PATH_999');

    // Rotate secret via PATCH -> neither old/new secret nor webhook path appears in raw SQLite!
    const rotateRes = await worker.fetch(
      new Request(`https://cryptgate.example/api/gates/${created.id}`, {
        method: 'PATCH',
        headers: {
          'Content-Type': 'application/json',
          'X-CryptGate-Operator-Token': created.operatorToken,
        },
        body: JSON.stringify({ secretValue: 'cg_do_secret_v2_rotated_777' }),
      }),
      env1,
    );
    expect(rotateRes.status).toBe(200);

    const rawRow = sharedSql.dumpLiveGatePayloads().get(created.id) ?? '';
    expect(rawRow).not.toContain('cg_do_secret_v2_rotated_777');
    expect(rawRow).not.toContain('DO_SECRET_PATH_999');
    expect(rawRow).toContain('"encryptedSecret"');
    expect(rawRow).toContain('"encryptedWebhookUrl"');

    // Cold-restart DO -> POST works with rotated key scrubbed, DELETE blocked 403!
    const env2 = createMockEnv(doState);
    const postRes = await worker.fetch(
      new Request(`https://cryptgate.example/g/${created.id}/v1/messages`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ hello: 'world' }),
      }),
      env2,
    );
    expect(postRes.status).toBe(200);
    const postBody = await postRes.text();
    expect(postBody).not.toContain('cg_do_secret_v2_rotated_777');
    expect(postBody).toContain('[REDACTED:');

    const delRes = await worker.fetch(
      new Request(`https://cryptgate.example/g/${created.id}/v1/messages`, { method: 'DELETE' }),
      env2,
    );
    expect(delRes.status).toBe(403);

    // Revoke shreds both encryptedSecret and encryptedWebhookUrl
    await worker.fetch(
      new Request(`https://cryptgate.example/api/gates/${created.id}/revoke`, {
        method: 'POST',
        headers: { 'X-CryptGate-Operator-Token': created.operatorToken },
      }),
      env2,
    );
    const rawAfterRevoke = sharedSql.dumpLiveGatePayloads().get(created.id) ?? '';
    expect(rawAfterRevoke).toContain('"encryptedSecret":null');
    expect(rawAfterRevoke).toContain('"encryptedWebhookUrl":null');
  });

  it('enforces per-IP rate limiting (HTTP 429) on POST /api/gates and operator auth on webhook-test', async () => {
    const coordinator = new GateCoordinator(undefined, undefined, { maxCreatePerMinute: 2 });
    const env: WorkerEnv = {
      GATE_COORDINATOR: {
        idFromName: () => 'rate-test',
        get: () => coordinator,
      },
      ASSETS: { fetch: async () => new Response('ok') },
    };

    const makeCreate = (ip: string) =>
      worker.fetch(
        new Request('https://cryptgate.example/api/gates', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'CF-Connecting-IP': ip,
          },
          body: JSON.stringify({
            label: 'Rate Test Proxy',
            upstreamKind: 'builtin-echo',
            allowedPaths: ['/v1/*'],
            readOnly: true,
            maxCalls: 5,
            ttlMinutes: 5,
            requireApproval: false,
          }),
        }),
        env,
      );

    const r1 = await makeCreate('203.0.113.10');
    expect(r1.status).toBe(201);
    const created = (await r1.json()) as { id: string; operatorToken: string };

    const r2 = await makeCreate('203.0.113.10');
    expect(r2.status).toBe(201);

    // 3rd creation from same IP within 60s -> 429 RATE_LIMITED with Retry-After
    const r3 = await makeCreate('203.0.113.10');
    expect(r3.status).toBe(429);
    expect(r3.headers.get('Retry-After')).toBeTruthy();
    expect(await r3.text()).toContain('RATE_LIMITED');

    // Different IP is unaffected
    const otherIp = await makeCreate('203.0.113.99');
    expect(otherIp.status).toBe(201);

    // Unauthenticated webhook-test -> 401; operator-authed without webhook -> 400 clean error
    const unauthWh = await worker.fetch(
      new Request(`https://cryptgate.example/api/gates/${created.id}/webhook-test`, {
        method: 'POST',
      }),
      env,
    );
    expect(unauthWh.status).toBe(401);

    const noWh = await worker.fetch(
      new Request(`https://cryptgate.example/api/gates/${created.id}/webhook-test`, {
        method: 'POST',
        headers: { 'X-CryptGate-Operator-Token': created.operatorToken },
      }),
      env,
    );
    expect(noWh.status).toBe(400);
    expect(await noWh.text()).toContain('No approval webhook');
  });

  it('falls back cleanly to isolate coordinator instead of HTTP 500 if Durable Objects free-tier quota is exceeded', async () => {
    const quotaEnv: WorkerEnv = {
      GATE_COORDINATOR: {
        idFromName: () => 'quota-exceeded',
        get: () => ({
          fetch: async () => {
            throw new Error('Exceeded allowed volume of requests in Durable Objects free tier.');
          },
        }),
      },
      ASSETS: { fetch: async () => new Response('ok') },
    };

    const createRes = await worker.fetch(
      new Request('https://cryptgate.example/api/gates', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          label: 'Fallback Proxy',
          upstreamKind: 'builtin-echo',
          allowedPaths: ['/v1/customers/*'],
          readOnly: true,
          maxCalls: 5,
          ttlMinutes: 5,
          requireApproval: false,
        }),
      }),
      quotaEnv,
    );
    expect(createRes.status).toBe(201);
    expect(createRes.headers.get('X-CryptGate-Storage')).toBe('isolate-fallback');
    const created = (await createRes.json()) as { id: string; operatorToken: string };
    expect(created.id).toMatch(/^cg_/);

    const callRes = await worker.fetch(
      new Request(`https://cryptgate.example/g/${created.id}/v1/customers/cus_42`, {
        method: 'GET',
      }),
      quotaEnv,
    );
    expect(callRes.status).toBe(200);
    expect(callRes.headers.get('X-CryptGate-Storage')).toBe('isolate-fallback');
    expect(await callRes.text()).toContain('[REDACTED:');
  });
});
