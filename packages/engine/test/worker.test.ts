import { describe, expect, it } from 'vitest';
import worker, { GateCoordinator, type WorkerEnv } from '../../../worker/src/index.js';
import {
  importAuditPublicKey,
  verifyAuditChain,
  type SignedAuditEntry,
} from '../src/index.js';

function createMockEnv(): WorkerEnv {
  const coordinator = new GateCoordinator();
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

describe('Cloudflare Worker + GateCoordinator Durable Object', () => {
  it('routes /api/gates, /g/:id/mcp, blocking approvals, /g/:id/*, and revoke through one consistent Durable Object', async () => {
    const env = createMockEnv();
    const secret = 'cg_worker_do_secret_5544+AB/CD=';

    // 1. Mint a live disposable gate with blocking approval enabled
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
    const created = (await createRes.json()) as { id: string; hasSecret: boolean };
    expect(created.id).toMatch(/^cg_/);
    expect(created.hasSecret).toBe(true);
    expect(JSON.stringify(created)).not.toContain(secret);

    // 2. Streamable HTTP MCP protocol checks: OPTIONS -> 204, GET -> 405, POST initialize/tools/list -> 200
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

    const statusMcpRes = await worker.fetch(
      new Request(`https://cryptgate.example/g/${created.id}/mcp`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'tools/call',
          params: { name: 'gate_status', arguments: {} },
        }),
      }),
      env,
    );
    expect(statusMcpRes.status).toBe(200);
    const statusText = await statusMcpRes.text();
    expect(statusText).toContain(created.id);
    expect(statusText).not.toContain(secret);

    // 3. Fire a blocking MCP tools/call http_request, poll GET /api/gates/:id, approve it via POST /api/gates/:id/approvals/:ticket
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
      new Request(`https://cryptgate.example/api/gates/${created.id}`, { method: 'GET' }),
      env,
    );
    expect(pollRes.status).toBe(200);
    const polled = (await pollRes.json()) as { pendingApprovals: Array<{ ticketId: string }> };
    expect(polled.pendingApprovals).toHaveLength(1);
    const ticketId = polled.pendingApprovals[0]!.ticketId;

    const approveRes = await worker.fetch(
      new Request(`https://cryptgate.example/api/gates/${created.id}/approvals/${ticketId}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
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

    // 4. Traversal attack over raw HTTP proxy returns 403 immediately
    const travRes = await worker.fetch(
      new Request(`https://cryptgate.example/g/${created.id}/v1/customers/%252e%252e/payouts`, {
        method: 'GET',
      }),
      env,
    );
    expect(travRes.status).toBe(403);
    expect(await travRes.text()).toContain('PATH_TRAVERSAL_BLOCKED');

    // 5. Revoke gate -> subsequent proxy call returns 410 GATE_REVOKED
    const revokeRes = await worker.fetch(
      new Request(`https://cryptgate.example/api/gates/${created.id}/revoke`, { method: 'POST' }),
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
});
