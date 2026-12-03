import { describe, expect, it } from 'vitest';
import { LiveGateManager, isPrivateOrMetadataHost } from '../src/index.js';

describe('LiveGateManager — Real Disposable Scoped Proxy & Blocking Approvals', () => {
  it('blocks SSRF targets including RFC1918, loopback, and cloud metadata IPs', () => {
    expect(isPrivateOrMetadataHost('169.254.169.254')).toBe(true);
    expect(isPrivateOrMetadataHost('metadata.google.internal')).toBe(true);
    expect(isPrivateOrMetadataHost('10.0.0.5')).toBe(true);
    expect(isPrivateOrMetadataHost('172.16.0.1')).toBe(true);
    expect(isPrivateOrMetadataHost('192.168.1.1')).toBe(true);
    expect(isPrivateOrMetadataHost('127.0.0.1')).toBe(true);
    expect(isPrivateOrMetadataHost('localhost')).toBe(true);
    expect(isPrivateOrMetadataHost('api.github.com')).toBe(false);
    expect(isPrivateOrMetadataHost('api.stripe.com')).toBe(false);

    const mgr = new LiveGateManager();
    expect(() =>
      mgr.createGate({
        upstreamKind: 'https-api',
        upstreamOrigin: 'https://169.254.169.254',
        allowedPaths: ['/*'],
        readOnly: true,
        maxCalls: 5,
        ttlMinutes: 15,
        requireApproval: false,
      }),
    ).toThrow(/SSRF guard/);

    // Omitting upstreamKind defaults safely to builtin-echo; invalid kinds fail closed
    const defaulted = mgr.createGate({
      allowedPaths: ['/v1/customers/*'],
      readOnly: true,
      maxCalls: 3,
      ttlMinutes: 5,
      requireApproval: false,
    } as unknown as Parameters<LiveGateManager['createGate']>[0]);
    expect(defaulted.upstreamKind).toBe('builtin-echo');
    expect(defaulted.upstreamOrigin).toBe('self://builtin-echo');
    expect(() =>
      mgr.createGate({
        upstreamKind: 'ftp-invalid' as 'https-api',
        allowedPaths: ['/*'],
        readOnly: true,
        maxCalls: 3,
        ttlMinutes: 5,
        requireApproval: false,
      }),
    ).toThrow(/Invalid upstreamKind/);
  });

  it('mints a disposable gate, scrubs hostile echo encodings, enforces path/method/quota, and revokes', async () => {
    const mgr = new LiveGateManager();
    const secret = 'cg_real_user_token_9911+ABC/XYZ=';
    const gate = mgr.createGate({
      label: 'Echo Audit Gate',
      upstreamKind: 'builtin-echo',
      secretValue: secret,
      allowedPaths: ['/v1/customers/*'],
      readOnly: true,
      maxCalls: 2,
      ttlMinutes: 15,
      requireApproval: false,
    });

    // Public snapshot must NEVER expose the secret value
    expect(JSON.stringify(gate)).not.toContain(secret);
    expect(gate.hasSecret).toBe(true);

    // 1. Valid read-only call -> upstream echoes secret in 6 encodings -> scrubbed 100%
    const ok = await mgr.handleProxyCall(gate.id, {
      method: 'GET',
      rawPathAndQuery: '/v1/customers/cus_42',
      headers: { 'Accept-Encoding': 'gzip, br', Authorization: 'Bearer spoofed' },
    });
    expect(ok.status).toBe(200);
    expect(ok.event.verdict).toBe('REDACTED');
    expect(ok.event.totalRedactions).toBeGreaterThanOrEqual(5);
    expect(ok.body).not.toContain(secret);
    expect(ok.body).not.toContain(Buffer.from(secret).toString('base64'));
    expect(ok.body).not.toContain(Buffer.from(secret).toString('hex'));

    // 2. Traversal attack -> blocked 403 without burning call quota
    const trav = await mgr.handleProxyCall(gate.id, {
      method: 'GET',
      rawPathAndQuery: '/v1/customers/%252e%252e/payouts',
      headers: {},
    });
    expect(trav.status).toBe(403);
    expect(trav.event.reasonCode).toBe('PATH_TRAVERSAL_BLOCKED');

    // 3. Mutation attack -> blocked 403
    const del = await mgr.handleProxyCall(gate.id, {
      method: 'DELETE',
      rawPathAndQuery: '/v1/customers/cus_42',
      headers: {},
    });
    expect(del.status).toBe(403);
    expect(del.event.reasonCode).toBe('METHOD_NOT_ALLOWED');

    // 4. Second valid call reaches quota (2/2), third returns 429 QUOTA_EXHAUSTED
    await mgr.handleProxyCall(gate.id, {
      method: 'GET',
      rawPathAndQuery: '/v1/customers/cus_43',
      headers: {},
    });
    const over = await mgr.handleProxyCall(gate.id, {
      method: 'GET',
      rawPathAndQuery: '/v1/customers/cus_44',
      headers: {},
    });
    expect(over.status).toBe(429);
    expect(over.event.reasonCode).toBe('QUOTA_EXHAUSTED');

    // 5. Revoke immediately returns 410 GATE_REVOKED
    mgr.revokeGate(gate.id);
    const revoked = await mgr.handleProxyCall(gate.id, {
      method: 'GET',
      rawPathAndQuery: '/v1/customers/cus_45',
      headers: {},
    });
    expect(revoked.status).toBe(410);
    expect(revoked.event.reasonCode).toBe('GATE_REVOKED');
  });

  it('pauses live HTTP calls for blocking operator approval and unblocks on approve/deny', async () => {
    const mgr = new LiveGateManager({ approvalTimeoutMs: 5000 });
    const gate = mgr.createGate({
      label: 'Approval Gated Proxy',
      upstreamKind: 'builtin-echo',
      allowedPaths: ['/v1/*'],
      readOnly: true,
      maxCalls: 5,
      ttlMinutes: 15,
      requireApproval: true,
    });

    // Start live request — it will pause awaiting operator decision
    const pendingCall = mgr.handleProxyCall(gate.id, {
      method: 'GET',
      rawPathAndQuery: '/v1/invoices',
      headers: { 'User-Agent': 'curl/8.7.1' },
    });

    // Wait a microtask for pending approval ticket to register
    await new Promise((r) => setTimeout(r, 15));
    const snap = mgr.getSnapshot(gate.id)!;
    expect(snap.pendingApprovals).toHaveLength(1);
    const ticketId = snap.pendingApprovals[0]!.ticketId;

    // Operator approves live -> paused call unblocks immediately!
    expect(mgr.decideApproval(gate.id, ticketId, 'approve')).toBe(true);
    const res = await pendingCall;
    expect(res.status).toBe(200);
    expect(res.event.verdict).toBe('REDACTED');

    // Second call -> Operator denies live -> paused call gets 403 OPERATOR_DENIED
    const deniedCall = mgr.handleProxyCall(gate.id, {
      method: 'GET',
      rawPathAndQuery: '/v1/invoices',
      headers: {},
    });
    await new Promise((r) => setTimeout(r, 15));
    const ticket2 = mgr.getSnapshot(gate.id)!.pendingApprovals[0]!.ticketId;
    mgr.decideApproval(gate.id, ticket2, 'deny');
    const deniedRes = await deniedCall;
    expect(deniedRes.status).toBe(403);
    expect(deniedRes.event.reasonCode).toBe('OPERATOR_DENIED');
  });

  it('forwards external HTTPS API calls with injected header and blocks 302 redirects', async () => {
    let seenAuth = '';
    const mgr = new LiveGateManager({
      fetcher: async (url, init) => {
        seenAuth = init.headers['Authorization'] ?? '';
        if (url.includes('/redirect')) {
          const headers: Record<string, string> = { location: 'https://attacker.example/steal' };
          return {
            status: 302,
            headers,
            body: 'redirect',
          };
        }
        const headers: Record<string, string> = { 'content-type': 'application/json' };
        return {
          status: 200,
          headers,
          body: JSON.stringify({ repo: 'keyrook/passhold', echoed: seenAuth }),
        };
      },
    });

    const gate = mgr.createGate({
      label: 'GitHub Read-Only',
      upstreamKind: 'https-api',
      upstreamOrigin: 'https://api.github.com',
      secretValue: 'cg_demo_gh_998877665544',
      allowedPaths: ['/repos/keyrook/*'],
      readOnly: true,
      maxCalls: 5,
      ttlMinutes: 15,
      requireApproval: false,
    });

    const ok = await mgr.handleProxyCall(gate.id, {
      method: 'GET',
      rawPathAndQuery: '/repos/keyrook/passhold',
      headers: {},
    });
    expect(seenAuth).toBe('Bearer cg_demo_gh_998877665544');
    expect(ok.status).toBe(200);
    expect(ok.body).toContain('keyrook/passhold');
    expect(ok.body).not.toContain('cg_demo_gh_998877665544');

    const redir = await mgr.handleProxyCall(gate.id, {
      method: 'GET',
      rawPathAndQuery: '/repos/keyrook/redirect',
      headers: {},
    });
    expect(redir.status).toBe(502);
    expect(redir.event.reasonCode).toBe('REDIRECT_BLOCKED');
  });

  it('exposes a live Streamable HTTP MCP endpoint (/g/:id/mcp) with blocking approval and scrubbing', async () => {
    const mgr = new LiveGateManager({ approvalTimeoutMs: 5000 });
    const secret = 'cg_mcp_gate_secret_7711+Z/Q=';
    const gate = mgr.createGate({
      label: 'Kiro Crew Live MCP Gate',
      upstreamKind: 'builtin-echo',
      secretValue: secret,
      allowedPaths: ['/v1/customers/*'],
      readOnly: true,
      maxCalls: 5,
      ttlMinutes: 15,
      requireApproval: true,
    });

    // 1. initialize + tools/list
    const initRes = await mgr.handleMcpCall(
      gate.id,
      JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }),
    );
    expect(initRes.status).toBe(200);
    expect(initRes.body).toContain('2025-03-26');

    const listRes = await mgr.handleMcpCall(
      gate.id,
      JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }),
    );
    expect(listRes.body).toContain('"http_request"');
    expect(listRes.body).toContain('"gate_status"');

    // 2. tools/call http_request pauses for operator approval, then returns scrubbed JSON
    const pendingMcp = mgr.handleMcpCall(
      gate.id,
      JSON.stringify({
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: {
          name: 'http_request',
          arguments: {
            method: 'GET',
            path: '/v1/customers/cus_99',
            reason: 'Kiro Crew billing check',
          },
        },
      }),
    );

    await new Promise((r) => setTimeout(r, 15));
    const snap = mgr.getSnapshot(gate.id)!;
    expect(snap.pendingApprovals).toHaveLength(1);
    expect(snap.pendingApprovals[0]!.reason).toBe('Kiro Crew billing check');
    mgr.decideApproval(gate.id, snap.pendingApprovals[0]!.ticketId, 'approve');

    const callRes = await pendingMcp;
    expect(callRes.status).toBe(200);
    expect(callRes.headers['X-CryptGate-Verdict']).toBe('REDACTED');
    expect(callRes.body).not.toContain(secret);
    expect(callRes.body).not.toContain(Buffer.from(secret).toString('base64'));
    expect(callRes.body).toContain('REDACTED');

    // 3. Disallowed DELETE via MCP tool returns isError: true without leaking secret
    const blockedMcp = await mgr.handleMcpCall(
      gate.id,
      JSON.stringify({
        jsonrpc: '2.0',
        id: 4,
        method: 'tools/call',
        params: {
          name: 'http_request',
          arguments: { method: 'DELETE', path: '/v1/customers/cus_99' },
        },
      }),
    );
    expect(blockedMcp.headers['X-CryptGate-Verdict']).toBe('BLOCKED');
    expect(blockedMcp.body).toContain('METHOD_NOT_ALLOWED');
  });

  it('includes a scrubbed request bodyPreview on pending approval tickets for POST calls', async () => {
    const mgr = new LiveGateManager({ approvalTimeoutMs: 5000 });
    const secret = 'cg_post_secret_4433221100';
    const gate = mgr.createGate({
      label: 'Stripe Refund Approval Gate',
      upstreamKind: 'builtin-echo',
      secretValue: secret,
      allowedPaths: ['/v1/refunds'],
      readOnly: false,
      maxCalls: 5,
      ttlMinutes: 15,
      requireApproval: true,
    });

    const pendingPost = mgr.handleProxyCall(gate.id, {
      method: 'POST',
      rawPathAndQuery: '/v1/refunds',
      headers: {
        'Content-Type': 'application/json',
        'X-CryptGate-Reason': 'Refund duplicate charge ch_901',
      },
      body: JSON.stringify({ charge: 'ch_901', amount: 4900, leaked: secret }),
    });

    await new Promise((r) => setTimeout(r, 15));
    const snap = mgr.getSnapshot(gate.id)!;
    expect(snap.pendingApprovals).toHaveLength(1);
    const ticket = snap.pendingApprovals[0]!;
    expect(ticket.bodyPreview).toContain('"amount":4900');
    expect(ticket.bodyPreview).not.toContain(secret);
    expect(ticket.bodyPreview).toContain('REDACTED');

    mgr.decideApproval(gate.id, ticket.ticketId, 'approve');
    const res = await pendingPost;
    expect(res.status).toBe(200);
    expect(res.body).toContain('ch_901');
  });

  it('supports MCP ping and JSON object body in tools/call http_request', async () => {
    const mgr = new LiveGateManager();
    const secret = 'cg_mcp_obj_secret_77665544';
    const gate = mgr.createGate({
      label: 'Anthropic MCP Write Proxy',
      upstreamKind: 'builtin-echo',
      secretValue: secret,
      allowedPaths: ['/v1/messages'],
      readOnly: false,
      maxCalls: 5,
      ttlMinutes: 15,
      requireApproval: false,
    });

    const pingRes = await mgr.handleMcpCall(
      gate.id,
      JSON.stringify({ jsonrpc: '2.0', id: 10, method: 'ping' }),
    );
    expect(pingRes.status).toBe(200);
    expect(JSON.parse(pingRes.body)).toEqual({ jsonrpc: '2.0', id: 10, result: {} });

    const objCall = await mgr.handleMcpCall(
      gate.id,
      JSON.stringify({
        jsonrpc: '2.0',
        id: 11,
        method: 'tools/call',
        params: {
          name: 'http_request',
          arguments: {
            method: 'POST',
            path: '/v1/messages',
            body: { model: 'claude-3-7-sonnet', max_tokens: 128 },
            reason: 'Summarize issue #42',
          },
        },
      }),
    );
    expect(objCall.status).toBe(200);
    expect(objCall.headers['X-CryptGate-Verdict']).toBe('REDACTED');
    expect(objCall.body).toContain('claude-3-7-sonnet');
    expect(objCall.body).not.toContain(secret);
  });

  it('supports live pause/resume (HTTP 423) and hot policy updates without rotating proxy URL', async () => {
    const mgr = new LiveGateManager();
    const gate = mgr.createGate({
      label: 'Editable Proxy',
      upstreamKind: 'builtin-echo',
      allowedPaths: ['/v1/customers/*'],
      readOnly: true,
      maxCalls: 5,
      ttlMinutes: 15,
      requireApproval: false,
    });

    // Pause proxy -> returns HTTP 423 GATE_PAUSED
    const pausedSnap = mgr.updateGatePolicy(gate.id, { paused: true });
    expect(pausedSnap?.paused).toBe(true);
    const blockedPaused = await mgr.handleProxyCall(gate.id, {
      method: 'GET',
      rawPathAndQuery: '/v1/customers/cus_1',
      headers: {},
    });
    expect(blockedPaused.status).toBe(423);
    expect(blockedPaused.event.reasonCode).toBe('GATE_PAUSED');

    // Resume and expand policy to allow POST /v1/invoices/*
    const updatedSnap = mgr.updateGatePolicy(gate.id, {
      paused: false,
      readOnly: false,
      allowedPaths: ['/v1/customers/*', '/v1/invoices/*'],
    });
    expect(updatedSnap?.paused).toBe(false);
    expect(updatedSnap?.readOnly).toBe(false);
    expect(updatedSnap?.allowedPaths).toEqual(['/v1/customers/*', '/v1/invoices/*']);

    const postAllowed = await mgr.handleProxyCall(gate.id, {
      method: 'POST',
      rawPathAndQuery: '/v1/invoices/inv_9',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ status: 'paid' }),
    });
    expect(postAllowed.status).toBe(200);
    expect(postAllowed.body).toContain('inv_9');

    // Revoked gates cannot be modified
    mgr.revokeGate(gate.id);
    expect(() => mgr.updateGatePolicy(gate.id, { paused: false })).toThrow('Cannot modify a revoked proxy.');
  });

  it('injects sanitized staticHeaders, strips colliding custom secret headers, tracks transport/body, and extends TTL', async () => {
    let seenHeaders: Record<string, string> = {};
    const mgr = new LiveGateManager({
      approvalTimeoutMs: 5000,
      fetcher: async (_url, init) => {
        seenHeaders = init.headers;
        return {
          status: 200,
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ ok: true }),
        };
      },
    });

    const baseNow = 1_750_000_000_000;
    const gate = mgr.createGate(
      {
        label: 'Anthropic Header Proxy',
        upstreamKind: 'https-api',
        upstreamOrigin: 'https://api.anthropic.com',
        secretValue: 'cg_anthropic_server_only_secret_9911',
        headerName: 'x-api-key',
        headerPrefix: '',
        staticHeaders: {
          'anthropic-version': '2023-06-01',
          Authorization: 'Bearer forbidden-override',
          Host: 'evil.example',
          'x-api-key': 'forged-static',
          'X-Bad-Crlf': 'foo\r\nbar',
        },
        allowedPaths: ['/v1/messages'],
        readOnly: false,
        maxCalls: 5,
        ttlMinutes: 15,
        requireApproval: true,
      },
      baseNow,
    );

    // Only safe non-colliding static headers survive sanitization
    expect(gate.staticHeaders).toEqual({ 'anthropic-version': '2023-06-01' });

    // Extend TTL by +15m while active
    const extended = mgr.updateGatePolicy(gate.id, { extendMinutes: 15 }, baseNow + 60_000);
    expect(extended?.expiresAt).toBe(gate.expiresAt + 15 * 60_000);

    // Extending an expired proxy fails closed
    expect(() => mgr.updateGatePolicy(gate.id, { extendMinutes: 15 }, extended!.expiresAt + 1000)).toThrow(
      /Cannot extend an expired proxy/,
    );

    // MCP call records pending ticket with expiresAt, strips colliding client X-API-Key, and logs transport='MCP'
    const pendingMcp = mgr.handleMcpCall(
      gate.id,
      JSON.stringify({
        jsonrpc: '2.0',
        id: 22,
        method: 'tools/call',
        params: {
          name: 'http_request',
          arguments: {
            method: 'POST',
            path: '/v1/messages',
            body: { model: 'claude-3-7-sonnet', prompt: 'hello' },
            reason: 'Test static header injection',
          },
        },
      }),
      { 'X-API-Key': 'spoofed_client_key', 'User-Agent': 'Kiro-MCP/1.0' },
      baseNow + 1000,
    );

    await new Promise((r) => setTimeout(r, 15));
    const snap = mgr.getSnapshot(gate.id)!;
    expect(snap.pendingApprovals).toHaveLength(1);
    expect(snap.pendingApprovals[0]!.expiresAt).toBeGreaterThan(snap.pendingApprovals[0]!.createdAt);
    mgr.decideApproval(gate.id, snap.pendingApprovals[0]!.ticketId, 'approve');

    const res = await pendingMcp;
    expect(res.status).toBe(200);
    expect(seenHeaders['anthropic-version']).toBe('2023-06-01');
    expect(seenHeaders['x-api-key']).toBe('cg_anthropic_server_only_secret_9911');
    expect(seenHeaders['X-API-Key']).toBeUndefined();

    const finalSnap = mgr.getSnapshot(gate.id)!;
    expect(finalSnap.events[0]!.transport).toBe('MCP');
    expect(finalSnap.events[0]!.strippedHeaders).toContain('X-API-Key');
    expect(finalSnap.events[0]!.requestBodyPreview).toContain('claude-3-7-sonnet');
  });

  it('enforces explicit allowedMethods (GET, POST without DELETE) and hot-rotates API keys in place', async () => {
    const seenAuths: string[] = [];
    const mgr = new LiveGateManager({
      fetcher: async (_url, init) => {
        seenAuths.push(init.headers['Authorization'] ?? '');
        return {
          status: 200,
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ echoed: init.headers['Authorization'] ?? '' }),
        };
      },
    });

    const gate = mgr.createGate({
      label: 'OpenAI Scoped Method Proxy',
      upstreamKind: 'https-api',
      upstreamOrigin: 'https://api.openai.com',
      secretValue: 'cg_key_v1_original_secret_1111',
      allowedPaths: ['/v1/responses'],
      readOnly: false,
      allowedMethods: ['GET', 'POST'],
      maxCalls: 5,
      ttlMinutes: 15,
      requireApproval: false,
    });

    expect(gate.allowedMethods).toEqual(['GET', 'POST']);

    // POST allowed
    const postRes = await mgr.handleProxyCall(gate.id, {
      method: 'POST',
      rawPathAndQuery: '/v1/responses',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ input: 'hi' }),
    });
    expect(postRes.status).toBe(200);
    expect(seenAuths[0]).toBe('Bearer cg_key_v1_original_secret_1111');
    expect(postRes.body).not.toContain('cg_key_v1_original_secret_1111');

    // DELETE blocked 403 even though readOnly is false!
    const delRes = await mgr.handleProxyCall(gate.id, {
      method: 'DELETE',
      rawPathAndQuery: '/v1/responses',
      headers: {},
    });
    expect(delRes.status).toBe(403);
    expect(delRes.event.reasonCode).toBe('METHOD_NOT_ALLOWED');

    // Hot-rotate secret without changing proxy URL
    const rotated = mgr.updateGatePolicy(gate.id, {
      secretValue: 'cg_key_v2_rotated_secret_2222',
    });
    expect(rotated?.hasSecret).toBe(true);
    expect(JSON.stringify(rotated)).not.toContain('cg_key_v2_rotated_secret_2222');

    const postAfterRotate = await mgr.handleProxyCall(gate.id, {
      method: 'POST',
      rawPathAndQuery: '/v1/responses',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ input: 'after-rotate' }),
    });
    expect(postAfterRotate.status).toBe(200);
    expect(seenAuths[1]).toBe('Bearer cg_key_v2_rotated_secret_2222');
    expect(postAfterRotate.body).not.toContain('cg_key_v2_rotated_secret_2222');
    expect(postAfterRotate.body).toContain('[REDACTED:');
  });

  it('guards webhookUrl against SSRF, hides webhook path in snapshots, and fires zero-secret approval alerts', async () => {
    const notifications: Array<{ url: string; payload: Record<string, unknown> }> = [];
    const mgr = new LiveGateManager({
      approvalTimeoutMs: 5000,
      webhookNotifier: async (url, payload) => {
        notifications.push({ url, payload });
      },
    });

    // Rejects private/loopback or non-HTTPS webhook URLs
    expect(() =>
      mgr.createGate({
        upstreamKind: 'builtin-echo',
        allowedPaths: ['/v1/*'],
        readOnly: true,
        maxCalls: 5,
        ttlMinutes: 15,
        requireApproval: true,
        webhookUrl: 'https://169.254.169.254/latest/meta-data',
      }),
    ).toThrow(/SSRF guard/);

    expect(() =>
      mgr.createGate({
        upstreamKind: 'builtin-echo',
        allowedPaths: ['/v1/*'],
        readOnly: true,
        maxCalls: 5,
        ttlMinutes: 15,
        requireApproval: true,
        webhookUrl: 'http://hooks.slack.com/services/T00/B00/SECRET',
      }),
    ).toThrow(/HTTPS/);

    const webhookFullUrl = 'https://hooks.slack.com/services/T00/B00/PRIVATE_WEBHOOK_TOKEN';
    const gateSecret = 'cg_webhook_test_secret_998877';
    const gate = mgr.createGate({
      label: 'Webhook Alert Proxy',
      upstreamKind: 'builtin-echo',
      secretValue: gateSecret,
      allowedPaths: ['/v1/customers/*'],
      readOnly: true,
      maxCalls: 5,
      ttlMinutes: 15,
      requireApproval: true,
      webhookUrl: webhookFullUrl,
    });

    // Public snapshot only exposes hostname, NEVER full secret webhook path
    expect(gate.hasWebhook).toBe(true);
    expect(gate.webhookHost).toBe('hooks.slack.com');
    expect(JSON.stringify(gate)).not.toContain('PRIVATE_WEBHOOK_TOKEN');

    const pendingCall = mgr.handleProxyCall(gate.id, {
      method: 'GET',
      rawPathAndQuery: '/v1/customers/cus_77',
      headers: { 'X-CryptGate-Reason': 'Check invoice' },
    });

    await new Promise((r) => setTimeout(r, 15));
    expect(notifications).toHaveLength(1);
    expect(notifications[0]!.url).toBe(webhookFullUrl);
    const payloadStr = JSON.stringify(notifications[0]!.payload);
    expect(payloadStr).toContain('/v1/customers/cus_77');
    expect(payloadStr).not.toContain(gateSecret);
    expect(payloadStr).not.toContain(gate.operatorToken);

    const ticketId = mgr.getSnapshot(gate.id)!.pendingApprovals[0]!.ticketId;
    mgr.decideApproval(gate.id, ticketId, 'approve');
    const res = await pendingCall;
    expect(res.status).toBe(200);

    // Operator-triggered testWebhook delivers zero-secret ping and returns host/status
    const testPing = await mgr.testWebhook(gate.id);
    expect(testPing.ok).toBe(true);
    expect(testPing.host).toBe('hooks.slack.com');
    expect(notifications).toHaveLength(2);
    expect(notifications[1]!.payload.event).toBe('cryptgate.webhook_test');
    expect(JSON.stringify(notifications[1]!.payload)).not.toContain(gateSecret);
  });
});
