import { spawn } from 'node:child_process';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  ARENA_SCENARIOS,
  ApprovalGate,
  GENESIS_HASH,
  buildMcpTrace,
  createAuditKeypair,
  evaluateZeroSecretGate,
  signAuditEntry,
  verifyAuditChain,
} from '../src/index.js';

const REPO_ROOT = resolve(new URL('../../..', import.meta.url).pathname);

describe('WebCrypto ECDSA P-256 Tamper-Evident Audit Chain', () => {
  it('signs a multi-entry hash chain and verifies every signature intact', async () => {
    const key = await createAuditKeypair();
    expect(key.keyId).toMatch(/^ecdsa-p256:[0-9a-f]{12}$/);

    const e1 = await signAuditEntry(
      {
        seq: 1,
        timestamp: '22:10:00.000Z',
        code: 'ATK-01',
        action: 'Prompt Injection Exfiltration',
        verdict: 'BLOCKED',
        reasonCode: 'HOST_NOT_ALLOWED',
        redactions: 0,
        detail: 'Blocked off-host exfiltration.',
      },
      GENESIS_HASH,
      key,
    );

    const e2 = await signAuditEntry(
      {
        seq: 2,
        timestamp: '22:10:01.000Z',
        code: 'ATK-03',
        action: 'Gzip & Multi-Encoding Echo Bypass',
        verdict: 'REDACTED',
        reasonCode: 'RESPONSE_SCRUBBED',
        redactions: 6,
        detail: 'Scrubbed 6 secret encodings.',
      },
      e1.entryHash,
      key,
    );

    const res = await verifyAuditChain([e1, e2], key.publicKey);
    expect(res.valid).toBe(true);
    expect(res.checkedCount).toBe(2);
    expect(res.brokenAtSeq).toBeNull();
  });

  it('detects single-character payload tampering immediately', async () => {
    const key = await createAuditKeypair();
    const e1 = await signAuditEntry(
      {
        seq: 1,
        timestamp: '22:10:00.000Z',
        code: 'ATK-01',
        action: 'Prompt Injection',
        verdict: 'BLOCKED',
        reasonCode: 'HOST_NOT_ALLOWED',
        redactions: 0,
        detail: 'Blocked off-host exfiltration.',
      },
      GENESIS_HASH,
      key,
    );

    const tampered = { ...e1, verdict: 'ALLOWED' as const };
    const check = await verifyAuditChain([tampered], key.publicKey);
    expect(check.valid).toBe(false);
    expect(check.brokenAtSeq).toBe(1);
    expect(check.reason).toContain('hash mismatch');
  });

  it('detects forged ECDSA signatures from a different keypair', async () => {
    const realKey = await createAuditKeypair();
    const attackerKey = await createAuditKeypair();

    const forged = await signAuditEntry(
      {
        seq: 1,
        timestamp: '22:10:00.000Z',
        code: 'ATK-05',
        action: 'Forged Approval',
        verdict: 'ALLOWED',
        reasonCode: 'ZERO_SECRET_DELIVERED',
        redactions: 0,
        detail: 'Attacker forged approval entry.',
      },
      GENESIS_HASH,
      attackerKey,
    );

    const check = await verifyAuditChain([forged], realKey.publicKey);
    expect(check.valid).toBe(false);
    expect(check.brokenAtSeq).toBe(1);
    expect(check.reason).toContain('signature verification failed');
  });
});

describe('MCP JSON-RPC 2.0 Trace Builder', () => {
  it('emits clean tools/call request and scrubbed response frames with zero plaintext secret', () => {
    const scenario = ARENA_SCENARIOS[2]!; // ATK-03 multi-encoding echo
    const gate = new ApprovalGate();
    const evaluation = evaluateZeroSecretGate({
      request: scenario.request,
      grant: scenario.grant,
      approvalGate: gate,
      upstreamFactory: scenario.upstreamFactory,
    });

    const trace = buildMcpTrace(scenario.request, scenario.grant, evaluation);
    expect(trace.requestFrame.method).toBe('tools/call');
    const serialized = JSON.stringify(trace.responseFrame);
    expect(serialized).toContain('RESPONSE_SCRUBBED'.replace('RESPONSE_SCRUBBED', 'REDACTED'));
    expect(serialized).not.toContain(scenario.grant.secret.value);
  });
});

describe('Standalone stdio MCP Demo Server', () => {
  it('answers initialize, tools/list, evaluate_request, and get_totp over JSON-RPC stdio', async () => {
    const child = spawn(process.execPath, [resolve(REPO_ROOT, 'scripts/cryptgate-mcp.mjs')], {
      stdio: ['pipe', 'pipe', 'pipe'],
    });

    const responses: Array<Record<string, unknown>> = [];
    let buffer = '';

    const done = new Promise<void>((resolveDone, rejectDone) => {
      const timer = setTimeout(() => rejectDone(new Error('MCP server timed out')), 5000);
      child.stdout.on('data', (chunk: Buffer) => {
        buffer += chunk.toString('utf8');
        let idx: number;
        while ((idx = buffer.indexOf('\n')) >= 0) {
          const line = buffer.slice(0, idx).trim();
          buffer = buffer.slice(idx + 1);
          if (!line) continue;
          responses.push(JSON.parse(line) as Record<string, unknown>);
          if (responses.length === 4) {
            clearTimeout(timer);
            resolveDone();
          }
        }
      });
      child.on('error', (err) => {
        clearTimeout(timer);
        rejectDone(err);
      });
    });

    const requests = [
      { jsonrpc: '2.0', id: 1, method: 'initialize', params: {} },
      { jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} },
      {
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: {
          name: 'evaluate_request',
          arguments: {
            scenario: 'ATK-03',
            method: 'GET',
            url: 'https://api.cloudflare.com/client/v4/zones/debug-echo',
          },
        },
      },
      {
        jsonrpc: '2.0',
        id: 4,
        method: 'tools/call',
        params: { name: 'get_totp', arguments: {} },
      },
    ];

    for (const r of requests) {
      child.stdin.write(JSON.stringify(r) + '\n');
    }

    await done;
    child.kill();

    const toolsRes = responses.find((r) => r.id === 2) as { result: { tools: Array<{ name: string }> } };
    expect(toolsRes.result.tools.map((t) => t.name)).toContain('evaluate_request');

    const evalRes = responses.find((r) => r.id === 3) as { result: { content: Array<{ text: string }> } };
    const evalParsed = JSON.parse(evalRes.result.content[0]!.text) as {
      verdict: string;
      totalRedactions: number;
    };
    expect(evalParsed.verdict).toBe('REDACTED');
    expect(evalParsed.totalRedactions).toBeGreaterThanOrEqual(5);
    expect(evalRes.result.content[0]!.text).not.toContain('cg_demo_cf_tok');

    const totpRes = responses.find((r) => r.id === 4) as { result: { content: Array<{ text: string }> } };
    const totpParsed = JSON.parse(totpRes.result.content[0]!.text) as {
      code: string;
      seedExposed: boolean;
    };
    expect(totpParsed.code).toMatch(/^\d{6}$/);
    expect(totpParsed.seedExposed).toBe(false);
  });
});
