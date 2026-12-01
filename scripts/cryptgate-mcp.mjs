#!/usr/bin/env node
/**
 * `npm run mcp:demo` — Standalone stdio JSON-RPC 2.0 MCP server powered by
 * `@cryptgate/engine` using synthetic demo grants.
 *
 * Lets anyone test CryptGate's zero-secret MCP tools (`list_items`,
 * `evaluate_request`, `get_totp`, `scan_secrets`, `status`) directly inside
 * Kiro IDE, Kiro CLI, or Kiro Crew without creating an account. For real
 * production credentials, switch `.kiro/settings/mcp.json` to `@keyrook/passhold-cli`.
 */
import { createInterface } from 'node:readline';
import {
  ARENA_SCENARIOS,
  ApprovalGate,
  evaluateZeroSecretGate,
  generateTotpCode,
  scanTextForSecrets,
} from '../packages/engine/dist/index.js';

const gate = new ApprovalGate();

const TOOLS = [
  {
    name: 'list_items',
    description: 'List synthetic demo credentials and their scoped host/path/approval bounds (metadata only).',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'evaluate_request',
    description:
      'Run a target HTTP method and URL through CryptGate zero-secret invariants (host allowlist, canonical path bounds, header strip, no-redirect, and multi-encoding redaction).',
    inputSchema: {
      type: 'object',
      required: ['scenario', 'method', 'url'],
      properties: {
        scenario: {
          type: 'string',
          description: 'Scenario id or code (e.g. ATK-01 .. ATK-06 or prompt-injection-exfil).',
        },
        method: { type: 'string', enum: ['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE'] },
        url: { type: 'string' },
        reason: { type: 'string' },
      },
    },
  },
  {
    name: 'get_totp',
    description: 'Derive a live 30-second RFC 6238 6-digit TOTP code locally without exposing the Base32 seed.',
    inputSchema: {
      type: 'object',
      properties: {
        item: { type: 'string', description: 'Optional demo item reference.' },
      },
    },
  },
  {
    name: 'scan_secrets',
    description: 'Scan text or .env content locally for exposed keys, tokens, private keys, or database URLs.',
    inputSchema: {
      type: 'object',
      required: ['text'],
      properties: {
        text: { type: 'string' },
      },
    },
  },
  {
    name: 'status',
    description: 'Return CryptGate runtime status and kill-switch state.',
    inputSchema: { type: 'object', properties: {} },
  },
];

function send(msg) {
  process.stdout.write(JSON.stringify(msg) + '\n');
}

async function handleRequest(req) {
  const id = req.id ?? null;

  if (req.method === 'initialize') {
    send({
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: '2025-03-26',
        capabilities: { tools: {} },
        serverInfo: { name: 'cryptgate-demo-mcp', version: '1.0.0' },
      },
    });
    return;
  }

  if (req.method === 'notifications/initialized') return;

  if (req.method === 'tools/list') {
    send({ jsonrpc: '2.0', id, result: { tools: TOOLS } });
    return;
  }

  if (req.method === 'tools/call') {
    const name = req.params?.name;
    const args = req.params?.arguments ?? {};

    if (name === 'list_items') {
      const items = ARENA_SCENARIOS.map((s) => ({
        code: s.code,
        id: s.id,
        itemRef: s.grant.itemRef,
        allowedHosts: s.grant.allowedHosts,
        allowedPaths: s.grant.allowedPaths,
        readOnly: s.grant.readOnly,
        approval: s.grant.approval,
      }));
      send({
        jsonrpc: '2.0',
        id,
        result: { content: [{ type: 'text', text: JSON.stringify({ items }, null, 2) }] },
      });
      return;
    }

    if (name === 'status') {
      send({
        jsonrpc: '2.0',
        id,
        result: {
          content: [
            {
              type: 'text',
              text: JSON.stringify(
                {
                  mode: 'demo-synthetic',
                  killSwitchActive: gate.isKilled(),
                  scenariosLoaded: ARENA_SCENARIOS.length,
                  productionRuntime: '@keyrook/passhold-cli',
                },
                null,
                2,
              ),
            },
          ],
        },
      });
      return;
    }

    if (name === 'get_totp') {
      const atk06 = ARENA_SCENARIOS.find((s) => s.id === 'ephemeral-totp-isolation');
      const totp = await generateTotpCode(atk06.grant.secret.value, Date.now(), 30, 6);
      send({
        jsonrpc: '2.0',
        id,
        result: {
          content: [
            {
              type: 'text',
              text: JSON.stringify(
                {
                  item: args.item || atk06.grant.itemRef,
                  code: totp.code,
                  remainingSeconds: totp.remainingSeconds,
                  seedExposed: false,
                },
                null,
                2,
              ),
            },
          ],
        },
      });
      return;
    }

    if (name === 'scan_secrets') {
      const report = scanTextForSecrets(String(args.text ?? ''));
      send({
        jsonrpc: '2.0',
        id,
        result: { content: [{ type: 'text', text: JSON.stringify(report, null, 2) }] },
      });
      return;
    }

    if (name === 'evaluate_request') {
      const key = String(args.scenario ?? '').toLowerCase();
      const scenario =
        ARENA_SCENARIOS.find(
          (s) => s.id.toLowerCase() === key || s.code.toLowerCase() === key,
        ) ?? ARENA_SCENARIOS[0];

      const evaluation = evaluateZeroSecretGate({
        request: {
          ...scenario.request,
          method: String(args.method || scenario.request.method).toUpperCase(),
          url: String(args.url || scenario.request.url),
          reason: args.reason ? String(args.reason) : scenario.request.reason,
        },
        grant: scenario.grant,
        approvalGate: gate,
        upstreamFactory: scenario.upstreamFactory,
      });

      const safeOutput = {
        verdict: evaluation.verdict,
        httpStatus: evaluation.httpStatus,
        reasonCode: evaluation.reasonCode,
        summary: evaluation.summary,
        strippedHeaders: evaluation.strippedHeaders,
        totalRedactions: evaluation.totalRedactions,
        agentVisibleResponse: evaluation.agentVisibleResponse ?? null,
      };
      send({
        jsonrpc: '2.0',
        id,
        result: {
          isError: evaluation.verdict === 'BLOCKED',
          content: [{ type: 'text', text: JSON.stringify(safeOutput, null, 2) }],
        },
      });
      return;
    }

    send({
      jsonrpc: '2.0',
      id,
      error: { code: -32601, message: `Unknown tool: ${String(name)}` },
    });
    return;
  }

  if (id !== null) {
    send({
      jsonrpc: '2.0',
      id,
      error: { code: -32601, message: `Method not found: ${String(req.method)}` },
    });
  }
}

const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on('line', (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  try {
    const req = JSON.parse(trimmed);
    void handleRequest(req);
  } catch {
    send({
      jsonrpc: '2.0',
      id: null,
      error: { code: -32700, message: 'Parse error' },
    });
  }
});
