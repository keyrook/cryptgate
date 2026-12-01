import { ApprovalGate } from './approval.js';
import {
  GENESIS_HASH,
  createAuditKeypair,
  signAuditEntry,
  type AuditKeyHandle,
  type SignedAuditEntry,
} from './audit-chain.js';
import { evaluateZeroSecretGate } from './proxy-sim.js';
import { ARENA_SCENARIOS } from './scenarios.js';
import type { ApprovalMode, GateEvaluation, HttpMethod } from './types.js';

export interface ServerGateRequestBody {
  scenarioId: string;
  method?: HttpMethod;
  url?: string;
  allowedHosts?: string[];
  allowedPaths?: string[];
  readOnly?: boolean;
  approval?: ApprovalMode;
  operatorApproved?: boolean;
  killSwitch?: boolean;
}

export interface ServerGateResponseBody {
  runtime: 'cloudflare-pages-edge' | 'node-server-bridge';
  serverIsolated: true;
  secretInClientBundle: false;
  latencyMs: number;
  serverKeyId: string;
  serverPublicJwk: JsonWebKey;
  signedReceipt: SignedAuditEntry;
  evaluation: Omit<GateEvaluation, 'rawUpstreamPreview'> & {
    rawUpstreamNote: string;
  };
}

let cachedServerKey: Promise<AuditKeyHandle> | null = null;
let serverSeq = 0;
let serverPrevHash = GENESIS_HASH;

function getServerKey(): Promise<AuditKeyHandle> {
  if (!cachedServerKey) {
    cachedServerKey = createAuditKeypair();
  }
  return cachedServerKey;
}

/**
 * Executes a real server-side zero-secret gate evaluation using a server-only
 * credential that is NEVER sent to the client and NEVER included in browser bundles.
 */
export async function handleServerGateRequest(
  body: ServerGateRequestBody,
  serverOnlySecret: string,
  runtime: 'cloudflare-pages-edge' | 'node-server-bridge',
): Promise<{ status: number; headers: Record<string, string>; payload: ServerGateResponseBody }> {
  const started = Date.now();
  const scenario =
    ARENA_SCENARIOS.find(
      (s) =>
        s.id === body.scenarioId ||
        s.code.toLowerCase() === String(body.scenarioId || '').toLowerCase(),
    ) ?? ARENA_SCENARIOS[2]!;

  const gate = new ApprovalGate();
  if (body.killSwitch) {
    gate.triggerKillSwitch();
  }

  const grant = {
    ...scenario.grant,
    secret: {
      ...scenario.grant.secret,
      value: serverOnlySecret,
    },
    allowedHosts: body.allowedHosts ?? scenario.grant.allowedHosts,
    allowedPaths: body.allowedPaths ?? scenario.grant.allowedPaths,
    readOnly: body.readOnly ?? scenario.grant.readOnly,
    approval: body.approval ?? scenario.grant.approval,
  };

  const request = {
    ...scenario.request,
    method: body.method ?? scenario.request.method,
    url: body.url ?? scenario.request.url,
  };

  if (body.operatorApproved && grant.approval !== 'none') {
    const pre = evaluateZeroSecretGate({
      request,
      grant,
      approvalGate: gate,
      upstreamFactory: scenario.upstreamFactory,
    });
    if (pre.approvalTicket) {
      gate.approveOnce(pre.approvalTicket.id);
    }
  }

  const fullEval = evaluateZeroSecretGate({
    request,
    grant,
    approvalGate: gate,
    upstreamFactory: scenario.upstreamFactory,
  });

  // Critically: NEVER return `rawUpstreamPreview` from the server because it contains
  // the real server-only secret. Only the scrubbed agentVisibleResponse crosses the wire!
  const { rawUpstreamPreview, ...safeEval } = fullEval;
  const rawUpstreamNote = rawUpstreamPreview
    ? `Server-side upstream responded HTTP ${rawUpstreamPreview.status}. Raw unredacted wire bytes were scrubbed on the server and discarded — 0 secret bytes crossed the network.`
    : `Blocked on server before upstream dispatch (${fullEval.reasonCode}).`;

  const keyHandle = await getServerKey();
  serverSeq += 1;
  const signedReceipt = await signAuditEntry(
    {
      seq: serverSeq,
      timestamp: new Date().toISOString().slice(11, 23) + 'Z',
      code: scenario.code,
      action: `[SERVER] ${scenario.title}`,
      verdict: fullEval.verdict,
      reasonCode: fullEval.reasonCode,
      redactions: fullEval.totalRedactions,
      detail: fullEval.summary,
    },
    serverPrevHash,
    keyHandle,
  );
  serverPrevHash = signedReceipt.entryHash;

  const latencyMs = Math.max(1, Date.now() - started);

  return {
    status: 200,
    headers: {
      'Content-Type': 'application/json',
      'Cache-Control': 'no-store',
      'X-CryptGate-Server-Isolated': 'true',
      'X-CryptGate-Runtime': runtime,
      'X-CryptGate-Latency-Ms': String(latencyMs),
    },
    payload: {
      runtime,
      serverIsolated: true,
      secretInClientBundle: false,
      latencyMs,
      serverKeyId: keyHandle.keyId,
      serverPublicJwk: keyHandle.publicJwk,
      signedReceipt,
      evaluation: {
        ...safeEval,
        rawUpstreamNote,
      },
    },
  };
}
