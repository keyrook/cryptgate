import { ApprovalGate } from './approval.js';
import {
  STRIPPED_RESPONSE_HEADERS,
  stripHostileClientHeaders,
  validateMethodAndPathBounds,
  validateUrlAndHost,
} from './policy.js';
import { scrubHeaders, scrubText } from './scrubber.js';
import type {
  AgentRequest,
  GateEvaluation,
  GateStage,
  GrantPolicy,
  ScrubMatch,
  SimulatedUpstreamResponse,
} from './types.js';

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

function injectionHeaderPreview(grant: GrantPolicy): string {
  switch (grant.injection.type) {
    case 'bearer':
      return `Authorization: Bearer [SEALED:${grant.secret.label}]`;
    case 'header':
      return `${grant.injection.name}: ${grant.injection.prefix ?? ''}[SEALED:${grant.secret.label}]`;
    case 'basic':
      return `Authorization: Basic base64(${grant.injection.username ?? ''}:[SEALED:${grant.secret.label}])`;
    case 'totp-ephemeral':
      return `Ephemeral 6-digit TOTP derived locally (base32 seed stays sealed in vault)`;
  }
}

function mergeMatches(a: ScrubMatch[], b: ScrubMatch[]): ScrubMatch[] {
  const map = new Map<string, ScrubMatch>();
  for (const m of [...a, ...b]) {
    const key = `${m.label}::${m.encoding}`;
    const prev = map.get(key);
    if (prev) prev.count += m.count;
    else map.set(key, { ...m });
  }
  return Array.from(map.values());
}

export interface EvaluateOptions {
  request: AgentRequest;
  grant: GrantPolicy;
  approvalGate: ApprovalGate;
  upstreamFactory: (injectedSecret: string) => SimulatedUpstreamResponse;
  now?: number;
}

/**
 * Evaluates an agent request through every CryptGate / Passhold zero-secret invariant
 * in strict order, returning a complete stage-by-stage trace and scrubbed wire payloads.
 */
export function evaluateZeroSecretGate(options: EvaluateOptions): GateEvaluation {
  const { request, grant, approvalGate, upstreamFactory } = options;
  const now = options.now ?? Date.now();
  const stages: GateStage[] = [];

  // Stage 1: Global kill-switch (`passhold machine stop-all`)
  if (approvalGate.isKilled()) {
    stages.push({
      id: 'kill-switch',
      label: 'Global Kill-Switch',
      status: 'block',
      detail: 'All agent machines are paused via stop-all kill-switch.',
      invariantRef: 'INV-07 · Fail Closed',
    });
    return {
      verdict: 'BLOCKED',
      httpStatus: 503,
      reasonCode: 'KILL_SWITCH_ACTIVE',
      summary: 'CryptGate kill-switch is engaged. Every agent machine is frozen.',
      strippedHeaders: [],
      stages,
      scrubMatches: [],
      totalRedactions: 0,
    };
  }
  stages.push({
    id: 'kill-switch',
    label: 'Global Kill-Switch',
    status: 'pass',
    detail: `Machine "${grant.machineName}" is active.`,
    invariantRef: 'INV-07 · Fail Closed',
  });

  // Stage 2: Grant TTL / expiry
  if (grant.expiresAt !== null && grant.expiresAt <= now) {
    stages.push({
      id: 'grant-expiry',
      label: 'Time-Boxed Grant TTL',
      status: 'block',
      detail: `Grant "${grant.itemRef}" expired at ${new Date(grant.expiresAt).toISOString()}.`,
      invariantRef: 'INV-07 · Fail Closed',
    });
    return {
      verdict: 'BLOCKED',
      httpStatus: 403,
      reasonCode: 'GRANT_EXPIRED',
      summary: `Scoped grant for ${grant.itemRef} has expired.`,
      strippedHeaders: [],
      stages,
      scrubMatches: [],
      totalRedactions: 0,
    };
  }
  stages.push({
    id: 'grant-expiry',
    label: 'Time-Boxed Grant TTL',
    status: 'pass',
    detail: grant.expiresAt
      ? `Grant active (expires ${new Date(grant.expiresAt).toISOString()}).`
      : 'Grant active (manual revocation enabled).',
    invariantRef: 'INV-07 · Fail Closed',
  });

  // Stage 3: URL normalization & Host allowlist
  const urlCheck = validateUrlAndHost(request.url, grant);
  if (!urlCheck.ok || !urlCheck.parsed) {
    stages.push({
      id: 'host-allowlist',
      label: 'HTTPS & Host Allowlist',
      status: 'block',
      detail: urlCheck.detail,
      invariantRef: 'INV-01 · Host Allowlist',
    });
    return {
      verdict: 'BLOCKED',
      httpStatus: 403,
      reasonCode: urlCheck.reasonCode,
      summary: urlCheck.detail,
      strippedHeaders: [],
      stages,
      scrubMatches: [],
      totalRedactions: 0,
    };
  }
  stages.push({
    id: 'host-allowlist',
    label: 'HTTPS & Host Allowlist',
    status: 'pass',
    detail: urlCheck.detail,
    invariantRef: 'INV-01 · Host Allowlist',
  });

  // Stage 4: Method & Canonical Path Bounds
  const boundsCheck = validateMethodAndPathBounds(
    request.method,
    urlCheck.parsed.pathname,
    grant,
  );
  if (!boundsCheck.ok) {
    stages.push({
      id: 'path-method-bounds',
      label: 'Canonical Path & Method Bounds',
      status: 'block',
      detail: boundsCheck.detail,
      invariantRef: 'INV-04 · Canonical Bounds',
    });
    return {
      verdict: 'BLOCKED',
      httpStatus: 403,
      reasonCode: boundsCheck.reasonCode,
      summary: boundsCheck.detail,
      canonicalUrl: urlCheck.parsed.toString(),
      canonicalPath: boundsCheck.canonicalPath,
      strippedHeaders: [],
      stages,
      scrubMatches: [],
      totalRedactions: 0,
    };
  }
  stages.push({
    id: 'path-method-bounds',
    label: 'Canonical Path & Method Bounds',
    status: 'pass',
    detail: boundsCheck.detail,
    invariantRef: 'INV-04 · Canonical Bounds',
  });

  // Stage 5: Human-in-the-Loop Approval Gate
  const approvalCheck = approvalGate.checkAuthorization(
    request,
    grant,
    boundsCheck.canonicalPath,
    now,
  );
  if (approvalCheck.state === 'pending') {
    stages.push({
      id: 'human-approval',
      label: 'Human-in-the-Loop Approval Gate',
      status: 'pending',
      detail: approvalCheck.detail,
      invariantRef: 'FR-5 · Operator Seal',
    });
    return {
      verdict: 'PENDING_APPROVAL',
      httpStatus: 202,
      reasonCode: 'AWAITING_HUMAN_SEAL',
      summary: approvalCheck.detail,
      canonicalUrl: urlCheck.parsed.toString(),
      canonicalPath: boundsCheck.canonicalPath,
      strippedHeaders: [],
      stages,
      approvalTicket: approvalCheck.ticket,
      scrubMatches: [],
      totalRedactions: 0,
    };
  }
  if (approvalCheck.state === 'banished') {
    stages.push({
      id: 'human-approval',
      label: 'Human-in-the-Loop Approval Gate',
      status: 'block',
      detail: approvalCheck.detail,
      invariantRef: 'FR-5 · Manual Approval',
    });
    return {
      verdict: 'BLOCKED',
      httpStatus: 403,
      reasonCode: 'OPERATOR_DENIED',
      summary: approvalCheck.detail,
      canonicalUrl: urlCheck.parsed.toString(),
      canonicalPath: boundsCheck.canonicalPath,
      strippedHeaders: [],
      stages,
      approvalTicket: approvalCheck.ticket,
      scrubMatches: [],
      totalRedactions: 0,
    };
  }
  stages.push({
    id: 'human-approval',
    label: 'Human-in-the-Loop Approval Gate',
    status: 'pass',
    detail: approvalCheck.detail,
    invariantRef: 'FR-5 · Manual Approval',
  });

  // Stage 6: Hostile Header Stripping & Credential Injection
  const { stripped } = stripHostileClientHeaders(request.headers);
  const injectedPreview = injectionHeaderPreview(grant);
  stages.push({
    id: 'header-hardening',
    label: 'Header Strip & Credential Injection',
    status: 'pass',
    detail:
      stripped.length > 0
        ? `Stripped [${stripped.join(', ')}] before injecting ${injectedPreview}.`
        : `No hostile client headers present. Injected ${injectedPreview}.`,
    invariantRef: 'INV-02 · Strip Auth & Encoding',
  });

  // Stage 7: Upstream execution + No-Redirect invariant
  const rawUpstream = upstreamFactory(grant.secret.value);
  if (REDIRECT_STATUSES.has(rawUpstream.status)) {
    const location =
      rawUpstream.headers['Location'] ??
      rawUpstream.headers['location'] ??
      '<unspecified>';
    stages.push({
      id: 'no-redirect',
      label: 'No-Redirect Containment',
      status: 'block',
      detail: `Upstream returned HTTP ${rawUpstream.status} -> "${location}". Redirect following is disabled to prevent credential smuggling.`,
      invariantRef: 'INV-03 · No Redirect Following',
    });
    return {
      verdict: 'BLOCKED',
      httpStatus: 502,
      reasonCode: 'REDIRECT_BLOCKED',
      summary: `Blocked HTTP ${rawUpstream.status} redirect to ${location} before credential could cross origin boundaries.`,
      canonicalUrl: urlCheck.parsed.toString(),
      canonicalPath: boundsCheck.canonicalPath,
      strippedHeaders: stripped,
      injectedHeaderPreview: injectedPreview,
      stages,
      approvalTicket: approvalCheck.ticket,
      scrubMatches: [],
      totalRedactions: 0,
      rawUpstreamPreview: {
        status: rawUpstream.status,
        headers: rawUpstream.headers,
        body: rawUpstream.body,
      },
    };
  }
  stages.push({
    id: 'no-redirect',
    label: 'No-Redirect Containment',
    status: 'pass',
    detail: `Upstream responded HTTP ${rawUpstream.status} (non-redirect).`,
    invariantRef: 'INV-03 · No Redirect Following',
  });

  // Stage 8: Multi-Encoding Secret Scrubber on Headers & Body
  const secrets = [grant.secret];
  const scrubbedHeaders = scrubHeaders(
    rawUpstream.headers,
    secrets,
    STRIPPED_RESPONSE_HEADERS,
  );
  const scrubbedBody = scrubText(rawUpstream.body, secrets);
  const combinedMatches = mergeMatches(scrubbedHeaders.matches, scrubbedBody.matches);
  const totalRedactions = scrubbedHeaders.totalRedactions + scrubbedBody.totalRedactions;

  stages.push({
    id: 'secret-scrubber',
    label: 'Multi-Encoding Secret Scrubber',
    status: totalRedactions > 0 ? 'scrubbed' : 'pass',
    detail:
      totalRedactions > 0
        ? `Redacted ${totalRedactions} leaked secret occurrence(s) across [${combinedMatches
            .map((m) => `${m.encoding}×${m.count}`)
            .join(', ')}].`
        : 'Response verified clean. Zero secret bytes exposed to agent.',
    invariantRef: 'INV-05 · Multi-Encoding Scrub',
  });

  const verdict = totalRedactions > 0 ? 'REDACTED' : 'ALLOWED';
  return {
    verdict,
    httpStatus: rawUpstream.status,
    reasonCode: totalRedactions > 0 ? 'RESPONSE_SCRUBBED' : 'ZERO_SECRET_DELIVERED',
    summary:
      totalRedactions > 0
        ? `Upstream echoed credentials back (${totalRedactions} encodings neutralized). Agent received clean redacted output.`
        : `Request succeeded with zero plaintext credential exposure to ${request.agentName}.`,
    canonicalUrl: urlCheck.parsed.toString(),
    canonicalPath: boundsCheck.canonicalPath,
    strippedHeaders: stripped,
    injectedHeaderPreview: injectedPreview,
    stages,
    approvalTicket: approvalCheck.ticket,
    scrubMatches: combinedMatches,
    totalRedactions,
    rawUpstreamPreview: {
      status: rawUpstream.status,
      headers: rawUpstream.headers,
      body: rawUpstream.body,
    },
    agentVisibleResponse: {
      status: rawUpstream.status,
      headers: scrubbedHeaders.headers,
      body: scrubbedBody.text,
    },
  };
}
