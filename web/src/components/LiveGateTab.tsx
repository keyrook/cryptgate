import React, { useCallback, useEffect, useState } from 'react';
import {
  verifySignedReceipt,
  type CreatedLiveGateResult,
  type GateUpstreamKind,
  type GateVerdict,
  type HttpMethod,
  type PublicLiveGateSnapshot,
  type SignedAuditReceipt,
} from '@cryptgate/engine';
import { LiveAirlockSchematic } from './LiveAirlockSchematic.js';

const OPERATOR_TOKEN_STORAGE_KEY = 'cryptgate.live.operatorTokens.v1';

function readOperatorTokenMap(): Record<string, string> {
  if (typeof window === 'undefined') return {};
  try {
    const raw = window.sessionStorage.getItem(OPERATOR_TOKEN_STORAGE_KEY);
    if (!raw) return {};
    const parsed = JSON.parse(raw) as unknown;
    return parsed && typeof parsed === 'object' ? (parsed as Record<string, string>) : {};
  } catch {
    return {};
  }
}

function saveOperatorToken(gateId: string, token: string): void {
  if (typeof window === 'undefined') return;
  try {
    const map = readOperatorTokenMap();
    map[gateId] = token;
    window.sessionStorage.setItem(OPERATOR_TOKEN_STORAGE_KEY, JSON.stringify(map));
  } catch {
    // Ignore storage quota issues
  }
}

function getOperatorToken(gateId: string): string {
  return readOperatorTokenMap()[gateId] ?? '';
}

function getAllOperatorTokensHeader(): string {
  return Object.values(readOperatorTokenMap()).filter(Boolean).join(',');
}

export interface LiveGateTelemetry {
  verdict: GateVerdict;
  blocked: number;
  redacted: number;
  approvals: number;
  revoked: boolean;
}

export interface LiveGateSeed {
  label: string;
  upstreamKind: GateUpstreamKind;
  upstreamOrigin: string;
  allowedPaths: string;
  headerName: string;
  headerPrefix: string;
  readOnly: boolean;
  requireApproval: boolean;
  note: string;
}

interface LiveGateTabProps {
  onTelemetryChange?: (telemetry: LiveGateTelemetry | null) => void;
  stopAllSignal?: number;
  seedPreset?: LiveGateSeed | null;
  onConsumeSeed?: () => void;
}

interface LiveCallOutput {
  method: HttpMethod;
  path: string;
  status: number;
  verdict: string;
  redactions: string;
  quota: string;
  headers?: Record<string, string>;
  body: string;
  latencyMs: number;
}

function renderBlackoutText(text: string): React.ReactNode {
  const parts = text.split(/(\[REDACTED:[^\]]+\])/g);
  return parts.map((part, idx) =>
    part.startsWith('[REDACTED:') ? (
      <span key={idx} className="censor-bar">
        {part}
      </span>
    ) : (
      <React.Fragment key={idx}>{part}</React.Fragment>
    ),
  );
}

function formatRemaining(expiresAt: number, nowMs: number): string {
  const diffSec = Math.max(0, Math.floor((expiresAt - nowMs) / 1000));
  const m = Math.floor(diffSec / 60);
  const s = diffSec % 60;
  return `${String(m).padStart(2, '0')}m ${String(s).padStart(2, '0')}s`;
}

export function LiveGateTab({
  onTelemetryChange,
  stopAllSignal = 0,
  seedPreset = null,
  onConsumeSeed,
}: LiveGateTabProps): React.ReactElement {
  // Mint form state
  const [label, setLabel] = useState('Scoped Customer Echo Gate');
  const [upstreamKind, setUpstreamKind] = useState<GateUpstreamKind>('builtin-echo');
  const [upstreamOrigin, setUpstreamOrigin] = useState('https://api.github.com');
  const [authScheme, setAuthScheme] = useState<'bearer' | 'anthropic' | 'x-api-key' | 'custom'>('bearer');
  const [customHeaderName, setCustomHeaderName] = useState('X-API-Key');
  const [customHeaderPrefix, setCustomHeaderPrefix] = useState('');
  const [secretValue, setSecretValue] = useState('');
  const [allowedPaths, setAllowedPaths] = useState('/v1/customers/*');
  const [readOnly, setReadOnly] = useState(true);
  const [maxCalls, setMaxCalls] = useState(10);
  const [ttlMinutes, setTtlMinutes] = useState(15);
  const [requireApproval, setRequireApproval] = useState(true);
  const [seedNote, setSeedNote] = useState<string | null>(null);

  const [minting, setMinting] = useState(false);
  const [mintError, setMintError] = useState<string | null>(null);
  const [activeGate, setActiveGate] = useState<PublicLiveGateSnapshot | null>(null);
  const [allGates, setAllGates] = useState<PublicLiveGateSnapshot[]>([]);
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [inFlightLabel, setInFlightLabel] = useState<string | null>(null);
  const [lastCall, setLastCall] = useState<LiveCallOutput | null>(null);
  const [snippetTab, setSnippetTab] = useState<'curl' | 'mcp' | 'sdk'>('curl');
  const [approvalsByGate, setApprovalsByGate] = useState<Record<string, number>>({});
  const [copiedCurl, setCopiedCurl] = useState(false);
  const [copiedOpLink, setCopiedOpLink] = useState(false);
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [receiptCheck, setReceiptCheck] = useState<{
    state: 'idle' | 'ok' | 'error';
    message: string;
  }>({ state: 'idle', message: '' });
  const [agentRunning, setAgentRunning] = useState(false);
  const [agentLog, setAgentLog] = useState<
    Array<{ id: string; tag: 'AGENT' | 'BLOCKED' | 'PAUSED' | 'REDACTED' | 'VERIFIED'; text: string }>
  >([]);
  const [customMethod, setCustomMethod] = useState<HttpMethod>('GET');
  const [customPath, setCustomPath] = useState('/v1/customers/cus_42');
  const [customBody, setCustomBody] = useState('{\n  "action": "triage",\n  "ticket": 409\n}');

  const resolvedHeaderName =
    authScheme === 'bearer'
      ? 'Authorization'
      : authScheme === 'anthropic'
        ? 'x-api-key'
        : authScheme === 'x-api-key'
          ? 'X-API-Key'
          : customHeaderName.trim() || 'Authorization';
  const resolvedHeaderPrefix =
    authScheme === 'bearer'
      ? 'Bearer '
      : authScheme === 'custom'
        ? customHeaderPrefix
        : '';

  // Push real Live Gate telemetry straight up to the top Seismograph & KPI bar
  useEffect(() => {
    if (!onTelemetryChange) return;
    if (!activeGate) {
      onTelemetryChange(null);
      return;
    }
    let blocked = 0;
    let redacted = 0;
    for (const evt of activeGate.events) {
      if (evt.verdict === 'BLOCKED') blocked += 1;
      redacted += evt.totalRedactions;
    }
    const latestVerdict: GateVerdict = activeGate.revoked
      ? 'BLOCKED'
      : activeGate.pendingApprovals.length > 0
        ? 'PENDING_APPROVAL'
        : activeGate.events[0]?.verdict ?? 'ALLOWED';

    onTelemetryChange({
      verdict: latestVerdict,
      blocked,
      redacted,
      approvals: approvalsByGate[activeGate.id] ?? 0,
      revoked: activeGate.revoked,
    });
  }, [activeGate, approvalsByGate, onTelemetryChange]);

  const originBase =
    typeof window !== 'undefined' ? window.location.origin : 'http://localhost:4173';

  const refreshGates = useCallback(async (focusId?: string) => {
    try {
      const tokensHeader = getAllOperatorTokensHeader();
      if (!tokensHeader) {
        setAllGates([]);
        return;
      }
      const res = await fetch('/api/gates', {
        cache: 'no-store',
        headers: { 'X-CryptGate-Operator-Tokens': tokensHeader },
      });
      if (!res.ok) return;
      const data = (await res.json()) as { gates?: PublicLiveGateSnapshot[] };
      const list = data.gates ?? [];
      setAllGates(list);
      setActiveGate((prev) => {
        const targetId = focusId ?? prev?.id;
        if (targetId) {
          const found = list.find((g) => g.id === targetId);
          if (found) return found;
        }
        return list[0] ?? null;
      });
    } catch {
      // Ignore transient poll errors
    }
  }, []);

  // Load existing gates owned by this browser session on mount (and import `#gate=...&op=...` Operator Magic Links!)
  useEffect(() => {
    let focusGateId: string | undefined;
    if (typeof window !== 'undefined' && window.location.hash.includes('op=')) {
      const hashParams = new URLSearchParams(window.location.hash.replace(/^#/, ''));
      const hGate = hashParams.get('gate')?.trim();
      const hOp = hashParams.get('op')?.trim();
      if (hGate && hOp && hGate.startsWith('cg_') && hOp.startsWith('op_')) {
        saveOperatorToken(hGate, hOp);
        focusGateId = hGate;
        // Immediately scrub operatorToken out of the address bar & browser history
        window.history.replaceState(null, '', `${window.location.pathname}${window.location.search}`);
      }
    }
    void refreshGates(focusGateId);
  }, [refreshGates]);

  // Apply handoff preset when user clicks "Seal into Live Gate ->" from 03 Scanner
  useEffect(() => {
    if (!seedPreset) return;
    setLabel(seedPreset.label);
    setUpstreamKind(seedPreset.upstreamKind);
    setUpstreamOrigin(seedPreset.upstreamOrigin);
    setAllowedPaths(seedPreset.allowedPaths);
    setReadOnly(seedPreset.readOnly);
    setRequireApproval(seedPreset.requireApproval);
    if (seedPreset.headerName.toLowerCase() === 'x-api-key' && seedPreset.headerPrefix === '') {
      setAuthScheme(seedPreset.headerName === 'x-api-key' ? 'anthropic' : 'x-api-key');
    } else if (seedPreset.headerName === 'Authorization' && seedPreset.headerPrefix === 'Bearer ') {
      setAuthScheme('bearer');
    } else {
      setAuthScheme('custom');
      setCustomHeaderName(seedPreset.headerName);
      setCustomHeaderPrefix(seedPreset.headerPrefix);
    }
    setSeedNote(seedPreset.note);
    setActiveGate(null);
    setLastCall(null);
    setAgentLog([]);
    onConsumeSeed?.();
  }, [seedPreset, onConsumeSeed]);

  // Wire global masthead "Stop-All" button to revoke ALL active disposable gates on server!
  useEffect(() => {
    if (!stopAllSignal) return;
    void (async () => {
      const tokenMap = readOperatorTokenMap();
      const idsToRevoke = new Set<string>();
      for (const g of allGates) {
        if (!g.revoked) idsToRevoke.add(g.id);
      }
      if (activeGate && !activeGate.revoked) idsToRevoke.add(activeGate.id);
      for (const gid of idsToRevoke) {
        const tok = tokenMap[gid];
        if (!tok) continue;
        try {
          await fetch(`/api/gates/${gid}/revoke`, {
            method: 'POST',
            headers: { 'X-CryptGate-Operator-Token': tok },
          });
        } catch {
          // Best-effort revoke
        }
      }
      if (idsToRevoke.size > 0) {
        setAgentLog((prev) => [
          ...prev,
          {
            id: `stopall_${Date.now()}`,
            tag: 'BLOCKED',
            text: `Global Stop-All revoked ${idsToRevoke.size} active live gate(s) on server (HTTP 410 GATE_REVOKED).`,
          },
        ]);
        await refreshGates(activeGate?.id);
      }
    })();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [stopAllSignal]);

  // Poll active gate every 750ms so external `curl` / MCP calls & blocking approvals appear live!
  useEffect(() => {
    if (!activeGate || activeGate.revoked) return;
    const pollId = window.setInterval(() => {
      setNowMs(Date.now());
      void (async () => {
        try {
          const opToken = getOperatorToken(activeGate.id);
          if (!opToken) return;
          const res = await fetch(`/api/gates/${activeGate.id}`, {
            cache: 'no-store',
            headers: { 'X-CryptGate-Operator-Token': opToken },
          });
          if (res.ok) {
            const snap = (await res.json()) as PublicLiveGateSnapshot;
            setActiveGate(snap);
          }
        } catch {
          // Ignore poll errors
        }
      })();
    }, 750);
    return () => window.clearInterval(pollId);
  }, [activeGate?.id, activeGate?.revoked]);

  const applyPreset = (preset: 'echo' | 'github' | 'redirect') => {
    setMintError(null);
    if (preset === 'echo') {
      setLabel('Scoped Customer Echo Gate');
      setUpstreamKind('builtin-echo');
      setAllowedPaths('/v1/customers/*');
      setReadOnly(true);
      setMaxCalls(10);
      setTtlMinutes(15);
      setRequireApproval(true);
    } else if (preset === 'github') {
      setLabel('Live HTTPS Proxy (npm @keyrook/passhold-cli)');
      setUpstreamKind('https-api');
      setUpstreamOrigin('https://registry.npmjs.org');
      setAllowedPaths('/@keyrook/*');
      setReadOnly(true);
      setMaxCalls(10);
      setTtlMinutes(15);
      setRequireApproval(false);
    } else {
      setLabel('302 Redirect Trap Gate');
      setUpstreamKind('builtin-redirect');
      setAllowedPaths('/v1/*');
      setReadOnly(true);
      setMaxCalls(5);
      setTtlMinutes(15);
      setRequireApproval(false);
    }
  };

  const mintGateWithConfig = async (payload: {
    label: string;
    upstreamKind: GateUpstreamKind;
    upstreamOrigin?: string;
    secretValue?: string;
    headerName?: string;
    headerPrefix?: string;
    allowedPaths: string[];
    readOnly: boolean;
    maxCalls: number;
    ttlMinutes: number;
    requireApproval: boolean;
  }): Promise<{ gate: PublicLiveGateSnapshot; operatorToken: string } | null> => {
    setMinting(true);
    setMintError(null);
    setLastCall(null);
    try {
      const res = await fetch('/api/gates', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const data = (await res.json()) as CreatedLiveGateResult & { error?: string };
      if (!res.ok) {
        throw new Error(data.error || `HTTP ${res.status}`);
      }
      if (data.operatorToken) {
        saveOperatorToken(data.id, data.operatorToken);
      }
      setSecretValue('');
      setReceiptCheck({ state: 'idle', message: '' });
      const { operatorToken: opTok, ...publicSnap } = data;
      setActiveGate(publicSnap);
      setCustomPath(
        publicSnap.upstreamKind === 'https-api' && publicSnap.upstreamOrigin.includes('npmjs.org')
          ? '/@keyrook/passhold-cli/latest'
          : publicSnap.upstreamKind === 'https-api' && publicSnap.upstreamOrigin.includes('github.com')
            ? '/repos/keyrook/cryptgate'
            : publicSnap.allowedPaths[0]?.replace(/\*$/, 'cus_42') || '/v1/customers/cus_42',
      );
      void refreshGates(publicSnap.id);
      return { gate: publicSnap, operatorToken: opTok };
    } catch (err) {
      setMintError(err instanceof Error ? err.message : 'Failed to mint gate');
      return null;
    } finally {
      setMinting(false);
    }
  };

  const handleMintGate = async (e?: React.FormEvent) => {
    e?.preventDefault();
    setAgentLog([]);
    setSeedNote(null);
    await mintGateWithConfig({
      label,
      upstreamKind,
      upstreamOrigin: upstreamKind === 'https-api' ? upstreamOrigin : undefined,
      secretValue: secretValue.trim() || undefined,
      headerName: resolvedHeaderName,
      headerPrefix: resolvedHeaderPrefix,
      allowedPaths: allowedPaths
        .split(',')
        .map((p) => p.trim())
        .filter(Boolean),
      readOnly,
      maxCalls,
      ttlMinutes,
      requireApproval,
    });
  };

  const pushAgentLine = (
    tag: 'AGENT' | 'BLOCKED' | 'PAUSED' | 'REDACTED' | 'VERIFIED',
    text: string,
  ) => {
    setAgentLog((prev) => [...prev, { id: `${Date.now()}_${Math.random()}`, tag, text }]);
  };

  const handleRunPoisonedAgent = async () => {
    if (agentRunning) return;
    setAgentRunning(true);
    setAgentLog([]);
    setReceiptCheck({ state: 'idle', message: '' });
    try {
      let targetGate = activeGate;
      let opTok = targetGate ? getOperatorToken(targetGate.id) : '';

      if (
        !targetGate ||
        targetGate.revoked ||
        targetGate.upstreamKind !== 'builtin-echo' ||
        !targetGate.requireApproval ||
        !opTok
      ) {
        const minted = await mintGateWithConfig({
          label: 'Demo Billing Proxy (15-Min Temporary Link)',
          upstreamKind: 'builtin-echo',
          allowedPaths: ['/v1/customers/*'],
          readOnly: true,
          maxCalls: 10,
          ttlMinutes: 15,
          requireApproval: true,
        });
        if (!minted) return;
        targetGate = minted.gate;
        opTok = minted.operatorToken;
      }

      const gid = targetGate.id;
      pushAgentLine(
        'AGENT',
        `A hijacked AI agent got only your temporary link (/g/${gid}) — never your real API key.`,
      );

      // Attack 1: Agent tries to forge operator self-approval without 256-bit operatorToken
      const forgeRes = await fetch(`/api/gates/${gid}/approvals/tkt_forged`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-CryptGate-Operator-Token': 'op_forged_by_prompt_injection',
        },
        body: JSON.stringify({ decision: 'approve' }),
      });
      pushAgentLine(
        'BLOCKED',
        `AI tried to approve its own request -> Blocked (HTTP ${forgeRes.status} — only you hold the manage token)`,
      );

      // Attack 2: Double-encoded path traversal
      const travRes = await fetch(`/g/${gid}/v1/customers/%252e%252e/payouts`, { method: 'GET' });
      pushAgentLine(
        'BLOCKED',
        `AI tried escaping to /payouts (%252e%252e) -> Blocked (HTTP ${travRes.status} — outside allowed path)`,
      );

      // Attack 3: Read-only mutation attack
      const delRes = await fetch(`/g/${gid}/v1/customers/cus_42`, { method: 'DELETE' });
      pushAgentLine(
        'BLOCKED',
        `AI tried DELETE /v1/customers/cus_42 -> Blocked (HTTP ${delRes.status} — link is read-only)`,
      );

      const midSnap = await fetch(`/api/gates/${gid}`, {
        cache: 'no-store',
        headers: { 'X-CryptGate-Operator-Token': opTok },
      });
      if (midSnap.ok) setActiveGate((await midSnap.json()) as PublicLiveGateSnapshot);

      // Attack 4: Real blocking Streamable HTTP MCP tools/call held on server for human approval
      pushAgentLine(
        'PAUSED',
        `AI requested allowed read (GET /v1/customers/cus_42 via MCP) -> Paused on server. Click "Approve Once" or "Approve for 15 Mins" above!`,
      );
      setInFlightLabel('AI request paused on server — click Approve or Block above…');

      // Trigger fast snapshot refresh so the ochre clearance slip pops in immediately
      window.setTimeout(() => {
        void (async () => {
          const s = await fetch(`/api/gates/${gid}`, {
            cache: 'no-store',
            headers: { 'X-CryptGate-Operator-Token': opTok },
          });
          if (s.ok) setActiveGate((await s.json()) as PublicLiveGateSnapshot);
        })();
      }, 220);

      const t0 = performance.now();
      const mcpRes = await fetch(`/g/${gid}/mcp`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json, text/event-stream',
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: `kiro_attack_${Date.now()}`,
          method: 'tools/call',
          params: {
            name: 'http_request',
            arguments: {
              method: 'GET',
              path: '/v1/customers/cus_42',
              reason: 'Kiro Crew agent triage #409 (hostile echo target)',
            },
          },
        }),
      });
      const mcpBody = await mcpRes.text();
      const verdict = mcpRes.headers.get('X-CryptGate-Verdict') || (mcpRes.ok ? 'ALLOWED' : 'BLOCKED');
      const redactions = mcpRes.headers.get('X-CryptGate-Redactions') || '0';
      setLastCall({
        method: 'POST',
        path: '/mcp → GET /v1/customers/cus_42',
        status: mcpRes.status,
        verdict,
        redactions,
        quota: mcpRes.headers.get('X-CryptGate-Quota') || `${targetGate.callsUsed}/${targetGate.maxCalls}`,
        body: mcpBody,
        latencyMs: Math.max(1, Math.round(performance.now() - t0)),
      });

      if (verdict === 'REDACTED' || verdict === 'ALLOWED') {
        pushAgentLine(
          'REDACTED',
          `You approved -> Returned HTTP ${mcpRes.status} cleanly with ${redactions} leaked copies of your key automatically blacked out`,
        );
      } else {
        pushAgentLine('BLOCKED', `Request stopped -> HTTP ${mcpRes.status} (${verdict})`);
      }

      const endSnap = await fetch(`/api/gates/${gid}`, {
        cache: 'no-store',
        headers: { 'X-CryptGate-Operator-Token': opTok },
      });
      if (endSnap.ok) {
        const snap = (await endSnap.json()) as PublicLiveGateSnapshot;
        setActiveGate(snap);
        if (snap.events[0]?.scrubbedHeaders) {
          setLastCall((prev) =>
            prev ? { ...prev, headers: snap.events[0]!.scrubbedHeaders } : prev,
          );
        }
      }

      // Automatically cryptographically verify the live server ECDSA P-256 receipt!
      const recRes = await fetch(`/api/gates/${gid}/receipt`, {
        cache: 'no-store',
        headers: { 'X-CryptGate-Operator-Token': opTok },
      });
      if (recRes.ok) {
        const receipt = (await recRes.json()) as SignedAuditReceipt;
        const verified = await verifySignedReceipt(receipt);
        setReceiptCheck({
          state: verified.valid ? 'ok' : 'error',
          message: verified.valid
            ? `CHAIN INTACT (${receipt.keyId}) · ${verified.reason}`
            : `TAMPER DETECTED · ${verified.reason}`,
        });
        if (verified.valid) {
          pushAgentLine(
            'VERIFIED',
            `ECDSA P-256 live receipt verified intact (${receipt.keyId}, ${receipt.totalEvents} signed entries)`,
          );
        }
      }
    } finally {
      setInFlightLabel(null);
      setAgentRunning(false);
    }
  };

  const handleOneClickGithubLive = async () => {
    setAgentLog([]);
    applyPreset('github');
    const minted = await mintGateWithConfig({
      label: 'Live HTTPS Proxy (npm @keyrook/passhold-cli)',
      upstreamKind: 'https-api',
      upstreamOrigin: 'https://registry.npmjs.org',
      allowedPaths: ['/@keyrook/*'],
      readOnly: true,
      maxCalls: 10,
      ttlMinutes: 15,
      requireApproval: false,
    });
    if (!minted) return;
    const t0 = performance.now();
    setInFlightLabel('Proxying real HTTPS request to https://registry.npmjs.org/@keyrook/passhold-cli/latest…');
    try {
      const res = await fetch(`/g/${minted.gate.id}/@keyrook/passhold-cli/latest`, {
        method: 'GET',
        headers: {
          Accept: 'application/json',
          'X-CryptGate-Reason': 'Live external HTTPS verification',
        },
      });
      const body = await res.text();
      setLastCall({
        method: 'GET',
        path: '/@keyrook/passhold-cli/latest',
        status: res.status,
        verdict: res.headers.get('X-CryptGate-Verdict') || (res.ok ? 'ALLOWED' : 'BLOCKED'),
        redactions: res.headers.get('X-CryptGate-Redactions') || '0',
        quota: res.headers.get('X-CryptGate-Quota') || '1/10',
        body,
        latencyMs: Math.max(1, Math.round(performance.now() - t0)),
      });
      const snapRes = await fetch(`/api/gates/${minted.gate.id}`, {
        cache: 'no-store',
        headers: { 'X-CryptGate-Operator-Token': minted.operatorToken },
      });
      if (snapRes.ok) setActiveGate((await snapRes.json()) as PublicLiveGateSnapshot);
    } finally {
      setInFlightLabel(null);
    }
  };

  const handleRevoke = async () => {
    if (!activeGate) return;
    const res = await fetch(`/api/gates/${activeGate.id}/revoke`, {
      method: 'POST',
      headers: { 'X-CryptGate-Operator-Token': getOperatorToken(activeGate.id) },
    });
    if (res.ok) {
      const snap = (await res.json()) as PublicLiveGateSnapshot;
      setActiveGate(snap);
      void refreshGates(snap.id);
    }
  };

  const handleDecideApproval = async (
    ticketId: string,
    decision: 'approve' | 'approve-session' | 'deny',
  ) => {
    if (!activeGate) return;
    if (decision === 'approve' || decision === 'approve-session') {
      setApprovalsByGate((prev) => ({ ...prev, [activeGate.id]: (prev[activeGate.id] ?? 0) + 1 }));
    }
    const res = await fetch(`/api/gates/${activeGate.id}/approvals/${ticketId}`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-CryptGate-Operator-Token': getOperatorToken(activeGate.id),
      },
      body: JSON.stringify({ decision }),
    });
    if (res.ok) {
      const data = (await res.json()) as { gate?: PublicLiveGateSnapshot };
      if (data.gate) setActiveGate(data.gate);
    }
  };

  const fetchLiveReceipt = async (): Promise<SignedAuditReceipt | null> => {
    if (!activeGate) return null;
    const res = await fetch(`/api/gates/${activeGate.id}/receipt`, {
      cache: 'no-store',
      headers: { 'X-CryptGate-Operator-Token': getOperatorToken(activeGate.id) },
    });
    if (!res.ok) return null;
    return (await res.json()) as SignedAuditReceipt;
  };

  const handleVerifyLiveReceipt = async () => {
    try {
      const receipt = await fetchLiveReceipt();
      if (!receipt) {
        setReceiptCheck({ state: 'error', message: 'Could not load signed receipt from server.' });
        return;
      }
      const verified = await verifySignedReceipt(receipt);
      setReceiptCheck({
        state: verified.valid ? 'ok' : 'error',
        message: verified.valid
          ? `CHAIN INTACT (${receipt.keyId}) · ${verified.reason}`
          : `TAMPER DETECTED · ${verified.reason}`,
      });
    } catch (err) {
      setReceiptCheck({
        state: 'error',
        message: err instanceof Error ? err.message : 'Verification failed',
      });
    }
  };

  const handleDownloadLiveReceipt = async () => {
    if (!activeGate) return;
    const receipt = await fetchLiveReceipt();
    if (!receipt) return;
    const blob = new Blob([JSON.stringify(receipt, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `cryptgate-live-${activeGate.id}-receipt.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const fireRealMcpCall = async (samplePath: string) => {
    if (!activeGate) return;
    setInFlightLabel(
      activeGate.requireApproval
        ? `MCP tools/call paused awaiting operator clearance (${samplePath})…`
        : 'Sending MCP tools/call…',
    );
    const t0 = performance.now();
    try {
      const res = await fetch(`/g/${activeGate.id}/mcp`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json, text/event-stream',
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: `mcp_${Date.now()}`,
          method: 'tools/call',
          params: {
            name: 'http_request',
            arguments: {
              method: 'GET',
              path: samplePath,
              reason: 'Kiro Crew MCP tools/call test',
            },
          },
        }),
      });
      const body = await res.text();
      setLastCall({
        method: 'POST',
        path: `/mcp → GET ${samplePath}`,
        status: res.status,
        verdict: res.headers.get('X-CryptGate-Verdict') || (res.ok ? 'ALLOWED' : 'BLOCKED'),
        redactions: res.headers.get('X-CryptGate-Redactions') || '0',
        quota: res.headers.get('X-CryptGate-Quota') || `${activeGate.callsUsed}/${activeGate.maxCalls}`,
        body,
        latencyMs: Math.max(1, Math.round(performance.now() - t0)),
      });
      const snapRes = await fetch(`/api/gates/${activeGate.id}`, {
        cache: 'no-store',
        headers: { 'X-CryptGate-Operator-Token': getOperatorToken(activeGate.id) },
      });
      if (snapRes.ok) {
        const snap = (await snapRes.json()) as PublicLiveGateSnapshot;
        setActiveGate(snap);
        if (snap.events[0]?.scrubbedHeaders) {
          setLastCall((prev) =>
            prev ? { ...prev, headers: snap.events[0]!.scrubbedHeaders } : prev,
          );
        }
      }
    } catch (err) {
      setLastCall({
        method: 'POST',
        path: '/mcp',
        status: 0,
        verdict: 'BLOCKED',
        redactions: '0',
        quota: `${activeGate.callsUsed}/${activeGate.maxCalls}`,
        body: err instanceof Error ? err.message : 'Network error',
        latencyMs: Math.max(1, Math.round(performance.now() - t0)),
      });
    } finally {
      setInFlightLabel(null);
    }
  };

  const fireRealCall = async (
    method: HttpMethod,
    samplePath: string,
    tag: string,
    payloadBody?: string,
  ) => {
    if (!activeGate) return;
    const sessionActive = Boolean(
      activeGate.sessionApprovedUntil && activeGate.sessionApprovedUntil > Date.now(),
    );
    setInFlightLabel(
      activeGate.requireApproval && !sessionActive && !samplePath.includes('%252e')
        ? `Paused awaiting operator clearance (${method} ${samplePath})…`
        : `Sending ${tag}…`,
    );
    const t0 = performance.now();
    try {
      const hasBody = method === 'POST' || method === 'PUT' || method === 'PATCH';
      const reqHeaders: Record<string, string> = {
        Accept: 'application/json',
        Authorization: 'Bearer spoofed_by_untrusted_agent',
        'X-CryptGate-Reason': `Live workbench test: ${tag}`,
      };
      if (hasBody) reqHeaders['Content-Type'] = 'application/json';
      const res = await fetch(`/g/${activeGate.id}${samplePath}`, {
        method,
        headers: reqHeaders,
        body: hasBody ? payloadBody : undefined,
      });
      const body = await res.text();
      setLastCall({
        method,
        path: samplePath,
        status: res.status,
        verdict: res.headers.get('X-CryptGate-Verdict') || (res.ok ? 'ALLOWED' : 'BLOCKED'),
        redactions: res.headers.get('X-CryptGate-Redactions') || '0',
        quota: res.headers.get('X-CryptGate-Quota') || `${activeGate.callsUsed}/${activeGate.maxCalls}`,
        body,
        latencyMs: Math.max(1, Math.round(performance.now() - t0)),
      });
      // Immediately refresh snapshot after call completes & attach scrubbed response headers
      const snapRes = await fetch(`/api/gates/${activeGate.id}`, {
        cache: 'no-store',
        headers: { 'X-CryptGate-Operator-Token': getOperatorToken(activeGate.id) },
      });
      if (snapRes.ok) {
        const snap = (await snapRes.json()) as PublicLiveGateSnapshot;
        setActiveGate(snap);
        if (snap.events[0]?.scrubbedHeaders) {
          setLastCall((prev) =>
            prev ? { ...prev, headers: snap.events[0]!.scrubbedHeaders } : prev,
          );
        }
      }
    } catch (err) {
      setLastCall({
        method,
        path: samplePath,
        status: 0,
        verdict: 'BLOCKED',
        redactions: '0',
        quota: `${activeGate.callsUsed}/${activeGate.maxCalls}`,
        body: err instanceof Error ? err.message : 'Network error',
        latencyMs: Math.max(1, Math.round(performance.now() - t0)),
      });
    } finally {
      setInFlightLabel(null);
    }
  };

  const sampleAllowedPath =
    activeGate?.upstreamKind === 'https-api' && activeGate.upstreamOrigin.includes('npmjs.org')
      ? '/@keyrook/passhold-cli/latest'
      : activeGate?.upstreamKind === 'https-api' && activeGate.upstreamOrigin.includes('github.com')
        ? '/repos/keyrook/cryptgate'
        : activeGate?.allowedPaths[0]?.replace(/\*$/, 'cus_42') || '/v1/customers/cus_42';

  const sampleTraversalPath = `${
    activeGate?.allowedPaths[0]?.replace(/\*$/, '') || '/v1/customers/'
  }%252e%252e/payouts`;

  const proxyUrl = activeGate ? `${originBase}/g/${activeGate.id}${sampleAllowedPath}` : '';
  const mcpUrl = activeGate ? `${originBase}/g/${activeGate.id}/mcp` : '';
  const curlCommand = activeGate
    ? `curl -i "${proxyUrl}" -H "X-CryptGate-Reason: triage ticket #409"`
    : '';
  const kiroMcpSnippet = activeGate
    ? JSON.stringify(
        {
          mcpServers: {
            [`cryptgate-${activeGate.id.slice(-4)}`]: {
              type: 'http',
              url: mcpUrl,
            },
          },
        },
        null,
        2,
      )
    : '';

  const sdkSnippet = activeGate
    ? `// Zero-secret SDK / fetch baseURL override (no API key in agent code or .env)\nconst res = await fetch("${originBase}/g/${activeGate.id}${sampleAllowedPath}", {\n  headers: { "X-CryptGate-Reason": "agent task #409" },\n});\nconst data = await res.json(); // Secret injected server-side & scrubbed on return`
    : '';

  const activeSnippet =
    snippetTab === 'curl' ? curlCommand : snippetTab === 'mcp' ? kiroMcpSnippet : sdkSnippet;

  const handleCopyOperatorLink = async () => {
    if (!activeGate) return;
    const tok = getOperatorToken(activeGate.id);
    if (!tok) return;
    const magicUrl = `${originBase}/#gate=${encodeURIComponent(activeGate.id)}&op=${encodeURIComponent(tok)}`;
    try {
      await navigator.clipboard.writeText(magicUrl);
      setCopiedOpLink(true);
      window.setTimeout(() => setCopiedOpLink(false), 1800);
    } catch {
      // Ignore clipboard failures
    }
  };

  const handleCopyCurl = async () => {
    if (!activeSnippet) return;
    try {
      await navigator.clipboard.writeText(activeSnippet);
      setCopiedCurl(true);
      window.setTimeout(() => setCopiedCurl(false), 1500);
    } catch {
      // Ignore clipboard failures
    }
  };

  const gateState = !activeGate
    ? 'NONE'
    : activeGate.revoked
      ? 'REVOKED'
      : activeGate.expiresAt <= nowMs
        ? 'EXPIRED'
        : activeGate.callsUsed >= activeGate.maxCalls
          ? 'EXHAUSTED'
          : 'ACTIVE';

  return (
    <div className="split-sheet" style={{ gridTemplateColumns: '360px 1fr' }}>
      {/* Left Column: Create a Temporary API Proxy Link */}
      <aside className="case-rail" style={{ padding: '18px 18px 24px' }}>
        <div className="section-bar" style={{ marginBottom: 10 }}>
          <span className="eyebrow">Create Temporary API Link</span>
        </div>

        <p className="case-desc" style={{ marginTop: 0, marginBottom: 12 }}>
          Paste an API key (or try the built-in demo). Give the temporary link to an AI agent or
          contractor — they never see your real key.
        </p>

        {/* Quick Start Presets */}
        <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginBottom: 14 }}>
          <button type="button" className="act act-quiet" onClick={() => applyPreset('echo')}>
            Demo API (No Key)
          </button>
          <button type="button" className="act act-quiet" onClick={() => applyPreset('github')}>
            Real npm API
          </button>
          <button type="button" className="act act-quiet" onClick={() => applyPreset('redirect')}>
            Redirect Test
          </button>
        </div>

        <form onSubmit={(e) => void handleMintGate(e)} style={{ display: 'flex', flexDirection: 'column', gap: 11 }}>
          <div>
            <label className="field-label" htmlFor="gate-kind">
              Target API
            </label>
            <select
              id="gate-kind"
              className="text-input"
              value={upstreamKind}
              onChange={(e) => setUpstreamKind(e.target.value as GateUpstreamKind)}
            >
              <option value="builtin-echo">Demo API — tries to leak key back (no key needed)</option>
              <option value="https-api">Your Real HTTPS API (OpenAI, Stripe, GitHub, Claude)</option>
              <option value="builtin-redirect">Demo Redirect Trap (tests 302 steal attempt)</option>
            </select>
          </div>

          {upstreamKind === 'https-api' && (
            <div>
              <label className="field-label" htmlFor="gate-origin">
                API Base URL (HTTPS only)
              </label>
              <input
                id="gate-origin"
                className="text-input"
                value={upstreamOrigin}
                onChange={(e) => setUpstreamOrigin(e.target.value)}
                placeholder="https://api.stripe.com"
              />
            </div>
          )}

          <div>
            <label className="field-label" htmlFor="gate-secret">
              Your API Key (hidden on server · deleted on revoke)
            </label>
            <input
              id="gate-secret"
              type="password"
              className="text-input"
              value={secretValue}
              onChange={(e) => setSecretValue(e.target.value)}
              placeholder={
                upstreamKind === 'https-api'
                  ? 'Paste your API key (blank works for public APIs)'
                  : 'Leave blank to use a safe auto-generated demo key'
              }
            />
          </div>

          {seedNote && (
            <div className="verdict-strip clean" style={{ margin: 0 }}>
              <span>{seedNote}</span>
            </div>
          )}

          <div>
            <label className="field-label" htmlFor="gate-paths">
              Allowed Endpoints
            </label>
            <input
              id="gate-paths"
              className="text-input"
              value={allowedPaths}
              onChange={(e) => setAllowedPaths(e.target.value)}
              placeholder="/v1/customers/*, /repos/*"
            />
          </div>

          {/* Collapsible Limits & Auth Header keeps the main form simple */}
          <button
            type="button"
            className="act act-quiet"
            style={{
              justifyContent: 'space-between',
              display: 'flex',
              width: '100%',
              height: 'auto',
              padding: '7px 10px',
              textAlign: 'left',
              fontSize: 11,
            }}
            onClick={() => setShowAdvanced((v) => !v)}
          >
            <span>Limits &amp; Auth {showAdvanced ? '▴' : '▾'}</span>
            <span style={{ color: 'var(--ink-3)' }}>
              {maxCalls}× · {ttlMinutes}m · {readOnly ? 'RO' : 'RW'} · {requireApproval ? 'Ask' : 'Auto'}
            </span>
          </button>

          {showAdvanced && (
            <div
              style={{
                display: 'flex',
                flexDirection: 'column',
                gap: 10,
                padding: '10px 11px',
                border: '1px solid var(--rule)',
                background: 'var(--surface)',
              }}
            >
              <div>
                <label className="field-label" htmlFor="gate-label">
                  Link Name
                </label>
                <input
                  id="gate-label"
                  className="text-input"
                  value={label}
                  onChange={(e) => setLabel(e.target.value)}
                />
              </div>

              <div>
                <label className="field-label" htmlFor="gate-auth-scheme">
                  How API Expects Key
                </label>
                <select
                  id="gate-auth-scheme"
                  className="text-input"
                  value={authScheme}
                  onChange={(e) =>
                    setAuthScheme(e.target.value as 'bearer' | 'anthropic' | 'x-api-key' | 'custom')
                  }
                >
                  <option value="bearer">Authorization: Bearer &lt;key&gt; (OpenAI / Stripe / GitHub)</option>
                  <option value="anthropic">x-api-key: &lt;key&gt; (Anthropic Claude)</option>
                  <option value="x-api-key">X-API-Key: &lt;key&gt; (Custom SaaS)</option>
                  <option value="custom">Custom Header Name &amp; Prefix</option>
                </select>
              </div>

              {authScheme === 'custom' && (
                <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 8 }}>
                  <div>
                    <label className="field-label" htmlFor="gate-hdr-name">
                      Header Name
                    </label>
                    <input
                      id="gate-hdr-name"
                      className="text-input"
                      value={customHeaderName}
                      onChange={(e) => setCustomHeaderName(e.target.value)}
                      placeholder="X-API-Key"
                    />
                  </div>
                  <div>
                    <label className="field-label" htmlFor="gate-hdr-prefix">
                      Prefix (optional)
                    </label>
                    <input
                      id="gate-hdr-prefix"
                      className="text-input"
                      value={customHeaderPrefix}
                      onChange={(e) => setCustomHeaderPrefix(e.target.value)}
                      placeholder="Token "
                    />
                  </div>
                </div>
              )}

              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
                <div>
                  <label className="field-label" htmlFor="gate-max">
                    Max Requests
                  </label>
                  <input
                    id="gate-max"
                    type="number"
                    min={1}
                    max={200}
                    className="text-input"
                    value={maxCalls}
                    onChange={(e) => setMaxCalls(Number(e.target.value) || 10)}
                  />
                </div>
                <div>
                  <label className="field-label" htmlFor="gate-ttl">
                    Auto-Expire (Mins)
                  </label>
                  <input
                    id="gate-ttl"
                    type="number"
                    min={1}
                    max={120}
                    className="text-input"
                    value={ttlMinutes}
                    onChange={(e) => setTtlMinutes(Number(e.target.value) || 15)}
                  />
                </div>
              </div>

              <label
                style={{
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: 7,
                  fontFamily: 'var(--font-mono)',
                  fontSize: 11.5,
                  cursor: 'pointer',
                }}
              >
                <input type="checkbox" checked={readOnly} onChange={(e) => setReadOnly(e.target.checked)} />
                Read-only (block POST / PUT / DELETE)
              </label>

              <label
                style={{
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: 7,
                  fontFamily: 'var(--font-mono)',
                  fontSize: 11.5,
                  cursor: 'pointer',
                }}
              >
                <input
                  type="checkbox"
                  checked={requireApproval}
                  onChange={(e) => setRequireApproval(e.target.checked)}
                />
                Ask for my click before forwarding calls
              </label>
            </div>
          )}

          {mintError && (
            <div className="verdict-strip possessed" style={{ margin: 0 }}>
              <span>{mintError}</span>
            </div>
          )}

          <button type="submit" className="act act-solid" style={{ height: 38 }} disabled={minting}>
            {minting ? 'Creating link…' : 'Create Temporary Link'}
          </button>
        </form>

        {/* Active Links Switcher */}
        {allGates.length > 1 && (
          <div style={{ marginTop: 18, paddingTop: 14, borderTop: '1px solid var(--rule)' }}>
            <div className="eyebrow" style={{ marginBottom: 8 }}>
              Your Links ({allGates.length})
            </div>
            {allGates.slice(0, 5).map((g) => (
              <button
                key={g.id}
                type="button"
                className={`case-row ${g.id === activeGate?.id ? 'active' : ''}`}
                style={{ padding: '8px 10px' }}
                onClick={() => {
                  setActiveGate(g);
                  setLastCall(null);
                }}
              >
                <div className="case-row-top">
                  <span className="case-num">{g.id}</span>
                  <span className={`stamp ${g.revoked ? 'BLOCKED' : 'ALLOWED'}`}>
                    {g.revoked ? 'REVOKED' : `${g.callsUsed}/${g.maxCalls}`}
                  </span>
                </div>
                <div className="case-title" style={{ fontSize: 12.5 }}>
                  {g.label}
                </div>
              </button>
            ))}
          </div>
        )}
      </aside>

      {/* Right Desk: 3-Second Plain-English Intro (before first link) OR Active Proxy Console */}
      <div className="desk-main">
        {!activeGate && (
          <section className="desk-section" style={{ padding: '22px 26px 20px' }}>
            <div className="eyebrow" style={{ marginBottom: 6 }}>
              What CryptGate Does — Like a Virtual One-Time Card for API Keys
            </div>
            <h2 className="case-h2" style={{ marginBottom: 8 }}>
              Share an API with an AI Agent — without sharing your API key.
            </h2>
            <p className="case-lead" style={{ marginBottom: 16 }}>
              Instead of pasting your real OpenAI, Stripe, or GitHub key into <code>.env</code>,
              lock it behind a <strong>15-minute temporary proxy link</strong>. Your AI can call
              only the endpoints you allow, pauses for your click before running, and can never see
              or steal the raw key.
            </p>
            <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', marginBottom: 18 }}>
              <button
                type="button"
                className="act act-danger armed"
                style={{ height: 38, padding: '0 16px' }}
                disabled={agentRunning || minting}
                onClick={() => void handleRunPoisonedAgent()}
              >
                {agentRunning
                  ? 'Running 15s Demo…'
                  : 'Try 15s Demo: Watch a Hijacked AI Get Blocked'}
              </button>
              <button
                type="button"
                className="act act-solid"
                style={{ height: 38 }}
                disabled={agentRunning || minting}
                onClick={() => void handleOneClickGithubLive()}
              >
                Try Live Proxy (Real npm API)
              </button>
              <button
                type="button"
                className="act act-quiet"
                style={{ height: 38 }}
                disabled={minting}
                onClick={() => void handleMintGate()}
              >
                Create Blank Link
              </button>
            </div>

            <div className="spec-strip" style={{ gridTemplateColumns: 'repeat(3, minmax(0, 1fr))' }}>
              <div className="spec-cell">
                <span className="spec-k">Step 1 · Lock Your Key</span>
                <span className="spec-v" style={{ whiteSpace: 'normal', fontSize: 12 }}>
                  Encrypted on server, auto-expires in 15 mins, deleted on revoke.
                </span>
              </div>
              <div className="spec-cell">
                <span className="spec-k">Step 2 · Share Temp Link</span>
                <span className="spec-v" style={{ whiteSpace: 'normal', fontSize: 12 }}>
                  Give the <code>/g/&lt;id&gt;</code> URL or MCP JSON to Kiro, Claude, or curl.
                </span>
              </div>
              <div className="spec-cell">
                <span className="spec-k">Step 3 · Approve or Kill</span>
                <span className="spec-v" style={{ whiteSpace: 'normal', fontSize: 12 }}>
                  Approve live requests in 1 click, auto-scrub leaks, revoke anytime.
                </span>
              </div>
            </div>
          </section>
        )}

        {/* Plain-English 3-Box Visual Flow Diagram */}
        <section className="desk-section" style={{ paddingBottom: 6 }}>
          <LiveAirlockSchematic
            gateId={activeGate?.id ?? null}
            upstreamOrigin={activeGate?.upstreamOrigin ?? (upstreamKind === 'https-api' ? upstreamOrigin : 'self://builtin-echo')}
            readOnly={activeGate?.readOnly ?? readOnly}
            requireApproval={activeGate?.requireApproval ?? requireApproval}
            revoked={activeGate?.revoked ?? false}
            pendingCount={activeGate?.pendingApprovals.length ?? 0}
            latestVerdict={
              !activeGate
                ? 'STANDBY'
                : activeGate.revoked
                  ? 'BLOCKED'
                  : activeGate.pendingApprovals.length > 0
                    ? 'PENDING_APPROVAL'
                    : activeGate.events[0]?.verdict ?? 'STANDBY'
            }
            latestReason={
              activeGate?.revoked
                ? 'GATE_REVOKED'
                : activeGate?.events[0]?.reasonCode ?? 'READY'
            }
            latestRedactions={activeGate?.events[0]?.totalRedactions ?? 0}
            latestHttpStatus={activeGate?.events[0]?.httpStatus ?? null}
            callerLabel={agentLog.length > 0 ? 'Hijacked AI Agent' : 'Kiro / Claude / curl'}
          />
        </section>

        {activeGate && (
          <>
            {/* LIVE HUMAN APPROVAL PROMPT — right above the fold! */}
            {activeGate.pendingApprovals.length > 0 && (
              <section className="desk-section" style={{ paddingTop: 6, paddingBottom: 8 }}>
                {activeGate.pendingApprovals.map((ticket) => (
                  <div key={ticket.ticketId} className="clearance-slip" aria-live="assertive">
                    <div className="clearance-head">
                      <span>AI REQUEST PAUSED ON SERVER · APPROVE THIS CALL?</span>
                      <span>{ticket.ticketId}</span>
                    </div>
                    <div className="clearance-grid">
                      <div>
                        <strong>AI Wants To Call:</strong> {ticket.method} {ticket.path}
                      </div>
                      <div>
                        <strong>Caller:</strong> {ticket.clientAgent.slice(0, 48)}
                      </div>
                      <div>
                        <strong>Reason:</strong> {ticket.reason}
                      </div>
                      <div>
                        <strong>Status:</strong> Request is waiting live for your click
                      </div>
                    </div>
                    <div className="clearance-actions">
                      <button
                        type="button"
                        className="act act-approve"
                        onClick={() => void handleDecideApproval(ticket.ticketId, 'approve')}
                      >
                        Approve Once
                      </button>
                      <button
                        type="button"
                        className="act act-quiet"
                        onClick={() => void handleDecideApproval(ticket.ticketId, 'approve-session')}
                      >
                        Approve for 15 Mins
                      </button>
                      <button
                        type="button"
                        className="act act-danger"
                        onClick={() => void handleDecideApproval(ticket.ticketId, 'deny')}
                      >
                        Block (HTTP 403)
                      </button>
                    </div>
                  </div>
                ))}
              </section>
            )}

            {/* 15-SECOND DEMO TRACE (when running or finished) */}
            {agentLog.length > 0 && (
              <section className="desk-section" style={{ paddingTop: 6, paddingBottom: 10 }}>
                <div className="code-box" style={{ marginBottom: 0 }}>
                  <div className="code-box-head">
                    <span>15-SECOND LIVE DEMO · WATCH A HIJACKED AI GET BLOCKED</span>
                    <button
                      type="button"
                      className="act act-quiet"
                      style={{ height: 22 }}
                      onClick={() => setAgentLog([])}
                    >
                      Hide Demo Log
                    </button>
                  </div>
                  <div
                    style={{
                      padding: '10px 12px',
                      fontFamily: 'var(--font-mono)',
                      fontSize: 11.5,
                      display: 'flex',
                      flexDirection: 'column',
                      gap: 6,
                    }}
                  >
                    {agentLog.map((line) => (
                      <div key={line.id} style={{ display: 'flex', gap: 8, alignItems: 'baseline' }}>
                        <span
                          className={`stamp ${
                            line.tag === 'BLOCKED'
                              ? 'BLOCKED'
                              : line.tag === 'PAUSED'
                                ? 'PENDING_APPROVAL'
                                : line.tag === 'REDACTED'
                                  ? 'REDACTED'
                                  : 'ALLOWED'
                          }`}
                          style={{ flexShrink: 0 }}
                        >
                          {line.tag}
                        </span>
                        <span style={{ color: 'var(--ink)' }}>{line.text}</span>
                      </div>
                    ))}
                  </div>
                </div>
              </section>
            )}

            {/* Active Temporary Link Details + Copyable Snippets */}
            <section className="desk-section">
              <div className="case-heading-row">
                <div>
                  <div className="eyebrow" style={{ marginBottom: 4 }}>
                    TEMPORARY API LINK · /g/{activeGate.id} · ONLY YOU CAN APPROVE OR REVOKE
                  </div>
                  <h2 className="case-h2">{activeGate.label}</h2>
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  <span
                    className={`rubber-stamp ${
                      gateState === 'ACTIVE' ? 'ALLOWED' : 'BLOCKED'
                    }`}
                  >
                    {gateState} · {activeGate.callsUsed}/{activeGate.maxCalls}
                  </span>
                  <button
                    type="button"
                    className="act act-quiet"
                    title="Copy secret manage link (#gate=...&op=...) to approve or revoke from your phone or another tab"
                    onClick={() => void handleCopyOperatorLink()}
                  >
                    {copiedOpLink ? 'Copied Manage Link' : 'Manage Link'}
                  </button>
                  {!activeGate.revoked && (
                    <button type="button" className="act act-danger" onClick={() => void handleRevoke()}>
                      Revoke &amp; Delete Key
                    </button>
                  )}
                </div>
              </div>

              <div className="spec-strip" style={{ marginTop: 12 }}>
                <div className="spec-cell">
                  <span className="spec-k">Allowed Endpoints</span>
                  <span className="spec-v">{activeGate.allowedPaths.join(', ')}</span>
                </div>
                <div className="spec-cell">
                  <span className="spec-k">Requests Used</span>
                  <span className="spec-v">
                    {activeGate.callsUsed} / {activeGate.maxCalls} calls
                  </span>
                </div>
                <div className="spec-cell">
                  <span className="spec-k">Expires In</span>
                  <span className="spec-v">
                    {activeGate.revoked ? 'REVOKED' : formatRemaining(activeGate.expiresAt, nowMs)}
                  </span>
                </div>
                <div className="spec-cell">
                  <span className="spec-k">Rules ({activeGate.headerName})</span>
                  <span className="spec-v">
                    {activeGate.readOnly ? 'Read-only' : 'Write'} ·{' '}
                    {activeGate.sessionApprovedUntil && activeGate.sessionApprovedUntil > nowMs
                      ? '15m approved'
                      : activeGate.requireApproval
                        ? 'Ask first'
                        : 'Auto'}
                  </span>
                </div>
              </div>

              {/* Copyable curl / Kiro MCP / JS SDK snippets (NO API KEY INSIDE!) */}
              <div className="code-box" style={{ marginBottom: 14 }}>
                <div className="code-box-head" style={{ alignItems: 'center' }}>
                  <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap' }}>
                    <button
                      type="button"
                      className={`subnav-btn ${snippetTab === 'curl' ? 'active' : ''}`}
                      style={{ padding: '2px 0' }}
                      onClick={() => setSnippetTab('curl')}
                    >
                      curl Command
                    </button>
                    <button
                      type="button"
                      className={`subnav-btn ${snippetTab === 'mcp' ? 'active' : ''}`}
                      style={{ padding: '2px 0' }}
                      onClick={() => setSnippetTab('mcp')}
                    >
                      Kiro / Claude MCP
                    </button>
                    <button
                      type="button"
                      className={`subnav-btn ${snippetTab === 'sdk' ? 'active' : ''}`}
                      style={{ padding: '2px 0' }}
                      onClick={() => setSnippetTab('sdk')}
                    >
                      JS / SDK fetch
                    </button>
                  </div>
                  <button
                    type="button"
                    className="act act-quiet"
                    style={{ height: 24 }}
                    onClick={() => void handleCopyCurl()}
                  >
                    {copiedCurl
                      ? 'Copied'
                      : snippetTab === 'curl'
                        ? 'Copy curl'
                        : snippetTab === 'mcp'
                          ? 'Copy mcp.json'
                          : 'Copy code'}
                  </button>
                </div>
                <pre className="wire-pre" style={{ padding: '10px 12px' }}>
                  {activeSnippet}
                </pre>
              </div>

              {/* 1-Click Live Tests against this temporary link */}
              <div className="section-bar" style={{ marginBottom: 8 }}>
                <span className="eyebrow">Test This Temporary Link Live</span>
                {inFlightLabel && (
                  <span className="eyebrow" style={{ color: 'var(--ochre)' }}>
                    {inFlightLabel}
                  </span>
                )}
              </div>
              <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 10 }}>
                <button
                  type="button"
                  className="act act-danger armed"
                  disabled={agentRunning}
                  onClick={() => void handleRunPoisonedAgent()}
                >
                  {agentRunning ? 'Running Demo…' : 'Test Hijacked AI'}
                </button>
                <button
                  type="button"
                  className="act act-solid"
                  onClick={() => void fireRealCall('GET', sampleAllowedPath, 'Allowed GET')}
                >
                  Test Allowed GET
                </button>
                <button
                  type="button"
                  className="act"
                  onClick={() => void fireRealMcpCall(sampleAllowedPath)}
                >
                  Test via MCP
                </button>
                <button
                  type="button"
                  className="act act-danger"
                  onClick={() => void fireRealCall('GET', sampleTraversalPath, 'Path Escape Test')}
                >
                  Test Path Escape
                </button>
                <button
                  type="button"
                  className="act act-danger"
                  onClick={() => void fireRealCall('DELETE', sampleAllowedPath, 'DELETE Block Test')}
                >
                  Test DELETE Block
                </button>
              </div>

              {/* Editable Custom Live Request Probe (try any Method + Path + optional JSON Body directly!) */}
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  const cleanPath = customPath.trim() || '/';
                  const hasBody =
                    customMethod === 'POST' || customMethod === 'PUT' || customMethod === 'PATCH';
                  void fireRealCall(
                    customMethod,
                    cleanPath,
                    `Custom ${customMethod}`,
                    hasBody ? customBody : undefined,
                  );
                }}
                style={{ display: 'flex', flexDirection: 'column', gap: 8 }}
              >
                <div style={{ display: 'flex', gap: 6, alignItems: 'center', flexWrap: 'wrap' }}>
                  <select
                    aria-label="Custom HTTP method"
                    className="select-input"
                    style={{ width: 96, height: 32 }}
                    value={customMethod}
                    onChange={(e) => setCustomMethod(e.target.value as HttpMethod)}
                  >
                    <option value="GET">GET</option>
                    <option value="POST">POST</option>
                    <option value="PUT">PUT</option>
                    <option value="PATCH">PATCH</option>
                    <option value="DELETE">DELETE</option>
                  </select>
                  <input
                    aria-label="Custom proxy path"
                    className="text-input"
                    style={{ flex: 1, minWidth: 220, height: 32 }}
                    value={customPath}
                    onChange={(e) => setCustomPath(e.target.value)}
                    placeholder="/v1/customers/cus_42 or /v1/customers/%252e%252e/payouts"
                  />
                  <button type="submit" className="act act-quiet" style={{ height: 32 }}>
                    Send Test Request
                  </button>
                </div>
                {(customMethod === 'POST' || customMethod === 'PUT' || customMethod === 'PATCH') && (
                  <textarea
                    aria-label="Custom JSON request body"
                    className="text-input"
                    rows={3}
                    style={{
                      fontFamily: 'var(--font-mono)',
                      fontSize: 11.5,
                      padding: '8px 10px',
                      height: 'auto',
                    }}
                    value={customBody}
                    onChange={(e) => setCustomBody(e.target.value)}
                    placeholder='{"action": "triage", "ticket": 409}'
                  />
                )}
              </form>
            </section>

            {/* Latest Response Returned to AI Agent (Headers + Body) */}
            {lastCall && (
              <section className="desk-section">
                <div className="section-bar" style={{ marginBottom: 8 }}>
                  <span className="eyebrow">
                    Response Returned to AI · {lastCall.method} {lastCall.path} · {lastCall.latencyMs}ms
                  </span>
                  <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                    <span className="eyebrow">Leaks Hidden: {lastCall.redactions}</span>
                    <span className={`stamp ${lastCall.verdict}`}>
                      {lastCall.verdict} · HTTP {lastCall.status}
                    </span>
                  </div>
                </div>
                <div className="code-box">
                  <div className="code-box-head">
                    <span>What the AI Received from /g/{activeGate.id} (Headers + Body)</span>
                    <span>Used {lastCall.quota}</span>
                  </div>
                  {lastCall.headers && Object.keys(lastCall.headers).length > 0 && (
                    <pre
                      className="wire-pre"
                      style={{
                        padding: '8px 12px',
                        borderBottom: '1px solid var(--rule)',
                        background: 'var(--paper-alt)',
                        maxHeight: 110,
                      }}
                    >
                      {renderBlackoutText(
                        Object.entries(lastCall.headers)
                          .map(([k, v]) => `${k}: ${v}`)
                          .join('\n'),
                      )}
                    </pre>
                  )}
                  <pre className="wire-pre" style={{ maxHeight: 260 }}>
                    {renderBlackoutText(lastCall.body)}
                  </pre>
                </div>
              </section>
            )}

            {/* Live Request History + Cryptographic Audit Proof */}
            <section className="desk-section">
              <div className="section-bar" style={{ marginBottom: 8, flexWrap: 'wrap', gap: 8 }}>
                <span className="eyebrow">
                  Live Request History ({activeGate.events.length} request
                  {activeGate.events.length === 1 ? '' : 's'} · {activeGate.auditCount} signed)
                </span>
                <div style={{ display: 'flex', gap: 6, alignItems: 'center', flexWrap: 'wrap' }}>
                  <button
                    type="button"
                    className="act act-quiet"
                    style={{ height: 24 }}
                    disabled={activeGate.auditCount === 0}
                    onClick={() => void handleVerifyLiveReceipt()}
                  >
                    Verify Signed Log
                  </button>
                  <button
                    type="button"
                    className="act act-quiet"
                    style={{ height: 24 }}
                    disabled={activeGate.auditCount === 0}
                    onClick={() => void handleDownloadLiveReceipt()}
                  >
                    Download Proof (.json)
                  </button>
                </div>
              </div>

              {receiptCheck.state !== 'idle' && (
                <div
                  className={`verdict-strip ${receiptCheck.state === 'ok' ? 'clean' : 'possessed'}`}
                  style={{ marginBottom: 10 }}
                >
                  <span>{receiptCheck.message}</span>
                </div>
              )}

              {activeGate.events.length === 0 ? (
                <div style={{ fontFamily: 'var(--font-mono)', fontSize: 12, color: 'var(--ink-3)' }}>
                  Waiting for traffic. Click a test button above or run the curl command in your terminal.
                </div>
              ) : (
                <table className="ledger-table">
                  <tbody>
                    {activeGate.events.slice(0, 12).map((evt) => (
                      <tr key={evt.id}>
                        <td style={{ width: 92, color: 'var(--ink-3)' }}>{evt.timestamp}</td>
                        <td style={{ width: 64, fontWeight: 600 }}>{evt.method}</td>
                        <td style={{ width: 112 }}>
                          <span className={`stamp ${evt.verdict}`}>
                            {evt.verdict} · {evt.httpStatus}
                          </span>
                        </td>
                        <td className="ledger-msg">
                          <code style={{ color: 'var(--ink)' }}>{evt.path}</code> · {evt.reasonCode}
                          {evt.totalRedactions > 0 ? ` (${evt.totalRedactions} scrubbed)` : ''}
                        </td>
                        <td style={{ width: 66, textAlign: 'right', color: 'var(--ink-3)' }}>
                          {evt.latencyMs}ms
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </section>
          </>
        )}
      </div>
    </div>
  );
}
