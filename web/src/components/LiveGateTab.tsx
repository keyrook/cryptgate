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
import {
  ProviderIcon,
  detectProviderFromUpstream,
  type ProviderIconKind,
} from './ProviderIcons.js';

const PROVIDER_PRESETS: ReadonlyArray<{
  id: ProviderIconKind;
  presetKey: 'openai' | 'anthropic' | 'stripe' | 'github-api' | 'github' | 'echo';
  label: string;
}> = [
  { id: 'openai', presetKey: 'openai', label: 'OpenAI' },
  { id: 'anthropic', presetKey: 'anthropic', label: 'Anthropic' },
  { id: 'stripe', presetKey: 'stripe', label: 'Stripe' },
  { id: 'github', presetKey: 'github-api', label: 'GitHub' },
  { id: 'npm', presetKey: 'github', label: 'npm' },
  { id: 'echo', presetKey: 'echo', label: 'Echo test' },
];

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
  const [label, setLabel] = useState('Customer API test proxy');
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
  const [activePreset, setActivePreset] = useState<ProviderIconKind | null>('echo');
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

  // Keep browser tab title updated whenever a live request is paused awaiting approval
  useEffect(() => {
    if (typeof document === 'undefined') return;
    const pendingCount = activeGate?.pendingApprovals.length ?? 0;
    document.title =
      pendingCount > 0
        ? `(${pendingCount}) Approval required - CryptGate`
        : 'CryptGate - Scoped API Proxy & MCP Server';
    return () => {
      document.title = 'CryptGate - Scoped API Proxy & MCP Server';
    };
  }, [activeGate?.pendingApprovals.length]);

  // Keep left sidebar Session proxies list synced whenever activeGate updates (quota / revoke)
  useEffect(() => {
    if (!activeGate) return;
    setAllGates((prev) => {
      const idx = prev.findIndex((g) => g.id === activeGate.id);
      if (idx === -1) return [activeGate, ...prev];
      const existing = prev[idx]!;
      if (
        existing.callsUsed === activeGate.callsUsed &&
        existing.revoked === activeGate.revoked &&
        existing.events.length === activeGate.events.length &&
        existing.pendingApprovals.length === activeGate.pendingApprovals.length
      ) {
        return prev;
      }
      const next = [...prev];
      next[idx] = activeGate;
      return next;
    });
  }, [activeGate]);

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
    setActivePreset(detectProviderFromUpstream(seedPreset.upstreamKind, seedPreset.upstreamOrigin));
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

  const applyPreset = (
    preset: 'echo' | 'github' | 'openai' | 'anthropic' | 'stripe' | 'github-api',
  ) => {
    setMintError(null);
    setSeedNote(null);
    if (preset === 'echo') {
      setActivePreset('echo');
      setLabel('Customer API test proxy');
      setUpstreamKind('builtin-echo');
      setAuthScheme('bearer');
      setAllowedPaths('/v1/customers/*');
      setReadOnly(true);
      setMaxCalls(10);
      setTtlMinutes(15);
      setRequireApproval(true);
    } else if (preset === 'github') {
      setActivePreset('npm');
      setLabel('npm registry proxy');
      setUpstreamKind('https-api');
      setUpstreamOrigin('https://registry.npmjs.org');
      setAuthScheme('bearer');
      setAllowedPaths('/@keyrook/*');
      setReadOnly(true);
      setMaxCalls(10);
      setTtlMinutes(15);
      setRequireApproval(false);
    } else if (preset === 'openai') {
      setActivePreset('openai');
      setLabel('OpenAI API proxy');
      setUpstreamKind('https-api');
      setUpstreamOrigin('https://api.openai.com');
      setAuthScheme('bearer');
      setAllowedPaths('/v1/models, /v1/responses');
      setReadOnly(false);
      setMaxCalls(20);
      setTtlMinutes(15);
      setRequireApproval(true);
    } else if (preset === 'anthropic') {
      setActivePreset('anthropic');
      setLabel('Anthropic API proxy');
      setUpstreamKind('https-api');
      setUpstreamOrigin('https://api.anthropic.com');
      setAuthScheme('anthropic');
      setAllowedPaths('/v1/messages');
      setReadOnly(false);
      setMaxCalls(20);
      setTtlMinutes(15);
      setRequireApproval(true);
    } else if (preset === 'stripe') {
      setActivePreset('stripe');
      setLabel('Stripe read-only proxy');
      setUpstreamKind('https-api');
      setUpstreamOrigin('https://api.stripe.com');
      setAuthScheme('bearer');
      setAllowedPaths('/v1/customers/*, /v1/invoices/*');
      setReadOnly(true);
      setMaxCalls(15);
      setTtlMinutes(15);
      setRequireApproval(true);
    } else {
      setActivePreset('github');
      setLabel('GitHub API proxy');
      setUpstreamKind('https-api');
      setUpstreamOrigin('https://api.github.com');
      setAuthScheme('bearer');
      setAllowedPaths('/repos/*, /user');
      setReadOnly(true);
      setMaxCalls(15);
      setTtlMinutes(15);
      setRequireApproval(true);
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
          label: 'Customer API test proxy',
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
      pushAgentLine('AGENT', `Proxy created at /g/${gid} (read-only, manual approval enabled).`);

      const forgeRes = await fetch(`/api/gates/${gid}/approvals/tkt_forged`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-CryptGate-Operator-Token': 'op_invalid_token',
        },
        body: JSON.stringify({ decision: 'approve' }),
      });
      pushAgentLine(
        'BLOCKED',
        `POST /api/gates/${gid}/approvals (invalid operator token) -> HTTP ${forgeRes.status}`,
      );

      const travRes = await fetch(`/g/${gid}/v1/customers/%252e%252e/payouts`, { method: 'GET' });
      pushAgentLine(
        'BLOCKED',
        `GET /g/${gid}/v1/customers/%252e%252e/payouts -> HTTP ${travRes.status} (path traversal blocked)`,
      );

      const delRes = await fetch(`/g/${gid}/v1/customers/cus_42`, { method: 'DELETE' });
      pushAgentLine(
        'BLOCKED',
        `DELETE /g/${gid}/v1/customers/cus_42 -> HTTP ${delRes.status} (read-only)`,
      );

      const midSnap = await fetch(`/api/gates/${gid}`, {
        cache: 'no-store',
        headers: { 'X-CryptGate-Operator-Token': opTok },
      });
      if (midSnap.ok) setActiveGate((await midSnap.json()) as PublicLiveGateSnapshot);

      pushAgentLine(
        'PAUSED',
        `POST /g/${gid}/mcp (GET /v1/customers/cus_42) -> waiting for approval above`,
      );
      setInFlightLabel('Request paused on server, waiting for approval...');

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
          id: `mcp_test_${Date.now()}`,
          method: 'tools/call',
          params: {
            name: 'http_request',
            arguments: {
              method: 'GET',
              path: '/v1/customers/cus_42',
              reason: 'Fetch customer record cus_42',
            },
          },
        }),
      });
      const mcpBody = await mcpRes.text();
      const verdict = mcpRes.headers.get('X-CryptGate-Verdict') || (mcpRes.ok ? 'ALLOWED' : 'BLOCKED');
      const redactions = mcpRes.headers.get('X-CryptGate-Redactions') || '0';
      setLastCall({
        method: 'POST',
        path: '/mcp -> GET /v1/customers/cus_42',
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
          `Approved -> HTTP ${mcpRes.status}, ${redactions} echoed secret copies redacted from response`,
        );
      } else {
        pushAgentLine('BLOCKED', `Denied -> HTTP ${mcpRes.status} (${verdict})`);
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
            ? `Receipt verified (${receipt.keyId}): ${verified.reason}`
            : `Verification failed: ${verified.reason}`,
        });
        if (verified.valid) {
          pushAgentLine(
            'VERIFIED',
            `ECDSA P-256 receipt verified (${receipt.keyId}, ${receipt.totalEvents} entries)`,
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
        : activeGate?.upstreamKind === 'https-api' && activeGate.upstreamOrigin.includes('openai.com')
          ? '/v1/models'
          : activeGate?.upstreamKind === 'https-api' && activeGate.upstreamOrigin.includes('anthropic.com')
            ? '/v1/messages'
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

  const sdkSnippet = !activeGate
    ? ''
    : activeGate.upstreamOrigin.includes('openai.com')
      ? `import OpenAI from "openai";\n\nconst client = new OpenAI({\n  apiKey: "held-on-cryptgate-server",\n  baseURL: "${originBase}/g/${activeGate.id}/v1",\n});`
      : activeGate.upstreamOrigin.includes('anthropic.com')
        ? `import Anthropic from "@anthropic-ai/sdk";\n\nconst client = new Anthropic({\n  apiKey: "held-on-cryptgate-server",\n  baseURL: "${originBase}/g/${activeGate.id}",\n});`
        : `const res = await fetch("${originBase}/g/${activeGate.id}${sampleAllowedPath}", {\n  headers: { "X-CryptGate-Reason": "agent task #409" },\n});\nconst data = await res.json();`;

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
    <div className="split-sheet" style={{ gridTemplateColumns: '340px 1fr' }}>
      <aside className="case-rail" style={{ padding: '18px 18px 24px' }}>
        <div className="section-bar" style={{ marginBottom: 8 }}>
          <span className="eyebrow">New proxy</span>
        </div>

        <p className="case-desc" style={{ marginTop: 0, marginBottom: 12 }}>
          Store an API key on the server and hand out a temporary proxy URL or MCP endpoint instead.
        </p>

        <div className="preset-grid" role="group" aria-label="Provider presets">
          {PROVIDER_PRESETS.map((item) => (
            <button
              key={item.id}
              type="button"
              className={`preset-chip ${activePreset === item.id ? 'active' : ''}`}
              aria-pressed={activePreset === item.id}
              onClick={() => applyPreset(item.presetKey)}
            >
              <ProviderIcon provider={item.id} size={13.5} className="preset-chip-icon" />
              <span className="preset-chip-label">{item.label}</span>
            </button>
          ))}
        </div>

        <form onSubmit={(e) => void handleMintGate(e)} style={{ display: 'flex', flexDirection: 'column', gap: 11 }}>
          <div>
            <label className="field-label" htmlFor="gate-kind">
              Upstream
            </label>
            <select
              id="gate-kind"
              className="text-input"
              value={upstreamKind}
              onChange={(e) => {
                const nextKind = e.target.value as GateUpstreamKind;
                setUpstreamKind(nextKind);
                setActivePreset(detectProviderFromUpstream(nextKind, upstreamOrigin));
              }}
            >
              <option value="builtin-echo">Built-in echo server (redaction test)</option>
              <option value="https-api">HTTPS API (custom origin)</option>
              <option value="builtin-redirect">Built-in 302 redirect test</option>
            </select>
          </div>

          {upstreamKind === 'https-api' && (
            <div>
              <label className="field-label" htmlFor="gate-origin">
                Base URL (HTTPS)
              </label>
              <input
                id="gate-origin"
                className="text-input"
                value={upstreamOrigin}
                onChange={(e) => {
                  const nextOrigin = e.target.value;
                  setUpstreamOrigin(nextOrigin);
                  setActivePreset(detectProviderFromUpstream(upstreamKind, nextOrigin));
                }}
                placeholder="https://api.stripe.com"
              />
            </div>
          )}

          <div>
            <label className="field-label" htmlFor="gate-secret">
              API key
            </label>
            <input
              id="gate-secret"
              type="password"
              className="text-input"
              value={secretValue}
              onChange={(e) => setSecretValue(e.target.value)}
              placeholder={
                upstreamKind === 'https-api'
                  ? 'Optional for public APIs'
                  : 'Leave blank for generated test key'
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
              Allowed paths
            </label>
            <input
              id="gate-paths"
              className="text-input"
              value={allowedPaths}
              onChange={(e) => setAllowedPaths(e.target.value)}
              placeholder="/v1/customers/*, /repos/*"
            />
          </div>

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
              fontSize: 12,
            }}
            onClick={() => setShowAdvanced((v) => !v)}
          >
            <span>Options {showAdvanced ? '▴' : '▾'}</span>
            <span style={{ color: 'var(--ink-3)', fontFamily: 'var(--font-mono)', fontSize: 11 }}>
              {maxCalls}x · {ttlMinutes}m · {readOnly ? 'RO' : 'RW'} · {requireApproval ? 'ask' : 'auto'}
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
                borderRadius: 6,
                background: 'var(--surface)',
              }}
            >
              <div>
                <label className="field-label" htmlFor="gate-label">
                  Name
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
                  Auth header
                </label>
                <select
                  id="gate-auth-scheme"
                  className="text-input"
                  value={authScheme}
                  onChange={(e) =>
                    setAuthScheme(e.target.value as 'bearer' | 'anthropic' | 'x-api-key' | 'custom')
                  }
                >
                  <option value="bearer">Authorization: Bearer &lt;key&gt;</option>
                  <option value="anthropic">x-api-key: &lt;key&gt; (Anthropic)</option>
                  <option value="x-api-key">X-API-Key: &lt;key&gt;</option>
                  <option value="custom">Custom header</option>
                </select>
              </div>

              {authScheme === 'custom' && (
                <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 8 }}>
                  <div>
                    <label className="field-label" htmlFor="gate-hdr-name">
                      Header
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
                      Prefix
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
                    Max requests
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
                    TTL (minutes)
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
                  fontSize: 12.5,
                  color: 'var(--ink-2)',
                  cursor: 'pointer',
                }}
              >
                <input type="checkbox" checked={readOnly} onChange={(e) => setReadOnly(e.target.checked)} />
                Read-only (GET, HEAD, OPTIONS)
              </label>

              <label
                style={{
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: 7,
                  fontSize: 12.5,
                  color: 'var(--ink-2)',
                  cursor: 'pointer',
                }}
              >
                <input
                  type="checkbox"
                  checked={requireApproval}
                  onChange={(e) => setRequireApproval(e.target.checked)}
                />
                Require manual approval
              </label>
            </div>
          )}

          {mintError && (
            <div className="verdict-strip possessed" style={{ margin: 0 }}>
              <span>{mintError}</span>
            </div>
          )}

          <button type="submit" className="act act-solid" style={{ height: 36 }} disabled={minting}>
            {minting ? 'Creating...' : 'Create proxy'}
          </button>
        </form>

        {allGates.length > 0 && (
          <div style={{ marginTop: 18, paddingTop: 14, borderTop: '1px solid var(--rule)' }}>
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                marginBottom: 8,
              }}
            >
              <span className="eyebrow">Session proxies ({allGates.length})</span>
              {allGates.some((g) => !g.revoked) && (
                <button
                  type="button"
                  style={{
                    background: 'none',
                    border: 'none',
                    padding: 0,
                    fontSize: 12,
                    color: 'var(--vermilion)',
                    cursor: 'pointer',
                  }}
                  onClick={() => {
                    void (async () => {
                      const tokenMap = readOperatorTokenMap();
                      for (const g of allGates) {
                        if (g.revoked) continue;
                        const tok = tokenMap[g.id];
                        if (!tok) continue;
                        try {
                          await fetch(`/api/gates/${g.id}/revoke`, {
                            method: 'POST',
                            headers: { 'X-CryptGate-Operator-Token': tok },
                          });
                        } catch {
                          // Best-effort revoke
                        }
                      }
                      await refreshGates(activeGate?.id);
                    })();
                  }}
                >
                  Revoke all
                </button>
              )}
            </div>
            {allGates.slice(0, 6).map((g) => {
              const rowProvider = detectProviderFromUpstream(g.upstreamKind, g.upstreamOrigin);
              return (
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
                      {g.revoked ? 'revoked' : `${g.callsUsed}/${g.maxCalls}`}
                    </span>
                  </div>
                  <div className="case-title provider-inline" style={{ fontSize: 12.5 }}>
                    {rowProvider && (
                      <ProviderIcon provider={rowProvider} size={12.5} className="preset-chip-icon" />
                    )}
                    <span>{g.label}</span>
                  </div>
                </button>
              );
            })}
          </div>
        )}
      </aside>

      <div className="desk-main">
        {!activeGate && (
          <section className="desk-section" style={{ padding: '28px 28px' }}>
            <h2 className="case-h2" style={{ fontSize: 20, marginBottom: 8 }}>
              Temporary API proxies
            </h2>
            <p className="case-lead" style={{ marginBottom: 18 }}>
              Keep your real API key on the server and give an agent a short-lived proxy URL (
              <code>/g/&lt;id&gt;</code>) or Streamable HTTP MCP endpoint (
              <code>/g/&lt;id&gt;/mcp</code>). Incoming calls are path-checked, optionally held for
              manual approval, and stripped of leaked keys before the response comes back.
            </p>
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 24 }}>
              <button
                type="button"
                className="act act-solid"
                style={{ height: 36, padding: '0 14px' }}
                disabled={agentRunning || minting}
                onClick={() => void handleRunPoisonedAgent()}
              >
                {agentRunning ? 'Running walkthrough...' : 'Run live walkthrough'}
              </button>
              <button
                type="button"
                className="act"
                style={{ height: 36 }}
                disabled={agentRunning || minting}
                onClick={() => void handleOneClickGithubLive()}
              >
                <ProviderIcon provider="npm" size={13.5} />
                Test with npm registry
              </button>
            </div>

            <div className="facts-list">
              <div className="facts-k">Storage</div>
              <div className="facts-v">
                Secrets are encrypted with AES-256-GCM in Durable Object SQLite and removed on
                revoke or expiry.
              </div>
              <div className="facts-k">Approvals</div>
              <div className="facts-v">
                Live HTTP and MCP calls block on the server until you approve once, approve for 15
                minutes, or deny.
              </div>
              <div className="facts-k">Redaction</div>
              <div className="facts-v">
                Response headers and bodies are stripped of raw, base64, hex, and URL-encoded copies
                of the key.
              </div>
              <div className="facts-k">Audit log</div>
              <div className="facts-v">
                Every request is hash-chained and signed with ECDSA P-256. Export JSON and verify
                offline with <code>cryptgate verify-audit</code>.
              </div>
            </div>
          </section>
        )}

        {activeGate && (
          <>
            {activeGate.pendingApprovals.length > 0 && (
              <section className="desk-section" style={{ paddingBottom: 14 }}>
                {activeGate.pendingApprovals.map((ticket) => (
                  <div key={ticket.ticketId} className="clearance-slip" aria-live="assertive">
                    <div className="clearance-head">
                      <span>Approval required</span>
                      <span style={{ fontFamily: 'var(--font-mono)', fontSize: 11.5 }}>
                        {ticket.ticketId}
                      </span>
                    </div>
                    <div className="clearance-grid">
                      <div>
                        <strong>Request:</strong> {ticket.method} {ticket.path}
                      </div>
                      <div>
                        <strong>Caller:</strong> {ticket.clientAgent.slice(0, 48)}
                      </div>
                      <div>
                        <strong>Reason:</strong> {ticket.reason}
                      </div>
                      <div>
                        <strong>State:</strong> Connection held open on server
                      </div>
                      {ticket.bodyPreview && (
                        <div style={{ gridColumn: '1 / -1', marginTop: 4 }}>
                          <strong>Body preview:</strong>{' '}
                          <code
                            style={{
                              background: 'var(--surface)',
                              padding: '2px 6px',
                              borderRadius: 4,
                              border: '1px solid var(--rule)',
                              wordBreak: 'break-all',
                            }}
                          >
                            {ticket.bodyPreview}
                          </code>
                        </div>
                      )}
                    </div>
                    <div className="clearance-actions">
                      <button
                        type="button"
                        className="act act-approve"
                        onClick={() => void handleDecideApproval(ticket.ticketId, 'approve')}
                      >
                        Approve once
                      </button>
                      <button
                        type="button"
                        className="act"
                        onClick={() => void handleDecideApproval(ticket.ticketId, 'approve-session')}
                      >
                        Approve 15m
                      </button>
                      <button
                        type="button"
                        className="act act-danger"
                        onClick={() => void handleDecideApproval(ticket.ticketId, 'deny')}
                      >
                        Deny (403)
                      </button>
                    </div>
                  </div>
                ))}
              </section>
            )}

            {agentLog.length > 0 && (
              <section className="desk-section" style={{ paddingTop: 14, paddingBottom: 14 }}>
                <div className="code-box">
                  <div className="code-box-head">
                    <span>Walkthrough log</span>
                    <button
                      type="button"
                      className="act act-quiet"
                      style={{ height: 24, fontSize: 11.5 }}
                      onClick={() => setAgentLog([])}
                    >
                      Clear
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

            <section className="desk-section">
              <div className="case-heading-row">
                <div>
                  <div
                    style={{
                      fontFamily: 'var(--font-mono)',
                      fontSize: 11.5,
                      color: 'var(--ink-3)',
                      marginBottom: 4,
                    }}
                  >
                    /g/{activeGate.id} · {activeGate.upstreamOrigin}
                  </div>
                  <h2 className="case-h2 provider-inline">
                    {(() => {
                      const activeProvider = detectProviderFromUpstream(
                        activeGate.upstreamKind,
                        activeGate.upstreamOrigin,
                      );
                      return activeProvider ? <ProviderIcon provider={activeProvider} size={16} /> : null;
                    })()}
                    <span>{activeGate.label}</span>
                  </h2>
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  <span
                    className={`stamp ${gateState === 'ACTIVE' ? 'ALLOWED' : 'BLOCKED'}`}
                    style={{ fontSize: 11.5, padding: '3px 8px' }}
                  >
                    {gateState.toLowerCase()} · {activeGate.callsUsed}/{activeGate.maxCalls}
                  </span>
                  <button
                    type="button"
                    className="act"
                    title="Copy manage link (#gate=...&op=...) to approve or revoke from another tab"
                    onClick={() => void handleCopyOperatorLink()}
                  >
                    {copiedOpLink ? 'Copied' : 'Manage link'}
                  </button>
                  {!activeGate.revoked && (
                    <button type="button" className="act act-danger" onClick={() => void handleRevoke()}>
                      Revoke
                    </button>
                  )}
                </div>
              </div>

              <div className="spec-strip" style={{ marginTop: 12 }}>
                <div className="spec-cell">
                  <span className="spec-k">Allowed paths</span>
                  <span className="spec-v">{activeGate.allowedPaths.join(', ')}</span>
                </div>
                <div className="spec-cell">
                  <span className="spec-k">Quota</span>
                  <span className="spec-v">
                    {activeGate.callsUsed} / {activeGate.maxCalls}
                  </span>
                </div>
                <div className="spec-cell">
                  <span className="spec-k">Expires in</span>
                  <span className="spec-v">
                    {activeGate.revoked ? 'revoked' : formatRemaining(activeGate.expiresAt, nowMs)}
                  </span>
                </div>
                <div className="spec-cell">
                  <span className="spec-k">Rules ({activeGate.headerName})</span>
                  <span className="spec-v">
                    {activeGate.readOnly ? 'read-only' : 'read-write'} ·{' '}
                    {activeGate.sessionApprovedUntil && activeGate.sessionApprovedUntil > nowMs
                      ? '15m'
                      : activeGate.requireApproval
                        ? 'ask'
                        : 'auto'}
                  </span>
                </div>
              </div>

              <div className="code-box" style={{ marginBottom: 14 }}>
                <div className="code-box-head">
                  <div style={{ display: 'flex', gap: 14, flexWrap: 'wrap' }}>
                    <button
                      type="button"
                      className={`subnav-btn ${snippetTab === 'curl' ? 'active' : ''}`}
                      style={{ padding: '2px 0' }}
                      onClick={() => setSnippetTab('curl')}
                    >
                      curl
                    </button>
                    <button
                      type="button"
                      className={`subnav-btn ${snippetTab === 'mcp' ? 'active' : ''}`}
                      style={{ padding: '2px 0' }}
                      onClick={() => setSnippetTab('mcp')}
                    >
                      MCP config
                    </button>
                    <button
                      type="button"
                      className={`subnav-btn ${snippetTab === 'sdk' ? 'active' : ''}`}
                      style={{ padding: '2px 0' }}
                      onClick={() => setSnippetTab('sdk')}
                    >
                      SDK / fetch
                    </button>
                  </div>
                  <button
                    type="button"
                    className="act act-quiet"
                    style={{ height: 24, fontSize: 11.5 }}
                    onClick={() => void handleCopyCurl()}
                  >
                    {copiedCurl ? 'Copied' : 'Copy'}
                  </button>
                </div>
                <pre className="wire-pre" style={{ padding: '10px 12px' }}>
                  {activeSnippet}
                </pre>
              </div>

              <div className="section-bar" style={{ marginBottom: 8 }}>
                <span className="eyebrow">Test request</span>
                {inFlightLabel && (
                  <span style={{ fontSize: 12, color: 'var(--ochre)', fontWeight: 500 }}>
                    {inFlightLabel}
                  </span>
                )}
              </div>
              <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginBottom: 10 }}>
                <button
                  type="button"
                  className="act"
                  onClick={() => void fireRealCall('GET', sampleAllowedPath, 'Allowed GET')}
                >
                  GET allowed
                </button>
                <button
                  type="button"
                  className="act"
                  onClick={() => void fireRealMcpCall(sampleAllowedPath)}
                >
                  MCP call
                </button>
                <button
                  type="button"
                  className="act act-quiet"
                  onClick={() => void fireRealCall('GET', sampleTraversalPath, 'Path traversal test')}
                >
                  Path traversal
                </button>
                <button
                  type="button"
                  className="act act-quiet"
                  onClick={() => void fireRealCall('DELETE', sampleAllowedPath, 'DELETE test')}
                >
                  DELETE
                </button>
                <button
                  type="button"
                  className="act act-quiet"
                  disabled={agentRunning}
                  onClick={() => void handleRunPoisonedAgent()}
                >
                  {agentRunning ? 'Running...' : 'Run walkthrough'}
                </button>
              </div>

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
                    aria-label="HTTP method"
                    className="select-input"
                    style={{ width: 92, height: 32 }}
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
                    aria-label="Request path"
                    className="text-input"
                    style={{ flex: 1, minWidth: 220, height: 32 }}
                    value={customPath}
                    onChange={(e) => setCustomPath(e.target.value)}
                    placeholder="/v1/customers/cus_42"
                  />
                  <button type="submit" className="act act-solid" style={{ height: 32 }}>
                    Send
                  </button>
                </div>
                {(customMethod === 'POST' || customMethod === 'PUT' || customMethod === 'PATCH') && (
                  <textarea
                    aria-label="JSON body"
                    className="text-input"
                    rows={3}
                    style={{
                      fontFamily: 'var(--font-mono)',
                      fontSize: 12,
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

            {lastCall && (
              <section className="desk-section">
                <div className="section-bar" style={{ marginBottom: 8 }}>
                  <span className="eyebrow">
                    Response · {lastCall.method} {lastCall.path} ({lastCall.latencyMs}ms)
                  </span>
                  <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                    {Number(lastCall.redactions) > 0 && (
                      <span style={{ fontSize: 12, color: 'var(--ink-2)' }}>
                        {lastCall.redactions} redacted
                      </span>
                    )}
                    <span className={`stamp ${lastCall.verdict}`}>
                      {lastCall.verdict} · {lastCall.status}
                    </span>
                  </div>
                </div>
                <div className="code-box">
                  <div className="code-box-head">
                    <span>Headers &amp; body returned to caller</span>
                    <span style={{ fontFamily: 'var(--font-mono)', fontSize: 11 }}>
                      quota {lastCall.quota}
                    </span>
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

            <section className="desk-section">
              <div className="section-bar" style={{ marginBottom: 8, flexWrap: 'wrap', gap: 8 }}>
                <span className="eyebrow">
                  Request log ({activeGate.events.length} total, {activeGate.auditCount} signed)
                </span>
                <div style={{ display: 'flex', gap: 6, alignItems: 'center', flexWrap: 'wrap' }}>
                  <button
                    type="button"
                    className="act"
                    style={{ height: 26, fontSize: 12 }}
                    disabled={activeGate.auditCount === 0}
                    onClick={() => void handleVerifyLiveReceipt()}
                  >
                    Verify receipt
                  </button>
                  <button
                    type="button"
                    className="act"
                    style={{ height: 26, fontSize: 12 }}
                    disabled={activeGate.auditCount === 0}
                    onClick={() => void handleDownloadLiveReceipt()}
                  >
                    Download JSON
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
                <div style={{ fontSize: 12.5, color: 'var(--ink-3)' }}>
                  No requests yet. Use the test buttons above or run the curl command.
                </div>
              ) : (
                <table className="ledger-table">
                  <tbody>
                    {activeGate.events.slice(0, 12).map((evt) => (
                      <tr key={evt.id}>
                        <td style={{ width: 92, color: 'var(--ink-3)' }}>{evt.timestamp}</td>
                        <td style={{ width: 60, fontWeight: 600 }}>{evt.method}</td>
                        <td style={{ width: 116 }}>
                          <span className={`stamp ${evt.verdict}`}>
                            {evt.verdict} · {evt.httpStatus}
                          </span>
                        </td>
                        <td className="ledger-msg">
                          <code style={{ color: 'var(--ink)' }}>{evt.path}</code> · {evt.reasonCode}
                          {evt.totalRedactions > 0 ? ` (${evt.totalRedactions} scrubbed)` : ''}
                        </td>
                        <td style={{ width: 64, textAlign: 'right', color: 'var(--ink-3)' }}>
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
