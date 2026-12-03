import React, { useCallback, useEffect, useRef, useState } from 'react';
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
  BellIcon,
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

const EDITABLE_METHODS: readonly HttpMethod[] = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'];

export interface LiveGateSeed {
  label: string;
  upstreamKind: GateUpstreamKind;
  upstreamOrigin: string;
  allowedPaths: string;
  headerName: string;
  headerPrefix: string;
  staticHeaders?: Record<string, string>;
  readOnly: boolean;
  allowedMethods?: HttpMethod[];
  requireApproval: boolean;
  note: string;
}

interface LiveGateTabProps {
  isActive?: boolean;
  onPendingCountChange?: (count: number) => void;
  onTelemetryChange?: (telemetry: LiveGateTelemetry | null) => void;
  stopAllSignal?: number;
  seedPreset?: LiveGateSeed | null;
  onConsumeSeed?: () => void;
}

function parseStaticHeadersText(raw: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of raw.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const colon = trimmed.indexOf(':');
    if (colon <= 0) continue;
    const key = trimmed.slice(0, colon).trim();
    const val = trimmed.slice(colon + 1).trim();
    if (key && val) out[key] = val;
  }
  return out;
}

function formatStaticHeadersText(headers: Record<string, string> | undefined): string {
  if (!headers) return '';
  return Object.entries(headers)
    .map(([k, v]) => `${k}: ${v}`)
    .join('\n');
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

function formatClientAgent(ua: string): string {
  const trimmed = ua.trim();
  if (!trimmed || trimmed === 'unknown-client') return 'Unknown client';
  const curlMatch = trimmed.match(/curl\/[\d.]+/i);
  if (curlMatch) return curlMatch[0];
  if (/kiro/i.test(trimmed)) return 'Kiro MCP';
  if (/claude/i.test(trimmed)) return 'Claude Code';
  if (/cursor/i.test(trimmed)) return 'Cursor';
  if (/undici|node/i.test(trimmed)) return 'Node.js';
  if (/python/i.test(trimmed)) return 'Python';
  if (trimmed.startsWith('Mozilla/')) {
    if (/Mac OS X/i.test(trimmed)) return 'Browser (macOS)';
    if (/Windows/i.test(trimmed)) return 'Browser (Windows)';
    if (/Linux/i.test(trimmed)) return 'Browser (Linux)';
    return 'Browser';
  }
  return trimmed.length > 36 ? `${trimmed.slice(0, 36)}...` : trimmed;
}

function formatResponseBody(raw: string): { text: string; mcpMeta?: string } {
  const trimmed = raw.trim();
  if (!trimmed.startsWith('{') && !trimmed.startsWith('[')) {
    return { text: raw };
  }
  try {
    const parsed = JSON.parse(trimmed) as Record<string, unknown>;
    if (
      parsed &&
      parsed.jsonrpc === '2.0' &&
      parsed.result &&
      typeof parsed.result === 'object'
    ) {
      const result = parsed.result as { content?: Array<{ type?: string; text?: string }> };
      const firstText = result.content?.[0]?.text;
      if (typeof firstText === 'string') {
        try {
          const inner = JSON.parse(firstText) as {
            httpStatus?: number;
            verdict?: string;
            reasonCode?: string;
            redactions?: number;
            body?: string;
          };
          const metaParts = [
            'MCP JSON-RPC 2.0',
            inner.verdict ? String(inner.verdict) : null,
            inner.httpStatus ? `HTTP ${inner.httpStatus}` : null,
            inner.reasonCode ? String(inner.reasonCode) : null,
          ].filter(Boolean);
          if (typeof inner.body === 'string') {
            try {
              const innerBodyJson = JSON.parse(inner.body);
              return {
                text: JSON.stringify(innerBodyJson, null, 2),
                mcpMeta: metaParts.join(' · '),
              };
            } catch {
              return { text: inner.body, mcpMeta: metaParts.join(' · ') };
            }
          }
          return {
            text: JSON.stringify(inner, null, 2),
            mcpMeta: metaParts.join(' · '),
          };
        } catch {
          return { text: firstText, mcpMeta: 'MCP JSON-RPC 2.0' };
        }
      }
    }
    return { text: JSON.stringify(parsed, null, 2) };
  } catch {
    return { text: raw };
  }
}

export function LiveGateTab({
  isActive = true,
  onPendingCountChange,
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
  const [staticHeadersText, setStaticHeadersText] = useState('');
  const [secretValue, setSecretValue] = useState('');
  const [allowedPaths, setAllowedPaths] = useState('/v1/customers/*');
  const [readOnly, setReadOnly] = useState(true);
  const [allowedMethods, setAllowedMethods] = useState<HttpMethod[]>(['GET', 'POST']);
  const [webhookUrl, setWebhookUrl] = useState('');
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
  const [snippetTab, setSnippetTab] = useState<'curl' | 'mcp' | 'claude' | 'sdk' | 'python'>('curl');
  const [approvalsByGate, setApprovalsByGate] = useState<Record<string, number>>({});
  const [copiedCurl, setCopiedCurl] = useState(false);
  const [copiedOpLink, setCopiedOpLink] = useState(false);
  const [copiedCliCmd, setCopiedCliCmd] = useState(false);
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [alertsEnabled, setAlertsEnabled] = useState(false);
  const notifiedTicketsRef = useRef<Set<string>>(new Set());
  const receiptFileInputRef = useRef<HTMLInputElement | null>(null);
  const [editingPolicy, setEditingPolicy] = useState(false);
  const [editPaths, setEditPaths] = useState('');
  const [editReadOnly, setEditReadOnly] = useState(true);
  const [editAllowedMethods, setEditAllowedMethods] = useState<HttpMethod[]>(['GET', 'POST']);
  const [editRequireApproval, setEditRequireApproval] = useState(true);
  const [editMaxCalls, setEditMaxCalls] = useState(10);
  const [editStaticHeadersText, setEditStaticHeadersText] = useState('');
  const [editSecretValue, setEditSecretValue] = useState('');
  const [editWebhookUrl, setEditWebhookUrl] = useState('');
  const [webhookCheck, setWebhookCheck] = useState<{
    state: 'idle' | 'ok' | 'error';
    message: string;
  }>({ state: 'idle', message: '' });
  const [testingWebhook, setTestingWebhook] = useState(false);
  const [savingPolicy, setSavingPolicy] = useState(false);
  const [policyError, setPolicyError] = useState<string | null>(null);
  const [logFilter, setLogFilter] = useState<'ALL' | 'BLOCKED' | 'REDACTED' | 'ALLOWED'>('ALL');
  const [selectedEventId, setSelectedEventId] = useState<string | null>(null);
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

  const totalPendingApprovals = allGates.reduce(
    (sum, g) => sum + (g.id === activeGate?.id ? 0 : g.pendingApprovals.length),
    activeGate?.pendingApprovals.length ?? 0,
  );

  // Report total pending approvals across all session proxies up to App masthead nav badge
  useEffect(() => {
    onPendingCountChange?.(totalPendingApprovals);
  }, [onPendingCountChange, totalPendingApprovals]);

  // Keep browser tab title updated whenever any session proxy has a request awaiting approval
  useEffect(() => {
    if (typeof document === 'undefined') return;
    document.title =
      totalPendingApprovals > 0
        ? `(${totalPendingApprovals}) Approval required - CryptGate`
        : 'CryptGate - Scoped API Proxy & MCP Server';
    return () => {
      document.title = 'CryptGate - Scoped API Proxy & MCP Server';
    };
  }, [totalPendingApprovals]);

  // Opt-in native Desktop Browser Notification when a live approval arrives on any session proxy
  useEffect(() => {
    if (!alertsEnabled || typeof Notification === 'undefined') return;
    if (Notification.permission !== 'granted') return;
    const seen = new Map<string, PublicLiveGateSnapshot>();
    for (const g of allGates) seen.set(g.id, g);
    if (activeGate) seen.set(activeGate.id, activeGate);
    for (const gate of seen.values()) {
      for (const ticket of gate.pendingApprovals) {
        if (notifiedTicketsRef.current.has(ticket.ticketId)) continue;
        notifiedTicketsRef.current.add(ticket.ticketId);
        try {
          const n = new Notification(`CryptGate: ${ticket.method} ${ticket.path}`, {
            body: `${ticket.reason} · Click to approve or deny`,
            tag: ticket.ticketId,
          });
          n.onclick = () => {
            window.focus();
            setActiveGate(gate);
            n.close();
          };
        } catch {
          // Ignore browser notification errors
        }
      }
    }
  }, [alertsEnabled, activeGate, allGates]);

  // Keep left sidebar Session proxies list synced whenever activeGate updates (quota / pause / revoke)
  useEffect(() => {
    if (!activeGate) return;
    setAllGates((prev) => {
      const idx = prev.findIndex((g) => g.id === activeGate.id);
      if (idx === -1) return [activeGate, ...prev];
      const existing = prev[idx]!;
      if (
        existing.callsUsed === activeGate.callsUsed &&
        existing.revoked === activeGate.revoked &&
        existing.paused === activeGate.paused &&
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
    setAllowedMethods(seedPreset.allowedMethods ?? ['GET', 'POST']);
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
    setStaticHeadersText(formatStaticHeadersText(seedPreset.staticHeaders));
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

  const fastPoll = Boolean(
    inFlightLabel ||
      agentRunning ||
      (activeGate && activeGate.pendingApprovals.length > 0),
  );
  const activeGateLive = Boolean(
    activeGate &&
      !activeGate.revoked &&
      !activeGate.paused &&
      activeGate.callsUsed < activeGate.maxCalls &&
      activeGate.expiresAt > nowMs - 2000,
  );
  const hasOtherLiveGates = allGates.some(
    (g) =>
      g.id !== activeGate?.id &&
      !g.revoked &&
      !g.paused &&
      g.callsUsed < g.maxCalls &&
      g.expiresAt > nowMs - 2000,
  );

  // Pure client-side 1s clock for TTL / approval countdowns (zero network requests)
  useEffect(() => {
    if (!activeGateLive && !fastPoll) return;
    const clockId = window.setInterval(() => {
      if (typeof document !== 'undefined' && document.hidden) return;
      setNowMs(Date.now());
    }, 1000);
    return () => window.clearInterval(clockId);
  }, [activeGateLive, fastPoll]);

  // Visibility-aware adaptive polling: 1s during active approval/in-flight calls, 6s while idle & visible, 0 when hidden, paused, exhausted, or expired
  useEffect(() => {
    if (!activeGateLive && !hasOtherLiveGates && !fastPoll) return;
    const intervalMs = fastPoll ? 1000 : 6000;
    let tickCount = 0;

    const pollOnce = async () => {
      if (typeof document !== 'undefined' && document.hidden) return;
      tickCount += 1;
      try {
        if (activeGate && !activeGate.revoked && activeGate.expiresAt > Date.now() - 2000) {
          const opToken = getOperatorToken(activeGate.id);
          if (opToken) {
            const res = await fetch(`/api/gates/${activeGate.id}`, {
              cache: 'no-store',
              headers: { 'X-CryptGate-Operator-Token': opToken },
            });
            if (res.ok) {
              const snap = (await res.json()) as PublicLiveGateSnapshot;
              setActiveGate(snap);
            }
          }
        }
        if (tickCount % 4 === 0 && hasOtherLiveGates) {
          const tokensHeader = getAllOperatorTokensHeader();
          if (tokensHeader) {
            const listRes = await fetch('/api/gates', {
              cache: 'no-store',
              headers: { 'X-CryptGate-Operator-Tokens': tokensHeader },
            });
            if (listRes.ok) {
              const data = (await listRes.json()) as { gates?: PublicLiveGateSnapshot[] };
              if (data.gates) setAllGates(data.gates);
            }
          }
        }
      } catch {
        // Ignore transient poll errors
      }
    };

    const pollId = window.setInterval(() => {
      void pollOnce();
    }, intervalMs);

    const onVisibility = () => {
      if (typeof document !== 'undefined' && !document.hidden) {
        setNowMs(Date.now());
        void pollOnce();
      }
    };
    if (typeof document !== 'undefined') {
      document.addEventListener('visibilitychange', onVisibility);
    }
    return () => {
      window.clearInterval(pollId);
      if (typeof document !== 'undefined') {
        document.removeEventListener('visibilitychange', onVisibility);
      }
    };
  }, [
    activeGate?.id,
    activeGate?.revoked,
    activeGate?.expiresAt,
    activeGateLive,
    hasOtherLiveGates,
    fastPoll,
  ]);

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
      setStaticHeadersText('');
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
      setStaticHeadersText('');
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
      setStaticHeadersText('');
      setAllowedPaths('/v1/models, /v1/responses');
      setReadOnly(false);
      setAllowedMethods(['GET', 'POST']);
      setMaxCalls(20);
      setTtlMinutes(15);
      setRequireApproval(true);
    } else if (preset === 'anthropic') {
      setActivePreset('anthropic');
      setLabel('Anthropic API proxy');
      setUpstreamKind('https-api');
      setUpstreamOrigin('https://api.anthropic.com');
      setAuthScheme('anthropic');
      setStaticHeadersText('anthropic-version: 2023-06-01');
      setAllowedPaths('/v1/messages');
      setReadOnly(false);
      setAllowedMethods(['GET', 'POST']);
      setMaxCalls(20);
      setTtlMinutes(15);
      setRequireApproval(true);
    } else if (preset === 'stripe') {
      setActivePreset('stripe');
      setLabel('Stripe read-only proxy');
      setUpstreamKind('https-api');
      setUpstreamOrigin('https://api.stripe.com');
      setAuthScheme('bearer');
      setStaticHeadersText('');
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
      setStaticHeadersText('X-GitHub-Api-Version: 2022-11-28\nAccept: application/vnd.github+json');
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
    staticHeaders?: Record<string, string>;
    allowedPaths: string[];
    readOnly: boolean;
    allowedMethods?: HttpMethod[];
    webhookUrl?: string;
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
    const parsedStatic = parseStaticHeadersText(staticHeadersText);
    await mintGateWithConfig({
      label,
      upstreamKind,
      upstreamOrigin: upstreamKind === 'https-api' ? upstreamOrigin : undefined,
      secretValue: secretValue.trim() || undefined,
      headerName: resolvedHeaderName,
      headerPrefix: resolvedHeaderPrefix,
      staticHeaders: Object.keys(parsedStatic).length > 0 ? parsedStatic : undefined,
      allowedPaths: allowedPaths
        .split(',')
        .map((p) => p.trim())
        .filter(Boolean),
      readOnly,
      allowedMethods: readOnly ? undefined : allowedMethods,
      webhookUrl: webhookUrl.trim() || undefined,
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

  const handleDecideApproval = useCallback(
    async (ticketId: string, decision: 'approve' | 'approve-session' | 'deny') => {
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
    },
    [activeGate],
  );

  // Keyboard shortcuts (Y = approve once, S = approve 15m, N = deny) while viewing an active approval prompt
  useEffect(() => {
    if (!isActive || !activeGate || activeGate.pendingApprovals.length === 0) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.metaKey || e.ctrlKey || e.altKey) return;
      const target = e.target as HTMLElement | null;
      if (
        target &&
        (target.tagName === 'INPUT' ||
          target.tagName === 'TEXTAREA' ||
          target.tagName === 'SELECT' ||
          target.isContentEditable)
      ) {
        return;
      }
      const firstTicket = activeGate.pendingApprovals[0];
      if (!firstTicket) return;
      const key = e.key.toLowerCase();
      if (key === 'y') {
        e.preventDefault();
        void handleDecideApproval(firstTicket.ticketId, 'approve');
      } else if (key === 's') {
        e.preventDefault();
        void handleDecideApproval(firstTicket.ticketId, 'approve-session');
      } else if (key === 'n') {
        e.preventDefault();
        void handleDecideApproval(firstTicket.ticketId, 'deny');
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [isActive, activeGate, handleDecideApproval]);

  const handleVerifyUploadedReceipt = (file: File) => {
    const reader = new FileReader();
    reader.onload = () => {
      void (async () => {
        try {
          const parsed = JSON.parse(String(reader.result || '')) as SignedAuditReceipt;
          const verified = await verifySignedReceipt(parsed);
          setReceiptCheck({
            state: verified.valid ? 'ok' : 'error',
            message: verified.valid
              ? `FILE VERIFIED (${file.name} · ${parsed.keyId}) · ${verified.reason}`
              : `TAMPER DETECTED (${file.name}) · ${verified.reason}`,
          });
        } catch (err) {
          setReceiptCheck({
            state: 'error',
            message: `Invalid receipt JSON (${file.name}): ${err instanceof Error ? err.message : 'parse error'}`,
          });
        }
      })();
    };
    reader.readAsText(file);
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

  const claudeCodeSnippet = activeGate
    ? `claude mcp add --transport http cryptgate-${activeGate.id.slice(-4)} "${mcpUrl}"`
    : '';

  const sdkSnippet = !activeGate
    ? ''
    : activeGate.upstreamOrigin.includes('openai.com')
      ? `import OpenAI from "openai";\n\nconst client = new OpenAI({\n  apiKey: "held-on-cryptgate-server",\n  baseURL: "${originBase}/g/${activeGate.id}/v1",\n});`
      : activeGate.upstreamOrigin.includes('anthropic.com')
        ? `import Anthropic from "@anthropic-ai/sdk";\n\nconst client = new Anthropic({\n  apiKey: "held-on-cryptgate-server",\n  baseURL: "${originBase}/g/${activeGate.id}",\n});`
        : `const res = await fetch("${originBase}/g/${activeGate.id}${sampleAllowedPath}", {\n  headers: { "X-CryptGate-Reason": "agent task #409" },\n});\nconst data = await res.json();`;

  const pythonSnippet = !activeGate
    ? ''
    : activeGate.upstreamOrigin.includes('openai.com')
      ? `from openai import OpenAI\n\nclient = OpenAI(\n    api_key="held-on-cryptgate-server",\n    base_url="${originBase}/g/${activeGate.id}/v1",\n)`
      : activeGate.upstreamOrigin.includes('anthropic.com')
        ? `import anthropic\n\nclient = anthropic.Anthropic(\n    api_key="held-on-cryptgate-server",\n    base_url="${originBase}/g/${activeGate.id}",\n)`
        : `import requests\n\nres = requests.get(\n    "${originBase}/g/${activeGate.id}${sampleAllowedPath}",\n    headers={"X-CryptGate-Reason": "agent task #409"},\n)\nprint(res.json())`;

  const activeSnippet =
    snippetTab === 'curl'
      ? curlCommand
      : snippetTab === 'mcp'
        ? kiroMcpSnippet
        : snippetTab === 'claude'
          ? claudeCodeSnippet
          : snippetTab === 'python'
            ? pythonSnippet
            : sdkSnippet;

  const toggleDesktopAlerts = async () => {
    if (typeof Notification === 'undefined') return;
    if (alertsEnabled) {
      setAlertsEnabled(false);
      return;
    }
    if (Notification.permission === 'granted') {
      setAlertsEnabled(true);
      return;
    }
    if (Notification.permission !== 'denied') {
      try {
        const perm = await Notification.requestPermission();
        if (perm === 'granted') setAlertsEnabled(true);
      } catch {
        // Ignore denied notification permission
      }
    }
  };

  const handleTogglePause = async () => {
    if (!activeGate || activeGate.revoked) return;
    setSavingPolicy(true);
    setPolicyError(null);
    try {
      const res = await fetch(`/api/gates/${activeGate.id}`, {
        method: 'PATCH',
        headers: {
          'Content-Type': 'application/json',
          'X-CryptGate-Operator-Token': getOperatorToken(activeGate.id),
        },
        body: JSON.stringify({ paused: !activeGate.paused }),
      });
      if (!res.ok) {
        const err = (await res.json().catch(() => ({}))) as { error?: string };
        throw new Error(err.error || `HTTP ${res.status}`);
      }
      const snap = (await res.json()) as PublicLiveGateSnapshot;
      setActiveGate(snap);
    } catch (err) {
      setPolicyError(err instanceof Error ? err.message : 'Could not update pause state');
    } finally {
      setSavingPolicy(false);
    }
  };

  const handleExtendTtl = async (minutes = 15) => {
    if (!activeGate || activeGate.revoked) return;
    setSavingPolicy(true);
    setPolicyError(null);
    try {
      const res = await fetch(`/api/gates/${activeGate.id}`, {
        method: 'PATCH',
        headers: {
          'Content-Type': 'application/json',
          'X-CryptGate-Operator-Token': getOperatorToken(activeGate.id),
        },
        body: JSON.stringify({ extendMinutes: minutes }),
      });
      if (!res.ok) {
        const err = (await res.json().catch(() => ({}))) as { error?: string };
        throw new Error(err.error || `HTTP ${res.status}`);
      }
      setActiveGate((await res.json()) as PublicLiveGateSnapshot);
    } catch (err) {
      setPolicyError(err instanceof Error ? err.message : 'Could not extend TTL');
    } finally {
      setSavingPolicy(false);
    }
  };

  const handleClearSessionApproval = async () => {
    if (!activeGate || activeGate.revoked) return;
    setSavingPolicy(true);
    setPolicyError(null);
    try {
      const res = await fetch(`/api/gates/${activeGate.id}`, {
        method: 'PATCH',
        headers: {
          'Content-Type': 'application/json',
          'X-CryptGate-Operator-Token': getOperatorToken(activeGate.id),
        },
        body: JSON.stringify({ clearSessionApproval: true }),
      });
      if (!res.ok) {
        const err = (await res.json().catch(() => ({}))) as { error?: string };
        throw new Error(err.error || `HTTP ${res.status}`);
      }
      setActiveGate((await res.json()) as PublicLiveGateSnapshot);
    } catch (err) {
      setPolicyError(err instanceof Error ? err.message : 'Could not clear session approval');
    } finally {
      setSavingPolicy(false);
    }
  };

  const toggleMethodInList = (list: HttpMethod[], method: HttpMethod): HttpMethod[] => {
    if (list.includes(method)) {
      const next = list.filter((m) => m !== method);
      return next.length > 0 ? next : list;
    }
    return [...list, method];
  };

  const handleTestWebhook = async () => {
    if (!activeGate || !activeGate.hasWebhook || activeGate.revoked) return;
    setTestingWebhook(true);
    setWebhookCheck({ state: 'idle', message: '' });
    try {
      const res = await fetch(`/api/gates/${activeGate.id}/webhook-test`, {
        method: 'POST',
        headers: { 'X-CryptGate-Operator-Token': getOperatorToken(activeGate.id) },
      });
      const data = (await res.json().catch(() => ({}))) as {
        ok?: boolean;
        status?: number;
        host?: string;
        error?: string;
      };
      if (res.ok && data.ok) {
        setWebhookCheck({
          state: 'ok',
          message: `Test ping delivered to ${data.host ?? activeGate.webhookHost ?? 'webhook'} (HTTP ${data.status ?? 200}).`,
        });
      } else {
        setWebhookCheck({
          state: 'error',
          message: data.error || `Webhook test failed (HTTP ${res.status}).`,
        });
      }
    } catch (err) {
      setWebhookCheck({
        state: 'error',
        message: err instanceof Error ? err.message : 'Webhook test failed.',
      });
    } finally {
      setTestingWebhook(false);
    }
  };

  const handleOpenPolicyEditor = () => {
    if (!activeGate) return;
    if (editingPolicy) {
      setEditingPolicy(false);
      setPolicyError(null);
      return;
    }
    setEditPaths(activeGate.allowedPaths.join(', '));
    setEditReadOnly(activeGate.readOnly);
    setEditAllowedMethods(
      activeGate.readOnly
        ? ['GET', 'POST']
        : activeGate.allowedMethods?.length
          ? activeGate.allowedMethods
          : ['GET', 'POST'],
    );
    setEditRequireApproval(activeGate.requireApproval);
    setEditMaxCalls(activeGate.maxCalls);
    setEditStaticHeadersText(formatStaticHeadersText(activeGate.staticHeaders));
    setEditSecretValue('');
    setEditWebhookUrl('');
    setPolicyError(null);
    setEditingPolicy(true);
  };

  const handleSavePolicy = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeGate) return;
    setSavingPolicy(true);
    setPolicyError(null);
    try {
      const parsedPaths = editPaths
        .split(',')
        .map((p) => p.trim())
        .filter(Boolean);
      const patchBody: Record<string, unknown> = {
        allowedPaths: parsedPaths.length > 0 ? parsedPaths : ['/*'],
        readOnly: editReadOnly,
        allowedMethods: editReadOnly ? undefined : editAllowedMethods,
        requireApproval: editRequireApproval,
        maxCalls: editMaxCalls,
        staticHeaders: parseStaticHeadersText(editStaticHeadersText),
      };
      if (editSecretValue.trim()) {
        patchBody.secretValue = editSecretValue.trim();
      }
      if (editWebhookUrl.trim()) {
        patchBody.webhookUrl = editWebhookUrl.trim();
      }
      const res = await fetch(`/api/gates/${activeGate.id}`, {
        method: 'PATCH',
        headers: {
          'Content-Type': 'application/json',
          'X-CryptGate-Operator-Token': getOperatorToken(activeGate.id),
        },
        body: JSON.stringify(patchBody),
      });
      if (!res.ok) {
        const err = (await res.json().catch(() => ({}))) as { error?: string };
        throw new Error(err.error || `HTTP ${res.status}`);
      }
      const snap = (await res.json()) as PublicLiveGateSnapshot;
      setActiveGate(snap);
      setEditSecretValue('');
      setEditWebhookUrl('');
      setEditingPolicy(false);
    } catch (err) {
      setPolicyError(err instanceof Error ? err.message : 'Failed to update policy');
    } finally {
      setSavingPolicy(false);
    }
  };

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
      : activeGate.paused
        ? 'PAUSED'
        : activeGate.expiresAt <= nowMs
          ? 'EXPIRED'
          : activeGate.callsUsed >= activeGate.maxCalls
            ? 'EXHAUSTED'
            : 'ACTIVE';

  const formattedLastCall = lastCall ? formatResponseBody(lastCall.body) : null;
  const filteredEvents = activeGate
    ? activeGate.events.filter((evt) => logFilter === 'ALL' || evt.verdict === logFilter)
    : [];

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
              <option value="builtin-echo">Built-in echo server</option>
              <option value="https-api">HTTPS API</option>
              <option value="builtin-redirect">Built-in 302 redirect</option>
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
                  className="text-input text-input-sans"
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

              <div>
                <label className="field-label" htmlFor="gate-static-headers">
                  Extra upstream headers (optional, Name: Value per line)
                </label>
                <textarea
                  id="gate-static-headers"
                  className="text-input"
                  rows={2}
                  style={{ fontSize: 11.5, resize: 'vertical' }}
                  value={staticHeadersText}
                  onChange={(e) => setStaticHeadersText(e.target.value)}
                  placeholder="anthropic-version: 2023-06-01"
                />
              </div>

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

              <div>
                <label className="field-label" htmlFor="gate-webhook">
                  Approval webhook (optional HTTPS, Slack/Discord)
                </label>
                <input
                  id="gate-webhook"
                  type="url"
                  className="text-input"
                  value={webhookUrl}
                  onChange={(e) => setWebhookUrl(e.target.value)}
                  placeholder="https://hooks.slack.com/services/..."
                />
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

              {!readOnly && (
                <div>
                  <span className="field-label">Allowed HTTP methods</span>
                  <div className="method-pills" role="group" aria-label="Allowed HTTP methods">
                    {EDITABLE_METHODS.map((m) => (
                      <button
                        key={m}
                        type="button"
                        className={`method-pill ${allowedMethods.includes(m) ? 'active' : ''}`}
                        aria-pressed={allowedMethods.includes(m)}
                        onClick={() => setAllowedMethods((prev) => toggleMethodInList(prev, m))}
                      >
                        {m}
                      </button>
                    ))}
                  </div>
                </div>
              )}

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

        {allGates.length === 0 && (
          <div className="cli-footer">
            <span className="eyebrow">Self-host locally</span>
            <div className="cli-cmd-row">
              <code>npx cryptgate serve</code>
              <button
                type="button"
                className="act act-quiet"
                style={{ height: 24, padding: '0 8px', fontSize: 11.5 }}
                onClick={() => {
                  void navigator.clipboard?.writeText('npx cryptgate serve').then(() => {
                    setCopiedCliCmd(true);
                    window.setTimeout(() => setCopiedCliCmd(false), 1500);
                  });
                }}
              >
                {copiedCliCmd ? 'Copied' : 'Copy'}
              </button>
            </div>
            <p className="case-desc" style={{ marginTop: 7, marginBottom: 0 }}>
              Runs on <code>127.0.0.1:4173</code> so keys never leave your machine.
            </p>
          </div>
        )}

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
                    setEditingPolicy(false);
                    setSelectedEventId(null);
                    setWebhookCheck({ state: 'idle', message: '' });
                  }}
                >
                  <div className="case-row-top">
                    <span className="case-num">{g.id}</span>
                    {g.pendingApprovals.length > 0 ? (
                      <span className="stamp PENDING">
                        {g.pendingApprovals.length} pending
                      </span>
                    ) : (
                      <span className={`stamp ${g.revoked ? 'BLOCKED' : g.paused ? 'PENDING' : 'ALLOWED'}`}>
                        {g.revoked ? 'revoked' : g.paused ? 'paused' : `${g.callsUsed}/${g.maxCalls}`}
                      </span>
                    )}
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
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 20 }}>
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

            <div className="compare-grid">
              <div className="compare-col">
                <div className="compare-head">
                  <span>Instead of .env</span>
                  <span className="compare-tag bad">plaintext key</span>
                </div>
                <pre className="compare-pre">{`# Agent reads the real key directly
OPENAI_API_KEY=sk-proj-••••••••••••
# Any endpoint, any method, no expiry`}</pre>
              </div>
              <div className="compare-col">
                <div className="compare-head">
                  <span>With CryptGate</span>
                  <span className="compare-tag good">key stays on server</span>
                </div>
                <pre className="compare-pre">{`# Path-scoped, 15m TTL, approval-gated
OPENAI_API_KEY=held-on-cryptgate
OPENAI_BASE_URL=https://.../g/<id>/v1`}</pre>
              </div>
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
                {activeGate.pendingApprovals.map((ticket, ticketIdx) => {
                  const secsLeft = ticket.expiresAt
                    ? Math.max(0, Math.ceil((ticket.expiresAt - nowMs) / 1000))
                    : 45;
                  return (
                    <div key={ticket.ticketId} className="clearance-slip" aria-live="assertive">
                      <div className="clearance-head">
                        <span>Approval required</span>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                          <span className={`countdown-pill ${secsLeft <= 10 ? 'urgent' : ''}`}>
                            {secsLeft}s left
                          </span>
                          <span style={{ fontFamily: 'var(--font-mono)', fontSize: 11.5 }}>
                            {ticket.ticketId}
                          </span>
                        </div>
                      </div>
                      <div className="clearance-grid">
                        <div>
                          <strong>Request:</strong> {ticket.method} {ticket.path}
                        </div>
                        <div title={ticket.clientAgent}>
                          <strong>Caller:</strong> {formatClientAgent(ticket.clientAgent)}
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
                          {ticketIdx === 0 && <kbd className="kbd-hint kbd-inv">Y</kbd>}
                        </button>
                        <button
                          type="button"
                          className="act"
                          onClick={() => void handleDecideApproval(ticket.ticketId, 'approve-session')}
                        >
                          Approve 15m
                          {ticketIdx === 0 && <kbd className="kbd-hint">S</kbd>}
                        </button>
                        <button
                          type="button"
                          className="act act-danger"
                          onClick={() => void handleDecideApproval(ticket.ticketId, 'deny')}
                        >
                          Deny (403)
                          {ticketIdx === 0 && <kbd className="kbd-hint">N</kbd>}
                        </button>
                      </div>
                    </div>
                  );
                })}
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
                    {activeGate.hasWebhook && activeGate.webhookHost ? (
                      <>
                        {' · webhook: '}
                        {activeGate.webhookHost}
                        {!activeGate.revoked && (
                          <button
                            type="button"
                            className="spec-inline-btn"
                            style={{ marginLeft: 6 }}
                            disabled={testingWebhook}
                            onClick={() => void handleTestWebhook()}
                          >
                            {testingWebhook ? 'Sending...' : 'Test webhook'}
                          </button>
                        )}
                      </>
                    ) : null}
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
                <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                  <span
                    className={`stamp ${
                      gateState === 'ACTIVE'
                        ? 'ALLOWED'
                        : gateState === 'PAUSED'
                          ? 'PENDING'
                          : 'BLOCKED'
                    }`}
                    style={{ fontSize: 11.5, padding: '3px 8px' }}
                  >
                    {gateState.toLowerCase()} · {activeGate.callsUsed}/{activeGate.maxCalls}
                  </span>
                  {!activeGate.revoked && (
                    <>
                      <button
                        type="button"
                        className="act"
                        style={{ height: 28, padding: '0 10px', fontSize: 12 }}
                        disabled={savingPolicy}
                        onClick={() => void handleTogglePause()}
                      >
                        {activeGate.paused ? 'Resume' : 'Pause'}
                      </button>
                      <button
                        type="button"
                        className={`act ${editingPolicy ? 'act-solid' : 'act-quiet'}`}
                        style={{ height: 28, padding: '0 10px', fontSize: 12 }}
                        onClick={handleOpenPolicyEditor}
                      >
                        {editingPolicy ? 'Close' : 'Edit policy'}
                      </button>
                    </>
                  )}
                  <button
                    type="button"
                    className="act act-quiet"
                    style={{
                      height: 28,
                      padding: '0 9px',
                      fontSize: 12,
                      ...(alertsEnabled
                        ? { borderColor: 'var(--ink)', color: 'var(--ink)', background: 'var(--surface)' }
                        : {}),
                    }}
                    title="Enable desktop notifications when a request pauses for approval"
                    onClick={() => void toggleDesktopAlerts()}
                  >
                    <BellIcon size={12.5} />
                    {alertsEnabled ? 'Alerts on' : 'Alerts'}
                  </button>
                  <button
                    type="button"
                    className="act act-quiet"
                    style={{ height: 28, padding: '0 10px', fontSize: 12 }}
                    title="Copy manage link (#gate=...&op=...) to approve or revoke from another tab"
                    onClick={() => void handleCopyOperatorLink()}
                  >
                    {copiedOpLink ? 'Copied' : 'Manage link'}
                  </button>
                  {!activeGate.revoked && (
                    <button
                      type="button"
                      className="act act-danger"
                      style={{ height: 28, padding: '0 10px', fontSize: 12 }}
                      onClick={() => void handleRevoke()}
                    >
                      Revoke
                    </button>
                  )}
                </div>
              </div>

              <div className="spec-strip" style={{ marginTop: 12 }}>
                <div className="spec-cell">
                  <span className="spec-k">Allowed paths</span>
                  <span className="spec-v" title={activeGate.allowedPaths.join(', ')}>
                    {activeGate.allowedPaths.join(', ')}
                  </span>
                </div>
                <div className="spec-cell">
                  <span className="spec-k">Quota</span>
                  <span className="spec-v">
                    {activeGate.callsUsed} / {activeGate.maxCalls}
                  </span>
                </div>
                <div className="spec-cell">
                  <span className="spec-k">Expires in</span>
                  <span className="spec-v spec-v-row">
                    <span>
                      {activeGate.revoked ? 'revoked' : formatRemaining(activeGate.expiresAt, nowMs)}
                    </span>
                    {!activeGate.revoked && activeGate.expiresAt > nowMs && (
                      <button
                        type="button"
                        className="spec-inline-btn"
                        disabled={savingPolicy}
                        title="Extend proxy expiry by 15 minutes"
                        onClick={() => void handleExtendTtl(15)}
                      >
                        +15m
                      </button>
                    )}
                  </span>
                </div>
                <div className="spec-cell">
                  <span className="spec-k">Rules ({activeGate.headerName})</span>
                  <span className="spec-v spec-v-row">
                    <span>
                      {activeGate.readOnly
                        ? 'read-only'
                        : activeGate.allowedMethods?.length && activeGate.allowedMethods.length < 7
                          ? activeGate.allowedMethods.join(',')
                          : 'read-write'}{' '}
                      ·{' '}
                      {activeGate.sessionApprovedUntil && activeGate.sessionApprovedUntil > nowMs
                        ? '15m'
                        : activeGate.requireApproval
                          ? 'ask'
                          : 'auto'}
                    </span>
                    {!activeGate.revoked &&
                      activeGate.sessionApprovedUntil &&
                      activeGate.sessionApprovedUntil > nowMs && (
                        <button
                          type="button"
                          className="spec-inline-btn"
                          disabled={savingPolicy}
                          title="Revoke 15m session approval and require manual approval again"
                          onClick={() => void handleClearSessionApproval()}
                        >
                          Reset
                        </button>
                      )}
                  </span>
                </div>
              </div>

              {editingPolicy && !activeGate.revoked && (
                <form
                  onSubmit={(e) => void handleSavePolicy(e)}
                  className="policy-editor"
                  style={{ marginBottom: 14 }}
                >
                  <div className="policy-editor-grid">
                    <div>
                      <label className="field-label" htmlFor="edit-live-paths">
                        Allowed paths (comma-separated)
                      </label>
                      <input
                        id="edit-live-paths"
                        className="text-input"
                        value={editPaths}
                        onChange={(e) => setEditPaths(e.target.value)}
                        placeholder="/v1/customers/*, /v1/invoices/*"
                      />
                    </div>
                    <div>
                      <label className="field-label" htmlFor="edit-live-max">
                        Max requests
                      </label>
                      <input
                        id="edit-live-max"
                        type="number"
                        min={Math.max(1, activeGate.callsUsed)}
                        max={200}
                        className="text-input"
                        value={editMaxCalls}
                        onChange={(e) => setEditMaxCalls(Number(e.target.value) || activeGate.maxCalls)}
                      />
                    </div>
                  </div>
                  <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10, marginBottom: 10 }}>
                    <div>
                      <label className="field-label" htmlFor="edit-live-rotate-secret">
                        Rotate API key (optional, never shown)
                      </label>
                      <input
                        id="edit-live-rotate-secret"
                        type="password"
                        className="text-input"
                        value={editSecretValue}
                        onChange={(e) => setEditSecretValue(e.target.value)}
                        placeholder="Leave blank to keep current key"
                      />
                    </div>
                    <div>
                      <label className="field-label" htmlFor="edit-live-webhook">
                        Approval webhook (HTTPS)
                      </label>
                      <input
                        id="edit-live-webhook"
                        type="url"
                        className="text-input"
                        value={editWebhookUrl}
                        onChange={(e) => setEditWebhookUrl(e.target.value)}
                        placeholder={
                          activeGate.webhookHost
                            ? `Active: ${activeGate.webhookHost} (paste to replace)`
                            : 'https://hooks.slack.com/services/...'
                        }
                      />
                    </div>
                  </div>
                  <div style={{ marginBottom: 10 }}>
                    <label className="field-label" htmlFor="edit-live-static-headers">
                      Extra upstream headers (Name: Value per line)
                    </label>
                    <textarea
                      id="edit-live-static-headers"
                      className="text-input"
                      rows={2}
                      style={{ fontSize: 11.5, resize: 'vertical' }}
                      value={editStaticHeadersText}
                      onChange={(e) => setEditStaticHeadersText(e.target.value)}
                      placeholder="anthropic-version: 2023-06-01"
                    />
                  </div>
                  {!editReadOnly && (
                    <div style={{ marginBottom: 10 }}>
                      <span className="field-label">Allowed HTTP methods</span>
                      <div className="method-pills" role="group" aria-label="Edit allowed HTTP methods">
                        {EDITABLE_METHODS.map((m) => (
                          <button
                            key={m}
                            type="button"
                            className={`method-pill ${editAllowedMethods.includes(m) ? 'active' : ''}`}
                            aria-pressed={editAllowedMethods.includes(m)}
                            onClick={() =>
                              setEditAllowedMethods((prev) => toggleMethodInList(prev, m))
                            }
                          >
                            {m}
                          </button>
                        ))}
                      </div>
                    </div>
                  )}
                  <div className="policy-editor-footer">
                    <div style={{ display: 'flex', gap: 16, flexWrap: 'wrap', alignItems: 'center' }}>
                      <label className="inline-check">
                        <input
                          type="checkbox"
                          checked={editReadOnly}
                          onChange={(e) => setEditReadOnly(e.target.checked)}
                        />
                        Read-only
                      </label>
                      <label className="inline-check">
                        <input
                          type="checkbox"
                          checked={editRequireApproval}
                          onChange={(e) => setEditRequireApproval(e.target.checked)}
                        />
                        Require manual approval
                      </label>
                    </div>
                    <div style={{ display: 'flex', gap: 6 }}>
                      <button
                        type="button"
                        className="act act-quiet"
                        style={{ height: 28, fontSize: 12 }}
                        onClick={() => setEditingPolicy(false)}
                      >
                        Cancel
                      </button>
                      <button
                        type="submit"
                        className="act act-solid"
                        style={{ height: 28, fontSize: 12 }}
                        disabled={savingPolicy}
                      >
                        {savingPolicy ? 'Saving...' : 'Save policy'}
                      </button>
                    </div>
                  </div>
                  {policyError && (
                    <div style={{ fontSize: 12, color: 'var(--vermilion)', marginTop: 6 }}>
                      {policyError}
                    </div>
                  )}
                </form>
              )}

              {webhookCheck.state !== 'idle' && (
                <div
                  className={`verdict-strip ${webhookCheck.state === 'ok' ? 'clean' : 'possessed'}`}
                  style={{ marginTop: 0, marginBottom: 12 }}
                >
                  <span>{webhookCheck.message}</span>
                </div>
              )}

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
                      Kiro / Cursor
                    </button>
                    <button
                      type="button"
                      className={`subnav-btn ${snippetTab === 'claude' ? 'active' : ''}`}
                      style={{ padding: '2px 0' }}
                      onClick={() => setSnippetTab('claude')}
                    >
                      Claude Code
                    </button>
                    <button
                      type="button"
                      className={`subnav-btn ${snippetTab === 'sdk' ? 'active' : ''}`}
                      style={{ padding: '2px 0' }}
                      onClick={() => setSnippetTab('sdk')}
                    >
                      SDK (TS)
                    </button>
                    <button
                      type="button"
                      className={`subnav-btn ${snippetTab === 'python' ? 'active' : ''}`}
                      style={{ padding: '2px 0' }}
                      onClick={() => setSnippetTab('python')}
                    >
                      Python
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
                    <span>
                      {formattedLastCall?.mcpMeta
                        ? formattedLastCall.mcpMeta
                        : 'Headers & body returned to caller'}
                    </span>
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
                  <pre className="wire-pre" style={{ maxHeight: 280 }}>
                    {renderBlackoutText(formattedLastCall?.text ?? lastCall.body)}
                  </pre>
                </div>
              </section>
            )}

            <section className="desk-section">
              <div className="section-bar" style={{ marginBottom: 8, flexWrap: 'wrap', gap: 8 }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
                  <span className="eyebrow">
                    Request log ({activeGate.events.length} total, {activeGate.auditCount} signed)
                  </span>
                  {activeGate.events.length > 0 && (
                    <div className="filter-pills" role="group" aria-label="Filter request log">
                      {(['ALL', 'BLOCKED', 'REDACTED', 'ALLOWED'] as const).map((f) => (
                        <button
                          key={f}
                          type="button"
                          className={`filter-pill ${logFilter === f ? 'active' : ''}`}
                          onClick={() => setLogFilter(f)}
                        >
                          {f === 'ALL'
                            ? 'All'
                            : f === 'BLOCKED'
                              ? 'Blocked'
                              : f === 'REDACTED'
                                ? 'Redacted'
                                : 'Allowed'}
                        </button>
                      ))}
                    </div>
                  )}
                </div>
                <div style={{ display: 'flex', gap: 6, alignItems: 'center', flexWrap: 'wrap' }}>
                  <input
                    ref={receiptFileInputRef}
                    type="file"
                    accept=".json,application/json"
                    style={{ display: 'none' }}
                    onChange={(e) => {
                      const f = e.target.files?.[0];
                      if (f) handleVerifyUploadedReceipt(f);
                      e.target.value = '';
                    }}
                  />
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
                    title="Verify any exported CryptGate receipt JSON file offline in browser"
                    onClick={() => receiptFileInputRef.current?.click()}
                  >
                    Verify JSON file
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
              ) : filteredEvents.length === 0 ? (
                <div style={{ fontSize: 12.5, color: 'var(--ink-3)' }}>
                  No {logFilter.toLowerCase()} requests recorded on this proxy.
                </div>
              ) : (
                <div className="table-scroll">
                  <table className="ledger-table">
                    <tbody>
                      {filteredEvents.slice(0, 16).map((evt) => {
                        const isSelected = selectedEventId === evt.id;
                        const formattedPreview = isSelected
                          ? formatResponseBody(evt.responsePreview)
                          : null;
                        const aggregatedRedactions = isSelected
                          ? Array.from(
                              evt.scrubMatches.reduce((acc, m) => {
                                acc.set(m.encoding, (acc.get(m.encoding) ?? 0) + m.count);
                                return acc;
                              }, new Map<string, number>()),
                            )
                              .map(([enc, count]) => `${enc} x${count}`)
                              .join(', ')
                          : '';
                        return (
                          <React.Fragment key={evt.id}>
                            <tr
                              className={`ledger-row-clickable ${isSelected ? 'selected' : ''}`}
                              onClick={() => setSelectedEventId(isSelected ? null : evt.id)}
                            >
                              <td className="col-hide-sm" style={{ width: 92, color: 'var(--ink-3)' }}>
                                {evt.timestamp}
                              </td>
                              <td style={{ width: 72, fontWeight: 600 }}>
                                {evt.transport === 'MCP' && (
                                  <span className="transport-tag">MCP</span>
                                )}
                                {evt.method}
                              </td>
                              <td style={{ width: 116 }}>
                                <span className={`stamp ${evt.verdict}`}>
                                  {evt.verdict} · {evt.httpStatus}
                                </span>
                              </td>
                              <td className="ledger-msg" style={{ wordBreak: 'break-word' }}>
                                <code style={{ color: 'var(--ink)' }}>{evt.path}</code> · {evt.reasonCode}
                                {evt.totalRedactions > 0 ? ` (${evt.totalRedactions} scrubbed)` : ''}
                              </td>
                              <td
                                className="col-hide-sm"
                                style={{ width: 64, textAlign: 'right', color: 'var(--ink-3)' }}
                              >
                                {evt.latencyMs}ms
                              </td>
                            </tr>
                            {isSelected && (
                              <tr className="ledger-detail-row">
                                <td colSpan={5}>
                                  <div className="inspector-box">
                                    <div className="inspector-meta">
                                      <div>
                                        <span>Event ID</span>
                                        <code>
                                          {evt.id} · {evt.transport ?? 'HTTP'}
                                        </code>
                                      </div>
                                      <div>
                                        <span>Reason</span>
                                        <code>{evt.reasonCode}</code>
                                      </div>
                                      <div>
                                        <span>Caller</span>
                                        <code title={evt.clientAgent || ''}>
                                          {evt.clientAgent ? formatClientAgent(evt.clientAgent) : 'unknown'}
                                        </code>
                                      </div>
                                      <div>
                                        <span>Stripped headers</span>
                                        <code>
                                          {evt.strippedHeaders.length > 0
                                            ? evt.strippedHeaders.join(', ')
                                            : 'none'}
                                        </code>
                                      </div>
                                      <div style={{ gridColumn: '1 / -1' }}>
                                        <span>Redactions</span>
                                        <code>{aggregatedRedactions || '0'}</code>
                                      </div>
                                    </div>
                                    {evt.requestBodyPreview && (
                                      <div style={{ marginBottom: 6 }}>
                                        <div className="inspector-label">Request body</div>
                                        <pre className="inspector-pre">
                                          {renderBlackoutText(evt.requestBodyPreview)}
                                        </pre>
                                      </div>
                                    )}
                                    {evt.scrubbedHeaders &&
                                      Object.keys(evt.scrubbedHeaders).length > 0 && (
                                        <div style={{ marginBottom: 6 }}>
                                          <div className="inspector-label">Response headers</div>
                                          <pre className="inspector-pre">
                                            {renderBlackoutText(
                                              Object.entries(evt.scrubbedHeaders)
                                                .map(([k, v]) => `${k}: ${v}`)
                                                .join('\n'),
                                            )}
                                          </pre>
                                        </div>
                                      )}
                                    {formattedPreview?.text && (
                                      <div>
                                        <div className="inspector-label">Response body</div>
                                        <pre className="inspector-pre">
                                          {renderBlackoutText(formattedPreview.text)}
                                        </pre>
                                      </div>
                                    )}
                                  </div>
                                </td>
                              </tr>
                            )}
                          </React.Fragment>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </section>
          </>
        )}
      </div>
    </div>
  );
}
