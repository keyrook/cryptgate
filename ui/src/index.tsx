import React, { useEffect, useMemo, useState } from 'react';
import {
  ARENA_SCENARIOS,
  ApprovalGate,
  evaluateZeroSecretGate,
  type CreatedLiveGateResult,
  type GateEvaluation,
  type GateUpstreamKind,
  type HttpMethod,
  type PublicLiveGateSnapshot,
} from '@cryptgate/engine';

const DEFAULT_WORKER_URL = 'https://cryptgate.keyrook-labs.workers.dev';
const LOCAL_SERVER_URL = 'http://127.0.0.1:4173';

// Kiro Crew's dashboard CSP only lets app pages connect to 'self' and loopback origins, so
// inside Crew the panel talks to a local `npx cryptgate serve` instead of the hosted Worker.
// The host exposes its shared modules on `window.__kirocrew_modules`.
function isInKiroCrew(): boolean {
  return typeof window !== 'undefined' && '__kirocrew_modules' in window;
}

export interface CryptGateCrewPanelProps {
  initialServerBase?: string;
  initialDarkMode?: boolean;
  embedded?: boolean;
}

interface CrewPreset {
  id: 'echo' | 'openai' | 'anthropic' | 'stripe' | 'github' | 'npm';
  label: string;
  gateLabel: string;
  upstreamKind: GateUpstreamKind;
  upstreamOrigin?: string;
  headerName: string;
  headerPrefix: string;
  staticHeaders?: Record<string, string>;
  allowedPaths: string;
  readOnly: boolean;
  allowedMethods?: HttpMethod[];
  requireApproval: boolean;
  maxCalls: number;
}

const CREW_PRESETS: ReadonlyArray<CrewPreset> = [
  {
    id: 'echo',
    label: 'Echo test',
    gateLabel: 'Kiro Crew MCP echo proxy',
    upstreamKind: 'builtin-echo',
    headerName: 'Authorization',
    headerPrefix: 'Bearer ',
    allowedPaths: '/v1/customers/*',
    readOnly: true,
    requireApproval: true,
    maxCalls: 10,
  },
  {
    id: 'openai',
    label: 'OpenAI',
    gateLabel: 'Kiro Crew OpenAI proxy',
    upstreamKind: 'https-api',
    upstreamOrigin: 'https://api.openai.com',
    headerName: 'Authorization',
    headerPrefix: 'Bearer ',
    allowedPaths: '/v1/models, /v1/responses',
    readOnly: false,
    allowedMethods: ['GET', 'POST'],
    requireApproval: true,
    maxCalls: 20,
  },
  {
    id: 'anthropic',
    label: 'Anthropic',
    gateLabel: 'Kiro Crew Anthropic proxy',
    upstreamKind: 'https-api',
    upstreamOrigin: 'https://api.anthropic.com',
    headerName: 'x-api-key',
    headerPrefix: '',
    staticHeaders: { 'anthropic-version': '2023-06-01' },
    allowedPaths: '/v1/messages',
    readOnly: false,
    allowedMethods: ['GET', 'POST'],
    requireApproval: true,
    maxCalls: 20,
  },
  {
    id: 'stripe',
    label: 'Stripe',
    gateLabel: 'Kiro Crew Stripe proxy',
    upstreamKind: 'https-api',
    upstreamOrigin: 'https://api.stripe.com',
    headerName: 'Authorization',
    headerPrefix: 'Bearer ',
    allowedPaths: '/v1/customers/*, /v1/invoices/*',
    readOnly: true,
    requireApproval: true,
    maxCalls: 15,
  },
  {
    id: 'github',
    label: 'GitHub',
    gateLabel: 'Kiro Crew GitHub proxy',
    upstreamKind: 'https-api',
    upstreamOrigin: 'https://api.github.com',
    headerName: 'Authorization',
    headerPrefix: 'Bearer ',
    staticHeaders: {
      'X-GitHub-Api-Version': '2022-11-28',
      Accept: 'application/vnd.github+json',
    },
    allowedPaths: '/repos/*, /user',
    readOnly: true,
    requireApproval: true,
    maxCalls: 15,
  },
  {
    id: 'npm',
    label: 'npm',
    gateLabel: 'Kiro Crew npm proxy',
    upstreamKind: 'https-api',
    upstreamOrigin: 'https://registry.npmjs.org',
    headerName: 'Authorization',
    headerPrefix: 'Bearer ',
    allowedPaths: '/@keyrook/*',
    readOnly: true,
    requireApproval: false,
    maxCalls: 10,
  },
];

function formatRemaining(expiresAt: number, nowMs: number): string {
  const secs = Math.max(0, Math.floor((expiresAt - nowMs) / 1000));
  const m = Math.floor(secs / 60);
  const s = secs % 60;
  return `${String(m).padStart(2, '0')}m ${String(s).padStart(2, '0')}s`;
}

/**
 * Kiro Crew UI extension panel mounted at `/apps/cryptgate` (declared in root `app.json`).
 * Supports:
 *   1. Live MCP proxy: provider presets, server-held secret, auto-polling approvals with
 *      countdown, hot Pause/Resume, +15m TTL extend, Copy mcp.json, and live request log.
 *   2. Test cases: offline interactive verification of ATK-01..ATK-07.
 */
export function CryptGateCrewPanel({
  initialServerBase,
  initialDarkMode,
  embedded = false,
}: CryptGateCrewPanelProps = {}): React.ReactElement {
  const [darkMode, setDarkMode] = useState<boolean>(() =>
    typeof initialDarkMode === 'boolean'
      ? initialDarkMode
      : typeof window !== 'undefined' &&
          window.matchMedia?.('(prefers-color-scheme: dark)').matches
        ? true
        : false,
  );
  const [panelTab, setPanelTab] = useState<'live' | 'invariants'>('live');
  const [inKiroCrew] = useState(isInKiroCrew);
  const [serverBase, setServerBase] = useState(
    () => initialServerBase || (isInKiroCrew() ? LOCAL_SERVER_URL : DEFAULT_WORKER_URL),
  );
  const [showServerPicker, setShowServerPicker] = useState(!embedded);

  useEffect(() => {
    if (typeof initialDarkMode === 'boolean') {
      setDarkMode(initialDarkMode);
    }
  }, [initialDarkMode]);
  const [presetId, setPresetId] = useState<CrewPreset['id']>('echo');
  const [allowedPaths, setAllowedPaths] = useState('/v1/customers/*');
  const [secretValue, setSecretValue] = useState('');
  const [liveGate, setLiveGate] = useState<PublicLiveGateSnapshot | null>(null);
  const [operatorToken, setOperatorToken] = useState('');
  const [liveStatus, setLiveStatus] = useState<string>('');
  const [copiedMcp, setCopiedMcp] = useState(false);
  const [busy, setBusy] = useState(false);
  const [nowMs, setNowMs] = useState(() => Date.now());

  const gate = useMemo(() => new ApprovalGate(), []);
  const [selectedId, setSelectedId] = useState(ARENA_SCENARIOS[4]!.id);
  const [tick, setTick] = useState(0);

  const palette = darkMode
    ? {
        surface: '#161b22',
        paper: '#0d1117',
        well: '#21262d',
        ink: '#e6edf3',
        ink2: '#8b949e',
        rule: '#30363d',
        accentBg: '#e6edf3',
        accentFg: '#0d1117',
        ok: '#3fb950',
        warnBg: 'rgba(210, 153, 34, 0.08)',
        warnBorder: 'rgba(210, 153, 34, 0.28)',
        warnFg: '#d29922',
        danger: '#f85149',
      }
    : {
        surface: '#ffffff',
        paper: '#f6f8fa',
        well: '#eaeef2',
        ink: '#1f2328',
        ink2: '#59636e',
        rule: '#d0d7de',
        accentBg: '#1f2328',
        accentFg: '#ffffff',
        ok: '#1a7f37',
        warnBg: 'rgba(154, 103, 0, 0.055)',
        warnBorder: 'rgba(154, 103, 0, 0.24)',
        warnFg: '#9a6700',
        danger: '#cf222e',
      };

  const activePreset =
    CREW_PRESETS.find((p) => p.id === presetId) ?? CREW_PRESETS[0]!;

  const scenario =
    ARENA_SCENARIOS.find((item) => item.id === selectedId) ?? ARENA_SCENARIOS[0]!;

  const evaluation: GateEvaluation = useMemo(() => {
    void tick;
    return evaluateZeroSecretGate({
      request: scenario.request,
      grant: scenario.grant,
      approvalGate: gate,
      upstreamFactory: scenario.upstreamFactory,
    });
  }, [gate, scenario, tick]);

  const cleanBase = serverBase.replace(/\/+$/, '');

  const crewGateLive = Boolean(
    liveGate && operatorToken && !liveGate.revoked && liveGate.expiresAt > nowMs - 2000,
  );
  const crewHasPending = Boolean(liveGate && liveGate.pendingApprovals.length > 0);

  // Pure client-side 1s clock for countdowns (zero network calls)
  useEffect(() => {
    if (!crewGateLive) return;
    const clockId = window.setInterval(() => {
      if (typeof document !== 'undefined' && document.hidden) return;
      setNowMs(Date.now());
    }, 1000);
    return () => window.clearInterval(clockId);
  }, [crewGateLive]);

  // Visibility-aware adaptive polling: 1.5s when pending approvals, 4s while idle & visible, 0 when hidden or expired
  useEffect(() => {
    if (!crewGateLive || !liveGate || !operatorToken) return;
    const intervalMs = crewHasPending ? 1500 : 4000;

    const pollOnce = async () => {
      if (typeof document !== 'undefined' && document.hidden) return;
      if (liveGate.expiresAt <= Date.now() - 2000) return;
      try {
        const res = await fetch(`${cleanBase}/api/gates/${liveGate.id}`, {
          cache: 'no-store',
          headers: { 'X-CryptGate-Operator-Token': operatorToken },
        });
        if (res.ok) {
          setLiveGate((await res.json()) as PublicLiveGateSnapshot);
        }
      } catch {
        // Ignore transient polling failures
      }
    };

    const id = window.setInterval(() => {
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
      window.clearInterval(id);
      if (typeof document !== 'undefined') {
        document.removeEventListener('visibilitychange', onVisibility);
      }
    };
  }, [cleanBase, crewGateLive, crewHasPending, liveGate?.id, liveGate?.expiresAt, operatorToken]);

  const selectPreset = (preset: CrewPreset) => {
    setPresetId(preset.id);
    setAllowedPaths(preset.allowedPaths);
  };

  const mintCrewGate = async () => {
    setBusy(true);
    setLiveStatus('');
    try {
      const parsedPaths = allowedPaths
        .split(',')
        .map((p) => p.trim())
        .filter(Boolean);
      const res = await fetch(`${cleanBase}/api/gates`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          label: activePreset.gateLabel,
          upstreamKind: activePreset.upstreamKind,
          upstreamOrigin: activePreset.upstreamOrigin,
          secretValue: secretValue.trim() || undefined,
          headerName: activePreset.headerName,
          headerPrefix: activePreset.headerPrefix,
          staticHeaders: activePreset.staticHeaders,
          allowedPaths: parsedPaths.length > 0 ? parsedPaths : ['/*'],
          readOnly: activePreset.readOnly,
          allowedMethods: activePreset.allowedMethods,
          maxCalls: activePreset.maxCalls,
          ttlMinutes: 15,
          requireApproval: activePreset.requireApproval,
        }),
      });
      const data = (await res.json()) as CreatedLiveGateResult & { error?: string };
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      setOperatorToken(data.operatorToken);
      setSecretValue('');
      const { operatorToken: _op, ...snap } = data;
      setLiveGate(snap);
      setLiveStatus(`Created ${snap.id} · MCP ready at ${cleanBase}/g/${snap.id}/mcp`);
    } catch (err) {
      setLiveStatus(
        inKiroCrew
          ? `Could not reach ${cleanBase}/api/gates (${err instanceof Error ? err.message : 'offline'}). Kiro Crew only allows loopback connections: run \`npx cryptgate serve\` in a terminal, then try again.`
          : `Could not reach ${cleanBase}/api/gates (${err instanceof Error ? err.message : 'offline'}). Run \`npx cryptgate serve\` or switch to the hosted Worker URL.`,
      );
    } finally {
      setBusy(false);
    }
  };

  const decideCrewApproval = async (
    ticketId: string,
    decision: 'approve' | 'approve-session' | 'deny',
  ) => {
    if (!liveGate || !operatorToken) return;
    const res = await fetch(`${cleanBase}/api/gates/${liveGate.id}/approvals/${ticketId}`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-CryptGate-Operator-Token': operatorToken,
      },
      body: JSON.stringify({ decision }),
    });
    if (res.ok) {
      const data = (await res.json()) as { gate?: PublicLiveGateSnapshot };
      if (data.gate) setLiveGate(data.gate);
    }
  };

  const togglePauseCrewGate = async () => {
    if (!liveGate || !operatorToken || liveGate.revoked) return;
    const res = await fetch(`${cleanBase}/api/gates/${liveGate.id}`, {
      method: 'PATCH',
      headers: {
        'Content-Type': 'application/json',
        'X-CryptGate-Operator-Token': operatorToken,
      },
      body: JSON.stringify({ paused: !liveGate.paused }),
    });
    if (res.ok) {
      const next = (await res.json()) as PublicLiveGateSnapshot;
      setLiveGate(next);
      setLiveStatus(
        next.paused
          ? `Paused ${next.id} (HTTP 423 GATE_PAUSED).`
          : `Resumed ${next.id} (active).`,
      );
    }
  };

  const extendCrewGate = async () => {
    if (!liveGate || !operatorToken || liveGate.revoked) return;
    const res = await fetch(`${cleanBase}/api/gates/${liveGate.id}`, {
      method: 'PATCH',
      headers: {
        'Content-Type': 'application/json',
        'X-CryptGate-Operator-Token': operatorToken,
      },
      body: JSON.stringify({ extendMinutes: 15 }),
    });
    if (res.ok) {
      const next = (await res.json()) as PublicLiveGateSnapshot;
      setLiveGate(next);
      setLiveStatus(`Extended ${next.id} by +15m.`);
    }
  };

  const revokeCrewGate = async () => {
    if (!liveGate || !operatorToken) return;
    const res = await fetch(`${cleanBase}/api/gates/${liveGate.id}/revoke`, {
      method: 'POST',
      headers: { 'X-CryptGate-Operator-Token': operatorToken },
    });
    if (res.ok) {
      setLiveGate((await res.json()) as PublicLiveGateSnapshot);
      setLiveStatus(`Revoked ${liveGate.id} (HTTP 410 GATE_REVOKED).`);
    }
  };

  const mcpConfigText = liveGate
    ? JSON.stringify(
        {
          mcpServers: {
            [`cryptgate-${liveGate.id.slice(-4)}`]: {
              type: 'http',
              url: `${cleanBase}/g/${liveGate.id}/mcp`,
            },
          },
        },
        null,
        2,
      )
    : '';

  const copyMcpConfig = async () => {
    if (!mcpConfigText) return;
    try {
      await navigator.clipboard.writeText(mcpConfigText);
      setCopiedMcp(true);
      window.setTimeout(() => setCopiedMcp(false), 1500);
    } catch {
      // Ignore clipboard failures
    }
  };

  const sansFont = 'Inter, -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif';
  const monoFont = "'IBM Plex Mono', ui-monospace, SFMono-Regular, Menlo, monospace";
  const serverHost = (() => {
    try {
      return new URL(cleanBase).host;
    } catch {
      return cleanBase;
    }
  })();

  return (
    <section
      style={{
        background: palette.surface,
        color: palette.ink,
        border: `1px solid ${palette.rule}`,
        borderRadius: 8,
        padding: 18,
        fontFamily: sansFont,
      }}
    >
      <header
        style={{
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          gap: 10,
          paddingBottom: 12,
          marginBottom: 14,
          borderBottom: `1px solid ${palette.rule}`,
          flexWrap: 'wrap',
        }}
      >
        <div>
          <strong style={{ fontSize: 15, letterSpacing: '-0.01em' }}>CryptGate · Kiro Crew</strong>
          <div style={{ fontSize: 12.5, color: palette.ink2, marginTop: 1 }}>
            Scoped temporary API proxies &amp; Streamable HTTP MCP endpoints
          </div>
        </div>
        <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center' }}>
          <button
            type="button"
            onClick={() => setPanelTab('live')}
            style={{
              height: 30,
              background: panelTab === 'live' ? palette.accentBg : palette.surface,
              color: panelTab === 'live' ? palette.accentFg : palette.ink2,
              border: `1px solid ${panelTab === 'live' ? palette.accentBg : palette.rule}`,
              borderRadius: 6,
              padding: '0 10px',
              fontSize: 12.5,
              fontWeight: 500,
              fontFamily: sansFont,
              cursor: 'pointer',
            }}
          >
            Live proxy
            {liveGate && liveGate.pendingApprovals.length > 0
              ? ` (${liveGate.pendingApprovals.length})`
              : ''}
          </button>
          <button
            type="button"
            onClick={() => setPanelTab('invariants')}
            style={{
              height: 30,
              background: panelTab === 'invariants' ? palette.accentBg : palette.surface,
              color: panelTab === 'invariants' ? palette.accentFg : palette.ink2,
              border: `1px solid ${panelTab === 'invariants' ? palette.accentBg : palette.rule}`,
              borderRadius: 6,
              padding: '0 10px',
              fontSize: 12.5,
              fontWeight: 500,
              fontFamily: sansFont,
              cursor: 'pointer',
            }}
          >
            Test cases ({ARENA_SCENARIOS.length})
          </button>
          {!embedded && (
            <button
              type="button"
              onClick={() => setDarkMode((d) => !d)}
              style={{
                height: 30,
                background: 'transparent',
                color: palette.ink2,
                border: `1px solid ${palette.rule}`,
                borderRadius: 6,
                padding: '0 10px',
                fontSize: 12,
                fontFamily: sansFont,
                cursor: 'pointer',
              }}
            >
              {darkMode ? 'Light' : 'Dark'}
            </button>
          )}
        </div>
      </header>

      {panelTab === 'live' ? (
        <div>
          {showServerPicker && (
            <div style={{ display: 'flex', gap: 6, marginBottom: 10, flexWrap: 'wrap', alignItems: 'center' }}>
              <button
                type="button"
                onClick={() => setServerBase(DEFAULT_WORKER_URL)}
                style={{
                  height: 28,
                  background: serverBase === DEFAULT_WORKER_URL ? palette.well : 'transparent',
                  border: `1px solid ${palette.rule}`,
                  borderRadius: 6,
                  padding: '0 9px',
                  fontSize: 12,
                  fontFamily: sansFont,
                  color: palette.ink,
                  cursor: 'pointer',
                }}
              >
                Hosted Worker
              </button>
              <button
                type="button"
                onClick={() => setServerBase(LOCAL_SERVER_URL)}
                style={{
                  height: 28,
                  background: serverBase === LOCAL_SERVER_URL ? palette.well : 'transparent',
                  border: `1px solid ${palette.rule}`,
                  borderRadius: 6,
                  padding: '0 9px',
                  fontSize: 12,
                  fontFamily: sansFont,
                  color: palette.ink,
                  cursor: 'pointer',
                }}
              >
                Local (127.0.0.1:4173)
              </button>
              {embedded && (
                <button
                  type="button"
                  onClick={() => setShowServerPicker(false)}
                  style={{
                    height: 28,
                    background: 'transparent',
                    border: 'none',
                    padding: '0 6px',
                    fontSize: 12,
                    fontFamily: sansFont,
                    color: palette.ink2,
                    cursor: 'pointer',
                  }}
                >
                  Hide
                </button>
              )}
            </div>
          )}
          {inKiroCrew && (
            <p style={{ margin: '0 0 10px', fontSize: 12, lineHeight: 1.5, fontFamily: sansFont, color: palette.ink2 }}>
              Inside Kiro Crew, run <code style={{ fontFamily: monoFont }}>npx cryptgate serve</code> first. The Crew
              dashboard only allows loopback connections, so the hosted Worker is blocked here.
            </p>
          )}

          <div
            style={{
              display: 'flex',
              flexWrap: 'wrap',
              gap: 6,
              marginBottom: 12,
            }}
          >
            {CREW_PRESETS.map((preset) => (
              <button
                key={preset.id}
                type="button"
                onClick={() => selectPreset(preset)}
                style={{
                  height: 30,
                  background: preset.id === presetId ? (darkMode ? palette.well : palette.surface) : palette.paper,
                  color: preset.id === presetId ? palette.ink : palette.ink2,
                  border: `1px solid ${preset.id === presetId ? (darkMode ? palette.ink2 : palette.ink) : palette.rule}`,
                  borderRadius: 6,
                  padding: '0 11px',
                  fontSize: 12,
                  fontWeight: preset.id === presetId ? 600 : 500,
                  fontFamily: sansFont,
                  cursor: 'pointer',
                }}
              >
                {preset.label}
              </button>
            ))}
          </div>

          <div
            style={{
              display: 'grid',
              gridTemplateColumns: showServerPicker
                ? 'repeat(auto-fit, minmax(200px, 1fr))'
                : 'repeat(auto-fit, minmax(220px, 1fr))',
              gap: 8,
              marginBottom: 12,
            }}
          >
            {showServerPicker && (
              <input
                value={serverBase}
                onChange={(e) => setServerBase(e.target.value)}
                placeholder={DEFAULT_WORKER_URL}
                aria-label="CryptGate server URL"
                style={{
                  height: 32,
                  background: palette.surface,
                  border: `1px solid ${palette.rule}`,
                  borderRadius: 6,
                  padding: '0 10px',
                  fontSize: 12.5,
                  fontFamily: monoFont,
                  color: palette.ink,
                }}
              />
            )}
            <input
              value={allowedPaths}
              onChange={(e) => setAllowedPaths(e.target.value)}
              placeholder="/v1/customers/*"
              aria-label="Allowed paths"
              style={{
                height: 32,
                background: palette.surface,
                border: `1px solid ${palette.rule}`,
                borderRadius: 6,
                padding: '0 10px',
                fontSize: 12.5,
                fontFamily: monoFont,
                color: palette.ink,
              }}
            />
            <input
              type="password"
              value={secretValue}
              onChange={(e) => setSecretValue(e.target.value)}
              placeholder={
                activePreset.upstreamKind === 'https-api'
                  ? 'API key (held on server)'
                  : 'Optional key (auto-generated for echo)'
              }
              aria-label="API key"
              style={{
                height: 32,
                background: palette.surface,
                border: `1px solid ${palette.rule}`,
                borderRadius: 6,
                padding: '0 10px',
                fontSize: 12.5,
                fontFamily: secretValue ? monoFont : sansFont,
                color: palette.ink,
              }}
            />
          </div>

          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: 10,
              marginBottom: 12,
              flexWrap: 'wrap',
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
              <button
                type="button"
                disabled={busy}
                onClick={() => void mintCrewGate()}
                style={{
                  height: 32,
                  background: palette.accentBg,
                  color: palette.accentFg,
                  border: `1px solid ${palette.accentBg}`,
                  borderRadius: 6,
                  padding: '0 12px',
                  fontSize: 13,
                  fontWeight: 500,
                  fontFamily: sansFont,
                  cursor: 'pointer',
                }}
              >
                {busy ? 'Creating...' : `Create ${activePreset.label} MCP proxy`}
              </button>
              <span style={{ fontSize: 12, color: palette.ink2, fontFamily: monoFont }}>
                {activePreset.readOnly ? 'read-only' : 'read-write'} ·{' '}
                {activePreset.requireApproval ? 'manual approval' : 'auto'} · 15m TTL
              </span>
            </div>
            {embedded && !showServerPicker && (
              <button
                type="button"
                onClick={() => setShowServerPicker(true)}
                style={{
                  background: 'transparent',
                  border: 'none',
                  padding: 0,
                  fontSize: 11.5,
                  fontFamily: monoFont,
                  color: palette.ink2,
                  cursor: 'pointer',
                  textDecoration: 'underline',
                  textUnderlineOffset: 2,
                }}
              >
                {serverHost} · switch server
              </button>
            )}
          </div>

          {liveStatus && (
            <div
              style={{
                background: palette.paper,
                border: `1px solid ${palette.rule}`,
                borderRadius: 6,
                padding: '8px 10px',
                fontSize: 12,
                color: palette.ink,
                marginBottom: 12,
              }}
            >
              {liveStatus}
            </div>
          )}

          {liveGate && (
            <div
              style={{
                background: palette.paper,
                border: `1px solid ${palette.rule}`,
                borderRadius: 6,
                padding: 12,
              }}
            >
              <div
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  gap: 8,
                  flexWrap: 'wrap',
                  marginBottom: 8,
                }}
              >
                <strong style={{ fontSize: 12.5, fontFamily: monoFont }}>
                  {liveGate.id} ·{' '}
                  {liveGate.revoked ? 'revoked' : liveGate.paused ? 'paused' : 'active'} (
                  {liveGate.callsUsed}/{liveGate.maxCalls} ·{' '}
                  {liveGate.revoked ? '00m 00s' : formatRemaining(liveGate.expiresAt, nowMs)})
                </strong>
                <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                  <button
                    type="button"
                    onClick={() => void copyMcpConfig()}
                    style={{
                      background: palette.surface,
                      color: palette.ink,
                      border: `1px solid ${palette.rule}`,
                      borderRadius: 6,
                      padding: '4px 8px',
                      fontSize: 11.5,
                      cursor: 'pointer',
                    }}
                  >
                    {copiedMcp ? 'Copied' : 'Copy mcp.json'}
                  </button>
                  {!liveGate.revoked && (
                    <>
                      <button
                        type="button"
                        onClick={() => void extendCrewGate()}
                        style={{
                          background: palette.surface,
                          color: palette.ink,
                          border: `1px solid ${palette.rule}`,
                          borderRadius: 6,
                          padding: '4px 8px',
                          fontSize: 11.5,
                          cursor: 'pointer',
                        }}
                      >
                        +15m
                      </button>
                      <button
                        type="button"
                        onClick={() => void togglePauseCrewGate()}
                        style={{
                          background: palette.surface,
                          color: palette.ink,
                          border: `1px solid ${palette.rule}`,
                          borderRadius: 6,
                          padding: '4px 8px',
                          fontSize: 11.5,
                          cursor: 'pointer',
                        }}
                      >
                        {liveGate.paused ? 'Resume' : 'Pause'}
                      </button>
                      <button
                        type="button"
                        onClick={() => void revokeCrewGate()}
                        style={{
                          background: palette.surface,
                          color: palette.danger,
                          border: `1px solid ${palette.danger}`,
                          borderRadius: 6,
                          padding: '4px 8px',
                          fontSize: 11.5,
                          cursor: 'pointer',
                        }}
                      >
                        Revoke
                      </button>
                    </>
                  )}
                </div>
              </div>

              <pre
                style={{
                  margin: '0 0 10px',
                  padding: 10,
                  background: palette.surface,
                  border: `1px solid ${palette.rule}`,
                  borderRadius: 6,
                  fontFamily: monoFont,
                  fontSize: 11.5,
                  color: palette.ink,
                  overflowX: 'auto',
                }}
              >
                {mcpConfigText}
              </pre>

              {liveGate.pendingApprovals.map((ticket) => {
                const secsLeft = ticket.expiresAt
                  ? Math.max(0, Math.ceil((ticket.expiresAt - nowMs) / 1000))
                  : 45;
                return (
                  <div
                    key={ticket.ticketId}
                    style={{
                      border: `1px solid ${palette.warnBorder}`,
                      borderLeft: `3px solid ${palette.warnFg}`,
                      borderRadius: 6,
                      background: palette.warnBg,
                      padding: '10px 12px',
                      marginTop: 8,
                      fontSize: 12,
                    }}
                  >
                    <div
                      style={{
                        display: 'flex',
                        justifyContent: 'space-between',
                        gap: 8,
                        fontWeight: 600,
                        marginBottom: 4,
                        color: palette.warnFg,
                      }}
                    >
                      <span>
                        Approval required: {ticket.method} {ticket.path} ({ticket.reason})
                      </span>
                      <span style={{ fontFamily: monoFont }}>{secsLeft}s left</span>
                    </div>
                    {ticket.bodyPreview && (
                      <div
                        style={{
                          fontFamily: monoFont,
                          fontSize: 11,
                          marginBottom: 8,
                          color: palette.ink,
                        }}
                      >
                        Body: {ticket.bodyPreview}
                      </div>
                    )}
                    <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                      <button
                        type="button"
                        onClick={() => void decideCrewApproval(ticket.ticketId, 'approve')}
                        style={{
                          background: palette.ok,
                          color: '#ffffff',
                          border: `1px solid ${palette.ok}`,
                          borderRadius: 6,
                          padding: '5px 10px',
                          fontSize: 11.5,
                          cursor: 'pointer',
                        }}
                      >
                        Approve once
                      </button>
                      <button
                        type="button"
                        onClick={() => void decideCrewApproval(ticket.ticketId, 'approve-session')}
                        style={{
                          background: palette.surface,
                          color: palette.ink,
                          border: `1px solid ${palette.rule}`,
                          borderRadius: 6,
                          padding: '5px 10px',
                          fontSize: 11.5,
                          cursor: 'pointer',
                        }}
                      >
                        Approve 15m
                      </button>
                      <button
                        type="button"
                        onClick={() => void decideCrewApproval(ticket.ticketId, 'deny')}
                        style={{
                          background: palette.surface,
                          color: palette.danger,
                          border: `1px solid ${palette.danger}`,
                          borderRadius: 6,
                          padding: '5px 10px',
                          fontSize: 11.5,
                          cursor: 'pointer',
                        }}
                      >
                        Deny
                      </button>
                    </div>
                  </div>
                );
              })}

              {liveGate.events.length > 0 && (
                <div
                  style={{
                    marginTop: 10,
                    paddingTop: 10,
                    borderTop: `1px solid ${palette.rule}`,
                    fontFamily: monoFont,
                    fontSize: 11.5,
                  }}
                >
                  <div style={{ fontSize: 11, color: palette.ink2, marginBottom: 6 }}>
                    Recent requests ({liveGate.events.length})
                  </div>
                  {liveGate.events.slice(0, 6).map((evt) => (
                    <div
                      key={evt.id}
                      style={{
                        display: 'flex',
                        justifyContent: 'space-between',
                        gap: 8,
                        padding: '4px 0',
                        borderBottom: `1px solid ${palette.rule}`,
                      }}
                    >
                      <span>
                        {evt.transport === 'MCP' ? '[MCP] ' : ''}
                        {evt.method} {evt.path}
                      </span>
                      <span style={{ color: palette.ink2 }}>
                        {evt.verdict} {evt.httpStatus}
                        {evt.totalRedactions > 0 ? ` · ${evt.totalRedactions} scrubbed` : ''}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      ) : (
        <div>
          <div
            style={{
              display: 'flex',
              justifyContent: 'space-between',
              alignItems: 'center',
              gap: 8,
              marginBottom: 12,
              flexWrap: 'wrap',
            }}
          >
            <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
              {ARENA_SCENARIOS.map((item) => (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => {
                    setSelectedId(item.id);
                    setTick((n) => n + 1);
                  }}
                  style={{
                    background: item.id === scenario.id ? palette.accentBg : palette.paper,
                    color: item.id === scenario.id ? palette.accentFg : palette.ink2,
                    border: `1px solid ${palette.rule}`,
                    borderRadius: 6,
                    padding: '4px 9px',
                    fontSize: 11.5,
                    cursor: 'pointer',
                  }}
                >
                  {item.code}
                </button>
              ))}
            </div>
          </div>

          <div
            style={{
              background: palette.paper,
              border: `1px solid ${palette.rule}`,
              borderRadius: 6,
              padding: 12,
              marginBottom: 12,
            }}
          >
            <div
              style={{
                fontSize: 12,
                fontWeight: 600,
                marginBottom: 4,
                fontFamily: monoFont,
              }}
            >
              {evaluation.verdict} · {evaluation.reasonCode}
            </div>
            <div style={{ fontSize: 12.5, color: palette.ink2 }}>{evaluation.summary}</div>
          </div>

          {evaluation.approvalTicket && evaluation.verdict === 'PENDING_APPROVAL' && (
            <div style={{ display: 'flex', gap: 8 }}>
              <button
                type="button"
                onClick={() => {
                  gate.approveSession(evaluation.approvalTicket!.id);
                  setTick((n) => n + 1);
                }}
                style={{
                  background: palette.ok,
                  color: '#ffffff',
                  border: `1px solid ${palette.ok}`,
                  borderRadius: 6,
                  padding: '6px 12px',
                  fontSize: 12,
                  fontWeight: 500,
                  cursor: 'pointer',
                }}
              >
                Approve 15m
              </button>
              <button
                type="button"
                onClick={() => {
                  gate.banish(evaluation.approvalTicket!.id);
                  setTick((n) => n + 1);
                }}
                style={{
                  background: palette.surface,
                  color: palette.danger,
                  border: `1px solid ${palette.danger}`,
                  borderRadius: 6,
                  padding: '6px 12px',
                  fontSize: 12,
                  fontWeight: 500,
                  cursor: 'pointer',
                }}
              >
                Deny
              </button>
            </div>
          )}
        </div>
      )}
    </section>
  );
}

export default CryptGateCrewPanel;
