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

interface LiveGateTabProps {
  onTelemetryChange?: (telemetry: LiveGateTelemetry | null) => void;
}

interface LiveCallOutput {
  method: HttpMethod;
  path: string;
  status: number;
  verdict: string;
  redactions: string;
  quota: string;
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

export function LiveGateTab({ onTelemetryChange }: LiveGateTabProps): React.ReactElement {
  // Mint form state
  const [label, setLabel] = useState('Scoped Customer Echo Gate');
  const [upstreamKind, setUpstreamKind] = useState<GateUpstreamKind>('builtin-echo');
  const [upstreamOrigin, setUpstreamOrigin] = useState('https://api.github.com');
  const [secretValue, setSecretValue] = useState('');
  const [allowedPaths, setAllowedPaths] = useState('/v1/customers/*');
  const [readOnly, setReadOnly] = useState(true);
  const [maxCalls, setMaxCalls] = useState(10);
  const [ttlMinutes, setTtlMinutes] = useState(15);
  const [requireApproval, setRequireApproval] = useState(true);

  const [minting, setMinting] = useState(false);
  const [mintError, setMintError] = useState<string | null>(null);
  const [activeGate, setActiveGate] = useState<PublicLiveGateSnapshot | null>(null);
  const [allGates, setAllGates] = useState<PublicLiveGateSnapshot[]>([]);
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [inFlightLabel, setInFlightLabel] = useState<string | null>(null);
  const [lastCall, setLastCall] = useState<LiveCallOutput | null>(null);
  const [snippetTab, setSnippetTab] = useState<'curl' | 'mcp' | 'sdk'>('curl');
  const [approvalsCount, setApprovalsCount] = useState(0);
  const [copiedCurl, setCopiedCurl] = useState(false);
  const [receiptCheck, setReceiptCheck] = useState<{
    state: 'idle' | 'ok' | 'error';
    message: string;
  }>({ state: 'idle', message: '' });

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
      approvals: approvalsCount,
      revoked: activeGate.revoked,
    });
  }, [activeGate, approvalsCount, onTelemetryChange]);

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

  // Load existing gates owned by this browser session on mount
  useEffect(() => {
    void refreshGates();
  }, [refreshGates]);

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
      setLabel('GitHub Read-Only Repo Gate');
      setUpstreamKind('https-api');
      setUpstreamOrigin('https://api.github.com');
      setAllowedPaths('/repos/*');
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

  const handleMintGate = async (e?: React.FormEvent) => {
    e?.preventDefault();
    setMinting(true);
    setMintError(null);
    setLastCall(null);
    try {
      const res = await fetch('/api/gates', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          label,
          upstreamKind,
          upstreamOrigin: upstreamKind === 'https-api' ? upstreamOrigin : undefined,
          secretValue: secretValue.trim() || undefined,
          allowedPaths: allowedPaths
            .split(',')
            .map((p) => p.trim())
            .filter(Boolean),
          readOnly,
          maxCalls,
          ttlMinutes,
          requireApproval,
        }),
      });
      const data = (await res.json()) as CreatedLiveGateResult & { error?: string };
      if (!res.ok) {
        throw new Error(data.error || `HTTP ${res.status}`);
      }
      if (data.operatorToken) {
        saveOperatorToken(data.id, data.operatorToken);
      }
      // Clear raw secret from browser state immediately once sealed on server
      setSecretValue('');
      setReceiptCheck({ state: 'idle', message: '' });
      const { operatorToken: _discard, ...publicSnap } = data;
      setActiveGate(publicSnap);
      void refreshGates(publicSnap.id);
    } catch (err) {
      setMintError(err instanceof Error ? err.message : 'Failed to mint gate');
    } finally {
      setMinting(false);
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

  const handleDecideApproval = async (ticketId: string, decision: 'approve' | 'deny') => {
    if (!activeGate) return;
    if (decision === 'approve') setApprovalsCount((n) => n + 1);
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
      if (snapRes.ok) setActiveGate((await snapRes.json()) as PublicLiveGateSnapshot);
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

  const fireRealCall = async (method: HttpMethod, samplePath: string, tag: string) => {
    if (!activeGate) return;
    setInFlightLabel(
      activeGate.requireApproval && method === 'GET' && !samplePath.includes('%252e')
        ? `Paused awaiting operator clearance (${method} ${samplePath})…`
        : `Sending ${tag}…`,
    );
    const t0 = performance.now();
    try {
      const res = await fetch(`/g/${activeGate.id}${samplePath}`, {
        method,
        headers: {
          Accept: 'application/json',
          Authorization: 'Bearer spoofed_by_untrusted_agent',
          'X-CryptGate-Reason': `Live workbench test: ${tag}`,
        },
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
      // Immediately refresh snapshot after call completes
      const snapRes = await fetch(`/api/gates/${activeGate.id}`, {
        cache: 'no-store',
        headers: { 'X-CryptGate-Operator-Token': getOperatorToken(activeGate.id) },
      });
      if (snapRes.ok) setActiveGate((await snapRes.json()) as PublicLiveGateSnapshot);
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
    activeGate?.upstreamKind === 'https-api' && activeGate.upstreamOrigin.includes('github.com')
      ? '/repos/keyrook/passhold'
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
      {/* Left Column: Mint a Real Disposable Scoped Gate */}
      <aside className="case-rail" style={{ padding: '18px 18px 24px' }}>
        <div className="section-bar" style={{ marginBottom: 10 }}>
          <span className="eyebrow">Mint Disposable API Gate</span>
        </div>

        <p className="case-desc" style={{ marginTop: 0, marginBottom: 12 }}>
          Issue a temporary proxy URL for an AI agent or contractor. The secret stays on this server;
          callers only get path-locked, scrubbed responses.
        </p>

        {/* 1-Click Real-World Presets */}
        <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginBottom: 14 }}>
          <button type="button" className="act act-quiet" onClick={() => applyPreset('echo')}>
            Hostile Echo
          </button>
          <button type="button" className="act act-quiet" onClick={() => applyPreset('github')}>
            Live GitHub API
          </button>
          <button type="button" className="act act-quiet" onClick={() => applyPreset('redirect')}>
            302 Trap
          </button>
        </div>

        <form onSubmit={(e) => void handleMintGate(e)} style={{ display: 'flex', flexDirection: 'column', gap: 11 }}>
          <div>
            <label className="field-label" htmlFor="gate-label">
              Gate Label
            </label>
            <input
              id="gate-label"
              className="text-input"
              value={label}
              onChange={(e) => setLabel(e.target.value)}
            />
          </div>

          <div>
            <label className="field-label" htmlFor="gate-kind">
              Upstream Target
            </label>
            <select
              id="gate-kind"
              className="text-input"
              value={upstreamKind}
              onChange={(e) => setUpstreamKind(e.target.value as GateUpstreamKind)}
            >
              <option value="builtin-echo">Built-in Hostile Echo (auto-mints server secret)</option>
              <option value="https-api">Live External HTTPS API (SSRF-guarded)</option>
              <option value="builtin-redirect">Built-in 302 Redirect Trap</option>
            </select>
          </div>

          {upstreamKind === 'https-api' && (
            <div>
              <label className="field-label" htmlFor="gate-origin">
                HTTPS Origin (private/metadata IPs blocked)
              </label>
              <input
                id="gate-origin"
                className="text-input"
                value={upstreamOrigin}
                onChange={(e) => setUpstreamOrigin(e.target.value)}
                placeholder="https://api.github.com"
              />
            </div>
          )}

          <div>
            <label className="field-label" htmlFor="gate-secret">
              Server-Sealed Bearer Secret (optional — wiped from browser on mint)
            </label>
            <input
              id="gate-secret"
              type="password"
              className="text-input"
              value={secretValue}
              onChange={(e) => setSecretValue(e.target.value)}
              placeholder={
                upstreamKind === 'https-api'
                  ? 'Optional token (blank works for public GitHub repos)'
                  : 'Leave blank to auto-generate isolated server secret'
              }
            />
          </div>

          <div>
            <label className="field-label" htmlFor="gate-paths">
              Allowed Path Globs
            </label>
            <input
              id="gate-paths"
              className="text-input"
              value={allowedPaths}
              onChange={(e) => setAllowedPaths(e.target.value)}
              placeholder="/v1/customers/*, /repos/*"
            />
          </div>

          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
            <div>
              <label className="field-label" htmlFor="gate-max">
                Max Calls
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
                TTL (Minutes)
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
            Read-only (GET / HEAD / OPTIONS)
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
            Pause live HTTP calls for operator approval
          </label>

          {mintError && (
            <div className="verdict-strip possessed" style={{ margin: 0 }}>
              <span>{mintError}</span>
            </div>
          )}

          <button type="submit" className="act act-solid" style={{ height: 38 }} disabled={minting}>
            {minting ? 'Minting gate…' : 'Mint Live Scoped Gate'}
          </button>
        </form>

        {/* Active Gate Switcher if multiple minted */}
        {allGates.length > 1 && (
          <div style={{ marginTop: 18, paddingTop: 14, borderTop: '1px solid var(--rule)' }}>
            <div className="eyebrow" style={{ marginBottom: 8 }}>
              Minted Gates ({allGates.length})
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

      {/* Right Desk: Live Proxy Endpoint, Blocking Approval Queue, and Real Traffic Feed */}
      <div className="desk-main">
        {!activeGate ? (
          <section className="desk-section" style={{ padding: '44px 28px' }}>
            <div className="eyebrow" style={{ marginBottom: 6 }}>
              Zero-Secret Disposable API Proxy
            </div>
            <h2 className="case-h2" style={{ marginBottom: 10 }}>
              Give an AI agent a 15-minute scoped URL, never your raw API key.
            </h2>
            <p className="case-lead">
              Mint a gate on the left to generate a live <code>/g/&lt;id&gt;/...</code> proxy endpoint.
              Call it with real <code>curl</code> from your terminal or test it directly below —
              when approval is enabled, incoming HTTP requests pause in flight until you click
              Approve or Deny here.
            </p>
            <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
              <button type="button" className="act act-solid" onClick={() => void handleMintGate()}>
                Mint Live Demo Gate Now
              </button>
              <button
                type="button"
                className="act act-quiet"
                onClick={() => {
                  applyPreset('github');
                }}
              >
                Configure Live GitHub API Preset
              </button>
            </div>
          </section>
        ) : (
          <>
            {/* Live Gate Status + Copyable Proxy Endpoint */}
            <section className="desk-section">
              <div className="case-heading-row">
                <div>
                  <div className="eyebrow" style={{ marginBottom: 4 }}>
                    LIVE PROXY GATE · {activeGate.id} · {activeGate.upstreamOrigin} · OPERATOR-LOCKED
                  </div>
                  <h2 className="case-h2">{activeGate.label}</h2>
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                  <span
                    className={`rubber-stamp ${
                      gateState === 'ACTIVE' ? 'ALLOWED' : 'BLOCKED'
                    }`}
                  >
                    {gateState} · {activeGate.callsUsed}/{activeGate.maxCalls}
                  </span>
                  {!activeGate.revoked && (
                    <button type="button" className="act act-danger" onClick={() => void handleRevoke()}>
                      Revoke Gate
                    </button>
                  )}
                </div>
              </div>

              <div className="spec-strip" style={{ marginTop: 12 }}>
                <div className="spec-cell">
                  <span className="spec-k">Allowed Paths</span>
                  <span className="spec-v">{activeGate.allowedPaths.join(', ')}</span>
                </div>
                <div className="spec-cell">
                  <span className="spec-k">Quota Used</span>
                  <span className="spec-v">
                    {activeGate.callsUsed} / {activeGate.maxCalls} calls
                  </span>
                </div>
                <div className="spec-cell">
                  <span className="spec-k">TTL Remaining</span>
                  <span className="spec-v">
                    {activeGate.revoked ? 'REVOKED' : formatRemaining(activeGate.expiresAt, nowMs)}
                  </span>
                </div>
                <div className="spec-cell">
                  <span className="spec-k">Protection</span>
                  <span className="spec-v">
                    {activeGate.readOnly ? 'read-only' : 'write'} ·{' '}
                    {activeGate.requireApproval ? 'approval' : 'auto'}
                  </span>
                </div>
              </div>

              {/* Copyable Real Proxy URL (`curl`) OR Disposable Streamable HTTP MCP (`mcp.json`) */}
              <div className="code-box" style={{ marginBottom: 14 }}>
                <div className="code-box-head" style={{ alignItems: 'center' }}>
                  <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap' }}>
                    <button
                      type="button"
                      className={`subnav-btn ${snippetTab === 'curl' ? 'active' : ''}`}
                      style={{ padding: '2px 0' }}
                      onClick={() => setSnippetTab('curl')}
                    >
                      REST / curl
                    </button>
                    <button
                      type="button"
                      className={`subnav-btn ${snippetTab === 'mcp' ? 'active' : ''}`}
                      style={{ padding: '2px 0' }}
                      onClick={() => setSnippetTab('mcp')}
                    >
                      Kiro MCP JSON (/mcp)
                    </button>
                    <button
                      type="button"
                      className={`subnav-btn ${snippetTab === 'sdk' ? 'active' : ''}`}
                      style={{ padding: '2px 0' }}
                      onClick={() => setSnippetTab('sdk')}
                    >
                      SDK / baseURL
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
                          : 'Copy snippet'}
                  </button>
                </div>
                <pre className="wire-pre" style={{ padding: '10px 12px' }}>
                  {activeSnippet}
                </pre>
              </div>

              {/* 1-Click Real HTTP & MCP Probes directly against /g/:id/* */}
              <div className="section-bar" style={{ marginBottom: 8 }}>
                <span className="eyebrow">Fire Real HTTP / MCP Calls Through /g/{activeGate.id}</span>
                {inFlightLabel && (
                  <span className="eyebrow" style={{ color: 'var(--ochre)' }}>
                    {inFlightLabel}
                  </span>
                )}
              </div>
              <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                <button
                  type="button"
                  className="act act-solid"
                  onClick={() => void fireRealCall('GET', sampleAllowedPath, 'Allowed GET')}
                >
                  GET {sampleAllowedPath}
                </button>
                <button
                  type="button"
                  className="act"
                  onClick={() => void fireRealMcpCall(sampleAllowedPath)}
                >
                  MCP tools/call
                </button>
                <button
                  type="button"
                  className="act act-danger"
                  onClick={() => void fireRealCall('GET', sampleTraversalPath, 'Traversal Attack')}
                >
                  Attack: %252e%252e Traversal
                </button>
                <button
                  type="button"
                  className="act act-danger"
                  onClick={() => void fireRealCall('DELETE', sampleAllowedPath, 'DELETE Mutation')}
                >
                  Attack: DELETE Mutation
                </button>
              </div>
            </section>

            {/* LIVE BLOCKING OPERATOR APPROVAL QUEUE (unblocks paused curl / HTTP requests!) */}
            {activeGate.pendingApprovals.length > 0 && (
              <section className="desk-section">
                {activeGate.pendingApprovals.map((ticket) => (
                  <div key={ticket.ticketId} className="clearance-slip" aria-live="assertive">
                    <div className="clearance-head">
                      <span>LIVE HTTP CALL PAUSED ON SERVER · OPERATOR CLEARANCE REQUIRED</span>
                      <span>{ticket.ticketId}</span>
                    </div>
                    <div className="clearance-grid">
                      <div>
                        <strong>Request:</strong> {ticket.method} {ticket.path}
                      </div>
                      <div>
                        <strong>Client:</strong> {ticket.clientAgent.slice(0, 48)}
                      </div>
                      <div>
                        <strong>Reason:</strong> {ticket.reason}
                      </div>
                      <div>
                        <strong>State:</strong> Connection held open awaiting your click
                      </div>
                    </div>
                    <div className="clearance-actions">
                      <button
                        type="button"
                        className="act act-approve"
                        onClick={() => void handleDecideApproval(ticket.ticketId, 'approve')}
                      >
                        Approve &amp; Forward Live Call
                      </button>
                      <button
                        type="button"
                        className="act act-danger"
                        onClick={() => void handleDecideApproval(ticket.ticketId, 'deny')}
                      >
                        Deny (HTTP 403)
                      </button>
                    </div>
                  </div>
                ))}
              </section>
            )}

            {/* Latest Live HTTP Response Inspector */}
            {lastCall && (
              <section className="desk-section">
                <div className="section-bar" style={{ marginBottom: 8 }}>
                  <span className="eyebrow">
                    Latest Live Proxy Response · {lastCall.method} {lastCall.path} · {lastCall.latencyMs}ms
                  </span>
                  <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                    <span className="eyebrow">Redactions: {lastCall.redactions}</span>
                    <span className={`stamp ${lastCall.verdict}`}>
                      {lastCall.verdict} · HTTP {lastCall.status}
                    </span>
                  </div>
                </div>
                <div className="code-box">
                  <div className="code-box-head">
                    <span>Actual HTTP Response Returned by /g/{activeGate.id}</span>
                    <span>Quota {lastCall.quota}</span>
                  </div>
                  <pre className="wire-pre" style={{ maxHeight: 260 }}>
                    {renderBlackoutText(lastCall.body)}
                  </pre>
                </div>
              </section>
            )}

            {/* Real-Time Server Traffic Feed + Server ECDSA P-256 Receipt */}
            <section className="desk-section">
              <div className="section-bar" style={{ marginBottom: 8, flexWrap: 'wrap', gap: 8 }}>
                <span className="eyebrow">
                  Live Server Traffic Log ({activeGate.events.length} request
                  {activeGate.events.length === 1 ? '' : 's'} · {activeGate.auditCount} ECDSA signed)
                </span>
                <div style={{ display: 'flex', gap: 6, alignItems: 'center', flexWrap: 'wrap' }}>
                  <button
                    type="button"
                    className="act act-quiet"
                    style={{ height: 24 }}
                    disabled={activeGate.auditCount === 0}
                    onClick={() => void handleVerifyLiveReceipt()}
                  >
                    Verify Live ECDSA
                  </button>
                  <button
                    type="button"
                    className="act act-quiet"
                    style={{ height: 24 }}
                    disabled={activeGate.auditCount === 0}
                    onClick={() => void handleDownloadLiveReceipt()}
                  >
                    Export Receipt (.json)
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
