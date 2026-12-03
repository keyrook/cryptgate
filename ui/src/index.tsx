import React, { useMemo, useState } from 'react';
import {
  ARENA_SCENARIOS,
  ApprovalGate,
  evaluateZeroSecretGate,
  type CreatedLiveGateResult,
  type GateEvaluation,
  type PublicLiveGateSnapshot,
} from '@cryptgate/engine';

const DEFAULT_WORKER_URL = 'https://cryptgate.keyrook-labs.workers.dev';
const LOCAL_SERVER_URL = 'http://127.0.0.1:4173';

/**
 * Kiro Crew UI extension panel mounted at `/apps/cryptgate` (declared in root `app.json`).
 * Supports:
 *   1. Live MCP proxy: create, poll, approve/deny (with body preview), and revoke `/g/:id/mcp`
 *      against either the hosted Cloudflare Worker or local `cryptgate serve`.
 *   2. Test cases: offline check of ATK-01..ATK-07.
 */
export function CryptGateCrewPanel(): React.ReactElement {
  const [panelTab, setPanelTab] = useState<'live' | 'invariants'>('live');
  const [serverBase, setServerBase] = useState(DEFAULT_WORKER_URL);
  const [liveGate, setLiveGate] = useState<PublicLiveGateSnapshot | null>(null);
  const [operatorToken, setOperatorToken] = useState('');
  const [liveStatus, setLiveStatus] = useState<string>('');
  const [busy, setBusy] = useState(false);

  const gate = useMemo(() => new ApprovalGate(), []);
  const [selectedId, setSelectedId] = useState(ARENA_SCENARIOS[4]!.id);
  const [tick, setTick] = useState(0);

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

  const mintCrewGate = async () => {
    setBusy(true);
    setLiveStatus('');
    try {
      const res = await fetch(`${cleanBase}/api/gates`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          label: 'Kiro Crew MCP proxy',
          upstreamKind: 'builtin-echo',
          allowedPaths: ['/v1/customers/*'],
          readOnly: true,
          maxCalls: 10,
          ttlMinutes: 15,
          requireApproval: true,
        }),
      });
      const data = (await res.json()) as CreatedLiveGateResult & { error?: string };
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      setOperatorToken(data.operatorToken);
      const { operatorToken: _op, ...snap } = data;
      setLiveGate(snap);
      setLiveStatus(`Created ${snap.id} · MCP ready at ${cleanBase}/g/${snap.id}/mcp`);
    } catch (err) {
      setLiveStatus(
        `Could not reach ${cleanBase}/api/gates (${err instanceof Error ? err.message : 'offline'}). Run \`cryptgate serve\` or switch to the hosted Worker URL.`,
      );
    } finally {
      setBusy(false);
    }
  };

  const pollCrewGate = async () => {
    if (!liveGate || !operatorToken) return;
    const res = await fetch(`${cleanBase}/api/gates/${liveGate.id}`, {
      headers: { 'X-CryptGate-Operator-Token': operatorToken },
    });
    if (res.ok) setLiveGate((await res.json()) as PublicLiveGateSnapshot);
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

  return (
    <section
      style={{
        background: '#ffffff',
        color: '#1f2328',
        border: '1px solid #d0d7de',
        borderRadius: 8,
        padding: 18,
        fontFamily: 'Inter, -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif',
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
          borderBottom: '1px solid #d0d7de',
        }}
      >
        <div>
          <strong style={{ fontSize: 15 }}>CryptGate · Kiro Crew</strong>
          <div style={{ fontSize: 12, color: '#59636e' }}>
            Scoped temporary API proxies &amp; Streamable HTTP MCP endpoints
          </div>
        </div>
        <div style={{ display: 'flex', gap: 6 }}>
          <button
            type="button"
            onClick={() => setPanelTab('live')}
            style={{
              background: panelTab === 'live' ? '#1f2328' : '#f6f8fa',
              color: panelTab === 'live' ? '#ffffff' : '#59636e',
              border: '1px solid #d0d7de',
              borderRadius: 6,
              padding: '5px 10px',
              fontSize: 12,
              fontWeight: 500,
              cursor: 'pointer',
            }}
          >
            Live proxy
          </button>
          <button
            type="button"
            onClick={() => setPanelTab('invariants')}
            style={{
              background: panelTab === 'invariants' ? '#1f2328' : '#f6f8fa',
              color: panelTab === 'invariants' ? '#ffffff' : '#59636e',
              border: '1px solid #d0d7de',
              borderRadius: 6,
              padding: '5px 10px',
              fontSize: 12,
              fontWeight: 500,
              cursor: 'pointer',
            }}
          >
            Test cases ({ARENA_SCENARIOS.length})
          </button>
        </div>
      </header>

      {panelTab === 'live' ? (
        <div>
          <div style={{ display: 'flex', gap: 6, marginBottom: 8, flexWrap: 'wrap' }}>
            <button
              type="button"
              onClick={() => setServerBase(DEFAULT_WORKER_URL)}
              style={{
                background: serverBase === DEFAULT_WORKER_URL ? '#eaeef2' : 'transparent',
                border: '1px solid #d0d7de',
                borderRadius: 6,
                padding: '3px 8px',
                fontSize: 11.5,
                color: '#1f2328',
                cursor: 'pointer',
              }}
            >
              Hosted Worker
            </button>
            <button
              type="button"
              onClick={() => setServerBase(LOCAL_SERVER_URL)}
              style={{
                background: serverBase === LOCAL_SERVER_URL ? '#eaeef2' : 'transparent',
                border: '1px solid #d0d7de',
                borderRadius: 6,
                padding: '3px 8px',
                fontSize: 11.5,
                color: '#1f2328',
                cursor: 'pointer',
              }}
            >
              Local (127.0.0.1:4173)
            </button>
          </div>

          <div style={{ display: 'flex', gap: 8, marginBottom: 12, flexWrap: 'wrap' }}>
            <input
              value={serverBase}
              onChange={(e) => setServerBase(e.target.value)}
              placeholder={DEFAULT_WORKER_URL}
              style={{
                flex: 1,
                minWidth: 220,
                background: '#f6f8fa',
                border: '1px solid #d0d7de',
                borderRadius: 6,
                padding: '6px 10px',
                fontSize: 12,
                fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace',
                color: '#1f2328',
              }}
            />
            <button
              type="button"
              disabled={busy}
              onClick={() => void mintCrewGate()}
              style={{
                background: '#1f2328',
                color: '#ffffff',
                border: '1px solid #1f2328',
                borderRadius: 6,
                padding: '6px 12px',
                fontSize: 12,
                fontWeight: 500,
                cursor: 'pointer',
              }}
            >
              {busy ? 'Creating...' : 'Create MCP proxy'}
            </button>
          </div>

          {liveStatus && (
            <div
              style={{
                background: '#f6f8fa',
                border: '1px solid #d0d7de',
                borderRadius: 6,
                padding: '8px 10px',
                fontSize: 12,
                color: '#1f2328',
                marginBottom: 12,
              }}
            >
              {liveStatus}
            </div>
          )}

          {liveGate && (
            <div
              style={{
                background: '#f6f8fa',
                border: '1px solid #d0d7de',
                borderRadius: 6,
                padding: 12,
              }}
            >
              <div
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  marginBottom: 8,
                }}
              >
                <strong
                  style={{
                    fontSize: 12.5,
                    fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace',
                  }}
                >
                  {liveGate.id} ·{' '}
                  {liveGate.revoked ? 'revoked' : liveGate.paused ? 'paused' : 'active'} (
                  {liveGate.callsUsed}/{liveGate.maxCalls})
                </strong>
                <div style={{ display: 'flex', gap: 6 }}>
                  <button
                    type="button"
                    onClick={() => void pollCrewGate()}
                    style={{
                      background: '#ffffff',
                      border: '1px solid #d0d7de',
                      borderRadius: 6,
                      padding: '4px 8px',
                      fontSize: 11.5,
                      cursor: 'pointer',
                    }}
                  >
                    Refresh
                  </button>
                  {!liveGate.revoked && (
                    <button
                      type="button"
                      onClick={() => void togglePauseCrewGate()}
                      style={{
                        background: '#ffffff',
                        color: '#1f2328',
                        border: '1px solid #d0d7de',
                        borderRadius: 6,
                        padding: '4px 8px',
                        fontSize: 11.5,
                        cursor: 'pointer',
                      }}
                    >
                      {liveGate.paused ? 'Resume' : 'Pause'}
                    </button>
                  )}
                  {!liveGate.revoked && (
                    <button
                      type="button"
                      onClick={() => void revokeCrewGate()}
                      style={{
                        background: '#ffffff',
                        color: '#cf222e',
                        border: '1px solid #cf222e',
                        borderRadius: 6,
                        padding: '4px 8px',
                        fontSize: 11.5,
                        cursor: 'pointer',
                      }}
                    >
                      Revoke
                    </button>
                  )}
                </div>
              </div>

              <pre
                style={{
                  margin: '0 0 10px',
                  padding: 10,
                  background: '#ffffff',
                  border: '1px solid #d0d7de',
                  borderRadius: 6,
                  fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace',
                  fontSize: 11.5,
                  overflowX: 'auto',
                }}
              >
                {JSON.stringify(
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
                )}
              </pre>

              {liveGate.pendingApprovals.map((ticket) => (
                <div
                  key={ticket.ticketId}
                  style={{
                    border: '1px solid rgba(154, 103, 0, 0.35)',
                    borderRadius: 6,
                    background: '#fff8c5',
                    padding: 10,
                    marginTop: 8,
                    fontSize: 12,
                  }}
                >
                  <div style={{ fontWeight: 600, marginBottom: 4 }}>
                    Approval required: {ticket.method} {ticket.path} ({ticket.reason})
                  </div>
                  {ticket.bodyPreview && (
                    <div
                      style={{
                        fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace',
                        fontSize: 11,
                        marginBottom: 8,
                        color: '#1f2328',
                      }}
                    >
                      Body: {ticket.bodyPreview}
                    </div>
                  )}
                  <div style={{ display: 'flex', gap: 6 }}>
                    <button
                      type="button"
                      onClick={() => void decideCrewApproval(ticket.ticketId, 'approve')}
                      style={{
                        background: '#1a7f37',
                        color: '#ffffff',
                        border: '1px solid #1a7f37',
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
                        background: '#ffffff',
                        color: '#1f2328',
                        border: '1px solid #d0d7de',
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
                        background: '#ffffff',
                        color: '#cf222e',
                        border: '1px solid #cf222e',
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
              ))}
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
                    background: item.id === scenario.id ? '#1f2328' : '#f6f8fa',
                    color: item.id === scenario.id ? '#ffffff' : '#59636e',
                    border: '1px solid #d0d7de',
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
              background: '#f6f8fa',
              border: '1px solid #d0d7de',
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
                fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace',
              }}
            >
              {evaluation.verdict} · {evaluation.reasonCode}
            </div>
            <div style={{ fontSize: 12.5, color: '#59636e' }}>{evaluation.summary}</div>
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
                  background: '#1a7f37',
                  color: '#ffffff',
                  border: '1px solid #1a7f37',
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
                  background: '#ffffff',
                  color: '#cf222e',
                  border: '1px solid #cf222e',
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
