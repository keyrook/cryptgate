import React, { useMemo, useState } from 'react';
import {
  ARENA_SCENARIOS,
  ApprovalGate,
  evaluateZeroSecretGate,
  type CreatedLiveGateResult,
  type GateEvaluation,
  type PublicLiveGateSnapshot,
} from '@cryptgate/engine';

/**
 * Kiro Crew UI extension panel mounted at `/apps/cryptgate` (declared in root `app.json`).
 * Supports two modes in CryptGate's Declassified Archival Grid:
 *   1. Live Gate: mint disposable `/g/:id/mcp` & `/g/:id/*` gates against a CryptGate host
 *      (local `cryptgate serve` or Cloudflare Worker) with operator-token auth and live approvals.
 *   2. Invariant Lab: offline verification of ATK-01..ATK-07 and Stop-All kill-switch.
 */
export function CryptGateCrewPanel(): React.ReactElement {
  const [panelTab, setPanelTab] = useState<'live' | 'invariants'>('live');
  const [serverBase, setServerBase] = useState('http://127.0.0.1:4173');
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
          label: 'Kiro Crew Disposable MCP Gate',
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
      setLiveStatus(`Minted ${snap.id} · MCP ready at ${cleanBase}/g/${snap.id}/mcp`);
    } catch (err) {
      setLiveStatus(
        `Could not reach ${cleanBase}/api/gates (${err instanceof Error ? err.message : 'offline'}). Run \`cryptgate serve\` or point to your deployed Worker URL.`,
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

  const decideCrewApproval = async (ticketId: string, decision: 'approve' | 'deny') => {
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
        background: '#f4efe6',
        color: '#171614',
        border: '1px solid #cfc7b8',
        borderTop: '2px solid #171614',
        padding: 18,
        fontFamily: 'IBM Plex Mono, ui-monospace, SFMono-Regular, Menlo, monospace',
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
          borderBottom: '1px solid #cfc7b8',
        }}
      >
        <div>
          <strong style={{ fontSize: 15, letterSpacing: '0.02em' }}>CryptGate · Kiro Crew</strong>
          <div style={{ fontSize: 11, color: '#7d776c', textTransform: 'uppercase' }}>
            Disposable Scoped MCP &amp; Zero-Secret Containment Panel
          </div>
        </div>
        <div style={{ display: 'flex', gap: 6 }}>
          <button
            type="button"
            onClick={() => setPanelTab('live')}
            style={{
              background: panelTab === 'live' ? '#171614' : '#fbf8f2',
              color: panelTab === 'live' ? '#f4efe6' : '#4c4841',
              border: '1px solid #cfc7b8',
              borderRadius: 2,
              padding: '5px 10px',
              fontSize: 11,
              cursor: 'pointer',
            }}
          >
            Live MCP Gate
          </button>
          <button
            type="button"
            onClick={() => setPanelTab('invariants')}
            style={{
              background: panelTab === 'invariants' ? '#171614' : '#fbf8f2',
              color: panelTab === 'invariants' ? '#f4efe6' : '#4c4841',
              border: '1px solid #cfc7b8',
              borderRadius: 2,
              padding: '5px 10px',
              fontSize: 11,
              cursor: 'pointer',
            }}
          >
            Invariants ({ARENA_SCENARIOS.length})
          </button>
        </div>
      </header>

      {panelTab === 'live' ? (
        <div>
          <div style={{ display: 'flex', gap: 8, marginBottom: 12, flexWrap: 'wrap' }}>
            <input
              value={serverBase}
              onChange={(e) => setServerBase(e.target.value)}
              placeholder="http://127.0.0.1:4173"
              style={{
                flex: 1,
                minWidth: 220,
                background: '#fbf8f2',
                border: '1px solid #cfc7b8',
                padding: '6px 10px',
                fontSize: 12,
                fontFamily: 'inherit',
                color: '#171614',
              }}
            />
            <button
              type="button"
              disabled={busy}
              onClick={() => void mintCrewGate()}
              style={{
                background: '#171614',
                color: '#f4efe6',
                border: '1px solid #171614',
                borderRadius: 2,
                padding: '6px 12px',
                fontSize: 11.5,
                fontWeight: 600,
                cursor: 'pointer',
              }}
            >
              {busy ? 'Minting…' : 'Mint Crew MCP Gate'}
            </button>
          </div>

          {liveStatus && (
            <div
              style={{
                background: '#fbf8f2',
                border: '1px solid #cfc7b8',
                borderLeft: '3px solid #1c6b42',
                padding: '8px 10px',
                fontSize: 11.5,
                marginBottom: 12,
              }}
            >
              {liveStatus}
            </div>
          )}

          {liveGate && (
            <div style={{ background: '#fbf8f2', border: '1px solid #cfc7b8', padding: 12 }}>
              <div
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  marginBottom: 8,
                }}
              >
                <strong style={{ fontSize: 12.5 }}>
                  {liveGate.id} · {liveGate.revoked ? 'REVOKED' : 'ACTIVE'} ({liveGate.callsUsed}/
                  {liveGate.maxCalls})
                </strong>
                <div style={{ display: 'flex', gap: 6 }}>
                  <button
                    type="button"
                    onClick={() => void pollCrewGate()}
                    style={{
                      background: 'transparent',
                      border: '1px solid #cfc7b8',
                      padding: '4px 8px',
                      fontSize: 11,
                      cursor: 'pointer',
                    }}
                  >
                    Refresh
                  </button>
                  {!liveGate.revoked && (
                    <button
                      type="button"
                      onClick={() => void revokeCrewGate()}
                      style={{
                        background: 'transparent',
                        color: '#c22e22',
                        border: '1px solid #c22e22',
                        padding: '4px 8px',
                        fontSize: 11,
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
                  padding: 8,
                  background: '#f4efe6',
                  border: '1px solid #cfc7b8',
                  fontSize: 11,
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
                    border: '1px solid #9f670a',
                    background: '#fff8ea',
                    padding: 10,
                    marginTop: 8,
                    fontSize: 11.5,
                  }}
                >
                  <div style={{ fontWeight: 600, marginBottom: 6 }}>
                    PAUSED · {ticket.method} {ticket.path} ({ticket.reason})
                  </div>
                  <div style={{ display: 'flex', gap: 8 }}>
                    <button
                      type="button"
                      onClick={() => void decideCrewApproval(ticket.ticketId, 'approve')}
                      style={{
                        background: '#1c6b42',
                        color: '#ffffff',
                        border: '1px solid #1c6b42',
                        padding: '5px 10px',
                        fontSize: 11,
                        cursor: 'pointer',
                      }}
                    >
                      Approve
                    </button>
                    <button
                      type="button"
                      onClick={() => void decideCrewApproval(ticket.ticketId, 'deny')}
                      style={{
                        background: 'transparent',
                        color: '#c22e22',
                        border: '1px solid #c22e22',
                        padding: '5px 10px',
                        fontSize: 11,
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
                    background: item.id === scenario.id ? '#171614' : '#fbf8f2',
                    color: item.id === scenario.id ? '#f4efe6' : '#4c4841',
                    border: '1px solid #cfc7b8',
                    borderRadius: 2,
                    padding: '4px 9px',
                    fontSize: 11,
                    cursor: 'pointer',
                  }}
                >
                  {item.code}
                </button>
              ))}
            </div>
            <button
              type="button"
              onClick={() => {
                if (gate.isKilled()) gate.releaseKillSwitch();
                else gate.triggerKillSwitch();
                setTick((n) => n + 1);
              }}
              style={{
                background: gate.isKilled() ? '#c22e22' : 'transparent',
                color: gate.isKilled() ? '#ffffff' : '#c22e22',
                border: '1px solid #c22e22',
                borderRadius: 2,
                padding: '5px 11px',
                fontSize: 11,
                fontWeight: 600,
                cursor: 'pointer',
              }}
            >
              {gate.isKilled() ? 'RELEASE STOP-ALL' : 'STOP-ALL'}
            </button>
          </div>

          <div
            style={{
              background: '#fbf8f2',
              border: '1px solid #cfc7b8',
              borderLeft: `3px solid ${
                evaluation.verdict === 'BLOCKED'
                  ? '#c22e22'
                  : evaluation.verdict === 'PENDING_APPROVAL'
                    ? '#9f670a'
                    : '#1c6b42'
              }`,
              padding: 12,
              marginBottom: 12,
            }}
          >
            <div style={{ fontSize: 11, fontWeight: 600, marginBottom: 4 }}>
              {evaluation.verdict} · {evaluation.reasonCode}
            </div>
            <div style={{ fontSize: 12.5, color: '#4c4841' }}>{evaluation.summary}</div>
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
                  background: '#1c6b42',
                  color: '#ffffff',
                  border: '1px solid #1c6b42',
                  borderRadius: 2,
                  padding: '6px 12px',
                  fontSize: 11.5,
                  fontWeight: 600,
                  cursor: 'pointer',
                }}
              >
                Approve 15m session
              </button>
              <button
                type="button"
                onClick={() => {
                  gate.banish(evaluation.approvalTicket!.id);
                  setTick((n) => n + 1);
                }}
                style={{
                  background: 'transparent',
                  color: '#c22e22',
                  border: '1px solid #c22e22',
                  borderRadius: 2,
                  padding: '6px 12px',
                  fontSize: 11.5,
                  fontWeight: 600,
                  cursor: 'pointer',
                }}
              >
                Deny request
              </button>
            </div>
          )}
        </div>
      )}
    </section>
  );
}

export default CryptGateCrewPanel;
