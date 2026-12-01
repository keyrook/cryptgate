import React, { useMemo, useState } from 'react';
import {
  ARENA_SCENARIOS,
  ApprovalGate,
  evaluateZeroSecretGate,
  type GateEvaluation,
} from '@cryptgate/engine';

/**
 * Lightweight Kiro Crew UI extension panel mounted at `/apps/cryptgate`
 * as declared in root `app.json`. Styled in CryptGate's Declassified Archival Grid.
 */
export function CryptGateCrewPanel(): React.ReactElement {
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
          paddingBottom: 12,
          marginBottom: 14,
          borderBottom: '1px solid #cfc7b8',
        }}
      >
        <div>
          <strong style={{ fontSize: 15, letterSpacing: '0.02em' }}>CryptGate · Kiro Crew</strong>
          <div style={{ fontSize: 11, color: '#7d776c', textTransform: 'uppercase' }}>
            Zero-Secret MCP &amp; Proxy Containment Panel
          </div>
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
      </header>

      <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginBottom: 14 }}>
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
    </section>
  );
}

export default CryptGateCrewPanel;
