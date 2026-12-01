import React, { useMemo, useState } from 'react';
import {
  buildMcpTrace,
  type ApprovalMode,
  type ArenaScenario,
  type GateEvaluation,
  type GateStage,
  type GrantPolicy,
  type HttpMethod,
} from '@cryptgate/engine';
import { TotpRingCard } from './TotpRingCard.js';

interface ArenaTabProps {
  scenarios: ArenaScenario[];
  selectedId: string;
  onSelect: (id: string) => void;
  activeGrant: GrantPolicy;
  onUpdateGrant: (patch: Partial<GrantPolicy>) => void;
  onResetGrant: () => void;
  isGrantModified: boolean;
  evaluation: GateEvaluation;
  customUrl: string;
  customMethod: HttpMethod;
  onChangeCustomUrl: (url: string) => void;
  onChangeCustomMethod: (method: HttpMethod) => void;
  onResetCustom: () => void;
  onApproveOnce: (ticketId: string) => void;
  onApproveSession: (ticketId: string) => void;
  onBanish: (ticketId: string) => void;
  onRunGauntlet: () => void;
  isGauntletRunning: boolean;
  gauntletResults: Record<string, GateEvaluation['verdict']>;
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

function stageLabel(status: GateStage['status']): string {
  switch (status) {
    case 'pass':
      return 'PASS';
    case 'block':
      return 'HALT';
    case 'pending':
      return 'WAIT';
    case 'scrubbed':
      return 'SCRUB';
    default:
      return 'SKIP';
  }
}

const HTTP_METHODS: HttpMethod[] = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD'];
const APPROVAL_MODES: ApprovalMode[] = ['none', 'per-use', 'session'];

export function ArenaTab({
  scenarios,
  selectedId,
  onSelect,
  activeGrant,
  onUpdateGrant,
  onResetGrant,
  isGrantModified,
  evaluation,
  customUrl,
  customMethod,
  onChangeCustomUrl,
  onChangeCustomMethod,
  onResetCustom,
  onApproveOnce,
  onApproveSession,
  onBanish,
  onRunGauntlet,
  isGauntletRunning,
  gauntletResults,
}: ArenaTabProps): React.ReactElement {
  const [revealUpstream, setRevealUpstream] = useState(true);
  const [diffMode, setDiffMode] = useState<'wire' | 'mcp'>('wire');
  const [editingPolicy, setEditingPolicy] = useState(false);
  const [copiedLink, setCopiedLink] = useState(false);
  const [liveTotpCode, setLiveTotpCode] = useState<string>('------');

  const scenario = useMemo(
    () => scenarios.find((s) => s.id === selectedId) ?? scenarios[0]!,
    [scenarios, selectedId],
  );

  const substituteLiveTotp = (body: string) =>
    body.replace(/LIVE_RFC6238_CODE/g, liveTotpCode);

  const isModified =
    customUrl !== scenario.request.url || customMethod !== scenario.request.method;

  const showLiveTotp =
    activeGrant.injection.type === 'totp-ephemeral' &&
    (evaluation.verdict === 'ALLOWED' || evaluation.verdict === 'REDACTED');

  const mcpTrace = useMemo(
    () =>
      buildMcpTrace(
        {
          ...scenario.request,
          url: customUrl,
          method: customMethod,
        },
        activeGrant,
        evaluation,
      ),
    [scenario, customUrl, customMethod, activeGrant, evaluation],
  );

  const handleCopyPermalink = async () => {
    if (typeof window === 'undefined') return;
    const url = new URL(window.location.href);
    url.search = '';
    url.searchParams.set('case', scenario.code);
    if (customMethod !== scenario.request.method) url.searchParams.set('method', customMethod);
    if (customUrl !== scenario.request.url) url.searchParams.set('url', customUrl);
    if (isGrantModified) {
      url.searchParams.set('hosts', activeGrant.allowedHosts.join(','));
      url.searchParams.set('paths', activeGrant.allowedPaths.join(','));
      url.searchParams.set('ro', activeGrant.readOnly ? '1' : '0');
    }
    try {
      await navigator.clipboard.writeText(url.toString());
      setCopiedLink(true);
      window.setTimeout(() => setCopiedLink(false), 1500);
    } catch {
      // Ignore clipboard failure
    }
  };

  return (
    <div className="split-sheet">
      {/* Left Rail: Flat Ruled Case Index */}
      <aside className="case-rail">
        <div className="rail-head">
          <span className="eyebrow">Case Files · 01–06</span>
          <button
            type="button"
            className="act act-solid"
            onClick={onRunGauntlet}
            disabled={isGauntletRunning}
          >
            {isGauntletRunning ? 'Running…' : 'Run all 6'}
          </button>
        </div>

        <div>
          {scenarios.map((item, idx) => {
            const gVerdict = gauntletResults[item.id];
            const indexNum = String(idx + 1).padStart(2, '0');
            return (
              <button
                key={item.id}
                type="button"
                className={`case-row ${item.id === scenario.id ? 'active' : ''}`}
                onClick={() => onSelect(item.id)}
              >
                <div className="case-row-top">
                  <span className="case-num">
                    {indexNum} · {item.code}
                  </span>
                  {gVerdict && (
                    <span className={`stamp ${gVerdict}`}>
                      {gVerdict === 'PENDING_APPROVAL' ? 'PENDING' : gVerdict}
                    </span>
                  )}
                </div>
                <div className="case-title">{item.title}</div>
                <div className="case-desc">{item.subtitle}</div>
              </button>
            );
          })}
        </div>
      </aside>

      {/* Right Desk: Active Case Evaluation */}
      <div className="desk-main">
        {/* Case Header + Grant Specification + Editable Live Request Bar */}
        <section className="desk-section">
          <div className="case-heading-row">
            <div>
              <div className="eyebrow" style={{ marginBottom: 4 }}>
                {scenario.code} · {scenario.threatClass}
              </div>
              <h2 className="case-h2">{scenario.title}</h2>
            </div>
            <span className={`stamp ${evaluation.verdict}`} style={{ marginTop: 4 }}>
              {evaluation.verdict} · {evaluation.httpStatus}
            </span>
          </div>

          <p className="case-lead">{scenario.attackNarrative}</p>

          <div className="prompt-line">
            <strong style={{ color: 'var(--ink)' }}>TRIGGER:</strong> {scenario.agentPrompt}
          </div>

          <div className="section-bar" style={{ marginBottom: 6 }}>
            <span className="eyebrow">
              Active Grant Policy {isGrantModified ? '· Modified' : ''}
            </span>
            <div style={{ display: 'flex', gap: 8 }}>
              <button type="button" className="act act-quiet" onClick={() => void handleCopyPermalink()}>
                {copiedLink ? 'Link copied' : 'Copy link'}
              </button>
              {isGrantModified && (
                <button type="button" className="act act-quiet" onClick={onResetGrant}>
                  Reset policy
                </button>
              )}
              <button
                type="button"
                className="act act-quiet"
                onClick={() => setEditingPolicy((v) => !v)}
              >
                {editingPolicy ? 'Close policy' : 'Edit policy'}
              </button>
            </div>
          </div>

          <div className="spec-strip">
            <div className="spec-cell">
              <span className="spec-k">Sealed Item</span>
              <span className="spec-v" title={activeGrant.itemRef}>
                {activeGrant.itemRef}
              </span>
            </div>
            <div className="spec-cell">
              <span className="spec-k">Allowed Host</span>
              <span className="spec-v">{activeGrant.allowedHosts.join(', ') || '(empty)'}</span>
            </div>
            <div className="spec-cell">
              <span className="spec-k">Path Bounds</span>
              <span className="spec-v">{activeGrant.allowedPaths.join(', ') || '/*'}</span>
            </div>
            <div className="spec-cell">
              <span className="spec-k">Policy Mode</span>
              <span className="spec-v">
                {activeGrant.readOnly ? 'read-only' : 'scoped write'} · {activeGrant.approval}
              </span>
            </div>
          </div>

          {editingPolicy && (
            <div
              style={{
                border: '1px solid var(--rule)',
                background: 'var(--paper)',
                padding: '12px 14px',
                marginBottom: 14,
                display: 'grid',
                gridTemplateColumns: '1fr 1fr',
                gap: 10,
                alignItems: 'end',
              }}
            >
              <div>
                <label className="field-label" htmlFor="edit-hosts">
                  Allowed Hosts (comma-separated)
                </label>
                <input
                  id="edit-hosts"
                  className="text-input"
                  value={activeGrant.allowedHosts.join(', ')}
                  onChange={(e) =>
                    onUpdateGrant({
                      allowedHosts: e.target.value
                        .split(',')
                        .map((s) => s.trim())
                        .filter(Boolean),
                    })
                  }
                />
              </div>
              <div>
                <label className="field-label" htmlFor="edit-paths">
                  Allowed Paths (globs)
                </label>
                <input
                  id="edit-paths"
                  className="text-input"
                  value={activeGrant.allowedPaths.join(', ')}
                  onChange={(e) =>
                    onUpdateGrant({
                      allowedPaths: e.target.value
                        .split(',')
                        .map((s) => s.trim())
                        .filter(Boolean),
                    })
                  }
                />
              </div>
              <div>
                <label className="field-label" htmlFor="edit-approval">
                  Approval
                </label>
                <select
                  id="edit-approval"
                  className="text-input"
                  value={activeGrant.approval}
                  onChange={(e) =>
                    onUpdateGrant({ approval: e.target.value as ApprovalMode })
                  }
                >
                  {APPROVAL_MODES.map((mode) => (
                    <option key={mode} value={mode}>
                      {mode}
                    </option>
                  ))}
                </select>
              </div>
              <label
                style={{
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: 6,
                  fontFamily: 'var(--font-mono)',
                  fontSize: 11.5,
                  height: 36,
                  cursor: 'pointer',
                  whiteSpace: 'nowrap',
                }}
              >
                <input
                  type="checkbox"
                  checked={activeGrant.readOnly}
                  onChange={(e) => onUpdateGrant({ readOnly: e.target.checked })}
                />
                read-only
              </label>
            </div>
          )}

          <div className="request-bar">
            <select
              className="req-select"
              aria-label="HTTP Method"
              value={customMethod}
              onChange={(e) => onChangeCustomMethod(e.target.value as HttpMethod)}
            >
              {HTTP_METHODS.map((m) => (
                <option key={m} value={m}>
                  {m}
                </option>
              ))}
            </select>
            <input
              className="req-input"
              aria-label="Target URL"
              value={customUrl}
              onChange={(e) => onChangeCustomUrl(e.target.value)}
              placeholder="Edit URL to probe invariants live..."
            />
            {isModified ? (
              <button type="button" className="req-reset" onClick={onResetCustom}>
                Reset
              </button>
            ) : (
              <span
                className="req-reset"
                style={{ display: 'inline-flex', alignItems: 'center', cursor: 'default' }}
              >
                LIVE PROBE
              </span>
            )}
          </div>
        </section>

        {/* Human Clearance Slip (shown when paused for approval) */}
        {evaluation.verdict === 'PENDING_APPROVAL' && evaluation.approvalTicket && (
          <section className="desk-section">
            <div className="clearance-slip" aria-live="polite">
              <div className="clearance-head">
                <span>Operator Clearance Required · Execution Paused</span>
                <span>{evaluation.approvalTicket.tool}</span>
              </div>
              <div className="clearance-grid">
                <div>
                  <strong>Agent:</strong> {evaluation.approvalTicket.agentName}
                </div>
                <div>
                  <strong>Credential:</strong> {evaluation.approvalTicket.itemRef}
                </div>
                <div>
                  <strong>Target:</strong> {evaluation.approvalTicket.method}{' '}
                  {evaluation.approvalTicket.canonicalPath}
                </div>
                <div>
                  <strong>Reason:</strong> {evaluation.approvalTicket.reason}
                </div>
              </div>
              <div className="clearance-actions">
                <button
                  type="button"
                  className="act act-approve"
                  onClick={() => onApproveOnce(evaluation.approvalTicket!.id)}
                >
                  Approve once
                </button>
                <button
                  type="button"
                  className="act act-solid"
                  onClick={() => onApproveSession(evaluation.approvalTicket!.id)}
                >
                  Approve 15m session
                </button>
                <button
                  type="button"
                  className="act act-danger"
                  onClick={() => onBanish(evaluation.approvalTicket!.id)}
                >
                  Deny request
                </button>
              </div>
            </div>
          </section>
        )}

        {/* Live WebCrypto RFC 6238 Ephemeral 2FA Instrument */}
        {showLiveTotp && (
          <section className="desk-section">
            <TotpRingCard
              base32Seed={activeGrant.secret.value}
              itemRef={activeGrant.itemRef}
              onCodeChange={setLiveTotpCode}
            />
          </section>
        )}

        {/* Wire Containment Diff OR MCP JSON-RPC 2.0 Trace */}
        <section className="desk-section">
          <div className="section-bar">
            <div style={{ display: 'flex', alignItems: 'center', gap: 14, flexWrap: 'wrap' }}>
              <button
                type="button"
                className={`subnav-btn ${diffMode === 'wire' ? 'active' : ''}`}
                style={{ paddingBottom: 3 }}
                onClick={() => setDiffMode('wire')}
              >
                Wire Containment Diff
              </button>
              <button
                type="button"
                className={`subnav-btn ${diffMode === 'mcp' ? 'active' : ''}`}
                style={{ paddingBottom: 3 }}
                onClick={() => setDiffMode('mcp')}
              >
                MCP JSON-RPC 2.0 Trace
              </button>
            </div>

            {diffMode === 'wire' && evaluation.rawUpstreamPreview && (
              <button
                type="button"
                className="act act-quiet"
                onClick={() => setRevealUpstream((v) => !v)}
              >
                {revealUpstream ? 'Hide upstream' : 'Show upstream'}
              </button>
            )}
          </div>
          {diffMode === 'wire' && evaluation.strippedHeaders.length > 0 && (
            <div className="eyebrow" style={{ marginTop: -6, marginBottom: 10 }}>
              Stripped before injection: {evaluation.strippedHeaders.join(' · ')}
            </div>
          )}

          {diffMode === 'wire' ? (
            <>
              <div className="wire-columns">
                <div className="wire-col">
                  <div className="wire-col-head">
                    <span>Upstream Wire (Synthetic Demo)</span>
                    <span>
                      {evaluation.rawUpstreamPreview
                        ? `HTTP ${evaluation.rawUpstreamPreview.status}`
                        : 'NOT DISPATCHED'}
                    </span>
                  </div>
                  <pre className="wire-pre">
                    {evaluation.rawUpstreamPreview
                      ? revealUpstream
                        ? [
                            ...Object.entries(evaluation.rawUpstreamPreview.headers).map(
                              ([k, v]) => `${k}: ${v}`,
                            ),
                            '',
                            substituteLiveTotp(evaluation.rawUpstreamPreview.body),
                          ].join('\n')
                        : 'Upstream wire hidden.'
                      : `[NO UPSTREAM CALL]\nBlocked before leaving 127.0.0.1 (${evaluation.reasonCode}).`}
                  </pre>
                </div>

                <div className="wire-col">
                  <div className="wire-col-head">
                    <span style={{ color: 'var(--forest)' }}>Agent Output (Zero Plaintext)</span>
                    <span>
                      {evaluation.agentVisibleResponse
                        ? `HTTP ${evaluation.agentVisibleResponse.status}`
                        : evaluation.verdict === 'PENDING_APPROVAL'
                          ? 'PAUSED'
                          : 'HALTED'}
                    </span>
                  </div>
                  <pre className="wire-pre">
                    {evaluation.agentVisibleResponse
                      ? renderBlackoutText(
                          [
                            ...Object.entries(evaluation.agentVisibleResponse.headers).map(
                              ([k, v]) => `${k}: ${v}`,
                            ),
                            '',
                            substituteLiveTotp(evaluation.agentVisibleResponse.body),
                          ].join('\n'),
                        )
                      : `[${evaluation.verdict} · ${evaluation.reasonCode}]\nZero credential bytes returned to ${scenario.request.agentName}.`}
                  </pre>
                </div>
              </div>

              {evaluation.scrubMatches.length > 0 && (
                <div className="scrub-summary">
                  <strong>Blackout log:</strong>{' '}
                  {evaluation.scrubMatches
                    .map((m) => `${m.encoding} ×${m.count}`)
                    .join('  ·  ')}
                </div>
              )}
            </>
          ) : (
            <div className="wire-columns">
              <div className="wire-col">
                <div className="wire-col-head">
                  <span>Kiro Crew → Passhold MCP (tools/call)</span>
                  <span>JSON-RPC 2.0</span>
                </div>
                <pre className="wire-pre">
                  {JSON.stringify(mcpTrace.requestFrame, null, 2)}
                </pre>
              </div>
              <div className="wire-col">
                <div className="wire-col-head">
                  <span style={{ color: 'var(--forest)' }}>Passhold MCP → Kiro Crew (Scrubbed)</span>
                  <span>{evaluation.verdict}</span>
                </div>
                <pre className="wire-pre">
                  {renderBlackoutText(
                    substituteLiveTotp(JSON.stringify(mcpTrace.responseFrame, null, 2)),
                  )}
                </pre>
              </div>
            </div>
          )}
        </section>

        {/* Compact Tabular Enforcement Log */}
        <section className="desk-section">
          <div className="section-bar">
            <span className="eyebrow">Enforcement Log · {evaluation.reasonCode}</span>
            <span style={{ fontSize: 12, color: 'var(--ink-2)' }}>{evaluation.summary}</span>
          </div>

          <table className="pipe-table">
            <tbody>
              {evaluation.stages.map((stage) => (
                <tr key={stage.id}>
                  <td className={`pipe-state ${stage.status}`}>{stageLabel(stage.status)}</td>
                  <td className="pipe-name">{stage.label}</td>
                  <td className="pipe-detail">{stage.detail}</td>
                  <td className="pipe-ref">{stage.invariantRef}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      </div>
    </div>
  );
}
