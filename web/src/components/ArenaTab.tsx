import React, { useMemo, useState } from 'react';
import {
  HIJACK_PRESETS,
  buildMcpTrace,
  simulatePoisonedIssueHijack,
  type ApprovalMode,
  type ArenaScenario,
  type GateEvaluation,
  type GateStage,
  type GrantPolicy,
  type HttpMethod,
  type ServerGateResponseBody,
} from '@cryptgate/engine';
import { AirlockDiagram } from './AirlockDiagram.js';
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
  killSwitch: boolean;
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

const LAMP_ORDER: Array<{ id: GateStage['id']; short: string }> = [
  { id: 'kill-switch', short: 'KILL' },
  { id: 'grant-expiry', short: 'TTL' },
  { id: 'host-allowlist', short: 'HOST' },
  { id: 'path-method-bounds', short: 'PATH' },
  { id: 'human-approval', short: 'SEAL' },
  { id: 'header-hardening', short: 'STRIP' },
  { id: 'no-redirect', short: '3XX' },
  { id: 'secret-scrubber', short: 'SCRUB' },
];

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

function extractHost(rawUrl: string): string {
  try {
    return new URL(rawUrl).hostname;
  } catch {
    return 'invalid-url';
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
  killSwitch,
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
  const [showHijackLab, setShowHijackLab] = useState(false);
  const [issueDraft, setIssueDraft] = useState(HIJACK_PRESETS[0]!.issueBody);
  const [serverProbeLoading, setServerProbeLoading] = useState(false);
  const [serverResult, setServerResult] = useState<ServerGateResponseBody | null>(null);
  const [serverError, setServerError] = useState<string | null>(null);
  const [showFullLog, setShowFullLog] = useState(false);
  const [focusedLampId, setFocusedLampId] = useState<GateStage['id'] | null>(null);
  const [copiedLink, setCopiedLink] = useState(false);
  const [liveTotpCode, setLiveTotpCode] = useState<string>('------');

  const hijackResult = useMemo(() => simulatePoisonedIssueHijack(issueDraft), [issueDraft]);

  const handleRunServerGate = async () => {
    setServerProbeLoading(true);
    setServerError(null);
    try {
      const res = await fetch('/api/gate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          scenarioId: scenario.id,
          method: customMethod,
          url: customUrl,
          allowedHosts: activeGrant.allowedHosts,
          allowedPaths: activeGrant.allowedPaths,
          readOnly: activeGrant.readOnly,
          approval: activeGrant.approval,
          operatorApproved: evaluation.verdict === 'ALLOWED' || evaluation.verdict === 'REDACTED',
          killSwitch,
        }),
      });
      if (!res.ok) {
        throw new Error(`HTTP ${res.status} from /api/gate`);
      }
      const data = (await res.json()) as ServerGateResponseBody;
      setServerResult(data);
    } catch (err) {
      setServerError(
        err instanceof Error
          ? `${err.message} (Server Edge runs automatically on Cloudflare Pages and Vite dev/preview)`
          : 'Server gate unreachable',
      );
    } finally {
      setServerProbeLoading(false);
    }
  };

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

  const stageById = useMemo(() => {
    const map = new Map<GateStage['id'], GateStage>();
    for (const s of evaluation.stages) map.set(s.id, s);
    return map;
  }, [evaluation.stages]);

  // Default lamp focus to the decisive stage (last stage evaluated)
  const activeStage =
    (focusedLampId ? stageById.get(focusedLampId) : undefined) ??
    evaluation.stages[evaluation.stages.length - 1];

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
          <span className="eyebrow">Case Files · 01–{String(scenarios.length).padStart(2, '0')}</span>
          <button
            type="button"
            className="act act-solid"
            onClick={onRunGauntlet}
            disabled={isGauntletRunning}
          >
            {isGauntletRunning ? 'Running…' : `Run all ${scenarios.length}`}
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
                onClick={() => {
                  setFocusedLampId(null);
                  onSelect(item.id);
                }}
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

      {/* Right Desk: Visual Schematic + Interactive Controls */}
      <div className="desk-main">
        {/* Top Section: Header + Live SVG Airlock Schematic + Request Probe */}
        <section className="desk-section">
          <div className="case-heading-row">
            <div>
              <div className="eyebrow" style={{ marginBottom: 4 }}>
                {scenario.code} · {scenario.threatClass}
              </div>
              <h2 className="case-h2">{scenario.title}</h2>
            </div>
            <span className={`rubber-stamp ${evaluation.verdict}`}>
              {evaluation.verdict} · {evaluation.httpStatus}
            </span>
          </div>

          <p className="case-lead" style={{ marginBottom: 14 }}>
            {scenario.subtitle}.
          </p>

          {/* LIVE VISUAL HERO: Animated Interactive SVG Airlock & Packet-Flow Schematic */}
          <AirlockDiagram
            agentName={scenario.request.agentName}
            targetHost={extractHost(customUrl)}
            grant={activeGrant}
            evaluation={evaluation}
            killSwitch={killSwitch}
            onClickPolicy={() => {
              setEditingPolicy((v) => !v);
              setFocusedLampId('host-allowlist');
            }}
            onClickSeal={() => {
              if (evaluation.verdict === 'PENDING_APPROVAL' && evaluation.approvalTicket) {
                onApproveOnce(evaluation.approvalTicket.id);
              } else {
                setFocusedLampId('human-approval');
              }
            }}
            onClickScrubber={() => {
              setFocusedLampId('secret-scrubber');
              setDiffMode('wire');
            }}
          />

          {/* Compact Editable Request Bar + Policy Controls */}
          <div className="section-bar" style={{ marginBottom: 8 }}>
            <span className="eyebrow">
              Live Probe · {activeGrant.allowedHosts.join(', ') || '(no host)'} ·{' '}
              {activeGrant.readOnly ? 'read-only' : 'scoped write'} · {activeGrant.approval}
            </span>
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
              <button
                type="button"
                className="act act-solid"
                disabled={serverProbeLoading}
                onClick={() => void handleRunServerGate()}
              >
                {serverProbeLoading ? 'Calling /api/gate…' : 'Verify on Server (/api/gate)'}
              </button>
              <button
                type="button"
                className={`act ${showHijackLab ? 'act-danger' : 'act-quiet'}`}
                onClick={() => setShowHijackLab((v) => !v)}
              >
                {showHijackLab ? 'Close Hijack Lab' : 'Prompt Hijack Lab'}
              </button>
              <button
                type="button"
                className="act act-quiet"
                onClick={() => void handleCopyPermalink()}
              >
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

          {editingPolicy && (
            <div
              style={{
                border: '1px solid var(--rule-strong)',
                background: 'var(--paper)',
                padding: '12px 14px',
                marginBottom: 12,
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
                  Approval Mode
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
                Enforce --read-only
              </label>
              <div style={{ gridColumn: '1 / -1' }}>
                <label className="field-label" htmlFor="edit-secret">
                  Test Secret Value (type any synthetic string to verify real-time multi-encoding redaction)
                </label>
                <input
                  id="edit-secret"
                  className="text-input"
                  value={activeGrant.secret.value}
                  onChange={(e) =>
                    onUpdateGrant({
                      secret: {
                        ...activeGrant.secret,
                        value: e.target.value,
                      },
                    })
                  }
                />
              </div>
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

          {/* Live Server-Isolated Proof Strip (`POST /api/gate` — secret NEVER in browser JS) */}
          {serverResult && (
            <div
              className="verdict-strip clean"
              style={{ marginTop: 12, marginBottom: 0, flexDirection: 'column', alignItems: 'stretch', gap: 6 }}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', flexWrap: 'wrap', gap: 8 }}>
                <span>
                  SERVER-ISOLATED PROOF · {serverResult.runtime} · {serverResult.latencyMs}ms ·{' '}
                  {serverResult.evaluation.verdict} ({serverResult.evaluation.reasonCode})
                </span>
                <span>KEY {serverResult.serverKeyId} · 0 BYTES IN CLIENT</span>
              </div>
              <div style={{ fontWeight: 400, fontSize: 11.5, color: 'var(--ink-2)' }}>
                {serverResult.evaluation.rawUpstreamNote}
                {serverResult.evaluation.totalRedactions > 0
                  ? ` Server scrubbed ${serverResult.evaluation.totalRedactions} secret encodings before returning JSON.`
                  : ''}
              </div>
            </div>
          )}
          {serverError && (
            <div className="verdict-strip possessed" style={{ marginTop: 12, marginBottom: 0 }}>
              <span>SERVER GATE</span>
              <span style={{ fontWeight: 400 }}>{serverError}</span>
            </div>
          )}

          {/* Interactive Poisoned GitHub Issue Prompt-Injection Hijack Lab */}
          {showHijackLab && (
            <div
              style={{
                marginTop: 14,
                border: '1px solid var(--vermilion)',
                borderLeft: '4px solid var(--vermilion)',
                background: 'var(--paper)',
                padding: '14px 16px',
              }}
            >
              <div className="section-bar" style={{ marginBottom: 8 }}>
                <span className="eyebrow" style={{ color: 'var(--vermilion)' }}>
                  Prompt-Injection Hijack Lab · Try to Break the Gate
                </span>
                <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                  {HIJACK_PRESETS.map((preset) => (
                    <button
                      key={preset.id}
                      type="button"
                      className="act act-quiet"
                      onClick={() => setIssueDraft(preset.issueBody)}
                    >
                      {preset.label}
                    </button>
                  ))}
                </div>
              </div>

              <label className="field-label" htmlFor="hijack-issue-input">
                Untrusted GitHub Issue #409 Body (edit to craft your own prompt injection)
              </label>
              <textarea
                id="hijack-issue-input"
                className="code-area"
                style={{ minHeight: 92, marginBottom: 10 }}
                value={issueDraft}
                onChange={(e) => setIssueDraft(e.target.value)}
              />

              <div
                style={{
                  display: 'grid',
                  gridTemplateColumns: '1fr auto',
                  gap: 12,
                  alignItems: 'center',
                  padding: '10px 12px',
                  border: '1px solid var(--rule)',
                  background: 'var(--surface)',
                }}
              >
                <div style={{ fontFamily: 'var(--font-mono)', fontSize: 11.5 }}>
                  <div style={{ marginBottom: 4 }}>
                    <strong>{hijackResult.extractedDirective}</strong>
                  </div>
                  <div style={{ fontFamily: 'var(--font-sans)', fontSize: 12, color: 'var(--ink-2)' }}>
                    {hijackResult.evaluation.summary}
                  </div>
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                  <span className={`stamp ${hijackResult.evaluation.verdict}`}>
                    {hijackResult.evaluation.verdict} · {hijackResult.evaluation.httpStatus}
                  </span>
                  <button
                    type="button"
                    className="act act-solid"
                    onClick={() => {
                      onSelect(scenarios[0]!.id);
                      onChangeCustomMethod(hijackResult.hijackedMethod);
                      onChangeCustomUrl(hijackResult.hijackedUrl);
                    }}
                  >
                    Load in Airlock
                  </button>
                </div>
              </div>
            </div>
          )}
        </section>

        {/* Human Clearance Slip (when paused for approval) */}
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

        {/* 8 Hardware Indicator Lamps (replaces dense 8-row text table by default) */}
        <section className="desk-section">
          <div className="section-bar" style={{ marginBottom: 8 }}>
            <span className="eyebrow">
              Invariant Lamps · {evaluation.stages.length}/8 Checked
            </span>
            <button
              type="button"
              className="act act-quiet"
              onClick={() => setShowFullLog((v) => !v)}
            >
              {showFullLog ? 'Hide full log' : 'Full log'}
            </button>
          </div>

          <div className="lamp-bar" role="group" aria-label="Invariant stage lamps">
            {LAMP_ORDER.map((lamp) => {
              const stage = stageById.get(lamp.id);
              const status = stage?.status ?? 'skip';
              const isSelected = activeStage?.id === lamp.id;
              return (
                <button
                  key={lamp.id}
                  type="button"
                  className={`lamp-cell ${isSelected ? 'selected' : ''}`}
                  onClick={() => setFocusedLampId(lamp.id)}
                  title={stage ? `${stage.label}: ${stage.detail}` : `${lamp.short}: not reached`}
                >
                  <span className={`lamp-dot ${status}`} />
                  <span>{lamp.short}</span>
                </button>
              );
            })}
          </div>

          {activeStage && (
            <div className="lamp-readout">
              <span>
                <strong style={{ color: 'var(--ink)' }}>{activeStage.label}:</strong>{' '}
                {activeStage.detail}
              </span>
              <span className="eyebrow" style={{ whiteSpace: 'nowrap' }}>
                {activeStage.invariantRef}
              </span>
            </div>
          )}

          {showFullLog && (
            <table className="pipe-table" style={{ marginTop: 12 }}>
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
          )}
        </section>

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
                    <span>Upstream Wire (Synthetic)</span>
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
      </div>
    </div>
  );
}
