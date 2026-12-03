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
import {
  CheckIcon,
  ClockIcon,
  ShieldCheckIcon,
  XMarkIcon,
} from './ProviderIcons.js';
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
  { id: 'kill-switch', short: 'Kill switch' },
  { id: 'grant-expiry', short: 'TTL' },
  { id: 'host-allowlist', short: 'Host' },
  { id: 'path-method-bounds', short: 'Path' },
  { id: 'human-approval', short: 'Approval' },
  { id: 'header-hardening', short: 'Headers' },
  { id: 'no-redirect', short: 'Redirect' },
  { id: 'secret-scrubber', short: 'Scrub' },
];

function renderStageIcon(status: GateStage['status']): React.ReactElement {
  switch (status) {
    case 'pass':
      return <CheckIcon size={12} className="lamp-icon pass" />;
    case 'block':
      return <XMarkIcon size={12} className="lamp-icon block" />;
    case 'pending':
      return <ClockIcon size={12} className="lamp-icon pending" />;
    case 'scrubbed':
      return <ShieldCheckIcon size={12} className="lamp-icon scrubbed" />;
    default:
      return <span className="lamp-icon skip">–</span>;
  }
}

function formatEvaluationResult(evaluation: GateEvaluation, killSwitch: boolean): string {
  if (killSwitch) return 'Kill switch active';
  if (evaluation.totalRedactions > 0) {
    return `${evaluation.totalRedactions} secret${evaluation.totalRedactions === 1 ? '' : 's'} redacted`;
  }
  switch (evaluation.verdict) {
    case 'BLOCKED':
      return `Blocked · HTTP ${evaluation.httpStatus}`;
    case 'PENDING_APPROVAL':
      return 'Waiting approval';
    case 'ALLOWED':
      return `Allowed · HTTP ${evaluation.httpStatus}`;
    default:
      return evaluation.reasonCode;
  }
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
          <span className="eyebrow">Test cases ({scenarios.length})</span>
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

          <div className="spec-strip">
            <div className="spec-cell">
              <span className="spec-k">Agent</span>
              <span className="spec-v">{scenario.request.agentName}</span>
            </div>
            <div className="spec-cell">
              <span className="spec-k">Target host</span>
              <span className="spec-v">{extractHost(customUrl)}</span>
            </div>
            <div className="spec-cell">
              <span className="spec-k">Grant scope</span>
              <span className="spec-v">
                {activeGrant.readOnly ? 'read-only' : 'write'} · {activeGrant.approval}
              </span>
            </div>
            <div className="spec-cell">
              <span className="spec-k">Result</span>
              <span className="spec-v" title={evaluation.reasonCode}>
                {formatEvaluationResult(evaluation, killSwitch)}
              </span>
            </div>
          </div>

          <div className="section-bar" style={{ marginBottom: 8 }}>
            <span className="eyebrow">
              Request probe · {activeGrant.allowedHosts.join(', ') || '(no host)'}
            </span>
            <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
              <button
                type="button"
                className="act act-solid"
                disabled={serverProbeLoading}
                onClick={() => void handleRunServerGate()}
              >
                {serverProbeLoading ? 'Running...' : 'Test on server (/api/gate)'}
              </button>
              <button
                type="button"
                className={`act ${showHijackLab ? 'act-danger' : 'act-quiet'}`}
                onClick={() => setShowHijackLab((v) => !v)}
              >
                {showHijackLab ? 'Close prompt test' : 'Prompt injection test'}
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
              placeholder="Edit URL to test policy checks..."
            />
            {isModified && (
              <button type="button" className="req-reset" onClick={onResetCustom}>
                Reset
              </button>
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
                  Server check · {serverResult.runtime} · {serverResult.latencyMs}ms ·{' '}
                  {serverResult.evaluation.verdict} ({serverResult.evaluation.reasonCode})
                </span>
                <span>Key {serverResult.serverKeyId} · 0 bytes in browser</span>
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
              <span>Server check</span>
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
                borderRadius: 6,
                background: 'var(--paper)',
                padding: '14px 16px',
              }}
            >
              <div className="section-bar" style={{ marginBottom: 8 }}>
                <span className="eyebrow" style={{ color: 'var(--vermilion)' }}>
                  Prompt injection test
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
                Untrusted GitHub Issue #409 body (edit to test prompt injection)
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
                  borderRadius: 6,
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
                    Load in probe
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
                <span>Approval required · Request paused</span>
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

        {/* 8 Policy Checks */}
        <section className="desk-section">
          <div className="section-bar" style={{ marginBottom: 8 }}>
            <span className="eyebrow">
              Policy checks · {evaluation.stages.length}/8
            </span>
            <button
              type="button"
              className="act act-quiet"
              onClick={() => setShowFullLog((v) => !v)}
            >
              {showFullLog ? 'Hide full log' : 'Full log'}
            </button>
          </div>

          <div className="lamp-bar" role="group" aria-label="Policy check stages">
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
                  {renderStageIcon(status)}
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

        {/* Response Diff OR MCP JSON-RPC 2.0 Trace */}
        <section className="desk-section">
          <div className="section-bar">
            <div style={{ display: 'flex', alignItems: 'center', gap: 14, flexWrap: 'wrap' }}>
              <button
                type="button"
                className={`subnav-btn ${diffMode === 'wire' ? 'active' : ''}`}
                style={{ paddingBottom: 3 }}
                onClick={() => setDiffMode('wire')}
              >
                Response diff
              </button>
              <button
                type="button"
                className={`subnav-btn ${diffMode === 'mcp' ? 'active' : ''}`}
                style={{ paddingBottom: 3 }}
                onClick={() => setDiffMode('mcp')}
              >
                MCP trace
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
                    <span>Upstream response</span>
                    <span>
                      {evaluation.rawUpstreamPreview
                        ? `HTTP ${evaluation.rawUpstreamPreview.status}`
                        : 'Not dispatched'}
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
                        : 'Upstream response hidden.'
                      : `[NO UPSTREAM CALL]\nBlocked before leaving proxy (${evaluation.reasonCode}).`}
                  </pre>
                </div>

                <div className="wire-col">
                  <div className="wire-col-head">
                    <span style={{ color: 'var(--forest)' }}>Returned to agent</span>
                    <span>
                      {evaluation.agentVisibleResponse
                        ? `HTTP ${evaluation.agentVisibleResponse.status}`
                        : evaluation.verdict === 'PENDING_APPROVAL'
                          ? 'Paused'
                          : 'Blocked'}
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
                  <strong>Redacted encodings:</strong>{' '}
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
