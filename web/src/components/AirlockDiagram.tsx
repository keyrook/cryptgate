import React from 'react';
import type { GateEvaluation, GrantPolicy } from '@cryptgate/engine';

interface AirlockDiagramProps {
  agentName: string;
  targetHost: string;
  grant: GrantPolicy;
  evaluation: GateEvaluation;
  killSwitch: boolean;
  onClickPolicy?: () => void;
  onClickSeal?: () => void;
  onClickScrubber?: () => void;
}

/**
 * Live interactive SVG Airlock & Packet-Flow Schematic.
 * Visually shows request direction, where attacks are physically halted,
 * where human clearance pauses execution, and how upstream echoes are scrubbed.
 */
export function AirlockDiagram({
  agentName,
  targetHost,
  grant,
  evaluation,
  killSwitch,
  onClickPolicy,
  onClickSeal,
  onClickScrubber,
}: AirlockDiagramProps): React.ReactElement {
  const blockedEarly =
    killSwitch ||
    evaluation.reasonCode === 'GRANT_EXPIRED' ||
    evaluation.reasonCode === 'HOST_NOT_ALLOWED' ||
    evaluation.reasonCode === 'INSECURE_PROTOCOL' ||
    evaluation.reasonCode === 'URL_USERINFO_FORBIDDEN' ||
    evaluation.reasonCode === 'INVALID_URL' ||
    evaluation.reasonCode === 'PATH_TRAVERSAL_BLOCKED' ||
    evaluation.reasonCode === 'PATH_OUT_OF_BOUNDS' ||
    evaluation.reasonCode === 'METHOD_NOT_ALLOWED' ||
    evaluation.reasonCode === 'OPERATOR_BANISHED';

  const blockedRedirect = evaluation.reasonCode === 'REDIRECT_BLOCKED';
  const pendingApproval = evaluation.verdict === 'PENDING_APPROVAL';
  const scrubbed = evaluation.verdict === 'REDACTED';
  const allowed = evaluation.verdict === 'ALLOWED';

  const reachedUpstream = !blockedEarly && !pendingApproval;
  const returnedToAgent = allowed || scrubbed;

  const accent = killSwitch || blockedEarly || blockedRedirect
    ? 'var(--vermilion)'
    : pendingApproval
      ? 'var(--ochre)'
      : scrubbed
        ? 'var(--ink)'
        : 'var(--forest)';

  const gateStatusLabel = killSwitch
    ? 'SHUTTER LOCKED · STOP-ALL'
    : blockedEarly
      ? `HALTED · ${evaluation.reasonCode}`
      : blockedRedirect
        ? '3XX REDIRECT SEALED'
        : pendingApproval
          ? 'LATCH HELD · OPERATOR SEAL'
          : scrubbed
            ? `BLACKOUT · ${evaluation.totalRedactions} SCRUBBED`
            : 'AIRLOCK CLEAR · ZERO PLAINTEXT';

  return (
    <div className="airlock-card">
      <div className="airlock-head">
        <span className="eyebrow">Live Airlock Schematic</span>
        <span className="airlock-caption" style={{ color: accent }}>
          {gateStatusLabel}
        </span>
      </div>

      <svg
        className="airlock-svg"
        viewBox="0 0 880 184"
        role="img"
        aria-label={`Packet flow schematic: ${gateStatusLabel}`}
      >
        <defs>
          <pattern id="bp-grid" width="20" height="20" patternUnits="userSpaceOnUse">
            <path
              d="M 20 0 L 0 0 0 20"
              fill="none"
              stroke="var(--rule)"
              strokeWidth="0.6"
              opacity="0.55"
            />
          </pattern>
          <marker id="arr-ink" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M 0 1.5 L 8.5 5 L 0 8.5 z" fill="var(--ink)" />
          </marker>
          <marker id="arr-ok" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M 0 1.5 L 8.5 5 L 0 8.5 z" fill="var(--forest)" />
          </marker>
          <marker id="arr-red" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M 0 1.5 L 8.5 5 L 0 8.5 z" fill="var(--vermilion)" />
          </marker>
          <marker id="arr-muted" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M 0 1.5 L 8.5 5 L 0 8.5 z" fill="var(--ink-3)" />
          </marker>
        </defs>

        {/* Blueprint grid surface */}
        <rect x="0" y="0" width="880" height="184" fill="url(#bp-grid)" />

        {/* NODE 1: AI AGENT */}
        <g transform="translate(18, 28)">
          <rect
            x="3"
            y="3"
            width="164"
            height="122"
            fill="var(--rule)"
            opacity="0.5"
          />
          <rect
            x="0"
            y="0"
            width="164"
            height="122"
            fill="var(--surface)"
            stroke="var(--ink)"
            strokeWidth="1.5"
          />
          <rect x="0" y="0" width="164" height="24" fill="var(--paper-alt)" stroke="var(--ink)" strokeWidth="1.5" />
          <text x="10" y="16" className="svg-k">01 · KIRO CREW AGENT</text>
          <text x="10" y="48" className="svg-title">{agentName}</text>
          <text x="10" y="68" className="svg-sub">No plaintext keys in env</text>
          <line x1="10" y1="82" x2="154" y2="82" stroke="var(--rule)" strokeWidth="1" />
          <text x="10" y="100" className="svg-k">VAULT VIEW:</text>
          <text x="10" y="114" className="svg-mono" fill="var(--forest)">metadata only</text>
        </g>

        {/* TRACK 1: Agent -> Airlock (Outbound Request) */}
        <g>
          <line
            x1="182"
            y1="62"
            x2="292"
            y2="62"
            stroke={blockedEarly ? 'var(--vermilion)' : 'var(--ink)'}
            strokeWidth="1.75"
            strokeDasharray={blockedEarly ? '5 4' : undefined}
            markerEnd={blockedEarly ? 'url(#arr-red)' : 'url(#arr-ink)'}
          />
          <text x="237" y="53" textAnchor="middle" className="svg-k">
            MCP CALL
          </text>
          {/* Animated outbound pulse */}
          {!killSwitch && (
            <circle r="4" cy="62" fill={blockedEarly ? 'var(--vermilion)' : 'var(--ink)'}>
              <animate
                attributeName="cx"
                from="188"
                to={blockedEarly ? '284' : '290'}
                dur={blockedEarly ? '1.1s' : '1.4s'}
                repeatCount="indefinite"
              />
            </circle>
          )}
        </g>

        {/* TRACK 4: Airlock -> Agent (Scrubbed Return) */}
        <g>
          <line
            x1="296"
            y1="122"
            x2="186"
            y2="122"
            stroke={returnedToAgent ? (scrubbed ? 'var(--ink)' : 'var(--forest)') : 'var(--rule)'}
            strokeWidth={returnedToAgent ? '1.75' : '1.2'}
            strokeDasharray={returnedToAgent ? undefined : '3 4'}
            markerEnd={
              returnedToAgent
                ? scrubbed
                  ? 'url(#arr-ink)'
                  : 'url(#arr-ok)'
                : 'url(#arr-muted)'
            }
          />
          <text x="240" y="140" textAnchor="middle" className="svg-k">
            {returnedToAgent ? (scrubbed ? 'REDACTED OUT' : 'CLEAN OUTPUT') : '0 BYTES RETURNED'}
          </text>
          {returnedToAgent && (
            <rect
              y="117"
              width={scrubbed ? '14' : '8'}
              height="10"
              fill={scrubbed ? 'var(--censor-bg)' : 'var(--forest)'}
            >
              <animate attributeName="x" from="284" to="188" dur="1.6s" repeatCount="indefinite" />
            </rect>
          )}
        </g>

        {/* NODE 2: CRYPTGATE AIRLOCK CHAMBER */}
        <g transform="translate(298, 16)">
          <rect x="4" y="4" width="284" height="150" fill="var(--ink)" opacity="0.14" />
          <rect
            x="0"
            y="0"
            width="284"
            height="150"
            fill="var(--surface)"
            stroke={accent}
            strokeWidth="2"
          />
          <rect x="0" y="0" width="284" height="26" fill={accent} />
          <text x="12" y="17" className={scrubbed && !killSwitch ? 'svg-k-censor' : 'svg-k-inv'}>
            02 · CRYPTGATE AIRLOCK · 127.0.0.1
          </text>

          {/* Left Door: Policy & Bounds Gate (clickable) */}
          <g
            transform="translate(14, 40)"
            onClick={onClickPolicy}
            style={{ cursor: onClickPolicy ? 'pointer' : 'default' }}
          >
            <title>Click to edit host, path, and method policy</title>
            <rect
              x="0"
              y="0"
              width="78"
              height="68"
              fill={blockedEarly ? 'var(--vermilion-tint)' : 'var(--paper)'}
              stroke={blockedEarly ? 'var(--vermilion)' : 'var(--rule-strong)'}
              strokeWidth="1.25"
            />
            <text x="39" y="18" textAnchor="middle" className="svg-k">POLICY</text>
            <text x="39" y="34" textAnchor="middle" className="svg-k">BOUNDS</text>
            {blockedEarly ? (
              <g stroke="var(--vermilion)" strokeWidth="2.2">
                <line x1="28" y1="44" x2="50" y2="60" />
                <line x1="50" y1="44" x2="28" y2="60" />
              </g>
            ) : (
              <path
                d="M 28 52 L 36 59 L 51 44"
                fill="none"
                stroke="var(--forest)"
                strokeWidth="2.2"
              />
            )}
          </g>

          {/* Center Chamber: Sealed Vault & Human Latch (clickable to approve when paused) */}
          <g
            transform="translate(103, 40)"
            onClick={onClickSeal}
            style={{ cursor: onClickSeal ? 'pointer' : 'default' }}
          >
            <title>
              {pendingApproval
                ? 'Click to approve once and rotate the vault latch open'
                : 'Inspect vault seal stage'}
            </title>
            <rect
              x="0"
              y="0"
              width="78"
              height="68"
              fill={pendingApproval ? 'var(--ochre-tint)' : 'var(--paper)'}
              stroke={pendingApproval ? 'var(--ochre)' : 'var(--rule-strong)'}
              strokeWidth="1.25"
            />
            <text x="39" y="18" textAnchor="middle" className="svg-k">
              {pendingApproval ? 'HOLD SEAL' : 'VAULT KEY'}
            </text>
            <circle
              cx="39"
              cy="42"
              r="11"
              fill="none"
              stroke={pendingApproval ? 'var(--ochre)' : 'var(--ink)'}
              strokeWidth="1.8"
            />
            <line
              x1="39"
              y1="35"
              x2="39"
              y2="49"
              stroke={pendingApproval ? 'var(--ochre)' : 'var(--forest)'}
              strokeWidth="2.2"
              transform={pendingApproval ? 'rotate(0 39 42)' : 'rotate(90 39 42)'}
            />
          </g>

          {/* Right Door: No-Redirect + Multi-Encoding Scrubber (clickable) */}
          <g
            transform="translate(192, 40)"
            onClick={onClickScrubber}
            style={{ cursor: onClickScrubber ? 'pointer' : 'default' }}
          >
            <title>Click to inspect multi-encoding redaction and 3xx guard</title>
            <rect
              x="0"
              y="0"
              width="78"
              height="68"
              fill={
                blockedRedirect
                  ? 'var(--vermilion-tint)'
                  : scrubbed
                    ? 'var(--paper-well)'
                    : 'var(--paper)'
              }
              stroke={blockedRedirect ? 'var(--vermilion)' : 'var(--rule-strong)'}
              strokeWidth="1.25"
            />
            <text x="39" y="18" textAnchor="middle" className="svg-k">SCRUBBER</text>
            <text x="39" y="34" textAnchor="middle" className="svg-k">&amp; 3XX GATE</text>
            {blockedRedirect ? (
              <text x="39" y="57" textAnchor="middle" className="svg-mono" fill="var(--vermilion)">
                302 STOP
              </text>
            ) : scrubbed ? (
              <g>
                <rect x="11" y="45" width="56" height="14" fill="var(--censor-bg)" />
                <text x="39" y="55" textAnchor="middle" className="svg-k-censor">
                  REDACTED
                </text>
              </g>
            ) : (
              <text x="39" y="56" textAnchor="middle" className="svg-mono" fill="var(--ink-3)">
                7-ENC
              </text>
            )}
          </g>

          {/* Bottom status bar inside Airlock */}
          <line x1="14" y1="122" x2="270" y2="122" stroke="var(--rule)" strokeWidth="1" />
          <text x="14" y="138" className="svg-mono" fill="var(--ink-2)">
            {grant.itemRef}
          </text>

          {/* Mechanical Stop-All Shutter Overlay */}
          {killSwitch && (
            <g>
              <rect x="2" y="26" width="280" height="122" fill="var(--vermilion-tint)" opacity="0.88" />
              <line x1="2" y1="54" x2="282" y2="54" stroke="var(--vermilion)" strokeWidth="1.5" strokeDasharray="8 6" />
              <line x1="2" y1="118" x2="282" y2="118" stroke="var(--vermilion)" strokeWidth="1.5" strokeDasharray="8 6" />
              <rect x="52" y="68" width="180" height="36" fill="var(--vermilion)" />
              <text x="142" y="90" textAnchor="middle" className="svg-k-inv">
                SHUTTER LOCKED · STOP-ALL
              </text>
            </g>
          )}
        </g>

        {/* TRACK 2: Airlock -> Upstream (Injected Sealed Auth) */}
        <g>
          <line
            x1="582"
            y1="62"
            x2="692"
            y2="62"
            stroke={reachedUpstream ? 'var(--forest)' : 'var(--rule)'}
            strokeWidth={reachedUpstream ? '1.75' : '1.2'}
            strokeDasharray={reachedUpstream ? undefined : '3 4'}
            markerEnd={reachedUpstream ? 'url(#arr-ok)' : 'url(#arr-muted)'}
          />
          <text x="637" y="53" textAnchor="middle" className="svg-k">
            {reachedUpstream ? 'SEALED AUTH' : 'BLOCKED'}
          </text>
          {reachedUpstream && (
            <circle r="4" cy="62" fill="var(--forest)">
              <animate attributeName="cx" from="588" to="688" dur="1.4s" repeatCount="indefinite" />
            </circle>
          )}
        </g>

        {/* TRACK 3: Upstream -> Airlock (Raw Response / 302 Trap) */}
        <g>
          <line
            x1="696"
            y1="122"
            x2="586"
            y2="122"
            stroke={
              blockedRedirect
                ? 'var(--vermilion)'
                : scrubbed
                  ? 'var(--vermilion)'
                  : allowed
                    ? 'var(--forest)'
                    : 'var(--rule)'
            }
            strokeWidth={reachedUpstream ? '1.75' : '1.2'}
            strokeDasharray={reachedUpstream ? (blockedRedirect ? '4 3' : undefined) : '3 4'}
            markerEnd={
              blockedRedirect || scrubbed
                ? 'url(#arr-red)'
                : allowed
                  ? 'url(#arr-ok)'
                  : 'url(#arr-muted)'
            }
          />
          <text x="641" y="140" textAnchor="middle" className="svg-k">
            {blockedRedirect
              ? '302 TRAP HALTED'
              : scrubbed
                ? 'RAW ECHO CAUGHT'
                : allowed
                  ? 'HTTP 200 OK'
                  : 'NO DISPATCH'}
          </text>
        </g>

        {/* NODE 3: UPSTREAM TARGET */}
        <g transform="translate(698, 28)">
          <rect x="3" y="3" width="164" height="122" fill="var(--rule)" opacity="0.5" />
          <rect
            x="0"
            y="0"
            width="164"
            height="122"
            fill="var(--surface)"
            stroke={reachedUpstream ? 'var(--ink)' : 'var(--rule)'}
            strokeWidth="1.5"
          />
          <rect
            x="0"
            y="0"
            width="164"
            height="24"
            fill="var(--paper-alt)"
            stroke={reachedUpstream ? 'var(--ink)' : 'var(--rule)'}
            strokeWidth="1.5"
          />
          <text x="10" y="16" className="svg-k">03 · UPSTREAM TARGET</text>
          <text x="10" y="48" className="svg-mono" fill="var(--ink)">
            {targetHost.length > 20 ? `${targetHost.slice(0, 19)}…` : targetHost}
          </text>
          <text x="10" y="68" className="svg-sub">
            {reachedUpstream ? 'Received injected auth' : 'Never contacted'}
          </text>
          <line x1="10" y1="82" x2="154" y2="82" stroke="var(--rule)" strokeWidth="1" />
          <text x="10" y="100" className="svg-k">STATUS:</text>
          <text
            x="10"
            y="114"
            className="svg-mono"
            fill={
              blockedEarly
                ? 'var(--vermilion)'
                : blockedRedirect
                  ? 'var(--vermilion)'
                  : pendingApproval
                    ? 'var(--ochre)'
                    : 'var(--forest)'
            }
          >
            {blockedEarly
              ? 'UNREACHED'
              : blockedRedirect
                ? '302 REJECTED'
                : pendingApproval
                  ? 'WAITING'
                  : `HTTP ${evaluation.httpStatus}`}
          </text>
        </g>
      </svg>
    </div>
  );
}
