import React from 'react';
import type { GateVerdict } from '@cryptgate/engine';

export interface LiveAirlockSchematicProps {
  gateId: string | null;
  upstreamOrigin: string;
  readOnly: boolean;
  requireApproval: boolean;
  revoked: boolean;
  pendingCount: number;
  latestVerdict: GateVerdict | 'STANDBY';
  latestReason: string;
  latestRedactions: number;
  latestHttpStatus: number | null;
  callerLabel?: string;
}

/**
 * Compact, real-time SVG Airlock Schematic for `01 Live Gate`.
 * Updates live as real HTTP / Streamable HTTP MCP calls pass through `/g/:id/*`,
 * pause on Cloudflare Durable Object for human approval, or get blocked/scrubbed.
 */
export function LiveAirlockSchematic({
  gateId,
  upstreamOrigin,
  readOnly,
  requireApproval,
  revoked,
  pendingCount,
  latestVerdict,
  latestReason,
  latestRedactions,
  latestHttpStatus,
  callerLabel,
}: LiveAirlockSchematicProps): React.ReactElement {
  const isStandby = !gateId || latestVerdict === 'STANDBY';
  const isPaused = !revoked && (pendingCount > 0 || latestVerdict === 'PENDING_APPROVAL');
  const isBlocked = revoked || latestVerdict === 'BLOCKED';
  const isRedirectBlocked = latestReason === 'REDIRECT_BLOCKED';
  const isEarlyBlock = isBlocked && !isRedirectBlocked;
  const isRedacted = !revoked && !isPaused && latestVerdict === 'REDACTED';
  const isAllowed = !revoked && !isPaused && latestVerdict === 'ALLOWED';

  const reachedUpstream = !isStandby && !isEarlyBlock && !isPaused;
  const returnedClean = isRedacted || isAllowed;

  const accent = isBlocked
    ? 'var(--vermilion)'
    : isPaused
      ? 'var(--ochre)'
      : isRedacted
        ? 'var(--ink)'
        : isAllowed
          ? 'var(--forest)'
          : 'var(--ink-3)';

  const statusText = revoked
    ? 'GATE REVOKED · HTTP 410 LOCKED'
    : isPaused
      ? 'LIVE WIRE PAUSED · AWAITING OPERATOR CLEARANCE'
      : isBlocked
        ? `INTERCEPTED · HTTP ${latestHttpStatus ?? 403} ${latestReason}`
        : isRedacted
          ? `BLACKOUT COMPLETE · ${latestRedactions} ENCODINGS SCRUBBED`
          : isAllowed
            ? `ZERO-SECRET DELIVERED · HTTP ${latestHttpStatus ?? 200}`
            : 'AIRLOCK ARMED · READY TO MINT OR RUN LIVE ATTACK';

  const shortOrigin = upstreamOrigin.replace(/^https?:\/\//, '').slice(0, 24);
  const shortGate = gateId ? `/g/${gateId}` : '/g/<disposable-id>';

  return (
    <div className="airlock-card" style={{ marginBottom: 14 }}>
      <div className="airlock-head">
        <span className="eyebrow">Live Edge Airlock Schematic · {shortGate}</span>
        <span className="airlock-caption" style={{ color: accent }}>
          {statusText}
        </span>
      </div>

      <svg
        className="airlock-svg"
        viewBox="0 0 880 162"
        role="img"
        aria-label={`Live disposable gate airlock: ${statusText}`}
      >
        <defs>
          <pattern id="live-bp-grid" width="20" height="20" patternUnits="userSpaceOnUse">
            <path
              d="M 20 0 L 0 0 0 20"
              fill="none"
              stroke="var(--rule)"
              strokeWidth="0.6"
              opacity="0.55"
            />
          </pattern>
          <marker id="l-arr-ink" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M 0 1.5 L 8.5 5 L 0 8.5 z" fill="var(--ink)" />
          </marker>
          <marker id="l-arr-ok" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M 0 1.5 L 8.5 5 L 0 8.5 z" fill="var(--forest)" />
          </marker>
          <marker id="l-arr-red" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M 0 1.5 L 8.5 5 L 0 8.5 z" fill="var(--vermilion)" />
          </marker>
          <marker id="l-arr-warn" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M 0 1.5 L 8.5 5 L 0 8.5 z" fill="var(--ochre)" />
          </marker>
          <marker id="l-arr-muted" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M 0 1.5 L 8.5 5 L 0 8.5 z" fill="var(--ink-3)" />
          </marker>
        </defs>

        <rect x="0" y="0" width="880" height="162" fill="url(#live-bp-grid)" />

        {/* NODE 1: UNTRUSTED CALLER / KIRO CREW AGENT */}
        <g transform="translate(18, 20)">
          <rect x="3" y="3" width="170" height="118" fill="var(--rule)" opacity="0.45" />
          <rect x="0" y="0" width="170" height="118" fill="var(--surface)" stroke="var(--ink)" strokeWidth="1.5" />
          <rect x="0" y="0" width="170" height="22" fill="var(--paper-alt)" stroke="var(--ink)" strokeWidth="1.5" />
          <text x="10" y="15" className="svg-k">01 · AGENT / CURL / MCP</text>
          <text x="10" y="44" className="svg-title" style={{ fontSize: 13 }}>
            {callerLabel || 'Kiro Crew / Client'}
          </text>
          <text x="10" y="62" className="svg-sub">Holds only /g/&lt;id&gt; URL</text>
          <line x1="10" y1="76" x2="160" y2="76" stroke="var(--rule)" strokeWidth="1" />
          <text x="10" y="93" className="svg-k">RAW API KEY:</text>
          <text x="10" y="108" className="svg-mono" fill="var(--forest)">never exposed (0 bytes)</text>
        </g>

        {/* TRACK 1: Agent -> Airlock */}
        <g>
          <line
            x1="188"
            y1="56"
            x2="288"
            y2="56"
            stroke={isEarlyBlock ? 'var(--vermilion)' : isPaused ? 'var(--ochre)' : 'var(--ink)'}
            strokeWidth="1.75"
            strokeDasharray={isEarlyBlock || isStandby ? '5 4' : undefined}
            markerEnd={
              isEarlyBlock
                ? 'url(#l-arr-red)'
                : isPaused
                  ? 'url(#l-arr-warn)'
                  : 'url(#l-arr-ink)'
            }
          />
          <text x="238" y="47" textAnchor="middle" className="svg-k">
            {isPaused ? 'HELD OPEN' : 'HTTP / MCP'}
          </text>
          {!isStandby && !revoked && (
            <circle
              r="3.8"
              cy="56"
              fill={isEarlyBlock ? 'var(--vermilion)' : isPaused ? 'var(--ochre)' : 'var(--ink)'}
            >
              <animate
                attributeName="cx"
                from="194"
                to={isEarlyBlock ? '276' : '284'}
                dur={isPaused ? '1.1s' : '1.4s'}
                repeatCount="indefinite"
              />
            </circle>
          )}
        </g>

        {/* TRACK 4: Return Airlock -> Agent */}
        <g>
          <line
            x1="288"
            y1="104"
            x2="188"
            y2="104"
            stroke={
              isBlocked
                ? 'var(--vermilion)'
                : isRedacted
                  ? 'var(--ink)'
                  : isAllowed
                    ? 'var(--forest)'
                    : 'var(--rule-strong)'
            }
            strokeWidth={returnedClean || isBlocked ? '1.75' : '1.1'}
            strokeDasharray={returnedClean ? undefined : '4 4'}
            markerEnd={
              isBlocked
                ? 'url(#l-arr-red)'
                : isRedacted
                  ? 'url(#l-arr-ink)'
                  : isAllowed
                    ? 'url(#l-arr-ok)'
                    : 'url(#l-arr-muted)'
            }
          />
          <text x="238" y="121" textAnchor="middle" className="svg-k">
            {isBlocked
              ? `HTTP ${latestHttpStatus ?? 403}`
              : isRedacted
                ? `${latestRedactions}x BLACKOUT`
                : isAllowed
                  ? 'CLEAN JSON'
                  : 'SCRUBBED OUT'}
          </text>
        </g>

        {/* NODE 2: CRYPTGATE DISPOSABLE EDGE AIRLOCK */}
        <g transform="translate(292, 14)">
          <rect x="4" y="4" width="296" height="132" fill="var(--rule)" opacity="0.5" />
          <rect
            x="0"
            y="0"
            width="296"
            height="132"
            fill="var(--surface)"
            stroke={accent}
            strokeWidth="2"
          />
          <rect
            x="0"
            y="0"
            width="296"
            height="24"
            fill={isBlocked ? 'var(--vermilion)' : isPaused ? 'var(--ochre)' : 'var(--ink)'}
          />
          <text x="10" y="16" className="svg-k-inv">
            02 · CRYPTGATE EDGE AIRLOCK · SQLITE DO
          </text>

          {/* 3 internal hardware chambers */}
          <g transform="translate(10, 34)">
            <rect
              x="0"
              y="0"
              width="86"
              height="56"
              fill={isEarlyBlock ? 'var(--vermilion-soft)' : 'var(--paper)'}
              stroke={isEarlyBlock ? 'var(--vermilion)' : 'var(--rule-strong)'}
              strokeWidth="1.2"
            />
            <text x="7" y="15" className="svg-k">BOUNDS</text>
            <text
              x="7"
              y="33"
              className="svg-mono"
              fill={isEarlyBlock ? 'var(--vermilion)' : 'var(--forest)'}
            >
              {isEarlyBlock ? 'BLOCKED' : readOnly ? 'READ-ONLY' : 'SCOPED'}
            </text>
            <text x="7" y="48" className="svg-sub">SSRF · Path</text>

            <rect
              x="95"
              y="0"
              width="86"
              height="56"
              fill={isPaused ? 'var(--ochre-soft)' : 'var(--paper)'}
              stroke={isPaused ? 'var(--ochre)' : 'var(--rule-strong)'}
              strokeWidth={isPaused ? '1.8' : '1.2'}
            />
            <text x="102" y="15" className="svg-k">HUMAN SEAL</text>
            <text
              x="102"
              y="33"
              className="svg-mono"
              fill={isPaused ? 'var(--ochre)' : 'var(--ink)'}
            >
              {isPaused ? 'PAUSED!' : requireApproval ? 'OP-LOCKED' : 'AUTO'}
            </text>
            <text x="102" y="48" className="svg-sub">256-bit Op</text>

            <rect
              x="190"
              y="0"
              width="86"
              height="56"
              fill={isRedacted ? 'var(--ink)' : 'var(--paper)'}
              stroke={isRedacted ? 'var(--ink)' : 'var(--rule-strong)'}
              strokeWidth="1.2"
            />
            <text x="197" y="15" className={isRedacted ? 'svg-k-inv' : 'svg-k'}>
              SCRUBBER
            </text>
            <text
              x="197"
              y="33"
              className="svg-mono"
              fill={isRedacted ? '#f4efe6' : 'var(--ink)'}
            >
              {isRedacted ? `${latestRedactions} REDACTED` : '7 FORMATS'}
            </text>
            <text x="197" y="48" className={isRedacted ? 'svg-k-censor' : 'svg-sub'}>
              B64·Hex·URL
            </text>
          </g>

          <line x1="10" y1="102" x2="286" y2="102" stroke="var(--rule)" strokeWidth="1" />
          <text x="10" y="120" className="svg-k">
            SECRET INJECTED ONLY HERE · ECDSA P-256 HASH-CHAINED
          </text>
        </g>

        {/* TRACK 2: Airlock -> Upstream */}
        <g>
          <line
            x1="588"
            y1="56"
            x2="688"
            y2="56"
            stroke={reachedUpstream ? 'var(--forest)' : 'var(--rule-strong)'}
            strokeWidth={reachedUpstream ? '1.75' : '1.1'}
            strokeDasharray={reachedUpstream ? undefined : '4 4'}
            markerEnd={reachedUpstream ? 'url(#l-arr-ok)' : 'url(#l-arr-muted)'}
          />
          <text x="638" y="47" textAnchor="middle" className="svg-k">
            {reachedUpstream ? '+AUTH HEADER' : 'SEALED'}
          </text>
          {reachedUpstream && (
            <circle r="3.8" cy="56" fill="var(--forest)">
              <animate attributeName="cx" from="594" to="682" dur="1.3s" repeatCount="indefinite" />
            </circle>
          )}
        </g>

        {/* TRACK 3: Upstream -> Airlock */}
        <g>
          <line
            x1="688"
            y1="104"
            x2="588"
            y2="104"
            stroke={
              isRedirectBlocked
                ? 'var(--vermilion)'
                : reachedUpstream
                  ? 'var(--ink)'
                  : 'var(--rule-strong)'
            }
            strokeWidth={reachedUpstream ? '1.75' : '1.1'}
            strokeDasharray={reachedUpstream && !isRedirectBlocked ? undefined : '4 4'}
            markerEnd={
              isRedirectBlocked
                ? 'url(#l-arr-red)'
                : reachedUpstream
                  ? 'url(#l-arr-ink)'
                  : 'url(#l-arr-muted)'
            }
          />
          <text x="638" y="121" textAnchor="middle" className="svg-k">
            {isRedirectBlocked ? '302 BLOCKED' : reachedUpstream ? 'RAW ECHO' : 'NO-3XX'}
          </text>
        </g>

        {/* NODE 3: UPSTREAM API */}
        <g transform="translate(692, 20)">
          <rect x="3" y="3" width="170" height="118" fill="var(--rule)" opacity="0.45" />
          <rect
            x="0"
            y="0"
            width="170"
            height="118"
            fill="var(--surface)"
            stroke={isRedirectBlocked ? 'var(--vermilion)' : 'var(--ink)'}
            strokeWidth="1.5"
          />
          <rect x="0" y="0" width="170" height="22" fill="var(--paper-alt)" stroke="var(--ink)" strokeWidth="1.5" />
          <text x="10" y="15" className="svg-k">03 · UPSTREAM TARGET</text>
          <text x="10" y="44" className="svg-title" style={{ fontSize: 12.5 }}>
            {shortOrigin}
          </text>
          <text x="10" y="62" className="svg-sub">
            {upstreamOrigin.startsWith('https://') ? 'Real Internet HTTPS API' : 'Built-in Adversarial Rig'}
          </text>
          <line x1="10" y1="76" x2="160" y2="76" stroke="var(--rule)" strokeWidth="1" />
          <text x="10" y="93" className="svg-k">DISPATCH:</text>
          <text
            x="10"
            y="108"
            className="svg-mono"
            fill={isRedirectBlocked ? 'var(--vermilion)' : reachedUpstream ? 'var(--forest)' : 'var(--ink-3)'}
          >
            {isRedirectBlocked ? '302 HALTED' : reachedUpstream ? 'verified HTTPS' : 'waiting'}
          </text>
        </g>
      </svg>
    </div>
  );
}
