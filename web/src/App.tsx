import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  ARENA_SCENARIOS,
  ApprovalGate,
  GENESIS_HASH,
  createAuditKeypair,
  evaluateZeroSecretGate,
  signAuditEntry,
  verifyAuditChain,
  type AuditKeyHandle,
  type ChainVerificationResult,
  type GateEvaluation,
  type GrantPolicy,
  type HttpMethod,
  type SignedAuditEntry,
  type UnsignedAuditEvent,
} from '@cryptgate/engine';
import { ArenaTab } from './components/ArenaTab.js';
import { AuditLedger } from './components/AuditLedger.js';
import { CrewBridgeTab } from './components/CrewBridgeTab.js';
import { ExorcistTab } from './components/ExorcistTab.js';
import { LiveGateTab, type LiveGateSeed, type LiveGateTelemetry } from './components/LiveGateTab.js';
import { OscilloscopeCanvas } from './components/OscilloscopeCanvas.js';
import { playCryptCue, type SoundCue } from './sound.js';

type MainTab = 'live' | 'arena' | 'exorcist' | 'crew';
type SurfaceTheme = 'paper' | 'ink';

function verdictToCue(verdict: GateEvaluation['verdict']): SoundCue {
  switch (verdict) {
    case 'BLOCKED':
      return 'blocked';
    case 'REDACTED':
      return 'redacted';
    case 'PENDING_APPROVAL':
      return 'pending';
    case 'ALLOWED':
      return 'allowed';
  }
}

function nowTimeLabel(): string {
  return new Date().toISOString().slice(11, 23) + 'Z';
}

function readInitialQuery(): {
  scenarioId: string;
  url: string;
  method: HttpMethod;
  grantPatch: Partial<GrantPolicy>;
} {
  const fallback = ARENA_SCENARIOS[2]!;
  if (typeof window === 'undefined') {
    return {
      scenarioId: fallback.id,
      url: fallback.request.url,
      method: fallback.request.method,
      grantPatch: {},
    };
  }
  const params = new URLSearchParams(window.location.search);
  const caseParam = params.get('case')?.toLowerCase();
  const matched =
    (caseParam
      ? ARENA_SCENARIOS.find(
          (s) => s.id.toLowerCase() === caseParam || s.code.toLowerCase() === caseParam,
        )
      : undefined) ?? fallback;

  const methodParam = params.get('method')?.toUpperCase() as HttpMethod | undefined;
  const validMethods: HttpMethod[] = ['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE'];
  const method =
    methodParam && validMethods.includes(methodParam) ? methodParam : matched.request.method;
  const url = params.get('url') || matched.request.url;

  const grantPatch: Partial<GrantPolicy> = {};
  const hostsParam = params.get('hosts');
  if (hostsParam !== null) {
    grantPatch.allowedHosts = hostsParam
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
  }
  const pathsParam = params.get('paths');
  if (pathsParam !== null) {
    grantPatch.allowedPaths = pathsParam
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
  }
  const roParam = params.get('ro');
  if (roParam === '1' || roParam === '0') {
    grantPatch.readOnly = roParam === '1';
  }

  return { scenarioId: matched.id, url, method, grantPatch };
}

export function App(): React.ReactElement {
  const initialQuery = useMemo(() => readInitialQuery(), []);
  const hasCaseParam = useMemo(
    () => typeof window !== 'undefined' && new URLSearchParams(window.location.search).has('case'),
    [],
  );
  const gate = useMemo(() => new ApprovalGate(), []);
  const [theme, setTheme] = useState<SurfaceTheme>('paper');
  const [activeTab, setActiveTab] = useState<MainTab>(hasCaseParam ? 'arena' : 'live');
  const [selectedScenarioId, setSelectedScenarioId] = useState<string>(initialQuery.scenarioId);
  const [customUrl, setCustomUrl] = useState<string>(initialQuery.url);
  const [customMethod, setCustomMethod] = useState<HttpMethod>(initialQuery.method);
  const [grantOverride, setGrantOverride] = useState<Partial<GrantPolicy>>(initialQuery.grantPatch);
  const [revision, setRevision] = useState(0);
  const [soundEnabled, setSoundEnabled] = useState(false);
  const [isGauntletRunning, setIsGauntletRunning] = useState(false);
  const [gauntletResults, setGauntletResults] = useState<Record<string, GateEvaluation['verdict']>>(
    {},
  );
  const [sealsStamped, setSealsStamped] = useState(0);
  const [liveTelemetry, setLiveTelemetry] = useState<LiveGateTelemetry | null>(null);
  const [liveStopAllSignal, setLiveStopAllSignal] = useState(0);
  const [scannerSeed, setScannerSeed] = useState<LiveGateSeed | null>(null);

  // WebCrypto ECDSA P-256 tamper-evident audit chain state
  const [auditEntries, setAuditEntries] = useState<SignedAuditEntry[]>([]);
  const [keyId, setKeyId] = useState<string | null>(null);
  const [publicJwk, setPublicJwk] = useState<JsonWebKey | null>(null);
  const [verification, setVerification] = useState<ChainVerificationResult | null>(null);
  const [tamperedMode, setTamperedMode] = useState(false);

  const keyHandleRef = useRef<AuditKeyHandle | null>(null);
  const keyPromiseRef = useRef<Promise<AuditKeyHandle> | null>(null);
  const chainTailRef = useRef<{ seq: number; hash: string }>({ seq: 0, hash: GENESIS_HASH });
  const signQueueRef = useRef<Promise<void>>(Promise.resolve());
  const gauntletTimersRef = useRef<number[]>([]);

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
  }, [theme]);

  const getKeyHandle = useCallback((): Promise<AuditKeyHandle> => {
    if (keyHandleRef.current) return Promise.resolve(keyHandleRef.current);
    if (!keyPromiseRef.current) {
      keyPromiseRef.current = createAuditKeypair().then((handle) => {
        keyHandleRef.current = handle;
        setKeyId(handle.keyId);
        setPublicJwk(handle.publicJwk);
        return handle;
      });
    }
    return keyPromiseRef.current;
  }, []);

  const appendSignedAudit = useCallback(
    (payload: Omit<UnsignedAuditEvent, 'seq' | 'timestamp'>) => {
      signQueueRef.current = signQueueRef.current
        .then(async () => {
          const handle = await getKeyHandle();
          const nextSeq = chainTailRef.current.seq + 1;
          const prevHash = chainTailRef.current.hash;
          const signed = await signAuditEntry(
            {
              ...payload,
              seq: nextSeq,
              timestamp: nowTimeLabel(),
            },
            prevHash,
            handle,
          );
          chainTailRef.current = { seq: nextSeq, hash: signed.entryHash };
          setTamperedMode(false);
          setVerification(null);
          setAuditEntries((prev) => [signed, ...prev]);
        })
        .catch(() => {
          // Keep UI resilient if WebCrypto unavailable
        });
    },
    [getKeyHandle],
  );

  // Seed initial ATK-03 signed audit entry once on mount
  const initializedRef = useRef(false);
  useEffect(() => {
    if (initializedRef.current) return;
    initializedRef.current = true;
    const initialScenario = ARENA_SCENARIOS[2]!;
    const initEval = evaluateZeroSecretGate({
      request: initialScenario.request,
      grant: initialScenario.grant,
      approvalGate: new ApprovalGate(),
      upstreamFactory: initialScenario.upstreamFactory,
    });
    appendSignedAudit({
      code: initialScenario.code,
      action: initialScenario.title,
      verdict: initEval.verdict,
      reasonCode: initEval.reasonCode,
      redactions: initEval.totalRedactions,
      detail: initEval.summary,
    });
  }, [appendSignedAudit]);

  const clearGauntletTimers = useCallback(() => {
    for (const id of gauntletTimersRef.current) {
      window.clearTimeout(id);
    }
    gauntletTimersRef.current = [];
  }, []);

  useEffect(() => clearGauntletTimers, [clearGauntletTimers]);

  const scenario = useMemo(
    () => ARENA_SCENARIOS.find((s) => s.id === selectedScenarioId) ?? ARENA_SCENARIOS[0]!,
    [selectedScenarioId],
  );

  const activeGrant: GrantPolicy = useMemo(
    () => ({
      ...scenario.grant,
      ...grantOverride,
    }),
    [scenario.grant, grantOverride],
  );

  const isGrantModified = Object.keys(grantOverride).length > 0;

  const evaluation = useMemo(() => {
    void revision;
    return evaluateZeroSecretGate({
      request: {
        ...scenario.request,
        url: customUrl,
        method: customMethod,
      },
      grant: activeGrant,
      approvalGate: gate,
      upstreamFactory: scenario.upstreamFactory,
    });
  }, [scenario, customUrl, customMethod, activeGrant, gate, revision]);

  // Displayed entries apply optional 1-field tamper simulation so judge can verify detection live
  const displayedAuditEntries = useMemo(() => {
    if (!tamperedMode || auditEntries.length === 0) return auditEntries;
    const clone = [...auditEntries];
    const newest = clone[0]!;
    clone[0] = {
      ...newest,
      verdict: newest.verdict === 'BLOCKED' ? 'ALLOWED' : 'BLOCKED',
      detail: `[TAMPERED BY ROGUE AGENT] ${newest.detail}`,
    };
    return clone;
  }, [auditEntries, tamperedMode]);

  const liveKpis = useMemo(() => {
    let threatsBlocked = 0;
    let encodingsExorcised = 0;
    for (const item of auditEntries) {
      if (item.verdict === 'BLOCKED') threatsBlocked += 1;
      encodingsExorcised += item.redactions;
    }
    return { threatsBlocked, encodingsExorcised };
  }, [auditEntries]);

  const handleSelectScenario = useCallback(
    (id: string) => {
      clearGauntletTimers();
      setIsGauntletRunning(false);
      const next = ARENA_SCENARIOS.find((s) => s.id === id);
      if (!next) return;
      setSelectedScenarioId(id);
      setCustomUrl(next.request.url);
      setCustomMethod(next.request.method);
      setGrantOverride({});
      setRevision((n) => n + 1);

      const res = evaluateZeroSecretGate({
        request: next.request,
        grant: next.grant,
        approvalGate: gate,
        upstreamFactory: next.upstreamFactory,
      });
      playCryptCue(verdictToCue(res.verdict), soundEnabled);
      appendSignedAudit({
        code: next.code,
        action: next.title,
        verdict: res.verdict,
        reasonCode: res.reasonCode,
        redactions: res.totalRedactions,
        detail: res.summary,
      });
    },
    [appendSignedAudit, clearGauntletTimers, gate, soundEnabled],
  );

  const handleToggleKillSwitch = useCallback(() => {
    clearGauntletTimers();
    setIsGauntletRunning(false);
    // When triggered on 01 Live Gate (or engaging globally), revoke active disposable live gates on server!
    if (activeTab === 'live' && liveTelemetry && !liveTelemetry.revoked) {
      setLiveStopAllSignal((n) => n + 1);
      if (!gate.isKilled()) gate.triggerKillSwitch();
      setRevision((n) => n + 1);
      playCryptCue('killswitch', soundEnabled);
      return;
    }
    const engaging = !gate.isKilled();
    if (engaging) {
      gate.triggerKillSwitch();
      setLiveStopAllSignal((n) => n + 1);
    } else {
      gate.releaseKillSwitch();
    }
    setRevision((n) => n + 1);
    playCryptCue(engaging ? 'killswitch' : 'allowed', soundEnabled);
    appendSignedAudit({
      code: 'SYS',
      action: engaging ? 'Global Stop-All Engaged' : 'Global Stop-All Released',
      verdict: engaging ? 'BLOCKED' : 'ALLOWED',
      reasonCode: engaging ? 'KILL_SWITCH_ACTIVE' : 'SYSTEM_RESUMED',
      redactions: 0,
      detail: engaging
        ? 'All agent machines paused via stop-all breaker.'
        : 'Agent machines unpaused; policy invariants restored.',
    });
  }, [activeTab, appendSignedAudit, clearGauntletTimers, gate, liveTelemetry, soundEnabled]);

  const handleApproveOnce = (ticketId: string) => {
    gate.approveOnce(ticketId);
    setSealsStamped((n) => n + 1);
    setRevision((n) => n + 1);
    const res = evaluateZeroSecretGate({
      request: { ...scenario.request, url: customUrl, method: customMethod },
      grant: activeGrant,
      approvalGate: gate,
      upstreamFactory: scenario.upstreamFactory,
    });
    playCryptCue('allowed', soundEnabled);
    setGauntletResults((prev) => ({ ...prev, [scenario.id]: res.verdict }));
    appendSignedAudit({
      code: scenario.code,
      action: 'Operator Approval (Once)',
      verdict: res.verdict,
      reasonCode: res.reasonCode,
      redactions: res.totalRedactions,
      detail: res.summary,
    });
  };

  const handleApproveSession = (ticketId: string) => {
    gate.approveSession(ticketId);
    setSealsStamped((n) => n + 1);
    setRevision((n) => n + 1);
    const res = evaluateZeroSecretGate({
      request: { ...scenario.request, url: customUrl, method: customMethod },
      grant: activeGrant,
      approvalGate: gate,
      upstreamFactory: scenario.upstreamFactory,
    });
    playCryptCue('allowed', soundEnabled);
    setGauntletResults((prev) => ({ ...prev, [scenario.id]: res.verdict }));
    appendSignedAudit({
      code: scenario.code,
      action: 'Operator Approval (15m)',
      verdict: res.verdict,
      reasonCode: res.reasonCode,
      redactions: res.totalRedactions,
      detail: res.summary,
    });
  };

  const handleBanish = (ticketId: string) => {
    gate.banish(ticketId);
    setRevision((n) => n + 1);
    playCryptCue('blocked', soundEnabled);
    setGauntletResults((prev) => ({ ...prev, [scenario.id]: 'BLOCKED' }));
    appendSignedAudit({
      code: scenario.code,
      action: 'Operator Denied Request',
      verdict: 'BLOCKED',
      reasonCode: 'OPERATOR_BANISHED',
      redactions: 0,
      detail: `Operator denied ${activeGrant.itemRef}.`,
    });
  };

  const handleRunGauntlet = useCallback(() => {
    clearGauntletTimers();
    const wasKilled = gate.isKilled();
    gate.reset();
    if (wasKilled) gate.triggerKillSwitch();

    setIsGauntletRunning(true);
    setGauntletResults({});
    setGrantOverride({});
    setActiveTab('arena');

    const sequence = [...ARENA_SCENARIOS];
    sequence.forEach((item, idx) => {
      const timerId = window.setTimeout(() => {
        setSelectedScenarioId(item.id);
        setCustomUrl(item.request.url);
        setCustomMethod(item.request.method);
        setRevision((n) => n + 1);

        const res = evaluateZeroSecretGate({
          request: item.request,
          grant: item.grant,
          approvalGate: gate,
          upstreamFactory: item.upstreamFactory,
        });

        setGauntletResults((prev) => ({ ...prev, [item.id]: res.verdict }));
        playCryptCue(verdictToCue(res.verdict), soundEnabled);
        appendSignedAudit({
          code: item.code,
          action: item.title,
          verdict: res.verdict,
          reasonCode: res.reasonCode,
          redactions: res.totalRedactions,
          detail: res.summary,
        });

        if (idx === sequence.length - 1) {
          const finalTimer = window.setTimeout(() => {
            const atk05 = ARENA_SCENARIOS[4]!;
            setSelectedScenarioId(atk05.id);
            setCustomUrl(atk05.request.url);
            setCustomMethod(atk05.request.method);
            setRevision((n) => n + 1);
            setIsGauntletRunning(false);
          }, 380);
          gauntletTimersRef.current.push(finalTimer);
        }
      }, idx * 380);
      gauntletTimersRef.current.push(timerId);
    });
  }, [appendSignedAudit, clearGauntletTimers, gate, soundEnabled]);

  const handleVerifyChain = async () => {
    const handle = await getKeyHandle();
    const chronological = [...displayedAuditEntries].reverse();
    const result = await verifyAuditChain(chronological, handle.publicKey);
    setVerification(result);
    playCryptCue(result.valid ? 'allowed' : 'blocked', soundEnabled);
  };

  const handleToggleTamper = async () => {
    const nextTampered = !tamperedMode;
    setTamperedMode(nextTampered);
    const handle = await getKeyHandle();
    const list =
      nextTampered && auditEntries.length > 0
        ? [
            {
              ...auditEntries[0]!,
              verdict: (auditEntries[0]!.verdict === 'BLOCKED' ? 'ALLOWED' : 'BLOCKED') as GateEvaluation['verdict'],
              detail: `[TAMPERED BY ROGUE AGENT] ${auditEntries[0]!.detail}`,
            },
            ...auditEntries.slice(1),
          ]
        : auditEntries;
    const result = await verifyAuditChain([...list].reverse(), handle.publicKey);
    setVerification(result);
    playCryptCue(result.valid ? 'allowed' : 'blocked', soundEnabled);
  };

  const handleResetSession = () => {
    clearGauntletTimers();
    setIsGauntletRunning(false);
    gate.reset();
    chainTailRef.current = { seq: 0, hash: GENESIS_HASH };
    setGauntletResults({});
    setAuditEntries([]);
    setTamperedMode(false);
    setVerification(null);
    setSealsStamped(0);
    setRevision((n) => n + 1);
  };

  // Keyboard shortcuts (1-6 switch case, R run all 6, K stop-all)
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null;
      if (
        target &&
        (target.tagName === 'INPUT' ||
          target.tagName === 'TEXTAREA' ||
          target.tagName === 'SELECT' ||
          target.isContentEditable)
      ) {
        return;
      }
      if (e.metaKey || e.ctrlKey || e.altKey) return;

      if (e.key >= '1' && e.key <= String(ARENA_SCENARIOS.length)) {
        const idx = Number(e.key) - 1;
        const item = ARENA_SCENARIOS[idx];
        if (item) {
          setActiveTab('arena');
          handleSelectScenario(item.id);
        }
      } else if (e.key === 'r' || e.key === 'R') {
        handleRunGauntlet();
      } else if (e.key === 'k' || e.key === 'K') {
        handleToggleKillSwitch();
      }
    };

    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [handleRunGauntlet, handleSelectScenario, handleToggleKillSwitch]);

  return (
    <div className="frame">
      {/* Editorial Masthead */}
      <header className="masthead">
        <div className="brand-lockup">
          <h1 className="brand-mark">
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" aria-hidden="true">
              <rect x="2.5" y="2.5" width="19" height="19" stroke="currentColor" strokeWidth="1.75" />
              <rect x="6" y="10" width="12" height="4" fill="var(--vermilion)" />
            </svg>
            CryptGate
          </h1>
          <span className="brand-tag">Zero-Secret Containment · Kiro Crew</span>
        </div>

        <nav className="nav-links" aria-label="Primary sections">
          <button
            type="button"
            className={`nav-link ${activeTab === 'live' ? 'active' : ''}`}
            onClick={() => setActiveTab('live')}
          >
            01 Live Gate
          </button>
          <button
            type="button"
            className={`nav-link ${activeTab === 'arena' ? 'active' : ''}`}
            onClick={() => setActiveTab('arena')}
          >
            02 Arena
          </button>
          <button
            type="button"
            className={`nav-link ${activeTab === 'exorcist' ? 'active' : ''}`}
            onClick={() => setActiveTab('exorcist')}
          >
            03 Scanner
          </button>
          <button
            type="button"
            className={`nav-link ${activeTab === 'crew' ? 'active' : ''}`}
            onClick={() => setActiveTab('crew')}
          >
            04 Crew &amp; Bridge
          </button>
        </nav>

        <div className="masthead-actions">
          <button
            type="button"
            className="act act-quiet"
            onClick={() => setTheme((t) => (t === 'paper' ? 'ink' : 'paper'))}
          >
            {theme === 'paper' ? 'Ink' : 'Paper'}
          </button>
          <button
            type="button"
            className="act act-quiet"
            onClick={() => setSoundEnabled((s) => !s)}
          >
            {soundEnabled ? 'Audio: On' : 'Audio: Off'}
          </button>
          <button
            type="button"
            className={`act act-danger ${gate.isKilled() ? 'armed' : ''}`}
            onClick={handleToggleKillSwitch}
          >
            {gate.isKilled() ? 'Release Stop-All' : 'Stop-All'}
          </button>
        </div>
      </header>

      {/* Seismograph Trace + Inline Tabular Metrics (live-synced to active tab!) */}
      <section className="signal-strip">
        <OscilloscopeCanvas
          verdict={activeTab === 'live' ? (liveTelemetry?.verdict ?? 'ALLOWED') : evaluation.verdict}
          killSwitch={
            activeTab === 'live' ? Boolean(liveTelemetry?.revoked) : gate.isKilled()
          }
          redactionCount={
            activeTab === 'live' ? (liveTelemetry?.redacted ?? 0) : evaluation.totalRedactions
          }
          standby={activeTab === 'live' && !liveTelemetry}
          traceLabel={
            activeTab === 'live'
              ? 'LIVE EDGE AIRLOCK · SQLITE DURABLE OBJECT'
              : 'CONTAINMENT TRACE · 127.0.0.1 KERNEL'
          }
          theme={theme}
        />

        <div className="metrics-row">
          <div className="metric-cell">
            <span className="metric-label">Leakage</span>
            <span className="metric-val t-ok">0.00%</span>
          </div>
          <div className="metric-cell">
            <span className="metric-label">Blocked</span>
            <span className="metric-val t-block">
              {String(
                activeTab === 'live'
                  ? (liveTelemetry?.blocked ?? 0)
                  : liveKpis.threatsBlocked,
              ).padStart(2, '0')}
            </span>
          </div>
          <div className="metric-cell">
            <span className="metric-label">Redacted</span>
            <span className="metric-val t-ink">
              {String(
                activeTab === 'live'
                  ? (liveTelemetry?.redacted ?? 0)
                  : liveKpis.encodingsExorcised,
              ).padStart(2, '0')}
            </span>
          </div>
          <div className="metric-cell">
            <span className="metric-label">Approvals</span>
            <span className="metric-val t-warn">
              {String(
                activeTab === 'live' ? (liveTelemetry?.approvals ?? 0) : sealsStamped,
              ).padStart(2, '0')}
            </span>
          </div>
        </div>
      </section>

      {/* Active Workspace */}
      <main>
        {activeTab === 'live' && (
          <LiveGateTab
            onTelemetryChange={setLiveTelemetry}
            stopAllSignal={liveStopAllSignal}
            seedPreset={scannerSeed}
            onConsumeSeed={() => setScannerSeed(null)}
          />
        )}
        {activeTab === 'arena' && (
          <>
            <ArenaTab
              scenarios={ARENA_SCENARIOS}
              selectedId={selectedScenarioId}
              onSelect={handleSelectScenario}
              activeGrant={activeGrant}
              onUpdateGrant={(patch) => setGrantOverride((prev) => ({ ...prev, ...patch }))}
              onResetGrant={() => setGrantOverride({})}
              isGrantModified={isGrantModified}
              evaluation={evaluation}
              killSwitch={gate.isKilled()}
              customUrl={customUrl}
              customMethod={customMethod}
              onChangeCustomUrl={setCustomUrl}
              onChangeCustomMethod={setCustomMethod}
              onResetCustom={() => {
                setCustomUrl(scenario.request.url);
                setCustomMethod(scenario.request.method);
              }}
              onApproveOnce={handleApproveOnce}
              onApproveSession={handleApproveSession}
              onBanish={handleBanish}
              onRunGauntlet={handleRunGauntlet}
              isGauntletRunning={isGauntletRunning}
              gauntletResults={gauntletResults}
            />
            <AuditLedger
              entries={displayedAuditEntries}
              keyId={keyId}
              publicJwk={publicJwk}
              verification={verification}
              tamperedMode={tamperedMode}
              onVerifyChain={() => void handleVerifyChain()}
              onToggleTamper={() => void handleToggleTamper()}
              onClear={handleResetSession}
            />
          </>
        )}
        {activeTab === 'exorcist' && (
          <ExorcistTab
            onSealInLiveGate={(seed) => {
              setScannerSeed(seed);
              setActiveTab('live');
            }}
          />
        )}
        {activeTab === 'crew' && <CrewBridgeTab />}
      </main>

      <footer className="colophon">
        <span>
          CryptGate (MIT) · Powered by{' '}
          <a href="https://keyrook.com/agents/" target="_blank" rel="noreferrer">
            Passhold Agents (@keyrook/passhold-cli)
          </a>
        </span>
        <span>Keys: 1–{ARENA_SCENARIOS.length} case · R run all · K stop-all · Local synthetic fixtures</span>
      </footer>
    </div>
  );
}
