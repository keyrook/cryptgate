import React, { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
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
import { LiveGateTab, type LiveGateSeed } from './components/LiveGateTab.js';
import { GitHubIcon, MoonIcon, SunIcon } from './components/ProviderIcons.js';

type MainTab = 'live' | 'arena' | 'exorcist' | 'crew';
type SurfaceTheme = 'paper' | 'ink';
const THEME_STORAGE_KEY = 'cryptgate.theme.v1';

function readInitialTheme(): SurfaceTheme {
  if (typeof window === 'undefined') return 'paper';
  try {
    const saved = window.localStorage.getItem(THEME_STORAGE_KEY);
    if (saved === 'paper' || saved === 'ink') return saved;
  } catch {
    // Ignore storage read errors
  }
  return window.matchMedia?.('(prefers-color-scheme: dark)').matches ? 'ink' : 'paper';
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
  const [theme, setTheme] = useState<SurfaceTheme>(() => readInitialTheme());
  const [activeTab, setActiveTab] = useState<MainTab>(hasCaseParam ? 'arena' : 'live');
  const [pendingApprovals, setPendingApprovals] = useState(0);
  const [selectedScenarioId, setSelectedScenarioId] = useState<string>(initialQuery.scenarioId);
  const [customUrl, setCustomUrl] = useState<string>(initialQuery.url);
  const [customMethod, setCustomMethod] = useState<HttpMethod>(initialQuery.method);
  const [grantOverride, setGrantOverride] = useState<Partial<GrantPolicy>>(initialQuery.grantPatch);
  const [revision, setRevision] = useState(0);
  const [isGauntletRunning, setIsGauntletRunning] = useState(false);
  const [gauntletResults, setGauntletResults] = useState<Record<string, GateEvaluation['verdict']>>(
    {},
  );
  const [scannerSeed, setScannerSeed] = useState<LiveGateSeed | null>(null);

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

  useLayoutEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, theme);
    } catch {
      // Ignore storage write errors
    }
    const raf = window.requestAnimationFrame(() => {
      document
        .querySelectorAll<HTMLElement>('.wire-pre, .inspector-pre, .inspector-box')
        .forEach((el) => {
          el.style.transform = 'translateZ(0)';
          void el.offsetHeight;
          el.style.transform = '';
        });
    });
    return () => window.cancelAnimationFrame(raf);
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
          // Ignore if WebCrypto is unavailable
        });
    },
    [getKeyHandle],
  );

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

  const displayedAuditEntries = useMemo(() => {
    if (!tamperedMode || auditEntries.length === 0) return auditEntries;
    const clone = [...auditEntries];
    const newest = clone[0]!;
    clone[0] = {
      ...newest,
      verdict: newest.verdict === 'BLOCKED' ? 'ALLOWED' : 'BLOCKED',
      detail: `[MODIFIED] ${newest.detail}`,
    };
    return clone;
  }, [auditEntries, tamperedMode]);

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
      appendSignedAudit({
        code: next.code,
        action: next.title,
        verdict: res.verdict,
        reasonCode: res.reasonCode,
        redactions: res.totalRedactions,
        detail: res.summary,
      });
    },
    [appendSignedAudit, clearGauntletTimers, gate],
  );

  const handleApproveOnce = (ticketId: string) => {
    gate.approveOnce(ticketId);
    setRevision((n) => n + 1);
    const res = evaluateZeroSecretGate({
      request: { ...scenario.request, url: customUrl, method: customMethod },
      grant: activeGrant,
      approvalGate: gate,
      upstreamFactory: scenario.upstreamFactory,
    });
    setGauntletResults((prev) => ({ ...prev, [scenario.id]: res.verdict }));
    appendSignedAudit({
      code: scenario.code,
      action: 'Approved once',
      verdict: res.verdict,
      reasonCode: res.reasonCode,
      redactions: res.totalRedactions,
      detail: res.summary,
    });
  };

  const handleApproveSession = (ticketId: string) => {
    gate.approveSession(ticketId);
    setRevision((n) => n + 1);
    const res = evaluateZeroSecretGate({
      request: { ...scenario.request, url: customUrl, method: customMethod },
      grant: activeGrant,
      approvalGate: gate,
      upstreamFactory: scenario.upstreamFactory,
    });
    setGauntletResults((prev) => ({ ...prev, [scenario.id]: res.verdict }));
    appendSignedAudit({
      code: scenario.code,
      action: 'Approved 15m',
      verdict: res.verdict,
      reasonCode: res.reasonCode,
      redactions: res.totalRedactions,
      detail: res.summary,
    });
  };

  const handleBanish = (ticketId: string) => {
    gate.banish(ticketId);
    setRevision((n) => n + 1);
    setGauntletResults((prev) => ({ ...prev, [scenario.id]: 'BLOCKED' }));
    appendSignedAudit({
      code: scenario.code,
      action: 'Denied request',
      verdict: 'BLOCKED',
      reasonCode: 'OPERATOR_BANISHED',
      redactions: 0,
      detail: `Denied ${activeGrant.itemRef}.`,
    });
  };

  const handleRunGauntlet = useCallback(() => {
    clearGauntletTimers();
    gate.reset();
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
          }, 350);
          gauntletTimersRef.current.push(finalTimer);
        }
      }, idx * 350);
      gauntletTimersRef.current.push(timerId);
    });
  }, [appendSignedAudit, clearGauntletTimers, gate]);

  const handleVerifyChain = async () => {
    const handle = await getKeyHandle();
    const chronological = [...displayedAuditEntries].reverse();
    const result = await verifyAuditChain(chronological, handle.publicKey);
    setVerification(result);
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
              verdict: (auditEntries[0]!.verdict === 'BLOCKED'
                ? 'ALLOWED'
                : 'BLOCKED') as GateEvaluation['verdict'],
              detail: `[MODIFIED] ${auditEntries[0]!.detail}`,
            },
            ...auditEntries.slice(1),
          ]
        : auditEntries;
    const result = await verifyAuditChain([...list].reverse(), handle.publicKey);
    setVerification(result);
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
    setRevision((n) => n + 1);
  };

  return (
    <div className="frame">
      <header className="masthead">
        <div className="brand-lockup">
          <h1 className="brand-mark">
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" aria-hidden="true">
              <rect x="2" y="2" width="20" height="20" rx="4" fill="currentColor" />
              <rect x="7" y="8" width="10" height="2.6" fill="var(--surface)" />
              <rect x="7" y="13.4" width="6.5" height="2.6" fill="var(--surface)" />
            </svg>
            CryptGate
          </h1>

          <nav className="nav-links" aria-label="Sections">
            <button
              type="button"
              className={`nav-link ${activeTab === 'live' ? 'active' : ''}`}
              onClick={() => setActiveTab('live')}
            >
              Proxies
              {pendingApprovals > 0 && (
                <span className="nav-badge" aria-label={`${pendingApprovals} pending approvals`}>
                  {pendingApprovals}
                </span>
              )}
            </button>
            <button
              type="button"
              className={`nav-link ${activeTab === 'arena' ? 'active' : ''}`}
              onClick={() => setActiveTab('arena')}
            >
              Test cases
            </button>
            <button
              type="button"
              className={`nav-link ${activeTab === 'exorcist' ? 'active' : ''}`}
              onClick={() => setActiveTab('exorcist')}
            >
              .env scanner
            </button>
            <button
              type="button"
              className={`nav-link ${activeTab === 'crew' ? 'active' : ''}`}
              onClick={() => setActiveTab('crew')}
            >
              Kiro app
            </button>
          </nav>
        </div>

        <div className="masthead-actions">
          <button
            type="button"
            className="act act-quiet"
            onClick={() => setTheme((t) => (t === 'paper' ? 'ink' : 'paper'))}
          >
            {theme === 'paper' ? <MoonIcon size={13} /> : <SunIcon size={13} />}
            {theme === 'paper' ? 'Dark' : 'Light'}
          </button>
          <a
            className="act act-quiet"
            href="https://github.com/keyrook/cryptgate"
            target="_blank"
            rel="noreferrer"
          >
            <GitHubIcon size={14} />
            GitHub
          </a>
        </div>
      </header>

      <main>
        <div style={{ display: activeTab === 'live' ? undefined : 'none' }}>
          <LiveGateTab
            isActive={activeTab === 'live'}
            onPendingCountChange={setPendingApprovals}
            seedPreset={scannerSeed}
            onConsumeSeed={() => setScannerSeed(null)}
          />
        </div>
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
        {activeTab === 'crew' && <CrewBridgeTab darkMode={theme === 'ink'} />}
      </main>

      <footer className="colophon">
        <span>
          CryptGate (MIT) · Built with{' '}
          <a href="https://keyrook.com/agents/" target="_blank" rel="noreferrer">
            @keyrook/passhold-cli
          </a>
        </span>
        <span>Cloudflare Workers + Durable Objects SQLite</span>
      </footer>
    </div>
  );
}
