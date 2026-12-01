import React, { useState } from 'react';
import { isLoopbackHost } from '@cryptgate/engine';

const MANIFEST_FILES: Record<string, string> = {
  'app.json': JSON.stringify(
    {
      name: 'cryptgate',
      version: '1.0.0',
      displayName: 'CryptGate — Zero-Secret Guard',
      agents: ['agents/secret-exorcist.json', 'agents/gatekeeper-ops.json'],
      skills: ['skills/zero-secret-ritual'],
      crons: ['crons/nightly-secret-audit.json'],
      ui: {
        entry: 'ui/dist/index.mjs',
        pages: [{ route: '/apps/cryptgate', label: 'CryptGate Guard', icon: 'ShieldAlert' }],
      },
      permissions: {
        api: ['/api/status', '/api/crons', '/api/notifications'],
        events: ['notification', 'approval_requested'],
        storage: true,
        cron: true,
        network: false,
      },
    },
    null,
    2,
  ),
  'agents/gatekeeper-ops.json': JSON.stringify(
    {
      name: 'gatekeeper-ops',
      description: 'Autonomous Kiro Crew operations agent executing API & 2FA calls via Passhold MCP.',
      mcpServers: {
        passhold: {
          command: 'npx',
          args: ['-y', '@keyrook/passhold-cli', 'mcp'],
          env: { PASSHOLD_MACHINE_TOKEN: '${PASSHOLD_MACHINE_TOKEN}' },
        },
      },
      tools: [
        'passhold/list_items',
        'passhold/http_request',
        'passhold/run_command',
        'passhold/get_totp',
        'passhold/status',
      ],
    },
    null,
    2,
  ),
  '.kiro/hooks/secret-exorcist-on-save.json': JSON.stringify(
    {
      version: '1',
      name: 'Secret Exorcist on Save',
      enabled: true,
      when: { type: 'fileEdited', patterns: ['**/*.ts', '**/*.tsx', '**/*.json', '**/.env*'] },
      then: { type: 'runCommand', command: 'npm run scan:self' },
    },
    null,
    2,
  ),
  '.kiro/hooks/invariant-test-gate.json': JSON.stringify(
    {
      version: '1',
      name: 'Security Invariant Test Gate',
      enabled: true,
      when: { type: 'fileEdited', patterns: ['packages/engine/src/**/*.ts'] },
      then: { type: 'runCommand', command: 'npm test' },
    },
    null,
    2,
  ),
};

const MANIFEST_LABELS: Record<string, string> = {
  'app.json': 'app.json',
  'agents/gatekeeper-ops.json': 'gatekeeper-ops.json',
  '.kiro/hooks/secret-exorcist-on-save.json': 'hook: secret-scan',
  '.kiro/hooks/invariant-test-gate.json': 'hook: test-gate',
};

export function CrewBridgeTab(): React.ReactElement {
  const [selectedFile, setSelectedFile] = useState<string>('app.json');
  const [bridgeUrl, setBridgeUrl] = useState('http://127.0.0.1:8787/mcp');
  const [bridgeToken, setBridgeToken] = useState('');
  const [probeStatus, setProbeStatus] = useState<{
    state: 'idle' | 'ok' | 'blocked' | 'unreachable';
    message: string;
  }>({
    state: 'idle',
    message:
      'Run `npm run demo:live` (127.0.0.1:8787) or `passhold mcp --http --port 8765`, then probe loopback connectivity.',
  });
  const [proxyOutput, setProxyOutput] = useState<string>('');

  const handleProbe = async () => {
    let parsed: URL;
    try {
      parsed = new URL(bridgeUrl);
    } catch {
      setProbeStatus({ state: 'blocked', message: 'Invalid URL. Loopback bridge refused.' });
      return;
    }

    if (!isLoopbackHost(parsed.hostname)) {
      setProbeStatus({
        state: 'blocked',
        message: `INV-01 HALT: Host "${parsed.hostname}" is not loopback (127.0.0.1 / localhost). Tokens never leave loopback.`,
      });
      return;
    }

    try {
      const headers: Record<string, string> = {
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
      };
      if (bridgeToken.trim()) {
        headers.Authorization = `Bearer ${bridgeToken.trim()}`;
      }
      const res = await fetch(parsed.toString(), {
        method: 'POST',
        headers,
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
      });
      const text = await res.text();
      if (res.ok) {
        setProbeStatus({ state: 'ok', message: `Connected to live loopback MCP bridge (HTTP ${res.status}).` });
        setProxyOutput(text);
      } else {
        setProbeStatus({
          state: 'unreachable',
          message: `Loopback server returned HTTP ${res.status}. Check Bearer token or --allowed-host.`,
        });
      }
    } catch {
      setProbeStatus({
        state: 'unreachable',
        message: 'No local listener on this loopback port. Start `npm run demo:live` or `passhold mcp --http`.',
      });
    }
  };

  const fireLiveProxyTest = async (target: string) => {
    try {
      const res = await fetch(
        `http://127.0.0.1:8787/proxy?target=${encodeURIComponent(target)}`,
        {
          headers: {
            Authorization: 'Bearer spoofed_by_agent',
            'X-Passhold-Override': 'attempt',
          },
        },
      );
      const text = await res.text();
      setProbeStatus({
        state: res.ok ? 'ok' : 'blocked',
        message: `Loopback proxy 127.0.0.1:8787 responded HTTP ${res.status} for ${target}`,
      });
      setProxyOutput(text);
    } catch {
      setProbeStatus({
        state: 'unreachable',
        message: 'Start `npm run demo:live` in a local terminal to fire real TCP loopback requests.',
      });
    }
  };

  return (
    <div>
      {/* Visual SVG 4-Tier System Topology */}
      <div className="topo-wrap">
        <div className="section-bar" style={{ marginBottom: 8 }}>
          <span className="eyebrow">System Topology · Kiro Crew × Passhold MCP × CryptGate</span>
          <span className="eyebrow" style={{ color: probeStatus.state === 'ok' ? 'var(--forest)' : 'var(--ink-3)' }}>
            LOCAL LOOPBACK: {probeStatus.state.toUpperCase()}
          </span>
        </div>
        <svg viewBox="0 0 920 112" className="airlock-svg" role="img" aria-label="CryptGate system topology">
          <defs>
            <marker id="topo-arr" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto">
              <path d="M 0 1.5 L 8.5 5 L 0 8.5 z" fill="var(--ink)" />
            </marker>
          </defs>
          {[
            { x: 6, num: '01', title: 'Kiro Crew App', sub: 'app.json · agents · skills · ui' },
            { x: 238, num: '02', title: 'MCP / Proxy Runtime', sub: '@keyrook/passhold-cli (127.0.0.1)' },
            { x: 470, num: '03', title: 'CryptGate Kernel', sub: 'allowlist · 7-enc scrub · ECDSA' },
            { x: 702, num: '04', title: 'Sealed Upstreams', sub: 'Stripe · GitHub · Cloudflare · 2FA' },
          ].map((node, idx) => (
            <g key={node.num} transform={`translate(${node.x}, 10)`}>
              <rect x="3" y="3" width="204" height="86" fill="var(--rule)" opacity="0.55" />
              <rect
                x="0"
                y="0"
                width="204"
                height="86"
                fill="var(--surface)"
                stroke={idx === 1 && probeStatus.state === 'ok' ? 'var(--forest)' : 'var(--ink)'}
                strokeWidth="1.5"
              />
              <rect x="0" y="0" width="204" height="22" fill="var(--paper-alt)" stroke="var(--ink)" strokeWidth="1.2" />
              <text x="10" y="15" className="svg-k">STAGE {node.num}</text>
              <circle
                cx="190"
                cy="11"
                r="4"
                fill={
                  idx === 1
                    ? probeStatus.state === 'ok'
                      ? 'var(--forest)'
                      : probeStatus.state === 'blocked'
                        ? 'var(--vermilion)'
                        : 'var(--ochre)'
                    : 'var(--forest)'
                }
              />
              <text x="10" y="48" className="svg-title">{node.title}</text>
              <text x="10" y="68" className="svg-sub">{node.sub}</text>
              {idx < 3 && (
                <line
                  x1="204"
                  y1="43"
                  x2="230"
                  y2="43"
                  stroke="var(--ink)"
                  strokeWidth="1.5"
                  markerEnd="url(#topo-arr)"
                />
              )}
            </g>
          ))}
        </svg>
      </div>

      <div className="two-pane">
        {/* Left: Manifest Inspector */}
        <section className="pane">
          <div className="section-bar">
            <span className="eyebrow">Kiro Crew &amp; .kiro/ Manifest Inspector</span>
          </div>

          <div className="subnav">
            {Object.keys(MANIFEST_FILES).map((file) => (
              <button
                key={file}
                type="button"
                className={`subnav-btn ${selectedFile === file ? 'active' : ''}`}
                onClick={() => setSelectedFile(file)}
              >
                {MANIFEST_LABELS[file] ?? file}
              </button>
            ))}
          </div>

          <div className="code-box">
            <div className="code-box-head">
              <span>{selectedFile}</span>
              <span>Schema Verified</span>
            </div>
            <pre className="wire-pre" style={{ maxHeight: 390 }}>
              {MANIFEST_FILES[selectedFile]}
            </pre>
          </div>
        </section>

        {/* Right: Loopback Bridge */}
        <section className="pane">
          <div className="section-bar">
            <span className="eyebrow">Live Loopback Bridge · 127.0.0.1 Only</span>
          </div>

          <p className="case-lead" style={{ marginBottom: 12 }}>
            Connect to <code>npm run demo:live</code> (port 8787) or a local{' '}
            <code>passhold mcp --http</code> bridge. Under <strong>INV-01</strong>, non-loopback
            hosts are refused before dispatch.
          </p>

          <div style={{ display: 'flex', flexDirection: 'column', gap: 10, marginBottom: 12 }}>
            <div>
              <label className="field-label" htmlFor="bridge-url">
                Loopback Endpoint (try https://evil.example/mcp to verify INV-01)
              </label>
              <input
                id="bridge-url"
                className="text-input"
                value={bridgeUrl}
                onChange={(e) => setBridgeUrl(e.target.value)}
              />
            </div>
            <div>
              <label className="field-label" htmlFor="bridge-token">
                Session Bearer Token (optional, never stored)
              </label>
              <input
                id="bridge-token"
                type="password"
                className="text-input"
                value={bridgeToken}
                onChange={(e) => setBridgeToken(e.target.value)}
                placeholder="Printed by passhold mcp --http"
              />
            </div>
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
              <button type="button" className="act act-solid" onClick={handleProbe}>
                Probe MCP Bridge
              </button>
              <button
                type="button"
                className="act"
                onClick={() => void fireLiveProxyTest('http://127.0.0.1:8788/v1/echo')}
              >
                Fire Echo Scrub
              </button>
              <button
                type="button"
                className="act"
                onClick={() => void fireLiveProxyTest('http://127.0.0.1:8788/v1/redirect-trap')}
              >
                Fire 302 Trap
              </button>
            </div>
          </div>

          <div
            className={`verdict-strip ${
              probeStatus.state === 'ok'
                ? 'clean'
                : probeStatus.state === 'blocked'
                  ? 'possessed'
                  : ''
            }`}
            style={{ marginTop: 0 }}
          >
            <span>{probeStatus.state.toUpperCase()}</span>
            <span style={{ fontWeight: 400, textAlign: 'right' }}>{probeStatus.message}</span>
          </div>

          {proxyOutput && (
            <div className="code-box" style={{ marginBottom: 14 }}>
              <div className="code-box-head">
                <span>Loopback Response</span>
                <span>127.0.0.1</span>
              </div>
              <pre className="wire-pre" style={{ maxHeight: 190 }}>
                {proxyOutput}
              </pre>
            </div>
          )}

          <div className="code-box">
            <div className="code-box-head">
              <span>Local Commands</span>
              <span>CLI</span>
            </div>
            <pre className="wire-pre">{`# Built-in real TCP loopback proxy + hostile test upstream
npm run demo:live

# Real Passhold Agents MCP runtime
npm install -g @keyrook/passhold-cli
npm run wire:kiro -- --apply
passhold mcp --http --port 8765 --expires 8h`}</pre>
          </div>
        </section>
      </div>
    </div>
  );
}
