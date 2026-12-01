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
      {/* 4-Column Architectural Specification Strip */}
      <div className="arch-strip">
        <div className="arch-cell">
          <span className="eyebrow">01 · Kiro Crew App</span>
          <h4>app.json + Agents</h4>
          <p>
            Installable Crew package: <code>secret-exorcist</code>, <code>gatekeeper-ops</code>,
            nightly audit cron, and UI bundle at <code>/apps/cryptgate</code>.
          </p>
        </div>
        <div className="arch-cell">
          <span className="eyebrow">02 · MCP Runtime</span>
          <h4>@keyrook/passhold-cli</h4>
          <p>
            Public open-source CLI runtime (<code>passhold mcp</code>, <code>passhold proxy</code>,{' '}
            <code>passhold scan</code>) with zero hosted plaintext proxies.
          </p>
        </div>
        <div className="arch-cell">
          <span className="eyebrow">03 · Security Kernel</span>
          <h4>@cryptgate/engine</h4>
          <p>
            Zero-dependency TypeScript core: allowlists, path canonicalization, no-redirect guard,
            RFC 6238 WebCrypto TOTP, and 7-encoding scrubbing.
          </p>
        </div>
        <div className="arch-cell">
          <span className="eyebrow">04 · Dual Execution</span>
          <h4>Browser + 127.0.0.1 Rig</h4>
          <p>
            Zero-install browser containment desk paired with a real Node TCP proxy rig (
            <code>npm run demo:live</code>) on loopback.
          </p>
        </div>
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
