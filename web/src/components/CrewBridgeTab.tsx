import React, { useState } from 'react';
import { isLoopbackHost } from '@cryptgate/engine';
import { CryptGateCrewPanel } from '../../../ui/src/index.js';

interface CrewBridgeTabProps {
  darkMode?: boolean;
}

const MANIFEST_FILES: Record<string, string> = {
  'app.json': JSON.stringify(
    {
      name: 'cryptgate',
      version: '1.0.0',
      displayName: 'CryptGate - Scoped API Proxy',
      agents: ['agents/secret-exorcist.json', 'agents/gatekeeper-ops.json'],
      skills: ['skills/zero-secret-ritual'],
      crons: ['crons/nightly-secret-audit.json'],
      ui: {
        entry: 'ui/dist/index.mjs',
        pages: [{ route: '/apps/cryptgate', label: 'CryptGate', icon: 'ShieldAlert' }],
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
  '.kiro/agents/gatekeeper-ops.json': JSON.stringify(
    {
      name: 'gatekeeper-ops',
      description: 'Kiro CLI / Crew operations agent executing scoped API and 2FA calls via Passhold MCP.',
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
      name: 'Secret Scan on Save',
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
      name: 'Security Test Gate',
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
  '.kiro/agents/gatekeeper-ops.json': 'gatekeeper-ops.json',
  '.kiro/hooks/secret-exorcist-on-save.json': 'hook: secret-scan',
  '.kiro/hooks/invariant-test-gate.json': 'hook: test-gate',
};

const LOCAL_COMMANDS = `# Create a scoped proxy (GET/POST only) and approve in terminal
npx cryptgate create --preset openai --secret-env OPENAI_API_KEY
cryptgate watch <gateId> --token <operatorToken>
cryptgate extend <gateId> --minutes 15 --token <operatorToken>
cryptgate rotate <gateId> --secret-env OPENAI_API_KEY_NEW --token <operatorToken>

# Export SARIF report for CI / GitHub Code Scanning
cryptgate scan .env --sarif > cryptgate.sarif

# Validate Kiro CLI agent config & start local loopback proxy
kiro-cli agent validate .kiro/agents/gatekeeper-ops.json
npm run demo:live

# Local Passhold MCP runtime
npm install -g @keyrook/passhold-cli
passhold mcp --http --port 8765 --expires 8h`;

export function CrewBridgeTab({ darkMode = false }: CrewBridgeTabProps = {}): React.ReactElement {
  const [crewView, setCrewView] = useState<'preview' | 'manifests'>('preview');
  const [selectedFile, setSelectedFile] = useState<string>('app.json');
  const [bridgeUrl, setBridgeUrl] = useState('http://127.0.0.1:8787/mcp');
  const [bridgeToken, setBridgeToken] = useState('');
  const [copiedManifest, setCopiedManifest] = useState(false);
  const [copiedCli, setCopiedCli] = useState(false);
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

  const handleCopyText = async (text: string, which: 'manifest' | 'cli') => {
    try {
      await navigator.clipboard.writeText(text);
      if (which === 'manifest') {
        setCopiedManifest(true);
        window.setTimeout(() => setCopiedManifest(false), 1500);
      } else {
        setCopiedCli(true);
        window.setTimeout(() => setCopiedCli(false), 1500);
      }
    } catch {
      // Ignore clipboard failures
    }
  };

  const originBase =
    typeof window !== 'undefined'
      ? window.location.origin
      : 'https://cryptgate.keyrook-labs.workers.dev';

  return (
    <div>
      <div
        className="section-bar"
        style={{
          marginBottom: 14,
          paddingBottom: 10,
          borderBottom: '1px solid var(--rule)',
        }}
      >
        <div className="filter-pills" role="tablist" aria-label="Kiro Crew views">
          <button
            type="button"
            role="tab"
            aria-selected={crewView === 'preview'}
            className={`filter-pill ${crewView === 'preview' ? 'active' : ''}`}
            style={{ padding: '4px 10px', fontSize: 12 }}
            onClick={() => setCrewView('preview')}
          >
            Live Crew UI (/apps/cryptgate)
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={crewView === 'manifests'}
            className={`filter-pill ${crewView === 'manifests' ? 'active' : ''}`}
            style={{ padding: '4px 10px', fontSize: 12 }}
            onClick={() => setCrewView('manifests')}
          >
            Manifests &amp; loopback
          </button>
        </div>
        <span style={{ fontSize: 12, color: 'var(--ink-3)', fontFamily: 'var(--font-mono)' }}>
          app.json · ui/dist/index.mjs · 2 agents · 1 skill · 1 cron
        </span>
      </div>

      {crewView === 'preview' ? (
        <div>
          <p className="case-lead" style={{ marginBottom: 12 }}>
            Interactive preview of the Kiro Crew UI module (<code>ui/src/index.tsx</code> →{' '}
            <code>ui/dist/index.mjs</code>) mounted at <code>/apps/cryptgate</code> in root{' '}
            <code>app.json</code>, connected directly to this server.
          </p>
          <CryptGateCrewPanel
            initialServerBase={originBase}
            initialDarkMode={darkMode}
            embedded
          />
        </div>
      ) : (
        <div className="two-pane">
        <section className="pane">
          <div className="section-bar">
            <span className="eyebrow">Kiro app &amp; workspace manifests</span>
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
              <button
                type="button"
                className="act act-quiet"
                style={{ height: 24, fontSize: 11.5 }}
                onClick={() => void handleCopyText(MANIFEST_FILES[selectedFile] ?? '', 'manifest')}
              >
                {copiedManifest ? 'Copied' : 'Copy'}
              </button>
            </div>
            <pre className="wire-pre" style={{ maxHeight: 430 }}>
              {MANIFEST_FILES[selectedFile]}
            </pre>
          </div>
        </section>

        {/* Right: Loopback Bridge */}
        <section className="pane">
          <div className="section-bar">
            <span className="eyebrow">Local loopback bridge (127.0.0.1)</span>
          </div>

          <p className="case-lead" style={{ marginBottom: 12 }}>
            Connect to <code>npm run demo:live</code> (port 8787) or a local{' '}
            <code>passhold mcp --http</code> bridge. Non-loopback hosts are refused before dispatch.
          </p>

          <div style={{ display: 'flex', flexDirection: 'column', gap: 10, marginBottom: 12 }}>
            <div>
              <label className="field-label" htmlFor="bridge-url">
                Loopback endpoint (try https://evil.example/mcp to verify block)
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
                Session bearer token (optional, never stored)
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
            <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
              <button type="button" className="act act-solid" onClick={handleProbe}>
                Test MCP bridge
              </button>
              <button
                type="button"
                className="act"
                onClick={() => void fireLiveProxyTest('http://127.0.0.1:8788/v1/echo')}
              >
                Test echo redaction
              </button>
              <button
                type="button"
                className="act"
                onClick={() => void fireLiveProxyTest('http://127.0.0.1:8788/v1/redirect-trap')}
              >
                Test 302 redirect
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
            style={{ marginTop: 0, justifyContent: 'flex-start', alignItems: 'baseline', gap: 12 }}
          >
            <span style={{ flexShrink: 0 }}>{probeStatus.state}</span>
            <span style={{ fontWeight: 400, textAlign: 'left' }}>{probeStatus.message}</span>
          </div>

          {proxyOutput && (
            <div className="code-box" style={{ marginBottom: 14 }}>
              <div className="code-box-head">
                <span>Loopback response</span>
                <span>127.0.0.1</span>
              </div>
              <pre className="wire-pre" style={{ maxHeight: 190 }}>
                {proxyOutput}
              </pre>
            </div>
          )}

          <div className="code-box">
            <div className="code-box-head">
              <span>Local commands</span>
              <button
                type="button"
                className="act act-quiet"
                style={{ height: 24, fontSize: 11.5 }}
                onClick={() => void handleCopyText(LOCAL_COMMANDS, 'cli')}
              >
                {copiedCli ? 'Copied' : 'Copy'}
              </button>
            </div>
            <pre className="wire-pre">{LOCAL_COMMANDS}</pre>
          </div>
        </section>
      </div>
      )}
    </div>
  );
}
