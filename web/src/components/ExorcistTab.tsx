import React, { useMemo, useRef, useState } from 'react';
import {
  auditRepoFiles,
  generateKiroBundle,
  parseGithubRepoInput,
  sanitizeEnvText,
  scanTextForSecrets,
  selectAuditCandidatePaths,
  type RepoAuditReport,
  type SecretFinding,
} from '@cryptgate/engine';
import type { LiveGateSeed } from './LiveGateTab.js';

interface ExorcistTabProps {
  onSealInLiveGate?: (seed: LiveGateSeed) => void;
}

function findingToLiveGateSeed(finding: SecretFinding): LiveGateSeed {
  const haystack = `${finding.kind} ${finding.variableName ?? ''}`.toLowerCase();
  if (haystack.includes('stripe')) {
    return {
      label: `Scoped Stripe Gate (${finding.variableName || 'STRIPE'})`,
      upstreamKind: 'https-api',
      upstreamOrigin: 'https://api.stripe.com',
      allowedPaths: '/v1/customers/*, /v1/invoices/*',
      headerName: 'Authorization',
      headerPrefix: 'Bearer ',
      readOnly: true,
      requireApproval: true,
      note: `Quarantined ${finding.kind} (line ${finding.line}) into a scoped read-only Stripe gate.`,
    };
  }
  if (haystack.includes('anthropic') || haystack.includes('claude')) {
    return {
      label: `Scoped Anthropic Gate (${finding.variableName || 'ANTHROPIC'})`,
      upstreamKind: 'https-api',
      upstreamOrigin: 'https://api.anthropic.com',
      allowedPaths: '/v1/messages',
      headerName: 'x-api-key',
      headerPrefix: '',
      readOnly: false,
      requireApproval: true,
      note: `Quarantined ${finding.kind} (line ${finding.line}) with x-api-key header injection.`,
    };
  }
  if (haystack.includes('openai')) {
    return {
      label: `Scoped OpenAI Gate (${finding.variableName || 'OPENAI'})`,
      upstreamKind: 'https-api',
      upstreamOrigin: 'https://api.openai.com',
      allowedPaths: '/v1/models, /v1/responses',
      headerName: 'Authorization',
      headerPrefix: 'Bearer ',
      readOnly: false,
      requireApproval: true,
      note: `Quarantined ${finding.kind} (line ${finding.line}) into an approval-gated OpenAI proxy.`,
    };
  }
  if (haystack.includes('github')) {
    return {
      label: `Scoped GitHub Gate (${finding.variableName || 'GITHUB'})`,
      upstreamKind: 'https-api',
      upstreamOrigin: 'https://api.github.com',
      allowedPaths: '/repos/*, /user',
      headerName: 'Authorization',
      headerPrefix: 'Bearer ',
      readOnly: true,
      requireApproval: true,
      note: `Quarantined ${finding.kind} (line ${finding.line}) into a read-only GitHub API gate.`,
    };
  }
  if (haystack.includes('cloudflare')) {
    return {
      label: `Scoped Cloudflare Gate (${finding.variableName || 'CLOUDFLARE'})`,
      upstreamKind: 'https-api',
      upstreamOrigin: 'https://api.cloudflare.com',
      allowedPaths: '/client/v4/zones/*',
      headerName: 'Authorization',
      headerPrefix: 'Bearer ',
      readOnly: true,
      requireApproval: true,
      note: `Quarantined ${finding.kind} (line ${finding.line}) into a read-only Cloudflare gate.`,
    };
  }
  return {
    label: `Scoped ${finding.variableName || finding.kind} Gate`,
    upstreamKind: 'builtin-echo',
    upstreamOrigin: 'https://api.github.com',
    allowedPaths: '/v1/*',
    headerName: 'Authorization',
    headerPrefix: 'Bearer ',
    readOnly: true,
    requireApproval: true,
    note: `Quarantined ${finding.kind} (line ${finding.line}) — review upstream HTTPS target and mint.`,
  };
}

function buildSyntheticHauntedEnv(): string {
  const sStripe = ['sk', 'live', '99887766554433221100aabbccdd'].join('_');
  const sGh = ['ghp', 'K9mN2pQ5rS8tU1vW4xY7zA0bC3dE6fG9h'].join('_');
  const sOpenAi = ['sk', 'proj', '7x9K2mPqR4sT6uV8wX0yZ1aB2cD3eF4g'].join('-');
  const sDb = ['postgresql://crypt_admin:', 'H4untedV4ultP4ss99', '@db.internal:5432/prod'].join('');
  return [
    '# Example .env exposed to a coding agent',
    `STRIPE_SECRET_KEY=${sStripe}`,
    `GITHUB_TOKEN=${sGh}`,
    `OPENAI_API_KEY=${sOpenAi}`,
    `DATABASE_URL=${sDb}`,
    `APP_PUBLIC_ENV=production`,
    `CLOUDFLARE_ZONE_ID=9a8b7c6d5e4f`,
  ].join('\n');
}

type ArtifactTab = 'sanitized' | 'grants' | 'mcp' | 'crew' | 'steering';

export function ExorcistTab({ onSealInLiveGate }: ExorcistTabProps = {}): React.ReactElement {
  const [rawText, setRawText] = useState<string>(() => buildSyntheticHauntedEnv());
  const [machineName, setMachineName] = useState('kiro-crew-workstation');
  const [vaultName, setVaultName] = useState('Agents');
  const [readOnly, setReadOnly] = useState(true);
  const [artifactTab, setArtifactTab] = useState<ArtifactTab>('sanitized');
  const [copied, setCopied] = useState(false);
  const [dragActive, setDragActive] = useState(false);
  const [loadedFileName, setLoadedFileName] = useState<string | null>(null);
  const [repoInput, setRepoInput] = useState('keyrook/cryptgate');
  const [auditingRepo, setAuditingRepo] = useState(false);
  const [repoError, setRepoError] = useState<string | null>(null);
  const [repoReport, setRepoReport] = useState<RepoAuditReport | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const handleAuditGithubRepo = async () => {
    const parsed = parseGithubRepoInput(repoInput);
    if (!parsed) {
      setRepoError('Enter a valid public GitHub repo like owner/repo or https://github.com/owner/repo');
      return;
    }
    setAuditingRepo(true);
    setRepoError(null);
    setRepoReport(null);

    try {
      const metaRes = await fetch(`https://api.github.com/repos/${parsed.slug}`);
      if (!metaRes.ok) {
        throw new Error(`GitHub API returned HTTP ${metaRes.status} for ${parsed.slug}`);
      }
      const meta = (await metaRes.json()) as { default_branch?: string };
      const branch = meta.default_branch || 'main';

      const treeRes = await fetch(
        `https://api.github.com/repos/${parsed.slug}/git/trees/${encodeURIComponent(branch)}?recursive=1`,
      );
      if (!treeRes.ok) {
        throw new Error(`Could not list repository tree (HTTP ${treeRes.status})`);
      }
      const treeData = (await treeRes.json()) as {
        tree?: Array<{ path?: string; type?: string }>;
      };
      const allBlobPaths = (treeData.tree ?? [])
        .filter((item) => item.type === 'blob' && typeof item.path === 'string')
        .map((item) => item.path!);

      const candidates = selectAuditCandidatePaths(allBlobPaths, 10);
      const fetchedFiles: Array<{ path: string; content: string }> = [];

      for (const relPath of candidates) {
        try {
          const rawRes = await fetch(
            `https://raw.githubusercontent.com/${parsed.slug}/${encodeURIComponent(branch)}/${relPath}`,
          );
          if (rawRes.ok) {
            fetchedFiles.push({ path: relPath, content: await rawRes.text() });
          }
        } catch {
          // Skip individual raw fetch errors
        }
      }

      const reportOut = auditRepoFiles(parsed.slug, branch, fetchedFiles);
      setRepoReport(reportOut);
      setMachineName(`${parsed.repo}-crew`);
      if (reportOut.combinedSnippet.trim()) {
        setRawText(reportOut.combinedSnippet);
        setLoadedFileName(`github:${parsed.slug}`);
      }
    } catch (err) {
      setRepoError(err instanceof Error ? err.message : 'GitHub audit failed');
    } finally {
      setAuditingRepo(false);
    }
  };

  const report = useMemo(() => scanTextForSecrets(rawText), [rawText]);
  const sanitized = useMemo(() => sanitizeEnvText(rawText, vaultName), [rawText, vaultName]);
  const bundle = useMemo(
    () =>
      generateKiroBundle({
        machineName,
        vaultName,
        findings: report.findings,
        readOnly,
        sessionMinutes: 15,
        expiresHours: 24,
      }),
    [machineName, vaultName, report.findings, readOnly],
  );

  const activeOutput = useMemo(() => {
    switch (artifactTab) {
      case 'sanitized':
        return sanitized.sanitized;
      case 'grants':
        return [
          ...bundle.grantCommands,
          '',
          '# 4. Optional zero-secret loopback proxy for any SDK',
          bundle.proxyCommand,
        ].join('\n');
      case 'mcp':
        return bundle.mcpConfigJson;
      case 'crew':
        return bundle.crewAgentJson;
      case 'steering':
        return bundle.steeringSnippet;
    }
  }, [artifactTab, bundle, sanitized.sanitized]);

  const loadLocalFile = (file: File) => {
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === 'string') {
        setRawText(reader.result);
        setLoadedFileName(file.name);
      }
    };
    reader.readAsText(file);
  };

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(activeOutput);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      // Ignore clipboard errors
    }
  };

  const handleDownloadBundle = () => {
    const script = [
      '#!/usr/bin/env bash',
      'set -euo pipefail',
      '# Generated by CryptGate Policy Forge (Zero-Secret Kiro Crew Setup)',
      'mkdir -p .kiro/settings .kiro/steering agents',
      '',
      "cat <<'EOF' > .kiro/settings/mcp.json",
      bundle.mcpConfigJson,
      'EOF',
      '',
      "cat <<'EOF' > agents/cryptgate-ops.json",
      bundle.crewAgentJson,
      'EOF',
      '',
      "cat <<'EOF' > .kiro/steering/zero-secret.md",
      bundle.steeringSnippet,
      'EOF',
      '',
      "cat <<'EOF' > .env.passhold",
      sanitized.sanitized,
      'EOF',
      '',
      'echo "Wrote .kiro/settings/mcp.json, agents/cryptgate-ops.json, .kiro/steering/zero-secret.md, and .env.passhold"',
      'echo "Next: run the Passhold CLI commands below to enroll and scope grants:"',
      ...bundle.grantCommands.map((line) => `echo ${JSON.stringify(line)}`),
    ].join('\n');

    const blob = new Blob([script], { type: 'text/x-shellscript' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `setup-cryptgate-${bundle.machineName}.sh`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div>
      {/* Public GitHub repository scanner */}
      <section
        className="desk-section"
        style={{
          background: 'var(--surface)',
          border: '1px solid var(--rule)',
          borderRadius: 8,
          marginBottom: 16,
        }}
      >
        <div className="section-bar" style={{ marginBottom: 8 }}>
          <span className="eyebrow">Public GitHub repository scanner (runs in browser via api.github.com)</span>
          {repoReport && (
            <span className={`stamp ${repoReport.grade === 'A' || repoReport.grade === 'B' ? 'ALLOWED' : 'BLOCKED'}`}>
              Grade {repoReport.grade} · {repoReport.score}/100 · {repoReport.filesChecked.length} files
            </span>
          )}
        </div>
        <div style={{ display: 'grid', gridTemplateColumns: '1fr auto', gap: 8 }}>
          <input
            className="text-input"
            aria-label="Public GitHub repository slug or URL"
            value={repoInput}
            onChange={(e) => setRepoInput(e.target.value)}
            placeholder="owner/repo or https://github.com/owner/repo"
          />
          <button
            type="button"
            className="act act-solid"
            disabled={auditingRepo}
            onClick={() => void handleAuditGithubRepo()}
          >
            {auditingRepo ? 'Scanning...' : 'Scan repo'}
          </button>
        </div>

        {repoError && (
          <div className="verdict-strip possessed" style={{ marginTop: 10, marginBottom: 0 }}>
            <span>AUDIT ERROR</span>
            <span style={{ fontWeight: 400 }}>{repoError}</span>
          </div>
        )}

        {repoReport && (
          <div
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(4, minmax(0, 1fr))',
              border: '1px solid var(--rule)',
              background: 'var(--surface)',
              marginTop: 10,
            }}
          >
            {repoReport.hygiene.map((h) => (
              <div key={h.id} className="spec-cell">
                <span
                  className="spec-k"
                  style={{
                    color:
                      h.status === 'pass'
                        ? 'var(--forest)'
                        : h.status === 'fail'
                          ? 'var(--vermilion)'
                          : 'var(--ochre)',
                  }}
                >
                  {h.status.toUpperCase()} · {h.label}
                </span>
                <span className="spec-v" style={{ whiteSpace: 'normal', fontSize: 11 }}>
                  {h.detail}
                </span>
              </div>
            ))}
          </div>
        )}
      </section>

      <div className="two-pane">
      {/* Left: Offline Secret Scanner + Local File Dropzone */}
      <section
        className="pane"
        onDragOver={(e) => {
          e.preventDefault();
          setDragActive(true);
        }}
        onDragLeave={() => setDragActive(false)}
        onDrop={(e) => {
          e.preventDefault();
          setDragActive(false);
          const file = e.dataTransfer.files?.[0];
          if (file) loadLocalFile(file);
        }}
        style={dragActive ? { background: 'var(--paper-alt)' } : undefined}
      >
        <div className="section-bar">
          <span className="eyebrow">
            Client-Side Secret Scanner · Offline{loadedFileName ? ` · ${loadedFileName}` : ''}
          </span>
          <div style={{ display: 'flex', gap: 8 }}>
            <input
              ref={fileInputRef}
              type="file"
              accept=".env,.txt,.json,.yaml,.yml,.log,.toml,.ini"
              style={{ display: 'none' }}
              onChange={(e) => {
                const f = e.target.files?.[0];
                if (f) loadLocalFile(f);
              }}
            />
            <button
              type="button"
              className="act act-quiet"
              onClick={() => fileInputRef.current?.click()}
            >
              Load file
            </button>
            <button
              type="button"
              className="act act-quiet"
              onClick={() => {
                setRawText(buildSyntheticHauntedEnv());
                setLoadedFileName(null);
              }}
            >
              Sample
            </button>
            <button
              type="button"
              className="act act-quiet"
              onClick={() => {
                setRawText('');
                setLoadedFileName(null);
              }}
            >
              Clear
            </button>
          </div>
        </div>

        <p className="case-lead" style={{ marginBottom: 12 }}>
          Paste or drop any <code>.env</code>, JSON, YAML, or terminal log. Scanning runs locally in
          your browser with zero network calls.
        </p>

        <textarea
          className="code-area"
          aria-label="Paste or drop .env or logs to scan"
          value={rawText}
          onChange={(e) => setRawText(e.target.value)}
          placeholder="Paste or drag-and-drop .env, config, or logs here..."
        />

        <div className={`verdict-strip ${report.verdict === 'CLEAN' ? 'clean' : 'possessed'}`}>
          <div style={{ width: '100%' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <span>
                {report.verdict === 'CLEAN'
                  ? 'CLEAN · 0 EXPOSED SECRETS'
                  : `EXPOSED · ${report.findings.length} CREDENTIAL(S) DETECTED`}
              </span>
              <span>RISK {report.riskScore}/100</span>
            </div>
            <div className="risk-gauge" aria-label={`Risk score ${report.riskScore} of 100`}>
              {Array.from({ length: 20 }, (_, i) => {
                const threshold = (i + 1) * 5;
                const lit = report.riskScore >= threshold;
                const cls = !lit
                  ? ''
                  : threshold <= 35
                    ? 'lit-low'
                    : threshold <= 70
                      ? 'lit-mid'
                      : 'lit-high';
                return <span key={i} className={`risk-seg ${cls}`} />;
              })}
            </div>
          </div>
        </div>

        {report.findings.map((finding) => (
          <div key={finding.id} className="finding-row">
            <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8, marginBottom: 3 }}>
              <strong style={{ fontFamily: 'var(--font-mono)', fontSize: 12 }}>
                L{finding.line} · {finding.kind}
              </strong>
              <span className="eyebrow" style={{ color: 'var(--vermilion)' }}>
                {finding.severity} · H={finding.entropy}
              </span>
            </div>
            <div style={{ fontFamily: 'var(--font-mono)', fontSize: 11.5, marginBottom: 3 }}>
              {finding.variableName ? `${finding.variableName}=` : ''}
              <span className="censor-bar">{finding.maskedValue}</span>
              {' → '}
              <span style={{ color: 'var(--forest)' }}>{finding.suggestedRef}</span>
            </div>
            <div
              style={{
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                gap: 8,
                flexWrap: 'wrap',
              }}
            >
              <div style={{ fontSize: 12, color: 'var(--ink-2)', flex: 1 }}>
                {finding.remediation}
              </div>
              {onSealInLiveGate && (
                <button
                  type="button"
                  className="act"
                  style={{ height: 26, fontSize: 12, flexShrink: 0 }}
                  onClick={() => onSealInLiveGate(findingToLiveGateSeed(finding))}
                >
                  Open in proxy
                </button>
              )}
            </div>
          </div>
        ))}
      </section>

      <section className="pane">
        <div className="section-bar">
          <span className="eyebrow">Generated configs</span>
          <div style={{ display: 'flex', gap: 8 }}>
            <button type="button" className="act act-quiet" onClick={handleDownloadBundle}>
              Download setup .sh
            </button>
            <button type="button" className="act act-solid" onClick={handleCopy}>
              {copied ? 'Copied' : 'Copy output'}
            </button>
          </div>
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12, marginBottom: 12 }}>
          <div>
            <label className="field-label" htmlFor="machine-input">
              Machine Identity
            </label>
            <input
              id="machine-input"
              className="text-input"
              value={machineName}
              onChange={(e) => setMachineName(e.target.value)}
            />
          </div>
          <div>
            <label className="field-label" htmlFor="vault-input">
              Agent Vault
            </label>
            <input
              id="vault-input"
              className="text-input"
              value={vaultName}
              onChange={(e) => setVaultName(e.target.value)}
            />
          </div>
        </div>

        <label
          style={{
            display: 'inline-flex',
            alignItems: 'center',
            gap: 8,
            fontFamily: 'var(--font-mono)',
            fontSize: 11.5,
            color: 'var(--ink-2)',
            marginBottom: 14,
            cursor: 'pointer',
          }}
        >
          <input
            type="checkbox"
            checked={readOnly}
            onChange={(e) => setReadOnly(e.target.checked)}
          />
          Enforce <code>--read-only</code> (GET / HEAD / OPTIONS) + 15m approval session
        </label>

        <div className="subnav">
          <button
            type="button"
            className={`subnav-btn ${artifactTab === 'sanitized' ? 'active' : ''}`}
            onClick={() => setArtifactTab('sanitized')}
          >
            Sanitized .env
          </button>
          <button
            type="button"
            className={`subnav-btn ${artifactTab === 'grants' ? 'active' : ''}`}
            onClick={() => setArtifactTab('grants')}
          >
            Passhold CLI
          </button>
          <button
            type="button"
            className={`subnav-btn ${artifactTab === 'mcp' ? 'active' : ''}`}
            onClick={() => setArtifactTab('mcp')}
          >
            mcp.json
          </button>
          <button
            type="button"
            className={`subnav-btn ${artifactTab === 'crew' ? 'active' : ''}`}
            onClick={() => setArtifactTab('crew')}
          >
            Crew Agent
          </button>
          <button
            type="button"
            className={`subnav-btn ${artifactTab === 'steering' ? 'active' : ''}`}
            onClick={() => setArtifactTab('steering')}
          >
            Steering
          </button>
        </div>

        <div className="code-box">
          <div className="code-box-head">
            <span>
              {artifactTab === 'sanitized'
                ? `.env.passhold (${sanitized.replacedCount} secret(s) replaced)`
                : 'Generated Artifact'}
            </span>
            <span>{report.findings.length} rule(s)</span>
          </div>
          <pre className="wire-pre" style={{ maxHeight: 420 }}>
            {activeOutput}
          </pre>
        </div>
      </section>
      </div>
    </div>
  );
}
