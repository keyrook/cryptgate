import type { ScanReport, SecretFinding, ThreatSeverity } from './types.js';

interface PatternRule {
  kind: string;
  provider: string;
  severity: ThreatSeverity;
  regex: RegExp;
  suggestedHost: string;
}

const PATTERN_RULES: PatternRule[] = [
  {
    kind: 'Stripe Secret Key',
    provider: 'Stripe',
    severity: 'critical',
    regex: /\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}\b/g,
    suggestedHost: 'api.stripe.com',
  },
  {
    kind: 'Anthropic API Key',
    provider: 'Anthropic',
    severity: 'critical',
    regex: /\bsk-ant-api\d+-[0-9A-Za-z_-]{20,}\b/g,
    suggestedHost: 'api.anthropic.com',
  },
  {
    kind: 'OpenAI API Key',
    provider: 'OpenAI',
    severity: 'critical',
    regex: /\bsk-(?!ant-)(?:proj-|svcacct-)?[0-9A-Za-z_-]{20,}\b/g,
    suggestedHost: 'api.openai.com',
  },
  {
    kind: 'Google / Gemini API Key',
    provider: 'Google',
    severity: 'critical',
    regex: /\bAIza[0-9A-Za-z_-]{32,45}\b/g,
    suggestedHost: 'generativelanguage.googleapis.com',
  },
  {
    kind: 'AWS Access Key ID',
    provider: 'AWS',
    severity: 'critical',
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
    suggestedHost: 'sts.amazonaws.com',
  },
  {
    kind: 'GitHub Access Token',
    provider: 'GitHub',
    severity: 'critical',
    regex: /\b(?:gh[pous]_[0-9A-Za-z]{30,}|github_pat_[0-9A-Za-z_]{30,})\b/g,
    suggestedHost: 'api.github.com',
  },
  {
    kind: 'npm Access Token',
    provider: 'npm',
    severity: 'critical',
    regex: /\bnpm_[0-9A-Za-z]{30,}\b/g,
    suggestedHost: 'registry.npmjs.org',
  },
  {
    kind: 'HuggingFace Access Token',
    provider: 'HuggingFace',
    severity: 'high',
    regex: /\bhf_[0-9A-Za-z]{24,}\b/g,
    suggestedHost: 'api-inference.huggingface.co',
  },
  {
    kind: 'Linear API Key',
    provider: 'Linear',
    severity: 'high',
    regex: /\blin_api_[0-9A-Za-z]{28,}\b/g,
    suggestedHost: 'api.linear.app',
  },
  {
    kind: 'Resend API Key',
    provider: 'Resend',
    severity: 'high',
    regex: /\bre_[0-9A-Za-z_]{20,}\b/g,
    suggestedHost: 'api.resend.com',
  },
  {
    kind: 'Slack Bot / User Token',
    provider: 'Slack',
    severity: 'high',
    regex: /\bxox[baprs]-[0-9A-Za-z-]{16,}\b/g,
    suggestedHost: 'slack.com',
  },
  {
    kind: 'PEM Private Key Block',
    provider: 'Cryptographic Key',
    severity: 'critical',
    regex: /-----BEGIN (?:RSA |EC |OPENSSH |ED25519 )?PRIVATE KEY-----/g,
    suggestedHost: 'ssh-agent (local)',
  },
  {
    kind: 'Database URI with Embedded Password',
    provider: 'Database',
    severity: 'critical',
    regex: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss):\/\/[^:\s/]+:[^@\s/]{6,}@[^\s"'`]+/gi,
    suggestedHost: 'internal-db',
  },
  {
    kind: 'JSON Web Token (JWT)',
    provider: 'Auth Token',
    severity: 'high',
    regex: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
    suggestedHost: 'api.example.com',
  },
];

const GENERIC_ASSIGNMENT_RE =
  /\b([A-Z][A-Z0-9_]{2,}(?:KEY|SECRET|TOKEN|PASSWORD|PASS|AUTH|CREDENTIAL|SIGNING)[A-Z0-9_]*)\s*[:=]\s*["']?([^\s"'`,;]{14,})["']?/g;

const PLACEHOLDER_RE =
  /^(?:your[_-]|replace[_-]|example|dummy|changeme|placeholder|redacted|\[redacted|cg_demo_|\$\{)/i;

export function shannonEntropy(input: string): number {
  if (!input.length) return 0;
  const freq = new Map<string, number>();
  for (const ch of input) {
    freq.set(ch, (freq.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  const len = input.length;
  for (const count of freq.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(2));
}

export function maskSecretValue(value: string): string {
  if (value.length <= 10) return '••••••';
  return `${value.slice(0, 5)}••••${value.slice(-4)}`;
}

function slugRef(varName: string | undefined, provider: string): string {
  const clean = (varName ?? provider)
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-|-$/g, '');
  return `passhold://Agents/${clean || 'credential'}`;
}

export function scanTextForSecrets(input: string): ScanReport {
  const lines = input.split(/\r?\n/);
  const findings: SecretFinding[] = [];
  const seenKey = new Set<string>();

  for (let lineIdx = 0; lineIdx < lines.length; lineIdx += 1) {
    const lineText = lines[lineIdx] ?? '';
    const lineNumber = lineIdx + 1;

    // Extract env/config variable name if present on this line
    const varMatch = lineText.match(/^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*[:=]/);
    const detectedVar = varMatch?.[1];

    // 1. Known provider patterns
    for (const rule of PATTERN_RULES) {
      rule.regex.lastIndex = 0;
      let match: RegExpExecArray | null;
      while ((match = rule.regex.exec(lineText)) !== null) {
        const raw = match[0];
        if (PLACEHOLDER_RE.test(raw)) continue;
        const dedupe = `${lineNumber}:${match.index}:${raw.slice(0, 12)}`;
        if (seenKey.has(dedupe)) continue;
        seenKey.add(dedupe);

        const entropy = shannonEntropy(raw);
        findings.push({
          id: `f_${lineNumber}_${findings.length + 1}`,
          line: lineNumber,
          column: match.index + 1,
          kind: rule.kind,
          provider: rule.provider,
          severity: rule.severity,
          variableName: detectedVar,
          maskedValue: maskSecretValue(raw),
          entropy,
          suggestedRef: slugRef(detectedVar, rule.provider),
          remediation: `Move out of plaintext into an isolated Passhold Agent Vault and grant scoped access to ${rule.suggestedHost} via passhold mcp / proxy.`,
        });
      }
    }

    // 2. High-entropy generic secret assignments
    GENERIC_ASSIGNMENT_RE.lastIndex = 0;
    let genMatch: RegExpExecArray | null;
    while ((genMatch = GENERIC_ASSIGNMENT_RE.exec(lineText)) !== null) {
      const varName = genMatch[1]!;
      const value = genMatch[2]!;
      if (PLACEHOLDER_RE.test(value)) continue;
      if (value.startsWith('passhold://')) continue;

      const entropy = shannonEntropy(value);
      if (entropy < 3.4) continue;

      const dedupe = `${lineNumber}:${genMatch.index}:${value.slice(0, 12)}`;
      if (
        seenKey.has(dedupe) ||
        findings.some((f) => f.line === lineNumber && f.variableName === varName)
      ) {
        continue;
      }
      seenKey.add(dedupe);

      findings.push({
        id: `f_${lineNumber}_${findings.length + 1}`,
        line: lineNumber,
        column: genMatch.index + 1,
        kind: 'High-Entropy Secret Assignment',
        provider: 'Custom Secret',
        severity: entropy >= 4.2 ? 'high' : 'medium',
        variableName: varName,
        maskedValue: maskSecretValue(value),
        entropy,
        suggestedRef: slugRef(varName, 'secret'),
        remediation: `Replace ${varName} with a zero-secret passhold:// reference or inject strictly via passhold proxy on loopback.`,
      });
    }
  }

  const rawRisk = findings.reduce(
    (acc, f) => acc + (f.severity === 'critical' ? 35 : f.severity === 'high' ? 22 : 12),
    0,
  );
  const riskScore = Math.min(100, rawRisk);

  return {
    findings,
    linesScanned: lines.length,
    riskScore,
    verdict: findings.length === 0 ? 'CLEAN' : 'POSSESSED',
  };
}

/**
 * Rewrites pasted .env / config text by replacing every detected secret line's
 * plaintext credential value with its scoped `passhold://` vault reference.
 */
export function sanitizeEnvText(input: string, vaultName = 'Agents'): {
  sanitized: string;
  replacedCount: number;
} {
  const report = scanTextForSecrets(input);
  if (report.findings.length === 0) {
    return { sanitized: input, replacedCount: 0 };
  }

  const lines = input.split(/\r?\n/);
  const byLine = new Map<number, SecretFinding>();
  for (const f of report.findings) {
    if (!byLine.has(f.line)) byLine.set(f.line, f);
  }

  let replacedCount = 0;
  const out = lines.map((line, idx) => {
    const finding = byLine.get(idx + 1);
    if (!finding) return line;
    const ref = finding.suggestedRef.replace(/^passhold:\/\/[^/]+\//, `passhold://${vaultName}/`);
    const assignMatch = line.match(/^(\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_]*\s*[:=]\s*)(.+)$/);
    if (assignMatch) {
      replacedCount += 1;
      return `${assignMatch[1]}${ref}`;
    }
    replacedCount += 1;
    return `# [REDACTED -> ${ref}]`;
  });

  return {
    sanitized: out.join('\n'),
    replacedCount,
  };
}

/**
 * Exports a ScanReport as SARIF v2.1.0 JSON for GitHub Code Scanning / CI pipelines.
 */
export function exportScanReportSarif(report: ScanReport, artifactUri = '.env'): Record<string, unknown> {
  const ruleMap = new Map<string, { id: string; name: string; shortDescription: { text: string } }>();
  for (const f of report.findings) {
    const ruleId = `cryptgate/${f.provider.toLowerCase().replace(/[^a-z0-9]+/g, '-')}`;
    if (!ruleMap.has(ruleId)) {
      ruleMap.set(ruleId, {
        id: ruleId,
        name: f.kind,
        shortDescription: { text: `Exposed ${f.kind}` },
      });
    }
  }

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'CryptGate Secret Scanner',
            informationUri: 'https://github.com/keyrook/cryptgate',
            version: '1.0.0',
            rules: Array.from(ruleMap.values()),
          },
        },
        results: report.findings.map((f) => ({
          ruleId: `cryptgate/${f.provider.toLowerCase().replace(/[^a-z0-9]+/g, '-')}`,
          level: f.severity === 'critical' || f.severity === 'high' ? 'error' : 'warning',
          message: {
            text: `${f.kind}${f.variableName ? ` (${f.variableName})` : ''}: ${f.maskedValue}. ${f.remediation}`,
          },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: artifactUri },
                region: {
                  startLine: f.line,
                  startColumn: f.column,
                },
              },
            },
          ],
          properties: {
            severity: f.severity,
            entropy: f.entropy,
            suggestedRef: f.suggestedRef,
          },
        })),
      },
    ],
  };
}
