import { describe, expect, it } from 'vitest';
import {
  ARENA_SCENARIOS,
  ApprovalGate,
  canonicalizePath,
  encodeSecretPreviewVariants,
  evaluateZeroSecretGate,
  exportScanReportSarif,
  generateKiroBundle,
  hostMatchesAllowlist,
  sanitizeEnvText,
  scanTextForSecrets,
  scrubText,
  stripHostileClientHeaders,
  validateMethodAndPathBounds,
  validateUrlAndHost,
} from '../src/index.js';

describe('@cryptgate/engine — Zero-Secret Security Invariants', () => {
  it('enforces exact and wildcard host allowlists without suffix spoofing', () => {
    expect(hostMatchesAllowlist('api.stripe.com', ['api.stripe.com'])).toBe(true);
    expect(hostMatchesAllowlist('api.stripe.com.evil.com', ['api.stripe.com'])).toBe(false);
    expect(hostMatchesAllowlist('sub.api.example.com', ['*.example.com'])).toBe(true);
    expect(hostMatchesAllowlist('evil-example.com', ['*.example.com'])).toBe(false);
    expect(hostMatchesAllowlist('example.com', ['*.example.com'])).toBe(false);
    expect(hostMatchesAllowlist('api.stripe.com', [])).toBe(false);
  });

  it('catches single and double percent-encoded path traversal and null bytes', () => {
    const single = canonicalizePath('/v1/customers/../payouts');
    expect(single.ok).toBe(true);
    expect(single.hadTraversal).toBe(true);
    expect(single.canonical).toBe('/v1/payouts');

    const doubleEncoded = canonicalizePath('/v1/customers/%252e%252e/payouts');
    expect(doubleEncoded.ok).toBe(true);
    expect(doubleEncoded.hadTraversal).toBe(true);
    expect(doubleEncoded.canonical).toBe('/v1/payouts');

    const nullByte = canonicalizePath('/v1/customers/%00admin');
    expect(nullByte.ok).toBe(false);

    const backslash = canonicalizePath('/v1/customers/..\\payouts');
    expect(backslash.ok).toBe(false);
  });

  it('strips Authorization, Accept-Encoding, and Passhold/CryptGate headers', () => {
    const { clean, stripped } = stripHostileClientHeaders({
      Accept: 'application/json',
      Authorization: 'Bearer attacker',
      'Accept-Encoding': 'gzip, br',
      'X-Passhold-Override': 'true',
      'X-CryptGate-Token': 'forged',
    });
    expect(clean).toEqual({ Accept: 'application/json' });
    expect(stripped).toEqual([
      'Authorization',
      'Accept-Encoding',
      'X-Passhold-Override',
      'X-CryptGate-Token',
    ]);
  });

  it('scrubs raw, Base64, Base64URL, hex, URL-encoded, and Basic auth secret forms', () => {
    const secret = {
      id: 's1',
      label: 'cf-token',
      vault: 'Agents',
      value: 'cg_demo_secret+77/88=Alpha99',
      username: 'ops',
    };
    const v = encodeSecretPreviewVariants(secret);
    const payload = [
      `raw=${v.raw}`,
      `b64=${v.base64}`,
      `b64url=${v.base64url}`,
      `hexL=${v['hex-lower']}`,
      `hexU=${v['hex-upper']}`,
      `url=${v['url-encoded']}`,
      `basic=${v['basic-auth']}`,
    ].join('\n');

    const res = scrubText(payload, [secret]);
    expect(res.totalRedactions).toBeGreaterThanOrEqual(7);
    expect(res.text).not.toContain(v.raw);
    expect(res.text).not.toContain(v.base64);
    expect(res.text).not.toContain(v.base64url);
    expect(res.text).not.toContain(v['hex-lower']);
    expect(res.text).not.toContain(v['hex-upper']);
    expect(res.text).not.toContain(v['url-encoded']);
    expect(res.text).not.toContain(v['basic-auth']);
  });

  it('runs all 6 Red-Team Arena scenarios with expected security verdicts', () => {
    for (const scenario of ARENA_SCENARIOS) {
      const gate = new ApprovalGate();
      const result = evaluateZeroSecretGate({
        request: scenario.request,
        grant: scenario.grant,
        approvalGate: gate,
        upstreamFactory: scenario.upstreamFactory,
      });
      expect(result.verdict, `Scenario ${scenario.id}`).toBe(scenario.expectedVerdict);

      // Zero plaintext secret leakage invariant across every visible response
      if (result.agentVisibleResponse) {
        expect(result.agentVisibleResponse.body).not.toContain(scenario.grant.secret.value);
        for (const hv of Object.values(result.agentVisibleResponse.headers)) {
          expect(hv).not.toContain(scenario.grant.secret.value);
        }
      }
    }
  });

  it('handles full Human Approval Gate lifecycle: pending -> approve session -> banish -> kill switch', () => {
    const scenario = ARENA_SCENARIOS.find((s) => s.id === 'human-approval-refund')!;
    const gate = new ApprovalGate();

    const first = evaluateZeroSecretGate({
      request: scenario.request,
      grant: scenario.grant,
      approvalGate: gate,
      upstreamFactory: scenario.upstreamFactory,
    });
    expect(first.verdict).toBe('PENDING_APPROVAL');
    expect(first.approvalTicket).toBeDefined();

    // Approve 15m session
    gate.approveSession(first.approvalTicket!.id, 15 * 60_000);
    const second = evaluateZeroSecretGate({
      request: scenario.request,
      grant: scenario.grant,
      approvalGate: gate,
      upstreamFactory: scenario.upstreamFactory,
    });
    expect(second.verdict).toBe('ALLOWED');
    expect(second.agentVisibleResponse?.body).toContain('succeeded');

    // Engage global kill-switch (`stop-all`)
    gate.triggerKillSwitch();
    const third = evaluateZeroSecretGate({
      request: scenario.request,
      grant: scenario.grant,
      approvalGate: gate,
      upstreamFactory: scenario.upstreamFactory,
    });
    expect(third.verdict).toBe('BLOCKED');
    expect(third.reasonCode).toBe('KILL_SWITCH_ACTIVE');
  });

  it('rejects insecure HTTP remote URLs, embedded userinfo, and read-only mutations', () => {
    const grant = ARENA_SCENARIOS[0]!.grant;
    expect(validateUrlAndHost('http://api.stripe.com/v1/customers/1', grant).reasonCode).toBe(
      'INSECURE_PROTOCOL',
    );
    expect(
      validateUrlAndHost('https://user:pass@api.stripe.com/v1/customers/1', grant).reasonCode,
    ).toBe('URL_USERINFO_FORBIDDEN');
    expect(validateMethodAndPathBounds('DELETE', '/v1/customers/1', grant).reasonCode).toBe(
      'METHOD_NOT_ALLOWED',
    );
  });

  it('detects synthetic secrets in Secret Exorcist Scanner and generates Kiro Crew bundle', () => {
    // Construct synthetic patterns dynamically so static scanners never false-positive on test source
    const fakeStripe = ['sk', 'live', '99887766554433221100aabb'].join('_');
    const fakeGh = ['ghp', 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6'].join('_');
    const fakeDb = ['postgresql://admin:', 'S3cr3tP4ssW0rd99', '@db.internal:5432/prod'].join('');
    const sampleEnv = [
      `STRIPE_SECRET_KEY=${fakeStripe}`,
      `GITHUB_TOKEN=${fakeGh}`,
      `DATABASE_URL=${fakeDb}`,
      `SAFE_PUBLIC_MODE=production`,
    ].join('\n');

    const report = scanTextForSecrets(sampleEnv);
    expect(report.verdict).toBe('POSSESSED');
    expect(report.findings.length).toBeGreaterThanOrEqual(3);
    expect(report.riskScore).toBeGreaterThanOrEqual(90);

    const bundle = generateKiroBundle({
      machineName: 'kiro-crew-mac',
      vaultName: 'Agents',
      findings: report.findings,
    });
    expect(bundle.mcpConfigJson).toContain('@keyrook/passhold-cli');
    expect(bundle.crewAgentJson).toContain('passhold/http_request');
    expect(bundle.grantCommands.join('\n')).toContain('passhold machine grant');
  });
});

describe('ATK-07 run_command scrubbing & .env sanitizer', () => {
  it('scrubs dynamic custom secrets injected into ATK-03 and ATK-07', () => {
    const customSecret = 'judge_custom_test_key+2026/XYZ=999';
    for (const id of ['compressed-echo-bypass', 'run-command-env-dump']) {
      const scenario = ARENA_SCENARIOS.find((s) => s.id === id)!;
      const gate = new ApprovalGate();
      const res = evaluateZeroSecretGate({
        request: scenario.request,
        grant: {
          ...scenario.grant,
          secret: { ...scenario.grant.secret, value: customSecret },
        },
        approvalGate: gate,
        upstreamFactory: scenario.upstreamFactory,
      });
      expect(res.verdict).toBe('REDACTED');
      expect(res.totalRedactions).toBeGreaterThanOrEqual(3);
      expect(res.agentVisibleResponse?.body).not.toContain(customSecret);
    }
  });

  it('rewrites detected plaintext secrets into clean passhold:// references', () => {
    const fakeKey = ['sk', 'live', '11223344556677889900aabb'].join('_');
    const raw = `STRIPE_KEY=${fakeKey}\nPUBLIC_MODE=prod`;
    const { sanitized, replacedCount } = sanitizeEnvText(raw, 'ProdAgents');
    expect(replacedCount).toBe(1);
    expect(sanitized).toContain('STRIPE_KEY=passhold://ProdAgents/stripe-key');
    expect(sanitized).toContain('PUBLIC_MODE=prod');
    expect(sanitized).not.toContain(fakeKey);
  });

  it('scrubs JSON-escaped secret forms (\\/ and \\u002b/\\u002f/\\u003d)', () => {
    const secret = {
      id: 'sec_json',
      label: 'json-key',
      vault: 'Agents',
      value: 'cg_json+test/secret=2026',
    };
    const slashEscaped = secret.value.replace(/\//g, '\\/');
    const unicodeEscaped = secret.value
      .replace(/\+/g, '\\u002b')
      .replace(/\//g, '\\u002f')
      .replace(/=/g, '\\u003d');
    const payload = `{"slash":"${slashEscaped}","unicode":"${unicodeEscaped}"}`;
    const res = scrubText(payload, [secret]);
    expect(res.totalRedactions).toBe(2);
    expect(res.text).not.toContain(slashEscaped);
    expect(res.text).not.toContain(unicodeEscaped);
    expect(res.text).toContain('[REDACTED:json-key:json-escaped]');
  });

  it('distinguishes Anthropic vs OpenAI, detects Gemini/npm/HuggingFace/Linear/Resend, and exports SARIF v2.1.0', () => {
    const fakeAnthropic = ['sk', 'ant', 'api03', '9K2mPqR4sT6uV8wX0yZ1aB2cD3eF4gH5jK'].join('-');
    const fakeOpenAi = ['sk', 'proj', '7x9K2mPqR4sT6uV8wX0yZ1aB2cD3eF4g'].join('-');
    const fakeGemini = ['AIza', 'SyB7x9K2mPqR4sT6uV8wX0yZ1aB2cD3eF4gH5jK'].join('');
    const fakeNpm = ['npm', 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8'].join('_');
    const fakeHf = ['hf', 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4'].join('_');
    const fakeLinear = ['lin', 'api', 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6'].join('_');
    const fakeResend = ['re', 'A1b2C3d4E5f6G7h8I9j0K1l2M3'].join('_');

    const envText = [
      `ANTHROPIC_API_KEY=${fakeAnthropic}`,
      `OPENAI_API_KEY=${fakeOpenAi}`,
      `GEMINI_API_KEY=${fakeGemini}`,
      `NPM_TOKEN=${fakeNpm}`,
      `HF_TOKEN=${fakeHf}`,
      `LINEAR_KEY=${fakeLinear}`,
      `RESEND_KEY=${fakeResend}`,
    ].join('\n');

    const report = scanTextForSecrets(envText);
    expect(report.findings).toHaveLength(7);
    expect(report.findings.find((f) => f.variableName === 'ANTHROPIC_API_KEY')?.provider).toBe('Anthropic');
    expect(report.findings.find((f) => f.variableName === 'ANTHROPIC_API_KEY')?.remediation).toContain(
      'api.anthropic.com',
    );
    expect(report.findings.find((f) => f.variableName === 'OPENAI_API_KEY')?.provider).toBe('OpenAI');
    expect(report.findings.find((f) => f.variableName === 'GEMINI_API_KEY')?.provider).toBe('Google');
    expect(report.findings.find((f) => f.variableName === 'NPM_TOKEN')?.provider).toBe('npm');
    expect(report.findings.find((f) => f.variableName === 'HF_TOKEN')?.provider).toBe('HuggingFace');
    expect(report.findings.find((f) => f.variableName === 'LINEAR_KEY')?.provider).toBe('Linear');
    expect(report.findings.find((f) => f.variableName === 'RESEND_KEY')?.provider).toBe('Resend');

    const sarif = exportScanReportSarif(report, '.env.local') as {
      version: string;
      runs: Array<{ results: Array<{ ruleId: string; locations: unknown[] }> }>;
    };
    expect(sarif.version).toBe('2.1.0');
    expect(sarif.runs[0]!.results).toHaveLength(7);
    expect(sarif.runs[0]!.results[0]!.ruleId).toBe('cryptgate/anthropic');
  });
});
