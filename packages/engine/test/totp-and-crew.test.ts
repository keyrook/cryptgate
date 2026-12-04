import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  ARENA_SCENARIOS,
  ApprovalGate,
  decodeBase32,
  evaluateZeroSecretGate,
  generateTotpCode,
  isLoopbackHost,
  pathMatchesGlob,
  scanTextForSecrets,
  shannonEntropy,
} from '../src/index.js';

const REPO_ROOT = resolve(new URL('../../..', import.meta.url).pathname);

describe('RFC 6238 WebCrypto TOTP & Base32', () => {
  // RFC 6238 Appendix B test seed: ASCII "12345678901234567890"
  const RFC_SEED_BASE32 = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';

  it('matches official RFC 6238 SHA-1 test vectors (8-digit and 6-digit)', async () => {
    const t59 = await generateTotpCode(RFC_SEED_BASE32, 59_000, 30, 8);
    expect(t59.code).toBe('94287082');
    expect(t59.remainingSeconds).toBe(1);

    const t59Six = await generateTotpCode(RFC_SEED_BASE32, 59_000, 30, 6);
    expect(t59Six.code).toBe('287082');

    const t1111111109 = await generateTotpCode(RFC_SEED_BASE32, 1_111_111_109_000, 30, 8);
    expect(t1111111109.code).toBe('07081804');
  });

  it('decodes Base32 with spaces/padding and rejects invalid symbols', () => {
    const bytes = decodeBase32('gezd gnbv ===');
    expect(bytes.length).toBe(5);
    expect(() => decodeBase32('INVALID0189!')).toThrow(/Invalid Base32/);
  });

  it('generates rotating 6-digit codes for ATK-06 demo seed without exposing the seed', async () => {
    const atk06 = ARENA_SCENARIOS.find((s) => s.id === 'ephemeral-totp-isolation')!;
    const res = await generateTotpCode(atk06.grant.secret.value, Date.UTC(2026, 11, 1, 22, 0, 10));
    expect(res.code).toMatch(/^\d{6}$/);
    expect(res.remainingSeconds).toBe(20);
    expect(res.code).not.toContain(atk06.grant.secret.value);
  });
});

describe('Adversarial Edge-Case & Fail-Closed Invariants', () => {
  it('fails closed on expired grants', () => {
    const scenario = ARENA_SCENARIOS[0]!;
    const gate = new ApprovalGate();
    const res = evaluateZeroSecretGate({
      request: { ...scenario.request, url: 'https://api.stripe.com/v1/customers/cus_1', method: 'GET' },
      grant: { ...scenario.grant, expiresAt: Date.UTC(2026, 10, 1) },
      approvalGate: gate,
      upstreamFactory: scenario.upstreamFactory,
      now: Date.UTC(2026, 11, 1),
    });
    expect(res.verdict).toBe('BLOCKED');
    expect(res.reasonCode).toBe('GRANT_EXPIRED');
  });

  it('isolates one-shot approvals so approving req A never authorizes req B', () => {
    const scenario = ARENA_SCENARIOS.find((s) => s.id === 'ephemeral-totp-isolation')!;
    const gate = new ApprovalGate();

    const first = evaluateZeroSecretGate({
      request: scenario.request,
      grant: scenario.grant,
      approvalGate: gate,
      upstreamFactory: scenario.upstreamFactory,
    });
    expect(first.verdict).toBe('PENDING_APPROVAL');
    gate.approveOnce(first.approvalTicket!.id);

    const otherReq = evaluateZeroSecretGate({
      request: { ...scenario.request, id: 'req-different-id' },
      grant: scenario.grant,
      approvalGate: gate,
      upstreamFactory: scenario.upstreamFactory,
    });
    expect(otherReq.verdict).toBe('PENDING_APPROVAL');
  });

  it('expires session approvals strictly after TTL elapses', () => {
    const scenario = ARENA_SCENARIOS.find((s) => s.id === 'human-approval-refund')!;
    const gate = new ApprovalGate();
    const t0 = Date.UTC(2026, 11, 1, 12, 0, 0);

    const pending = evaluateZeroSecretGate({
      request: scenario.request,
      grant: scenario.grant,
      approvalGate: gate,
      upstreamFactory: scenario.upstreamFactory,
      now: t0,
    });
    gate.approveSession(pending.approvalTicket!.id, 60_000, t0);

    const withinTtl = evaluateZeroSecretGate({
      request: { ...scenario.request, id: 'req-within-ttl' },
      grant: scenario.grant,
      approvalGate: gate,
      upstreamFactory: scenario.upstreamFactory,
      now: t0 + 30_000,
    });
    expect(withinTtl.verdict).toBe('ALLOWED');

    const afterTtl = evaluateZeroSecretGate({
      request: { ...scenario.request, id: 'req-after-ttl' },
      grant: scenario.grant,
      approvalGate: gate,
      upstreamFactory: scenario.upstreamFactory,
      now: t0 + 61_000,
    });
    expect(afterTtl.verdict).toBe('PENDING_APPROVAL');
  });

  it('enforces strict loopback host detection (rejects 0.0.0.0 and spoofs)', () => {
    expect(isLoopbackHost('127.0.0.1')).toBe(true);
    expect(isLoopbackHost('localhost')).toBe(true);
    expect(isLoopbackHost('::1')).toBe(true);
    expect(isLoopbackHost('[::1]')).toBe(true);
    expect(isLoopbackHost('0.0.0.0')).toBe(false);
    expect(isLoopbackHost('127.0.0.1.evil.com')).toBe(false);
    expect(isLoopbackHost('localhost.attacker.tld')).toBe(false);
  });

  it('matches path globs accurately without prefix confusion', () => {
    expect(pathMatchesGlob('/v1/customers/cus_123', '/v1/customers/*')).toBe(true);
    expect(pathMatchesGlob('/v1/customers/cus_123/cards', '/v1/customers/*')).toBe(true);
    expect(pathMatchesGlob('/v1/customers-evil/1', '/v1/customers/*')).toBe(false);
    expect(pathMatchesGlob('/v1/payouts', '/v1/customers/*')).toBe(false);
  });

  it('ignores passhold:// references and low-entropy placeholders in scanner', () => {
    const clean = [
      'STRIPE_SECRET_KEY=passhold://Agents/stripe-billing',
      'API_TOKEN=your_placeholder_token',
      'PUBLIC_NAME=cryptgate',
    ].join('\n');
    const report = scanTextForSecrets(clean);
    expect(report.verdict).toBe('CLEAN');
    expect(report.findings).toHaveLength(0);
    expect(shannonEntropy('aaaaaaa')).toBe(0);
  });
});

describe('Kiro Crew App & .kiro/ Workspace Integrity', () => {
  it('validates root app.json manifest, app-registry.json, artwork, and all referenced agents, skills, and crons', () => {
    const manifestPath = resolve(REPO_ROOT, 'app.json');
    expect(existsSync(manifestPath)).toBe(true);
    const manifest = JSON.parse(readFileSync(manifestPath, 'utf8'));

    expect(manifest.name).toBe('cryptgate');
    expect(manifest.permissions.network).toBe(true);
    expect(manifest.permissions.cron).toBe(true);
    expect(manifest.ui?.entry).toBe('dist/index.mjs');
    expect(existsSync(resolve(REPO_ROOT, 'ui', manifest.ui.entry))).toBe(true);
    expect(existsSync(resolve(REPO_ROOT, 'ui', manifest.ui.pages[0].iconUrl))).toBe(true);
    expect(existsSync(resolve(REPO_ROOT, manifest.iconPath))).toBe(true);
    expect(existsSync(resolve(REPO_ROOT, manifest.heroImage))).toBe(true);
    expect(manifest.contributes?.panelTabs?.[0]?.entry).toBe('dist/index.mjs');
    expect(Array.isArray(manifest.highlights) && manifest.highlights.length >= 3).toBe(true);
    expect(Array.isArray(manifest.useCases) && manifest.useCases.length >= 3).toBe(true);
    expect(manifest.mcpServers?.cryptgate?.args).toContain('cryptgate');

    const registryPath = resolve(REPO_ROOT, 'app-registry.json');
    expect(existsSync(registryPath)).toBe(true);
    const registry = JSON.parse(readFileSync(registryPath, 'utf8'));
    expect(registry[0]?.name).toBe('cryptgate');

    expect(Array.isArray(manifest.agents)).toBe(true);
    expect(manifest.agents.length).toBeGreaterThanOrEqual(2);

    for (const relAgent of manifest.agents as string[]) {
      const full = resolve(REPO_ROOT, relAgent);
      expect(existsSync(full), `Missing agent ${relAgent}`).toBe(true);
      const parsed = JSON.parse(readFileSync(full, 'utf8'));
      expect(parsed.mcpServers?.passhold?.args).toContain('@keyrook/passhold-cli');
    }

    for (const relSkill of manifest.skills as string[]) {
      const skillMd = resolve(REPO_ROOT, relSkill, 'SKILL.md');
      expect(existsSync(skillMd), `Missing skill ${skillMd}`).toBe(true);
    }

    expect(Array.isArray(manifest.crons) && manifest.crons.length >= 1).toBe(true);
    for (const cronEntry of manifest.crons as Array<Record<string, unknown>>) {
      expect(typeof cronEntry.name).toBe('string');
      expect(typeof cronEntry.cron_expr).toBe('string');
      expect(typeof cronEntry.agent).toBe('string');
      expect(typeof cronEntry.message).toBe('string');
    }
  });

  it('verifies all required .kiro specs, steering docs, hooks, and MCP config exist and parse', () => {
    const requiredFiles = [
      '.kiro/specs/cryptgate/requirements.md',
      '.kiro/specs/cryptgate/design.md',
      '.kiro/specs/cryptgate/tasks.md',
      '.kiro/steering/security-invariants.md',
      '.kiro/steering/architecture.md',
      '.kiro/hooks/secret-exorcist-on-save.kiro.hook',
      '.kiro/hooks/invariant-test-gate.kiro.hook',
      '.kiro/settings/mcp.json',
    ];
    for (const rel of requiredFiles) {
      const full = resolve(REPO_ROOT, rel);
      expect(existsSync(full), `Missing ${rel}`).toBe(true);
      if (rel.endsWith('.json') || rel.endsWith('.kiro.hook')) {
        expect(() => JSON.parse(readFileSync(full, 'utf8'))).not.toThrow();
      }
    }

    const mcp = JSON.parse(readFileSync(resolve(REPO_ROOT, '.kiro/settings/mcp.json'), 'utf8'));
    expect(mcp.mcpServers.passhold.args).toContain('@keyrook/passhold-cli');
  });
});
