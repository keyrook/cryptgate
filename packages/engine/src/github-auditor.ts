import { scanTextForSecrets } from './scanner.js';
import type { SecretFinding } from './types.js';

export interface ParsedRepoSlug {
  owner: string;
  repo: string;
  slug: string;
}

export interface RepoHygieneCheck {
  id: string;
  label: string;
  status: 'pass' | 'warn' | 'fail';
  detail: string;
}

export interface RepoFileFinding extends SecretFinding {
  filePath: string;
}

export interface RepoAuditReport {
  repo: string;
  branch: string;
  filesChecked: string[];
  findings: RepoFileFinding[];
  hygiene: RepoHygieneCheck[];
  score: number;
  grade: 'A' | 'B' | 'C' | 'D' | 'F';
  combinedSnippet: string;
}

export function parseGithubRepoInput(raw: string): ParsedRepoSlug | null {
  const trimmed = raw.trim().replace(/\.git$/i, '').replace(/\/+$/, '');
  if (!trimmed) return null;

  let pathPart = trimmed;
  if (/^https?:\/\//i.test(trimmed)) {
    try {
      const u = new URL(trimmed);
      if (u.hostname.toLowerCase() !== 'github.com' && u.hostname.toLowerCase() !== 'www.github.com') {
        return null;
      }
      pathPart = u.pathname.replace(/^\/+/, '');
    } catch {
      return null;
    }
  }

  const parts = pathPart.split('/').filter(Boolean);
  if (parts.length < 2) return null;
  const owner = parts[0]!;
  const repo = parts[1]!;
  if (!/^[A-Za-z0-9_.-]+$/.test(owner) || !/^[A-Za-z0-9_.-]+$/.test(repo)) {
    return null;
  }

  return { owner, repo, slug: `${owner}/${repo}` };
}

const HIGH_SIGNAL_PATTERNS: RegExp[] = [
  /(?:^|\/)\.env(?:\.[^/]+)?$/i,
  /(?:^|\/)\.kiro\/settings\/mcp\.json$/i,
  /(?:^|\/)\.kiro\/hooks\/[^/]+\.json$/i,
  /(?:^|\/)(?:mcp|claude_desktop_config)\.json$/i,
  /(?:^|\/)agents\/[^/]+\.json$/i,
  /(?:^|\/)app\.json$/i,
  /(?:^|\/)docker-compose[^/]*\.ya?ml$/i,
  /(?:^|\/)wrangler\.(?:toml|jsonc?)$/i,
  /^\.github\/workflows\/[^/]+\.ya?ml$/i,
];

export function selectAuditCandidatePaths(treePaths: string[], maxFiles = 12): string[] {
  const matched: string[] = [];
  for (const p of treePaths) {
    if (p.includes('node_modules/') || p.includes('dist/')) continue;
    if (HIGH_SIGNAL_PATTERNS.some((re) => re.test(p))) {
      matched.push(p);
      if (matched.length >= maxFiles) break;
    }
  }
  return matched;
}

export function auditRepoFiles(
  repoSlug: string,
  branch: string,
  files: Array<{ path: string; content: string }>,
): RepoAuditReport {
  const findings: RepoFileFinding[] = [];
  const hygiene: RepoHygieneCheck[] = [];

  const hasCommittedDotEnv = files.some((f) =>
    /(?:^|\/)\.env(?:\.local|\.production|\.prod)?$/i.test(f.path),
  );
  const hasKiroMcp = files.some((f) => f.path.endsWith('.kiro/settings/mcp.json'));
  const hasKiroHooks = files.some((f) => f.path.includes('.kiro/hooks/'));
  const hasPassholdOrZeroSecret = files.some(
    (f) =>
      f.content.includes('@keyrook/passhold-cli') ||
      f.content.includes('passhold://') ||
      f.content.includes('passhold scan'),
  );

  for (const file of files) {
    const rep = scanTextForSecrets(file.content);
    for (const f of rep.findings) {
      findings.push({ ...f, filePath: file.path });
    }
  }

  hygiene.push({
    id: 'env-commit',
    label: 'No plaintext .env committed',
    status: hasCommittedDotEnv ? 'fail' : 'pass',
    detail: hasCommittedDotEnv
      ? 'A .env file is tracked in the repository tree.'
      : 'No tracked .env credential files detected.',
  });

  hygiene.push({
    id: 'secret-leaks',
    label: 'Zero hardcoded keys in config files',
    status: findings.length === 0 ? 'pass' : 'fail',
    detail:
      findings.length === 0
        ? `Scanned ${files.length} config file(s); 0 exposed credentials.`
        : `Found ${findings.length} exposed credential pattern(s) across checked config files.`,
  });

  hygiene.push({
    id: 'zero-secret-mcp',
    label: 'Zero-secret MCP / Agent vault wiring',
    status: hasPassholdOrZeroSecret ? 'pass' : hasKiroMcp ? 'warn' : 'warn',
    detail: hasPassholdOrZeroSecret
      ? 'Zero-secret Passhold MCP or passhold:// references detected.'
      : 'No zero-secret credential proxy detected; generate scoped Kiro MCP rules on the right.',
  });

  hygiene.push({
    id: 'kiro-hooks',
    label: 'Automated Kiro security hooks',
    status: hasKiroHooks ? 'pass' : 'warn',
    detail: hasKiroHooks
      ? 'Workspace .kiro/hooks/ automation present.'
      : 'Add .kiro/hooks/secret-exorcist-on-save.kiro.hook to block future accidental commits.',
  });

  let score = 100;
  if (hasCommittedDotEnv) score -= 25;
  score -= Math.min(55, findings.length * 20);
  if (!hasPassholdOrZeroSecret) score -= 10;
  if (!hasKiroHooks) score -= 5;
  score = Math.max(0, score);

  const grade: RepoAuditReport['grade'] =
    score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F';

  const combinedSnippet = files
    .filter((f) => f.content.trim().length > 0)
    .map((f) => `# --- ${f.path} ---\n${f.content.slice(0, 1200)}`)
    .join('\n\n');

  return {
    repo: repoSlug,
    branch,
    filesChecked: files.map((f) => f.path),
    findings,
    hygiene,
    score,
    grade,
    combinedSnippet,
  };
}
