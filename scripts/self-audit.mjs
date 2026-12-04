#!/usr/bin/env node
/**
 * Self-audit script invoked by `.kiro/hooks/secret-exorcist-on-save.kiro.hook`
 * (`npm run scan:self`) to guarantee zero real secrets are committed in CryptGate.
 */
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative, resolve } from 'node:path';

const ROOT = process.argv[2] ? resolve(process.argv[2]) : process.cwd();
const IGNORED_DIRS = new Set(['node_modules', 'dist', '.git', '.vite', 'coverage']);
const EXTENSIONS = new Set(['.ts', '.tsx', '.js', '.mjs', '.json', '.hook', '.md', '.html', '.css', '.env']);

const REAL_SECRET_PATTERNS = [
  { name: 'Stripe live key', regex: /\bsk_live_[0-9A-Za-z]{16,}\b/g },
  { name: 'AWS access key', regex: /\bAKIA[0-9A-Z]{16}\b/g },
  { name: 'GitHub PAT', regex: /\b(?:ghp_[0-9A-Za-z]{30,}|github_pat_[0-9A-Za-z_]{30,})\b/g },
  { name: 'OpenAI key', regex: /\bsk-(?:proj-)?[0-9A-Za-z]{24,}\b/g },
  { name: 'Private key PEM', regex: /-----BEGIN (?:RSA |EC |OPENSSH |ED25519 )?PRIVATE KEY-----/g },
];

const findings = [];
let filesScanned = 0;

function walk(dir) {
  for (const entry of readdirSync(dir)) {
    if (IGNORED_DIRS.has(entry)) continue;
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) {
      walk(full);
      continue;
    }
    const dot = entry.lastIndexOf('.');
    const ext = dot >= 0 ? entry.slice(dot) : '';
    if (!EXTENSIONS.has(ext) && !entry.startsWith('.env')) continue;

    filesScanned += 1;
    const text = readFileSync(full, 'utf8');
    const lines = text.split(/\r?\n/);

    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      if (
        line.includes('cg_demo_') ||
        line.includes('regex:') ||
        line.includes('REAL_SECRET_PATTERNS')
      ) {
        continue;
      }
      for (const rule of REAL_SECRET_PATTERNS) {
        rule.regex.lastIndex = 0;
        if (rule.regex.test(line)) {
          findings.push({
            file: relative(ROOT, full),
            line: i + 1,
            rule: rule.name,
          });
        }
      }
    }
  }
}

walk(ROOT);

if (findings.length > 0) {
  console.error(`[CryptGate Self-Audit] BLOCKED: ${findings.length} potential real secret(s) found:`);
  for (const f of findings) {
    console.error(`  - ${f.file}:${f.line} (${f.rule})`);
  }
  process.exit(1);
}

console.log(`[CryptGate Self-Audit] CLEAN — ${filesScanned} files scanned, 0 leaked secrets.`);
