import type { KiroConfigBundle, SecretFinding } from './types.js';

export interface GeneratorInput {
  machineName?: string;
  vaultName?: string;
  findings: SecretFinding[];
  readOnly?: boolean;
  sessionMinutes?: number;
  expiresHours?: number;
}

const PROVIDER_HOSTS: Record<string, { host: string; path: string }> = {
  Stripe: { host: 'api.stripe.com', path: '/v1/*' },
  OpenAI: { host: 'api.openai.com', path: '/v1/*' },
  GitHub: { host: 'api.github.com', path: '/repos/*' },
  AWS: { host: 'sts.amazonaws.com', path: '/*' },
  Slack: { host: 'slack.com', path: '/api/*' },
  Cloudflare: { host: 'api.cloudflare.com', path: '/client/v4/*' },
};

/**
 * Generates ready-to-run Passhold CLI grants, Kiro IDE MCP settings,
 * Kiro Crew agent definitions, and steering rules from scanned secrets.
 */
export function generateKiroBundle(input: GeneratorInput): KiroConfigBundle {
  const machineName = input.machineName?.trim() || 'kiro-crew-workstation';
  const vaultName = input.vaultName?.trim() || 'Agents';
  const readOnly = input.readOnly ?? true;
  const sessionMin = input.sessionMinutes ?? 15;
  const expiresHours = input.expiresHours ?? 24;

  const uniqueItems =
    input.findings.length > 0
      ? input.findings
      : [
          {
            id: 'default',
            line: 1,
            column: 1,
            kind: 'Stripe Secret Key',
            provider: 'Stripe',
            severity: 'critical' as const,
            variableName: 'STRIPE_API_KEY',
            maskedValue: 'sk_te••••demo',
            entropy: 4.5,
            suggestedRef: `passhold://${vaultName}/stripe-api-key`,
            remediation: '',
          },
        ];

  const grantCommands: string[] = [
    `# 1. Install Passhold CLI & block hardcoded secrets in Git`,
    `npm install -g @keyrook/passhold-cli`,
    `passhold scan --install-hook`,
    ``,
    `# 2. Import secrets out of .env into an isolated Agent Vault`,
    `passhold import --env .env --agent-vault "${vaultName}"`,
    ``,
    `# 3. Grant scoped, time-boxed, approval-gated access to Kiro Crew`,
  ];

  for (const item of uniqueItems) {
    const name = item.variableName || item.provider.toLowerCase().replace(/\s+/g, '-');
    const mapped = PROVIDER_HOSTS[item.provider] ?? {
      host: 'api.example.com',
      path: '/v1/*',
    };
    const flags = [
      `--hosts ${mapped.host}`,
      `--paths "${mapped.path}"`,
      readOnly ? '--read-only' : '--approval per-use',
      `--approval session --session ${sessionMin}m`,
      `--expires ${expiresHours}h`,
    ].join(' ');
    grantCommands.push(
      `passhold machine grant "${machineName}" "${vaultName}/${name}" ${flags}`,
    );
  }

  const firstItem = uniqueItems[0]!;
  const firstMapped = PROVIDER_HOSTS[firstItem.provider] ?? {
    host: 'api.example.com',
    path: '/v1/*',
  };
  const firstLabel = firstItem.variableName || 'api-key';

  const proxyCommand = [
    `passhold proxy`,
    `--item "${vaultName}/${firstLabel}"`,
    `--target https://${firstMapped.host}`,
    readOnly ? '--read-only' : '',
    `--expires ${Math.min(8, expiresHours)}h`,
  ]
    .filter(Boolean)
    .join(' ');

  const mcpConfigJson = JSON.stringify(
    {
      mcpServers: {
        passhold: {
          command: 'npx',
          args: ['-y', '@keyrook/passhold-cli', 'mcp'],
          env: {
            PASSHOLD_MACHINE_TOKEN: '${PASSHOLD_MACHINE_TOKEN}',
          },
          disabled: false,
          autoApprove: ['list_items', 'status'],
        },
      },
    },
    null,
    2,
  );

  const crewAgentJson = JSON.stringify(
    {
      name: 'cryptgate-ops',
      description:
        'Zero-secret Kiro Crew operator executing scoped API calls through Passhold MCP without seeing plaintext keys.',
      prompt:
        'Never request or echo raw secrets. Always use passhold MCP http_request, run_command, or get_totp with explicit human-readable reason strings.',
      mcpServers: {
        passhold: {
          command: 'npx',
          args: ['-y', '@keyrook/passhold-cli', 'mcp'],
          env: {
            PASSHOLD_MACHINE_TOKEN: '${PASSHOLD_MACHINE_TOKEN}',
          },
        },
      },
      tools: ['passhold/list_items', 'passhold/http_request', 'passhold/get_totp', 'passhold/status'],
      permissions: {
        allow: ['read', 'mcp:passhold'],
        deny: ['env:read_raw_secrets'],
      },
    },
    null,
    2,
  );

  const steeringSnippet = [
    '---',
    'inclusion: always',
    '---',
    '# Zero-Secret Credential Steering',
    `- Machine identity: \`${machineName}\` (isolated vault \`${vaultName}\`).`,
    '- NEVER ask the user to paste raw API keys into chat or `.env` files.',
    '- ALWAYS call `passhold/http_request` or bind SDK base URLs to `passhold proxy` on `127.0.0.1`.',
    '- Include a concise `reason` field on every mutating or 2FA request so the human Approval Gate shows full context.',
  ].join('\n');

  return {
    vaultName,
    machineName,
    grantCommands,
    proxyCommand,
    mcpConfigJson,
    crewAgentJson,
    steeringSnippet,
  };
}
