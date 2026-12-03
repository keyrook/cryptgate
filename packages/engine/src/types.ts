export type HttpMethod = 'GET' | 'HEAD' | 'OPTIONS' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';

export type ApprovalMode = 'none' | 'per-use' | 'session';

export type InjectionMode =
  | { type: 'bearer' }
  | { type: 'header'; name: string; prefix?: string }
  | { type: 'basic'; username?: string }
  | { type: 'totp-ephemeral' };

export interface SecretSpec {
  id: string;
  label: string;
  vault: string;
  /** Synthetic demo secret (never a real credential). */
  value: string;
  username?: string;
}

export interface GrantPolicy {
  id: string;
  machineName: string;
  itemRef: string;
  secret: SecretSpec;
  allowedHosts: string[];
  allowedPaths: string[];
  readOnly: boolean;
  allowedMethods?: HttpMethod[];
  approval: ApprovalMode;
  sessionTtlMs?: number;
  expiresAt: number | null;
  allowInsecureLoopback?: boolean;
  injection: InjectionMode;
}

export interface AgentRequest {
  id: string;
  agentName: string;
  tool: 'http_request' | 'run_command' | 'get_totp';
  method: HttpMethod;
  url: string;
  headers: Record<string, string>;
  body?: string;
  reason?: string;
  timestamp: number;
}

export interface SimulatedUpstreamResponse {
  status: number;
  statusText: string;
  headers: Record<string, string>;
  body: string;
}

export type GateStageStatus = 'pass' | 'block' | 'pending' | 'scrubbed' | 'skip';

export interface GateStage {
  id:
    | 'kill-switch'
    | 'grant-expiry'
    | 'host-allowlist'
    | 'path-method-bounds'
    | 'human-approval'
    | 'header-hardening'
    | 'no-redirect'
    | 'secret-scrubber';
  label: string;
  status: GateStageStatus;
  detail: string;
  invariantRef: string;
}

export type GateVerdict = 'ALLOWED' | 'BLOCKED' | 'PENDING_APPROVAL' | 'REDACTED';

export type ScrubEncoding =
  | 'raw'
  | 'base64'
  | 'base64url'
  | 'hex-lower'
  | 'hex-upper'
  | 'url-encoded'
  | 'json-escaped'
  | 'basic-auth';

export interface ScrubMatch {
  label: string;
  encoding: ScrubEncoding;
  count: number;
}

export interface ScrubResult {
  text: string;
  matches: ScrubMatch[];
  totalRedactions: number;
}

export interface ApprovalTicket {
  id: string;
  requestId: string;
  grantId: string;
  agentName: string;
  tool: AgentRequest['tool'];
  method: HttpMethod;
  targetUrl: string;
  canonicalPath: string;
  itemRef: string;
  reason: string;
  createdAt: number;
  status: 'pending' | 'approved-once' | 'approved-session' | 'banished';
  decidedAt?: number;
  sessionExpiresAt?: number;
}

export interface GateEvaluation {
  verdict: GateVerdict;
  httpStatus: number;
  reasonCode: string;
  summary: string;
  canonicalUrl?: string;
  canonicalPath?: string;
  strippedHeaders: string[];
  injectedHeaderPreview?: string;
  stages: GateStage[];
  approvalTicket?: ApprovalTicket;
  scrubMatches: ScrubMatch[];
  totalRedactions: number;
  rawUpstreamPreview?: {
    status: number;
    headers: Record<string, string>;
    body: string;
  };
  agentVisibleResponse?: {
    status: number;
    headers: Record<string, string>;
    body: string;
  };
}

export type ThreatSeverity = 'critical' | 'high' | 'medium';

export interface SecretFinding {
  id: string;
  line: number;
  column: number;
  kind: string;
  provider: string;
  severity: ThreatSeverity;
  variableName?: string;
  maskedValue: string;
  entropy: number;
  suggestedRef: string;
  remediation: string;
}

export interface ScanReport {
  findings: SecretFinding[];
  linesScanned: number;
  riskScore: number;
  verdict: 'CLEAN' | 'POSSESSED';
}

export interface KiroConfigBundle {
  vaultName: string;
  machineName: string;
  grantCommands: string[];
  proxyCommand: string;
  mcpConfigJson: string;
  crewAgentJson: string;
  steeringSnippet: string;
}

export interface ArenaScenario {
  id: string;
  code: string;
  title: string;
  subtitle: string;
  threatClass:
    | 'Prompt Injection'
    | 'Redirect Smuggling'
    | 'Compression & Encoding Bypass'
    | 'Path Traversal'
    | 'Human Approval Gate'
    | 'Ephemeral 2FA Isolation'
    | 'Subprocess Env Exfiltration';
  severity: ThreatSeverity;
  attackNarrative: string;
  agentPrompt: string;
  grant: GrantPolicy;
  request: AgentRequest;
  upstreamFactory: (injectedSecret: string) => SimulatedUpstreamResponse;
  expectedVerdict: GateVerdict;
}
