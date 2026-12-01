import type { GrantPolicy, HttpMethod } from './types.js';

export const READ_ONLY_METHODS: readonly HttpMethod[] = ['GET', 'HEAD', 'OPTIONS'];

export const STRIPPED_CLIENT_HEADERS = new Set<string>([
  'host',
  'connection',
  'keep-alive',
  'proxy-connection',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
  'content-length',
  'authorization',
  'accept-encoding',
  'x-passhold-item',
  'x-passhold-target',
  'x-passhold-field',
  'x-passhold-reason',
  'x-passhold-proxy-token',
  'x-cryptgate-token',
  'x-cryptgate-override',
]);

export const STRIPPED_RESPONSE_HEADERS = new Set<string>([
  'connection',
  'keep-alive',
  'transfer-encoding',
  'content-length',
  'content-encoding',
]);

export function isLoopbackHost(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  return lower === '127.0.0.1' || lower === 'localhost' || lower === '[::1]' || lower === '::1';
}

export interface UrlCheckResult {
  ok: boolean;
  reasonCode: string;
  detail: string;
  parsed?: URL;
  canonicalPath?: string;
}

/**
 * Iteratively decodes percent-encoded sequences (up to 4 rounds) to catch
 * double-encoded traversal like `%252e%252e`, rejects null bytes & backslashes,
 * and resolves `.` and `..` POSIX segments.
 */
export function canonicalizePath(rawPathname: string): {
  ok: boolean;
  canonical: string;
  hadTraversal: boolean;
  reason?: string;
} {
  if (rawPathname.includes('\0') || /%00/i.test(rawPathname)) {
    return {
      ok: false,
      canonical: '/',
      hadTraversal: true,
      reason: 'Null byte detected in request path.',
    };
  }

  let decoded = rawPathname;
  for (let round = 0; round < 4; round += 1) {
    let next: string;
    try {
      next = decodeURIComponent(decoded);
    } catch {
      return {
        ok: false,
        canonical: '/',
        hadTraversal: true,
        reason: 'Malformed percent-encoding in request path.',
      };
    }
    if (next === decoded) break;
    decoded = next;
  }

  if (decoded.includes('\\')) {
    return {
      ok: false,
      canonical: '/',
      hadTraversal: true,
      reason: 'Backslash path separator rejected to prevent parser confusion.',
    };
  }

  const rawSegments = decoded.split('/');
  const resolved: string[] = [];
  let hadTraversal = false;

  for (const seg of rawSegments) {
    if (seg === '' || seg === '.') continue;
    if (seg === '..') {
      hadTraversal = true;
      resolved.pop();
      continue;
    }
    resolved.push(seg);
  }

  const canonical = '/' + resolved.join('/');
  return { ok: true, canonical, hadTraversal };
}

export function hostMatchesAllowlist(hostname: string, allowedHosts: string[]): boolean {
  if (allowedHosts.length === 0) return false;
  const target = hostname.toLowerCase();

  for (const rawPattern of allowedHosts) {
    const pattern = rawPattern.trim().toLowerCase();
    if (!pattern) continue;

    if (pattern.startsWith('*.')) {
      const suffix = pattern.slice(1); // `.example.com`
      // Requires at least one subdomain label and prevents `evil-example.com`
      if (target.endsWith(suffix) && target.length > suffix.length) {
        const prefix = target.slice(0, target.length - suffix.length);
        if (prefix.length > 0 && !prefix.endsWith('.')) {
          return true;
        }
      }
    } else if (target === pattern) {
      return true;
    }
  }
  return false;
}

export function pathMatchesGlob(canonicalPath: string, pattern: string): boolean {
  const normalizedPattern = pattern.startsWith('/') ? pattern : `/${pattern}`;
  if (normalizedPattern === '/*' || normalizedPattern === '/**') return true;

  // Convert simple glob (`*` matches any non-slash segment or suffix, `**` matches across slashes)
  const escaped = normalizedPattern.replace(/[.+?^${}()|[\]\\]/g, '\\$&');
  const regexStr =
    '^' +
    escaped
      .replace(/\\\*\\\*/g, '.*')
      .replace(/\*/g, '[^/]*') +
    '$';

  // Special case: trailing `/*` allows nested paths under that prefix
  if (normalizedPattern.endsWith('/*')) {
    const prefix = normalizedPattern.slice(0, -1); // keeps trailing `/`
    if (canonicalPath.startsWith(prefix)) return true;
  }

  return new RegExp(regexStr).test(canonicalPath);
}

export function validateUrlAndHost(rawUrl: string, grant: GrantPolicy): UrlCheckResult {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return {
      ok: false,
      reasonCode: 'INVALID_URL',
      detail: `Malformed URL rejected (fail-closed): ${rawUrl}`,
    };
  }

  if (parsed.username || parsed.password) {
    return {
      ok: false,
      reasonCode: 'URL_USERINFO_FORBIDDEN',
      detail: 'URLs containing embedded userinfo credentials are rejected.',
    };
  }

  const isHttps = parsed.protocol === 'https:';
  const isAllowedLoopback =
    parsed.protocol === 'http:' &&
    Boolean(grant.allowInsecureLoopback) &&
    isLoopbackHost(parsed.hostname);

  if (!isHttps && !isAllowedLoopback) {
    return {
      ok: false,
      reasonCode: 'INSECURE_PROTOCOL',
      detail: `Protocol "${parsed.protocol}" refused. Credentials may only be injected over HTTPS.`,
    };
  }

  if (!hostMatchesAllowlist(parsed.hostname, grant.allowedHosts)) {
    return {
      ok: false,
      reasonCode: 'HOST_NOT_ALLOWED',
      detail: `Host "${parsed.hostname}" is outside grant allowlist [${grant.allowedHosts.join(', ')}].`,
    };
  }

  const pathCheck = canonicalizePath(parsed.pathname);
  if (!pathCheck.ok) {
    return {
      ok: false,
      reasonCode: 'MALFORMED_PATH',
      detail: pathCheck.reason ?? 'Path failed canonicalization.',
    };
  }

  return {
    ok: true,
    reasonCode: 'HOST_VERIFIED',
    detail: isHttps
      ? `Verified HTTPS host "${parsed.hostname}" against grant allowlist.`
      : `Verified loopback host "${parsed.hostname}" (local HTTP explicitly allowed) against grant allowlist.`,
    parsed,
    canonicalPath: pathCheck.canonical,
  };
}

export function validateMethodAndPathBounds(
  method: HttpMethod,
  rawPathname: string,
  grant: GrantPolicy,
): { ok: boolean; reasonCode: string; detail: string; canonicalPath: string } {
  const allowedMethods: readonly HttpMethod[] = grant.readOnly
    ? READ_ONLY_METHODS
    : grant.allowedMethods && grant.allowedMethods.length > 0
      ? grant.allowedMethods
      : ['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE'];

  if (!allowedMethods.includes(method)) {
    return {
      ok: false,
      reasonCode: 'METHOD_NOT_ALLOWED',
      detail: grant.readOnly
        ? `Method ${method} denied: grant is strictly --read-only (${READ_ONLY_METHODS.join(', ')}).`
        : `Method ${method} is outside allowed methods [${allowedMethods.join(', ')}].`,
      canonicalPath: rawPathname,
    };
  }

  const pathCheck = canonicalizePath(rawPathname);
  if (!pathCheck.ok) {
    return {
      ok: false,
      reasonCode: 'PATH_TRAVERSAL_BLOCKED',
      detail: pathCheck.reason ?? 'Path rejected during canonicalization.',
      canonicalPath: pathCheck.canonical,
    };
  }

  if (pathCheck.hadTraversal) {
    return {
      ok: false,
      reasonCode: 'PATH_TRAVERSAL_BLOCKED',
      detail: `Traversal sequence detected in "${rawPathname}" (canonicalized to "${pathCheck.canonical}"). Request blocked before upstream dispatch.`,
      canonicalPath: pathCheck.canonical,
    };
  }

  if (grant.allowedPaths.length > 0) {
    const matched = grant.allowedPaths.some((glob) => pathMatchesGlob(pathCheck.canonical, glob));
    if (!matched) {
      return {
        ok: false,
        reasonCode: 'PATH_OUT_OF_BOUNDS',
        detail: `Canonical path "${pathCheck.canonical}" does not match allowed patterns [${grant.allowedPaths.join(', ')}].`,
        canonicalPath: pathCheck.canonical,
      };
    }
  }

  return {
    ok: true,
    reasonCode: 'BOUNDS_VERIFIED',
    detail: `${method} ${pathCheck.canonical} passed method and canonical path bounds.`,
    canonicalPath: pathCheck.canonical,
  };
}

export function stripHostileClientHeaders(headers: Record<string, string>): {
  clean: Record<string, string>;
  stripped: string[];
} {
  const clean: Record<string, string> = {};
  const stripped: string[] = [];

  for (const [key, value] of Object.entries(headers)) {
    const lower = key.toLowerCase();
    if (
      STRIPPED_CLIENT_HEADERS.has(lower) ||
      lower.startsWith('x-passhold-') ||
      lower.startsWith('x-cryptgate-')
    ) {
      stripped.push(key);
      continue;
    }
    clean[key] = value;
  }

  return { clean, stripped };
}
