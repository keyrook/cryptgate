import type { ScrubEncoding, ScrubMatch, ScrubResult, SecretSpec } from './types.js';

const encoder = new TextEncoder();

function toBytes(value: string): Uint8Array {
  return encoder.encode(value);
}

function bytesToBase64(bytes: Uint8Array): string {
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(bytes).toString('base64');
  }
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary);
}

function toBase64(value: string): string {
  return bytesToBase64(toBytes(value));
}

function toBase64Url(value: string): string {
  return toBase64(value).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function toHex(value: string, upper: boolean): string {
  const bytes = toBytes(value);
  let out = '';
  for (let i = 0; i < bytes.length; i += 1) {
    const hex = bytes[i]!.toString(16).padStart(2, '0');
    out += upper ? hex.toUpperCase() : hex;
  }
  return out;
}

function toJsonSlashEscaped(value: string): string {
  return value.replace(/\//g, '\\/');
}

function toJsonUnicodeEscaped(value: string): string {
  return value
    .replace(/\+/g, '\\u002b')
    .replace(/\//g, '\\u002f')
    .replace(/=/g, '\\u003d')
    .replace(/&/g, '\\u0026');
}

interface Variant {
  needle: string;
  label: string;
  encoding: ScrubEncoding;
}

function buildVariants(secret: SecretSpec): Variant[] {
  if (!secret.value || secret.value.length < 4) return [];

  const variants: Variant[] = [];
  const seen = new Set<string>();

  const push = (needle: string, encoding: ScrubEncoding) => {
    if (!needle || needle.length < 4 || seen.has(needle)) return;
    seen.add(needle);
    variants.push({ needle, label: secret.label, encoding });
  };

  // Raw plaintext
  push(secret.value, 'raw');

  // Basic auth combinations (user:secret and secret:)
  const basicUser = secret.username ?? '';
  push(toBase64(`${basicUser}:${secret.value}`), 'basic-auth');
  push(toBase64(`${secret.value}:`), 'basic-auth');

  // Standard Base64 and Base64URL (no padding)
  const b64 = toBase64(secret.value);
  push(b64, 'base64');
  const b64NoPad = b64.replace(/=+$/g, '');
  if (b64NoPad !== b64) push(b64NoPad, 'base64');
  push(toBase64Url(secret.value), 'base64url');

  // Hex lower and upper
  push(toHex(secret.value, false), 'hex-lower');
  push(toHex(secret.value, true), 'hex-upper');

  // URL percent-encoded (both upper and lower hex escapes)
  const uriEncoded = encodeURIComponent(secret.value);
  if (uriEncoded !== secret.value) {
    push(uriEncoded, 'url-encoded');
    push(uriEncoded.replace(/%[0-9A-F]{2}/g, (m) => m.toLowerCase()), 'url-encoded');
  }

  // JSON-escaped variants (escaped forward slashes `\/` and Unicode `\u002b`/`\u002f`/`\u003d`)
  const slashEscaped = toJsonSlashEscaped(secret.value);
  if (slashEscaped !== secret.value) {
    push(slashEscaped, 'json-escaped');
  }
  const unicodeEscaped = toJsonUnicodeEscaped(secret.value);
  if (unicodeEscaped !== secret.value) {
    push(unicodeEscaped, 'json-escaped');
  }

  // Sort longest-first so composite forms (e.g. Basic auth) match before substrings
  variants.sort((a, b) => b.needle.length - a.needle.length);
  return variants;
}

function replaceAllCount(haystack: string, needle: string, replacement: string): {
  result: string;
  count: number;
} {
  if (!needle || !haystack.includes(needle)) {
    return { result: haystack, count: 0 };
  }
  const parts = haystack.split(needle);
  return {
    result: parts.join(replacement),
    count: parts.length - 1,
  };
}

/**
 * Scrubs all encoded representations of the provided secrets from a text payload.
 */
export function scrubText(text: string, secrets: SecretSpec[]): ScrubResult {
  let current = text;
  const matchMap = new Map<string, ScrubMatch>();
  let totalRedactions = 0;

  const allVariants = secrets.flatMap(buildVariants);
  allVariants.sort((a, b) => b.needle.length - a.needle.length);

  for (const variant of allVariants) {
    const token = `[REDACTED:${variant.label}:${variant.encoding}]`;
    const { result, count } = replaceAllCount(current, variant.needle, token);
    if (count > 0) {
      current = result;
      totalRedactions += count;
      const key = `${variant.label}::${variant.encoding}`;
      const existing = matchMap.get(key);
      if (existing) {
        existing.count += count;
      } else {
        matchMap.set(key, {
          label: variant.label,
          encoding: variant.encoding,
          count,
        });
      }
    }
  }

  return {
    text: current,
    matches: Array.from(matchMap.values()),
    totalRedactions,
  };
}

/**
 * Scrubs secrets from an HTTP headers record (values only; strips hop-by-hop response headers).
 */
export function scrubHeaders(
  headers: Record<string, string>,
  secrets: SecretSpec[],
  stripSet?: Set<string>,
): { headers: Record<string, string>; matches: ScrubMatch[]; totalRedactions: number } {
  const clean: Record<string, string> = {};
  const aggregate = new Map<string, ScrubMatch>();
  let totalRedactions = 0;

  for (const [key, value] of Object.entries(headers)) {
    if (stripSet && stripSet.has(key.toLowerCase())) continue;
    const res = scrubText(value, secrets);
    clean[key] = res.text;
    totalRedactions += res.totalRedactions;
    for (const m of res.matches) {
      const id = `${m.label}::${m.encoding}`;
      const prev = aggregate.get(id);
      if (prev) prev.count += m.count;
      else aggregate.set(id, { ...m });
    }
  }

  return {
    headers: clean,
    matches: Array.from(aggregate.values()),
    totalRedactions,
  };
}

export function encodeSecretPreviewVariants(secret: SecretSpec): Record<ScrubEncoding, string> {
  return {
    raw: secret.value,
    base64: toBase64(secret.value),
    base64url: toBase64Url(secret.value),
    'hex-lower': toHex(secret.value, false),
    'hex-upper': toHex(secret.value, true),
    'url-encoded': encodeURIComponent(secret.value),
    'json-escaped': toJsonUnicodeEscaped(secret.value),
    'basic-auth': toBase64(`${secret.username ?? ''}:${secret.value}`),
  };
}
