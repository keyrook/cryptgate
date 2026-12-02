/**
 * Tamper-evident, hash-chained Audit Ledger signed with WebCrypto ECDSA (P-256 / SHA-256).
 *
 * Works identically in Node 22+ and modern browsers with zero external dependencies.
 * Every containment verdict is SHA-256 chained to the previous entry (`prevHash`)
 * and signed by an ephemeral session ECDSA P-256 keypair so neither a compromised
 * agent nor a script can silently alter historical audit entries.
 */
import type { GateVerdict } from './types.js';

const encoder = new TextEncoder();

export interface UnsignedAuditEvent {
  seq: number;
  timestamp: string;
  code: string;
  action: string;
  verdict: GateVerdict;
  reasonCode: string;
  redactions: number;
  detail: string;
}

export interface SignedAuditEntry extends UnsignedAuditEvent {
  id: string;
  prevHash: string;
  entryHash: string;
  signature: string;
}

export interface AuditKeyHandle {
  keyId: string;
  publicJwk: JsonWebKey;
  privateKey: CryptoKey;
  publicKey: CryptoKey;
}

export interface ChainVerificationResult {
  valid: boolean;
  checkedCount: number;
  brokenAtSeq: number | null;
  reason: string;
}

function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i]!.toString(16).padStart(2, '0');
  }
  return out;
}

function bytesToBase64Url(bytes: Uint8Array): string {
  let base64: string;
  if (typeof Buffer !== 'undefined') {
    base64 = Buffer.from(bytes).toString('base64');
  } else {
    let bin = '';
    for (let i = 0; i < bytes.length; i += 1) {
      bin += String.fromCharCode(bytes[i]!);
    }
    base64 = btoa(bin);
  }
  return base64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function base64UrlToBytes(b64url: string): Uint8Array {
  const padded = b64url.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (b64url.length % 4)) % 4);
  if (typeof Buffer !== 'undefined') {
    const buf = Buffer.from(padded, 'base64');
    return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
  }
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

function getSubtle(): SubtleCrypto {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error('WebCrypto SubtleCrypto is unavailable in this environment.');
  }
  return subtle;
}

export const GENESIS_HASH = '0'.repeat(64);

function canonicalEntryPayload(event: UnsignedAuditEvent, prevHash: string): string {
  return JSON.stringify([
    event.seq,
    event.timestamp,
    event.code,
    event.action,
    event.verdict,
    event.reasonCode,
    event.redactions,
    event.detail,
    prevHash,
  ]);
}

async function sha256Hex(text: string): Promise<string> {
  const digest = await getSubtle().digest('SHA-256', encoder.encode(text));
  return bytesToHex(new Uint8Array(digest));
}

export async function createAuditKeypair(): Promise<AuditKeyHandle> {
  const subtle = getSubtle();
  const pair = await subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify'],
  );
  const publicJwk = await subtle.exportKey('jwk', pair.publicKey);
  const fingerprint = await sha256Hex(`${publicJwk.x ?? ''}.${publicJwk.y ?? ''}`);

  return {
    keyId: `ecdsa-p256:${fingerprint.slice(0, 12)}`,
    publicJwk,
    privateKey: pair.privateKey,
    publicKey: pair.publicKey,
  };
}

export interface SerializedAuditKeypair {
  privateJwk: JsonWebKey;
  publicJwk: JsonWebKey;
}

export async function exportAuditKeypairJwk(
  handle: AuditKeyHandle,
): Promise<SerializedAuditKeypair> {
  const privateJwk = await getSubtle().exportKey('jwk', handle.privateKey);
  return {
    privateJwk,
    publicJwk: handle.publicJwk,
  };
}

export async function importAuditKeypairJwk(
  serialized: SerializedAuditKeypair,
): Promise<AuditKeyHandle> {
  const subtle = getSubtle();
  const [privateKey, publicKey] = await Promise.all([
    subtle.importKey(
      'jwk',
      serialized.privateJwk,
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['sign'],
    ),
    subtle.importKey(
      'jwk',
      serialized.publicJwk,
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['verify'],
    ),
  ]);
  const fingerprint = await sha256Hex(
    `${serialized.publicJwk.x ?? ''}.${serialized.publicJwk.y ?? ''}`,
  );
  return {
    keyId: `ecdsa-p256:${fingerprint.slice(0, 12)}`,
    publicJwk: serialized.publicJwk,
    privateKey,
    publicKey,
  };
}

export async function signAuditEntry(
  event: UnsignedAuditEvent,
  prevHash: string,
  keyHandle: AuditKeyHandle,
): Promise<SignedAuditEntry> {
  const canonical = canonicalEntryPayload(event, prevHash);
  const entryHash = await sha256Hex(canonical);
  const sigBuf = await getSubtle().sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    keyHandle.privateKey,
    encoder.encode(entryHash),
  );

  return {
    ...event,
    id: `evt_${event.seq}_${entryHash.slice(0, 8)}`,
    prevHash,
    entryHash,
    signature: bytesToBase64Url(new Uint8Array(sigBuf)),
  };
}

/**
 * Verifies an ordered chain of SignedAuditEntry objects (oldest seq=1 first).
 */
export async function verifyAuditChain(
  chronologicalEntries: SignedAuditEntry[],
  publicKey: CryptoKey,
): Promise<ChainVerificationResult> {
  const subtle = getSubtle();
  let expectedPrev = GENESIS_HASH;

  for (let i = 0; i < chronologicalEntries.length; i += 1) {
    const entry = chronologicalEntries[i]!;
    if (entry.prevHash !== expectedPrev) {
      return {
        valid: false,
        checkedCount: i + 1,
        brokenAtSeq: entry.seq,
        reason: `Broken prevHash linkage at entry #${entry.seq}.`,
      };
    }

    const canonical = canonicalEntryPayload(entry, entry.prevHash);
    const recomputedHash = await sha256Hex(canonical);
    if (recomputedHash !== entry.entryHash) {
      return {
        valid: false,
        checkedCount: i + 1,
        brokenAtSeq: entry.seq,
        reason: `Payload hash mismatch at entry #${entry.seq} (tampered field detected).`,
      };
    }

    let sigBytes: Uint8Array;
    try {
      sigBytes = base64UrlToBytes(entry.signature);
    } catch {
      return {
        valid: false,
        checkedCount: i + 1,
        brokenAtSeq: entry.seq,
        reason: `Malformed ECDSA signature encoding at entry #${entry.seq}.`,
      };
    }

    const sigCopy = new Uint8Array(sigBytes.byteLength);
    sigCopy.set(sigBytes);

    const ok = await subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      publicKey,
      sigCopy,
      encoder.encode(entry.entryHash),
    );

    if (!ok) {
      return {
        valid: false,
        checkedCount: i + 1,
        brokenAtSeq: entry.seq,
        reason: `ECDSA P-256 signature verification failed at entry #${entry.seq}.`,
      };
    }

    expectedPrev = entry.entryHash;
  }

  return {
    valid: true,
    checkedCount: chronologicalEntries.length,
    brokenAtSeq: null,
    reason:
      chronologicalEntries.length === 0
        ? 'Empty ledger (genesis state).'
        : `All ${chronologicalEntries.length} entry hashes and ECDSA P-256 signatures verified intact.`,
  };
}

export interface SignedAuditReceipt {
  schema: 'cryptgate.signed-audit-ledger/v1';
  algorithm: 'ECDSA-P256-SHA256';
  keyId: string;
  publicJwk: JsonWebKey;
  exportedAt: string;
  plaintextLeakageRate: string;
  totalEvents: number;
  events: SignedAuditEntry[];
}

export async function importAuditPublicKey(publicJwk: JsonWebKey): Promise<CryptoKey> {
  return getSubtle().importKey(
    'jwk',
    publicJwk,
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['verify'],
  );
}

/**
 * Independently verifies an exported JSON audit receipt (e.g., from CLI `cryptgate verify-audit`)
 * by importing its embedded ECDSA P-256 public JWK and validating every chained hash & signature.
 */
export async function verifySignedReceipt(
  receipt: SignedAuditReceipt,
): Promise<ChainVerificationResult> {
  if (!receipt || receipt.schema !== 'cryptgate.signed-audit-ledger/v1') {
    return {
      valid: false,
      checkedCount: 0,
      brokenAtSeq: null,
      reason: 'Unsupported or malformed audit receipt schema.',
    };
  }
  if (!receipt.publicJwk || receipt.publicJwk.kty !== 'EC' || receipt.publicJwk.crv !== 'P-256') {
    return {
      valid: false,
      checkedCount: 0,
      brokenAtSeq: null,
      reason: 'Missing or invalid ECDSA P-256 public JWK.',
    };
  }
  const publicKey = await importAuditPublicKey(receipt.publicJwk);
  const chronological = [...(receipt.events ?? [])].sort((a, b) => a.seq - b.seq);
  return verifyAuditChain(chronological, publicKey);
}
