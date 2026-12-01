/**
 * Pure isomorphic RFC 6238 TOTP (HMAC-SHA1) implementation using WebCrypto
 * (available natively in modern browsers and Node 22+).
 *
 * Used by CryptGate ATK-06 to demonstrate ephemeral 6-digit 2FA delivery
 * while keeping the base32 seed strictly sealed inside the vault.
 */

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function decodeBase32(input: string): Uint8Array {
  const cleaned = input.toUpperCase().replace(/[\s=-]+/g, '');
  let bits = 0;
  let value = 0;
  const output: number[] = [];

  for (let i = 0; i < cleaned.length; i += 1) {
    const idx = BASE32_ALPHABET.indexOf(cleaned[i]!);
    if (idx === -1) {
      throw new Error(`Invalid Base32 character at position ${i}`);
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      output.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(output);
}

export interface EphemeralTotpResult {
  code: string;
  periodSeconds: number;
  remainingSeconds: number;
  counter: number;
}

export async function generateTotpCode(
  base32Seed: string,
  nowMs = Date.now(),
  periodSeconds = 30,
  digits = 6,
): Promise<EphemeralTotpResult> {
  const keyBytes = decodeBase32(base32Seed);
  const nowSec = Math.floor(nowMs / 1000);
  const counter = Math.floor(nowSec / periodSeconds);
  const remainingSeconds = periodSeconds - (nowSec % periodSeconds);

  const counterBuf = new ArrayBuffer(8);
  const view = new DataView(counterBuf);
  const high = Math.floor(counter / 0x100000000);
  const low = counter >>> 0;
  view.setUint32(0, high, false);
  view.setUint32(4, low, false);

  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error('WebCrypto SubtleCrypto is unavailable in this environment.');
  }

  const keyCopy = new Uint8Array(keyBytes.byteLength);
  keyCopy.set(keyBytes);

  const cryptoKey = await subtle.importKey(
    'raw',
    keyCopy,
    { name: 'HMAC', hash: 'SHA-1' },
    false,
    ['sign'],
  );

  const hmac = new Uint8Array(await subtle.sign('HMAC', cryptoKey, counterBuf));
  const offset = hmac[hmac.length - 1]! & 0x0f;
  const binary =
    ((hmac[offset]! & 0x7f) << 24) |
    ((hmac[offset + 1]! & 0xff) << 16) |
    ((hmac[offset + 2]! & 0xff) << 8) |
    (hmac[offset + 3]! & 0xff);

  const mod = 10 ** digits;
  const code = String(binary % mod).padStart(digits, '0');

  return {
    code,
    periodSeconds,
    remainingSeconds,
    counter,
  };
}
