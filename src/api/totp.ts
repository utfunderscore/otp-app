export type TotpEntry = {
	id: number;
	issuer: string;
	account: string;
	key: string;
};
/**
 * TOTP (Time-Based One-Time Password) implementation based on RFC 6238
 * CLIENT-SIDE ONLY - Do not use during SSR
 */

type HashAlgorithm = 'SHA-1' | 'SHA-256' | 'SHA-512';

interface TOTPOptions {
  digits?: number;
  period?: number;
  algorithm?: HashAlgorithm;
  t0?: number;
}

/**
 * Check if we're in a browser environment with Web Crypto API support
 */
function isBrowserWithCrypto(): boolean {
  return (
    typeof window !== 'undefined' &&
    typeof window.crypto !== 'undefined' &&
    typeof window.crypto.subtle !== 'undefined'
  );
}

/**
 * Generate a TOTP code
 * @throws Error if not in browser environment
 */
export async function generateTOTP(
  secret: string,
  time: number = Math.floor(Date.now() / 1000),
  options: TOTPOptions = {}
): Promise<string> {
  if (!isBrowserWithCrypto()) {
    throw new Error('TOTP generation requires Web Crypto API (browser only)');
  }

  const {
    digits = 6,
    period = 30,
    algorithm = 'SHA-1',
    t0 = 0
  } = options;

  const counter = Math.floor((time - t0) / period);
  const secretKey = base32Decode(secret);

  const counterBuffer = new ArrayBuffer(8);
  const counterView = new DataView(counterBuffer);
  counterView.setBigUint64(0, BigInt(counter), false);

  const hmacResult = await hmac(secretKey, counterBuffer, algorithm);

  const offset = hmacResult[hmacResult.length - 1] & 0x0f;
  
  const code = (
    ((hmacResult[offset] & 0x7f) << 24) |
    ((hmacResult[offset + 1] & 0xff) << 16) |
    ((hmacResult[offset + 2] & 0xff) << 8) |
    (hmacResult[offset + 3] & 0xff)
  ) >>> 0;

  const otp = (code % Math.pow(10, digits)).toString().padStart(digits, '0');

  return otp;
}

async function hmac(
  key: Uint8Array,
  message: ArrayBuffer,
  algorithm: HashAlgorithm
): Promise<Uint8Array> {
  const keyBuffer = key.buffer.slice(key.byteOffset, key.byteOffset + key.byteLength) as ArrayBuffer;
  
  const cryptoKey = await window.crypto.subtle.importKey(
    'raw',
    keyBuffer,
    { name: 'HMAC', hash: algorithm },
    false,
    ['sign']
  );

  const signature = await window.crypto.subtle.sign('HMAC', cryptoKey, message);
  return new Uint8Array(signature);
}

function base32Decode(base32: string): Uint8Array {
  const base32Chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const base32Lookup: { [key: string]: number } = {};
  
  for (let i = 0; i < base32Chars.length; i++) {
    base32Lookup[base32Chars[i]] = i;
  }

  base32 = base32.replace(/=+$/, '').toUpperCase();

  const output: number[] = [];
  let bits = 0;
  let value = 0;

  for (let i = 0; i < base32.length; i++) {
    const char = base32[i];
    if (!(char in base32Lookup)) {
      throw new Error(`Invalid base32 character: ${char}`);
    }

    value = (value << 5) | base32Lookup[char];
    bits += 5;

    if (bits >= 8) {
      output.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }

  return new Uint8Array(output);
}

export async function verifyTOTP(
  token: string,
  secret: string,
  time: number = Math.floor(Date.now() / 1000),
  options: TOTPOptions = {},
  window: number = 1
): Promise<boolean> {
  if (!isBrowserWithCrypto()) {
    throw new Error('TOTP verification requires Web Crypto API (browser only)');
  }

  const period = options.period || 30;

  for (let i = -window; i <= window; i++) {
    const testTime = time + (i * period);
    const expectedToken = await generateTOTP(secret, testTime, options);
    
    if (constantTimeCompare(token, expectedToken)) {
      return true;
    }
  }

  return false;
}

function constantTimeCompare(a: string, b: string): boolean {
  if (a.length !== b.length) {
    return false;
  }

  let result = 0;
  for (let i = 0; i < a.length; i++) {
    result |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }

  return result === 0;
}

export function generateSecret(length: number = 20): string {
  if (!isBrowserWithCrypto()) {
    throw new Error('Secret generation requires Web Crypto API (browser only)');
  }

  const bytes = new Uint8Array(length);
  window.crypto.getRandomValues(bytes);
  return base32Encode(bytes);
}

function base32Encode(data: Uint8Array): string {
  const base32Chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let output = '';
  let bits = 0;
  let value = 0;

  for (let i = 0; i < data.length; i++) {
    value = (value << 8) | data[i];
    bits += 8;

    while (bits >= 5) {
      output += base32Chars[(value >>> (bits - 5)) & 0x1f];
      bits -= 5;
    }
  }

  if (bits > 0) {
    output += base32Chars[(value << (5 - bits)) & 0x1f];
  }

  while (output.length % 8 !== 0) {
    output += '=';
  }

  return output;
}