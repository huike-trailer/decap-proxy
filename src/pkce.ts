const encoder = new TextEncoder();
const BASE64URL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

function encodeBase64Url(bytes: Uint8Array): string {
  let output = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const a = bytes[i];
    const hasB = i + 1 < bytes.length;
    const hasC = i + 2 < bytes.length;
    const b = hasB ? bytes[i + 1] : 0;
    const c = hasC ? bytes[i + 2] : 0;
    output += BASE64URL[a >> 2];
    output += BASE64URL[((a & 3) << 4) | (b >> 4)];
    if (hasB) output += BASE64URL[((b & 15) << 2) | (c >> 6)];
    if (hasC) output += BASE64URL[c & 63];
  }
  return output;
}

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (value) => value.toString(16).padStart(2, '0')).join('');
}

/** Create a 256-bit, URL-safe, single-use authorization code. */
export function createAuthorizationCode(): string {
  return encodeBase64Url(crypto.getRandomValues(new Uint8Array(32)));
}

/** Hash opaque authorization codes before storing or querying them. */
export async function hashAuthorizationCode(code: string): Promise<string> {
  if (!/^[A-Za-z0-9_-]{43}$/.test(code)) throw new Error('Invalid authorization code');
  const digest = await crypto.subtle.digest('SHA-256', encoder.encode(code));
  return toHex(new Uint8Array(digest));
}

/** Validate an RFC 7636 verifier (43-128 unreserved characters). */
export function isValidPkceVerifier(verifier: string): boolean {
  return /^[A-Za-z0-9._~-]{43,128}$/.test(verifier);
}

/** Validate the S256 challenge format accepted by Decap's PKCE flow. */
export function isValidPkceChallenge(challenge: string): boolean {
  return /^[A-Za-z0-9_-]{43}$/.test(challenge);
}

/** Calculate an RFC 7636 S256 code challenge from the supplied verifier. */
export async function createPkceChallenge(verifier: string): Promise<string> {
  if (!isValidPkceVerifier(verifier)) throw new Error('Invalid PKCE verifier');
  const digest = await crypto.subtle.digest('SHA-256', encoder.encode(verifier));
  return encodeBase64Url(new Uint8Array(digest));
}

/** Verify a submitted verifier against the challenge stored with an auth code. */
export async function verifyPkceChallenge(verifier: string, challenge: string): Promise<boolean> {
  if (!isValidPkceVerifier(verifier) || !isValidPkceChallenge(challenge)) return false;
  const actual = await createPkceChallenge(verifier);
  // Compare all characters without an early return.
  let difference = actual.length ^ challenge.length;
  for (let i = 0; i < Math.max(actual.length, challenge.length); i++) {
    difference |= (actual.charCodeAt(i) || 0) ^ (challenge.charCodeAt(i) || 0);
  }
  return difference === 0;
}
