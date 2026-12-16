const SESSION_TOKEN_BYTES = 32;
export const SESSION_TTL_SECONDS = 60 * 60 * 24 * 7;

/** Create a high-entropy opaque session token. Store only its SHA-256 hash. */
export function createSessionToken(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(SESSION_TOKEN_BYTES));
  return Array.from(bytes, (value) => value.toString(16).padStart(2, '0')).join('');
}

/** Hash a session token before persisting or looking it up in D1. */
export async function hashSessionToken(token: string): Promise<string> {
  if (!/^[a-f0-9]{64}$/i.test(token)) {
    throw new Error('Invalid session token');
  }
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(token));
  return Array.from(new Uint8Array(digest), (value) => value.toString(16).padStart(2, '0')).join('');
}

/** Build a cookie suitable for a same-site CMS session. */
export function sessionCookie(token: string, maxAge = SESSION_TTL_SECONDS): string {
  if (!/^[a-f0-9]{64}$/i.test(token) || !Number.isInteger(maxAge) || maxAge < 0 || maxAge > SESSION_TTL_SECONDS) {
    throw new Error('Invalid session cookie parameters');
  }
  return `cms_session=${token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`;
}

export const clearSessionCookie = (): string =>
  'cms_session=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0';
