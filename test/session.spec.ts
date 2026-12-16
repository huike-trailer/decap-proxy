import { describe, it, expect } from 'vitest';
import { clearSessionCookie, createSessionToken, hashSessionToken, sessionCookie, SESSION_TTL_SECONDS } from '../src/session';

describe('employee CMS sessions', () => {
  it('creates unique 256-bit opaque tokens and stores only a stable hash', async () => {
    const first = createSessionToken();
    const second = createSessionToken();
    expect(first).toMatch(/^[a-f0-9]{64}$/);
    expect(second).not.toBe(first);
    const hash = await hashSessionToken(first);
    expect(hash).toMatch(/^[a-f0-9]{64}$/);
    expect(hash).not.toBe(first);
    await expect(hashSessionToken(first)).resolves.toBe(hash);
  });

  it('rejects malformed tokens before hashing', async () => {
    await expect(hashSessionToken('not-a-token')).rejects.toThrow('Invalid session token');
  });

  it('sets secure, HTTP-only, same-site cookies with bounded lifetime', () => {
    const token = createSessionToken();
    expect(sessionCookie(token)).toContain('HttpOnly; Secure; SameSite=Strict');
    expect(sessionCookie(token)).toContain(`Max-Age=${SESSION_TTL_SECONDS}`);
    expect(sessionCookie(token, 0)).toContain('Max-Age=0');
    expect(clearSessionCookie()).toContain('Max-Age=0');
    expect(() => sessionCookie('bad')).toThrow('Invalid session cookie parameters');
    expect(() => sessionCookie(token, SESSION_TTL_SECONDS + 1)).toThrow('Invalid session cookie parameters');
  });
});
