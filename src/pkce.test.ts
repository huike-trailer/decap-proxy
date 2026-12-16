import { describe, expect, it } from 'vitest';
import {
  createAuthorizationCode,
  createPkceChallenge,
  hashAuthorizationCode,
  isValidPkceChallenge,
  isValidPkceVerifier,
  verifyPkceChallenge,
} from './pkce';

describe('PKCE primitives', () => {
  it('creates a high-entropy URL-safe authorization code and stores only its hash', async () => {
    const code = createAuthorizationCode();
    expect(code).toMatch(/^[A-Za-z0-9_-]{43}$/);
    const hash = await hashAuthorizationCode(code);
    expect(hash).toMatch(/^[a-f0-9]{64}$/);
    expect(hash).not.toContain(code);
    expect(await hashAuthorizationCode(code)).toBe(hash);
  });

  it('rejects malformed authorization codes', async () => {
    await expect(hashAuthorizationCode('short')).rejects.toThrow('Invalid authorization code');
  });

  it('implements the RFC 7636 S256 challenge', async () => {
    const verifier = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
    const challenge = await createPkceChallenge(verifier);
    expect(challenge).toBe('E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM');
    expect(isValidPkceVerifier(verifier)).toBe(true);
    expect(isValidPkceChallenge(challenge)).toBe(true);
    expect(await verifyPkceChallenge(verifier, challenge)).toBe(true);
    expect(await verifyPkceChallenge(verifier + 'x', challenge)).toBe(false);
  });

  it('rejects invalid verifier and challenge formats', async () => {
    expect(isValidPkceVerifier('too-short')).toBe(false);
    expect(isValidPkceChallenge('not-a-challenge')).toBe(false);
    await expect(createPkceChallenge('too-short')).rejects.toThrow('Invalid PKCE verifier');
    expect(await verifyPkceChallenge('too-short', 'bad')).toBe(false);
  });
});
