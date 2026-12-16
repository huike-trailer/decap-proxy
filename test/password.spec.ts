import { describe, it, expect } from 'vitest';
import { hashPassword, verifyPassword } from '../src/password';

describe('employee password hashing', () => {
  it('creates a salted PBKDF2-SHA256 hash and verifies the original password', async () => {
    const stored = await hashPassword('A-long-and-unique-passphrase-2026');
    expect(stored.hash).toMatch(/^[a-f0-9]{64}$/);
    expect(stored.salt).toMatch(/^[a-f0-9]{32}$/);
    expect(stored.iterations).toBe(310_000);
    await expect(verifyPassword('A-long-and-unique-passphrase-2026', stored)).resolves.toBe(true);
    await expect(verifyPassword('a-different-passphrase', stored)).resolves.toBe(false);
  });

  it('generates a different salt for each password hash', async () => {
    const first = await hashPassword('A-long-and-unique-passphrase-2026');
    const second = await hashPassword('A-long-and-unique-passphrase-2026');
    expect(first.salt).not.toBe(second.salt);
    expect(first.hash).not.toBe(second.hash);
  });

  it('rejects weak new passwords and malformed stored parameters', async () => {
    await expect(hashPassword('short')).rejects.toThrow('12 and 1024');
    await expect(verifyPassword('anything', {
      hash: '00',
      salt: '00',
      iterations: 1,
    })).resolves.toBe(false);
  });
});
