const PBKDF2_ITERATIONS = 310_000;
const SALT_BYTES = 16;
const HASH_BYTES = 32;
const MIN_VERIFY_ITERATIONS = 100_000;
const MAX_VERIFY_ITERATIONS = 1_000_000;

const toHex = (bytes: Uint8Array): string =>
  Array.from(bytes, (value) => value.toString(16).padStart(2, '0')).join('');

const fromHex = (value: string): Uint8Array | null => {
  if (!/^(?:[a-f0-9]{2})+$/i.test(value)) return null;
  const bytes = new Uint8Array(value.length / 2);
  for (let index = 0; index < bytes.length; index += 1) {
    bytes[index] = Number.parseInt(value.slice(index * 2, index * 2 + 2), 16);
  }
  return bytes;
};

async function derive(password: string, salt: Uint8Array, iterations: number): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(password),
    'PBKDF2',
    false,
    ['deriveBits'],
  );
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt, iterations },
    key,
    HASH_BYTES * 8,
  );
  return new Uint8Array(bits);
}

/**
 * Hash a password for storage. Store the returned hash, salt and iterations;
 * never store or log the original password.
 */
export async function hashPassword(password: string): Promise<{
  hash: string;
  salt: string;
  iterations: number;
}> {
  if (typeof password !== 'string' || password.length < 12 || password.length > 1024) {
    throw new Error('Password must contain between 12 and 1024 characters');
  }
  const salt = crypto.getRandomValues(new Uint8Array(SALT_BYTES));
  const hash = await derive(password, salt, PBKDF2_ITERATIONS);
  return { hash: toHex(hash), salt: toHex(salt), iterations: PBKDF2_ITERATIONS };
}

/** Verify a password using bounded, stored PBKDF2 parameters. */
export async function verifyPassword(
  password: string,
  stored: { hash: string; salt: string; iterations: number },
): Promise<boolean> {
  if (typeof password !== 'string' || password.length > 1024) return false;
  if (!Number.isInteger(stored.iterations) ||
      stored.iterations < MIN_VERIFY_ITERATIONS ||
      stored.iterations > MAX_VERIFY_ITERATIONS) return false;
  const expected = fromHex(stored.hash);
  const salt = fromHex(stored.salt);
  if (!expected || expected.length !== HASH_BYTES || !salt || salt.length !== SALT_BYTES) return false;

  const actual = await derive(password, salt, stored.iterations);
  let difference = 0;
  for (let index = 0; index < expected.length; index += 1) {
    difference |= expected[index] ^ actual[index];
  }
  return difference === 0;
}
