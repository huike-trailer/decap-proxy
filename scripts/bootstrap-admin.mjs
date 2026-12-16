#!/usr/bin/env node
import { randomBytes, randomUUID, pbkdf2 as pbkdf2Callback } from 'node:crypto';
import { promisify } from 'node:util';
import { execFileSync } from 'node:child_process';
import { createInterface } from 'node:readline';

const pbkdf2 = promisify(pbkdf2Callback);
const iterations = 310000;
const dbName = process.env.CMS_DB_NAME;
if (!dbName) {
  console.error('Set CMS_DB_NAME to the exact Cloudflare D1 database name first.');
  process.exit(1);
}

function ask(question) {
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  return new Promise((resolve) => rl.question(question, (answer) => {
    rl.close();
    resolve(answer.trim());
  }));
}

function askSecret(question) {
  return new Promise((resolve, reject) => {
    if (!process.stdin.isTTY || typeof process.stdin.setRawMode !== 'function') {
      reject(new Error('Run this script in an interactive terminal so the password can be hidden.'));
      return;
    }
    const stdin = process.stdin;
    let value = '';
    process.stdout.write(question);
    stdin.setRawMode(true);
    stdin.resume();
    const onData = (chunk) => {
      for (const byte of chunk) {
        if (byte === 3) {
          stdin.setRawMode(false);
          stdin.pause();
          process.stdout.write('\n');
          reject(new Error('Cancelled.'));
          return;
        }
        if (byte === 13 || byte === 10) {
          stdin.setRawMode(false);
          stdin.pause();
          stdin.removeListener('data', onData);
          process.stdout.write('\n');
          resolve(value);
          return;
        }
        if (byte === 127 || byte === 8) {
          value = value.slice(0, -1);
        } else if (byte >= 32 && byte <= 126 && value.length < 1024) {
          value += String.fromCharCode(byte);
        }
      }
    };
    stdin.on('data', onData);
  });
}

const sql = (value) => "'" + String(value).replaceAll("'", "''") + "'";

try {
  const username = await ask('Initial administrator username (3-64 letters/numbers/._-): ');
  if (!/^[a-zA-Z0-9._-]{3,64}$/.test(username)) throw new Error('Invalid username format.');
  const password = await askSecret('Administrator password (12-1024 characters; input hidden): ');
  if (password.length < 12 || password.length > 1024) throw new Error('Password must contain 12-1024 characters.');
  const confirmation = await askSecret('Confirm password: ');
  if (password !== confirmation) throw new Error('Passwords do not match.');

  const salt = randomBytes(16);
  const hash = await pbkdf2(password, salt, iterations, 32, 'sha256');
  const now = Math.floor(Date.now() / 1000);
  const id = randomUUID();
  const command = `INSERT INTO cms_users (id, username, password_hash, password_salt, password_iterations, role, is_active, created_at, updated_at) SELECT ${sql(id)}, ${sql(username)}, ${sql(hash.toString('hex'))}, ${sql(salt.toString('hex'))}, ${iterations}, 'admin', 1, ${now}, ${now} WHERE NOT EXISTS (SELECT 1 FROM cms_users WHERE role = 'admin');`;

  execFileSync('npx', ['wrangler', 'd1', 'execute', dbName, '--remote', '--command', command], {
    stdio: 'inherit',
    env: process.env,
  });
  process.stdout.write('Bootstrap command completed. Verify the admin row in D1 before enabling employee login.\n');
} catch (error) {
  console.error(error instanceof Error ? error.message : String(error));
  process.exitCode = 1;
}
