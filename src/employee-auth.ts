import { verifyPassword } from './password';
import { handleEmployeeAdmin } from './employee-admin';
import { clearSessionCookie, createSessionToken, hashSessionToken, sessionCookie, SESSION_TTL_SECONDS } from './session';

interface D1Statement {
  bind(...values: unknown[]): D1Statement;
  first<T = Record<string, unknown>>(): Promise<T | null>;
  run(): Promise<unknown>;
}
interface D1Database {
  prepare(query: string): D1Statement;
}
interface EmployeeEnv {
  CMS_DB?: D1Database;
}

interface CmsUser {
  id: string;
  username: string;
  password_hash: string;
  password_salt: string;
  password_iterations: number;
  role: 'admin' | 'editor';
  is_active: number;
}

interface LoginThrottle {
  attempt_count: number;
  blocked_until: number | null;
}

const ALLOWED_ORIGINS = new Set(['https://huiketrailer.com', 'https://www.huiketrailer.com']);
const LOGIN_WINDOW_SECONDS = 15 * 60;
const MAX_LOGIN_ATTEMPTS = 8;
const DUMMY_PASSWORD_RECORD = {
  hash: 'a23eddb84e77904a471b9f980554e5e39bc620bda37d5ee19613969595422a4c',
  salt: '7f4a9c2d1e6b8035a7c9d2e4f1068b3c',
  iterations: 310000,
};

const json = (body: Record<string, unknown>, status = 200, headers?: HeadersInit) => {
  const result = new Headers(headers);
  result.set('Content-Type', 'application/json; charset=utf-8');
  result.set('Cache-Control', 'no-store');
  return new Response(JSON.stringify(body), { status, headers: result });
};

const hasTrustedOrigin = (request: Request): boolean => {
  const origin = request.headers.get('Origin') || '';
  return ALLOWED_ORIGINS.has(origin);
};

const readSessionCookie = (request: Request): string => {
  const cookie = request.headers.get('Cookie') || '';
  const part = cookie.split(';').map((item) => item.trim()).find((item) => item.startsWith('cms_session='));
  return part ? part.slice('cms_session='.length) : '';
};

const unavailable = () => json({ error: 'Employee authentication is not configured' }, 503);

async function hashThrottleIdentity(username: string, ip: string): Promise<string> {
  const bytes = new TextEncoder().encode(`${username.toLowerCase()}\n${ip}`);
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest), (value) => value.toString(16).padStart(2, '0')).join('');
}

async function consumeLoginAttempt(db: D1Database, identityHash: string, now: number, maxAttempts = MAX_LOGIN_ATTEMPTS): Promise<LoginThrottle> {
  const result = await db.prepare(`
    INSERT INTO cms_login_attempts (identity_hash, window_started_at, attempt_count, blocked_until)
    VALUES (?, ?, 1, NULL)
    ON CONFLICT(identity_hash) DO UPDATE SET
      window_started_at = CASE
        WHEN cms_login_attempts.window_started_at <= ? THEN excluded.window_started_at
        ELSE cms_login_attempts.window_started_at
      END,
      attempt_count = CASE
        WHEN cms_login_attempts.window_started_at <= ? THEN 1
        ELSE cms_login_attempts.attempt_count + 1
      END,
      blocked_until = CASE
        WHEN (CASE
          WHEN cms_login_attempts.window_started_at <= ? THEN 1
          ELSE cms_login_attempts.attempt_count + 1
        END) >= ? THEN ?
        ELSE NULL
      END
    RETURNING attempt_count, blocked_until
  `).bind(
    identityHash,
    now,
    now - LOGIN_WINDOW_SECONDS,
    now - LOGIN_WINDOW_SECONDS,
    now - LOGIN_WINDOW_SECONDS,
    maxAttempts,
    now + LOGIN_WINDOW_SECONDS,
  ).first<LoginThrottle>();

  if (!result) throw new Error('Login throttle could not be evaluated');
  return result;
}

export async function handleEmployeeAuth(request: Request, env: EmployeeEnv, pathname: string): Promise<Response> {
  if (!env.CMS_DB) return unavailable();
  if (pathname === '/employee-auth/users' || pathname.startsWith('/employee-auth/users/')) {
    return handleEmployeeAdmin(request, env as never, pathname);
  }

  if (pathname === '/employee-auth/login' && request.method === 'POST') {
    if (!hasTrustedOrigin(request)) return json({ error: 'Origin not allowed' }, 403);
    if (!(request.headers.get('Content-Type') || '').toLowerCase().startsWith('application/json')) {
      return json({ error: 'Content-Type must be application/json' }, 415);
    }

    let body: unknown;
    try {
      body = await request.json();
    } catch {
      return json({ error: 'Invalid request body' }, 400);
    }
    if (!body || typeof body !== 'object') return json({ error: 'Invalid request body' }, 400);
    const input = body as Record<string, unknown>;
    const username = typeof input.username === 'string' ? input.username.trim() : '';
    const password = typeof input.password === 'string' ? input.password : '';
    if (!/^[a-zA-Z0-9._-]{3,64}$/.test(username) || password.length < 1 || password.length > 1024) {
      return json({ error: 'Invalid username or password' }, 400);
    }

    const now = Math.floor(Date.now() / 1000);
    const clientIp = request.headers.get('CF-Connecting-IP') || 'unknown';
    const identityHash = await hashThrottleIdentity(username, clientIp);
    const ipHash = await hashThrottleIdentity('ip-wide', clientIp);
    const [accountThrottle, ipThrottle] = await Promise.all([
      consumeLoginAttempt(env.CMS_DB, identityHash, now),
      consumeLoginAttempt(env.CMS_DB, ipHash, now, 30),
    ]);
    const blockedUntil = Math.max(accountThrottle.blocked_until || 0, ipThrottle.blocked_until || 0);
    if (blockedUntil > now) {
      return json({ error: 'Too many login attempts. Try again later.' }, 429, {
        'Retry-After': String(blockedUntil - now),
      });
    }

    const user = await env.CMS_DB.prepare(
      'SELECT id, username, password_hash, password_salt, password_iterations, role, is_active FROM cms_users WHERE username = ? COLLATE NOCASE LIMIT 1',
    ).bind(username).first<CmsUser>();

    // Run the same-cost password derivation for unknown and inactive users to reduce username timing leaks.
    const passwordRecord = user && user.is_active === 1
      ? { hash: user.password_hash, salt: user.password_salt, iterations: user.password_iterations }
      : DUMMY_PASSWORD_RECORD;
    const valid = await verifyPassword(password, passwordRecord);
    if (!user || user.is_active !== 1 || !valid) {
      return json({ error: 'Invalid username or password' }, 401);
    }

    await env.CMS_DB.prepare(
      'DELETE FROM cms_login_attempts WHERE identity_hash IN (?, ?)',
    ).bind(identityHash, ipHash).run();

    const token = createSessionToken();
    const tokenHash = await hashSessionToken(token);
    const expiresAt = now + SESSION_TTL_SECONDS;
    await env.CMS_DB.prepare(
      'INSERT INTO cms_sessions (token_hash, user_id, created_at, expires_at, last_seen_at) VALUES (?, ?, ?, ?, ?)',
    ).bind(tokenHash, user.id, now, expiresAt, now).run();
    await env.CMS_DB.prepare(
      'UPDATE cms_users SET last_login_at = ?, updated_at = ? WHERE id = ?',
    ).bind(now, now, user.id).run();

    return json({ authenticated: true, user: { username: user.username, role: user.role } }, 200, {
      'Set-Cookie': sessionCookie(token),
    });
  }

  if (pathname === '/employee-auth/me' && request.method === 'GET') {
    const token = readSessionCookie(request);
    if (!token) return json({ authenticated: false }, 401);
    let tokenHash: string;
    try {
      tokenHash = await hashSessionToken(token);
    } catch {
      return json({ authenticated: false }, 401, { 'Set-Cookie': clearSessionCookie() });
    }
    const session = await env.CMS_DB.prepare(
      'SELECT u.username, u.role FROM cms_sessions s JOIN cms_users u ON u.id = s.user_id WHERE s.token_hash = ? AND s.expires_at > ? AND s.revoked_at IS NULL AND u.is_active = 1 LIMIT 1',
    ).bind(tokenHash, Math.floor(Date.now() / 1000)).first<{ username: string; role: 'admin' | 'editor' }>();
    if (!session) return json({ authenticated: false }, 401, { 'Set-Cookie': clearSessionCookie() });
    return json({ authenticated: true, user: session });
  }

  if (pathname === '/employee-auth/logout' && request.method === 'POST') {
    if (!hasTrustedOrigin(request)) return json({ error: 'Origin not allowed' }, 403);
    const token = readSessionCookie(request);
    if (token) {
      try {
        const tokenHash = await hashSessionToken(token);
        const revokedAt = Math.floor(Date.now() / 1000);
        await env.CMS_DB.prepare(
          'UPDATE cms_access_tokens SET revoked_at = ? WHERE user_id = (SELECT user_id FROM cms_sessions WHERE token_hash = ?) AND revoked_at IS NULL',
        ).bind(revokedAt, tokenHash).run();
        await env.CMS_DB.prepare(
          'UPDATE cms_sessions SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL',
        ).bind(revokedAt, tokenHash).run();
      } catch {
        // Always clear the browser cookie, even when a malformed token is supplied.
      }
    }
    return json({ authenticated: false }, 200, { 'Set-Cookie': clearSessionCookie() });
  }

  return json({ error: 'Method not allowed' }, 405, { Allow: 'GET, POST' });
}
