import { verifyPassword } from './password';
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
  failed_login_count: number;
  locked_until: number | null;
}

const ALLOWED_ORIGINS = new Set(['https://huiketrailer.com', 'https://www.huiketrailer.com']);
const MAX_FAILED_LOGINS = 8;
const LOCK_SECONDS = 15 * 60;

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

export async function handleEmployeeAuth(request: Request, env: EmployeeEnv, pathname: string): Promise<Response> {
  if (!env.CMS_DB) return unavailable();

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

    const user = await env.CMS_DB.prepare(
      'SELECT id, username, password_hash, password_salt, password_iterations, role, is_active, failed_login_count, locked_until FROM cms_users WHERE username = ? COLLATE NOCASE LIMIT 1',
    ).bind(username).first<CmsUser>();

    const now = Math.floor(Date.now() / 1000);
    if (!user || user.is_active !== 1) return json({ error: 'Invalid username or password' }, 401);
    if (user.locked_until && user.locked_until > now) {
      return json({ error: 'Too many failed attempts. Try again later.' }, 429, { 'Retry-After': String(user.locked_until - now) });
    }

    const valid = await verifyPassword(password, {
      hash: user.password_hash,
      salt: user.password_salt,
      iterations: user.password_iterations,
    });
    if (!valid) {
      const failed = (user.failed_login_count || 0) + 1;
      const lockedUntil = failed >= MAX_FAILED_LOGINS ? now + LOCK_SECONDS : null;
      await env.CMS_DB.prepare(
        'UPDATE cms_users SET failed_login_count = ?, locked_until = ?, updated_at = ? WHERE id = ?',
      ).bind(failed, lockedUntil, now, user.id).run();
      return json({ error: 'Invalid username or password' }, 401);
    }

    const token = createSessionToken();
    const tokenHash = await hashSessionToken(token);
    const expiresAt = now + SESSION_TTL_SECONDS;
    await env.CMS_DB.prepare(
      'INSERT INTO cms_sessions (token_hash, user_id, created_at, expires_at, last_seen_at) VALUES (?, ?, ?, ?, ?)',
    ).bind(tokenHash, user.id, now, expiresAt, now).run();
    await env.CMS_DB.prepare(
      'UPDATE cms_users SET failed_login_count = 0, locked_until = NULL, last_login_at = ?, updated_at = ? WHERE id = ?',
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
        await env.CMS_DB.prepare(
          'UPDATE cms_sessions SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL',
        ).bind(Math.floor(Date.now() / 1000), tokenHash).run();
      } catch {
        // Always clear the browser cookie, even when a malformed token is supplied.
      }
    }
    return json({ authenticated: false }, 200, { 'Set-Cookie': clearSessionCookie() });
  }

  return json({ error: 'Method not allowed' }, 405, { Allow: 'GET, POST' });
}
