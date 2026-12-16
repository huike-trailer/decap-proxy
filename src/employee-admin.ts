import { hashPassword } from './password';
import { hashSessionToken } from './session';

interface AdminStatement {
  bind(...values: unknown[]): AdminStatement;
  first<T = Record<string, unknown>>(): Promise<T | null>;
  all<T = Record<string, unknown>>(): Promise<{ results: T[] }>;
  run(): Promise<unknown>;
}
interface AdminDb { prepare(query: string): AdminStatement; }
interface AdminEnv { CMS_DB?: AdminDb; }
interface AdminActor { id: string; username: string; role: 'admin' | 'editor'; }

const ALLOWED_ORIGINS = new Set(['https://huiketrailer.com', 'https://www.huiketrailer.com']);
const json = (body: Record<string, unknown>, status = 200): Response =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' },
  });

function cookieValue(request: Request, name: string): string {
  const header = request.headers.get('Cookie') || '';
  const item = header.split(';').map((part) => part.trim()).find((part) => part.startsWith(name + '='));
  return item ? item.slice(name.length + 1) : '';
}

async function requireAdmin(request: Request, db: AdminDb): Promise<AdminActor | null> {
  const origin = request.headers.get('Origin') || '';
  if (!ALLOWED_ORIGINS.has(origin)) return null;
  const cookie = cookieValue(request, 'cms_session');
  if (!cookie) return null;
  let tokenHash: string;
  try { tokenHash = await hashSessionToken(cookie); } catch { return null; }
  const now = Math.floor(Date.now() / 1000);
  return db.prepare(
    'SELECT u.id, u.username, u.role FROM cms_sessions s JOIN cms_users u ON u.id = s.user_id WHERE s.token_hash = ? AND s.expires_at > ? AND s.revoked_at IS NULL AND u.is_active = 1 AND u.role = \'admin\' LIMIT 1',
  ).bind(tokenHash, now).first<AdminActor>();
}

async function audit(db: AdminDb, actorId: string, action: string, targetId: string | null, details: Record<string, unknown> = {}): Promise<void> {
  await db.prepare(
    'INSERT INTO cms_audit_log (id, actor_user_id, action, target_user_id, created_at, details_json) VALUES (?, ?, ?, ?, ?, ?)',
  ).bind(crypto.randomUUID(), actorId, action, targetId, Math.floor(Date.now() / 1000), JSON.stringify(details)).run();
}

/** Admin-only employee list, creation, activation, deactivation, and password reset endpoints. */
export async function handleEmployeeAdmin(request: Request, env: AdminEnv, pathname: string): Promise<Response> {
  if (!env.CMS_DB) return json({ error: 'Employee authentication is not configured' }, 503);
  if (!['GET', 'POST'].includes(request.method)) return json({ error: 'Method not allowed' }, 405);
  const actor = await requireAdmin(request, env.CMS_DB);
  if (!actor) return json({ error: 'Administrator authentication required' }, 403);

  if (pathname === '/employee-auth/users' && request.method === 'GET') {
    const result = await env.CMS_DB.prepare(
      'SELECT id, username, role, is_active, created_at, last_login_at FROM cms_users ORDER BY created_at ASC',
    ).all<{ id: string; username: string; role: string; is_active: number; created_at: number; last_login_at: number | null }>();
    return json({ users: result.results });
  }

  if (pathname === '/employee-auth/users' && request.method === 'POST') {
    let body: unknown;
    try { body = await request.json(); } catch { return json({ error: 'Invalid request body' }, 400); }
    if (!body || typeof body !== 'object') return json({ error: 'Invalid request body' }, 400);
    const input = body as Record<string, unknown>;
    const username = typeof input.username === 'string' ? input.username.trim() : '';
    const password = typeof input.password === 'string' ? input.password : '';
    if (!/^[a-zA-Z0-9._-]{3,64}$/.test(username)) return json({ error: 'Username must be 3-64 letters, numbers, dots, underscores, or hyphens' }, 400);
    let passwordRecord: { hash: string; salt: string; iterations: number };
    try { passwordRecord = await hashPassword(password); }
    catch { return json({ error: 'Password must contain between 12 and 1024 characters' }, 400); }

    const id = crypto.randomUUID();
    const now = Math.floor(Date.now() / 1000);
    try {
      await env.CMS_DB.prepare(
        'INSERT INTO cms_users (id, username, password_hash, password_salt, password_iterations, role, is_active, created_at, updated_at) VALUES (?, ?, ?, ?, ?, \'editor\', 1, ?, ?)',
      ).bind(id, username, passwordRecord.hash, passwordRecord.salt, passwordRecord.iterations, now, now).run();
    } catch {
      return json({ error: 'Username already exists or employee could not be created' }, 409);
    }
    await audit(env.CMS_DB, actor.id, 'employee.created', id, { username, role: 'editor' });
    return json({ created: true, user: { id, username, role: 'editor', is_active: 1, created_at: now } }, 201);
  }

  const match = /^\/employee-auth\/users\/([a-f0-9-]{36})\/(disable|enable|reset-password)$/.exec(pathname);
  if (!match || request.method !== 'POST') return json({ error: 'Not found' }, 404);
  const targetId = match[1];
  const action = match[2];
  if (targetId === actor.id && action === 'disable') return json({ error: 'You cannot disable your own administrator account' }, 400);
  const target = await env.CMS_DB.prepare(
    'SELECT id, username, role, is_active FROM cms_users WHERE id = ? LIMIT 1',
  ).bind(targetId).first<{ id: string; username: string; role: 'admin' | 'editor'; is_active: number }>();
  if (!target) return json({ error: 'Employee not found' }, 404);

  const now = Math.floor(Date.now() / 1000);
  if (action === 'disable') {
    if (target.role === 'admin') {
      const count = await env.CMS_DB.prepare(
        'SELECT COUNT(*) AS count FROM cms_users WHERE role = \'admin\' AND is_active = 1',
      ).first<{ count: number }>();
      if ((count?.count || 0) <= 1) return json({ error: 'The final active administrator cannot be disabled' }, 409);
    }
    await env.CMS_DB.prepare('UPDATE cms_users SET is_active = 0, updated_at = ? WHERE id = ?').bind(now, targetId).run();
    await env.CMS_DB.prepare('UPDATE cms_sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL').bind(now, targetId).run();
    await env.CMS_DB.prepare('UPDATE cms_access_tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL').bind(now, targetId).run();
    await audit(env.CMS_DB, actor.id, 'employee.disabled', targetId, { username: target.username });
    return json({ updated: true, user_id: targetId, is_active: 0 });
  }

  if (action === 'enable') {
    await env.CMS_DB.prepare('UPDATE cms_users SET is_active = 1, updated_at = ? WHERE id = ?').bind(now, targetId).run();
    await audit(env.CMS_DB, actor.id, 'employee.enabled', targetId, { username: target.username });
    return json({ updated: true, user_id: targetId, is_active: 1 });
  }

  let body: unknown;
  try { body = await request.json(); } catch { return json({ error: 'Invalid request body' }, 400); }
  const password = body && typeof body === 'object' && typeof (body as Record<string, unknown>).password === 'string'
    ? (body as Record<string, unknown>).password as string : '';
  let passwordRecord: { hash: string; salt: string; iterations: number };
  try { passwordRecord = await hashPassword(password); }
  catch { return json({ error: 'Password must contain between 12 and 1024 characters' }, 400); }
  await env.CMS_DB.prepare(
    'UPDATE cms_users SET password_hash = ?, password_salt = ?, password_iterations = ?, updated_at = ? WHERE id = ?',
  ).bind(passwordRecord.hash, passwordRecord.salt, passwordRecord.iterations, now, targetId).run();
  await env.CMS_DB.prepare('UPDATE cms_sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL').bind(now, targetId).run();
  await env.CMS_DB.prepare('UPDATE cms_access_tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL').bind(now, targetId).run();
  await audit(env.CMS_DB, actor.id, 'employee.password_reset', targetId, { username: target.username });
  return json({ updated: true, user_id: targetId, password_reset: true });
}
