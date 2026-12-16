import { handleEmployeeAuth } from './employee-auth';
import { hashAuthorizationCode, isValidPkceChallenge, isValidPkceVerifier, verifyPkceChallenge, createAuthorizationCode } from './pkce';

interface GatewayDbStatement {
  bind(...values: unknown[]): GatewayDbStatement;
  first<T = Record<string, unknown>>(): Promise<T | null>;
  run(): Promise<unknown>;
}
interface GatewayDb { prepare(query: string): GatewayDbStatement; }
interface GatewayUser {
  id: string;
  username: string;
  role: 'admin' | 'editor';
  is_active: number;
}
interface AuthorizationCodeRow {
  user_id: string;
  client_id: string;
  redirect_uri: string;
  code_challenge: string;
  code_challenge_method: string;
  expires_at: number;
  consumed_at: number | null;
}
interface AccessTokenRow { user_id: string; username: string; role: 'admin' | 'editor'; }

const ACCESS_TOKEN_TTL_SECONDS = 15 * 60;
const ALLOWED_CMS_ORIGINS = new Set(['https://huiketrailer.com', 'https://www.huiketrailer.com']);
const CMS_CLIENT_ID = 'huiketrailer-decap-cms';
const noStore = { 'Cache-Control': 'no-store' };

function json(body: Record<string, unknown>, status = 200, headers?: HeadersInit): Response {
  const result = new Headers(headers);
  result.set('Content-Type', 'application/json; charset=utf-8');
  result.set('Cache-Control', 'no-store');
  return new Response(JSON.stringify(body), { status, headers: result });
}

function randomToken(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return Array.from(bytes, (value) => value.toString(16).padStart(2, '0')).join('');
}

async function sha256Hex(value: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value));
  return Array.from(new Uint8Array(digest), (value) => value.toString(16).padStart(2, '0')).join('');
}

function readBearer(request: Request): string {
  const value = request.headers.get('Authorization') || '';
  const match = /^Bearer ([A-Za-z0-9a-f]{64})$/.exec(value);
  return match?.[1] || '';
}

function cors(origin: string): Headers {
  return new Headers({
    'Access-Control-Allow-Origin': origin,
    'Access-Control-Allow-Credentials': 'false',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Authorization, Content-Type, X-Requested-With',
    'Access-Control-Expose-Headers': 'ETag, Link, X-RateLimit-Limit, X-RateLimit-Remaining, X-RateLimit-Reset',
    'Access-Control-Max-Age': '600',
    'Vary': 'Origin',
    'Cache-Control': 'no-store',
  });
}

async function readTokenRequest(request: Request): Promise<Record<string, string> | null> {
  const contentType = (request.headers.get('Content-Type') || '').toLowerCase();
  try {
    if (contentType.startsWith('application/x-www-form-urlencoded')) {
      const params = new URLSearchParams(await request.text());
      return Object.fromEntries(params.entries());
    }
    if (contentType.startsWith('application/json')) {
      const value = await request.json() as unknown;
      if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
      const output: Record<string, string> = {};
      for (const [key, item] of Object.entries(value as Record<string, unknown>)) {
        if (typeof item !== 'string') return null;
        output[key] = item;
      }
      return output;
    }
  } catch {
    return null;
  }
  return null;
}

/** Exchange a single-use authorization code for a short-lived employee access token. */
export async function handleGatewayToken(request: Request, db?: GatewayDb): Promise<Response> {
  if (!db) return json({ error: 'Employee gateway is not configured' }, 503);
  const origin = request.headers.get('Origin') || '';
  if (!ALLOWED_CMS_ORIGINS.has(origin)) return json({ error: 'Origin not allowed' }, 403);
  if (request.method !== 'POST') return json({ error: 'Method not allowed' }, 405, { Allow: 'POST, OPTIONS' });

  const body = await readTokenRequest(request);
  if (!body) return json({ error: 'Expected JSON or form-encoded token request' }, 415);
  const { client_id: clientId, code, grant_type: grantType, redirect_uri: redirectUri, code_verifier: verifier } = body;
  if (grantType !== 'authorization_code' || clientId !== CMS_CLIENT_ID ||
      !code || !redirectUri || !verifier || !isValidPkceVerifier(verifier)) {
    return json({ error: 'Invalid token request' }, 400);
  }

  let codeHash: string;
  try { codeHash = await hashAuthorizationCode(code); }
  catch { return json({ error: 'Invalid authorization code' }, 400); }

  const now = Math.floor(Date.now() / 1000);
  const row = await db.prepare(
    'SELECT user_id, client_id, redirect_uri, code_challenge, code_challenge_method, expires_at, consumed_at FROM cms_oauth_codes WHERE code_hash = ? LIMIT 1',
  ).bind(codeHash).first<AuthorizationCodeRow>();
  if (!row || row.client_id !== clientId || row.redirect_uri !== redirectUri ||
      row.code_challenge_method !== 'S256' || row.expires_at <= now || row.consumed_at !== null ||
      !isValidPkceChallenge(row.code_challenge) || !(await verifyPkceChallenge(verifier, row.code_challenge))) {
    return json({ error: 'Invalid or expired authorization code' }, 400);
  }

  const user = await db.prepare(
    'SELECT id, username, role, is_active FROM cms_users WHERE id = ? LIMIT 1',
  ).bind(row.user_id).first<GatewayUser>();
  if (!user || user.is_active !== 1) return json({ error: 'Employee account is unavailable' }, 403);

  // Conditional update makes code redemption single-use under concurrent requests.
  const consumed = await db.prepare(
    'UPDATE cms_oauth_codes SET consumed_at = ? WHERE code_hash = ? AND consumed_at IS NULL AND expires_at > ?',
  ).bind(now, codeHash, now).run() as { meta?: { changes?: number } };
  if (consumed?.meta?.changes !== 1) return json({ error: 'Authorization code has already been used' }, 400);

  const accessToken = randomToken();
  const tokenHash = await sha256Hex(accessToken);
  await db.prepare(
    'INSERT INTO cms_access_tokens (token_hash, user_id, created_at, expires_at, revoked_at) VALUES (?, ?, ?, ?, NULL)',
  ).bind(tokenHash, user.id, now, now + ACCESS_TOKEN_TTL_SECONDS).run();

  return json({
    access_token: accessToken,
    token_type: 'Bearer',
    expires_in: ACCESS_TOKEN_TTL_SECONDS,
    user: { username: user.username, role: user.role },
  });
}

/** Authenticate a Decap Git Gateway bearer token and return its active employee. */
export async function authenticateGatewayRequest(request: Request, db?: GatewayDb): Promise<AccessTokenRow | null> {
  if (!db) return null;
  const token = readBearer(request);
  if (!token) return null;
  const tokenHash = await sha256Hex(token);
  const now = Math.floor(Date.now() / 1000);
  return db.prepare(
    'SELECT u.id, u.username, u.role FROM cms_access_tokens t JOIN cms_users u ON u.id = t.user_id WHERE t.token_hash = ? AND t.expires_at > ? AND t.revoked_at IS NULL AND u.is_active = 1 LIMIT 1',
  ).bind(tokenHash, now).first<AccessTokenRow>();
}

/** Decap probes this endpoint before using the GitHub-compatible gateway API. */
export async function handleGatewaySettings(request: Request, db?: GatewayDb): Promise<Response> {
  const origin = request.headers.get('Origin') || '';
  if (!ALLOWED_CMS_ORIGINS.has(origin)) return new Response('Origin not allowed', { status: 403, headers: noStore });
  const headers = cors(origin);
  if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers });
  if (request.method !== 'GET') return new Response('Method not allowed', { status: 405, headers });
  if (!db) return json({ error: 'Employee gateway is not configured' }, 503, headers);
  const user = await authenticateGatewayRequest(request, db);
  if (!user) return json({ error: 'Unauthorized' }, 401, headers);
  return json({ github_enabled: true, roles: [user.role] }, 200, headers);
}

/** Helper exported for the authorization UI/handler to persist a one-time code. */
export async function issueGatewayAuthorizationCode(
  db: GatewayDb,
  userId: string,
  clientId: string,
  redirectUri: string,
  challenge: string,
  now = Math.floor(Date.now() / 1000),
): Promise<string> {
  if (clientId !== CMS_CLIENT_ID || !isValidPkceChallenge(challenge) ||
      !redirectUri.startsWith('https://') || redirectUri.length > 2048) {
    throw new Error('Invalid authorization parameters');
  }
  const code = createAuthorizationCode();
  const codeHash = await hashAuthorizationCode(code);
  await db.prepare(
    'INSERT INTO cms_oauth_codes (code_hash, user_id, client_id, redirect_uri, code_challenge, code_challenge_method, created_at, expires_at, consumed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)',
  ).bind(codeHash, userId, clientId, redirectUri, challenge, 'S256', now, now + 300).run();
  return code;
}


const ALLOWED_REDIRECT_URIS = new Set([
  'https://huiketrailer.com/admin/',
  'https://www.huiketrailer.com/admin/',
]);
const AUTH_ORIGIN = 'https://auth.huiketrailer.com';

function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (character) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  })[character] || character);
}

function authorizationPage(params: {
  clientId: string; redirectUri: string; state: string; challenge: string;
}): Response {
  const actionQuery = new URLSearchParams({
    client_id: params.clientId,
    redirect_uri: params.redirectUri,
    response_type: 'code',
    state: params.state,
    code_challenge: params.challenge,
    code_challenge_method: 'S256',
  }).toString();
  const hidden = Object.entries({
    client_id: params.clientId,
    redirect_uri: params.redirectUri,
    response_type: 'code',
    state: params.state,
    code_challenge: params.challenge,
    code_challenge_method: 'S256',
  }).map(([key, value]) => `<input type="hidden" name="${key}" value="${escapeHtml(value)}">`).join('\n');
  return new Response(`<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>HUIKE TRAILER 员工登录</title>
<style>body{font-family:Arial,sans-serif;background:#f4f6f8;display:grid;place-items:center;min-height:100vh;margin:0}.panel{background:white;padding:32px;border-radius:12px;width:min(360px,calc(100% - 48px));box-shadow:0 8px 32px #10203018}h1{font-size:22px;margin:0 0 8px}p{color:#596579;font-size:14px}label{display:block;font-size:14px;margin:18px 0 6px}input:not([type=hidden]){box-sizing:border-box;width:100%;padding:12px;border:1px solid #ccd3dc;border-radius:6px}button{width:100%;margin-top:22px;padding:12px;background:#183b63;color:white;border:0;border-radius:6px;font-size:15px;cursor:pointer}.error{color:#b42318;min-height:20px}</style></head>
<body><main class="panel"><h1>HUIKE TRAILER</h1><p>员工登录后即可进入内容管理系统。</p>
<form method="post" action="/oauth/authorize?${actionQuery}">${hidden}
<label for="username">员工账号</label><input id="username" name="username" autocomplete="username" required maxlength="64">
<label for="password">密码</label><input id="password" name="password" type="password" autocomplete="current-password" required maxlength="1024">
<button type="submit">登录并继续</button></form><p class="error" id="error" role="alert"></p></main></body></html>`, {
    headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'" },
  });
}

/** Employee password screen and one-time authorization-code issuance for Decap PKCE. */
export async function handleGatewayAuthorize(request: Request, db?: GatewayDb): Promise<Response> {
  if (!db) return new Response('Employee gateway is not configured', { status: 503, headers: noStore });
  const url = new URL(request.url);
  const clientId = url.searchParams.get('client_id') || '';
  const redirectUri = url.searchParams.get('redirect_uri') || '';
  const responseType = url.searchParams.get('response_type') || '';
  const state = url.searchParams.get('state') || '';
  const challenge = url.searchParams.get('code_challenge') || '';
  const challengeMethod = url.searchParams.get('code_challenge_method') || '';
  const validParams = clientId === CMS_CLIENT_ID && ALLOWED_REDIRECT_URIS.has(redirectUri) &&
    responseType === 'code' && /^[A-Za-z0-9_-]{16,256}$/.test(state) &&
    challengeMethod === 'S256' && isValidPkceChallenge(challenge);

  if (request.method === 'GET') {
    if (!validParams) return new Response('Invalid authorization request', { status: 400, headers: noStore });
    return authorizationPage({ clientId, redirectUri, state, challenge });
  }
  if (request.method !== 'POST') return new Response('Method not allowed', { status: 405, headers: { ...noStore, Allow: 'GET, POST' } });

  const origin = request.headers.get('Origin') || '';
  if (origin !== AUTH_ORIGIN || !validParams) return new Response('Origin or authorization request not allowed', { status: 403, headers: noStore });
  if (!(request.headers.get('Content-Type') || '').toLowerCase().startsWith('application/x-www-form-urlencoded')) {
    return new Response('Expected form submission', { status: 415, headers: noStore });
  }
  let form: URLSearchParams;
  try { form = new URLSearchParams(await request.text()); }
  catch { return new Response('Invalid form submission', { status: 400, headers: noStore }); }
  if (form.get('client_id') !== clientId || form.get('redirect_uri') !== redirectUri ||
      form.get('state') !== state || form.get('code_challenge') !== challenge ||
      form.get('code_challenge_method') !== 'S256' || form.get('response_type') !== 'code') {
    return new Response('Authorization request changed', { status: 400, headers: noStore });
  }

  const username = (form.get('username') || '').trim();
  const password = form.get('password') || '';
  if (!/^[a-zA-Z0-9._-]{3,64}$/.test(username) || password.length < 1 || password.length > 1024) {
    return new Response('Invalid username or password', { status: 400, headers: noStore });
  }

  const loginRequest = new Request(`${AUTH_ORIGIN}/employee-auth/login`, {
    method: 'POST',
    headers: { Origin: 'https://huiketrailer.com', 'Content-Type': 'application/json', ...(request.headers.get('CF-Connecting-IP') ? { 'CF-Connecting-IP': request.headers.get('CF-Connecting-IP')! } : {}) },
    body: JSON.stringify({ username, password }),
  });
  const login = await handleEmployeeAuth(loginRequest, { CMS_DB: db } as never, '/employee-auth/login');
  if (!login.ok) {
    const status = login.status === 429 ? 429 : 401;
    return new Response(status === 429 ? '登录尝试次数过多，请稍后再试。' : '账号或密码错误。', {
      status, headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' },
    });
  }

  const user = await db.prepare(
    'SELECT id FROM cms_users WHERE username = ? COLLATE NOCASE AND is_active = 1 LIMIT 1',
  ).bind(username).first<{ id: string }>();
  if (!user) return new Response('Employee account is unavailable', { status: 403, headers: noStore });

  const code = await issueGatewayAuthorizationCode(db, user.id, clientId, redirectUri, challenge);
  const destination = new URL(redirectUri);
  destination.searchParams.set('code', code);
  destination.searchParams.set('state', state);
  const headers = new Headers({
    Location: destination.toString(),
    'Cache-Control': 'no-store',
    'Referrer-Policy': 'no-referrer',
  });
  const cookie = login.headers.get('Set-Cookie');
  if (cookie) headers.append('Set-Cookie', cookie);
  return new Response(null, { status: 302, headers });
}
