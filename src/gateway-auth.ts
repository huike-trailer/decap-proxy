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
