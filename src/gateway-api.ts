import { authenticateGatewayRequest } from './gateway-auth';

interface GatewayDbStatement {
  bind(...values: unknown[]): GatewayDbStatement;
  first<T = Record<string, unknown>>(): Promise<T | null>;
}
interface GatewayDb { prepare(query: string): GatewayDbStatement; }
interface GatewayEnv {
  CMS_DB?: GatewayDb;
  GITHUB_APP_ID?: string;
  GITHUB_APP_INSTALLATION_ID?: string;
  GITHUB_APP_PRIVATE_KEY?: string;
}
interface Employee {
  id: string;
  username: string;
  role: 'admin' | 'editor';
}
const CMS_ORIGINS = new Set(['https://huiketrailer.com', 'https://www.huiketrailer.com']);
const REPOSITORY_PREFIX = '/repos/huike-trailer/huiketrailer-website';
const DENIED_REPOSITORY_AREAS = new Set([
  'actions', 'administration', 'attestations', 'autolinks', 'branches-protection',
  'collaborators', 'codespaces', 'dependabot', 'deployments', 'environments',
  'hooks', 'interaction-limits', 'invitations', 'keys', 'merge-upstream',
  'pages', 'private-vulnerability-reporting', 'secret-scanning', 'secrets',
  'security-advisories', 'traffic', 'vulnerability-alerts', 'workflows',
  'variables',
]);
const API_VERSION = '2022-11-28';
const MAX_BODY_BYTES = 20 * 1024 * 1024;

function toBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
}

function encodeJson(value: unknown): string {
  return toBase64Url(new TextEncoder().encode(JSON.stringify(value)));
}

function derLength(length: number): Uint8Array {
  if (length < 128) return new Uint8Array([length]);
  const bytes: number[] = [];
  let remaining = length;
  while (remaining > 0) {
    bytes.unshift(remaining & 0xff);
    remaining >>>= 8;
  }
  return new Uint8Array([0x80 | bytes.length, ...bytes]);
}

function der(tag: number, value: Uint8Array): Uint8Array {
  const length = derLength(value.length);
  const output = new Uint8Array(1 + length.length + value.length);
  output[0] = tag;
  output.set(length, 1);
  output.set(value, 1 + length.length);
  return output;
}

function concatBytes(...values: Uint8Array[]): Uint8Array {
  const output = new Uint8Array(values.reduce((sum, value) => sum + value.length, 0));
  let offset = 0;
  for (const value of values) { output.set(value, offset); offset += value.length; }
  return output;
}

function pemToPkcs8Bytes(pem: string): Uint8Array {
  const normalized = pem.replace(/\\n/g, '\n').trim();
  const isPkcs1 = normalized.includes('-----BEGIN RSA PRIVATE KEY-----');
  const label = isPkcs1 ? 'RSA PRIVATE KEY' : 'PRIVATE KEY';
  const body = normalized.replace(new RegExp(`-----BEGIN ${label}-----`), '')
    .replace(new RegExp(`-----END ${label}-----`), '').replace(/\s/g, '');
  const binary = atob(body);
  const keyBytes = Uint8Array.from(binary, (character) => character.charCodeAt(0));
  if (!isPkcs1) return keyBytes;

  // Wrap GitHub's commonly downloaded PKCS#1 RSA key in PKCS#8 PrivateKeyInfo.
  const version = new Uint8Array([0x02, 0x01, 0x00]);
  const rsaEncryptionAlgorithm = new Uint8Array([
    0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
  ]);
  const privateKey = der(0x04, keyBytes);
  return der(0x30, concatBytes(version, rsaEncryptionAlgorithm, privateKey));
}

async function createAppJwt(env: GatewayEnv): Promise<string> {
  if (!env.GITHUB_APP_ID || !env.GITHUB_APP_PRIVATE_KEY) {
    throw new Error('GitHub App credentials are not configured');
  }
  const now = Math.floor(Date.now() / 1000);
  const header = encodeJson({ alg: 'RS256', typ: 'JWT' });
  const payload = encodeJson({ iat: now - 60, exp: now + 540, iss: env.GITHUB_APP_ID });
  const unsigned = header + '.' + payload;
  const key = await crypto.subtle.importKey(
    'pkcs8',
    pemToPkcs8Bytes(env.GITHUB_APP_PRIVATE_KEY),
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const signature = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key, new TextEncoder().encode(unsigned));
  return unsigned + '.' + toBase64Url(new Uint8Array(signature));
}

let cachedInstallationToken: { token: string; expiresAt: number } | null = null;
let installationTokenRequest: Promise<string> | null = null;

async function createInstallationTokenUncached(env: GatewayEnv): Promise<string> {
  if (!env.GITHUB_APP_INSTALLATION_ID) throw new Error('GitHub App installation ID is not configured');
  const jwt = await createAppJwt(env);
  const response = await fetch(
    `https://api.github.com/app/installations/${encodeURIComponent(env.GITHUB_APP_INSTALLATION_ID)}/access_tokens`,
    {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${jwt}`,
        Accept: 'application/vnd.github+json',
        'X-GitHub-Api-Version': API_VERSION,
        'User-Agent': 'HUIKE-TRAILER-Decap-Gateway',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ repositories: ['huiketrailer-website'] }),
    },
  );
  if (!response.ok) throw new Error(`GitHub App installation token request failed (${response.status})`);
  const result = await response.json() as { token?: unknown; expires_at?: unknown };
  if (typeof result.token !== 'string' || !result.token) throw new Error('GitHub App returned no installation token');
  const parsedExpiry = typeof result.expires_at === 'string' ? Date.parse(result.expires_at) : NaN;
  cachedInstallationToken = {
    token: result.token,
    // Keep a safety margin; default to 50 minutes if the API omits expires_at.
    expiresAt: Number.isFinite(parsedExpiry) ? parsedExpiry - 60_000 : Date.now() + 50 * 60_000,
  };
  return result.token;
}

async function createInstallationToken(env: GatewayEnv): Promise<string> {
  if (cachedInstallationToken && cachedInstallationToken.expiresAt > Date.now()) {
    return cachedInstallationToken.token;
  }
  if (!installationTokenRequest) {
    installationTokenRequest = createInstallationTokenUncached(env).finally(() => {
      installationTokenRequest = null;
    });
  }
  return installationTokenRequest;
}

function corsHeaders(origin: string): Headers {
  return new Headers({
    'Access-Control-Allow-Origin': origin,
    'Access-Control-Allow-Methods': 'GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS',
    'Access-Control-Allow-Headers': 'Authorization, Accept, Content-Type, X-GitHub-Api-Version, If-None-Match, If-Modified-Since, If-Match, If-Unmodified-Since, X-Requested-With',
    'Access-Control-Expose-Headers': 'ETag, Link, X-RateLimit-Limit, X-RateLimit-Remaining, X-RateLimit-Reset, X-GitHub-Request-Id',
    'Access-Control-Max-Age': '600',
    'Vary': 'Origin',
    'Cache-Control': 'no-store',
  });
}

function isAllowedRepositoryPath(path: string): boolean {
  if (path !== REPOSITORY_PREFIX && !path.startsWith(REPOSITORY_PREFIX + '/')) return false;
  if (path.includes('..') || path.includes('\\') || /%2f|%5c/i.test(path)) return false;
  const encodedParts = path.slice(REPOSITORY_PREFIX.length).split('/').filter(Boolean);
  let parts: string[];
  try {
    // Check the decoded path too: GitHub interprets percent-encoded path segments,
    // so checking only the raw URL pathname would allow encoded admin-area names.
    parts = encodedParts.map((part) => decodeURIComponent(part));
  } catch {
    return false;
  }
  if (parts.some((part) =>
    part === '.' || part === '..' || part.includes('/') || part.includes('\\\\') ||
    DENIED_REPOSITORY_AREAS.has(part.toLowerCase())
  )) return false;
  return true;
}

function rewriteLinkHeader(value: string | null, gatewayBase: string): string | null {
  if (!value) return null;
  return value.replace(/<https:\/\/api\.github\.com(\/repos\/huike-trailer\/huiketrailer-website[^>]*)>/g,
    (_match, path) => `<${gatewayBase}/github${path}>`);
}

function jsonResponse(value: unknown, status: number, headers: Headers): Response {
  headers.set('Content-Type', 'application/json; charset=utf-8');
  return new Response(JSON.stringify(value), { status, headers });
}

/** GitHub-compatible, repository-scoped Decap API backed by a server-side GitHub App installation token. */
export async function handleGatewayGitHubApi(
  request: Request,
  url: URL,
  env: GatewayEnv,
): Promise<Response> {
  const origin = request.headers.get('Origin') || '';
  if (!CMS_ORIGINS.has(origin)) return new Response('Origin not allowed', { status: 403, headers: { 'Cache-Control': 'no-store' } });
  const cors = corsHeaders(origin);
  if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors });
  if (!['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE'].includes(request.method)) {
    cors.set('Allow', 'GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS');
    return new Response('Method not allowed', { status: 405, headers: cors });
  }
  if (!env.CMS_DB) return new Response('Employee gateway is not configured', { status: 503, headers: cors });

  const employee = await authenticateGatewayRequest(request, env.CMS_DB) as Employee | null;
  if (!employee) return new Response('Unauthorized', { status: 401, headers: cors });

  const apiPath = url.pathname.slice('/git/github'.length) || '/';
  if (apiPath === '/user' && ['GET', 'HEAD'].includes(request.method)) {
    const idDigest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(employee.id));
    const id = new DataView(idDigest).getUint32(0) & 0x7fffffff;
    return jsonResponse({
      login: employee.username,
      id,
      type: 'User',
      site_admin: false,
      name: employee.username,
      email: null,
      avatar_url: null,
      html_url: 'https://huiketrailer.com/admin/',
    }, 200, cors);
  }
  if (apiPath === '/rate_limit' && request.method === 'GET') {
    // The CMS only uses this as an informational capability probe.
    return jsonResponse({
      resources: { core: { limit: 5000, remaining: 5000, reset: 0, used: 0 }, search: { limit: 30, remaining: 30, reset: 0, used: 0 } },
      rate: { limit: 5000, remaining: 5000, reset: 0, used: 0 },
    }, 200, cors);
  }
  if (!isAllowedRepositoryPath(apiPath)) return new Response('GitHub API path not allowed', { status: 403, headers: cors });
  const contentLength = Number(request.headers.get('Content-Length') || '0');
  if (contentLength > MAX_BODY_BYTES) return new Response('Request body too large', { status: 413, headers: cors });

  let installationToken: string;
  try {
    installationToken = await createInstallationToken(env);
  } catch (error) {
    const message = error instanceof Error ? error.message : 'GitHub App authorization failed';
    const status = message.includes('not configured') ? 503 : 502;
    return new Response(status === 503 ? 'GitHub App credentials are not configured' : 'GitHub App authorization failed', { status, headers: cors });
  }

  const upstreamHeaders = new Headers({
    Authorization: `Bearer ${installationToken}`,
    Accept: request.headers.get('Accept') || 'application/vnd.github+json',
    'X-GitHub-Api-Version': API_VERSION,
    'User-Agent': 'HUIKE-TRAILER-Decap-Gateway',
  });
  for (const name of ['Content-Type', 'If-None-Match', 'If-Modified-Since', 'If-Match', 'If-Unmodified-Since']) {
    const value = request.headers.get(name);
    if (value) upstreamHeaders.set(name, value);
  }
  const init: RequestInit = { method: request.method, headers: upstreamHeaders, redirect: 'manual' };
  if (!['GET', 'HEAD'].includes(request.method)) {
    const body = await request.arrayBuffer();
    if (body.byteLength > MAX_BODY_BYTES) return new Response('Request body too large', { status: 413, headers: cors });
    init.body = body;
  }

  let upstream: Response;
  try {
    upstream = await fetch(`https://api.github.com${apiPath}${url.search}`, init);
  } catch {
    return new Response('GitHub API is temporarily unavailable', { status: 502, headers: cors });
  }
  const responseHeaders = new Headers();
  for (const name of ['Content-Type', 'ETag', 'Last-Modified', 'X-GitHub-Request-Id', 'X-RateLimit-Limit', 'X-RateLimit-Remaining', 'X-RateLimit-Reset']) {
    const value = upstream.headers.get(name);
    if (value) responseHeaders.set(name, value);
  }
  const gatewayBase = `${url.origin}/git`;
  const link = rewriteLinkHeader(upstream.headers.get('Link'), gatewayBase);
  if (link) responseHeaders.set('Link', link);
  cors.forEach((value, key) => responseHeaders.set(key, value));
  responseHeaders.set('Cache-Control', 'no-store');
  return new Response(upstream.body, { status: upstream.status, statusText: upstream.statusText, headers: responseHeaders });
}
