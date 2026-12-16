import { OAuthClient } from './oauth';
import { handleEmployeeAuth } from './employee-auth';
import { handleEmployeeAdmin } from './employee-admin';
import { handleGatewayAuthorize, handleGatewaySettings, handleGatewayToken } from './gateway-auth';
import { handleGatewayGitHubApi } from './gateway-api';

interface Env {
  GITHUB_OAUTH_ID: string;
  GITHUB_OAUTH_SECRET: string;
  GITHUB_REPO_PRIVATE?: string;
  CMS_DB?: D1Database;
  GITHUB_APP_ID?: string;
  GITHUB_APP_INSTALLATION_ID?: string;
  GITHUB_APP_PRIVATE_KEY?: string;
}

function randomHex(bytes: number): string {
  const buf = new Uint8Array(bytes);
  crypto.getRandomValues(buf);
  return Array.from(buf).map((b) => b.toString(16).padStart(2, '0')).join('');
}

const createOAuth = (env: Env) => new OAuthClient({
  id: env.GITHUB_OAUTH_ID,
  secret: env.GITHUB_OAUTH_SECRET,
  target: {
    tokenHost: 'https://github.com',
    tokenPath: '/login/oauth/access_token',
    authorizePath: '/login/oauth/authorize',
  },
});

const callbackUrl = (hostname: string) => `https://${hostname}/callback`;

const handleAuth = async (url: URL, env: Env) => {
  const provider = url.searchParams.get('provider');
  if (provider !== 'github') {
    return new Response('Invalid provider', { status: 400 });
  }

  if (!env.GITHUB_OAUTH_ID || !env.GITHUB_OAUTH_SECRET) {
    return new Response('OAuth credentials are not configured', { status: 500 });
  }

  const repoIsPrivate = env.GITHUB_REPO_PRIVATE !== undefined && env.GITHUB_REPO_PRIVATE !== '0';
  const scope = repoIsPrivate ? 'repo,user' : 'public_repo,user';
  const state = randomHex(16);
  const oauth2 = createOAuth(env);
  const authorizationUri = oauth2.authorizeURL({
    redirect_uri: callbackUrl(url.hostname),
    scope,
    state,
  });

  return new Response(null, {
    status: 302,
    headers: {
      Location: authorizationUri,
      'Set-Cookie': `oauth_state=${state}; Path=/callback; HttpOnly; Secure; SameSite=Lax; Max-Age=300`,
      'Cache-Control': 'no-store',
    },
  });
};

const callbackScriptResponse = (status: string, token = '') => {
  const message = `authorization:github:${status}:${JSON.stringify({ token })}`;
  return new Response(`
<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <title>GitHub authorization</title>
  <script>
    const receiveMessage = () => {
      if (window.opener) {
        window.opener.postMessage(${JSON.stringify(message)}, '*');
      }
      window.removeEventListener('message', receiveMessage, false);
    };
    window.addEventListener('message', receiveMessage, false);
    if (window.opener) {
      window.opener.postMessage('authorizing:github', '*');
    }
  </script>
</head>
<body><p>Authorization complete. You may close this window.</p></body>
</html>`, {
    headers: {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-store',
    },
  });
};

const readCookie = (request: Request, name: string) => {
  const cookieHeader = request.headers.get('Cookie') || '';
  const item = cookieHeader.split(';').map((part) => part.trim()).find((part) => part.startsWith(name + '='));
  return item ? item.slice(name.length + 1) : '';
};

const handleCallback = async (request: Request, url: URL, env: Env) => {
  const provider = url.searchParams.get('provider');
  if (provider && provider !== 'github') {
    return new Response('Invalid provider', { status: 400 });
  }

  const error = url.searchParams.get('error');
  if (error) {
    return callbackScriptResponse('error');
  }

  const code = url.searchParams.get('code');
  if (!code) {
    return new Response('Missing authorization code', { status: 400 });
  }

  const state = url.searchParams.get('state') || '';
  const savedState = readCookie(request, 'oauth_state');
  if (!state || !savedState || state !== savedState) {
    return new Response('OAuth state validation failed. Please close this window and try again.', { status: 400 });
  }

  try {
    const oauth2 = createOAuth(env);
    const accessToken = await oauth2.getToken({
      code,
      redirect_uri: callbackUrl(url.hostname),
    });
    return new Response((await callbackScriptResponse('success', accessToken)).body, {
      headers: {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store',
        'Set-Cookie': 'oauth_state=; Path=/callback; HttpOnly; Secure; SameSite=Lax; Max-Age=0',
      },
    });
  } catch (error) {
    console.error('GitHub OAuth token exchange failed:', error);
    return new Response('GitHub OAuth token exchange failed. Check Worker logs for details.', { status: 502 });
  }
};

// The CMS is served from huiketrailer.com. Proxy its GitHub API traffic through
// this Worker so mainland browsers do not need to contact api.github.com directly.
const CMS_ORIGINS = new Set([
  'https://huiketrailer.com',
  'https://www.huiketrailer.com',
]);

const GITHUB_API_PREFIX = '/github-api';
const GITHUB_API_METHODS = 'GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS';
const GITHUB_API_HEADERS = 'Authorization, Accept, Content-Type, X-GitHub-Api-Version, If-None-Match, If-Modified-Since, If-Match, If-Unmodified-Since, X-Requested-With';
const GITHUB_API_EXPOSE_HEADERS = 'ETag, Link, X-RateLimit-Limit, X-RateLimit-Remaining, X-RateLimit-Reset, X-GitHub-Request-Id';

const corsHeaders = (origin: string) => new Headers({
  'Access-Control-Allow-Origin': origin,
  'Access-Control-Allow-Methods': GITHUB_API_METHODS,
  'Access-Control-Allow-Headers': GITHUB_API_HEADERS,
  'Access-Control-Expose-Headers': GITHUB_API_EXPOSE_HEADERS,
  'Access-Control-Max-Age': '600',
  'Vary': 'Origin',
});

const handleGithubApi = async (request: Request, url: URL) => {
  const origin = request.headers.get('Origin') || '';
  if (!CMS_ORIGINS.has(origin)) {
    return new Response('Origin not allowed', { status: 403 });
  }

  const cors = corsHeaders(origin);
  if (request.method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: cors });
  }

  if (!['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE'].includes(request.method)) {
    return new Response('Method not allowed', { status: 405, headers: cors });
  }

  const apiPath = url.pathname.slice(GITHUB_API_PREFIX.length) || '/';
  const allowedPath =
    apiPath === '/user' ||
    apiPath === '/rate_limit' ||
    /^\/repos\/huike-trailer\/huiketrailer-website(?:\/|$)/.test(apiPath);

  if (!allowedPath || apiPath.split('/').includes('..')) {
    return new Response('GitHub API path not allowed', { status: 403, headers: cors });
  }

  const authorization = request.headers.get('Authorization');
  if (!authorization) {
    return new Response('GitHub authorization token required', { status: 401, headers: cors });
  }

  const headers = new Headers();
  for (const name of [
    'Authorization',
    'Accept',
    'Content-Type',
    'X-GitHub-Api-Version',
    'If-None-Match',
    'If-Modified-Since',
    'If-Match',
    'If-Unmodified-Since',
    'X-Requested-With',
  ]) {
    const value = request.headers.get(name);
    if (value) headers.set(name, value);
  }
  headers.set('User-Agent', 'HUIKE-TRAILER-Decap-CMS');

  const init: RequestInit = {
    method: request.method,
    headers,
    redirect: 'follow',
  };
  if (!['GET', 'HEAD'].includes(request.method)) {
    init.body = await request.arrayBuffer();
  }

  const upstreamUrl = `https://api.github.com${apiPath}${url.search}`;
  const upstream = await fetch(upstreamUrl, init);
  const responseHeaders = new Headers(upstream.headers);
  cors.forEach((value, key) => responseHeaders.set(key, value));
  responseHeaders.set('Cache-Control', 'no-store');

  return new Response(upstream.body, {
    status: upstream.status,
    statusText: upstream.statusText,
    headers: responseHeaders,
  });
};

const EMPLOYEE_AUTH_ORIGINS = new Set([
  'https://huiketrailer.com',
  'https://www.huiketrailer.com',
]);
const EMPLOYEE_AUTH_HEADERS = 'Content-Type, X-Requested-With';

const handleEmployeeAdminRequest = async (request: Request, env: Env, pathname: string): Promise<Response> => {
  const origin = request.headers.get('Origin') || '';
  if (!EMPLOYEE_AUTH_ORIGINS.has(origin)) {
    return new Response('Origin not allowed', { status: 403, headers: { 'Cache-Control': 'no-store' } });
  }
  const headers = new Headers({
    'Access-Control-Allow-Origin': origin,
    'Access-Control-Allow-Credentials': 'true',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': EMPLOYEE_AUTH_HEADERS,
    'Access-Control-Max-Age': '600',
    'Vary': 'Origin',
    'Cache-Control': 'no-store',
  });
  if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers });
  const response = await handleEmployeeAdmin(request, env, pathname);
  const responseHeaders = new Headers(response.headers);
  headers.forEach((value, key) => responseHeaders.set(key, value));
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers: responseHeaders,
  });
};

const handleEmployeeAuthRequest = async (request: Request, env: Env, pathname: string): Promise<Response> => {
  const origin = request.headers.get('Origin') || '';
  if (!EMPLOYEE_AUTH_ORIGINS.has(origin)) {
    return new Response('Origin not allowed', {
      status: 403,
      headers: { 'Cache-Control': 'no-store' },
    });
  }

  const corsHeaders = new Headers({
    'Access-Control-Allow-Origin': origin,
    'Access-Control-Allow-Credentials': 'true',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': EMPLOYEE_AUTH_HEADERS,
    'Access-Control-Max-Age': '600',
    'Vary': 'Origin',
    'Cache-Control': 'no-store',
  });

  if (request.method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: corsHeaders });
  }

  if (!['GET', 'POST'].includes(request.method)) {
    corsHeaders.set('Allow', 'GET, POST, OPTIONS');
    return new Response('Method not allowed', { status: 405, headers: corsHeaders });
  }

  const response = await handleEmployeeAuth(request, env, pathname);
  const headers = new Headers(response.headers);
  corsHeaders.forEach((value, key) => headers.set(key, value));
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
};

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname === '/git/settings') {
      return handleGatewaySettings(request, env.CMS_DB);
    }
    if (url.pathname === '/git/github' || url.pathname.startsWith('/git/github/')) {
      return handleGatewayGitHubApi(request, url, env);
    }
    if (url.pathname === '/oauth/authorize') {
      return handleGatewayAuthorize(request, env.CMS_DB);
    }
    if (url.pathname === '/oauth/token') {
      const origin = request.headers.get('Origin') || '';
      if (!CMS_ORIGINS.has(origin)) return new Response('Origin not allowed', { status: 403, headers: { 'Cache-Control': 'no-store' } });
      const headers = new Headers({
        'Access-Control-Allow-Origin': origin,
        'Access-Control-Allow-Methods': 'POST, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type, X-Requested-With',
        'Access-Control-Max-Age': '600',
        'Vary': 'Origin',
        'Cache-Control': 'no-store',
      });
      if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers });
      const response = await handleGatewayToken(request, env.CMS_DB);
      const responseHeaders = new Headers(response.headers);
      headers.forEach((value, key) => responseHeaders.set(key, value));
      return new Response(response.body, { status: response.status, statusText: response.statusText, headers: responseHeaders });
    }
    if (url.pathname === '/employee-auth/users' || url.pathname.startsWith('/employee-auth/users/')) {
      return handleEmployeeAdminRequest(request, env, url.pathname);
    }
    if (url.pathname.startsWith('/employee-auth/')) {
      return handleEmployeeAuthRequest(request, env, url.pathname);
    }
    if (url.pathname === '/auth') {
      return handleAuth(url, env);
    }
    if (url.pathname === '/callback') {
      return handleCallback(request, url, env);
    }
    if (url.pathname === '/health') {
      return Response.json({
        status: 'ok',
        version: '2026-12-16-oauth-env-diagnostic',
        github_oauth_id_configured: Boolean(env.GITHUB_OAUTH_ID),
        github_oauth_secret_configured: Boolean(env.GITHUB_OAUTH_SECRET),
        private_repo_mode: env.GITHUB_REPO_PRIVATE !== undefined && env.GITHUB_REPO_PRIVATE !== '0',
        github_api_proxy_enabled: true,
      }, { headers: { 'Cache-Control': 'no-store', 'X-Worker-Version': '2026-12-16-oauth-env-diagnostic' } });
    }
    if (url.pathname === GITHUB_API_PREFIX || url.pathname.startsWith(GITHUB_API_PREFIX + '/')) {
      return handleGithubApi(request, url);
    }
    return new Response('Hello 👋', { headers: { 'X-Worker-Version': '2026-12-15-github-api-proxy' } });
  },
};
