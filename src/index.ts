import { OAuthClient } from './oauth';

interface Env {
  GITHUB_OAUTH_ID: string;
  GITHUB_OAUTH_SECRET: string;
  GITHUB_REPO_PRIVATE?: string;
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

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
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
      }, { headers: { 'Cache-Control': 'no-store', 'X-Worker-Version': '2026-12-16-oauth-env-diagnostic' } });
    }
    return new Response('Hello 👋', { headers: { 'X-Worker-Version': '2026-12-16-oauth-env-diagnostic' } });
  },
};
