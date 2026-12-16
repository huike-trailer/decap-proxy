import { SELF } from 'cloudflare:test';
import { afterEach, describe, it, expect, vi } from 'vitest';
import worker from '../src/index';

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('GET /', () => {
  it('returns the proxy greeting', async () => {
    const response = await SELF.fetch('https://example.com/');
    expect(response.status).toBe(200);
    expect(await response.text()).toBe('Hello 👋');
  });
});

describe('GET /health', () => {
  it('reports the deployed diagnostic version without exposing secrets', async () => {
    const response = await SELF.fetch('https://example.com/health');
    expect(response.status).toBe(200);
    const health = await response.json() as Record<string, unknown>;
    expect(health.status).toBe('ok');
    expect(health.version).toBe('2026-12-16-oauth-env-diagnostic');
    expect(health).toHaveProperty('github_oauth_id_configured');
    expect(health).toHaveProperty('github_oauth_secret_configured');
    expect(JSON.stringify(health)).not.toContain('secret-value');
  });
});

describe('GitHub API proxy', () => {
  it('rejects requests from origins outside the CMS site', async () => {
    const response = await worker.fetch(
      new Request('https://example.com/github-api/user', {
        headers: { Origin: 'https://attacker.example', Authorization: 'Bearer test-token' },
      }),
      {},
    );
    expect(response.status).toBe(403);
    expect(await response.text()).toBe('Origin not allowed');
  });

  it('rejects GitHub API paths outside the configured website repository', async () => {
    const response = await worker.fetch(
      new Request('https://example.com/github-api/repos/another-owner/another-repo/contents', { headers: { Origin: 'https://huiketrailer.com', Authorization: 'Bearer test-token' } }),
      {},
    );
    expect(response.status).toBe(403);
    expect(await response.text()).toBe('GitHub API path not allowed');
  });
});

describe('GET /auth', () => {
  it('rejects unsupported providers', async () => {
    const response = await SELF.fetch('https://example.com/auth?provider=not-github');
    expect(response.status).toBe(400);
    expect(await response.text()).toBe('Invalid provider');
  });

  it('fails safely when OAuth credentials are not configured', async () => {
    const response = await SELF.fetch('https://example.com/auth?provider=github');
    expect(response.status).toBe(500);
    expect(await response.text()).toBe('OAuth credentials are not configured');
  });

  it('builds a valid GitHub authorization URL with the configured client ID', async () => {
    const env = {
      GITHUB_OAUTH_ID: 'test-client-id',
      GITHUB_OAUTH_SECRET: 'test-client-secret',
      GITHUB_REPO_PRIVATE: '1',
    };
    const response = await worker.fetch(
      new Request('https://example.com/auth?provider=github'),
      env,
    );
    expect(response.status).toBe(302);
    const location = new URL(response.headers.get('Location') || '');
    expect(location.hostname).toBe('github.com');
    expect(location.searchParams.get('client_id')).toBe('test-client-id');
    expect(location.searchParams.get('redirect_uri')).toBe('https://example.com/callback');
    expect(location.searchParams.get('scope')).toBe('repo,user');
    expect(location.searchParams.get('state')).toMatch(/^[a-f0-9]{32}$/);
  });
});

describe('GET /callback', () => {
  it('rejects callbacks without an authorization code', async () => {
    const response = await SELF.fetch('https://example.com/callback');
    expect(response.status).toBe(400);
    expect(await response.text()).toBe('Missing authorization code');
  });

  it('rejects callbacks with a missing or mismatched state cookie', async () => {
    const response = await SELF.fetch('https://example.com/callback?code=test-code&state=not-matched');
    expect(response.status).toBe(400);
    expect(await response.text()).toContain('OAuth state validation failed');
  });

  it('exchanges a valid code and sends the token through the Decap popup handshake', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response(
      JSON.stringify({ access_token: 'test-access-token' }),
      { headers: { 'Content-Type': 'application/json' } },
    )));
    const env = {
      GITHUB_OAUTH_ID: 'test-client-id',
      GITHUB_OAUTH_SECRET: 'test-client-secret',
      GITHUB_REPO_PRIVATE: '1',
    };
    const response = await worker.fetch(
      new Request('https://example.com/callback?code=test-code&state=state123', {
        headers: { Cookie: 'oauth_state=state123' },
      }),
      env,
    );
    expect(response.status).toBe(200);
    const html = await response.text();
    expect(html).toContain('authorizing:github');
    expect(html).toContain('authorization:github:success');
    expect(html).toContain('test-access-token');
  });
});


describe('employee authentication routes', () => {
  it('fails closed when the D1 employee database is not configured', async () => {
    const response = await worker.fetch(
      new Request('https://example.com/employee-auth/me', { headers: { Origin: 'https://huiketrailer.com' } }),
      {},
    );
    expect(response.status).toBe(503);
    expect(await response.json()).toEqual({ error: 'Employee authentication is not configured' });
    expect(response.headers.get('Cache-Control')).toBe('no-store');
  });

  it('rejects employee login from an untrusted origin', async () => {
    const response = await worker.fetch(
      new Request('https://example.com/employee-auth/login', {
        method: 'POST',
        headers: {
          Origin: 'https://attacker.example',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ username: 'staff', password: 'not-a-real-password' }),
      }),
      { CMS_DB: {} as never },
    );
    expect(response.status).toBe(403);
    expect(await response.text()).toBe('Origin not allowed');
  });

  it('rejects non-JSON login requests', async () => {
    const response = await worker.fetch(
      new Request('https://example.com/employee-auth/login', {
        method: 'POST',
        headers: {
          Origin: 'https://huiketrailer.com',
          'Content-Type': 'text/plain',
        },
        body: 'username=staff',
      }),
      { CMS_DB: {} as never },
    );
    expect(response.status).toBe(415);
  });
});


describe('employee login throttling', () => {
  const loginRequest = () => new Request('https://auth.huiketrailer.com/employee-auth/login', {
    method: 'POST',
    headers: {
      Origin: 'https://huiketrailer.com',
      'Content-Type': 'application/json',
      'CF-Connecting-IP': '203.0.113.10',
    },
    body: JSON.stringify({ username: 'unknown-staff', password: 'not-a-real-password' }),
  });

  it('returns 429 when the username and source IP have reached the attempt limit', async () => {
    const queries: string[] = [];
    const db = {
      prepare(query: string) {
        queries.push(query);
        return {
          bind() {
            return {
              async first() {
                return { attempt_count: 8, blocked_until: Math.floor(Date.now() / 1000) + 900 };
              },
              async run() { return {}; },
            };
          },
        };
      },
    };
    const response = await worker.fetch(loginRequest(), { CMS_DB: db as never });
    expect(response.status).toBe(429);
    expect(response.headers.get('Retry-After')).toBeTruthy();
    expect(queries).toHaveLength(2);
    expect(queries.every((query) => query.includes('INSERT INTO cms_login_attempts'))).toBe(true);
    expect(queries.every((query) => query.includes('RETURNING attempt_count, blocked_until'))).toBe(true);
  });

  it('uses the same password verification path for an unknown username', async () => {
    const queries: string[] = [];
    const db = {
      prepare(query: string) {
        queries.push(query);
        return {
          bind() {
            return {
              async first() {
                if (query.includes('INSERT INTO cms_login_attempts')) {
                  return { attempt_count: 1, blocked_until: null };
                }
                if (query.includes('FROM cms_users')) return null;
                return null;
              },
              async run() { return {}; },
            };
          },
        };
      },
    };
    const response = await worker.fetch(loginRequest(), { CMS_DB: db as never });
    expect(response.status).toBe(401);
    expect(await response.json()).toEqual({ error: 'Invalid username or password' });
    expect(queries.some((query) => query.includes('INSERT INTO cms_login_attempts'))).toBe(true);
    expect(queries.some((query) => query.includes('FROM cms_users'))).toBe(true);
    expect(queries.some((query) => query.includes('UPDATE cms_users SET failed_login_count'))).toBe(false);
  });
});


describe('employee authentication CORS', () => {
  it('supports credentialed preflight requests from the CMS origin', async () => {
    const response = await worker.fetch(
      new Request('https://auth.huiketrailer.com/employee-auth/me', {
        method: 'OPTIONS',
        headers: {
          Origin: 'https://huiketrailer.com',
          'Access-Control-Request-Method': 'GET',
          'Access-Control-Request-Headers': 'content-type',
        },
      }),
      {},
    );
    expect(response.status).toBe(204);
    expect(response.headers.get('Access-Control-Allow-Origin')).toBe('https://huiketrailer.com');
    expect(response.headers.get('Access-Control-Allow-Credentials')).toBe('true');
    expect(response.headers.get('Vary')).toBe('Origin');
  });

  it('does not allow credentialed CORS from an untrusted origin', async () => {
    const response = await worker.fetch(
      new Request('https://auth.huiketrailer.com/employee-auth/me', {
        method: 'OPTIONS',
        headers: { Origin: 'https://attacker.example' },
      }),
      {},
    );
    expect(response.status).toBe(403);
    expect(response.headers.get('Access-Control-Allow-Credentials')).toBeNull();
  });
});


describe('employee Git Gateway token endpoint', () => {
  it('supports a restricted preflight request from the CMS origin', async () => {
    const response = await worker.fetch(
      new Request('https://auth.huiketrailer.com/oauth/token', {
        method: 'OPTIONS',
        headers: { Origin: 'https://huiketrailer.com' },
      }),
      {},
    );
    expect(response.status).toBe(204);
    expect(response.headers.get('Access-Control-Allow-Origin')).toBe('https://huiketrailer.com');
    expect(response.headers.get('Access-Control-Allow-Methods')).toBe('POST, OPTIONS');
  });

  it('rejects token exchange requests from untrusted origins', async () => {
    const response = await worker.fetch(
      new Request('https://auth.huiketrailer.com/oauth/token', {
        method: 'POST',
        headers: { Origin: 'https://attacker.example', 'Content-Type': 'application/json' },
        body: '{}',
      }),
      {},
    );
    expect(response.status).toBe(403);
    expect(await response.text()).toBe('Origin not allowed');
  });

  it('fails closed until the employee D1 database is configured', async () => {
    const response = await worker.fetch(
      new Request('https://auth.huiketrailer.com/oauth/token', {
        method: 'POST',
        headers: { Origin: 'https://huiketrailer.com', 'Content-Type': 'application/json' },
        body: JSON.stringify({ grant_type: 'authorization_code' }),
      }),
      {},
    );
    expect(response.status).toBe(503);
    expect(response.headers.get('Access-Control-Allow-Origin')).toBe('https://huiketrailer.com');
  });
});


describe('employee Git Gateway routes', () => {
  const bearer = 'Bearer ' + 'b'.repeat(64);
  const employeeDb = {
    prepare(query: string) {
      return {
        bind() {
          return {
            async first() {
              if (query.includes('cms_access_tokens')) return { id: 'employee-1', username: 'editor.one', role: 'editor' };
              return null;
            },
          };
        },
      };
    },
  };

  it('serves Git Gateway settings to an active employee', async () => {
    const response = await worker.fetch(
      new Request('https://auth.huiketrailer.com/git/settings', {
        headers: { Origin: 'https://huiketrailer.com', Authorization: bearer },
      }),
      { CMS_DB: employeeDb as never },
    );
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ github_enabled: true, roles: ['editor'] });
  });

  it('routes GitHub API requests through the employee gateway and fails closed without App secrets', async () => {
    const response = await worker.fetch(
      new Request('https://auth.huiketrailer.com/git/github/repos/huike-trailer/huiketrailer-website/contents', {
        headers: { Origin: 'https://huiketrailer.com', Authorization: bearer },
      }),
      { CMS_DB: employeeDb as never },
    );
    expect(response.status).toBe(503);
    expect(await response.text()).toContain('GitHub App credentials are not configured');
  });
});
