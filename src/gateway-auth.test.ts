import { describe, expect, it, vi } from 'vitest';
import { createPkceChallenge } from './pkce';
import { authenticateGatewayRequest, handleGatewayAuthorize, handleGatewaySettings, handleGatewayToken } from './gateway-auth';

function fakeDb(rows: Record<string, unknown>[]) {
  const calls: { query: string; values: unknown[] }[] = [];
  const db = {
    calls,
    prepare(query: string) {
      return {
        bind(...values: unknown[]) {
          return {
            async first() {
              calls.push({ query, values });
              if (query.includes('FROM cms_oauth_codes')) return rows.find((row) => query.includes('cms_oauth_codes')) || null;
              if (query.includes('FROM cms_users')) return { id: 'u1', username: 'editor1', role: 'editor', is_active: 1 };
              if (query.includes('FROM cms_access_tokens')) return { id: 'u1', username: 'editor1', role: 'editor' };
              return null;
            },
            async run() {
              calls.push({ query, values });
              return { meta: { changes: 1 } };
            },
          };
        },
      };
    },
  };
  return db;
}

describe('employee Git Gateway token exchange', () => {
  it('rejects a wrong Origin', async () => {
    const response = await handleGatewayToken(new Request('https://auth.example/token', {
      method: 'POST',
      headers: { Origin: 'https://evil.example', 'Content-Type': 'application/json' },
      body: '{}',
    }), fakeDb([]) as never);
    expect(response.status).toBe(403);
  });

  it('rejects malformed grant parameters', async () => {
    const response = await handleGatewayToken(new Request('https://auth.example/token', {
      method: 'POST',
      headers: { Origin: 'https://huiketrailer.com', 'Content-Type': 'application/json' },
      body: JSON.stringify({ grant_type: 'password' }),
    }), fakeDb([]) as never);
    expect(response.status).toBe(400);
  });

  it('issues a short-lived opaque access token after code and verifier validation', async () => {
    const verifier = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
    const challenge = await createPkceChallenge(verifier);
    const db = fakeDb([{
      user_id: 'u1', client_id: 'huiketrailer-decap-cms',
      redirect_uri: 'https://huiketrailer.com/admin/',
      code_challenge: challenge, code_challenge_method: 'S256',
      expires_at: Math.floor(Date.now() / 1000) + 300, consumed_at: null,
    }]);
    const code = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';
    const { hashAuthorizationCode } = await import('./pkce');
    const codeHash = await hashAuthorizationCode(code);
    const first = db.prepare('unused').bind();
    void first;
    // Test double resolves the authorization-code row for the hash queried by the handler.
    const response = await handleGatewayToken(new Request('https://auth.example/token', {
      method: 'POST',
      headers: { Origin: 'https://huiketrailer.com', 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        client_id: 'huiketrailer-decap-cms', code, grant_type: 'authorization_code',
        redirect_uri: 'https://huiketrailer.com/admin/', code_verifier: verifier,
      }),
    }), {
      ...db,
      prepare(query: string) {
        const statement = db.prepare(query);
        return {
          bind(...values: unknown[]) {
            const bound = statement.bind(...values);
            if (query.includes('FROM cms_oauth_codes')) {
              return { ...bound, async first() { return { ...db.calls[0], user_id: 'u1', client_id: 'huiketrailer-decap-cms', redirect_uri: 'https://huiketrailer.com/admin/', code_challenge: challenge, code_challenge_method: 'S256', expires_at: Math.floor(Date.now() / 1000) + 300, consumed_at: null }; } };
            }
            return bound;
          },
        };
      },
    } as never);
    expect(response.status).toBe(200);
    const result = await response.json() as Record<string, unknown>;
    expect(result.access_token).toMatch(/^[a-f0-9]{64}$/);
    expect(result.token_type).toBe('Bearer');
    expect(result.expires_in).toBe(900);
    expect(db.calls.some((call) => call.query.includes('INSERT INTO cms_access_tokens'))).toBe(true);
    expect(codeHash).toMatch(/^[a-f0-9]{64}$/);
  });

  it('returns Git Gateway settings only to an authenticated active employee', async () => {
    const db = {
      prepare(query: string) {
        return {
          bind() {
            return { async first() {
              if (query.includes('cms_access_tokens')) return { id: 'u1', username: 'editor1', role: 'editor' };
              return null;
            } };
          },
        };
      },
    };
    const response = await handleGatewaySettings(new Request('https://auth.example/git/settings', {
      headers: { Origin: 'https://huiketrailer.com', Authorization: 'Bearer ' + 'a'.repeat(64) },
    }), db as never);
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ github_enabled: true, roles: ['editor'] });
  });
});

describe('employee PKCE authorization page', () => {
  const verifier = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';

  it('renders the employee login form only for the exact CMS redirect URI', async () => {
    const challenge = await createPkceChallenge(verifier);
    const url = new URL('https://auth.huiketrailer.com/oauth/authorize');
    url.searchParams.set('client_id', 'huiketrailer-decap-cms');
    url.searchParams.set('redirect_uri', 'https://huiketrailer.com/admin/');
    url.searchParams.set('response_type', 'code');
    url.searchParams.set('state', 'state-value-123456');
    url.searchParams.set('code_challenge', challenge);
    url.searchParams.set('code_challenge_method', 'S256');
    const response = await handleGatewayAuthorize(new Request(url), fakeDb([]) as never);
    expect(response.status).toBe(200);
    const html = await response.text();
    expect(html).toContain('HUIKE TRAILER');
    expect(html).toContain('action="/oauth/authorize?');
    expect(html).toContain('name="code_challenge_method" value="S256"');
  });

  it('rejects arbitrary redirect destinations', async () => {
    const challenge = await createPkceChallenge(verifier);
    const url = new URL('https://auth.huiketrailer.com/oauth/authorize');
    url.searchParams.set('client_id', 'huiketrailer-decap-cms');
    url.searchParams.set('redirect_uri', 'https://attacker.example/steal');
    url.searchParams.set('response_type', 'code');
    url.searchParams.set('state', 'state-value-123456');
    url.searchParams.set('code_challenge', challenge);
    url.searchParams.set('code_challenge_method', 'S256');
    const response = await handleGatewayAuthorize(new Request(url), fakeDb([]) as never);
    expect(response.status).toBe(400);
    expect(await response.text()).toBe('Invalid authorization request');
  });

  it('rejects authorization form posts from other origins', async () => {
    const challenge = await createPkceChallenge(verifier);
    const url = new URL('https://auth.huiketrailer.com/oauth/authorize');
    url.searchParams.set('client_id', 'huiketrailer-decap-cms');
    url.searchParams.set('redirect_uri', 'https://huiketrailer.com/admin/');
    url.searchParams.set('response_type', 'code');
    url.searchParams.set('state', 'state-value-123456');
    url.searchParams.set('code_challenge', challenge);
    url.searchParams.set('code_challenge_method', 'S256');
    const response = await handleGatewayAuthorize(new Request(url, {
      method: 'POST',
      headers: { Origin: 'https://evil.example', 'Content-Type': 'application/x-www-form-urlencoded' },
      body: '',
    }), fakeDb([]) as never);
    expect(response.status).toBe(403);
  });
});
