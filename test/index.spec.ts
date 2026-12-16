import { SELF } from 'cloudflare:test';
import { describe, it, expect } from 'vitest';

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
});
