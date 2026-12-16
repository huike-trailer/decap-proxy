import { describe, expect, it } from 'vitest';
import worker from './index';

describe('employee administration Worker routes', () => {
  const env = {
    CMS_DB: { prepare() { return { bind() { return { async first() { return null; } }; } }; } },
  };

  it('answers credentialed CORS preflight for the employee management API', async () => {
    const response = await worker.fetch(
      new Request('https://auth.huiketrailer.com/employee-auth/users', {
        method: 'OPTIONS',
        headers: { Origin: 'https://huiketrailer.com' },
      }),
      env as never,
    );
    expect(response.status).toBe(204);
    expect(response.headers.get('Access-Control-Allow-Origin')).toBe('https://huiketrailer.com');
    expect(response.headers.get('Access-Control-Allow-Credentials')).toBe('true');
    expect(response.headers.get('Access-Control-Allow-Methods')).toContain('POST');
  });

  it('routes employee user listing to the administrator API and rejects anonymous requests', async () => {
    const response = await worker.fetch(
      new Request('https://auth.huiketrailer.com/employee-auth/users', {
        headers: { Origin: 'https://huiketrailer.com' },
      }),
      env as never,
    );
    expect(response.status).toBe(403);
    expect(response.headers.get('Access-Control-Allow-Credentials')).toBe('true');
    expect(await response.json()).toMatchObject({ error: 'Administrator authentication required' });
  });

  it('rejects an untrusted browser origin before employee administration', async () => {
    const response = await worker.fetch(
      new Request('https://auth.huiketrailer.com/employee-auth/users', {
        headers: { Origin: 'https://attacker.example' },
      }),
      env as never,
    );
    expect(response.status).toBe(403);
    expect(response.headers.get('Access-Control-Allow-Origin')).toBeNull();
  });
});
