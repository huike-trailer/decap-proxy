import { describe, expect, it } from 'vitest';
import { handleEmployeeAdmin } from './employee-admin';

describe('employee administration API', () => {
  it('requires an authenticated administrator session', async () => {
    const db = {
      prepare() {
        return { bind() { return { async first() { return null; }, async all() { return { results: [] }; }, async run() { return { meta: { changes: 1 } }; } }; } };
      },
    };
    const response = await handleEmployeeAdmin(
      new Request('https://auth.huiketrailer.com/employee-auth/users', {
        headers: { Origin: 'https://huiketrailer.com' },
      }),
      { CMS_DB: db as never },
      '/employee-auth/users',
    );
    expect(response.status).toBe(403);
  });

  it('prevents disabling the final active administrator atomically', async () => {
    const statements: string[] = [];
    const db = {
      prepare(query: string) {
        statements.push(query);
        return {
          bind() {
            return {
              async first() {
                if (query.includes('FROM cms_sessions')) return { id: 'admin-1', username: 'owner', role: 'admin' };
                if (query.includes('FROM cms_users WHERE id')) return { id: 'admin-2', username: 'other-admin', role: 'admin', is_active: 1 };
                return null;
              },
              async all() { return { results: [] }; },
              async run() { return { meta: { changes: 0 } }; },
            };
          },
        };
      },
    };
    const response = await handleEmployeeAdmin(
      new Request('https://auth.huiketrailer.com/employee-auth/users/123e4567-e89b-12d3-a456-426614174000/disable', {
        method: 'POST',
        headers: {
          Origin: 'https://huiketrailer.com',
          Cookie: 'cms_session=' + 'a'.repeat(64),
        },
      }),
      { CMS_DB: db as never },
      '/employee-auth/users/123e4567-e89b-12d3-a456-426614174000/disable',
    );
    expect(response.status).toBe(409);
    expect(await response.json()).toMatchObject({ error: 'The final active administrator cannot be disabled' });
    expect(statements.some((query) => query.includes("SELECT COUNT(*) FROM cms_users WHERE role = 'admin' AND is_active = 1") && query.includes('UPDATE cms_users'))).toBe(true);
  });
});
