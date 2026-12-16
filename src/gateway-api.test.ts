import { describe, expect, it, vi, afterEach } from 'vitest';
import { handleGatewayGitHubApi } from './gateway-api';

function activeEmployeeDb() {
  return {
    prepare() {
      return {
        bind() {
          return {
            async first() {
              return { id: 'employee-1', username: 'editor.one', role: 'editor' };
            },
          };
        },
      };
    },
  };
}

const request = (path: string, headers: Record<string, string> = {}) =>
  new Request('https://auth.huiketrailer.com/git/github' + path, {
    headers: { Origin: 'https://huiketrailer.com', Authorization: 'Bearer ' + 'a'.repeat(64), ...headers },
  });

describe('repository-scoped GitHub API gateway', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('returns the authenticated employee as the GitHub user without exposing upstream credentials', async () => {
    const response = await handleGatewayGitHubApi(request('/user'), new URL('https://auth.huiketrailer.com/git/github/user'), {
      CMS_DB: activeEmployeeDb() as never,
    });
    expect(response.status).toBe(200);
    expect(await response.json()).toMatchObject({ login: 'editor.one', type: 'User', site_admin: false });
    expect(response.headers.get('Cache-Control')).toBe('no-store');
  });

  it('rejects access to repository administration and workflow areas', async () => {
    const response = await handleGatewayGitHubApi(request('/repos/huike-trailer/huiketrailer-website/actions/workflows'), new URL('https://auth.huiketrailer.com/git/github/repos/huike-trailer/huiketrailer-website/actions/workflows'), {
      CMS_DB: activeEmployeeDb() as never,
    });
    expect(response.status).toBe(403);
  });

  it('rejects percent-encoded paths into blocked administrative areas', async () => {
    const path = '/repos/huike-trailer/huiketrailer-website/%61ctions/workflows';
    const response = await handleGatewayGitHubApi(request(path), new URL('https://auth.huiketrailer.com/git/github' + path), {
      CMS_DB: activeEmployeeDb() as never,
    });
    expect(response.status).toBe(403);
  });

  it('rejects malformed percent-encoding in repository paths', async () => {
    const path = '/repos/huike-trailer/huiketrailer-website/%E0%A4%A';
    const response = await handleGatewayGitHubApi(request(path), new URL('https://auth.huiketrailer.com/git/github' + path), {
      CMS_DB: activeEmployeeDb() as never,
    });
    expect(response.status).toBe(403);
  });

  it('rejects paths outside the configured website repository', async () => {
    const response = await handleGatewayGitHubApi(request('/repos/another-owner/another-repo/contents'), new URL('https://auth.huiketrailer.com/git/github/repos/another-owner/another-repo/contents'), {
      CMS_DB: activeEmployeeDb() as never,
    });
    expect(response.status).toBe(403);
  });

  it('requires an active employee access token before proxying', async () => {
    const response = await handleGatewayGitHubApi(
      new Request('https://auth.huiketrailer.com/git/github/repos/huike-trailer/huiketrailer-website/contents', {
        headers: { Origin: 'https://huiketrailer.com' },
      }),
      new URL('https://auth.huiketrailer.com/git/github/repos/huike-trailer/huiketrailer-website/contents'),
      { CMS_DB: activeEmployeeDb() as never },
    );
    expect(response.status).toBe(401);
  });

  it('fails closed when GitHub App server credentials are absent', async () => {
    const response = await handleGatewayGitHubApi(request('/repos/huike-trailer/huiketrailer-website/contents'), new URL('https://auth.huiketrailer.com/git/github/repos/huike-trailer/huiketrailer-website/contents'), {
      CMS_DB: activeEmployeeDb() as never,
    });
    expect(response.status).toBe(503);
    expect(await response.text()).toContain('credentials are not configured');
  });

  it('does not permit browser origins outside the official site', async () => {
    const response = await handleGatewayGitHubApi(
      new Request('https://auth.huiketrailer.com/git/github/user', {
        headers: { Origin: 'https://attacker.example', Authorization: 'Bearer ' + 'a'.repeat(64) },
      }),
      new URL('https://auth.huiketrailer.com/git/github/user'),
      { CMS_DB: activeEmployeeDb() as never },
    );
    expect(response.status).toBe(403);
  });
});
