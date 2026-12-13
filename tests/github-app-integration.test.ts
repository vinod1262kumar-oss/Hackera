import crypto from 'node:crypto';
import type { AddressInfo } from 'node:net';
import http from 'node:http';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('firebase-admin/app', () => ({
  getApps: () => [{}],
  getApp: () => ({}),
  initializeApp: () => ({}),
}));

vi.mock('firebase-admin/auth', () => ({
  getAuth: () => ({
    verifyIdToken: async (token: string) => {
      if (token.startsWith('valid-user-')) {
        const uid = token.slice('valid-user-'.length);
        return {
          uid,
          email: `${uid}@example.com`,
          email_verified: true,
          name: `Test User ${uid}`,
        };
      }
      throw new Error('Invalid token');
    },
  }),
}));

import { createApp } from '../server.ts';
import {
  createInstallationAccessToken,
  generateAppJwt,
  getGithubAppConfig,
  getSanitizedIntegrationStatus,
  getValidGithubAccessToken,
  listAuthorizedRepositories,
  validateGithubAppClientId,
  validateGithubAppSlug,
  verifyAndLinkGithubInstallation,
} from '../server/credential-manager.ts';

const ENV_KEYS = [
  'APP_URL',
  'GITHUB_APP_ID',
  'GITHUB_APP_PRIVATE_KEY',
  'GITHUB_APP_CLIENT_ID',
  'GITHUB_APP_CLIENT_SECRET',
  'GITHUB_APP_SLUG',
  'GITHUB_CLIENT_ID',
  'GITHUB_CLIENT_SECRET',
] as const;

describe('GitHub App Installation, JWT Auth, Callback & Pagination Suite', () => {
  const savedEnv: Record<string, string | undefined> = {};
  const originalFetch = globalThis.fetch;
  let server: http.Server | null = null;
  let baseUrl = '';

  beforeEach(async () => {
    for (const k of ENV_KEYS) {
      savedEnv[k] = process.env[k];
      delete process.env[k];
    }
    process.env['APP_URL'] = 'https://hackera.example.run.app';
  });

  afterEach(async () => {
    globalThis.fetch = originalFetch;
    for (const k of ENV_KEYS) {
      if (savedEnv[k] === undefined) {
        delete process.env[k];
      } else {
        process.env[k] = savedEnv[k];
      }
    }
    if (server) {
      await new Promise<void>((resolve) => server!.close(() => resolve()));
      server = null;
    }
  });

  async function startTestServer() {
    const app = createApp();
    server = http.createServer(app);
    await new Promise<void>((resolve) => server!.listen(0, '127.0.0.1', resolve));
    const addr = server.address() as AddressInfo;
    baseUrl = `http://127.0.0.1:${addr.port}`;
  }

  function mockGithubFetch(
    handler: (url: string, init?: RequestInit) => Promise<Response> | Response,
  ) {
    globalThis.fetch = vi.fn().mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const urlStr = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (urlStr.startsWith('http://127.0.0.1:')) {
        return originalFetch(input, init);
      }
      return handler(urlStr, init);
    });
  }

  it('validates GITHUB_APP_SLUG and rejects display names like "Hackera v2"', () => {
    expect(validateGithubAppSlug('hackera-v2')).toEqual({
      valid: true,
      slug: 'hackera-v2',
      error: null,
    });

    const invalidSpace = validateGithubAppSlug('Hackera v2');
    expect(invalidSpace.valid).toBe(false);
    expect(invalidSpace.slug).toBeNull();
    expect(invalidSpace.error).toContain('URL slug');

    const invalidDashes = validateGithubAppSlug('--bad--');
    expect(invalidDashes.valid).toBe(false);

    process.env['GITHUB_APP_SLUG'] = 'Hackera v2';
    const cfg = getGithubAppConfig();
    expect(cfg.appSlugValid).toBe(false);
    expect(cfg.appSlug).toBeNull();
    expect(cfg.appSlugError).toContain('Hackera v2');
  });

  it('rejects invalid GITHUB_APP_SLUG and Client ID placed in GITHUB_APP_ID on connect/start', async () => {
    await startTestServer();
    const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const pemKey = privateKey.export({ type: 'pkcs1', format: 'pem' }).toString();

    process.env['GITHUB_APP_ID'] = '98765';
    process.env['GITHUB_APP_PRIVATE_KEY'] = pemKey;
    process.env['GITHUB_APP_SLUG'] = 'Hackera v2';

    const slugRes = await originalFetch(`${baseUrl}/api/integrations/github/connect/start`, {
      method: 'POST',
      headers: {
        Authorization: 'Bearer valid-user-u_slug_err',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ scopeMode: 'full' }),
    });
    expect(slugRes.status).toBe(400);
    const slugBody = (await slugRes.json()) as { invalidAppSlug?: boolean; error?: string };
    expect(slugBody.invalidAppSlug).toBe(true);
    expect(slugBody.error).toContain('URL slug');

    process.env['GITHUB_APP_SLUG'] = 'hackera-v2';
    process.env['GITHUB_APP_ID'] = 'Iv1.abc123def456';
    const appIdRes = await originalFetch(`${baseUrl}/api/integrations/github/connect/start`, {
      method: 'POST',
      headers: {
        Authorization: 'Bearer valid-user-u_appid_err',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ scopeMode: 'full' }),
    });
    expect(appIdRes.status).toBe(400);
    const appIdBody = (await appIdRes.json()) as { error?: string };
    expect(appIdBody.error).toContain('Client ID');
  });

  it('returns installUrl in GitHub App mode and authorizeUrl in OAuth fallback mode', async () => {
    await startTestServer();
    const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const pemKey = privateKey.export({ type: 'pkcs1', format: 'pem' }).toString();

    // GitHub App mode
    process.env['GITHUB_APP_ID'] = '123456';
    process.env['GITHUB_APP_PRIVATE_KEY'] = pemKey;
    process.env['GITHUB_APP_SLUG'] = 'hackera-v2';
    process.env['GITHUB_APP_CLIENT_ID'] = 'Iv1.appclient';
    process.env['GITHUB_APP_CLIENT_SECRET'] = 'appsecret';

    const appStartRes = await originalFetch(`${baseUrl}/api/integrations/github/connect/start`, {
      method: 'POST',
      headers: {
        Authorization: 'Bearer valid-user-u_app_mode',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ scopeMode: 'full' }),
    });
    expect(appStartRes.status).toBe(200);
    const appStartBody = (await appStartRes.json()) as {
      provider: string;
      installUrl: string | null;
      authorizeUrl: string | null;
      callbackUrl: string;
    };
    expect(appStartBody.provider).toBe('github_app');
    expect(appStartBody.installUrl).toMatch(/^https:\/\/github\.com\/apps\/hackera-v2\/installations\/new\?state=/);
    expect(appStartBody.authorizeUrl).toMatch(/^https:\/\/github\.com\/login\/oauth\/authorize\?/);
    expect(appStartBody.callbackUrl).toBe('https://hackera.example.run.app/api/integrations/github/callback');

    // OAuth fallback mode when GitHub App env vars are cleared
    delete process.env['GITHUB_APP_ID'];
    delete process.env['GITHUB_APP_PRIVATE_KEY'];
    delete process.env['GITHUB_APP_SLUG'];
    delete process.env['GITHUB_APP_CLIENT_ID'];
    delete process.env['GITHUB_APP_CLIENT_SECRET'];
    process.env['GITHUB_CLIENT_ID'] = 'oauth_client_123';
    process.env['GITHUB_CLIENT_SECRET'] = 'oauth_secret_123';

    const oauthStartRes = await originalFetch(`${baseUrl}/api/integrations/github/connect/start`, {
      method: 'POST',
      headers: {
        Authorization: 'Bearer valid-user-u_oauth_mode',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ scopeMode: 'full' }),
    });
    expect(oauthStartRes.status).toBe(200);
    const oauthStartBody = (await oauthStartRes.json()) as {
      provider: string;
      installUrl: string | null;
      authorizeUrl: string | null;
    };
    expect(oauthStartBody.provider).toBe('github_oauth');
    expect(oauthStartBody.installUrl).toBeNull();
    expect(oauthStartBody.authorizeUrl).toContain('client_id=oauth_client_123');
    expect(oauthStartBody.authorizeUrl).toContain('scope=read%3Auser+repo');
  });

  it('signs valid RS256 App JWT and creates installation access tokens cleanly', async () => {
    const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const pemKey = privateKey.export({ type: 'pkcs1', format: 'pem' }).toString();

    const jwt = generateAppJwt('778899', pemKey);
    const parts = jwt.split('.');
    expect(parts).toHaveLength(3);
    const header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
    const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
    expect(header).toEqual({ alg: 'RS256', typ: 'JWT' });
    expect(payload.iss).toBe('778899');
    expect(payload.exp - payload.iat).toBe(660);

    const verifier = crypto.createVerify('RSA-SHA256');
    verifier.update(`${parts[0]}.${parts[1]}`);
    expect(verifier.verify(publicKey, Buffer.from(parts[2], 'base64url'))).toBe(true);

    process.env['GITHUB_APP_ID'] = '778899';
    process.env['GITHUB_APP_PRIVATE_KEY'] = pemKey;

    let capturedAuth = '';
    mockGithubFetch(async (url, init) => {
      if (url.includes('/app/installations/445566/access_tokens')) {
        capturedAuth = String((init?.headers as Record<string, string>)['Authorization'] || '');
        return new Response(
          JSON.stringify({
            token: 'ghs_inst_access_token_xyz',
            expires_at: '2026-12-14T00:00:00Z',
            permissions: { contents: 'write', pull_requests: 'write', metadata: 'read' },
          }),
          { status: 201, headers: { 'Content-Type': 'application/json' } },
        );
      }
      return new Response('{}', { status: 404 });
    });

    const tokenRes = await createInstallationAccessToken('445566');
    expect(capturedAuth.startsWith('Bearer ')).toBe(true);
    expect(tokenRes.token).toBe('ghs_inst_access_token_xyz');
    expect(tokenRes.permissions.contents).toBe('write');
  });

  it('handles full installation callback, mobile redirect URL, cookie-bound setup_action=update, and request status', async () => {
    await startTestServer();
    const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const pemKey = privateKey.export({ type: 'pkcs1', format: 'pem' }).toString();

    process.env['GITHUB_APP_ID'] = '332211';
    process.env['GITHUB_APP_PRIVATE_KEY'] = pemKey;
    process.env['GITHUB_APP_SLUG'] = 'hackera-v2';

    const startRes = await originalFetch(`${baseUrl}/api/integrations/github/connect/start`, {
      method: 'POST',
      headers: {
        Authorization: 'Bearer valid-user-u_callback_flow',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ scopeMode: 'full' }),
    });
    expect(startRes.status).toBe(200);
    const setCookieHeader = startRes.headers.get('set-cookie') || '';
    const bindCookie = setCookieHeader.split(';')[0];
    expect(bindCookie).toContain('hackera_gh_install_uid=');
    const { installUrl } = (await startRes.json()) as { installUrl: string };
    const stateParam = new URL(installUrl).searchParams.get('state') || '';
    expect(stateParam.length).toBeGreaterThan(10);

    mockGithubFetch(async (url) => {
      if (url.endsWith('/app/installations/555777')) {
        return new Response(
          JSON.stringify({
            id: 555777,
            app_slug: 'hackera-v2',
            account: { login: 'octo-org', name: 'Octo Org', avatar_url: 'https://example.com/o.png' },
            permissions: { contents: 'write', pull_requests: 'write', metadata: 'read' },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.endsWith('/app/installations/555777/access_tokens')) {
        return new Response(
          JSON.stringify({
            token: 'ghs_fresh_token_555777',
            expires_at: new Date(Date.now() + 3600_000).toISOString(),
            permissions: { contents: 'write', pull_requests: 'write', metadata: 'read' },
          }),
          { status: 201, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.includes('/installation/repositories')) {
        return new Response(
          JSON.stringify({
            total_count: 1,
            repositories: [
              {
                id: 701,
                full_name: 'octo-org/core-api',
                name: 'core-api',
                owner: { login: 'octo-org' },
                private: true,
                default_branch: 'main',
                language: 'TypeScript',
                updated_at: '2026-12-13T00:00:00Z',
                html_url: 'https://github.com/octo-org/core-api',
                permissions: { push: true, pull: true, admin: false },
              },
            ],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      return new Response('{}', { status: 404 });
    });

    // 1. Direct install callback with state (also verifies mobile redirect link in HTML)
    const cbRes = await originalFetch(
      `${baseUrl}/api/integrations/github/callback?installation_id=555777&setup_action=install&state=${encodeURIComponent(stateParam)}`,
    );
    expect(cbRes.status).toBe(200);
    const html = await cbRes.text();
    expect(html).toContain('GITHUB_APP_INSTALLATION_RESULT');
    expect(html).toContain('/?integration=github&status=connected&setup_action=install');
    expect(html).toContain('@octo-org');

    // 2. setup_action=update without state, using signed binding cookie (reconnect/configure flow)
    const updateRes = await originalFetch(
      `${baseUrl}/api/integrations/github/callback?installation_id=555777&setup_action=update`,
      { headers: { Cookie: bindCookie } },
    );
    expect(updateRes.status).toBe(200);
    const updateHtml = await updateRes.text();
    expect(updateHtml).toContain('setup_action=update');

    // 3. Verify connected status via API (also refreshes bind cookie)
    const statusRes = await originalFetch(`${baseUrl}/api/integrations/github/status`, {
      headers: { Authorization: 'Bearer valid-user-u_callback_flow' },
    });
    expect(statusRes.status).toBe(200);
    const statusBody = (await statusRes.json()) as {
      integration: { state: string; installationId: string; canCreatePullRequests: boolean };
    };
    expect(statusBody.integration.state).toBe('connected');
    expect(statusBody.integration.installationId).toBe('555777');
    expect(statusBody.integration.canCreatePullRequests).toBe(true);

    // 4. setup_action=request without installation_id returns clean approval-requested page
    const reqRes = await originalFetch(
      `${baseUrl}/api/integrations/github/callback?setup_action=request`,
    );
    expect(reqRes.status).toBe(200);
    expect(await reqRes.text()).toContain('/?integration=github&status=requested');

    // 5. Invalid non-numeric installation_id is rejected
    const badIdRes = await originalFetch(
      `${baseUrl}/api/integrations/github/callback?installation_id=bad_id&state=${encodeURIComponent(stateParam)}`,
    );
    expect(badIdRes.status).toBe(400);
    expect(await badIdRes.text()).toContain('Invalid Installation ID');

    // 6. Unbound callback without state or cookie is rejected (no cross-user guessing!)
    const unboundRes = await originalFetch(
      `${baseUrl}/api/integrations/github/callback?installation_id=555777&setup_action=install`,
    );
    expect(unboundRes.status).toBe(400);
    expect(await unboundRes.text()).toContain('authenticated HACKERA user session');
  });

  it('paginates repositories via Link header and auto-renews expiring installation tokens', async () => {
    const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const pemKey = privateKey.export({ type: 'pkcs1', format: 'pem' }).toString();

    process.env['GITHUB_APP_ID'] = '661122';
    process.env['GITHUB_APP_PRIVATE_KEY'] = pemKey;
    process.env['GITHUB_APP_SLUG'] = 'hackera-v2';

    let tokenCallCount = 0;
    mockGithubFetch(async (url) => {
      if (url.endsWith('/app/installations/889900')) {
        return new Response(
          JSON.stringify({
            id: 889900,
            app_slug: 'hackera-v2',
            account: { login: 'paginated-owner', avatar_url: 'https://example.com/p.png' },
            permissions: { contents: 'write', pull_requests: 'write', metadata: 'read' },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.endsWith('/app/installations/889900/access_tokens')) {
        tokenCallCount += 1;
        // First token expires immediately (within 120s window) so getValidGithubAccessToken auto-renews it!
        const expiresAt =
          tokenCallCount === 1
            ? new Date(Date.now() + 30_000).toISOString()
            : new Date(Date.now() + 3600_000).toISOString();
        return new Response(
          JSON.stringify({
            token: `ghs_token_v${tokenCallCount}`,
            expires_at: expiresAt,
            permissions: { contents: 'write', pull_requests: 'write', metadata: 'read' },
          }),
          { status: 201, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url === 'https://api.github.com/installation/repositories?per_page=100') {
        return new Response(
          JSON.stringify({
            repositories: [
              {
                id: 1,
                full_name: 'paginated-owner/repo-page-1',
                name: 'repo-page-1',
                owner: { login: 'paginated-owner' },
                private: true,
                default_branch: 'main',
                language: 'TypeScript',
                updated_at: '2026-12-13T00:00:00Z',
                html_url: 'https://github.com/paginated-owner/repo-page-1',
                permissions: { push: true, pull: true },
              },
            ],
          }),
          {
            status: 200,
            headers: {
              'Content-Type': 'application/json',
              Link: '<https://api.github.com/installation/repositories?per_page=100&page=2>; rel="next"',
            },
          },
        );
      }
      if (url === 'https://api.github.com/installation/repositories?per_page=100&page=2') {
        return new Response(
          JSON.stringify({
            repositories: [
              {
                id: 2,
                full_name: 'paginated-owner/repo-page-2',
                name: 'repo-page-2',
                owner: { login: 'paginated-owner' },
                private: false,
                default_branch: 'main',
                language: 'Python',
                updated_at: '2026-12-13T00:00:00Z',
                html_url: 'https://github.com/paginated-owner/repo-page-2',
                permissions: { push: true, pull: true },
              },
            ],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      return new Response('{}', { status: 404 });
    });

    const uid = 'u_paginated_renew_1';
    const linked = await verifyAndLinkGithubInstallation({
      installationId: '889900',
      uid,
    });
    expect(linked.repoCount).toBe(2);
    expect(linked.repositories.map((r) => r.fullName)).toEqual([
      'paginated-owner/repo-page-1',
      'paginated-owner/repo-page-2',
    ]);

    // Auto-renewal of expiring GitHub App installation token without refresh token
    const renewed = await getValidGithubAccessToken(uid);
    expect(renewed.token).toBe('ghs_token_v2');
    expect(renewed.canCreatePullRequests).toBe(true);

    // listAuthorizedRepositories retrieves both pages cleanly
    const repoList = await listAuthorizedRepositories(uid);
    expect(repoList.repositories).toHaveLength(2);
    expect(repoList.state).toBe('connected');

    const status = await getSanitizedIntegrationStatus(uid);
    expect(status.state).toBe('connected');
  });

  it('resolves custom production origin (hackera.ai.studio) from forwarded headers while preserving APP_URL for loopback', async () => {
    await startTestServer();
    const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const pemKey = privateKey.export({ type: 'pkcs1', format: 'pem' }).toString();

    process.env['APP_URL'] = 'https://ais-pre-preview.run.app';
    process.env['GITHUB_APP_ID'] = '123456';
    process.env['GITHUB_APP_PRIVATE_KEY'] = pemKey;
    process.env['GITHUB_APP_SLUG'] = 'hackera-v2';
    process.env['GITHUB_APP_CLIENT_ID'] = 'Iv1.appclient';
    process.env['GITHUB_APP_CLIENT_SECRET'] = 'appsecret';

    const customDomainRes = await originalFetch(`${baseUrl}/api/integrations/github/connect/start`, {
      method: 'POST',
      headers: {
        Authorization: 'Bearer valid-user-u_custom_domain',
        'Content-Type': 'application/json',
        'x-forwarded-host': 'hackera.ai.studio',
        'x-forwarded-proto': 'https',
      },
      body: JSON.stringify({ scopeMode: 'full' }),
    });
    expect(customDomainRes.status).toBe(200);
    const body = (await customDomainRes.json()) as {
      callbackUrl: string;
      authorizeUrl: string | null;
    };
    expect(body.callbackUrl).toBe('https://hackera.ai.studio/api/integrations/github/callback');
    expect(body.authorizeUrl).toContain(
      encodeURIComponent('https://hackera.ai.studio/api/integrations/github/callback'),
    );

    const capsRes = await originalFetch(`${baseUrl}/api/system/capabilities`, {
      headers: {
        Authorization: 'Bearer valid-user-u_custom_domain',
        'x-forwarded-host': 'hackera.ai.studio',
        'x-forwarded-proto': 'https',
      },
    });
    expect(capsRes.status).toBe(200);
    const caps = (await capsRes.json()) as {
      githubAppCallbackUrl: string;
      githubAppOAuthConfigured: boolean;
    };
    expect(caps.githubAppCallbackUrl).toBe('https://hackera.ai.studio/api/integrations/github/callback');
    expect(caps.githubAppOAuthConfigured).toBe(true);
  });

  it('resets transient connecting state via POST /api/integrations/github/connect/cancel and marks callback failures cleanly', async () => {
    await startTestServer();
    const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const pemKey = privateKey.export({ type: 'pkcs1', format: 'pem' }).toString();

    process.env['GITHUB_APP_ID'] = '112233';
    process.env['GITHUB_APP_PRIVATE_KEY'] = pemKey;
    process.env['GITHUB_APP_SLUG'] = 'hackera-v2';

    const uid = 'u_cancel_connecting';
    const startRes = await originalFetch(`${baseUrl}/api/integrations/github/connect/start`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer valid-user-${uid}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ scopeMode: 'full' }),
    });
    expect(startRes.status).toBe(200);
    const { installUrl } = (await startRes.json()) as { installUrl: string };
    const stateParam = new URL(installUrl).searchParams.get('state') || '';

    const beforeCancel = await originalFetch(`${baseUrl}/api/integrations/github/status`, {
      headers: { Authorization: `Bearer valid-user-${uid}` },
    });
    expect(((await beforeCancel.json()) as { integration: { state: string } }).integration.state).toBe(
      'connecting',
    );

    // Simulate user closing popup before GitHub redirects back -> cancel resets connecting state
    const cancelRes = await originalFetch(`${baseUrl}/api/integrations/github/connect/cancel`, {
      method: 'POST',
      headers: { Authorization: `Bearer valid-user-${uid}` },
    });
    expect(cancelRes.status).toBe(200);
    expect(((await cancelRes.json()) as { integration: { state: string } }).integration.state).toBe(
      'not_connected',
    );

    // Start again, then fail installation token minting -> state must become connection_failed, never stuck on connecting
    await originalFetch(`${baseUrl}/api/integrations/github/connect/start`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer valid-user-${uid}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ scopeMode: 'full' }),
    });

    mockGithubFetch(async (url) => {
      if (url.endsWith('/app/installations/998877')) {
        return new Response(
          JSON.stringify({
            id: 998877,
            app_slug: 'hackera-v2',
            account: { login: 'octo-fail' },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.endsWith('/app/installations/998877/access_tokens')) {
        return new Response('Forbidden', { status: 403 });
      }
      return new Response('{}', { status: 404 });
    });

    const failedCb = await originalFetch(
      `${baseUrl}/api/integrations/github/callback?installation_id=998877&setup_action=install&state=${encodeURIComponent(stateParam)}`,
    );
    expect(failedCb.status).toBe(400);

    const afterFailure = await originalFetch(`${baseUrl}/api/integrations/github/status`, {
      headers: { Authorization: `Bearer valid-user-${uid}` },
    });
    const afterFailureBody = (await afterFailure.json()) as {
      integration: { state: string; lastError: string | null };
    };
    expect(afterFailureBody.integration.state).toBe('connection_failed');
    expect(afterFailureBody.integration.lastError).toContain('access token');
  });

  it('discovers an already-installed GitHub App via OAuth code callback and links installation access token', async () => {
    await startTestServer();
    const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const pemKey = privateKey.export({ type: 'pkcs1', format: 'pem' }).toString();

    process.env['GITHUB_APP_ID'] = '445566';
    process.env['GITHUB_APP_PRIVATE_KEY'] = pemKey;
    process.env['GITHUB_APP_SLUG'] = 'hackera-v2';
    process.env['GITHUB_APP_CLIENT_ID'] = 'Iv1.existingclient';
    process.env['GITHUB_APP_CLIENT_SECRET'] = 'existingsecret';

    const uid = 'u_existing_app_oauth';
    const startRes = await originalFetch(`${baseUrl}/api/integrations/github/connect/start`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer valid-user-${uid}`,
        'Content-Type': 'application/json',
        'x-forwarded-host': 'hackera.ai.studio',
        'x-forwarded-proto': 'https',
      },
      body: JSON.stringify({ scopeMode: 'full' }),
    });
    expect(startRes.status).toBe(200);
    const { authorizeUrl } = (await startRes.json()) as { authorizeUrl: string };
    const stateParam = new URL(authorizeUrl).searchParams.get('state') || '';

    let mintedInstToken = false;
    mockGithubFetch(async (url) => {
      if (url === 'https://github.com/login/oauth/access_token') {
        return new Response(
          JSON.stringify({
            access_token: 'ghu_user_existing_token',
            expires_in: 28800,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url === 'https://api.github.com/user') {
        return new Response(
          JSON.stringify({ login: 'dev-owner', name: 'Dev Owner', avatar_url: 'https://example.com/u.png' }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.startsWith('https://api.github.com/user/installations?')) {
        return new Response(
          JSON.stringify({
            installations: [
              {
                id: 777666,
                app_slug: 'hackera-v2',
                permissions: { contents: 'write', pull_requests: 'write', metadata: 'read' },
                account: { login: 'dev-owner', avatar_url: 'https://example.com/u.png' },
              },
            ],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.startsWith('https://api.github.com/user/installations/777666/repositories')) {
        return new Response(
          JSON.stringify({
            repositories: [
              {
                id: 901,
                full_name: 'dev-owner/hackera-target',
                name: 'hackera-target',
                owner: { login: 'dev-owner' },
                private: true,
                default_branch: 'main',
                language: 'TypeScript',
                updated_at: '2026-12-13T00:00:00Z',
                html_url: 'https://github.com/dev-owner/hackera-target',
                permissions: { push: true, pull: true },
              },
            ],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url === 'https://api.github.com/app/installations/777666') {
        return new Response(
          JSON.stringify({
            id: 777666,
            app_slug: 'hackera-v2',
            account: { login: 'dev-owner', avatar_url: 'https://example.com/u.png' },
            permissions: { contents: 'write', pull_requests: 'write', metadata: 'read' },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url === 'https://api.github.com/app/installations/777666/access_tokens') {
        mintedInstToken = true;
        return new Response(
          JSON.stringify({
            token: 'ghs_verified_inst_token_777666',
            expires_at: new Date(Date.now() + 3600_000).toISOString(),
            permissions: { contents: 'write', pull_requests: 'write', metadata: 'read' },
          }),
          { status: 201, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.startsWith('https://api.github.com/installation/repositories')) {
        return new Response(
          JSON.stringify({
            repositories: [
              {
                id: 901,
                full_name: 'dev-owner/hackera-target',
                name: 'hackera-target',
                owner: { login: 'dev-owner' },
                private: true,
                default_branch: 'main',
                language: 'TypeScript',
                updated_at: '2026-12-13T00:00:00Z',
                html_url: 'https://github.com/dev-owner/hackera-target',
                permissions: { push: true, pull: true },
              },
            ],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      return new Response('{}', { status: 404 });
    });

    const cbRes = await originalFetch(
      `${baseUrl}/api/integrations/github/callback?code=oauth_code_123&state=${encodeURIComponent(stateParam)}`,
      {
        headers: {
          'x-forwarded-host': 'hackera.ai.studio',
          'x-forwarded-proto': 'https',
        },
      },
    );
    expect(cbRes.status).toBe(200);
    const cbHtml = await cbRes.text();
    expect(cbHtml).toContain('GITHUB_APP_OAUTH_RESULT');
    expect(cbHtml).toContain('"installationId":"777666"');
    expect(mintedInstToken).toBe(true);

    const statusRes = await originalFetch(`${baseUrl}/api/integrations/github/status`, {
      headers: { Authorization: `Bearer valid-user-${uid}` },
    });
    const statusJson = (await statusRes.json()) as {
      integration: { state: string; installationId: string; canCreatePullRequests: boolean };
    };
    expect(statusJson.integration.state).toBe('connected');
    expect(statusJson.integration.installationId).toBe('777666');
    expect(statusJson.integration.canCreatePullRequests).toBe(true);

    const reposRes = await originalFetch(`${baseUrl}/api/integrations/github/repositories`, {
      headers: { Authorization: `Bearer valid-user-${uid}` },
    });
    expect(reposRes.status).toBe(200);
    const reposJson = (await reposRes.json()) as {
      repositories: Array<{ fullName: string }>;
    };
    expect(reposJson.repositories.map((r) => r.fullName)).toEqual(['dev-owner/hackera-target']);
  });

  it('generates exact GitHub authorizeUrl and installUrl structures for Connect Existing Installation and rejects invalid Client IDs', async () => {
    expect(validateGithubAppClientId('123456').valid).toBe(false);
    expect(validateGithubAppClientId('ghp_abc123456789').valid).toBe(false);
    expect(validateGithubAppClientId('Iv1.abc 123456').valid).toBe(false);
    expect(validateGithubAppClientId('"Iv23liQuotedClientId1"')).toEqual({
      valid: true,
      clientId: 'Iv23liQuotedClientId1',
      error: null,
    });

    await startTestServer();
    const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const pemKey = privateKey.export({ type: 'pkcs1', format: 'pem' }).toString();

    // Numeric App ID accidentally placed in GITHUB_APP_CLIENT_ID must return 400 instead of generating a 404 GitHub URL
    process.env['GITHUB_APP_ID'] = '998877';
    process.env['GITHUB_APP_PRIVATE_KEY'] = pemKey;
    process.env['GITHUB_APP_SLUG'] = '"hackera-v2"';
    process.env['GITHUB_APP_CLIENT_ID'] = '998877';
    process.env['GITHUB_APP_CLIENT_SECRET'] = 'appsecret_test';

    const badClientRes = await originalFetch(`${baseUrl}/api/integrations/github/connect/start`, {
      method: 'POST',
      headers: {
        Authorization: 'Bearer valid-user-u_url_structure',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ scopeMode: 'public', mode: 'authorize' }),
    });
    expect(badClientRes.status).toBe(400);
    const badClientBody = (await badClientRes.json()) as {
      invalidAppClientId?: boolean;
      error?: string;
    };
    expect(badClientBody.invalidAppClientId).toBe(true);
    expect(badClientBody.error).toContain('numeric App ID');

    // Valid quoted Client ID & slug should be normalized and produce exact GitHub endpoints
    process.env['GITHUB_APP_CLIENT_ID'] = '"Iv23liTestClient99"';
    const okRes = await originalFetch(`${baseUrl}/api/integrations/github/connect/start`, {
      method: 'POST',
      headers: {
        Authorization: 'Bearer valid-user-u_url_structure',
        'Content-Type': 'application/json',
        'x-forwarded-host': 'hackera.ai.studio',
        'x-forwarded-proto': 'https',
      },
      body: JSON.stringify({ scopeMode: 'public', mode: 'authorize' }),
    });
    expect(okRes.status).toBe(200);
    const body = (await okRes.json()) as {
      provider: string;
      authorizeUrl: string | null;
      installUrl: string | null;
      callbackUrl: string;
    };

    expect(body.provider).toBe('github_app');
    expect(body.callbackUrl).toBe('https://hackera.ai.studio/api/integrations/github/callback');
    expect(body.authorizeUrl).not.toBeNull();
    expect(body.installUrl).not.toBeNull();

    const parsedAuth = new URL(body.authorizeUrl!);
    expect(parsedAuth.protocol).toBe('https:');
    expect(parsedAuth.hostname).toBe('github.com');
    expect(parsedAuth.pathname).toBe('/login/oauth/authorize');
    expect(Array.from(parsedAuth.searchParams.keys()).sort()).toEqual([
      'client_id',
      'redirect_uri',
      'state',
    ]);
    expect(parsedAuth.searchParams.get('client_id')).toBe('Iv23liTestClient99');
    expect(parsedAuth.searchParams.get('redirect_uri')).toBe(
      'https://hackera.ai.studio/api/integrations/github/callback',
    );
    expect(parsedAuth.searchParams.get('scope')).toBeNull();
    expect(parsedAuth.searchParams.get('state')).toMatch(/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/);

    const parsedInstall = new URL(body.installUrl!);
    expect(parsedInstall.protocol).toBe('https:');
    expect(parsedInstall.hostname).toBe('github.com');
    expect(parsedInstall.pathname).toBe('/apps/hackera-v2/installations/new');
    expect(Array.from(parsedInstall.searchParams.keys())).toEqual(['state']);
    expect(parsedInstall.searchParams.get('state')).toBe(parsedAuth.searchParams.get('state'));
  });

  it('normalizes quoted/single-line GITHUB_APP_PRIVATE_KEY and rejects unparseable private keys cleanly', async () => {
    await startTestServer();
    const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const pemKey = privateKey.export({ type: 'pkcs1', format: 'pem' }).toString();

    // Quoted & space-flattened PEM (common env var formatting mistake) must normalize and sign a valid JWT
    const flattenedQuoted = `"${pemKey.trim().replace(/\r?\n/g, ' ')}"`;
    process.env['GITHUB_APP_ID'] = '556677';
    process.env['GITHUB_APP_PRIVATE_KEY'] = flattenedQuoted;
    process.env['GITHUB_APP_SLUG'] = 'hackera-v2';

    const cfgOk = getGithubAppConfig();
    expect(cfgOk.appPrivateKeyError).toBeNull();
    expect(cfgOk.privateKey).toContain('-----BEGIN RSA PRIVATE KEY-----');
    const jwt = generateAppJwt('556677', cfgOk.privateKey!);
    expect(jwt.split('.')).toHaveLength(3);

    // Invalid private key must surface githubAppPrivateKeyError in capabilities and block connect/start
    process.env['GITHUB_APP_PRIVATE_KEY'] = '"not-a-valid-pem-key"';
    const cfgBad = getGithubAppConfig();
    expect(cfgBad.appPrivateKeyError).toContain('valid PEM private key');
    expect(cfgBad.privateKey).toBeNull();

    // PEM header with corrupt body must also be rejected cleanly
    process.env['GITHUB_APP_PRIVATE_KEY'] =
      '-----BEGIN RSA PRIVATE KEY-----\nnotvalidbase64data\n-----END RSA PRIVATE KEY-----';
    const cfgCorrupt = getGithubAppConfig();
    expect(cfgCorrupt.appPrivateKeyError).toContain('could not be parsed');
    expect(cfgCorrupt.privateKey).toBeNull();
    expect(cfgCorrupt.configured).toBe(false);

    const capsRes = await originalFetch(`${baseUrl}/api/system/capabilities`, {
      headers: { Authorization: 'Bearer valid-user-u_bad_pem' },
    });
    expect(capsRes.status).toBe(200);
    const caps = (await capsRes.json()) as {
      githubAppConfigured: boolean;
      githubAppPrivateKeyError: string | null;
    };
    expect(caps.githubAppConfigured).toBe(true);
    expect(caps.githubAppPrivateKeyError).toContain('GITHUB_APP_PRIVATE_KEY');

    const startRes = await originalFetch(`${baseUrl}/api/integrations/github/connect/start`, {
      method: 'POST',
      headers: {
        Authorization: 'Bearer valid-user-u_bad_pem',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ scopeMode: 'full' }),
    });
    expect(startRes.status).toBe(400);
    const startBody = (await startRes.json()) as {
      error?: string;
      invalidAppPrivateKey?: boolean;
    };
    expect(startBody.invalidAppPrivateKey).toBe(true);
    expect(startBody.error).toContain('GITHUB_APP_PRIVATE_KEY');
  });

  it('surfaces categorized errors (no generic fallback) and never marks connected when OAuth or installation steps fail', async () => {
    await startTestServer();
    const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const pemKey = privateKey.export({ type: 'pkcs1', format: 'pem' }).toString();

    const infoSpy = vi.spyOn(console, 'info').mockImplementation(() => undefined);
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    const errSpy = vi.spyOn(console, 'error').mockImplementation(() => undefined);

    const sensitiveCode = 'secret_auth_code_9999';
    const sensitiveSecret = 'super_secret_oauth_client_secret_xyz';
    const sensitiveUserToken = 'ghu_sensitive_user_token_value_123';

    try {
      process.env['GITHUB_APP_ID'] = '224466';
      process.env['GITHUB_APP_PRIVATE_KEY'] = pemKey;
      process.env['GITHUB_APP_SLUG'] = 'hackera-v2';
      process.env['GITHUB_APP_CLIENT_ID'] = 'Iv1.diagclient';
      process.env['GITHUB_APP_CLIENT_SECRET'] = sensitiveSecret;

      const startAndGetState = async (uid: string) => {
        const res = await originalFetch(`${baseUrl}/api/integrations/github/connect/start`, {
          method: 'POST',
          headers: {
            Authorization: `Bearer valid-user-${uid}`,
            'Content-Type': 'application/json',
            'x-forwarded-host': 'hackera.ai.studio',
            'x-forwarded-proto': 'https',
          },
          body: JSON.stringify({ scopeMode: 'full', mode: 'authorize' }),
        });
        expect(res.status).toBe(200);
        const body = (await res.json()) as { authorizeUrl: string };
        return new URL(body.authorizeUrl).searchParams.get('state') || '';
      };

      // Case 1: OAuth code exchange returns incorrect_client_credentials
      const state1 = await startAndGetState('u_diag_creds');
      mockGithubFetch(async (url) => {
        if (url === 'https://github.com/login/oauth/access_token') {
          return new Response(
            JSON.stringify({
              error: 'incorrect_client_credentials',
              error_description: 'The client_id and/or client_secret passed are incorrect.',
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          );
        }
        return new Response('{}', { status: 404 });
      });

      const cb1 = await originalFetch(
        `${baseUrl}/api/integrations/github/callback?code=${sensitiveCode}&state=${encodeURIComponent(state1)}`,
        { headers: { 'x-forwarded-host': 'hackera.ai.studio', 'x-forwarded-proto': 'https' } },
      );
      expect(cb1.status).toBe(400);
      const html1 = await cb1.text();
      expect(html1).not.toContain('Unable to complete GitHub authorization.');
      expect(html1).toContain('oauth_credentials_rejected');
      expect(html1).toContain('OAuth code exchange');

      // Case 2: OAuth code exchange returns non-JSON 502 HTML
      const state2 = await startAndGetState('u_diag_nonjson');
      mockGithubFetch(async (url) => {
        if (url === 'https://github.com/login/oauth/access_token') {
          return new Response('<html>Bad Gateway</html>', { status: 502 });
        }
        return new Response('{}', { status: 404 });
      });
      const cb2 = await originalFetch(
        `${baseUrl}/api/integrations/github/callback?code=${sensitiveCode}&state=${encodeURIComponent(state2)}`,
        { headers: { 'x-forwarded-host': 'hackera.ai.studio', 'x-forwarded-proto': 'https' } },
      );
      expect(cb2.status).toBe(502);
      const html2 = await cb2.text();
      expect(html2).toContain('oauth_token_exchange_failed');
      expect(html2).toContain('non-JSON response (HTTP 502)');

      // Case 3: User OAuth succeeds & finds installation, but GET /app/installations/:id returns 401 (JWT rejected)
      const state3 = await startAndGetState('u_diag_jwt_401');
      mockGithubFetch(async (url) => {
        if (url === 'https://github.com/login/oauth/access_token') {
          return new Response(
            JSON.stringify({ access_token: sensitiveUserToken, expires_in: 28800 }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          );
        }
        if (url === 'https://api.github.com/user') {
          return new Response(JSON.stringify({ login: 'diag-user', avatar_url: '' }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          });
        }
        if (url.startsWith('https://api.github.com/user/installations?')) {
          return new Response(
            JSON.stringify({
              installations: [{ id: 121212, app_slug: 'hackera-v2', account: { login: 'diag-user' } }],
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          );
        }
        if (url === 'https://api.github.com/app/installations/121212') {
          return new Response(JSON.stringify({ message: 'Bad credentials' }), {
            status: 401,
            headers: { 'Content-Type': 'application/json' },
          });
        }
        return new Response('{}', { status: 404 });
      });

      const cb3 = await originalFetch(
        `${baseUrl}/api/integrations/github/callback?code=${sensitiveCode}&state=${encodeURIComponent(state3)}`,
        { headers: { 'x-forwarded-host': 'hackera.ai.studio', 'x-forwarded-proto': 'https' } },
      );
      expect(cb3.status).toBe(502);
      const html3 = await cb3.text();
      expect(html3).toContain('app_jwt_rejected');
      expect(html3).toContain('Verify installation');
      expect(html3).not.toContain('Unable to complete GitHub authorization.');

      const status3Res = await originalFetch(`${baseUrl}/api/integrations/github/status`, {
        headers: { Authorization: 'Bearer valid-user-u_diag_jwt_401' },
      });
      const status3 = (await status3Res.json()) as {
        integration: {
          state: string;
          lastError: string | null;
          lastErrorCategory: string | null;
          lastErrorStep: string | null;
          lastCorrelationId: string | null;
        };
      };
      // Must NEVER mark connected when installation verification fails
      expect(status3.integration.state).toBe('connection_failed');
      expect(status3.integration.lastErrorCategory).toBe('app_jwt_rejected');
      expect(status3.integration.lastErrorStep).toBe('installation_verify');
      expect(status3.integration.lastCorrelationId).toMatch(/^ghcb_[a-f0-9]+$/);
      expect(status3.integration.lastError).toContain('GitHub rejected the server App JWT');

      // Case 4: Installation access token creation fails with 403 -> connection_failed (never connected)
      const state4 = await startAndGetState('u_diag_token_403');
      mockGithubFetch(async (url) => {
        if (url === 'https://github.com/login/oauth/access_token') {
          return new Response(
            JSON.stringify({ access_token: sensitiveUserToken, expires_in: 28800 }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          );
        }
        if (url === 'https://api.github.com/user') {
          return new Response(JSON.stringify({ login: 'diag-user', avatar_url: '' }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          });
        }
        if (url.startsWith('https://api.github.com/user/installations?')) {
          return new Response(
            JSON.stringify({
              installations: [{ id: 343434, app_slug: 'hackera-v2', account: { login: 'diag-user' } }],
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          );
        }
        if (url === 'https://api.github.com/app/installations/343434') {
          return new Response(
            JSON.stringify({ id: 343434, app_slug: 'hackera-v2', account: { login: 'diag-user' } }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          );
        }
        if (url === 'https://api.github.com/app/installations/343434/access_tokens') {
          return new Response(JSON.stringify({ message: 'Resource not accessible by integration' }), {
            status: 403,
            headers: { 'Content-Type': 'application/json' },
          });
        }
        return new Response('{}', { status: 404 });
      });

      const cb4 = await originalFetch(
        `${baseUrl}/api/integrations/github/callback?code=${sensitiveCode}&state=${encodeURIComponent(state4)}`,
        { headers: { 'x-forwarded-host': 'hackera.ai.studio', 'x-forwarded-proto': 'https' } },
      );
      expect(cb4.status).toBe(502);

      const status4Res = await originalFetch(`${baseUrl}/api/integrations/github/status`, {
        headers: { Authorization: 'Bearer valid-user-u_diag_token_403' },
      });
      const status4 = (await status4Res.json()) as {
        integration: {
          state: string;
          lastErrorCategory: string | null;
          lastErrorStep: string | null;
        };
      };
      expect(status4.integration.state).toBe('connection_failed');
      expect(status4.integration.lastErrorCategory).toBe('installation_token_failed');
      expect(status4.integration.lastErrorStep).toBe('installation_token_create');

      // Verify structured diagnostic logs contain correlationId/categories and NEVER leak secrets/codes/states/keys
      const allLogs = [
        ...infoSpy.mock.calls.flat(),
        ...warnSpy.mock.calls.flat(),
        ...errSpy.mock.calls.flat(),
      ]
        .map((x) => String(x))
        .join('\n');

      expect(allLogs).toContain('"correlationId":"ghcb_');
      expect(allLogs).toContain('"category":"oauth_credentials_rejected"');
      expect(allLogs).toContain('"category":"app_jwt_rejected"');
      expect(allLogs).toContain('"category":"installation_token_failed"');
      expect(allLogs).not.toContain(sensitiveCode);
      expect(allLogs).not.toContain(sensitiveSecret);
      expect(allLogs).not.toContain(sensitiveUserToken);
      expect(allLogs).not.toContain(state1);
      expect(allLogs).not.toContain(state3);
      expect(allLogs).not.toContain('BEGIN RSA PRIVATE KEY');
    } finally {
      infoSpy.mockRestore();
      warnSpy.mockRestore();
      errSpy.mockRestore();
    }
  });
});

