import 'dotenv/config';
import crypto from 'node:crypto';
import path from 'node:path';
import cookieParser from 'cookie-parser';
import express from 'express';
import { createServer as createViteServer } from 'vite';
import {
  runAgenticGithubAudit,
  runAgenticWebsiteAudit,
} from './server/agentic-auditor.ts';
import {
  explainFindingInPlainEnglish,
  generateWorkspaceActionGuide,
  isAiConfigured,
  summarizeAssessmentPlainly,
} from './server/ai-advisor.ts';
import {
  generateFindingPatchWithAi,
  generateVerificationSummary,
  runAiDeepCodeAudit,
} from './server/aiAnalyzer.ts';
import {
  completeGithubAppAuthorization,
  disconnectGithubIntegration,
  getGithubAppConfig,
  getSanitizedIntegrationStatus,
  getValidGithubAccessToken,
  linkGithubInstallation,
  listAuthorizedRepositories,
  markGithubConnecting,
  markGithubConnectionFailed,
  updateSelectedRepositories,
  verifyAndLinkGithubInstallation,
} from './server/credential-manager.ts';
import {
  applyImportantRepoFixes,
  parseRepoSlug,
  planImportantRepoFixes,
  type ProposedRepoFix,
} from './server/github-autofix.ts';
import {
  createGitHubPullRequest,
  fetchGitHubUser,
  fetchRepoInfo,
  fetchRepositoryFiles,
  fetchSingleRepoFile,
  fetchUserRepositories,
} from './server/githubService.ts';
import {
  createPreviewText,
  evaluatePayloadAgainstPolicy,
  type PolicyRules,
} from './server/guard.ts';
import {
  countAndTrackRecentRequests,
  deleteServerGuardProject,
  findPolicyByGuardKey,
  getLiveGuardEventsForProject,
  getServerGuardPolicy,
  issueServerGuardKey,
  recordServerGuardEvent,
  upsertServerGuardPolicy,
} from './server/guardStore.ts';
import {
  SESSION_COOKIE_NAME,
  STATE_COOKIE_NAME,
  consumeOAuthState,
  createOAuthState,
  deleteSessionToken,
  getAppUrl,
  getRedirectUri,
  getSessionInfo,
  isAllowedRequestOrigin,
  renderOAuthCallbackHtml,
  saveSessionToken,
} from './server/oauthHelpers.ts';
import {
  runGithubCheck,
  runSnippetCheck,
  runWebsiteCheck,
  type DetectedFinding,
} from './server/scanner.ts';
import {
  runFullSecurityScan,
  type DetectedFinding as LegacyDetectedFinding,
  type ScannedFileInput,
  verifyPatchDeterministic,
} from './server/scanners.ts';
import {
  type AuthenticatedRequest,
  applySecurityHeaders,
  createRateLimiter,
  getRecentServerAuditLogs,
  parseGitHubRepoInput,
  recordServerAudit,
  requireFirebaseAuth,
  signOAuthState,
  validateBranchName,
  validateRepoFilePath,
  verifyOAuthState,
} from './server/security.ts';

const GITHUB_AUTHORIZE_URL = 'https://github.com/login/oauth/authorize';
const GITHUB_TOKEN_URL = 'https://github.com/login/oauth/access_token';

const BASE_COOKIE_OPTIONS = {
  httpOnly: true,
  secure: true,
  sameSite: 'none' as const,
  path: '/',
};

const STATE_COOKIE_BASE = {
  httpOnly: true,
  secure: true,
  sameSite: 'none' as const,
  path: '/auth/callback',
};

function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function safeInlineJson(value: unknown): string {
  return JSON.stringify(value).replace(/</g, '\\u003c');
}

function buildCapabilities() {
  const ghConfig = getGithubAppConfig();
  const callbackPath = ghConfig.appConfigured
    ? '/api/integrations/github/callback'
    : '/auth/callback';
  return {
    zeroSecretMode: true,
    aiConfigured: isAiConfigured(),
    aiProvider: 'Google Gemini (HACKERA Managed)',
    githubAppConfigured: ghConfig.appConfigured,
    githubOAuthConfigured: ghConfig.oauthConfigured,
    githubConfigured: ghConfig.configured,
    githubCallbackUrl: `${getAppUrl()}${callbackPath}`,
    githubAppCallbackUrl: `${getAppUrl()}/api/integrations/github/callback`,
    githubOAuthCallbackUrl: `${getAppUrl()}/auth/callback`,
  };
}

function sanitizePolicyRules(raw: unknown): PolicyRules {
  const obj = raw && typeof raw === 'object' ? (raw as Record<string, unknown>) : {};
  const maxCharsRaw = Number(obj['maxPayloadChars']);
  const rateRaw = Number(obj['rateLimitPerMin']);
  const budgetRaw = Number(obj['monthlyAiBudgetUsd']);
  return {
    blockPromptInjection: obj['blockPromptInjection'] !== false,
    redactPii: obj['redactPii'] !== false,
    blockSecretLeakage: obj['blockSecretLeakage'] !== false,
    maxPayloadChars:
      Number.isFinite(maxCharsRaw) && maxCharsRaw >= 256 && maxCharsRaw <= 200_000
        ? Math.floor(maxCharsRaw)
        : 16000,
    rateLimitPerMin:
      Number.isFinite(rateRaw) && rateRaw >= 1 && rateRaw <= 10_000
        ? Math.floor(rateRaw)
        : 60,
    monthlyAiBudgetUsd:
      Number.isFinite(budgetRaw) && budgetRaw >= 1 && budgetRaw <= 100_000
        ? Math.floor(budgetRaw)
        : 100,
    allowedOrigins:
      typeof obj['allowedOrigins'] === 'string'
        ? obj['allowedOrigins'].slice(0, 1000)
        : '',
  };
}

async function resolveGithubAccessToken(req: AuthenticatedRequest): Promise<string | null> {
  if (req.user?.uid) {
    const unified = await getValidGithubAccessToken(req.user.uid);
    if (unified.token) return unified.token;
  }
  const sid = req.cookies?.[SESSION_COOKIE_NAME] as string | undefined;
  const session = getSessionInfo(sid);
  return session?.accessToken ?? null;
}

async function resolveGithubWriteAccess(req: AuthenticatedRequest): Promise<{
  token: string | null;
  canCreatePullRequests: boolean;
}> {
  const uid = req.user?.uid;
  const tokenInfo = uid
    ? await getValidGithubAccessToken(uid)
    : { token: null, canCreatePullRequests: false, state: 'not_connected' as const };
  const sid = req.cookies?.[SESSION_COOKIE_NAME] as string | undefined;
  const cookieSession = getSessionInfo(sid);
  const token = tokenInfo.token ?? cookieSession?.accessToken ?? null;
  let canCreatePullRequests = tokenInfo.canCreatePullRequests && Boolean(tokenInfo.token);
  if (!canCreatePullRequests && cookieSession?.accessToken) {
    const scopeSet = new Set(cookieSession.scope.split(/[\s,]+/).filter(Boolean));
    if (scopeSet.has('repo') || scopeSet.has('public_repo')) {
      canCreatePullRequests = true;
    }
  }
  return { token, canCreatePullRequests };
}

export function createApp() {
  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', 1);
  app.use(applySecurityHeaders);
  app.use(express.json({ limit: '2mb' }));
  app.use(cookieParser());

  const apiLimiter = createRateLimiter({ windowMs: 60_000, maxRequests: 60, keyPrefix: 'api' });
  const aiLimiter = createRateLimiter({ windowMs: 60_000, maxRequests: 25, keyPrefix: 'ai' });

  // Public health check
  app.get('/api/health', (_req, res) => {
    res.json({ ok: true, status: 'ok', service: 'hackera' });
  });

  // System capabilities for signed-in users
  app.get('/api/system/capabilities', requireFirebaseAuth, (_req, res) => {
    res.json(buildCapabilities());
  });

  // =========================================================================
  // LIVE API & AI RUNTIME GUARDRAIL ENDPOINT (Key-authenticated)
  // =========================================================================
  app.post('/api/v1/guard', async (req, res) => {
    const rawHeader = req.headers['x-hackera-key'] ?? req.headers['x-nexora-key'];
    const apiKey = typeof rawHeader === 'string' ? rawHeader.trim() : '';
    if (!apiKey || (!apiKey.startsWith('hk_live_') && !apiKey.startsWith('nxr_live_'))) {
      res.status(401).json({ error: 'Missing or invalid x-hackera-key header.' });
      return;
    }

    const payload = typeof req.body?.payload === 'string' ? req.body.payload : '';
    if (!payload) {
      res.status(400).json({ error: 'Request body must include a string "payload" field.' });
      return;
    }

    const policy = findPolicyByGuardKey(apiKey);
    if (!policy) {
      res.status(401).json({ error: 'Protection key not recognized.' });
      return;
    }

    const recentCount = countAndTrackRecentRequests(policy.projectId);
    const originHeader =
      typeof req.headers.origin === 'string' ? req.headers.origin : undefined;

    const evaluation = evaluatePayloadAgainstPolicy(
      payload,
      originHeader,
      policy.rules,
      recentCount,
    );

    recordServerGuardEvent({
      ownerId: policy.ownerId,
      projectId: policy.projectId,
      source: 'live_guard_api',
      decision: evaluation.decision,
      ruleTriggered: evaluation.ruleTriggered,
      payloadPreview: createPreviewText(payload),
      estimatedTokens: evaluation.estimatedTokens,
    });

    if (evaluation.decision === 'blocked') {
      res.status(403).json({
        allowed: false,
        decision: evaluation.decision,
        ruleTriggered: evaluation.ruleTriggered,
        reasons: evaluation.reasons,
      });
      return;
    }

    res.json({
      allowed: true,
      decision: evaluation.decision,
      ruleTriggered: evaluation.ruleTriggered,
      sanitizedText: evaluation.sanitizedText,
      reasons: evaluation.reasons,
      estimatedTokens: evaluation.estimatedTokens,
    });
  });

  // =========================================================================
  // PRESERVED HACKERA GITHUB OAUTH WORKFLOWS (Unified with Credential Manager)
  // =========================================================================

  // 1. Initiate GitHub OAuth with least-privilege scope selection
  app.get('/api/auth/url', requireFirebaseAuth, apiLimiter, (req: AuthenticatedRequest, res) => {
    const clientId = process.env['GITHUB_CLIENT_ID']?.trim();
    if (!clientId) {
      res.status(400).json({
        error: 'GITHUB_CLIENT_ID is not configured in Settings > Secrets.',
        missingConfig: true,
      });
      return;
    }

    const scopeMode = req.query['scopeMode'] === 'full' ? 'full' : 'public';
    const scope = scopeMode === 'full' ? 'read:user repo' : 'read:user public_repo';

    const { state, nonce } = createOAuthState(scope, req.user!.uid);
    res.cookie(STATE_COOKIE_NAME, nonce, {
      ...STATE_COOKIE_BASE,
      maxAge: 10 * 60 * 1000,
    });

    const params = new URLSearchParams({
      client_id: clientId,
      redirect_uri: getRedirectUri('/auth/callback'),
      response_type: 'code',
      scope,
      state,
    });

    recordServerAudit(req.user!.uid, 'github.oauth.start', scope, 'success', 'Initiated GitHub OAuth flow');
    res.json({ url: `${GITHUB_AUTHORIZE_URL}?${params.toString()}` });
  });

  // 2. GitHub OAuth Callback (both with and without trailing slash)
  app.get(['/auth/callback', '/auth/callback/'], async (req, res) => {
    const error = typeof req.query['error'] === 'string' ? req.query['error'] : undefined;
    const code = typeof req.query['code'] === 'string' ? req.query['code'] : undefined;
    const state = typeof req.query['state'] === 'string' ? req.query['state'] : undefined;
    const stateNonce = req.cookies?.[STATE_COOKIE_NAME] as string | undefined;

    res.clearCookie(STATE_COOKIE_NAME, STATE_COOKIE_BASE);

    const stateCheck = consumeOAuthState(state, stateNonce);
    if (error || !code || !stateCheck.valid) {
      if (stateCheck.uid && error) {
        await markGithubConnectionFailed(stateCheck.uid, error).catch(() => undefined);
      }
      res.status(400).type('html').send(renderOAuthCallbackHtml(false, error || 'Invalid OAuth state'));
      return;
    }

    try {
      const tokenResp = await fetch(GITHUB_TOKEN_URL, {
        method: 'POST',
        headers: {
          Accept: 'application/json',
          'Content-Type': 'application/x-www-form-urlencoded',
        },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          client_id: process.env['GITHUB_CLIENT_ID'] || '',
          client_secret: process.env['GITHUB_CLIENT_SECRET'] || '',
          code,
          redirect_uri: getRedirectUri('/auth/callback'),
        }),
        signal: AbortSignal.timeout(10_000),
      });

      const tokenData = (await tokenResp.json()) as {
        access_token?: string;
        scope?: string;
        error?: string;
        error_description?: string;
      };

      if (!tokenResp.ok || !tokenData.access_token) {
        throw new Error(tokenData.error_description || tokenData.error || 'Token exchange failed');
      }

      const ghUser = await fetchGitHubUser(tokenData.access_token);
      const grantedScope = tokenData.scope || stateCheck.scope || 'read:user';
      const sessionId = crypto.randomBytes(32).toString('hex');
      saveSessionToken(
        sessionId,
        tokenData.access_token,
        ghUser.login,
        ghUser.avatar_url,
        grantedScope,
      );

      if (stateCheck.uid) {
        await completeGithubAppAuthorization({
          uid: stateCheck.uid,
          provider: 'github_oauth',
          accessToken: tokenData.access_token,
          scope: grantedScope,
        }).catch(() => undefined);
      }

      res.cookie(SESSION_COOKIE_NAME, sessionId, {
        ...BASE_COOKIE_OPTIONS,
        maxAge: 7 * 24 * 60 * 60 * 1000,
      });
      res.type('html').send(renderOAuthCallbackHtml(true));
    } catch (err) {
      console.error('OAuth callback error:', err);
      if (stateCheck.uid) {
        await markGithubConnectionFailed(
          stateCheck.uid,
          err instanceof Error ? err.message : 'GitHub token exchange failed',
        ).catch(() => undefined);
      }
      res.status(500).type('html').send(renderOAuthCallbackHtml(false, 'GitHub token exchange failed'));
    }
  });

  // 3. GitHub OAuth connection status
  app.get('/api/auth/status', requireFirebaseAuth, async (req: AuthenticatedRequest, res) => {
    const sid = req.cookies?.[SESSION_COOKIE_NAME] as string | undefined;
    const session = getSessionInfo(sid);
    const unified = await getSanitizedIntegrationStatus(req.user!.uid, session);
    const isConnected =
      Boolean(session) ||
      unified.state === 'connected' ||
      unified.state === 'permission_limited';
    res.json({
      connected: isConnected,
      githubLogin: session?.githubLogin || unified.accountLogin || null,
      githubAvatarUrl: session?.githubAvatarUrl || unified.avatarUrl || null,
      scope: session?.scope || unified.scopes || null,
      oauthConfigured: Boolean(process.env['GITHUB_CLIENT_ID'] && process.env['GITHUB_CLIENT_SECRET']),
    });
  });

  // 4. GitHub OAuth disconnect with strict Origin CSRF check
  app.post('/api/auth/logout', requireFirebaseAuth, async (req: AuthenticatedRequest, res) => {
    if (!isAllowedRequestOrigin(req.headers.origin)) {
      recordServerAudit(req.user!.uid, 'github.oauth.logout', 'session', 'denied', 'Invalid origin header');
      res.status(403).json({ error: 'Forbidden origin' });
      return;
    }
    const sid = req.cookies?.[SESSION_COOKIE_NAME] as string | undefined;
    deleteSessionToken(sid);
    res.clearCookie(SESSION_COOKIE_NAME, BASE_COOKIE_OPTIONS);
    await disconnectGithubIntegration(req.user!.uid).catch(() => undefined);
    recordServerAudit(req.user!.uid, 'github.oauth.logout', 'session', 'success', 'Disconnected GitHub session');
    res.json({ ok: true });
  });

  // 5. List authenticated user's GitHub repositories
  app.get('/api/github/repos', requireFirebaseAuth, apiLimiter, async (req: AuthenticatedRequest, res) => {
    const token = await resolveGithubAccessToken(req);
    if (!token) {
      res.status(401).json({ error: 'GitHub account not connected.' });
      return;
    }

    try {
      const repos = await fetchUserRepositories(token);
      res.json({ repos });
    } catch (err) {
      res.status(502).json({
        error: err instanceof Error ? err.message : 'Unable to fetch GitHub repositories.',
      });
    }
  });

  // 6. Inspect a public or authorized GitHub repository metadata
  app.post('/api/github/inspect', requireFirebaseAuth, apiLimiter, async (req: AuthenticatedRequest, res) => {
    try {
      const rawRepo = typeof req.body?.repo === 'string' ? req.body.repo : '';
      const { owner, repo } = parseGitHubRepoInput(rawRepo);
      const token = await resolveGithubAccessToken(req);

      const info = await fetchRepoInfo(owner, repo, token ?? undefined);
      recordServerAudit(req.user!.uid, 'github.inspect', info.full_name, 'success', 'Fetched repository metadata');
      res.json({ repo: info });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Failed to inspect repository.',
      });
    }
  });

  // =========================================================================
  // UNIFIED GITHUB APP & OAUTH INTEGRATIONS ENDPOINTS (NEXORA -> HACKERA)
  // =========================================================================

  app.get(
    '/api/integrations/github/status',
    requireFirebaseAuth,
    async (req: AuthenticatedRequest, res) => {
      try {
        const sid = req.cookies?.[SESSION_COOKIE_NAME] as string | undefined;
        const session = getSessionInfo(sid);
        const integration = await getSanitizedIntegrationStatus(req.user!.uid, session);
        res.json({
          integration,
          capabilities: buildCapabilities(),
        });
      } catch (err) {
        console.error('Failed to read GitHub integration status:', err);
        res.status(500).json({ error: 'Failed to load GitHub integration status.' });
      }
    },
  );

  app.post(
    '/api/integrations/github/connect/start',
    requireFirebaseAuth,
    apiLimiter,
    async (req: AuthenticatedRequest, res) => {
      const ghConfig = getGithubAppConfig();
      const scopeMode = req.body?.scopeMode === 'public' ? 'public' : 'full';
      const useGithubApp = Boolean(ghConfig.appConfigured);

      if (!ghConfig.configured && !ghConfig.appConfigured) {
        res.status(400).json({
          error:
            'GitHub integration credentials are not configured on this server yet (GITHUB_APP_SLUG or GITHUB_APP_ID/GITHUB_APP_PRIVATE_KEY or GITHUB_CLIENT_ID/GITHUB_CLIENT_SECRET).',
          capabilities: buildCapabilities(),
        });
        return;
      }

      try {
        await markGithubConnecting(req.user!.uid);
        const state = signOAuthState(req.user!.uid, {
          scopeMode,
          provider: useGithubApp ? 'github_app' : 'github_oauth',
        });
        const callbackUrl = `${getAppUrl()}/api/integrations/github/callback`;
        let authorizeUrl: string | null = null;
        if (ghConfig.clientId) {
          const params = new URLSearchParams({
            client_id: ghConfig.clientId,
            redirect_uri: callbackUrl,
            state,
          });
          if (!useGithubApp) {
            params.set(
              'scope',
              scopeMode === 'full' ? 'read:user repo' : 'read:user public_repo',
            );
          }
          authorizeUrl = `${GITHUB_AUTHORIZE_URL}?${params.toString()}`;
        }
        const installUrl = ghConfig.appSlug
          ? `https://github.com/apps/${encodeURIComponent(ghConfig.appSlug)}/installations/new?state=${encodeURIComponent(state)}`
          : null;

        recordServerAudit(
          req.user!.uid,
          'github.integration.start',
          useGithubApp ? 'github_app' : `github_oauth:${scopeMode}`,
          'success',
          'Initiated GitHub authorization flow',
        );

        res.json({
          authorizeUrl,
          installUrl,
          callbackUrl,
          provider: useGithubApp ? 'github_app' : 'github_oauth',
        });
      } catch (err) {
        console.error('Failed to initiate GitHub integration:', err);
        res.status(500).json({ error: 'Unable to initiate GitHub authorization.' });
      }
    },
  );

  app.get(
    [
      '/api/integrations/github/callback',
      '/api/integrations/github/callback/',
      '/api/github/callback',
      '/api/github/callback/',
    ],
    async (req, res) => {
      const code = typeof req.query['code'] === 'string' ? req.query['code'] : '';
      const state = typeof req.query['state'] === 'string' ? req.query['state'] : '';
      const queryInstId =
        typeof req.query['installation_id'] === 'string'
          ? req.query['installation_id']
          : '';
      const setupAction =
        typeof req.query['setup_action'] === 'string'
          ? req.query['setup_action']
          : '';
      const oauthError =
        typeof req.query['error_description'] === 'string'
          ? req.query['error_description']
          : typeof req.query['error'] === 'string'
            ? req.query['error']
            : '';

      // Direct GitHub App installation callback (post-install Setup URL with installation_id)
      if (queryInstId) {
        if (!/^\d+$/.test(queryInstId)) {
          res
            .status(400)
            .type('html')
            .send(
              `<!doctype html><html><body style="font-family:Inter,sans-serif;padding:32px;"><h2>Invalid Installation ID</h2><p>Expected a numeric installation ID.</p><a href="/?integration=github&status=error">Return to HACKERA</a></body></html>`,
            );
          return;
        }

        const sid = req.cookies?.[SESSION_COOKIE_NAME] as string | undefined;
        const session = getSessionInfo(sid);
        const verifiedState = state ? verifyOAuthState(state) : null;
        const targetUid = verifiedState?.uid ?? null;

        try {
          const result = await verifyAndLinkGithubInstallation({
            installationId: queryInstId,
            uid: targetUid,
            state: state || null,
            login: session?.githubLogin ?? null,
          });

          recordServerAudit(
            result.uid,
            'github.app.installed',
            result.accountLogin,
            'success',
            `Installation: ${result.installationId}, Repos: ${result.repoCount}`,
          );

          res.type('html').send(`<!doctype html><html>
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>HACKERA — GitHub App Installed</title>
</head>
<body style="font-family:Inter,sans-serif;padding:32px;color:#25251F;background:#FFFFFF;display:flex;flex-direction:column;align-items:center;justify-content:center;min-height:80vh;text-align:center;">
  <div style="max-width:440px;background:#F8FAFB;border:1px solid #E2E8F0;border-radius:16px;padding:32px;">
    <h2 style="margin:0 0 12px;font-size:20px;color:#1B4D3E;">GitHub App Connected</h2>
    <p style="margin:0 0 20px;font-size:14px;color:#64748B;">Installation #${escapeHtml(queryInstId)} verified for @${escapeHtml(result.accountLogin)}. Returning to HACKERA…</p>
    <a id="return-link" href="/?integration=github&status=connected" style="display:inline-block;background:#1B4D3E;color:#FFFFFF;text-decoration:none;padding:10px 20px;border-radius:8px;font-size:14px;font-weight:600;">Return to HACKERA</a>
  </div>
  <script>
    (function() {
      var messageSent = false;
      try {
        if (window.opener && window.opener !== window) {
          window.opener.postMessage(${safeInlineJson({
            type: 'GITHUB_APP_INSTALLATION_RESULT',
            ok: true,
            installationId: queryInstId,
            setupAction: setupAction || 'install',
            login: result.accountLogin,
            state: result.state,
          })}, window.location.origin);
          messageSent = true;
          setTimeout(function() { window.close(); }, 350);
        }
      } catch (e) {}

      if (!messageSent || !window.opener) {
        setTimeout(function() {
          window.location.href = '/?integration=github&status=connected';
        }, 800);
      }
    })();
  </script>
</body></html>`);
          return;
        } catch (err) {
          const errMsg =
            err instanceof Error
              ? err.message
              : 'Failed to verify GitHub App installation.';
          res.status(400).type('html').send(`<!doctype html><html>
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>HACKERA — Installation Error</title>
</head>
<body style="font-family:Inter,sans-serif;padding:32px;color:#25251F;background:#FFFFFF;display:flex;flex-direction:column;align-items:center;justify-content:center;min-height:80vh;text-align:center;">
  <div style="max-width:440px;background:#FFF1F2;border:1px solid #FECDD3;border-radius:16px;padding:32px;">
    <h2 style="margin:0 0 12px;font-size:20px;color:#9F1239;">Installation Failed</h2>
    <p style="margin:0 0 20px;font-size:14px;color:#881337;">${escapeHtml(errMsg)}</p>
    <a href="/?integration=github&status=error" style="display:inline-block;background:#9F1239;color:#FFFFFF;text-decoration:none;padding:10px 20px;border-radius:8px;font-size:14px;font-weight:600;">Return to HACKERA</a>
  </div>
  <script>
    if (window.opener && window.opener !== window) {
      window.opener.postMessage(${safeInlineJson({
        type: 'GITHUB_APP_INSTALLATION_RESULT',
        ok: false,
        error: errMsg,
      })}, window.location.origin);
    }
  </script>
</body></html>`);
          return;
        }
      }

      const verifiedState = state ? verifyOAuthState(state) : null;

      if (oauthError) {
        if (verifiedState) {
          await markGithubConnectionFailed(verifiedState.uid, oauthError).catch(() => undefined);
          recordServerAudit(
            verifiedState.uid,
            'github.integration.callback',
            'oauth',
            'denied',
            oauthError,
          );
        }
        res
          .status(400)
          .type('html')
          .send(
            `<!doctype html><html><body style="font-family:Inter,sans-serif;padding:24px;color:#25251F;background:#FFFFFF;"><h2>GitHub authorization was not completed</h2><p>${escapeHtml(oauthError)}</p><script>if(window.opener){window.opener.postMessage(${safeInlineJson({ type: 'GITHUB_APP_OAUTH_RESULT', ok: false, error: oauthError })},window.location.origin);}</script></body></html>`,
          );
        return;
      }

      if (!code || !state || !verifiedState) {
        const msg = 'Missing, expired, or invalid GitHub authorization state.';
        res
          .status(400)
          .type('html')
          .send(
            `<!doctype html><html><body style="font-family:Inter,sans-serif;padding:24px;color:#25251F;background:#FFFFFF;"><h2>Authorization expired or invalid</h2><p>${escapeHtml(msg)}</p><script>if(window.opener){window.opener.postMessage(${safeInlineJson({ type: 'GITHUB_APP_OAUTH_RESULT', ok: false, error: msg })},window.location.origin);}</script></body></html>`,
          );
        return;
      }

      const ghConfig = getGithubAppConfig();
      if (!ghConfig.configured || !ghConfig.clientId || !ghConfig.clientSecret) {
        const msg = 'GitHub integration is not configured on this server.';
        await markGithubConnectionFailed(verifiedState.uid, msg).catch(() => undefined);
        res
          .status(500)
          .type('html')
          .send(`<!doctype html><html><body style="font-family:Inter,sans-serif;padding:24px;"><h2>${escapeHtml(msg)}</h2></body></html>`);
        return;
      }

      try {
        const tokenRes = await fetch(GITHUB_TOKEN_URL, {
          method: 'POST',
          headers: {
            Accept: 'application/json',
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            client_id: ghConfig.clientId,
            client_secret: ghConfig.clientSecret,
            code,
            redirect_uri: `${getAppUrl()}/api/integrations/github/callback`,
          }),
          signal: AbortSignal.timeout(10_000),
        });

        const tokenJson = (await tokenRes.json()) as {
          access_token?: string;
          refresh_token?: string;
          expires_in?: number;
          refresh_token_expires_in?: number;
          scope?: string;
          error?: string;
          error_description?: string;
        };

        if (!tokenRes.ok || !tokenJson.access_token) {
          const msg =
            tokenJson.error_description ||
            tokenJson.error ||
            'GitHub rejected the authorization code.';
          await markGithubConnectionFailed(verifiedState.uid, msg).catch(() => undefined);
          res
            .status(400)
            .type('html')
            .send(
              `<!doctype html><html><body style="font-family:Inter,sans-serif;padding:24px;color:#25251F;background:#FFFFFF;"><h2>GitHub connection failed</h2><p>${escapeHtml(msg)}</p><script>if(window.opener){window.opener.postMessage(${safeInlineJson({ type: 'GITHUB_APP_OAUTH_RESULT', ok: false, error: msg })},window.location.origin);}</script></body></html>`,
            );
          return;
        }

        const authResult = await completeGithubAppAuthorization({
          uid: verifiedState.uid,
          provider:
            verifiedState.provider === 'github_app'
              ? 'github_app'
              : verifiedState.provider === 'github_oauth' || verifiedState.provider === 'oauth'
                ? 'github_oauth'
                : ghConfig.appConfigured
                  ? 'github_app'
                  : 'github_oauth',
          accessToken: tokenJson.access_token,
          refreshToken: tokenJson.refresh_token ?? null,
          expiresIn: typeof tokenJson.expires_in === 'number' ? tokenJson.expires_in : null,
          refreshTokenExpiresIn:
            typeof tokenJson.refresh_token_expires_in === 'number'
              ? tokenJson.refresh_token_expires_in
              : null,
          scope: tokenJson.scope ?? null,
          installationId: queryInstId || null,
        });

        // Also populate HACKERA cookie session so /api/github/* routes work seamlessly
        const sessionId = crypto.randomBytes(32).toString('hex');
        saveSessionToken(
          sessionId,
          tokenJson.access_token,
          authResult.login,
          authResult.avatarUrl || '',
          authResult.scopeText,
        );
        res.cookie(SESSION_COOKIE_NAME, sessionId, {
          ...BASE_COOKIE_OPTIONS,
          maxAge: 7 * 24 * 60 * 60 * 1000,
        });

        recordServerAudit(
          verifiedState.uid,
          'github.integration.connected',
          authResult.login,
          'success',
          `State: ${authResult.state}, Installation: ${authResult.installationId || 'none'}`,
        );

        // If app is not installed yet on GitHub and we have an appSlug, redirect popup to installation page
        if (!authResult.installationId && ghConfig.appSlug) {
          const installUrl = `https://github.com/apps/${encodeURIComponent(ghConfig.appSlug)}/installations/new`;
          res.type('html').send(`<!doctype html><html>
  <body style="font-family:Inter,sans-serif;padding:24px;color:#25251F;background:#FFFFFF;">
    <p>GitHub authorized for @${escapeHtml(authResult.login)}. Redirecting to select repositories for Hackera v2…</p>
    <script>
      if (window.opener) {
        window.opener.postMessage(${safeInlineJson({
          type: 'GITHUB_APP_OAUTH_RESULT',
          ok: true,
          state: authResult.state,
          login: authResult.login,
          needsInstallation: true,
        })}, window.location.origin);
      }
      window.location.href = ${safeInlineJson(installUrl)};
    </script>
  </body></html>`);
          return;
        }

        res.type('html').send(`<!doctype html><html>
  <body style="font-family:Inter,sans-serif;padding:24px;color:#25251F;background:#FFFFFF;">
    <p>GitHub authorized for @${escapeHtml(authResult.login)}. Returning to HACKERA…</p>
    <script>
      if (window.opener) {
        window.opener.postMessage(${safeInlineJson({
          type: 'GITHUB_APP_OAUTH_RESULT',
          ok: true,
          state: authResult.state,
          login: authResult.login,
          installationId: authResult.installationId,
        })}, window.location.origin);
        window.close();
      } else {
        window.location.href = '/';
      }
    </script>
  </body></html>`);
      } catch (err) {
        console.error('GitHub App OAuth callback failed:', err);
        const msg = 'Unable to complete GitHub authorization.';
        await markGithubConnectionFailed(verifiedState.uid, msg).catch(() => undefined);
        res
          .status(500)
          .type('html')
          .send(
            `<!doctype html><html><body style="font-family:Inter,sans-serif;padding:24px;color:#25251F;background:#FFFFFF;"><h2>${escapeHtml(msg)}</h2><script>if(window.opener){window.opener.postMessage(${safeInlineJson({ type: 'GITHUB_APP_OAUTH_RESULT', ok: false, error: msg })},window.location.origin);}</script></body></html>`,
          );
      }
    },
  );

  app.get(
    '/api/integrations/github/repositories',
    requireFirebaseAuth,
    apiLimiter,
    async (req: AuthenticatedRequest, res) => {
      try {
        const sid = req.cookies?.[SESSION_COOKIE_NAME] as string | undefined;
        const session = getSessionInfo(sid);
        const result = await listAuthorizedRepositories(
          req.user!.uid,
          session?.accessToken ?? null,
        );
        res.json(result);
      } catch (err) {
        res.status(400).json({
          error:
            err instanceof Error
              ? err.message
              : 'Unable to list authorized GitHub repositories.',
        });
      }
    },
  );

  app.put(
    '/api/integrations/github/repositories/selection',
    requireFirebaseAuth,
    async (req: AuthenticatedRequest, res) => {
      const rawList = Array.isArray(req.body?.selectedRepos)
        ? req.body.selectedRepos.filter((r: unknown): r is string => typeof r === 'string')
        : [];
      try {
        const sid = req.cookies?.[SESSION_COOKIE_NAME] as string | undefined;
        const session = getSessionInfo(sid);
        const selectedRepos = await updateSelectedRepositories(
          req.user!.uid,
          rawList,
          session?.accessToken ?? null,
        );
        recordServerAudit(
          req.user!.uid,
          'github.repos.selection',
          `${selectedRepos.length} repos`,
          'success',
          'Updated selected repositories',
        );
        res.json({ selectedRepos });
      } catch (err) {
        res.status(400).json({
          error:
            err instanceof Error ? err.message : 'Failed to save repository selection.',
        });
      }
    },
  );

  app.post(
    '/api/integrations/github/disconnect',
    requireFirebaseAuth,
    async (req: AuthenticatedRequest, res) => {
      try {
        const sid = req.cookies?.[SESSION_COOKIE_NAME] as string | undefined;
        deleteSessionToken(sid);
        res.clearCookie(SESSION_COOKIE_NAME, BASE_COOKIE_OPTIONS);

        const outcome = await disconnectGithubIntegration(req.user!.uid);
        const integration = await getSanitizedIntegrationStatus(req.user!.uid, null);
        recordServerAudit(
          req.user!.uid,
          'github.integration.disconnect',
          outcome.accountLogin || 'github',
          'success',
          outcome.revokedUpstream ? 'Revoked upstream grant' : 'Disconnected local integration',
        );
        res.json({
          disconnected: true,
          revokedUpstream: outcome.revokedUpstream,
          integration,
        });
      } catch {
        res.status(500).json({ error: 'Failed to disconnect GitHub integration.' });
      }
    },
  );

  // =========================================================================
  // NEXORA-MIGRATED SECURITY SCANNER ENDPOINTS (Website, GitHub, Snippet)
  // =========================================================================

  app.post('/api/scan/website', requireFirebaseAuth, aiLimiter, async (req: AuthenticatedRequest, res) => {
    const target = typeof req.body?.target === 'string' ? req.body.target.trim() : '';
    const projectName =
      typeof req.body?.projectName === 'string' && req.body.projectName.trim()
        ? req.body.projectName.trim().slice(0, 120)
        : target;

    if (!target) {
      res.status(400).json({ error: 'Website URL is required.' });
      return;
    }

    try {
      const outcome = await runWebsiteCheck(target);
      let aiSummary: string | null = null;
      if (outcome.connectionVerified && outcome.findings.length > 0) {
        const aiRes = await summarizeAssessmentPlainly(projectName, outcome.findings);
        aiSummary = aiRes.summary;
      }
      recordServerAudit(
        req.user!.uid,
        'scan.website',
        target,
        outcome.connectionVerified ? 'success' : 'error',
        outcome.summary,
      );
      res.json({
        outcome: {
          ...outcome,
          summary: aiSummary || outcome.summary,
        },
        aiSummaryUsed: Boolean(aiSummary),
      });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Website security check failed.',
      });
    }
  });

  app.post('/api/scan/github', requireFirebaseAuth, aiLimiter, async (req: AuthenticatedRequest, res) => {
    const target = typeof req.body?.target === 'string' ? req.body.target.trim() : '';
    const projectName =
      typeof req.body?.projectName === 'string' && req.body.projectName.trim()
        ? req.body.projectName.trim().slice(0, 120)
        : target;

    if (!target) {
      res.status(400).json({ error: 'GitHub repository is required.' });
      return;
    }

    try {
      const token = await resolveGithubAccessToken(req);
      const outcome = await runGithubCheck(target, token ?? undefined);
      let aiSummary: string | null = null;
      if (outcome.connectionVerified && outcome.findings.length > 0) {
        const aiRes = await summarizeAssessmentPlainly(projectName, outcome.findings);
        aiSummary = aiRes.summary;
      }
      recordServerAudit(
        req.user!.uid,
        'scan.github',
        target,
        outcome.connectionVerified ? 'success' : 'error',
        outcome.summary,
      );
      res.json({
        outcome: {
          ...outcome,
          summary: aiSummary || outcome.summary,
        },
        aiSummaryUsed: Boolean(aiSummary),
      });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'GitHub security check failed.',
      });
    }
  });

  app.post('/api/scan/snippet', requireFirebaseAuth, aiLimiter, async (req: AuthenticatedRequest, res) => {
    const content = typeof req.body?.content === 'string' ? req.body.content : '';
    const projectName =
      typeof req.body?.projectName === 'string' && req.body.projectName.trim()
        ? req.body.projectName.trim().slice(0, 120)
        : 'Code Snippet';

    if (!content.trim()) {
      res.status(400).json({ error: 'Paste code or package.json content to analyze.' });
      return;
    }
    if (content.length > 200_000) {
      res.status(400).json({ error: 'Snippet exceeds 200KB analysis limit.' });
      return;
    }

    try {
      const outcome = await runSnippetCheck(content, projectName);
      let aiSummary: string | null = null;
      if (outcome.connectionVerified && outcome.findings.length > 0) {
        const aiRes = await summarizeAssessmentPlainly(projectName, outcome.findings);
        aiSummary = aiRes.summary;
      }
      recordServerAudit(
        req.user!.uid,
        'scan.snippet',
        projectName,
        'success',
        outcome.summary,
      );
      res.json({
        outcome: {
          ...outcome,
          summary: aiSummary || outcome.summary,
        },
        aiSummaryUsed: Boolean(aiSummary),
      });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Snippet check failed.',
      });
    }
  });

  // =========================================================================
  // AGENTIC WEBSITE & APPLICATION AUDITOR
  // =========================================================================

  app.post(
    '/api/agentic-audit/run',
    requireFirebaseAuth,
    aiLimiter,
    async (req: AuthenticatedRequest, res) => {
      const targetType = req.body?.targetType === 'github' ? 'github' : req.body?.targetType === 'website' ? 'website' : null;
      const target = typeof req.body?.target === 'string' ? req.body.target.trim() : '';
      const projectName =
        typeof req.body?.projectName === 'string' && req.body.projectName.trim()
          ? req.body.projectName.trim().slice(0, 120)
          : undefined;
      const authorizedApiPaths = Array.isArray(req.body?.authorizedApiPaths)
        ? req.body.authorizedApiPaths
            .filter((p: unknown): p is string => typeof p === 'string')
            .slice(0, 5)
        : [];

      if (!targetType || !target) {
        res.status(400).json({
          error: 'Valid targetType ("website" | "github") and target are required.',
        });
        return;
      }

      try {
        if (targetType === 'website') {
          const audit = await runAgenticWebsiteAudit({
            target,
            projectName,
            authorizedApiPaths,
          });
          recordServerAudit(
            req.user!.uid,
            'agentic_audit.website',
            target,
            audit.connectionVerified ? 'success' : 'error',
            `${audit.auditId}: ${audit.findings.length} findings (${audit.checksRun} checks)`,
          );
          res.json({ audit });
          return;
        }

        const autoPrepareFixes = req.body?.autoPrepareFixes !== false;
        const { token: githubToken, canCreatePullRequests } =
          await resolveGithubWriteAccess(req);
        const audit = await runAgenticGithubAudit({
          target,
          projectName,
          githubToken,
          autoPrepareFixes,
        });
        if (audit.githubFixContext) {
          audit.githubFixContext.canCreatePullRequests = canCreatePullRequests;
        }
        recordServerAudit(
          req.user!.uid,
          'agentic_audit.github',
          target,
          audit.connectionVerified ? 'success' : 'error',
          `${audit.auditId}: ${audit.findings.length} findings (${audit.checksRun} checks)`,
        );
        res.json({ audit });
      } catch (err) {
        res.status(400).json({
          error: err instanceof Error ? err.message : 'Agentic audit failed.',
        });
      }
    },
  );

  // Prepare an AI-verified fix diff for a specific file-level finding discovered by Agentic Auditor
  app.post(
    '/api/agentic-audit/github-patch-finding',
    requireFirebaseAuth,
    aiLimiter,
    async (req: AuthenticatedRequest, res) => {
      try {
        const rawRepo =
          typeof req.body?.repoFullName === 'string' ? req.body.repoFullName.trim() : '';
        const parsed = parseRepoSlug(rawRepo);
        const baseBranch = validateBranchName(
          typeof req.body?.branch === 'string' && req.body.branch.trim()
            ? req.body.branch.trim()
            : 'main',
        );
        const finding = req.body?.finding as
          | {
              ruleKey?: unknown;
              title?: unknown;
              severity?: unknown;
              category?: unknown;
              affectedLocation?: unknown;
              plainSummary?: unknown;
              nextAction?: unknown;
            }
          | undefined;

        if (!finding || typeof finding.affectedLocation !== 'string' || typeof finding.ruleKey !== 'string') {
          res.status(400).json({ error: 'Finding details with affected file location are required.' });
          return;
        }

        const loc = finding.affectedLocation.trim();
        if (loc.startsWith('http://') || loc.startsWith('https://') || loc === parsed.slug) {
          res.status(400).json({
            error: 'Only file-specific findings can generate a single-file code patch.',
          });
          return;
        }

        const lineMatch = loc.match(/^(.*):(\d+)$/);
        const rawPath = lineMatch ? lineMatch[1] : loc;
        const lineNumber = lineMatch ? Number(lineMatch[2]) : 1;
        const filePath = validateRepoFilePath(rawPath);

        const token = await resolveGithubAccessToken(req);
        const fetched = await fetchSingleRepoFile(
          parsed.owner,
          parsed.repo,
          filePath,
          baseBranch,
          token ?? undefined,
        );
        if (!fetched.content) {
          res.status(400).json({ error: `Could not read ${filePath} from ${parsed.slug}.` });
          return;
        }

        const suffixToken = `_${filePath}`;
        const rawRuleKey = finding.ruleKey.trim();
        const derivedRuleId = rawRuleKey.endsWith(suffixToken)
          ? rawRuleKey.slice(0, rawRuleKey.length - suffixToken.length)
          : rawRuleKey.split('_')[0] || rawRuleKey;

        const severityVal =
          finding.severity === 'critical' ||
          finding.severity === 'high' ||
          finding.severity === 'medium' ||
          finding.severity === 'low'
            ? finding.severity
            : 'medium';

        const legacyCategory = 'secret' as const;

        const legacyFinding: LegacyDetectedFinding = {
          ruleId: derivedRuleId,
          category: legacyCategory,
          severity: severityVal,
          title: typeof finding.title === 'string' ? finding.title.slice(0, 200) : derivedRuleId,
          cwe: 'CWE-Other',
          filePath,
          lineNumber: Number.isFinite(lineNumber) && lineNumber > 0 ? lineNumber : 1,
          snippet: '',
          description:
            typeof finding.plainSummary === 'string' ? finding.plainSummary.slice(0, 1000) : '',
          remediation:
            typeof finding.nextAction === 'string' ? finding.nextAction.slice(0, 1000) : '',
        };

        const patchResult = await generateFindingPatchWithAi({
          finding: legacyFinding,
          fileContent: fetched.content,
        });

        const verification = verifyPatchDeterministic({
          filePath,
          originalCode: fetched.content,
          patchedCode: patchResult.patchedCode,
          targetRuleId: derivedRuleId,
        });

        const fixId = `fix_ai_${crypto
          .createHash('sha1')
          .update(`${filePath}:${rawRuleKey}`)
          .digest('hex')
          .slice(0, 10)}`;

        const proposedFix: ProposedRepoFix = {
          id: fixId,
          ruleKey: rawRuleKey,
          title: legacyFinding.title,
          severity: severityVal,
          filePath,
          action: 'update',
          summary:
            patchResult.explanation ||
            legacyFinding.remediation ||
            `Verified code fix for ${filePath}`,
          beforePreview: fetched.content.slice(0, 600),
          afterPreview: (patchResult.unifiedDiff || patchResult.patchedCode).slice(0, 800),
          updatedContent: patchResult.patchedCode,
        };

        recordServerAudit(
          req.user!.uid,
          'agentic_audit.patch_finding',
          `${parsed.slug}:${filePath}`,
          verification.passed ? 'success' : 'error',
          `Prepared verified fix for ${derivedRuleId}`,
        );

        res.json({
          proposedFix,
          verification,
          unifiedDiff: patchResult.unifiedDiff,
          regressionRisks: patchResult.regressionRisks,
        });
      } catch (err) {
        res.status(400).json({
          error:
            err instanceof Error
              ? err.message
              : 'Unable to prepare code fix for this finding.',
        });
      }
    },
  );

  // Directly apply human-approved fixes from Agentic Auditor onto GitHub (branch + PR)
  app.post(
    '/api/agentic-audit/github-apply-fixes',
    requireFirebaseAuth,
    apiLimiter,
    async (req: AuthenticatedRequest, res) => {
      const rawRepo =
        typeof req.body?.repoFullName === 'string' ? req.body.repoFullName.trim() : '';
      const humanApproved = req.body?.humanApproved === true;

      let parsed: { owner: string; repo: string; slug: string };
      let baseBranch: string;
      try {
        parsed = parseRepoSlug(rawRepo);
        baseBranch = validateBranchName(
          typeof req.body?.baseBranch === 'string' && req.body.baseBranch.trim()
            ? req.body.baseBranch.trim()
            : 'main',
        );
      } catch (err) {
        res.status(400).json({
          error: err instanceof Error ? err.message : 'Invalid repository or branch.',
        });
        return;
      }

      if (!humanApproved) {
        res.status(400).json({
          error:
            'Explicit human approval is required before HACKERA pushes fixes or opens a Pull Request on GitHub.',
        });
        return;
      }

      const rawFixes = Array.isArray(req.body?.fixes) ? req.body.fixes : [];
      if (rawFixes.length === 0 || rawFixes.length > 15) {
        res.status(400).json({
          error: 'Select between 1 and 15 reviewed fixes to apply.',
        });
        return;
      }

      const sanitizedFixes: ProposedRepoFix[] = [];
      try {
        for (const item of rawFixes) {
          if (!item || typeof item !== 'object') {
            throw new Error('Malformed fix entry.');
          }
          const rec = item as Record<string, unknown>;
          const filePath = validateRepoFilePath(String(rec['filePath'] || ''));
          const updatedContent =
            typeof rec['updatedContent'] === 'string' ? rec['updatedContent'] : '';
          if (!updatedContent || updatedContent.length > 400_000) {
            throw new Error(`Invalid updated content length for ${filePath}.`);
          }
          if (filePath.endsWith('package.json')) {
            JSON.parse(updatedContent);
          }
          const sev = rec['severity'];
          const normalizedSeverity: ProposedRepoFix['severity'] =
            sev === 'critical' || sev === 'high' || sev === 'medium' || sev === 'low'
              ? sev
              : 'medium';

          sanitizedFixes.push({
            id: typeof rec['id'] === 'string' ? rec['id'].slice(0, 120) : `fix_${filePath}`,
            ruleKey:
              typeof rec['ruleKey'] === 'string'
                ? rec['ruleKey'].slice(0, 200)
                : 'agentic_fix',
            title:
              typeof rec['title'] === 'string' && rec['title'].trim()
                ? rec['title'].trim().slice(0, 200)
                : `Apply fix to ${filePath}`,
            severity: normalizedSeverity,
            filePath,
            action: rec['action'] === 'create' ? 'create' : 'update',
            summary:
              typeof rec['summary'] === 'string'
                ? rec['summary'].slice(0, 800)
                : `Security remediation applied by HACKERA Agentic Auditor to ${filePath}.`,
            beforePreview: '',
            afterPreview: '',
            updatedContent,
          });
        }
      } catch (err) {
        res.status(400).json({
          error: err instanceof Error ? err.message : 'Invalid fix payload.',
        });
        return;
      }

      const { token, canCreatePullRequests } = await resolveGithubWriteAccess(req);
      if (!token) {
        res.status(401).json({
          error: 'Connect your GitHub account in Integrations before applying fixes to GitHub.',
        });
        return;
      }
      if (!canCreatePullRequests) {
        res.status(403).json({
          error:
            'Your GitHub connection is read-only. Re-authorize with Full Access (Contents & Pull requests) in Integrations to push fixes.',
        });
        return;
      }

      try {
        const result = await applyImportantRepoFixes({
          token,
          slug: parsed.slug,
          defaultBranch: baseBranch,
          fixes: sanitizedFixes,
        });

        const summary = `Agentic Auditor opened Pull Request #${result.prNumber} on ${parsed.slug} with ${result.appliedFixes.length} verified fix${result.appliedFixes.length === 1 ? '' : 'es'} (never auto-merged).`;

        recordServerAudit(
          req.user!.uid,
          'agentic_audit.github_pr',
          `${parsed.slug}#${result.prNumber}`,
          'success',
          `${result.appliedFixes.length} fix(es) on branch ${result.fixBranch}`,
        );

        res.json({
          repoFullName: parsed.slug,
          baseBranch,
          fixBranch: result.fixBranch,
          prNumber: result.prNumber,
          prUrl: result.prUrl,
          appliedFixes: result.appliedFixes,
          summary,
        });
      } catch (err) {
        recordServerAudit(
          req.user!.uid,
          'agentic_audit.github_pr',
          parsed.slug,
          'error',
          err instanceof Error ? err.message : 'Direct GitHub fix failed',
        );
        res.status(400).json({
          error:
            err instanceof Error
              ? err.message
              : 'Unable to push fixes and create Pull Request on GitHub.',
        });
      }
    },
  );

  // =========================================================================
  // AI SECURITY ADVISOR & AI ACTION GUIDE ("What to do & How to do it")
  // =========================================================================

  app.post(
    '/api/findings/explain',
    requireFirebaseAuth,
    aiLimiter,
    async (req: AuthenticatedRequest, res) => {
      const f = req.body?.finding as Record<string, unknown> | undefined;
      if (!f || typeof f['title'] !== 'string' || typeof f['evidence'] !== 'string') {
        res.status(400).json({ error: 'Valid finding details are required.' });
        return;
      }
      const question =
        typeof req.body?.question === 'string' ? req.body.question.trim().slice(0, 600) : undefined;

      try {
        const explanation = await explainFindingInPlainEnglish({
          title: String(f['title']),
          severity: String(f['severity'] || 'medium'),
          category: String(f['category'] || 'headers'),
          evidence: String(f['evidence']),
          plainSummary: String(f['plainSummary'] || ''),
          whyItMatters: String(f['whyItMatters'] || ''),
          remediationGuide: String(f['remediationGuide'] || ''),
          fixSnippet: typeof f['fixSnippet'] === 'string' ? f['fixSnippet'] : null,
          question,
        });
        recordServerAudit(
          req.user!.uid,
          'ai.finding.explain',
          String(f['title']).slice(0, 80),
          'success',
          explanation.aiAvailable ? 'Gemini guidance generated' : 'Deterministic fallback used',
        );
        res.json(explanation);
      } catch {
        res.status(500).json({ error: 'Failed to generate tailored guidance.' });
      }
    },
  );

  app.post('/api/ai/guide', requireFirebaseAuth, aiLimiter, async (req: AuthenticatedRequest, res) => {
    try {
      const rawOpen = Array.isArray(req.body?.openFindings) ? req.body.openFindings : [];
      const openFindings = rawOpen
        .filter((item: unknown) => item && typeof item === 'object')
        .slice(0, 12)
        .map((item: unknown) => {
          const obj = item as Record<string, unknown>;
          return {
            title: String(obj['title'] || ''),
            severity: String(obj['severity'] || 'medium'),
            category: String(obj['category'] || 'headers'),
            nextAction: String(obj['nextAction'] || ''),
            projectName: typeof obj['projectName'] === 'string' ? obj['projectName'] : undefined,
          };
        });

      const question =
        typeof req.body?.question === 'string' && req.body.question.trim()
          ? req.body.question.trim().slice(0, 600)
          : undefined;

      const guide = await generateWorkspaceActionGuide({
        projectsCount: Number(req.body?.projectsCount) || 0,
        githubConnected: Boolean(req.body?.githubConnected),
        githubAccountLogin:
          typeof req.body?.githubAccountLogin === 'string' ? req.body.githubAccountLogin : null,
        canCreatePullRequests: Boolean(req.body?.canCreatePullRequests),
        openFindings,
        verifiedFixesCount: Number(req.body?.verifiedFixesCount) || 0,
        guardEventsCount: Number(req.body?.guardEventsCount) || 0,
        activeTab: typeof req.body?.activeTab === 'string' ? req.body.activeTab : 'overview',
        question,
      });

      recordServerAudit(
        req.user!.uid,
        'ai.guide',
        typeof req.body?.activeTab === 'string' ? req.body.activeTab : 'overview',
        'success',
        question ? 'Answered workspace how-to question' : 'Generated next-step guide',
      );
      res.json(guide);
    } catch {
      res.status(500).json({ error: 'Unable to generate AI guide right now.' });
    }
  });

  // =========================================================================
  // API & AI RUNTIME PROTECTION MANAGEMENT (Server-persisted guard keys/events)
  // =========================================================================

  app.post('/api/protect/sync', requireFirebaseAuth, (req: AuthenticatedRequest, res) => {
    const projectId = typeof req.body?.projectId === 'string' ? req.body.projectId.trim() : '';
    if (!projectId) {
      res.status(400).json({ error: 'projectId is required.' });
      return;
    }
    const rules = sanitizePolicyRules(req.body?.rules);
    const saved = upsertServerGuardPolicy(req.user!.uid, projectId, rules);
    res.json({
      guardKeyPrefix: saved.guardKeyPrefix,
      rules: saved.rules,
      updatedAt: saved.updatedAt,
    });
  });

  app.post('/api/protect/guard-key', requireFirebaseAuth, apiLimiter, (req: AuthenticatedRequest, res) => {
    const projectId = typeof req.body?.projectId === 'string' ? req.body.projectId.trim() : '';
    if (!projectId) {
      res.status(400).json({ error: 'projectId is required.' });
      return;
    }
    const rules = req.body?.rules ? sanitizePolicyRules(req.body.rules) : undefined;
    const issued = issueServerGuardKey(req.user!.uid, projectId, rules);
    recordServerAudit(
      req.user!.uid,
      'protect.guard_key.issue',
      projectId,
      'success',
      `Issued live guard key ${issued.guardKeyPrefix}`,
    );
    res.json({
      guardKey: issued.guardKey,
      guardKeyPrefix: issued.guardKeyPrefix,
      note: 'Store this key securely in your backend environment. HACKERA only stores a SHA-256 hash.',
    });
  });

  app.post('/api/protect/evaluate', requireFirebaseAuth, apiLimiter, (req: AuthenticatedRequest, res) => {
    const projectId = typeof req.body?.projectId === 'string' ? req.body.projectId.trim() : '';
    const payload = typeof req.body?.payload === 'string' ? req.body.payload : '';
    if (!projectId || !payload) {
      res.status(400).json({ error: 'projectId and string payload are required.' });
      return;
    }

    const existing = getServerGuardPolicy(req.user!.uid, projectId);
    const rules = req.body?.rules ? sanitizePolicyRules(req.body.rules) : existing?.rules ?? sanitizePolicyRules({});
    upsertServerGuardPolicy(req.user!.uid, projectId, rules);

    const originHeader = typeof req.headers.origin === 'string' ? req.headers.origin : undefined;
    const recentCount = countAndTrackRecentRequests(projectId);
    const evaluation = evaluatePayloadAgainstPolicy(payload, originHeader, rules, recentCount);

    const event = recordServerGuardEvent({
      ownerId: req.user!.uid,
      projectId,
      source: 'policy_sandbox_test',
      decision: evaluation.decision,
      ruleTriggered: evaluation.ruleTriggered,
      payloadPreview: createPreviewText(payload),
      estimatedTokens: evaluation.estimatedTokens,
    });

    res.json({ evaluation, event });
  });

  app.get('/api/protect/live-events/:projectId', requireFirebaseAuth, (req: AuthenticatedRequest, res) => {
    const projectId = String(req.params['projectId'] || '').trim();
    const policy = projectId ? getServerGuardPolicy(req.user!.uid, projectId) : null;
    const events = getLiveGuardEventsForProject(req.user!.uid, projectId || undefined);
    res.json({
      guardKeyPrefix: policy?.guardKeyPrefix ?? null,
      events,
    });
  });

  app.delete('/api/protect/project/:projectId', requireFirebaseAuth, (req: AuthenticatedRequest, res) => {
    const projectId = String(req.params['projectId'] || '').trim();
    if (projectId) {
      deleteServerGuardProject(req.user!.uid, projectId);
    }
    res.json({ ok: true });
  });

  // =========================================================================
  // ACTION CENTER: REPOSITORY INSPECT, DIFF PREVIEWS & HUMAN-APPROVED PR
  // =========================================================================

  app.post(
    '/api/action-center/inspect',
    requireFirebaseAuth,
    aiLimiter,
    async (req: AuthenticatedRequest, res) => {
      const rawRepo =
        typeof req.body?.repoFullName === 'string' ? req.body.repoFullName.trim() : '';
      let parsed: { owner: string; repo: string; slug: string };
      try {
        parsed = parseRepoSlug(rawRepo);
      } catch (err) {
        res.status(400).json({
          error: err instanceof Error ? err.message : 'Invalid repository.',
        });
        return;
      }

      try {
        const tokenInfo = await getValidGithubAccessToken(req.user!.uid);
        const sid = req.cookies?.[SESSION_COOKIE_NAME] as string | undefined;
        const cookieSession = getSessionInfo(sid);
        const effectiveToken = tokenInfo.token ?? cookieSession?.accessToken ?? null;

        const outcome = await runGithubCheck(parsed.slug, effectiveToken ?? undefined);
        if (!outcome.connectionVerified) {
          res.status(400).json({
            error: outcome.errorDetail ?? `Unable to inspect ${parsed.slug}.`,
          });
          return;
        }

        const defaultBranch =
          typeof outcome.connectionMeta['defaultBranch'] === 'string'
            ? outcome.connectionMeta['defaultBranch']
            : 'main';
        const treePathsRaw = outcome.rawSnapshot['treePaths'];
        const treePaths = Array.isArray(treePathsRaw)
          ? treePathsRaw.filter((p): p is string => typeof p === 'string')
          : [];

        const proposedFixes = await planImportantRepoFixes({
          token: effectiveToken,
          slug: parsed.slug,
          defaultBranch,
          treePaths,
          findings: outcome.findings,
        });

        let canCreatePullRequests = tokenInfo.canCreatePullRequests && Boolean(tokenInfo.token);
        let integrationState = tokenInfo.state;
        if (!canCreatePullRequests && cookieSession?.accessToken) {
          const scopeSet = new Set(cookieSession.scope.split(/[\s,]+/).filter(Boolean));
          if (scopeSet.has('repo') || scopeSet.has('public_repo')) {
            canCreatePullRequests = true;
            integrationState = 'connected';
          }
        }

        recordServerAudit(
          req.user!.uid,
          'action_center.inspect',
          parsed.slug,
          'success',
          `${outcome.findings.length} finding(s), ${proposedFixes.length} fix preview(s)`,
        );

        res.json({
          repoFullName: parsed.slug,
          defaultBranch,
          outcome,
          proposedFixes,
          integrationState,
          canCreatePullRequests,
        });
      } catch (err) {
        res.status(400).json({
          error: err instanceof Error ? err.message : 'Repository inspection failed.',
        });
      }
    },
  );

  app.post(
    '/api/action-center/approve-pr',
    requireFirebaseAuth,
    apiLimiter,
    async (req: AuthenticatedRequest, res) => {
      const rawRepo =
        typeof req.body?.repoFullName === 'string' ? req.body.repoFullName.trim() : '';
      const humanApproved = req.body?.humanApproved === true;
      const fixIds = Array.isArray(req.body?.fixIds)
        ? req.body.fixIds.filter((id: unknown): id is string => typeof id === 'string')
        : [];

      let parsed: { owner: string; repo: string; slug: string };
      try {
        parsed = parseRepoSlug(rawRepo);
      } catch (err) {
        res.status(400).json({
          error: err instanceof Error ? err.message : 'Invalid repository.',
        });
        return;
      }

      if (!humanApproved) {
        res.status(400).json({
          error:
            'Explicit human approval is required before HACKERA creates a branch or opens a Pull Request.',
        });
        return;
      }

      if (fixIds.length === 0) {
        res.status(400).json({
          error: 'Select at least one reviewed fix diff before approving.',
        });
        return;
      }

      const tokenInfo = await getValidGithubAccessToken(req.user!.uid);
      const sid = req.cookies?.[SESSION_COOKIE_NAME] as string | undefined;
      const cookieSession = getSessionInfo(sid);
      const effectiveToken = tokenInfo.token ?? cookieSession?.accessToken ?? null;

      if (!effectiveToken) {
        res.status(401).json({
          error: 'Authorize GitHub in Integrations before creating a Pull Request.',
        });
        return;
      }

      const cookieCanWrite = Boolean(
        cookieSession?.scope &&
          cookieSession.scope
            .split(/[\s,]+/)
            .some((s) => s === 'repo' || s === 'public_repo'),
      );

      if (!tokenInfo.canCreatePullRequests && !cookieCanWrite) {
        res.status(403).json({
          error:
            'Your current GitHub authorization is read-only. Grant write access (repo / public_repo or Contents + Pull requests) to open Pull Requests.',
        });
        return;
      }

      let baseBranch = 'main';
      try {
        const outcome = await runGithubCheck(parsed.slug, effectiveToken);
        if (!outcome.connectionVerified) {
          res.status(400).json({
            error: outcome.errorDetail ?? `Unable to access ${parsed.slug}.`,
          });
          return;
        }

        baseBranch =
          typeof outcome.connectionMeta['defaultBranch'] === 'string'
            ? outcome.connectionMeta['defaultBranch']
            : 'main';
        const treePathsRaw = outcome.rawSnapshot['treePaths'];
        const treePaths = Array.isArray(treePathsRaw)
          ? treePathsRaw.filter((p): p is string => typeof p === 'string')
          : [];

        const plannedFixes = await planImportantRepoFixes({
          token: effectiveToken,
          slug: parsed.slug,
          defaultBranch: baseBranch,
          treePaths,
          findings: outcome.findings,
        });

        const selectedIdSet = new Set(fixIds);
        const chosenFixes = plannedFixes.filter((f) => selectedIdSet.has(f.id));
        if (chosenFixes.length === 0) {
          res.status(400).json({
            error:
              'None of the selected fixes remain applicable on the target branch. Re-inspect the repository and review updated diffs.',
          });
          return;
        }

        const result = await applyImportantRepoFixes({
          token: effectiveToken,
          slug: parsed.slug,
          defaultBranch: baseBranch,
          fixes: chosenFixes,
        });

        const summary = `User-approved Pull Request #${result.prNumber} opened on ${parsed.slug} with ${result.appliedFixes.length} fix${result.appliedFixes.length === 1 ? '' : 'es'} (never auto-merged).`;

        recordServerAudit(
          req.user!.uid,
          'action_center.approve_pr',
          `${parsed.slug}#${result.prNumber}`,
          'success',
          summary,
        );

        res.json({
          repoFullName: parsed.slug,
          baseBranch,
          fixBranch: result.fixBranch,
          prNumber: result.prNumber,
          prUrl: result.prUrl,
          appliedFixes: result.appliedFixes,
          summary,
        });
      } catch (err) {
        const msg =
          err instanceof Error ? err.message : 'Failed to create Pull Request.';
        recordServerAudit(
          req.user!.uid,
          'action_center.approve_pr',
          parsed.slug,
          'error',
          msg,
        );
        res.status(400).json({ error: msg });
      }
    },
  );

  // =========================================================================
  // PRESERVED LEGACY HACKERA SCANNER / PATCH / PR ROUTES
  // =========================================================================

  // 7. Execute static, secret, permission, dependency, and optional AI scan
  app.post('/api/scan/execute', requireFirebaseAuth, aiLimiter, async (req: AuthenticatedRequest, res) => {
    try {
      const sourceType = req.body?.sourceType === 'github' ? 'github' : 'workspace';
      const includeAiAudit = Boolean(req.body?.includeAiAudit);
      const checkDependencies = req.body?.checkDependencies !== false;

      let files: ScannedFileInput[] = [];
      let targetLabel = 'workspace';

      if (sourceType === 'github') {
        const rawRepo = typeof req.body?.repoFullName === 'string' ? req.body.repoFullName : '';
        const { owner, repo } = parseGitHubRepoInput(rawRepo);
        const branch = validateBranchName(
          typeof req.body?.branch === 'string' && req.body.branch.trim() ? req.body.branch : 'main',
        );
        const token = await resolveGithubAccessToken(req);

        files = await fetchRepositoryFiles(owner, repo, branch, token ?? undefined);
        targetLabel = `${owner}/${repo}@${branch}`;
      } else {
        const rawFiles = Array.isArray(req.body?.files) ? req.body.files : [];
        if (rawFiles.length === 0 || rawFiles.length > 40) {
          res.status(400).json({ error: 'Provide between 1 and 40 source files to scan.' });
          return;
        }
        files = rawFiles.map((f: unknown) => {
          if (!f || typeof f !== 'object') throw new Error('Invalid file entry.');
          const entry = f as { path?: unknown; content?: unknown };
          if (typeof entry.path !== 'string' || typeof entry.content !== 'string') {
            throw new Error('Each file must contain string path and content.');
          }
          if (entry.content.length > 200_000) {
            throw new Error(`File "${entry.path}" exceeds 200KB analysis limit.`);
          }
          return {
            path: validateRepoFilePath(entry.path),
            content: entry.content,
          };
        });
        targetLabel = typeof req.body?.projectName === 'string' ? req.body.projectName.slice(0, 80) : 'workspace';
      }

      if (files.length === 0) {
        res.status(400).json({ error: 'No scannable source or configuration files were found.' });
        return;
      }

      const scanResult = await runFullSecurityScan(files, { checkDependencies });

      let aiSummary: string | null = null;
      let aiFindingsCount = 0;

      if (includeAiAudit) {
        try {
          const aiOutput = await runAiDeepCodeAudit(files);
          aiSummary = aiOutput.summary;
          for (const af of aiOutput.findings) {
            const exists = scanResult.findings.some(
              (existing) =>
                existing.filePath === af.filePath &&
                Math.abs(existing.lineNumber - af.lineNumber) <= 2,
            );
            if (!exists) {
              aiFindingsCount += 1;
              scanResult.findings.push({
                category: af.category,
                severity: af.severity,
                title: af.title,
                ruleId: 'AI-AUDIT-001',
                cwe: af.cwe || 'CWE-Other',
                filePath: af.filePath,
                lineNumber: Math.max(1, af.lineNumber || 1),
                snippet: '(AI logic audit finding)',
                description: af.description,
                remediation: af.remediation,
              });
              scanResult.counts[af.severity] += 1;
              if (af.category === 'permission') scanResult.counts.permission += 1;
            }
          }
          scanResult.deploymentGatePassed =
            scanResult.counts.critical === 0 &&
            scanResult.counts.secret === 0 &&
            scanResult.findings.filter(
              (f) => f.category === 'permission' && (f.severity === 'critical' || f.severity === 'high'),
            ).length === 0;
        } catch (aiErr) {
          aiSummary =
            aiErr instanceof Error
              ? `AI deep audit skipped: ${aiErr.message}`
              : 'AI deep audit unavailable.';
        }
      }

      const fileSnapshots: Record<string, string> = {};
      for (const f of files) {
        if (f.content.length <= 24_000) {
          fileSnapshots[f.path] = f.content;
        }
      }

      recordServerAudit(
        req.user!.uid,
        'scan.execute',
        targetLabel,
        'success',
        `Scanned ${scanResult.filesAnalyzed} files (${scanResult.findings.length} findings)`,
      );

      res.json({
        ...scanResult,
        aiAnalysisIncluded: includeAiAudit && aiSummary !== null && !aiSummary.startsWith('AI deep audit skipped'),
        aiSummary,
        aiFindingsCount,
        fileSnapshots,
      });
    } catch (err) {
      recordServerAudit(
        req.user!.uid,
        'scan.execute',
        'error',
        'error',
        err instanceof Error ? err.message : 'Scan failed',
      );
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Security scan failed.',
      });
    }
  });

  // 8. Generate AI vulnerability explanation & patch suggestion
  app.post('/api/ai/explain-patch', requireFirebaseAuth, aiLimiter, async (req: AuthenticatedRequest, res) => {
    try {
      const finding = req.body?.finding as LegacyDetectedFinding | undefined;
      if (!finding || typeof finding.filePath !== 'string' || typeof finding.ruleId !== 'string') {
        res.status(400).json({ error: 'Valid finding object is required.' });
        return;
      }

      let fileContent = typeof req.body?.fileContent === 'string' ? req.body.fileContent : '';
      if (!fileContent && typeof req.body?.repoFullName === 'string') {
        const { owner, repo } = parseGitHubRepoInput(req.body.repoFullName);
        const branch = validateBranchName(
          typeof req.body?.branch === 'string' && req.body.branch ? req.body.branch : 'main',
        );
        const token = await resolveGithubAccessToken(req);
        const fetched = await fetchSingleRepoFile(owner, repo, finding.filePath, branch, token ?? undefined);
        fileContent = fetched.content;
      }

      if (!fileContent) {
        res.status(400).json({ error: 'Source file content is required to generate an accurate patch.' });
        return;
      }

      const patchResult = await generateFindingPatchWithAi({ finding, fileContent });
      recordServerAudit(
        req.user!.uid,
        'ai.patch.generate',
        `${finding.filePath}:${finding.lineNumber}`,
        'success',
        `Generated patch for ${finding.ruleId}`,
      );
      res.json(patchResult);
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'AI patch generation failed.',
      });
    }
  });

  // 9. Deterministic fix verification & regression checks
  app.post('/api/verify-patch', requireFirebaseAuth, aiLimiter, async (req: AuthenticatedRequest, res) => {
    try {
      const filePath = validateRepoFilePath(String(req.body?.filePath || ''));
      const originalCode = typeof req.body?.originalCode === 'string' ? req.body.originalCode : '';
      const patchedCode = typeof req.body?.patchedCode === 'string' ? req.body.patchedCode : '';
      const targetRuleId = typeof req.body?.targetRuleId === 'string' ? req.body.targetRuleId : '';
      const findingTitle = typeof req.body?.findingTitle === 'string' ? req.body.findingTitle : targetRuleId;

      if (!originalCode || !patchedCode || !targetRuleId) {
        res.status(400).json({ error: 'originalCode, patchedCode, and targetRuleId are required.' });
        return;
      }

      const verification = verifyPatchDeterministic({
        filePath,
        originalCode,
        patchedCode,
        targetRuleId,
      });

      let aiSummary = '';
      try {
        aiSummary = await generateVerificationSummary({
          findingTitle,
          checks: verification.checks,
          unifiedDiff: typeof req.body?.unifiedDiff === 'string' ? req.body.unifiedDiff : '',
        });
      } catch {
        aiSummary = verification.passed
          ? 'Deterministic checks verified the target rule is cleared with zero regressions.'
          : 'Verification failed one or more deterministic safety checks.';
      }

      recordServerAudit(
        req.user!.uid,
        'patch.verify',
        filePath,
        verification.passed ? 'success' : 'error',
        `Rule ${targetRuleId}: ${verification.passed ? 'passed' : 'failed'}`,
      );

      res.json({ ...verification, aiSummary });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Patch verification failed.',
      });
    }
  });

  // 10. Direct GitHub Pull Request — requires explicit human approval
  app.post('/api/github/pull-request', requireFirebaseAuth, apiLimiter, async (req: AuthenticatedRequest, res) => {
    if (!isAllowedRequestOrigin(req.headers.origin)) {
      recordServerAudit(req.user!.uid, 'github.pr.create', 'origin', 'denied', 'Origin mismatch');
      res.status(403).json({ error: 'Forbidden origin' });
      return;
    }

    if (req.body?.humanApproved !== true) {
      recordServerAudit(req.user!.uid, 'github.pr.create', 'approval', 'denied', 'Missing explicit human approval');
      res.status(400).json({ error: 'Explicit human approval is required before modifying repositories or creating a PR.' });
      return;
    }

    const token = await resolveGithubAccessToken(req);
    if (!token) {
      res.status(401).json({ error: 'Connect your GitHub account via OAuth before creating a Pull Request.' });
      return;
    }

    try {
      const { owner, repo } = parseGitHubRepoInput(String(req.body?.repoFullName || ''));
      const baseBranch = validateBranchName(String(req.body?.baseBranch || 'main'));
      const filePath = validateRepoFilePath(String(req.body?.filePath || ''));
      const patchedCode = typeof req.body?.patchedCode === 'string' ? req.body.patchedCode : '';
      const title = typeof req.body?.title === 'string' ? req.body.title.trim() : '';
      const body = typeof req.body?.body === 'string' ? req.body.body.trim() : '';

      if (!patchedCode || !title) {
        res.status(400).json({ error: 'Patched code and Pull Request title are required.' });
        return;
      }

      const suffix = crypto.randomBytes(3).toString('hex');
      const newBranchName = validateBranchName(`hackera/fix-${suffix}`);

      const pr = await createGitHubPullRequest({
        token,
        owner,
        repo,
        baseBranch,
        newBranchName,
        filePath,
        patchedContent: patchedCode,
        commitMessage: `security(hackera): ${title}`,
        prTitle: title,
        prBody: `${body}\n\n---\n*Human-approved via HACKERA Security Platform by ${req.user!.email}*`,
      });

      recordServerAudit(
        req.user!.uid,
        'github.pr.create',
        `${owner}/${repo}#${pr.prNumber}`,
        'success',
        `Opened PR ${pr.prUrl}`,
      );
      res.json(pr);
    } catch (err) {
      recordServerAudit(
        req.user!.uid,
        'github.pr.create',
        String(req.body?.repoFullName || 'unknown'),
        'error',
        err instanceof Error ? err.message : 'PR creation failed',
      );
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Failed to create GitHub Pull Request.',
      });
    }
  });

  // 11. Server-side security audit logs for current user
  app.get('/api/audit/server', requireFirebaseAuth, (req: AuthenticatedRequest, res) => {
    res.json({ logs: getRecentServerAuditLogs(req.user!.uid) });
  });

  return app;
}

async function startServer() {
  const app = createApp();
  const port = Number(process.env['PORT'] || 3000);

  if (process.env['NODE_ENV'] !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve('dist');
    app.use(express.static(distPath));
    app.get(/.*/, (_req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  app.listen(port, '0.0.0.0', () => {
    console.log(`HACKERA server listening on http://0.0.0.0:${port}`);
  });
}

if (process.env['NODE_ENV'] !== 'test') {
  startServer();
}
