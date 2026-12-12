import 'dotenv/config';
import crypto from 'node:crypto';
import path from 'node:path';
import cookieParser from 'cookie-parser';
import express from 'express';
import { createServer as createViteServer } from 'vite';
import {
  generateFindingPatchWithAi,
  generateVerificationSummary,
  runAiDeepCodeAudit,
} from './server/aiAnalyzer.ts';
import {
  createGitHubPullRequest,
  fetchGitHubUser,
  fetchRepoInfo,
  fetchRepositoryFiles,
  fetchSingleRepoFile,
  fetchUserRepositories,
} from './server/githubService.ts';
import {
  SESSION_COOKIE_NAME,
  STATE_COOKIE_NAME,
  consumeOAuthState,
  createOAuthState,
  deleteSessionToken,
  getRedirectUri,
  getSessionInfo,
  isAllowedRequestOrigin,
  renderOAuthCallbackHtml,
  saveSessionToken,
} from './server/oauthHelpers.ts';
import {
  runFullSecurityScan,
  type DetectedFinding,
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
  validateBranchName,
  validateRepoFilePath,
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

export function createApp() {
  const app = express();
  app.set('trust proxy', 1);
  app.use(applySecurityHeaders);
  app.use(express.json({ limit: '2mb' }));
  app.use(cookieParser());

  const apiLimiter = createRateLimiter({ windowMs: 60_000, maxRequests: 60, keyPrefix: 'api' });
  const aiLimiter = createRateLimiter({ windowMs: 60_000, maxRequests: 20, keyPrefix: 'ai' });

  app.get('/api/health', (_req, res) => {
    res.json({ status: 'ok', service: 'hackera' });
  });

  // 1. Initiate GitHub OAuth with least-privilege scope selection
  app.get('/api/auth/url', requireFirebaseAuth, apiLimiter, (req: AuthenticatedRequest, res) => {
    const clientId = process.env['GITHUB_CLIENT_ID'];
    if (!clientId) {
      res.status(400).json({
        error: 'GITHUB_CLIENT_ID is not configured in Settings > Secrets.',
        missingConfig: true,
      });
      return;
    }

    const scopeMode = req.query['scopeMode'] === 'full' ? 'full' : 'public';
    const scope = scopeMode === 'full' ? 'read:user repo' : 'read:user public_repo';

    const { state, nonce } = createOAuthState(scope);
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
      const sessionId = crypto.randomBytes(32).toString('hex');
      saveSessionToken(
        sessionId,
        tokenData.access_token,
        ghUser.login,
        ghUser.avatar_url,
        tokenData.scope || stateCheck.scope || 'read:user',
      );

      res.cookie(SESSION_COOKIE_NAME, sessionId, {
        ...BASE_COOKIE_OPTIONS,
        maxAge: 7 * 24 * 60 * 60 * 1000,
      });
      res.type('html').send(renderOAuthCallbackHtml(true));
    } catch (err) {
      console.error('OAuth callback error:', err);
      res.status(500).type('html').send(renderOAuthCallbackHtml(false, 'GitHub token exchange failed'));
    }
  });

  // 3. GitHub OAuth connection status
  app.get('/api/auth/status', requireFirebaseAuth, (req: AuthenticatedRequest, res) => {
    const sid = req.cookies?.[SESSION_COOKIE_NAME] as string | undefined;
    const session = getSessionInfo(sid);
    res.json({
      connected: Boolean(session),
      githubLogin: session?.githubLogin || null,
      githubAvatarUrl: session?.githubAvatarUrl || null,
      scope: session?.scope || null,
      oauthConfigured: Boolean(process.env['GITHUB_CLIENT_ID'] && process.env['GITHUB_CLIENT_SECRET']),
    });
  });

  // 4. GitHub OAuth disconnect with strict Origin CSRF check
  app.post('/api/auth/logout', requireFirebaseAuth, (req: AuthenticatedRequest, res) => {
    if (!isAllowedRequestOrigin(req.headers.origin)) {
      recordServerAudit(req.user!.uid, 'github.oauth.logout', 'session', 'denied', 'Invalid origin header');
      res.status(403).json({ error: 'Forbidden origin' });
      return;
    }
    const sid = req.cookies?.[SESSION_COOKIE_NAME] as string | undefined;
    deleteSessionToken(sid);
    res.clearCookie(SESSION_COOKIE_NAME, BASE_COOKIE_OPTIONS);
    recordServerAudit(req.user!.uid, 'github.oauth.logout', 'session', 'success', 'Disconnected GitHub session');
    res.json({ ok: true });
  });

  // 5. List authenticated user's GitHub repositories
  app.get('/api/github/repos', requireFirebaseAuth, apiLimiter, async (req: AuthenticatedRequest, res) => {
    const sid = req.cookies?.[SESSION_COOKIE_NAME] as string | undefined;
    const session = getSessionInfo(sid);
    if (!session) {
      res.status(401).json({ error: 'GitHub account not connected.' });
      return;
    }

    try {
      const repos = await fetchUserRepositories(session.accessToken);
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
      const sid = req.cookies?.[SESSION_COOKIE_NAME] as string | undefined;
      const session = getSessionInfo(sid);

      const info = await fetchRepoInfo(owner, repo, session?.accessToken);
      recordServerAudit(req.user!.uid, 'github.inspect', info.full_name, 'success', 'Fetched repository metadata');
      res.json({ repo: info });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Failed to inspect repository.',
      });
    }
  });

  // 7. Execute real static, secret, permission, dependency, and optional AI scan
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
        const sid = req.cookies?.[SESSION_COOKIE_NAME] as string | undefined;
        const session = getSessionInfo(sid);

        files = await fetchRepositoryFiles(owner, repo, branch, session?.accessToken);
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
      const finding = req.body?.finding as DetectedFinding | undefined;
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
        const sid = req.cookies?.[SESSION_COOKIE_NAME] as string | undefined;
        const session = getSessionInfo(sid);
        const fetched = await fetchSingleRepoFile(owner, repo, finding.filePath, branch, session?.accessToken);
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

  // 9. Run deterministic fix verification & regression checks (+ AI summary)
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

  // 10. Create GitHub Pull Request — requires explicit human approval & verified patch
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

    const sid = req.cookies?.[SESSION_COOKIE_NAME] as string | undefined;
    const session = getSessionInfo(sid);
    if (!session) {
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
        token: session.accessToken,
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
