import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  fetchGithubAccount,
  type GithubRepoSummary,
} from './github-autofix.ts';
import { decryptSecret, encryptSecret, verifyOAuthState } from './security.ts';

export type IntegrationState =
  | 'not_connected'
  | 'connecting'
  | 'connected'
  | 'permission_limited'
  | 'reauthorization_required'
  | 'connection_failed'
  | 'disconnected';

export interface GithubAppConfig {
  configured: boolean;
  appConfigured: boolean;
  oauthConfigured: boolean;
  clientId: string | null;
  clientSecret: string | null;
  oauthClientId: string | null;
  oauthClientSecret: string | null;
  appSlug: string | null;
  appId: string | null;
  privateKey: string | null;
}

export interface SanitizedIntegrationStatus {
  provider: 'github_app' | 'github_oauth';
  configured: boolean;
  appConfigured: boolean;
  oauthConfigured: boolean;
  appSlug: string | null;
  state: IntegrationState;
  accountLogin: string | null;
  accountName: string | null;
  avatarUrl: string | null;
  installationId: string | null;
  manageInstallationUrl: string | null;
  permissions: Record<string, string> | null;
  scopes: string | null;
  selectedRepos: string[];
  canCreatePullRequests: boolean;
  tokenExpiresAt: string | null;
  lastError: string | null;
  lastVerifiedAt: string | null;
  revokedAt: string | null;
  updatedAt: string | null;
}

interface StoredCredentialRecord {
  uid: string;
  provider: 'github_app' | 'github_oauth';
  state: IntegrationState;
  accountLogin: string | null;
  accountName: string | null;
  avatarUrl: string | null;
  installationId: string | null;
  appSlug: string | null;
  scopes: string | null;
  permissions: Record<string, string> | null;
  selectedRepos: string[];
  encryptedAccessToken: string | null;
  encryptedRefreshToken: string | null;
  tokenExpiresAt: string | null;
  refreshTokenExpiresAt: string | null;
  lastError: string | null;
  lastVerifiedAt: string | null;
  revokedAt: string | null;
  updatedAt: string;
}

const DATA_DIR = path.resolve(process.cwd(), '.hackera-data');
const STORE_PATH = path.join(DATA_DIR, 'github-integrations.enc.json');

const globalCred = globalThis as typeof globalThis & {
  __hackeraCredRecords?: Map<string, StoredCredentialRecord>;
  __hackeraCredLoaded?: boolean;
};

const records = (globalCred.__hackeraCredRecords ??= new Map<string, StoredCredentialRecord>());

function loadRecordsFromDisk(): void {
  if (globalCred.__hackeraCredLoaded || process.env['NODE_ENV'] === 'test') {
    globalCred.__hackeraCredLoaded = true;
    return;
  }
  globalCred.__hackeraCredLoaded = true;
  try {
    if (!fs.existsSync(STORE_PATH)) return;
    const raw = JSON.parse(fs.readFileSync(STORE_PATH, 'utf8')) as {
      records?: StoredCredentialRecord[];
    };
    if (Array.isArray(raw.records)) {
      for (const rec of raw.records) {
        if (rec && typeof rec.uid === 'string') {
          records.set(rec.uid, rec);
        }
      }
    }
  } catch (err) {
    console.warn('Unable to load persisted GitHub integrations:', err);
  }
}

function saveRecordsToDisk(): void {
  if (process.env['NODE_ENV'] === 'test') return;
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    fs.writeFileSync(
      STORE_PATH,
      JSON.stringify({ records: Array.from(records.values()) }, null, 2),
      { mode: 0o600 },
    );
  } catch (err) {
    console.warn('Unable to persist GitHub integrations:', err);
  }
}

export function normalizePrivateKey(rawKey: string): string {
  let key = rawKey.trim();
  if (key.includes('\\n')) {
    key = key.replace(/\\n/g, '\n');
  }
  if (!key.includes('-----BEGIN') && /^[A-Za-z0-9+/=\s]+$/.test(key)) {
    try {
      const decoded = Buffer.from(key, 'base64').toString('utf8');
      if (decoded.includes('-----BEGIN')) {
        key = decoded;
      }
    } catch {
      // Keep key
    }
  }
  return key;
}

export function generateAppJwt(appId: string, privateKey: string): string {
  const now = Math.floor(Date.now() / 1000);
  const header = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT' }), 'utf8').toString('base64url');
  const payload = Buffer.from(
    JSON.stringify({
      iat: now - 60,
      exp: now + 600,
      iss: appId,
    }),
    'utf8',
  ).toString('base64url');
  const sign = crypto.createSign('RSA-SHA256');
  sign.update(`${header}.${payload}`);
  const signature = sign.sign(privateKey, 'base64url');
  return `${header}.${payload}.${signature}`;
}

export async function createInstallationAccessToken(installationId: string): Promise<{
  token: string;
  expiresAt: string;
  permissions: Record<string, string>;
}> {
  const cfg = getGithubAppConfig();
  if (!cfg.appId || !cfg.privateKey) {
    throw new Error(
      'GITHUB_APP_ID and GITHUB_APP_PRIVATE_KEY must be configured on the server to generate installation tokens.',
    );
  }
  const appJwt = generateAppJwt(cfg.appId, cfg.privateKey);
  const res = await fetch(
    `https://api.github.com/app/installations/${encodeURIComponent(installationId)}/access_tokens`,
    {
      method: 'POST',
      headers: {
        Accept: 'application/vnd.github+json',
        Authorization: `Bearer ${appJwt}`,
        'X-GitHub-Api-Version': '2022-11-28',
        'User-Agent': 'HACKERA-Security-Platform',
      },
      signal: AbortSignal.timeout(10000),
    },
  );

  if (!res.ok) {
    const errText = await res.text().catch(() => '');
    throw new Error(
      `Failed to generate GitHub App installation access token (${res.status}): ${errText.slice(0, 180)}`,
    );
  }

  const json = (await res.json()) as {
    token: string;
    expires_at: string;
    permissions?: Record<string, string>;
  };

  return {
    token: json.token,
    expiresAt: json.expires_at,
    permissions: json.permissions ?? {},
  };
}

export function getGithubAppConfig(): GithubAppConfig {
  const appClientId = process.env['GITHUB_APP_CLIENT_ID']?.trim() || null;
  const appClientSecret = process.env['GITHUB_APP_CLIENT_SECRET']?.trim() || null;
  const oauthClientId = process.env['GITHUB_CLIENT_ID']?.trim() || null;
  const oauthClientSecret = process.env['GITHUB_CLIENT_SECRET']?.trim() || null;
  const appId = process.env['GITHUB_APP_ID']?.trim() || null;
  const rawKey = process.env['GITHUB_APP_PRIVATE_KEY']?.trim() || null;
  const privateKey = rawKey ? normalizePrivateKey(rawKey) : null;

  const clientId = appClientId || oauthClientId;
  const clientSecret = appClientSecret || oauthClientSecret;
  const rawSlug = process.env['GITHUB_APP_SLUG']?.trim() || 'hackera-v2';
  const appSlug = /^[a-z0-9-]+$/.test(rawSlug) ? rawSlug : 'hackera-v2';

  const hasAppCreds = Boolean(appClientId && appClientSecret);
  const hasAppKey = Boolean(appId && privateKey);
  const appConfigured = Boolean(hasAppCreds || hasAppKey || process.env['GITHUB_APP_SLUG']);

  return {
    configured: Boolean((clientId && clientSecret) || hasAppKey),
    appConfigured,
    oauthConfigured: Boolean(oauthClientId && oauthClientSecret),
    clientId,
    clientSecret,
    oauthClientId,
    oauthClientSecret,
    appSlug,
    appId,
    privateKey,
  };
}

function ghHeaders(token: string): Record<string, string> {
  return {
    Accept: 'application/vnd.github+json',
    Authorization: `Bearer ${token}`,
    'User-Agent': 'HACKERA-GitHub-Manager/1.0',
  };
}

function hasWritePrPermissions(
  permissions: Record<string, string> | null | undefined,
  scopes: string,
): boolean {
  if (permissions && Object.keys(permissions).length > 0) {
    const contents = permissions['contents'];
    const prs = permissions['pull_requests'];
    if (contents === 'write' && prs === 'write') {
      return true;
    }
    if (permissions['repo'] === 'write') {
      return true;
    }
    if (!scopes) return false;
  }

  const scopeSet = new Set(
    scopes
      .split(/[\s,]+/)
      .map((s) => s.trim())
      .filter(Boolean),
  );
  return scopeSet.has('repo') || scopeSet.has('public_repo');
}

function computeInstallationManageUrl(
  installationId: string | null,
  appSlug: string | null,
): string | null {
  if (installationId) {
    return `https://github.com/settings/installations/${encodeURIComponent(installationId)}`;
  }
  if (appSlug) {
    return `https://github.com/apps/${encodeURIComponent(appSlug)}/installations/new`;
  }
  return null;
}

function getOrCreateRecord(uid: string): StoredCredentialRecord {
  loadRecordsFromDisk();
  const existing = records.get(uid);
  if (existing) return existing;
  const config = getGithubAppConfig();
  const blank: StoredCredentialRecord = {
    uid,
    provider: config.appConfigured ? 'github_app' : 'github_oauth',
    state: 'not_connected',
    accountLogin: null,
    accountName: null,
    avatarUrl: null,
    installationId: null,
    appSlug: config.appSlug,
    scopes: null,
    permissions: null,
    selectedRepos: [],
    encryptedAccessToken: null,
    encryptedRefreshToken: null,
    tokenExpiresAt: null,
    refreshTokenExpiresAt: null,
    lastError: null,
    lastVerifiedAt: null,
    revokedAt: null,
    updatedAt: new Date().toISOString(),
  };
  records.set(uid, blank);
  return blank;
}

export async function markGithubConnecting(uid: string): Promise<void> {
  const rec = getOrCreateRecord(uid);
  const config = getGithubAppConfig();
  rec.state = 'connecting';
  rec.appSlug = config.appSlug;
  rec.lastError = null;
  rec.updatedAt = new Date().toISOString();
  records.set(uid, rec);
  saveRecordsToDisk();
}

export async function markGithubConnectionFailed(
  uid: string,
  errorMessage: string,
): Promise<void> {
  const rec = getOrCreateRecord(uid);
  rec.state = 'connection_failed';
  rec.lastError = errorMessage.slice(0, 300);
  rec.updatedAt = new Date().toISOString();
  records.set(uid, rec);
  saveRecordsToDisk();
}

export async function fetchInstallationDetails(
  token: string,
  preferredInstallationId?: string | null,
): Promise<{
  installationId: string | null;
  permissions: Record<string, string>;
  repositories: GithubRepoSummary[];
}> {
  try {
    const instRes = await fetch('https://api.github.com/user/installations?per_page=100', {
      headers: ghHeaders(token),
      signal: AbortSignal.timeout(10_000),
    });

    if (instRes.ok) {
      const instData = (await instRes.json()) as {
        installations?: Array<{
          id: number;
          app_slug?: string;
          permissions?: Record<string, string>;
          repository_selection?: string;
        }>;
      };
      const installations = instData.installations ?? [];
      if (installations.length > 0) {
        const cfg = getGithubAppConfig();
        const matched =
          (preferredInstallationId
            ? installations.find((i) => String(i.id) === String(preferredInstallationId))
            : undefined) ??
          (cfg.appSlug
            ? installations.find(
                (i) => i.app_slug?.toLowerCase() === cfg.appSlug?.toLowerCase(),
              )
            : undefined) ??
          installations[0];
        const instId = String(matched.id);
        const permissions = { ...(matched.permissions ?? {}) };

        const reposRes = await fetch(
          `https://api.github.com/user/installations/${instId}/repositories?per_page=100`,
          { headers: ghHeaders(token), signal: AbortSignal.timeout(10_000) },
        );
        let repositories: GithubRepoSummary[] = [];
        if (reposRes.ok) {
          const reposJson = (await reposRes.json()) as {
            repositories?: Array<{
              id: number;
              full_name: string;
              name: string;
              owner: { login: string };
              private: boolean;
              default_branch: string;
              language: string | null;
              updated_at: string;
              html_url: string;
              permissions?: { push?: boolean; admin?: boolean; pull?: boolean };
            }>;
          };
          repositories = (reposJson.repositories ?? []).map((r) => ({
            id: r.id,
            fullName: r.full_name,
            name: r.name,
            owner: r.owner.login,
            private: r.private,
            defaultBranch: r.default_branch,
            language: r.language,
            updatedAt: r.updated_at,
            htmlUrl: r.html_url,
            permissions: r.permissions,
          }));
        }

        const hasPush = repositories.some((r) => r.permissions?.push);
        if (hasPush && Object.keys(permissions).length === 0) {
          permissions.contents = 'write';
          permissions.pull_requests = 'write';
          permissions.metadata = 'read';
        }

        return { installationId: instId, permissions, repositories };
      }
    }
  } catch {
    // Fall through to direct installation query or /user/repos
  }

  // Direct installation repositories check if installationId was explicitly provided
  if (preferredInstallationId) {
    try {
      const directReposRes = await fetch(
        `https://api.github.com/user/installations/${encodeURIComponent(preferredInstallationId)}/repositories?per_page=100`,
        { headers: ghHeaders(token), signal: AbortSignal.timeout(10_000) },
      );
      if (directReposRes.ok) {
        const reposJson = (await directReposRes.json()) as {
          repositories?: Array<{
            id: number;
            full_name: string;
            name: string;
            owner: { login: string };
            private: boolean;
            default_branch: string;
            language: string | null;
            updated_at: string;
            html_url: string;
            permissions?: { push?: boolean; admin?: boolean; pull?: boolean };
          }>;
        };
        const repositories: GithubRepoSummary[] = (reposJson.repositories ?? []).map((r) => ({
          id: r.id,
          fullName: r.full_name,
          name: r.name,
          owner: r.owner.login,
          private: r.private,
          defaultBranch: r.default_branch,
          language: r.language,
          updatedAt: r.updated_at,
          htmlUrl: r.html_url,
          permissions: r.permissions,
        }));
        return {
          installationId: preferredInstallationId,
          permissions: { contents: 'write', pull_requests: 'write', metadata: 'read' },
          repositories,
        };
      }
    } catch {
      // Fall through to /user/repos
    }
  }

  const reposRes = await fetch(
    'https://api.github.com/user/repos?sort=updated&per_page=50&affiliation=owner,collaborator,organization_member',
    { headers: ghHeaders(token), signal: AbortSignal.timeout(10_000) },
  );
  if (!reposRes.ok) {
    return { installationId: null, permissions: {}, repositories: [] };
  }
  const rows = (await reposRes.json()) as Array<{
    id: number;
    full_name: string;
    name: string;
    owner: { login: string };
    private: boolean;
    default_branch: string;
    language: string | null;
    updated_at: string;
    html_url: string;
    permissions?: { push?: boolean; admin?: boolean; pull?: boolean };
  }>;
  const repositories: GithubRepoSummary[] = rows.map((r) => ({
    id: r.id,
    fullName: r.full_name,
    name: r.name,
    owner: r.owner.login,
    private: r.private,
    defaultBranch: r.default_branch,
    language: r.language,
    updatedAt: r.updated_at,
    htmlUrl: r.html_url,
    permissions: r.permissions,
  }));

  const hasPush = repositories.some((r) => r.permissions?.push);
  return {
    installationId: null,
    permissions: hasPush
      ? { contents: 'write', pull_requests: 'write', metadata: 'read' }
      : { metadata: 'read' },
    repositories,
  };
}

export async function completeGithubAppAuthorization(opts: {
  uid: string;
  provider?: 'github_app' | 'github_oauth';
  accessToken: string;
  refreshToken?: string | null;
  expiresIn?: number | null;
  refreshTokenExpiresIn?: number | null;
  scope?: string | null;
  installationId?: string | null;
}): Promise<{
  state: IntegrationState;
  login: string;
  avatarUrl: string | null;
  scopeText: string;
  installationId: string | null;
  repoCount: number;
}> {
  const {
    uid,
    provider,
    accessToken,
    refreshToken,
    expiresIn,
    refreshTokenExpiresIn,
    scope,
    installationId: explicitInstId,
  } = opts;
  const config = getGithubAppConfig();
  const account = await fetchGithubAccount(accessToken);
  const inst = await fetchInstallationDetails(accessToken, explicitInstId);
  const scopeText = scope || account.scopes || '';
  const canWrite = hasWritePrPermissions(inst.permissions, scopeText);
  const hasRepos = inst.repositories.length > 0;
  const finalInstId = inst.installationId ?? explicitInstId ?? null;

  const state: IntegrationState =
    canWrite && hasRepos ? 'connected' : 'permission_limited';
  const lastError = !hasRepos
    ? finalInstId
      ? 'No repositories are selected for this installation yet. Use "Manage GitHub Access" to grant access to repositories.'
      : 'GitHub account authorized! Please install Hackera v2 on your repositories to grant access.'
    : !canWrite
      ? 'GitHub authorization is read-only. Grant write access (repo / public_repo or Contents + Pull Requests) to open Pull Requests.'
      : null;

  const now = Date.now();
  const tokenExpiresAt =
    typeof expiresIn === 'number' && expiresIn > 0
      ? new Date(now + expiresIn * 1000).toISOString()
      : null;
  const refreshTokenExpiresAt =
    typeof refreshTokenExpiresIn === 'number' && refreshTokenExpiresIn > 0
      ? new Date(now + refreshTokenExpiresIn * 1000).toISOString()
      : null;

  const defaultSelectedRepos = inst.repositories.slice(0, 20).map((r) => r.fullName);
  const rec = getOrCreateRecord(uid);
  rec.provider = provider ?? (config.appConfigured ? 'github_app' : 'github_oauth');
  rec.state = state;
  rec.accountLogin = account.login;
  rec.accountName = account.name;
  rec.avatarUrl = account.avatarUrl;
  rec.installationId = finalInstId;
  rec.appSlug = config.appSlug;
  rec.scopes = scopeText;
  rec.permissions = inst.permissions;
  rec.selectedRepos = defaultSelectedRepos;
  rec.encryptedAccessToken = encryptSecret(accessToken);
  rec.encryptedRefreshToken = refreshToken ? encryptSecret(refreshToken) : null;
  rec.tokenExpiresAt = tokenExpiresAt;
  rec.refreshTokenExpiresAt = refreshTokenExpiresAt;
  rec.lastError = lastError;
  rec.lastVerifiedAt = new Date().toISOString();
  rec.revokedAt = null;
  rec.updatedAt = new Date().toISOString();

  records.set(uid, rec);
  saveRecordsToDisk();

  return {
    state,
    login: account.login,
    avatarUrl: account.avatarUrl,
    scopeText,
    installationId: finalInstId,
    repoCount: inst.repositories.length,
  };
}

export async function verifyAndLinkGithubInstallation(opts: {
  installationId: string;
  uid?: string | null;
  state?: string | null;
  login?: string | null;
}): Promise<{
  success: boolean;
  uid: string;
  accountLogin: string;
  installationId: string;
  repoCount: number;
  repositories: GithubRepoSummary[];
  state: IntegrationState;
}> {
  loadRecordsFromDisk();
  const rawId = String(opts.installationId || '').trim();
  if (!/^\d+$/.test(rawId)) {
    throw new Error(`Invalid GitHub App installation ID "${rawId}". Expected a numeric ID.`);
  }

  const config = getGithubAppConfig();
  let targetUid: string | null = opts.uid ?? null;

  if (!targetUid && opts.state) {
    const verified = verifyOAuthState(opts.state);
    if (verified?.uid) {
      targetUid = verified.uid;
    }
  }

  if (!targetUid && opts.login) {
    for (const [recUid, rec] of records.entries()) {
      if (rec.accountLogin?.toLowerCase() === opts.login.toLowerCase()) {
        targetUid = recUid;
        break;
      }
    }
  }

  if (!targetUid) {
    let candidate: StoredCredentialRecord | null = null;
    let candidateScore = -1;
    const now = Date.now();
    for (const rec of records.values()) {
      let score = 0;
      if (rec.state === 'connecting') score += 100;
      if (rec.encryptedAccessToken) score += 50;
      const ageMs = now - new Date(rec.updatedAt).getTime();
      if (ageMs < 15 * 60 * 1000) score += 20;
      if (score > candidateScore) {
        candidateScore = score;
        candidate = rec;
      }
    }
    if (candidate && candidateScore >= 20) {
      targetUid = candidate.uid;
    }
  }

  if (!targetUid) {
    throw new Error('Unable to securely associate GitHub App installation with an authenticated HACKERA user session.');
  }

  const rec = getOrCreateRecord(targetUid);
  rec.installationId = rawId;
  rec.provider = 'github_app';
  rec.appSlug = config.appSlug;

  let accountLogin = rec.accountLogin || 'github-user';
  let accountName = rec.accountName || 'GitHub User';
  let avatarUrl: string | null = rec.avatarUrl;
  let permissions: Record<string, string> = { contents: 'write', pull_requests: 'write', metadata: 'read' };
  let repositories: GithubRepoSummary[] = [];
  let installationToken: string | null = null;
  let tokenExpiresAt: string | null = null;

  // 1. Verify with GitHub App API if appId and privateKey are available
  if (config.appId && config.privateKey) {
    const appJwt = generateAppJwt(config.appId, config.privateKey);
    const verifyRes = await fetch(
      `https://api.github.com/app/installations/${encodeURIComponent(rawId)}`,
      {
        headers: {
          Accept: 'application/vnd.github+json',
          Authorization: `Bearer ${appJwt}`,
          'X-GitHub-Api-Version': '2022-11-28',
          'User-Agent': 'HACKERA-Security-Platform',
        },
        signal: AbortSignal.timeout(10000),
      },
    );

    if (!verifyRes.ok) {
      const errText = await verifyRes.text().catch(() => '');
      rec.state = 'connection_failed';
      rec.lastError = `Installation #${rawId} could not be verified on GitHub (${verifyRes.status}).`;
      rec.updatedAt = new Date().toISOString();
      records.set(targetUid, rec);
      saveRecordsToDisk();
      throw new Error(`GitHub App installation #${rawId} was not found or is unauthorized: ${errText.slice(0, 160)}`);
    }

    const instJson = (await verifyRes.json()) as {
      id: number;
      account?: { login: string; avatar_url: string; name?: string };
      app_slug?: string;
      permissions?: Record<string, string>;
    };

    if (config.appSlug && instJson.app_slug && instJson.app_slug.toLowerCase() !== config.appSlug.toLowerCase()) {
      rec.state = 'connection_failed';
      rec.lastError = `Installation #${rawId} belongs to app "${instJson.app_slug}", not "${config.appSlug}".`;
      rec.updatedAt = new Date().toISOString();
      records.set(targetUid, rec);
      saveRecordsToDisk();
      throw new Error(`Installation slug mismatch: ${instJson.app_slug} vs ${config.appSlug}`);
    }

    accountLogin = instJson.account?.login || accountLogin;
    accountName = instJson.account?.name || accountLogin;
    avatarUrl = instJson.account?.avatar_url || null;
    if (instJson.permissions) {
      permissions = instJson.permissions;
    }

    // Generate installation token
    const tokenData = await createInstallationAccessToken(rawId);
    installationToken = tokenData.token;
    tokenExpiresAt = tokenData.expiresAt;
    if (Object.keys(tokenData.permissions).length > 0) {
      permissions = tokenData.permissions;
    }

    // Fetch authorized repositories with installation token
    const reposRes = await fetch('https://api.github.com/installation/repositories?per_page=100', {
      headers: {
        Accept: 'application/vnd.github+json',
        Authorization: `Bearer ${installationToken}`,
        'X-GitHub-Api-Version': '2022-11-28',
        'User-Agent': 'HACKERA-Security-Platform',
      },
      signal: AbortSignal.timeout(10000),
    });

    if (reposRes.ok) {
      const reposJson = (await reposRes.json()) as {
        repositories?: Array<{
          id: number;
          full_name: string;
          name: string;
          owner: { login: string };
          private: boolean;
          default_branch: string;
          language: string | null;
          updated_at: string;
          html_url: string;
          permissions?: { push?: boolean; admin?: boolean; pull?: boolean };
        }>;
      };
      repositories = (reposJson.repositories ?? []).map((r) => ({
        id: r.id,
        fullName: r.full_name,
        name: r.name,
        owner: r.owner.login,
        private: r.private,
        defaultBranch: r.default_branch,
        language: r.language,
        updatedAt: r.updated_at,
        htmlUrl: r.html_url,
        permissions: r.permissions,
      }));
    }
  } else {
    // Fallback: If App private key is not configured, verify via user token or fetchInstallationDetails
    let tokenToUse: string | null = null;
    if (rec.encryptedAccessToken) {
      try {
        tokenToUse = decryptSecret(rec.encryptedAccessToken);
      } catch {}
    }
    if (tokenToUse) {
      const instDetails = await fetchInstallationDetails(tokenToUse, rawId);
      accountLogin = rec.accountLogin || accountLogin;
      avatarUrl = rec.avatarUrl || avatarUrl;
      permissions = instDetails.permissions;
      repositories = instDetails.repositories;
    } else {
      // If no token exists yet, record installationId and mark connecting/permission_limited
      rec.installationId = rawId;
      rec.updatedAt = new Date().toISOString();
      records.set(targetUid, rec);
      saveRecordsToDisk();
      return {
        success: true,
        uid: targetUid,
        accountLogin: rec.accountLogin || 'user',
        installationId: rawId,
        repoCount: 0,
        repositories: [],
        state: 'connecting',
      };
    }
  }

  const canWrite = hasWritePrPermissions(permissions, rec.scopes ?? '');
  const finalState: IntegrationState =
    canWrite && repositories.length > 0 ? 'connected' : 'permission_limited';

  const availableSlugs = new Set(repositories.map((r) => r.fullName));
  const previousSelected = Array.isArray(rec.selectedRepos) ? rec.selectedRepos : [];
  const validKept = previousSelected.filter((s) => availableSlugs.has(s));
  const finalSelected =
    validKept.length > 0
      ? validKept
      : repositories.slice(0, 20).map((r) => r.fullName);

  rec.accountLogin = accountLogin;
  rec.accountName = accountName;
  rec.avatarUrl = avatarUrl;
  rec.permissions = permissions;
  rec.selectedRepos = finalSelected;
  if (installationToken) {
    rec.encryptedAccessToken = encryptSecret(installationToken);
    rec.tokenExpiresAt = tokenExpiresAt;
  }
  rec.state = finalState;
  rec.lastError =
    repositories.length === 0
      ? 'No repositories were granted to this installation. Use "Manage GitHub Access" to add repositories.'
      : null;
  rec.lastVerifiedAt = new Date().toISOString();
  rec.updatedAt = new Date().toISOString();

  records.set(targetUid, rec);
  saveRecordsToDisk();

  return {
    success: true,
    uid: targetUid,
    accountLogin,
    installationId: rawId,
    repoCount: repositories.length,
    repositories,
    state: finalState,
  };
}

export async function linkGithubInstallation(opts: {
  installationId: string;
  uid?: string | null;
  login?: string | null;
  state?: string | null;
}): Promise<{
  linked: boolean;
  uid: string | null;
  login: string | null;
  state: IntegrationState;
  repoCount: number;
}> {
  try {
    const res = await verifyAndLinkGithubInstallation({
      installationId: opts.installationId,
      uid: opts.uid,
      login: opts.login,
      state: opts.state,
    });
    return {
      linked: res.success,
      uid: res.uid,
      login: res.accountLogin,
      state: res.state,
      repoCount: res.repoCount,
    };
  } catch {
    return {
      linked: false,
      uid: opts.uid ?? null,
      login: opts.login ?? null,
      state: 'connection_failed',
      repoCount: 0,
    };
  }
}

async function attemptRefreshToken(rec: StoredCredentialRecord): Promise<{
  ok: boolean;
  accessToken: string | null;
  nextState?: IntegrationState;
  error?: string;
}> {
  const config = getGithubAppConfig();
  if (!config.configured || !config.clientId || !config.clientSecret) {
    return { ok: false, accessToken: null };
  }
  if (!rec.encryptedRefreshToken) {
    return {
      ok: false,
      accessToken: null,
      nextState: 'reauthorization_required',
      error: 'GitHub session expired. Please reauthorize GitHub.',
    };
  }
  if (
    rec.refreshTokenExpiresAt &&
    new Date(rec.refreshTokenExpiresAt).getTime() < Date.now()
  ) {
    return {
      ok: false,
      accessToken: null,
      nextState: 'reauthorization_required',
      error: 'GitHub refresh credential expired. Please reconnect GitHub.',
    };
  }

  let refreshToken: string;
  try {
    refreshToken = decryptSecret(rec.encryptedRefreshToken);
  } catch {
    return {
      ok: false,
      accessToken: null,
      nextState: 'reauthorization_required',
      error: 'Stored refresh credential is unreadable. Please reconnect GitHub.',
    };
  }

  try {
    const res = await fetch('https://github.com/login/oauth/access_token', {
      method: 'POST',
      headers: {
        Accept: 'application/json',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        client_id: config.clientId,
        client_secret: config.clientSecret,
        grant_type: 'refresh_token',
        refresh_token: refreshToken,
      }),
      signal: AbortSignal.timeout(10_000),
    });

    const json = (await res.json()) as {
      access_token?: string;
      refresh_token?: string;
      expires_in?: number;
      refresh_token_expires_in?: number;
      error?: string;
      error_description?: string;
    };

    if (!res.ok || !json.access_token) {
      const msg =
        json.error_description ||
        json.error ||
        'GitHub authorization expired and could not be refreshed.';
      rec.state = 'reauthorization_required';
      rec.encryptedAccessToken = null;
      rec.lastError = msg.slice(0, 300);
      rec.updatedAt = new Date().toISOString();
      records.set(rec.uid, rec);
      saveRecordsToDisk();
      return {
        ok: false,
        accessToken: null,
        nextState: 'reauthorization_required',
        error: msg,
      };
    }

    const now = Date.now();
    rec.encryptedAccessToken = encryptSecret(json.access_token);
    if (json.refresh_token) {
      rec.encryptedRefreshToken = encryptSecret(json.refresh_token);
    }
    rec.tokenExpiresAt =
      typeof json.expires_in === 'number'
        ? new Date(now + json.expires_in * 1000).toISOString()
        : null;
    if (typeof json.refresh_token_expires_in === 'number') {
      rec.refreshTokenExpiresAt = new Date(
        now + json.refresh_token_expires_in * 1000,
      ).toISOString();
    }
    rec.lastVerifiedAt = new Date().toISOString();
    rec.lastError = null;
    rec.updatedAt = new Date().toISOString();
    records.set(rec.uid, rec);
    saveRecordsToDisk();

    return { ok: true, accessToken: json.access_token };
  } catch {
    return {
      ok: false,
      accessToken: null,
      nextState: 'reauthorization_required',
      error: 'Unable to refresh GitHub credential right now.',
    };
  }
}

export async function getValidGithubAccessToken(uid: string): Promise<{
  token: string | null;
  state: IntegrationState;
  canCreatePullRequests: boolean;
  permissions: Record<string, string> | null;
  reason?: string;
}> {
  loadRecordsFromDisk();
  const row = records.get(uid);
  if (!row) {
    return {
      token: null,
      state: 'not_connected',
      canCreatePullRequests: false,
      permissions: null,
      reason: 'GitHub is not connected yet.',
    };
  }

  const currentState = row.state;
  if (
    currentState === 'not_connected' ||
    currentState === 'disconnected' ||
    currentState === 'connection_failed' ||
    !row.encryptedAccessToken
  ) {
    return {
      token: null,
      state: currentState,
      canCreatePullRequests: false,
      permissions: row.permissions,
      reason: row.lastError || 'GitHub authorization requires connection.',
    };
  }

  const isExpiringSoon =
    row.tokenExpiresAt &&
    new Date(row.tokenExpiresAt).getTime() - Date.now() < 120_000;

  let token: string | null = null;
  if (isExpiringSoon) {
    const refreshed = await attemptRefreshToken(row);
    if (!refreshed.ok || !refreshed.accessToken) {
      return {
        token: null,
        state: refreshed.nextState ?? 'reauthorization_required',
        canCreatePullRequests: false,
        permissions: row.permissions,
        reason: refreshed.error,
      };
    }
    token = refreshed.accessToken;
  } else {
    try {
      token = decryptSecret(row.encryptedAccessToken);
    } catch {
      row.state = 'reauthorization_required';
      row.encryptedAccessToken = null;
      row.lastError = 'Stored credential could not be decrypted. Please reauthorize.';
      row.updatedAt = new Date().toISOString();
      records.set(uid, row);
      saveRecordsToDisk();
      return {
        token: null,
        state: 'reauthorization_required',
        canCreatePullRequests: false,
        permissions: row.permissions,
        reason: 'Please reauthorize GitHub.',
      };
    }
  }

  const canCreatePullRequests = hasWritePrPermissions(
    row.permissions,
    row.scopes ?? '',
  );
  return {
    token,
    state: currentState,
    canCreatePullRequests,
    permissions: row.permissions,
  };
}

export async function getSanitizedIntegrationStatus(
  uid: string,
  cookieFallback?: {
    accessToken: string;
    githubLogin: string;
    githubAvatarUrl: string;
    scope: string;
  } | null,
): Promise<SanitizedIntegrationStatus> {
  loadRecordsFromDisk();
  const config = getGithubAppConfig();
  let row = records.get(uid);

  // Seamless bridge: if user connected via cookie OAuth before uid sync, import into unified store
  if ((!row || !row.encryptedAccessToken) && cookieFallback?.accessToken) {
    try {
      await completeGithubAppAuthorization({
        uid,
        provider: 'github_oauth',
        accessToken: cookieFallback.accessToken,
        scope: cookieFallback.scope,
      });
      row = records.get(uid);
    } catch {
      // Fall back to cookie metadata if GitHub fetch fails
    }
  }

  if (!row) {
    return {
      provider: config.appConfigured ? 'github_app' : 'github_oauth',
      configured: config.configured,
      appConfigured: config.appConfigured,
      oauthConfigured: config.oauthConfigured,
      appSlug: config.appSlug,
      state: 'not_connected',
      accountLogin: null,
      accountName: null,
      avatarUrl: null,
      installationId: null,
      manageInstallationUrl: computeInstallationManageUrl(null, config.appSlug),
      permissions: null,
      scopes: null,
      selectedRepos: [],
      canCreatePullRequests: false,
      tokenExpiresAt: null,
      lastError: null,
      lastVerifiedAt: null,
      revokedAt: null,
      updatedAt: null,
    };
  }

  const tokenCheck = await getValidGithubAccessToken(uid);
  const record = records.get(uid) ?? row;
  const state = (tokenCheck.state || record.state) as IntegrationState;

  return {
    provider: record.provider,
    configured: config.configured,
    appConfigured: config.appConfigured,
    oauthConfigured: config.oauthConfigured,
    appSlug: record.appSlug ?? config.appSlug,
    state,
    accountLogin: record.accountLogin,
    accountName: record.accountName,
    avatarUrl: record.avatarUrl,
    installationId: record.installationId,
    manageInstallationUrl: computeInstallationManageUrl(
      record.installationId,
      record.appSlug ?? config.appSlug,
    ),
    permissions: record.permissions ?? null,
    scopes: record.scopes ?? null,
    selectedRepos: Array.isArray(record.selectedRepos) ? record.selectedRepos : [],
    canCreatePullRequests:
      (state === 'connected' || state === 'permission_limited') &&
      tokenCheck.canCreatePullRequests,
    tokenExpiresAt: record.tokenExpiresAt,
    lastError: record.lastError,
    lastVerifiedAt: record.lastVerifiedAt,
    revokedAt: record.revokedAt,
    updatedAt: record.updatedAt,
  };
}

export async function listAuthorizedRepositories(
  uid: string,
  cookieFallbackToken?: string | null,
): Promise<{
  repositories: GithubRepoSummary[];
  selectedRepos: string[];
  state: IntegrationState;
  permissions: Record<string, string> | null;
}> {
  const tokenInfo = await getValidGithubAccessToken(uid);
  const effectiveToken = tokenInfo.token || cookieFallbackToken || null;
  const row = records.get(uid);
  const config = getGithubAppConfig();

  if (row?.provider === 'github_app' && row?.installationId && config.appId && config.privateKey) {
    try {
      const instTokenData = await createInstallationAccessToken(row.installationId);
      const instReposRes = await fetch('https://api.github.com/installation/repositories?per_page=100', {
        headers: {
          Accept: 'application/vnd.github+json',
          Authorization: `Bearer ${instTokenData.token}`,
          'X-GitHub-Api-Version': '2022-11-28',
          'User-Agent': 'HACKERA-Security-Platform',
        },
        signal: AbortSignal.timeout(10000),
      });

      if (instReposRes.ok) {
        const instReposJson = (await instReposRes.json()) as { repositories?: any[] };
        const repositories: GithubRepoSummary[] = (instReposJson.repositories ?? []).map((r) => ({
          id: r.id,
          fullName: r.full_name,
          name: r.name,
          owner: r.owner?.login || '',
          private: Boolean(r.private),
          defaultBranch: r.default_branch || 'main',
          language: r.language || null,
          updatedAt: r.updated_at || new Date().toISOString(),
          htmlUrl: r.html_url || '',
          permissions: r.permissions,
        }));

        const canWrite = hasWritePrPermissions(instTokenData.permissions, row?.scopes ?? '');
        const hasRepos = repositories.length > 0;
        const nextState: IntegrationState =
          canWrite && hasRepos ? 'connected' : 'permission_limited';

        const existingSelected = new Set(
          Array.isArray(row?.selectedRepos) ? row.selectedRepos : [],
        );
        const availableSlugs = new Set(repositories.map((r) => r.fullName));
        const validSelected = Array.from(existingSelected).filter((slug) =>
          availableSlugs.has(slug),
        );
        const finalSelected =
          validSelected.length > 0
            ? validSelected
            : repositories.slice(0, 20).map((r) => r.fullName);

        row.permissions = instTokenData.permissions;
        row.selectedRepos = finalSelected;
        row.state = nextState;
        row.encryptedAccessToken = encryptSecret(instTokenData.token);
        row.tokenExpiresAt = instTokenData.expiresAt;
        row.lastError = !hasRepos
          ? 'No repositories are enabled on this GitHub App installation yet.'
          : !canWrite
            ? 'GitHub permissions are read-only; write access is required for Pull Request creation.'
            : null;
        row.lastVerifiedAt = new Date().toISOString();
        row.updatedAt = new Date().toISOString();
        records.set(uid, row);
        saveRecordsToDisk();

        return {
          repositories,
          selectedRepos: finalSelected,
          state: nextState,
          permissions: instTokenData.permissions,
        };
      }
    } catch {
      // Fall through to effectiveToken
    }
  }

  if (!effectiveToken) {
    throw new Error(
      tokenInfo.reason || 'GitHub is not connected. Authorize GitHub first.',
    );
  }

  const inst = await fetchInstallationDetails(effectiveToken, row?.installationId);
  const canWrite = hasWritePrPermissions(inst.permissions, row?.scopes ?? '');
  const hasRepos = inst.repositories.length > 0;
  const nextState: IntegrationState =
    canWrite && hasRepos ? 'connected' : 'permission_limited';

  const existingSelected = new Set(
    Array.isArray(row?.selectedRepos) ? row.selectedRepos : [],
  );
  const availableSlugs = new Set(inst.repositories.map((r) => r.fullName));
  const validSelected = Array.from(existingSelected).filter((slug) =>
    availableSlugs.has(slug),
  );
  const finalSelected =
    validSelected.length > 0
      ? validSelected
      : inst.repositories.slice(0, 20).map((r) => r.fullName);

  const lastError = !hasRepos
    ? 'No repositories are enabled on your GitHub authorization yet.'
    : !canWrite
      ? 'GitHub permissions are read-only or limited; write access is required for Pull Request creation.'
      : null;

  if (row) {
    row.installationId = inst.installationId ?? row.installationId;
    row.permissions = inst.permissions;
    row.selectedRepos = finalSelected;
    row.state = nextState;
    row.lastError = lastError;
    row.lastVerifiedAt = new Date().toISOString();
    row.updatedAt = new Date().toISOString();
    records.set(uid, row);
    saveRecordsToDisk();
  }

  return {
    repositories: inst.repositories,
    selectedRepos: finalSelected,
    state: nextState,
    permissions: inst.permissions,
  };
}

export async function updateSelectedRepositories(
  uid: string,
  requestedRepos: string[],
  cookieFallbackToken?: string | null,
): Promise<string[]> {
  const tokenInfo = await getValidGithubAccessToken(uid);
  const effectiveToken = tokenInfo.token || cookieFallbackToken || null;
  const rec = getOrCreateRecord(uid);
  const authorizedSlugs = new Set<string>();

  if (effectiveToken) {
    try {
      const inst = await fetchInstallationDetails(effectiveToken, rec.installationId);
      for (const r of inst.repositories) {
        authorizedSlugs.add(r.fullName);
      }
    } catch {
      // Fallback if network call fails
    }
  }
  if (authorizedSlugs.size === 0 && Array.isArray(rec.selectedRepos)) {
    for (const r of rec.selectedRepos) {
      authorizedSlugs.add(r);
    }
  }

  const clean = Array.from(
    new Set(
      requestedRepos
        .map((r) => r.trim())
        .filter((r) => /^[a-zA-Z0-9._-]+\/[a-zA-Z0-9._-]+$/.test(r)),
    ),
  ).slice(0, 100);

  const validated =
    authorizedSlugs.size > 0
      ? clean.filter((r) => authorizedSlugs.has(r))
      : clean;

  rec.selectedRepos = validated;
  rec.updatedAt = new Date().toISOString();
  records.set(uid, rec);
  saveRecordsToDisk();
  return validated;
}

export async function disconnectGithubIntegration(uid: string): Promise<{
  revokedUpstream: boolean;
  accountLogin: string | null;
}> {
  loadRecordsFromDisk();
  const config = getGithubAppConfig();
  const row = records.get(uid);

  let revokedUpstream = false;
  if (
    row?.encryptedAccessToken &&
    config.configured &&
    config.clientId &&
    config.clientSecret
  ) {
    try {
      const accessToken = decryptSecret(row.encryptedAccessToken);
      const clientIdToUse =
        row.provider === 'github_oauth' && config.oauthClientId
          ? config.oauthClientId
          : config.clientId;
      const clientSecretToUse =
        row.provider === 'github_oauth' && config.oauthClientSecret
          ? config.oauthClientSecret
          : config.clientSecret;

      const basicAuth = Buffer.from(
        `${clientIdToUse}:${clientSecretToUse}`,
        'utf8',
      ).toString('base64');
      const revokeRes = await fetch(
        `https://api.github.com/applications/${encodeURIComponent(clientIdToUse)}/grant`,
        {
          method: 'DELETE',
          headers: {
            Accept: 'application/vnd.github+json',
            Authorization: `Basic ${basicAuth}`,
            'Content-Type': 'application/json',
            'User-Agent': 'HACKERA-GitHub-Manager/1.0',
          },
          body: JSON.stringify({ access_token: accessToken }),
          signal: AbortSignal.timeout(8_000),
        },
      );
      revokedUpstream = revokeRes.ok || revokeRes.status === 404;
    } catch {
      revokedUpstream = false;
    }
  }

  const prevLogin = row?.accountLogin ?? null;
  const rec = getOrCreateRecord(uid);
  rec.state = 'disconnected';
  rec.encryptedAccessToken = null;
  rec.encryptedRefreshToken = null;
  rec.tokenExpiresAt = null;
  rec.refreshTokenExpiresAt = null;
  rec.selectedRepos = [];
  rec.lastError = null;
  rec.revokedAt = new Date().toISOString();
  rec.updatedAt = new Date().toISOString();
  records.set(uid, rec);
  saveRecordsToDisk();

  return {
    revokedUpstream,
    accountLogin: prevLogin,
  };
}
