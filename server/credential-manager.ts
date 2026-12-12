import fs from 'node:fs';
import path from 'node:path';
import {
  fetchGithubAccount,
  type GithubRepoSummary,
} from './github-autofix.ts';
import { decryptSecret, encryptSecret } from './security.ts';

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

export function getGithubAppConfig(): GithubAppConfig {
  const appClientId = process.env['GITHUB_APP_CLIENT_ID']?.trim() || null;
  const appClientSecret = process.env['GITHUB_APP_CLIENT_SECRET']?.trim() || null;
  const oauthClientId = process.env['GITHUB_CLIENT_ID']?.trim() || null;
  const oauthClientSecret = process.env['GITHUB_CLIENT_SECRET']?.trim() || null;

  const clientId = appClientId || oauthClientId;
  const clientSecret = appClientSecret || oauthClientSecret;
  const appSlug = process.env['GITHUB_APP_SLUG']?.trim() || null;

  return {
    configured: Boolean(clientId && clientSecret),
    appConfigured: Boolean(appClientId && appClientSecret),
    oauthConfigured: Boolean(oauthClientId && oauthClientSecret),
    clientId,
    clientSecret,
    oauthClientId,
    oauthClientSecret,
    appSlug,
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

async function fetchInstallationDetails(token: string): Promise<{
  installationId: string | null;
  permissions: Record<string, string>;
  repositories: GithubRepoSummary[];
}> {
  try {
    const instRes = await fetch('https://api.github.com/user/installations?per_page=20', {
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
          (cfg.appSlug
            ? installations.find((i) => i.app_slug === cfg.appSlug)
            : undefined) ?? installations[0];
        const instId = String(matched.id);
        const permissions = matched.permissions ?? {};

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
        return { installationId: instId, permissions, repositories };
      }
    }
  } catch {
    // Fall through to /user/repos for OAuth tokens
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
}): Promise<{
  state: IntegrationState;
  login: string;
  avatarUrl: string | null;
  scopeText: string;
}> {
  const { uid, provider, accessToken, refreshToken, expiresIn, refreshTokenExpiresIn, scope } =
    opts;
  const config = getGithubAppConfig();
  const account = await fetchGithubAccount(accessToken);
  const inst = await fetchInstallationDetails(accessToken);
  const scopeText = scope || account.scopes || '';
  const canWrite = hasWritePrPermissions(inst.permissions, scopeText);
  const hasRepos = inst.repositories.length > 0;

  const state: IntegrationState =
    canWrite && hasRepos ? 'connected' : 'permission_limited';
  const lastError = !hasRepos
    ? 'GitHub authorized, but zero accessible repositories were returned. Check repository access in GitHub settings.'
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
  rec.installationId = inst.installationId;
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
  };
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
  if (!effectiveToken) {
    throw new Error(
      tokenInfo.reason || 'GitHub is not connected. Authorize GitHub first.',
    );
  }

  const inst = await fetchInstallationDetails(effectiveToken);
  const row = records.get(uid);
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
): Promise<string[]> {
  const rec = getOrCreateRecord(uid);
  const clean = Array.from(
    new Set(
      requestedRepos
        .map((r) => r.trim())
        .filter((r) => /^[a-zA-Z0-9._-]+\/[a-zA-Z0-9._-]+$/.test(r)),
    ),
  ).slice(0, 100);

  rec.selectedRepos = clean;
  rec.updatedAt = new Date().toISOString();
  records.set(uid, rec);
  saveRecordsToDisk();
  return clean;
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
