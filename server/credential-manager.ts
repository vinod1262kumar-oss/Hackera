import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  fetchGithubAccount,
  type GithubRepoSummary,
} from './github-autofix.ts';
import {
  GithubIntegrationError,
  extractGithubErrorInfo,
  logGithubDiag,
  sanitizeGithubDiagnosticMessage,
} from './github-diagnostics.ts';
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
  appClientId: string | null;
  appClientIdError: string | null;
  appClientSecret: string | null;
  oauthClientId: string | null;
  oauthClientSecret: string | null;
  appSlug: string | null;
  appSlugValid: boolean;
  appSlugError: string | null;
  appId: string | null;
  appIdError: string | null;
  privateKey: string | null;
  appPrivateKeyError: string | null;
}

function stripOuterQuotes(raw: string | undefined | null): string {
  const trimmed = typeof raw === 'string' ? raw.trim() : '';
  if (
    trimmed.length >= 2 &&
    ((trimmed.startsWith('"') && trimmed.endsWith('"')) ||
      (trimmed.startsWith("'") && trimmed.endsWith("'")))
  ) {
    return trimmed.slice(1, -1).trim();
  }
  return trimmed;
}

const GITHUB_APP_SLUG_RE = /^[a-z0-9](?:[a-z0-9-]{0,98}[a-z0-9])?$/;
const GITHUB_APP_CLIENT_ID_RE =
  /^(?:Iv1\.[A-Za-z0-9_-]{6,}|Iv23[A-Za-z0-9_-]{6,}|Ov23[A-Za-z0-9_-]{6,}|[A-Za-z0-9][A-Za-z0-9._-]{9,63})$/;

export function validateGithubAppSlug(rawSlug: string | undefined | null): {
  valid: boolean;
  slug: string | null;
  error: string | null;
} {
  const trimmed = stripOuterQuotes(rawSlug);
  if (!trimmed) {
    return { valid: true, slug: 'hackera-v2', error: null };
  }
  if (!GITHUB_APP_SLUG_RE.test(trimmed) || trimmed.includes('--')) {
    return {
      valid: false,
      slug: null,
      error: `Invalid GITHUB_APP_SLUG "${trimmed}". Use the lowercase GitHub App URL slug (for example "hackera-v2"), not the app display name.`,
    };
  }
  return { valid: true, slug: trimmed, error: null };
}

export function validateGithubAppId(rawAppId: string | undefined | null): {
  valid: boolean;
  appId: string | null;
  error: string | null;
} {
  const trimmed = stripOuterQuotes(rawAppId);
  if (!trimmed) {
    return { valid: true, appId: null, error: null };
  }
  if (/^(Iv1\.|Iv23|Ov23)/i.test(trimmed)) {
    return {
      valid: false,
      appId: null,
      error:
        'GITHUB_APP_ID appears to contain a GitHub App Client ID instead of the numeric App ID. Set GITHUB_APP_ID to your numeric App ID and put the Client ID in GITHUB_APP_CLIENT_ID.',
    };
  }
  if (!/^\d+$/.test(trimmed)) {
    return {
      valid: false,
      appId: null,
      error: `Invalid GITHUB_APP_ID "${trimmed}". Expected a numeric GitHub App ID.`,
    };
  }
  return { valid: true, appId: trimmed, error: null };
}

export function validateGithubAppClientId(rawClientId: string | undefined | null): {
  valid: boolean;
  clientId: string | null;
  error: string | null;
} {
  const cleaned = stripOuterQuotes(rawClientId);
  if (!cleaned) {
    return { valid: true, clientId: null, error: null };
  }
  if (/^\d+$/.test(cleaned)) {
    return {
      valid: false,
      clientId: null,
      error:
        'GITHUB_APP_CLIENT_ID appears to contain a numeric App ID instead of the GitHub App Client ID (e.g. "Iv1..." or "Iv23li...").',
    };
  }
  if (/^(ghp_|gho_|ghu_|ghs_|ghr_|github_pat_)/i.test(cleaned)) {
    return {
      valid: false,
      clientId: null,
      error:
        'GITHUB_APP_CLIENT_ID contains a GitHub access token instead of the GitHub App Client ID.',
    };
  }
  if (/\s|[:/?#]/.test(cleaned)) {
    return {
      valid: false,
      clientId: null,
      error:
        'Invalid GITHUB_APP_CLIENT_ID: Client ID must not contain whitespace or URL characters.',
    };
  }
  if (!GITHUB_APP_CLIENT_ID_RE.test(cleaned)) {
    return {
      valid: false,
      clientId: null,
      error:
        'Invalid GITHUB_APP_CLIENT_ID format. Expected your GitHub App Client ID (e.g. "Iv1..." or "Iv23li...").',
    };
  }
  return { valid: true, clientId: cleaned, error: null };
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
  lastErrorCategory?: string | null;
  lastErrorStep?: string | null;
  lastCorrelationId?: string | null;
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
  lastErrorCategory?: string | null;
  lastErrorStep?: string | null;
  lastCorrelationId?: string | null;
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

function isTestRuntime(): boolean {
  return process.env['NODE_ENV'] === 'test' || Boolean(process.env['VITEST']);
}

function loadRecordsFromDisk(): void {
  if (globalCred.__hackeraCredLoaded || isTestRuntime()) {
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
  if (isTestRuntime()) return;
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
  let key = stripOuterQuotes(rawKey);
  if (key.includes('\\r\\n')) {
    key = key.replace(/\\r\\n/g, '\n');
  }
  if (key.includes('\\n')) {
    key = key.replace(/\\n/g, '\n');
  }
  key = key.replace(/\r\n/g, '\n').replace(/\r/g, '\n').trim();
  if (!key.includes('-----BEGIN') && /^[A-Za-z0-9+/=\s]+$/.test(key)) {
    try {
      const decoded = Buffer.from(key.replace(/\s+/g, ''), 'base64').toString('utf8').trim();
      if (decoded.includes('-----BEGIN')) {
        key = decoded.replace(/\r\n/g, '\n');
      }
    } catch {
      // Keep key
    }
  }
  // Reconstruct PEM line breaks if a PEM was flattened onto a single line with spaces
  const singleLinePem = key.match(
    /^(-----BEGIN [A-Z0-9 ]+-----)\s+([A-Za-z0-9+/=\s]+?)\s+(-----END [A-Z0-9 ]+-----)$/,
  );
  if (singleLinePem) {
    const [, beginHeader, bodyRaw, endFooter] = singleLinePem;
    const compactBody = bodyRaw.replace(/\s+/g, '');
    const wrapped = compactBody.match(/.{1,64}/g)?.join('\n') ?? compactBody;
    key = `${beginHeader}\n${wrapped}\n${endFooter}`;
  }
  return key;
}

export function validateGithubAppPrivateKey(rawKey: string | undefined | null): {
  valid: boolean;
  privateKey: string | null;
  error: string | null;
} {
  const stripped = stripOuterQuotes(rawKey);
  if (!stripped) {
    return { valid: true, privateKey: null, error: null };
  }
  const normalized = normalizePrivateKey(stripped);
  if (!normalized.includes('-----BEGIN') || !normalized.includes('PRIVATE KEY-----')) {
    return {
      valid: false,
      privateKey: null,
      error:
        'GITHUB_APP_PRIVATE_KEY does not appear to be a valid PEM private key (missing BEGIN/END PRIVATE KEY header).',
    };
  }
  try {
    const keyObj = crypto.createPrivateKey(normalized);
    if (keyObj.type !== 'private') {
      return {
        valid: false,
        privateKey: null,
        error: 'GITHUB_APP_PRIVATE_KEY must be a private key, not a public key.',
      };
    }
    return { valid: true, privateKey: normalized, error: null };
  } catch {
    return {
      valid: false,
      privateKey: null,
      error:
        'GITHUB_APP_PRIVATE_KEY could not be parsed as an unencrypted RSA PEM private key. Ensure line breaks (or \\n) are intact and no passphrase is required.',
    };
  }
}

export function generateAppJwt(appId: string, privateKey: string): string {
  const cleanAppId = stripOuterQuotes(appId);
  const keyCheck = validateGithubAppPrivateKey(privateKey);
  if (!keyCheck.valid || !keyCheck.privateKey) {
    throw new GithubIntegrationError({
      category: 'app_private_key_invalid',
      step: 'app_jwt_sign',
      message:
        keyCheck.error ||
        'GITHUB_APP_PRIVATE_KEY is invalid and cannot sign a GitHub App JWT.',
      httpStatus: 500,
    });
  }
  const now = Math.floor(Date.now() / 1000);
  const header = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT' }), 'utf8').toString('base64url');
  const payload = Buffer.from(
    JSON.stringify({
      iat: now - 60,
      exp: now + 600,
      iss: cleanAppId,
    }),
    'utf8',
  ).toString('base64url');
  try {
    const sign = crypto.createSign('RSA-SHA256');
    sign.update(`${header}.${payload}`);
    const signature = sign.sign(keyCheck.privateKey, 'base64url');
    return `${header}.${payload}.${signature}`;
  } catch {
    throw new GithubIntegrationError({
      category: 'app_private_key_invalid',
      step: 'app_jwt_sign',
      message:
        'Failed to sign GitHub App JWT with GITHUB_APP_PRIVATE_KEY. Verify it is an unencrypted RS256 private key PEM.',
      httpStatus: 500,
    });
  }
}

export async function createInstallationAccessToken(installationId: string): Promise<{
  token: string;
  expiresAt: string;
  permissions: Record<string, string>;
}> {
  const cfg = getGithubAppConfig();
  if (cfg.appIdError) {
    throw new GithubIntegrationError({
      category: 'app_config_invalid',
      step: 'app_jwt_sign',
      message: cfg.appIdError,
      httpStatus: 400,
    });
  }
  if (cfg.appPrivateKeyError) {
    throw new GithubIntegrationError({
      category: 'app_private_key_invalid',
      step: 'app_jwt_sign',
      message: cfg.appPrivateKeyError,
      httpStatus: 500,
    });
  }
  if (!cfg.appId || !cfg.privateKey) {
    throw new GithubIntegrationError({
      category: 'app_config_invalid',
      step: 'app_jwt_sign',
      message:
        'GITHUB_APP_ID and GITHUB_APP_PRIVATE_KEY must be configured on the server to generate installation tokens.',
      httpStatus: 500,
    });
  }
  const appJwt = generateAppJwt(cfg.appId, cfg.privateKey);
  let res: Response;
  try {
    res = await fetch(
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
  } catch (err) {
    throw new GithubIntegrationError({
      category: 'installation_token_failed',
      step: 'installation_token_create',
      message: `Network error contacting GitHub while creating installation access token: ${err instanceof Error ? err.message : 'timeout'}`,
      httpStatus: 502,
    });
  }

  if (!res.ok) {
    const errText = await res.text().catch(() => '');
    const safeDetail = sanitizeGithubDiagnosticMessage(errText.slice(0, 180));
    if (res.status === 401) {
      throw new GithubIntegrationError({
        category: 'app_jwt_rejected',
        step: 'installation_token_create',
        message:
          'GitHub rejected the server App JWT (HTTP 401) when creating an installation access token. Verify GITHUB_APP_ID and GITHUB_APP_PRIVATE_KEY belong to the same GitHub App.',
        httpStatus: 502,
        githubStatus: res.status,
      });
    }
    if (res.status === 404) {
      throw new GithubIntegrationError({
        category: 'installation_not_found',
        step: 'installation_token_create',
        message: `GitHub App installation #${installationId} was not found for GITHUB_APP_ID (HTTP 404). Verify GITHUB_APP_ID matches Hackera v2.`,
        httpStatus: 400,
        githubStatus: res.status,
      });
    }
    throw new GithubIntegrationError({
      category: 'installation_token_failed',
      step: 'installation_token_create',
      message: `Failed to generate GitHub App installation access token (HTTP ${res.status}): ${safeDetail}`,
      httpStatus: 502,
      githubStatus: res.status,
    });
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
  const appClientIdCheck = validateGithubAppClientId(process.env['GITHUB_APP_CLIENT_ID']);
  const appClientId = appClientIdCheck.clientId;
  const appClientSecret = stripOuterQuotes(process.env['GITHUB_APP_CLIENT_SECRET']) || null;
  const oauthClientId = stripOuterQuotes(process.env['GITHUB_CLIENT_ID']) || null;
  const oauthClientSecret = stripOuterQuotes(process.env['GITHUB_CLIENT_SECRET']) || null;

  const appIdCheck = validateGithubAppId(process.env['GITHUB_APP_ID']);
  const keyCheck = validateGithubAppPrivateKey(process.env['GITHUB_APP_PRIVATE_KEY']);
  const privateKey = keyCheck.privateKey;

  const slugCheck = validateGithubAppSlug(process.env['GITHUB_APP_SLUG']);
  const hasExplicitSlug = Boolean(stripOuterQuotes(process.env['GITHUB_APP_SLUG']));
  const hasRawPrivateKey = Boolean(stripOuterQuotes(process.env['GITHUB_APP_PRIVATE_KEY']));
  const hasAppCreds = Boolean(appClientId && appClientSecret);
  const hasAppKey = Boolean(appIdCheck.appId && privateKey && keyCheck.valid);
  const appConfigured = Boolean(
    hasAppCreds ||
      hasAppKey ||
      hasExplicitSlug ||
      hasRawPrivateKey ||
      stripOuterQuotes(process.env['GITHUB_APP_ID']) ||
      stripOuterQuotes(process.env['GITHUB_APP_CLIENT_ID']),
  );

  const clientId = appConfigured ? appClientId : oauthClientId;
  const clientSecret = appConfigured ? appClientSecret : oauthClientSecret;
  const oauthConfigured = Boolean(oauthClientId && oauthClientSecret);

  return {
    configured: Boolean(hasAppKey || hasAppCreds || oauthConfigured),
    appConfigured,
    oauthConfigured,
    clientId,
    clientSecret,
    appClientId,
    appClientIdError: appClientIdCheck.error,
    appClientSecret,
    oauthClientId,
    oauthClientSecret,
    appSlug: slugCheck.slug,
    appSlugValid: slugCheck.valid,
    appSlugError: slugCheck.error,
    appId: appIdCheck.appId,
    appIdError: appIdCheck.error,
    privateKey,
    appPrivateKeyError: keyCheck.error,
  };
}

function ghHeaders(token: string): Record<string, string> {
  return {
    Accept: 'application/vnd.github+json',
    Authorization: `Bearer ${token}`,
    'X-GitHub-Api-Version': '2022-11-28',
    'User-Agent': 'HACKERA-GitHub-Manager/1.0',
  };
}

interface RawGithubRepoItem {
  id: number;
  full_name: string;
  name: string;
  owner?: { login?: string };
  private?: boolean;
  default_branch?: string;
  language?: string | null;
  updated_at?: string;
  html_url?: string;
  permissions?: { push?: boolean; admin?: boolean; pull?: boolean };
}

function mapRawGithubRepo(r: RawGithubRepoItem): GithubRepoSummary {
  return {
    id: r.id,
    fullName: r.full_name,
    name: r.name,
    owner: r.owner?.login || r.full_name.split('/')[0] || '',
    private: Boolean(r.private),
    defaultBranch: r.default_branch || 'main',
    language: r.language ?? null,
    updatedAt: r.updated_at || new Date().toISOString(),
    htmlUrl: r.html_url || '',
    permissions: r.permissions,
  };
}

function parseNextLinkUrl(linkHeader: string | null): string | null {
  if (!linkHeader) return null;
  const parts = linkHeader.split(',');
  for (const part of parts) {
    const match = part.match(/<([^>]+)>\s*;\s*rel="([^"]+)"/i);
    if (match && match[2]?.toLowerCase() === 'next' && match[1]) {
      try {
        const parsed = new URL(match[1]);
        if (parsed.protocol === 'https:' && parsed.hostname.toLowerCase() === 'api.github.com') {
          return parsed.toString();
        }
      } catch {
        return null;
      }
    }
  }
  return null;
}

async function fetchPaginatedGithubRepos(
  initialUrl: string,
  headers: Record<string, string>,
  extractArray: (json: unknown) => RawGithubRepoItem[],
  maxPages = 10,
): Promise<{ ok: boolean; status: number; repositories: GithubRepoSummary[]; errorText?: string }> {
  const seen = new Set<string>();
  const repositories: GithubRepoSummary[] = [];
  let nextUrl: string | null = initialUrl;
  let pageCount = 0;

  while (nextUrl && pageCount < maxPages) {
    pageCount += 1;
    const res = await fetch(nextUrl, {
      headers,
      signal: AbortSignal.timeout(10_000),
    });

    if (!res.ok) {
      const errText = await res.text().catch(() => '');
      return {
        ok: false,
        status: res.status,
        repositories,
        errorText: errText.slice(0, 180),
      };
    }

    const json = (await res.json()) as unknown;
    const items = extractArray(json);
    for (const item of items) {
      if (!item || typeof item.full_name !== 'string') continue;
      if (seen.has(item.full_name)) continue;
      seen.add(item.full_name);
      repositories.push(mapRawGithubRepo(item));
    }

    const linkNext = parseNextLinkUrl(res.headers?.get?.('link') ?? null);
    if (linkNext) {
      nextUrl = linkNext;
    } else if (items.length >= 100) {
      const u = new URL(nextUrl);
      const curPage = Number(u.searchParams.get('page') || '1');
      u.searchParams.set('page', String(curPage + 1));
      nextUrl = u.toString();
    } else {
      nextUrl = null;
    }
  }

  return { ok: true, status: 200, repositories };
}

interface RawGithubInstallationItem {
  id: number;
  app_slug?: string;
  permissions?: Record<string, string>;
  repository_selection?: string;
  account?: { login?: string; avatar_url?: string; name?: string };
}

async function fetchUserInstallationsPaginated(
  token: string,
  maxPages = 5,
): Promise<{ ok: boolean; status: number; installations: RawGithubInstallationItem[] }> {
  const seenIds = new Set<number>();
  const installations: RawGithubInstallationItem[] = [];
  let nextUrl: string | null = 'https://api.github.com/user/installations?per_page=100';
  let pageCount = 0;

  while (nextUrl && pageCount < maxPages) {
    pageCount += 1;
    const res = await fetch(nextUrl, {
      headers: ghHeaders(token),
      signal: AbortSignal.timeout(10_000),
    });
    if (!res.ok) {
      return { ok: false, status: res.status, installations };
    }
    const json = (await res.json()) as { installations?: RawGithubInstallationItem[] };
    const items = json.installations ?? [];
    for (const inst of items) {
      if (inst && typeof inst.id === 'number' && !seenIds.has(inst.id)) {
        seenIds.add(inst.id);
        installations.push(inst);
      }
    }
    const linkNext = parseNextLinkUrl(res.headers?.get?.('link') ?? null);
    if (linkNext) {
      nextUrl = linkNext;
    } else if (items.length >= 100) {
      const u = new URL(nextUrl);
      const curPage = Number(u.searchParams.get('page') || '1');
      u.searchParams.set('page', String(curPage + 1));
      nextUrl = u.toString();
    } else {
      nextUrl = null;
    }
  }

  return { ok: true, status: 200, installations };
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
    lastErrorCategory: null,
    lastErrorStep: null,
    lastCorrelationId: null,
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
  rec.lastErrorCategory = null;
  rec.lastErrorStep = null;
  rec.lastCorrelationId = null;
  rec.updatedAt = new Date().toISOString();
  records.set(uid, rec);
  saveRecordsToDisk();
}

export async function markGithubConnectionFailed(
  uid: string,
  errorMessage: string,
  meta?: {
    category?: string | null;
    step?: string | null;
    correlationId?: string | null;
  },
): Promise<void> {
  const rec = getOrCreateRecord(uid);
  rec.state = 'connection_failed';
  rec.lastError = sanitizeGithubDiagnosticMessage(errorMessage);
  rec.lastErrorCategory = meta?.category ?? rec.lastErrorCategory ?? null;
  rec.lastErrorStep = meta?.step ?? rec.lastErrorStep ?? null;
  rec.lastCorrelationId = meta?.correlationId ?? rec.lastCorrelationId ?? null;
  rec.updatedAt = new Date().toISOString();
  records.set(uid, rec);
  saveRecordsToDisk();
}

export async function cancelGithubConnecting(uid: string): Promise<void> {
  loadRecordsFromDisk();
  const rec = records.get(uid);
  if (!rec || rec.state !== 'connecting') return;
  if (rec.installationId && rec.encryptedAccessToken) {
    rec.state =
      hasWritePrPermissions(rec.permissions, rec.scopes ?? '') &&
      rec.selectedRepos.length > 0
        ? 'connected'
        : 'permission_limited';
  } else if (rec.revokedAt) {
    rec.state = 'disconnected';
  } else {
    rec.state = 'not_connected';
  }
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
    const instRes = await fetchUserInstallationsPaginated(token);

    if (instRes.ok) {
      const installations = instRes.installations;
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

        const reposRes = await fetchPaginatedGithubRepos(
          `https://api.github.com/user/installations/${encodeURIComponent(instId)}/repositories?per_page=100`,
          ghHeaders(token),
          (json) => ((json as { repositories?: RawGithubRepoItem[] })?.repositories ?? []),
        );
        const repositories = reposRes.ok ? reposRes.repositories : [];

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
      const directReposRes = await fetchPaginatedGithubRepos(
        `https://api.github.com/user/installations/${encodeURIComponent(preferredInstallationId)}/repositories?per_page=100`,
        ghHeaders(token),
        (json) => ((json as { repositories?: RawGithubRepoItem[] })?.repositories ?? []),
      );
      if (directReposRes.ok) {
        const hasPush = directReposRes.repositories.some((r) => r.permissions?.push);
        return {
          installationId: preferredInstallationId,
          permissions: hasPush
            ? { contents: 'write', pull_requests: 'write', metadata: 'read' }
            : { metadata: 'read' },
          repositories: directReposRes.repositories,
        };
      }
    } catch {
      // Fall through to /user/repos
    }
  }

  const reposRes = await fetchPaginatedGithubRepos(
    'https://api.github.com/user/repos?sort=updated&per_page=100&affiliation=owner,collaborator,organization_member',
    ghHeaders(token),
    (json) => (Array.isArray(json) ? (json as RawGithubRepoItem[]) : []),
    5,
  );
  if (!reposRes.ok) {
    return { installationId: null, permissions: {}, repositories: [] };
  }
  const repositories = reposRes.repositories;
  const hasPush = repositories.some((r) => r.permissions?.push);
  return {
    installationId: null,
    permissions: hasPush
      ? { contents: 'write', pull_requests: 'write', metadata: 'read' }
      : { metadata: 'read' },
    repositories,
  };
}

export async function inspectGithubAppUserAuthorization(opts: {
  accessToken: string;
  scope?: string | null;
  correlationId?: string | null;
}): Promise<{
  login: string;
  name: string | null;
  avatarUrl: string | null;
  scopeText: string;
  installationId: string | null;
  repoCount: number;
  installationLookupStatus: number | null;
}> {
  const corrId = opts.correlationId || 'gh_user_inspect';
  let account;
  try {
    account = await fetchGithubAccount(opts.accessToken);
  } catch (err) {
    throw new GithubIntegrationError({
      category: 'github_user_lookup_failed',
      step: 'github_user_lookup',
      message: `GitHub user profile lookup failed: ${err instanceof Error ? err.message : 'unexpected error'}`,
      httpStatus: 502,
    });
  }

  const instRes = await fetchUserInstallationsPaginated(opts.accessToken).catch(() => ({
    ok: false,
    status: 502,
    installations: [] as RawGithubInstallationItem[],
  }));

  const cfg = getGithubAppConfig();
  let matchedInstallationId: string | null = null;
  if (instRes.ok && instRes.installations.length > 0) {
    const matched =
      (cfg.appSlug
        ? instRes.installations.find(
            (i) => i.app_slug?.toLowerCase() === cfg.appSlug?.toLowerCase(),
          )
        : undefined) ?? instRes.installations[0];
    if (matched) {
      matchedInstallationId = String(matched.id);
    }
  }

  logGithubDiag(corrId, 'info', 'github.app.user_installations_inspected', {
    step: 'installation_discovery',
    installationLookupStatus: instRes.status,
    status: instRes.status,
    installationCount: instRes.installations.length,
    discoveredInstallationId: matchedInstallationId,
    appSlug: cfg.appSlug,
  });

  return {
    login: account.login,
    name: account.name,
    avatarUrl: account.avatarUrl,
    scopeText: opts.scope || account.scopes || '',
    installationId: matchedInstallationId,
    repoCount: 0,
    installationLookupStatus: instRes.status,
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
  let account;
  try {
    account = await fetchGithubAccount(accessToken);
  } catch (err) {
    throw new GithubIntegrationError({
      category: 'github_user_lookup_failed',
      step: 'github_user_lookup',
      message: `GitHub user profile lookup failed: ${err instanceof Error ? err.message : 'unexpected error'}`,
      httpStatus: 502,
    });
  }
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
  rec.lastErrorCategory = null;
  rec.lastErrorStep = null;
  rec.lastCorrelationId = null;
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
  userAccessToken?: string | null;
  correlationId?: string | null;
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
  const corrId = opts.correlationId || 'gh_verify_link';
  const rawId = String(opts.installationId || '').trim();
  if (!/^\d+$/.test(rawId)) {
    throw new GithubIntegrationError({
      category: 'installation_verify_failed',
      step: 'installation_verify',
      message: `Invalid GitHub App installation ID "${rawId}". Expected a numeric ID.`,
      httpStatus: 400,
    });
  }

  const config = getGithubAppConfig();
  if (config.appConfigured && !config.appSlugValid) {
    throw new GithubIntegrationError({
      category: 'app_config_invalid',
      step: 'installation_slug_check',
      message: config.appSlugError || 'Invalid GITHUB_APP_SLUG.',
      httpStatus: 400,
    });
  }
  if (config.appIdError) {
    throw new GithubIntegrationError({
      category: 'app_config_invalid',
      step: 'app_jwt_sign',
      message: config.appIdError,
      httpStatus: 400,
    });
  }
  if (config.appPrivateKeyError) {
    throw new GithubIntegrationError({
      category: 'app_private_key_invalid',
      step: 'app_jwt_sign',
      message: config.appPrivateKeyError,
      httpStatus: 500,
    });
  }

  let targetUid: string | null = opts.uid ?? null;
  if (!targetUid && opts.state) {
    const verified = verifyOAuthState(opts.state);
    if (verified?.uid) {
      targetUid = verified.uid;
    }
  }

  if (!targetUid) {
    throw new GithubIntegrationError({
      category: 'session_binding_failed',
      step: 'state_validation',
      message:
        'Unable to securely associate GitHub App installation with an authenticated HACKERA user session.',
      httpStatus: 400,
    });
  }

  const rec = getOrCreateRecord(targetUid);
  const failAndPersist = (err: unknown): never => {
    const info = extractGithubErrorInfo(err);
    rec.state = 'connection_failed';
    rec.installationId = null;
    rec.encryptedAccessToken = null;
    rec.lastError = info.sanitizedMessage;
    rec.lastErrorCategory = info.category;
    rec.lastErrorStep = info.step;
    rec.lastCorrelationId = opts.correlationId ?? null;
    rec.updatedAt = new Date().toISOString();
    records.set(targetUid!, rec);
    saveRecordsToDisk();
    logGithubDiag(corrId, 'error', 'github.installation.link_failed', {
      installationId: rawId,
      step: info.step,
      category: info.category,
      httpStatus: info.httpStatus,
      githubStatus: info.githubStatus,
      message: info.sanitizedMessage,
    });
    if (err instanceof GithubIntegrationError) {
      throw err;
    }
    throw new GithubIntegrationError({
      category: info.category,
      step: info.step,
      message: info.sanitizedMessage,
      httpStatus: info.httpStatus,
    });
  };

  // Optional user token for ownership cross-check or OAuth-during-install fallback
  let userToken = opts.userAccessToken?.trim() || null;
  if (!userToken && rec.encryptedAccessToken) {
    try {
      const existingToken = decryptSecret(rec.encryptedAccessToken);
      if (existingToken && !existingToken.startsWith('ghs_')) {
        userToken = existingToken;
      }
    } catch {
      userToken = null;
    }
  }

  rec.provider = 'github_app';
  rec.appSlug = config.appSlug;

  let accountLogin = opts.login || rec.accountLogin || 'github-user';
  let accountName = rec.accountName || accountLogin;
  let avatarUrl: string | null = rec.avatarUrl;
  let permissions: Record<string, string> = {};
  let repositories: GithubRepoSummary[] = [];
  let installationToken: string | null = null;
  let tokenExpiresAt: string | null = null;

  // 1. Verify with GitHub App JWT when GITHUB_APP_ID and GITHUB_APP_PRIVATE_KEY are configured
  if (config.appId && config.privateKey) {
    let appJwt: string;
    try {
      appJwt = generateAppJwt(config.appId, config.privateKey);
    } catch (err) {
      failAndPersist(err);
      throw err;
    }

    let verifyRes: Response;
    try {
      verifyRes = await fetch(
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
    } catch (err) {
      failAndPersist(
        new GithubIntegrationError({
          category: 'installation_verify_failed',
          step: 'installation_verify',
          message: `Network error verifying installation #${rawId} with GitHub: ${err instanceof Error ? err.message : 'timeout'}`,
          httpStatus: 502,
        }),
      );
      throw err;
    }

    if (!verifyRes.ok) {
      const errText = await verifyRes.text().catch(() => '');
      const safeDetail = sanitizeGithubDiagnosticMessage(errText.slice(0, 160));
      if (verifyRes.status === 401) {
        failAndPersist(
          new GithubIntegrationError({
            category: 'app_jwt_rejected',
            step: 'installation_verify',
            message:
              'GitHub rejected the server App JWT (HTTP 401) while verifying installation #' +
              rawId +
              '. Verify GITHUB_APP_ID and GITHUB_APP_PRIVATE_KEY belong to the same GitHub App.',
            httpStatus: 502,
            githubStatus: verifyRes.status,
          }),
        );
      }
      if (verifyRes.status === 404) {
        failAndPersist(
          new GithubIntegrationError({
            category: 'installation_not_found',
            step: 'installation_verify',
            message: `GitHub App installation #${rawId} was not found for GITHUB_APP_ID (HTTP 404). Verify GITHUB_APP_ID matches Hackera v2 and the installation is active.`,
            httpStatus: 400,
            githubStatus: verifyRes.status,
          }),
        );
      }
      failAndPersist(
        new GithubIntegrationError({
          category: 'installation_verify_failed',
          step: 'installation_verify',
          message: `GitHub App installation #${rawId} was not found or is unauthorized (HTTP ${verifyRes.status}): ${safeDetail}`,
          httpStatus: 502,
          githubStatus: verifyRes.status,
        }),
      );
    }

    const instJson = (await verifyRes.json()) as {
      id: number;
      account?: { login: string; avatar_url: string; name?: string };
      app_slug?: string;
      permissions?: Record<string, string>;
    };

    if (
      config.appSlug &&
      instJson.app_slug &&
      instJson.app_slug.toLowerCase() !== config.appSlug.toLowerCase()
    ) {
      failAndPersist(
        new GithubIntegrationError({
          category: 'installation_slug_mismatch',
          step: 'installation_slug_check',
          message: `Installation #${rawId} belongs to GitHub App "${instJson.app_slug}", but server GITHUB_APP_SLUG is "${config.appSlug}".`,
          httpStatus: 400,
        }),
      );
    }

    // If a user OAuth token was also exchanged during installation, verify user owns/has access to installation
    if (userToken) {
      const userInsts = await fetchUserInstallationsPaginated(userToken).catch(() => ({
        ok: false,
        status: 502,
        installations: [] as RawGithubInstallationItem[],
      }));
      if (userInsts.ok) {
        const ownsInstallation = userInsts.installations.some(
          (i) => String(i.id) === String(rawId),
        );
        if (!ownsInstallation) {
          failAndPersist(
            new GithubIntegrationError({
              category: 'installation_ownership_mismatch',
              step: 'installation_ownership_check',
              message: `Authorized GitHub account does not have access to installation #${rawId}.`,
              httpStatus: 403,
            }),
          );
        }
      }
    }

    accountLogin = instJson.account?.login || accountLogin;
    accountName = instJson.account?.name || accountLogin;
    avatarUrl = instJson.account?.avatar_url || null;
    if (instJson.permissions) {
      permissions = instJson.permissions;
    }

    // Generate short-lived installation access token using App JWT
    try {
      const tokenData = await createInstallationAccessToken(rawId);
      installationToken = tokenData.token;
      tokenExpiresAt = tokenData.expiresAt;
      if (Object.keys(tokenData.permissions).length > 0) {
        permissions = tokenData.permissions;
      }
    } catch (err) {
      failAndPersist(err);
    }

    // Fetch ALL authorized repositories across pages using the installation access token
    let reposRes: { ok: boolean; status: number; repositories: GithubRepoSummary[]; errorText?: string };
    try {
      reposRes = await fetchPaginatedGithubRepos(
        'https://api.github.com/installation/repositories?per_page=100',
        {
          Accept: 'application/vnd.github+json',
          Authorization: `Bearer ${installationToken}`,
          'X-GitHub-Api-Version': '2022-11-28',
          'User-Agent': 'HACKERA-Security-Platform',
        },
        (json) => ((json as { repositories?: RawGithubRepoItem[] })?.repositories ?? []),
      );
    } catch (err) {
      failAndPersist(
        new GithubIntegrationError({
          category: 'installation_repos_failed',
          step: 'installation_repos_list',
          message: `Network error listing repositories for installation #${rawId}: ${err instanceof Error ? err.message : 'timeout'}`,
          httpStatus: 502,
        }),
      );
      throw err;
    }
    if (!reposRes.ok) {
      failAndPersist(
        new GithubIntegrationError({
          category: 'installation_repos_failed',
          step: 'installation_repos_list',
          message: `Failed to list repositories for installation #${rawId} (HTTP ${reposRes.status}).`,
          httpStatus: 502,
          githubStatus: reposRes.status,
        }),
      );
    }
    repositories = reposRes.repositories;
  } else {
    const missingCfgErr = new GithubIntegrationError({
      category: 'app_config_invalid',
      step: 'app_jwt_sign',
      message:
        config.appIdError ||
        config.appPrivateKeyError ||
        'GITHUB_APP_ID and GITHUB_APP_PRIVATE_KEY are required on the server to verify GitHub App installations and mint installation access tokens.',
      httpStatus: 500,
    });
    failAndPersist(missingCfgErr);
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

  rec.installationId = rawId;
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
      : !canWrite
        ? 'GitHub App installation permissions are read-only. Grant Contents and Pull requests read/write access on GitHub to create Pull Requests.'
        : null;
  rec.lastErrorCategory = null;
  rec.lastErrorStep = null;
  rec.lastCorrelationId = null;
  rec.lastVerifiedAt = new Date().toISOString();
  rec.revokedAt = null;
  rec.updatedAt = new Date().toISOString();

  records.set(targetUid, rec);
  saveRecordsToDisk();

  logGithubDiag(corrId, 'info', 'github.installation.verified', {
    installationId: rawId,
    status: finalState,
    repoCount: repositories.length,
  });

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
  userAccessToken?: string | null;
}): Promise<{
  linked: boolean;
  uid: string | null;
  login: string | null;
  state: IntegrationState;
  repoCount: number;
  error?: string;
}> {
  try {
    const res = await verifyAndLinkGithubInstallation({
      installationId: opts.installationId,
      uid: opts.uid,
      login: opts.login,
      state: opts.state,
      userAccessToken: opts.userAccessToken,
    });
    return {
      linked: res.success,
      uid: res.uid,
      login: res.accountLogin,
      state: res.state,
      repoCount: res.repoCount,
    };
  } catch (err) {
    return {
      linked: false,
      uid: opts.uid ?? null,
      login: opts.login ?? null,
      state: 'connection_failed',
      repoCount: 0,
      error: err instanceof Error ? err.message : 'Installation verification failed.',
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

  const config = getGithubAppConfig();
  const currentState = row.state;

  const canAutoMintInstallationToken =
    row.provider === 'github_app' &&
    Boolean(row.installationId) &&
    Boolean(config.appId && config.privateKey) &&
    currentState !== 'disconnected' &&
    currentState !== 'not_connected' &&
    currentState !== 'connection_failed';

  if (
    currentState === 'not_connected' ||
    currentState === 'disconnected' ||
    currentState === 'connection_failed' ||
    (!row.encryptedAccessToken && !canAutoMintInstallationToken)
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
    !row.encryptedAccessToken ||
    Boolean(
      row.tokenExpiresAt &&
        new Date(row.tokenExpiresAt).getTime() - Date.now() < 120_000,
    );

  let token: string | null = null;
  if (isExpiringSoon) {
    if (canAutoMintInstallationToken && row.installationId) {
      try {
        const instTokenData = await createInstallationAccessToken(row.installationId);
        token = instTokenData.token;
        row.encryptedAccessToken = encryptSecret(instTokenData.token);
        row.tokenExpiresAt = instTokenData.expiresAt;
        if (Object.keys(instTokenData.permissions).length > 0) {
          row.permissions = instTokenData.permissions;
        }
        row.lastVerifiedAt = new Date().toISOString();
        row.lastError = null;
        row.updatedAt = new Date().toISOString();
        records.set(uid, row);
        saveRecordsToDisk();
      } catch (err) {
        const msg =
          err instanceof Error
            ? err.message
            : 'Unable to renew GitHub App installation access token.';
        row.state = 'reauthorization_required';
        row.encryptedAccessToken = null;
        row.lastError = msg.slice(0, 300);
        row.updatedAt = new Date().toISOString();
        records.set(uid, row);
        saveRecordsToDisk();
        return {
          token: null,
          state: 'reauthorization_required',
          canCreatePullRequests: false,
          permissions: row.permissions,
          reason: msg,
        };
      }
    } else {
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
    }
  } else if (row.encryptedAccessToken) {
    try {
      token = decryptSecret(row.encryptedAccessToken);
    } catch {
      if (canAutoMintInstallationToken && row.installationId) {
        const instTokenData = await createInstallationAccessToken(row.installationId);
        token = instTokenData.token;
        row.encryptedAccessToken = encryptSecret(instTokenData.token);
        row.tokenExpiresAt = instTokenData.expiresAt;
        row.updatedAt = new Date().toISOString();
        records.set(uid, row);
        saveRecordsToDisk();
      } else {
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
  }

  const canCreatePullRequests = hasWritePrPermissions(
    row.permissions,
    row.scopes ?? '',
  );
  return {
    token,
    state: row.state,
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
      lastError:
        config.appSlugError ||
        config.appIdError ||
        config.appClientIdError ||
        config.appPrivateKeyError ||
        null,
      lastErrorCategory: null,
      lastErrorStep: null,
      lastCorrelationId: null,
      lastVerifiedAt: null,
      revokedAt: null,
      updatedAt: null,
    };
  }

  if (row.state === 'connecting') {
    const updatedMs = Date.parse(row.updatedAt || '');
    if (!Number.isFinite(updatedMs) || Date.now() - updatedMs > 2 * 60 * 1000) {
      await cancelGithubConnecting(uid);
      row = records.get(uid) ?? row;
    }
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
    lastErrorCategory: record.lastErrorCategory ?? null,
    lastErrorStep: record.lastErrorStep ?? null,
    lastCorrelationId: record.lastCorrelationId ?? null,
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
  loadRecordsFromDisk();
  const row = records.get(uid);
  const config = getGithubAppConfig();

  if (row?.provider === 'github_app' && row?.installationId && config.appId && config.privateKey) {
    const instTokenData = await createInstallationAccessToken(row.installationId);
    const instReposRes = await fetchPaginatedGithubRepos(
      'https://api.github.com/installation/repositories?per_page=100',
      {
        Accept: 'application/vnd.github+json',
        Authorization: `Bearer ${instTokenData.token}`,
        'X-GitHub-Api-Version': '2022-11-28',
        'User-Agent': 'HACKERA-Security-Platform',
      },
      (json) => ((json as { repositories?: RawGithubRepoItem[] })?.repositories ?? []),
    );

    if (!instReposRes.ok) {
      const errMsg = `Failed to list authorized GitHub App repositories (${instReposRes.status}).`;
      row.state = instReposRes.status === 401 || instReposRes.status === 404
        ? 'reauthorization_required'
        : 'connection_failed';
      row.lastError = errMsg;
      row.updatedAt = new Date().toISOString();
      records.set(uid, row);
      saveRecordsToDisk();
      throw new Error(errMsg);
    }

    const repositories = instReposRes.repositories;
    const canWrite = hasWritePrPermissions(instTokenData.permissions, row.scopes ?? '');
    const hasRepos = repositories.length > 0;
    const nextState: IntegrationState =
      canWrite && hasRepos ? 'connected' : 'permission_limited';

    const existingSelected = new Set(
      Array.isArray(row.selectedRepos) ? row.selectedRepos : [],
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

  const tokenInfo = await getValidGithubAccessToken(uid);
  const effectiveToken = tokenInfo.token || cookieFallbackToken || null;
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
  loadRecordsFromDisk();
  const rec = getOrCreateRecord(uid);
  const config = getGithubAppConfig();
  const authorizedSlugs = new Set<string>();

  if (rec.provider === 'github_app' && rec.installationId && config.appId && config.privateKey) {
    try {
      const instTokenData = await createInstallationAccessToken(rec.installationId);
      const instRepos = await fetchPaginatedGithubRepos(
        'https://api.github.com/installation/repositories?per_page=100',
        {
          Accept: 'application/vnd.github+json',
          Authorization: `Bearer ${instTokenData.token}`,
          'X-GitHub-Api-Version': '2022-11-28',
          'User-Agent': 'HACKERA-Security-Platform',
        },
        (json) => ((json as { repositories?: RawGithubRepoItem[] })?.repositories ?? []),
      );
      if (instRepos.ok) {
        for (const r of instRepos.repositories) {
          authorizedSlugs.add(r.fullName);
        }
      }
    } catch {
      // Fallback below
    }
  }

  if (authorizedSlugs.size === 0) {
    const tokenInfo = await getValidGithubAccessToken(uid);
    const effectiveToken = tokenInfo.token || cookieFallbackToken || null;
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
      if (!accessToken.startsWith('ghs_')) {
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
      }
    } catch {
      revokedUpstream = false;
    }
  }

  const prevLogin = row?.accountLogin ?? null;
  const rec = getOrCreateRecord(uid);
  rec.state = 'disconnected';
  rec.installationId = null;
  rec.permissions = null;
  rec.encryptedAccessToken = null;
  rec.encryptedRefreshToken = null;
  rec.tokenExpiresAt = null;
  rec.refreshTokenExpiresAt = null;
  rec.selectedRepos = [];
  rec.lastError = null;
  rec.lastErrorCategory = null;
  rec.lastErrorStep = null;
  rec.lastCorrelationId = null;
  rec.revokedAt = new Date().toISOString();
  rec.updatedAt = new Date().toISOString();
  records.set(uid, rec);
  saveRecordsToDisk();

  return {
    revokedUpstream,
    accountLogin: prevLogin,
  };
}
