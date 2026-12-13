import crypto from 'node:crypto';

export type GithubAuthStep =
  | 'state_validation'
  | 'oauth_code_exchange'
  | 'github_user_lookup'
  | 'installation_discovery'
  | 'app_jwt_sign'
  | 'installation_verify'
  | 'installation_slug_check'
  | 'installation_ownership_check'
  | 'installation_token_create'
  | 'installation_repos_list'
  | 'persistence';

export type GithubErrorCategory =
  | 'oauth_provider_error'
  | 'oauth_state_invalid'
  | 'oauth_state_expired'
  | 'oauth_credentials_missing'
  | 'oauth_credentials_rejected'
  | 'oauth_redirect_uri_mismatch'
  | 'oauth_code_rejected'
  | 'oauth_token_exchange_failed'
  | 'github_user_lookup_failed'
  | 'app_config_invalid'
  | 'app_private_key_invalid'
  | 'app_jwt_rejected'
  | 'installation_not_found'
  | 'installation_verify_failed'
  | 'installation_slug_mismatch'
  | 'installation_ownership_mismatch'
  | 'installation_token_failed'
  | 'installation_repos_failed'
  | 'installation_not_installed'
  | 'session_binding_failed'
  | 'unexpected_error';

const ALLOWED_LOG_KEYS = new Set([
  'event',
  'correlationId',
  'level',
  'timestamp',
  'provider',
  'connectMode',
  'step',
  'category',
  'httpStatus',
  'status',
  'hasCode',
  'hasState',
  'hasInstallationId',
  'installationId',
  'setupAction',
  'hasOAuthError',
  'oauthErrorCode',
  'stateStatus',
  'stateReason',
  'hasBindCookie',
  'bindCookieStatus',
  'hasSessionCookie',
  'uidPresent',
  'resolvedAppUrl',
  'expectedRedirectUri',
  'redirectUriMatches',
  'appConfigured',
  'appOAuthConfigured',
  'hasAppId',
  'hasPrivateKey',
  'hasClientId',
  'hasClientSecret',
  'appSlug',
  'discoveredInstallationId',
  'installationCount',
  'repoCount',
  'githubStatus',
  'message',
  'errorName',
]);

export function createCorrelationId(): string {
  return `ghcb_${crypto.randomBytes(6).toString('hex')}`;
}

export function sanitizeGithubDiagnosticMessage(raw: string): string {
  if (!raw || typeof raw !== 'string') {
    return 'GitHub authorization failed.';
  }

  let sanitized = raw
    .replace(/-----BEGIN [A-Z0-9 ]*KEY-----[\s\S]*?-----END [A-Z0-9 ]*KEY-----/gi, '[REDACTED_PRIVATE_KEY]')
    .replace(/\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{8,}\b/g, '[REDACTED_GITHUB_TOKEN]')
    .replace(/\bgithub_pat_[A-Za-z0-9_]{8,}\b/g, '[REDACTED_GITHUB_TOKEN]')
    .replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, '[REDACTED_JWT]')
    .replace(/([?&](?:code|state|client_secret|access_token|refresh_token)=)[^&\s]+/gi, '$1[REDACTED]')
    .replace(/\s+/g, ' ')
    .trim();

  if (sanitized.length > 280) {
    sanitized = `${sanitized.slice(0, 277)}...`;
  }

  return sanitized || 'GitHub authorization failed.';
}

export class GithubIntegrationError extends Error {
  readonly category: GithubErrorCategory;
  readonly step: GithubAuthStep;
  readonly httpStatus: number;
  readonly sanitizedMessage: string;
  readonly githubStatus?: number;

  constructor(opts: {
    category: GithubErrorCategory;
    step: GithubAuthStep;
    message: string;
    httpStatus?: number;
    githubStatus?: number;
  }) {
    const cleanMsg = sanitizeGithubDiagnosticMessage(opts.message);
    super(cleanMsg);
    this.name = 'GithubIntegrationError';
    this.category = opts.category;
    this.step = opts.step;
    this.httpStatus = opts.httpStatus ?? 400;
    this.sanitizedMessage = cleanMsg;
    this.githubStatus = opts.githubStatus;
  }
}

export function extractGithubErrorInfo(err: unknown): {
  category: GithubErrorCategory;
  step: GithubAuthStep;
  httpStatus: number;
  sanitizedMessage: string;
  githubStatus?: number;
  errorName: string;
} {
  if (err instanceof GithubIntegrationError) {
    return {
      category: err.category,
      step: err.step,
      httpStatus: err.httpStatus,
      sanitizedMessage: err.sanitizedMessage,
      githubStatus: err.githubStatus,
      errorName: err.name,
    };
  }

  const rawMessage = err instanceof Error ? err.message : String(err || 'Unexpected error');
  const errorName = err instanceof Error ? err.name : 'UnknownError';
  const cleanMsg = sanitizeGithubDiagnosticMessage(rawMessage);

  return {
    category: 'unexpected_error',
    step: 'persistence',
    httpStatus: 500,
    sanitizedMessage:
      cleanMsg || 'Unexpected server error while completing GitHub authorization.',
    errorName,
  };
}

export function formatStepLabel(step: string | null | undefined): string {
  switch (step) {
    case 'state_validation':
      return 'State validation';
    case 'oauth_code_exchange':
      return 'OAuth code exchange';
    case 'github_user_lookup':
      return 'GitHub user lookup';
    case 'installation_discovery':
      return 'Installation discovery';
    case 'app_jwt_sign':
      return 'App JWT signing';
    case 'installation_verify':
      return 'Verify installation';
    case 'installation_slug_check':
      return 'App slug check';
    case 'installation_ownership_check':
      return 'Installation ownership check';
    case 'installation_token_create':
      return 'Create installation access token';
    case 'installation_repos_list':
      return 'List installation repositories';
    case 'persistence':
      return 'Save integration state';
    default:
      return step ? step.replace(/_/g, ' ') : 'Authorization';
  }
}

export function logGithubDiag(
  correlationId: string,
  level: 'info' | 'warn' | 'error',
  event: string,
  details: Record<string, unknown> = {},
): void {
  const safePayload: Record<string, unknown> = {
    service: 'hackera.github',
    timestamp: new Date().toISOString(),
    correlationId,
    level,
    event,
  };

  for (const [key, value] of Object.entries(details)) {
    if (!ALLOWED_LOG_KEYS.has(key) || value === undefined) continue;
    safePayload[key] =
      typeof value === 'string' ? sanitizeGithubDiagnosticMessage(value) : value;
  }

  const line = JSON.stringify(safePayload);
  if (level === 'error') {
    console.error(line);
  } else if (level === 'warn') {
    console.warn(line);
  } else {
    console.info(line);
  }
}
