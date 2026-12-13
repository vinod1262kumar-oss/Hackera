import crypto from 'node:crypto';
import { decryptSecret, encryptSecret } from './security.ts';

const STATE_TTL_MS = 10 * 60 * 1000;
const MAX_PENDING_STATES = 1000;
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const MAX_SESSIONS = 5000;

interface PendingStateEntry {
  nonceHash: string;
  scope: string;
  uid?: string;
  expiresAt: number;
}

interface SessionEntry {
  encryptedAccessToken: string;
  githubLogin: string;
  githubAvatarUrl: string;
  scope: string;
  expiresAt: number;
}

const globalStore = globalThis as typeof globalThis & {
  __oauthPendingStates?: Map<string, PendingStateEntry>;
  __oauthSessions?: Map<string, SessionEntry>;
};

const pendingStates = (globalStore.__oauthPendingStates ??= new Map());
const sessions = (globalStore.__oauthSessions ??= new Map());

export const STATE_COOKIE_NAME = 'oauth_state_nonce';
export const SESSION_COOKIE_NAME = 'oauth_session';

const SAFE_PUBLIC_HOST_RE = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+(?::\d{1,5})?$/i;

function firstHeaderValue(val: string | string[] | undefined): string {
  if (Array.isArray(val)) return (val[0] || '').split(',')[0].trim();
  if (typeof val === 'string') return val.split(',')[0].trim();
  return '';
}

function isLoopbackHost(host: string): boolean {
  const hostname = host.split(':')[0].toLowerCase();
  return (
    hostname === 'localhost' ||
    hostname === '127.0.0.1' ||
    hostname === '::1' ||
    hostname === '[::1]'
  );
}

export function getAppUrl(): string {
  const raw = process.env['APP_URL'] || 'http://localhost:3000';
  return raw.replace(/\/+$/, '');
}

export function resolveRequestAppUrl(req?: {
  headers?: Record<string, string | string[] | undefined>;
  protocol?: string;
  secure?: boolean;
}): string {
  if (!req?.headers) {
    return getAppUrl();
  }

  const forwardedHost = firstHeaderValue(req.headers['x-forwarded-host']);
  const directHost = firstHeaderValue(req.headers['host']);
  const candidateHost = forwardedHost || directHost;

  if (!candidateHost || isLoopbackHost(candidateHost) || !SAFE_PUBLIC_HOST_RE.test(candidateHost)) {
    return getAppUrl();
  }

  const forwardedProto = firstHeaderValue(req.headers['x-forwarded-proto']).toLowerCase();
  const proto =
    forwardedProto === 'https' || forwardedProto === 'http'
      ? forwardedProto
      : req.secure || req.protocol === 'https'
        ? 'https'
        : '';

  if (proto !== 'https') {
    return getAppUrl();
  }

  return `https://${candidateHost}`.replace(/\/+$/, '');
}

export function getExpectedOrigin(): string {
  return new URL(getAppUrl()).origin;
}

export function isAllowedRequestOrigin(
  originHeader: string | undefined,
  req?: {
    headers?: Record<string, string | string[] | undefined>;
    protocol?: string;
    secure?: boolean;
  },
): boolean {
  if (!originHeader) return false;
  if (originHeader === getExpectedOrigin()) return true;
  if (req) {
    try {
      const requestOrigin = new URL(resolveRequestAppUrl(req)).origin;
      if (originHeader === requestOrigin) return true;
    } catch {
      return false;
    }
  }
  return false;
}

export function getRedirectUri(
  callbackPath = '/auth/callback',
  req?: {
    headers?: Record<string, string | string[] | undefined>;
    protocol?: string;
    secure?: boolean;
  },
): string {
  return `${resolveRequestAppUrl(req)}${callbackPath}`;
}

function sha256Hex(value: string): string {
  return crypto.createHash('sha256').update(value, 'utf8').digest('hex');
}

export function createOAuthState(
  scope: string,
  uid?: string,
): { state: string; nonce: string } {
  const now = Date.now();
  for (const [key, entry] of pendingStates.entries()) {
    if (entry.expiresAt <= now) pendingStates.delete(key);
  }
  while (pendingStates.size >= MAX_PENDING_STATES) {
    const oldestKey = pendingStates.keys().next().value;
    if (!oldestKey) break;
    pendingStates.delete(oldestKey);
  }
  const state = crypto.randomBytes(32).toString('hex');
  const nonce = crypto.randomBytes(32).toString('hex');
  pendingStates.set(state, {
    nonceHash: sha256Hex(nonce),
    scope,
    uid,
    expiresAt: now + STATE_TTL_MS,
  });
  return { state, nonce };
}

export function consumeOAuthState(
  incomingState: string | undefined,
  cookieNonce: string | undefined,
): { valid: boolean; scope?: string; uid?: string } {
  if (!incomingState || !cookieNonce) return { valid: false };
  const entry = pendingStates.get(incomingState);
  if (!entry) return { valid: false };
  pendingStates.delete(incomingState);
  if (entry.expiresAt <= Date.now()) return { valid: false };

  const expectedBuf = Buffer.from(entry.nonceHash, 'utf8');
  const actualBuf = Buffer.from(sha256Hex(cookieNonce), 'utf8');
  const valid =
    expectedBuf.length === actualBuf.length &&
    crypto.timingSafeEqual(expectedBuf, actualBuf);
  return valid ? { valid: true, scope: entry.scope, uid: entry.uid } : { valid: false };
}

export function saveSessionToken(
  sessionId: string,
  accessToken: string,
  githubLogin: string,
  githubAvatarUrl: string,
  scope: string,
): void {
  const now = Date.now();
  for (const [key, entry] of sessions.entries()) {
    if (entry.expiresAt <= now) sessions.delete(key);
  }
  while (sessions.size >= MAX_SESSIONS) {
    const oldestKey = sessions.keys().next().value;
    if (!oldestKey) break;
    sessions.delete(oldestKey);
  }
  sessions.set(sessionId, {
    encryptedAccessToken: encryptSecret(accessToken),
    githubLogin,
    githubAvatarUrl,
    scope,
    expiresAt: now + SESSION_TTL_MS,
  });
}

export function getSessionInfo(sessionId: string | undefined): {
  accessToken: string;
  githubLogin: string;
  githubAvatarUrl: string;
  scope: string;
} | null {
  if (!sessionId) return null;
  const entry = sessions.get(sessionId);
  if (!entry) return null;
  if (entry.expiresAt <= Date.now()) {
    sessions.delete(sessionId);
    return null;
  }
  try {
    const accessToken = decryptSecret(entry.encryptedAccessToken);
    return {
      accessToken,
      githubLogin: entry.githubLogin,
      githubAvatarUrl: entry.githubAvatarUrl,
      scope: entry.scope,
    };
  } catch {
    sessions.delete(sessionId);
    return null;
  }
}

export function deleteSessionToken(sessionId: string | undefined): void {
  if (sessionId) sessions.delete(sessionId);
}

export function renderOAuthCallbackHtml(success: boolean, errorMessage?: string): string {
  const payload = success
    ? { type: 'OAUTH_AUTH_SUCCESS' }
    : { type: 'OAUTH_AUTH_ERROR', error: errorMessage || 'Authentication failed' };
  const safeJson = JSON.stringify(payload).replace(/</g, '\\u003c');
  const statusText = success
    ? 'GitHub connection verified. This window will close automatically.'
    : 'GitHub authorization failed. You can close this window and try again.';

  return `<!doctype html>
<html>
  <head><meta charset="utf-8" /><title>HACKERA GitHub Authorization</title></head>
  <body style="background:#FFFFFF;color:#25251F;font-family:Inter,sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;">
    <script>
      (function () {
        var msg = ${safeJson};
        if (window.opener) {
          window.opener.postMessage(msg, window.location.origin);
          window.close();
        } else {
          window.location.href = '/';
        }
      })();
    </script>
    <p>${statusText}</p>
  </body>
</html>`;
}
