import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { NextFunction, Request, Response } from 'express';
import { getApp, getApps, initializeApp } from 'firebase-admin/app';
import { getAuth } from 'firebase-admin/auth';

export interface AuthenticatedUser {
  uid: string;
  email: string;
  emailVerified: boolean;
  name?: string;
}

export interface AuthenticatedRequest extends Request {
  user?: AuthenticatedUser;
}

interface RateBucket {
  count: number;
  resetAt: number;
}

const globalSec = globalThis as typeof globalThis & {
  __hackeraSessionEncKey?: Buffer;
  __hackeraRateBuckets?: Map<string, RateBucket>;
  __hackeraServerAuditLogs?: ServerAuditEntry[];
};

export interface ServerAuditEntry {
  id: string;
  timestamp: string;
  actorUid: string;
  action: string;
  target: string;
  outcome: 'success' | 'denied' | 'error';
  detail: string;
}

const rateBuckets = (globalSec.__hackeraRateBuckets ??= new Map<string, RateBucket>());
const serverAuditLogs = (globalSec.__hackeraServerAuditLogs ??= []);

function getEncryptionKey(): Buffer {
  if (globalSec.__hackeraSessionEncKey) {
    return globalSec.__hackeraSessionEncKey;
  }

  const envSecret =
    process.env['TOKEN_ENCRYPTION_KEY']?.trim() ||
    process.env['SESSION_ENCRYPTION_KEY']?.trim() ||
    '';

  if (/^[0-9a-f]{64}$/i.test(envSecret)) {
    globalSec.__hackeraSessionEncKey = Buffer.from(envSecret, 'hex');
    return globalSec.__hackeraSessionEncKey;
  }

  if (envSecret.length >= 16) {
    globalSec.__hackeraSessionEncKey = crypto
      .createHash('sha256')
      .update(envSecret, 'utf8')
      .digest();
    return globalSec.__hackeraSessionEncKey;
  }

  if (process.env['NODE_ENV'] === 'test') {
    globalSec.__hackeraSessionEncKey = crypto.randomBytes(32);
    return globalSec.__hackeraSessionEncKey;
  }

  const dataDir = path.resolve(process.cwd(), '.hackera-data');
  const keyFile = path.join(dataDir, '.master.key');
  try {
    fs.mkdirSync(dataDir, { recursive: true });
    if (fs.existsSync(keyFile)) {
      const hex = fs.readFileSync(keyFile, 'utf8').trim();
      if (/^[0-9a-f]{64}$/i.test(hex)) {
        globalSec.__hackeraSessionEncKey = Buffer.from(hex, 'hex');
        return globalSec.__hackeraSessionEncKey;
      }
    }
    const generated = crypto.randomBytes(32);
    fs.writeFileSync(keyFile, generated.toString('hex'), { mode: 0o600 });
    globalSec.__hackeraSessionEncKey = generated;
    return generated;
  } catch {
    globalSec.__hackeraSessionEncKey = crypto.randomBytes(32);
    return globalSec.__hackeraSessionEncKey;
  }
}

export function encryptSecret(plaintext: string): string {
  const key = getEncryptionKey();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${iv.toString('base64url')}.${tag.toString('base64url')}.${encrypted.toString('base64url')}`;
}

export function decryptSecret(payload: string): string {
  const parts = payload.split('.');
  if (parts.length !== 3) {
    throw new Error('Invalid encrypted payload format');
  }
  const [ivB64, tagB64, dataB64] = parts;
  const key = getEncryptionKey();
  const iv = Buffer.from(ivB64, 'base64url');
  const tag = Buffer.from(tagB64, 'base64url');
  const data = Buffer.from(dataB64, 'base64url');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(data), decipher.final()]).toString('utf8');
}

export interface VerifiedOAuthState {
  uid: string;
  scopeMode?: 'public' | 'full';
  provider?: 'oauth' | 'github_app' | 'github_oauth';
  redirectUri?: string;
}

export type OAuthStateFailureReason =
  | 'missing'
  | 'malformed'
  | 'invalid_signature'
  | 'expired'
  | 'invalid_payload';

export function signOAuthState(
  uid: string,
  extra?: {
    scopeMode?: 'public' | 'full';
    provider?: 'oauth' | 'github_app' | 'github_oauth';
    redirectUri?: string;
  },
): string {
  const payload = {
    uid,
    nonce: crypto.randomBytes(16).toString('hex'),
    ts: Date.now(),
    ...(extra?.scopeMode ? { scopeMode: extra.scopeMode } : {}),
    ...(extra?.provider ? { provider: extra.provider } : {}),
    ...(extra?.redirectUri ? { redirectUri: extra.redirectUri } : {}),
  };
  const encoded = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto
    .createHmac('sha256', getEncryptionKey())
    .update(encoded)
    .digest('base64url');
  return `${encoded}.${sig}`;
}

export function verifyOAuthStateDetailed(state: string | undefined | null):
  | { valid: true; data: VerifiedOAuthState }
  | { valid: false; reason: OAuthStateFailureReason } {
  if (!state || typeof state !== 'string') {
    return { valid: false, reason: 'missing' };
  }
  const parts = state.split('.');
  if (parts.length !== 2 || !parts[0] || !parts[1]) {
    return { valid: false, reason: 'malformed' };
  }
  const [encoded, sig] = parts;
  const expectedSig = crypto
    .createHmac('sha256', getEncryptionKey())
    .update(encoded)
    .digest('base64url');
  const a = Buffer.from(sig, 'utf8');
  const b = Buffer.from(expectedSig, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return { valid: false, reason: 'invalid_signature' };
  }
  try {
    const parsed = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8')) as {
      uid?: string;
      ts?: number;
      scopeMode?: 'public' | 'full';
      provider?: 'oauth' | 'github_app' | 'github_oauth';
      redirectUri?: string;
    };
    if (typeof parsed.uid !== 'string' || !parsed.uid || typeof parsed.ts !== 'number') {
      return { valid: false, reason: 'invalid_payload' };
    }
    if (Date.now() - parsed.ts > 15 * 60 * 1000) {
      return { valid: false, reason: 'expired' };
    }
    return {
      valid: true,
      data: {
        uid: parsed.uid,
        scopeMode: parsed.scopeMode,
        provider: parsed.provider,
        redirectUri: typeof parsed.redirectUri === 'string' ? parsed.redirectUri : undefined,
      },
    };
  } catch {
    return { valid: false, reason: 'invalid_payload' };
  }
}

export function verifyOAuthState(state: string): VerifiedOAuthState | null {
  const checked = verifyOAuthStateDetailed(state);
  return checked.valid ? checked.data : null;
}

export function recordServerAudit(
  actorUid: string,
  action: string,
  target: string,
  outcome: 'success' | 'denied' | 'error',
  detail: string,
): void {
  const entry: ServerAuditEntry = {
    id: crypto.randomUUID(),
    timestamp: new Date().toISOString(),
    actorUid,
    action,
    target,
    outcome,
    detail: detail.slice(0, 300),
  };
  serverAuditLogs.unshift(entry);
  if (serverAuditLogs.length > 250) {
    serverAuditLogs.length = 250;
  }
}

export function getRecentServerAuditLogs(actorUid: string): ServerAuditEntry[] {
  return serverAuditLogs.filter((entry) => entry.actorUid === actorUid).slice(0, 50);
}

let firebaseProjectIdCache: string | null = null;

function getFirebaseProjectId(): string {
  if (firebaseProjectIdCache) return firebaseProjectIdCache;
  const configPath = path.resolve(process.cwd(), 'firebase-applet-config.json');
  if (fs.existsSync(configPath)) {
    const raw = JSON.parse(fs.readFileSync(configPath, 'utf8')) as { projectId?: string };
    if (raw.projectId && raw.projectId !== 'remixed-project-id') {
      firebaseProjectIdCache = raw.projectId;
      return raw.projectId;
    }
  }
  return process.env['GOOGLE_CLOUD_PROJECT'] || '';
}

function ensureFirebaseAuthVerifier() {
  const projectId = getFirebaseProjectId();
  if (!projectId) {
    throw new Error('Firebase projectId is not configured');
  }
  const app = getApps().length ? getApp() : initializeApp({ projectId });
  return getAuth(app);
}

export async function requireFirebaseAuth(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction,
): Promise<void> {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Authentication required. Please sign in to HACKERA.' });
    return;
  }

  const token = authHeader.slice('Bearer '.length).trim();
  if (!token || token.length > 8192) {
    res.status(401).json({ error: 'Invalid authentication token.' });
    return;
  }

  try {
    const auth = ensureFirebaseAuthVerifier();
    const decoded = await auth.verifyIdToken(token);
    if (!decoded.email || decoded.email_verified !== true) {
      recordServerAudit(decoded.uid || 'unknown', 'auth.verify', req.path, 'denied', 'Email not verified');
      res.status(403).json({ error: 'Verified email address required.' });
      return;
    }
    req.user = {
      uid: decoded.uid,
      email: decoded.email,
      emailVerified: true,
      name: typeof decoded.name === 'string' ? decoded.name : undefined,
    };
    next();
  } catch (err) {
    recordServerAudit('anonymous', 'auth.verify', req.path, 'denied', 'Token verification failed');
    res.status(401).json({
      error:
        err instanceof Error && err.message.includes('expired')
          ? 'Session expired. Please sign in again.'
          : 'Unauthorized request.',
    });
  }
}

export function createRateLimiter(options: { windowMs: number; maxRequests: number; keyPrefix: string }) {
  return (req: AuthenticatedRequest, res: Response, next: NextFunction): void => {
    const now = Date.now();
    if (rateBuckets.size > 5000) {
      for (const [k, b] of rateBuckets.entries()) {
        if (b.resetAt <= now) rateBuckets.delete(k);
      }
    }

    const identity = req.user?.uid || req.ip || 'unknown';
    const key = `${options.keyPrefix}:${identity}`;
    const existing = rateBuckets.get(key);

    if (!existing || existing.resetAt <= now) {
      rateBuckets.set(key, { count: 1, resetAt: now + options.windowMs });
      next();
      return;
    }

    if (existing.count >= options.maxRequests) {
      const retryAfterSec = Math.max(1, Math.ceil((existing.resetAt - now) / 1000));
      res.setHeader('Retry-After', String(retryAfterSec));
      recordServerAudit(identity, 'rate_limit', req.path, 'denied', `Exceeded ${options.maxRequests} req/${options.windowMs}ms`);
      res.status(429).json({
        error: `Rate limit exceeded. Please retry in ${retryAfterSec} seconds.`,
      });
      return;
    }

    existing.count += 1;
    next();
  };
}

export function applySecurityHeaders(_req: Request, res: Response, next: NextFunction): void {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  next();
}

const GITHUB_SLUG_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,99}$/;
const GITHUB_BRANCH_RE = /^[a-zA-Z0-9._\-/]{1,120}$/;

export function parseGitHubRepoInput(input: string): { owner: string; repo: string } {
  const trimmed = input.trim();
  if (!trimmed || trimmed.length > 300) {
    throw new Error('Invalid repository identifier.');
  }

  let owner = '';
  let repo = '';

  if (trimmed.startsWith('https://') || trimmed.startsWith('http://')) {
    let parsed: URL;
    try {
      parsed = new URL(trimmed);
    } catch {
      throw new Error('Invalid repository URL format.');
    }
    if (parsed.protocol !== 'https:' || parsed.hostname.toLowerCase() !== 'github.com') {
      throw new Error('Only https://github.com repositories are permitted.');
    }
    const segments = parsed.pathname.replace(/^\/+|\/+$/g, '').replace(/\.git$/i, '').split('/');
    if (segments.length < 2) {
      throw new Error('Repository URL must include owner and repository name.');
    }
    [owner, repo] = segments;
  } else {
    const cleaned = trimmed.replace(/\.git$/i, '');
    const parts = cleaned.split('/');
    if (parts.length !== 2) {
      throw new Error('Repository must be in "owner/repo" format or an https://github.com/owner/repo URL.');
    }
    [owner, repo] = parts;
  }

  if (!GITHUB_SLUG_RE.test(owner) || !GITHUB_SLUG_RE.test(repo) || owner === '..' || repo === '..') {
    throw new Error('Repository owner or name contains disallowed characters.');
  }

  return { owner, repo };
}

export function validateBranchName(branch: string): string {
  const trimmed = branch.trim();
  if (!GITHUB_BRANCH_RE.test(trimmed) || trimmed.includes('..') || trimmed.startsWith('/') || trimmed.endsWith('/')) {
    throw new Error('Invalid branch name.');
  }
  return trimmed;
}

export function validateRepoFilePath(filePath: string): string {
  const normalized = filePath.replace(/\\/g, '/').replace(/^\/+/, '');
  if (!normalized || normalized.length > 300 || normalized.includes('..') || normalized.includes('\0')) {
    throw new Error('Invalid repository file path.');
  }
  return normalized;
}
