import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { PolicyRules } from './guard.ts';

export interface ServerGuardPolicyRecord {
  ownerId: string;
  projectId: string;
  rules: PolicyRules;
  guardKeyHash: string | null;
  guardKeyPrefix: string | null;
  updatedAt: string;
}

export interface ServerGuardEventRecord {
  id: string;
  ownerId: string;
  projectId: string;
  source: 'live_guard_api' | 'policy_sandbox_test';
  decision: 'allowed' | 'blocked' | 'redacted';
  ruleTriggered: string | null;
  payloadPreview: string;
  estimatedTokens: number;
  createdAt: string;
}

interface GuardDiskState {
  policies: Record<string, ServerGuardPolicyRecord>;
  events: ServerGuardEventRecord[];
}

const DATA_DIR = path.resolve(process.cwd(), '.hackera-data');
const STORE_PATH = path.join(DATA_DIR, 'guard-store.json');

const globalGuard = globalThis as typeof globalThis & {
  __hackeraGuardState?: GuardDiskState;
  __hackeraGuardWindow?: Map<string, number[]>;
};

function loadStateFromDisk(): GuardDiskState {
  if (globalGuard.__hackeraGuardState) {
    return globalGuard.__hackeraGuardState;
  }
  if (process.env['NODE_ENV'] === 'test') {
    globalGuard.__hackeraGuardState = { policies: {}, events: [] };
    return globalGuard.__hackeraGuardState;
  }
  try {
    if (fs.existsSync(STORE_PATH)) {
      const parsed = JSON.parse(fs.readFileSync(STORE_PATH, 'utf8')) as Partial<GuardDiskState>;
      globalGuard.__hackeraGuardState = {
        policies: parsed.policies && typeof parsed.policies === 'object' ? parsed.policies : {},
        events: Array.isArray(parsed.events) ? parsed.events : [],
      };
      return globalGuard.__hackeraGuardState;
    }
  } catch {
    // Fallback to fresh store if corrupted
  }
  globalGuard.__hackeraGuardState = { policies: {}, events: [] };
  return globalGuard.__hackeraGuardState;
}

function saveStateToDisk(state: GuardDiskState): void {
  if (process.env['NODE_ENV'] === 'test') {
    return;
  }
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });
    fs.writeFileSync(STORE_PATH, JSON.stringify(state, null, 2), { mode: 0o600 });
  } catch {
    // Non-fatal in read-only test contexts
  }
}

function getRateWindows(): Map<string, number[]> {
  if (!globalGuard.__hackeraGuardWindow) {
    globalGuard.__hackeraGuardWindow = new Map<string, number[]>();
  }
  return globalGuard.__hackeraGuardWindow;
}

export function upsertServerGuardPolicy(
  ownerId: string,
  projectId: string,
  rules: PolicyRules
): ServerGuardPolicyRecord {
  const state = loadStateFromDisk();
  const key = `${ownerId}:${projectId}`;
  const existing = state.policies[key];
  const record: ServerGuardPolicyRecord = {
    ownerId,
    projectId,
    rules,
    guardKeyHash: existing?.guardKeyHash ?? null,
    guardKeyPrefix: existing?.guardKeyPrefix ?? null,
    updatedAt: new Date().toISOString(),
  };
  state.policies[key] = record;
  saveStateToDisk(state);
  return record;
}

export function issueServerGuardKey(
  ownerId: string,
  projectId: string,
  rules?: PolicyRules
): { guardKey: string; guardKeyPrefix: string } {
  const state = loadStateFromDisk();
  const key = `${ownerId}:${projectId}`;
  const existing = state.policies[key];

  const rawSecret = `hk_live_${crypto.randomBytes(24).toString('hex')}`;
  const keyHash = crypto.createHash('sha256').update(rawSecret, 'utf8').digest('hex');
  const keyPrefix = `${rawSecret.slice(0, 14)}…`;

  state.policies[key] = {
    ownerId,
    projectId,
    rules: rules ??
      existing?.rules ?? {
        blockPromptInjection: true,
        redactPii: true,
        blockSecretLeakage: true,
        maxPayloadChars: 16000,
        rateLimitPerMin: 60,
        monthlyAiBudgetUsd: 100,
        allowedOrigins: '',
      },
    guardKeyHash: keyHash,
    guardKeyPrefix: keyPrefix,
    updatedAt: new Date().toISOString(),
  };
  saveStateToDisk(state);
  return { guardKey: rawSecret, guardKeyPrefix: keyPrefix };
}

export function findPolicyByGuardKey(rawKey: string): ServerGuardPolicyRecord | null {
  const keyHash = crypto.createHash('sha256').update(rawKey, 'utf8').digest('hex');
  const expectedBuf = Buffer.from(keyHash, 'hex');
  const state = loadStateFromDisk();
  for (const record of Object.values(state.policies)) {
    if (!record.guardKeyHash) continue;
    const candidateBuf = Buffer.from(record.guardKeyHash, 'hex');
    if (
      candidateBuf.length === expectedBuf.length &&
      crypto.timingSafeEqual(candidateBuf, expectedBuf)
    ) {
      return record;
    }
  }
  return null;
}

export function getServerGuardPolicy(
  ownerId: string,
  projectId: string
): ServerGuardPolicyRecord | null {
  const state = loadStateFromDisk();
  return state.policies[`${ownerId}:${projectId}`] ?? null;
}

export function countAndTrackRecentRequests(projectId: string): number {
  const windows = getRateWindows();
  const now = Date.now();
  const oneMinuteAgo = now - 60_000;
  const timestamps = (windows.get(projectId) ?? []).filter((ts) => ts >= oneMinuteAgo);
  const currentCount = timestamps.length;
  timestamps.push(now);
  windows.set(projectId, timestamps.slice(-10000));
  return currentCount;
}

export function recordServerGuardEvent(
  event: Omit<ServerGuardEventRecord, 'id' | 'createdAt'>
): ServerGuardEventRecord {
  const state = loadStateFromDisk();
  const record: ServerGuardEventRecord = {
    ...event,
    id: `gevt_${crypto.randomUUID().replace(/-/g, '').slice(0, 16)}`,
    createdAt: new Date().toISOString(),
  };
  state.events.unshift(record);
  if (state.events.length > 500) {
    state.events.length = 500;
  }
  saveStateToDisk(state);
  return record;
}

export function getLiveGuardEventsForProject(
  ownerId: string,
  projectId?: string
): ServerGuardEventRecord[] {
  const state = loadStateFromDisk();
  return state.events
    .filter(
      (ev) =>
        ev.ownerId === ownerId &&
        ev.source === 'live_guard_api' &&
        (!projectId || ev.projectId === projectId)
    )
    .slice(0, 40);
}

export function deleteServerGuardProject(ownerId: string, projectId: string): void {
  const state = loadStateFromDisk();
  delete state.policies[`${ownerId}:${projectId}`];
  state.events = state.events.filter(
    (ev) => !(ev.ownerId === ownerId && ev.projectId === projectId)
  );
  saveStateToDisk(state);
}
