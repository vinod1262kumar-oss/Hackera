import { auth } from '../firebase';
import type { FindingRecord, GitHubOAuthStatus, GitHubRepoItem } from '../types';

async function getAuthHeaders(): Promise<Record<string, string>> {
  const user = auth.currentUser;
  if (!user) {
    throw new Error('Please sign in to perform this action.');
  }
  const token = await user.getIdToken();
  return {
    Authorization: `Bearer ${token}`,
    'Content-Type': 'application/json',
  };
}

async function apiFetch<T>(url: string, init: RequestInit = {}): Promise<T> {
  const headers = await getAuthHeaders();
  const response = await fetch(url, {
    ...init,
    credentials: 'include',
    headers: {
      ...headers,
      ...(init.headers || {}),
    },
  });

  const data = (await response.json().catch(() => ({}))) as { error?: string } & T;
  if (!response.ok) {
    throw new Error(data.error || `Request failed (${response.status})`);
  }
  return data;
}

export async function getGitHubOAuthUrl(scopeMode: 'public' | 'full' = 'public'): Promise<{ url: string }> {
  return apiFetch<{ url: string }>(`/api/auth/url?scopeMode=${encodeURIComponent(scopeMode)}`, {
    method: 'GET',
  });
}

export async function getGitHubOAuthStatus(): Promise<GitHubOAuthStatus> {
  return apiFetch<GitHubOAuthStatus>('/api/auth/status', { method: 'GET' });
}

export async function disconnectGitHubOAuth(): Promise<{ ok: boolean }> {
  return apiFetch<{ ok: boolean }>('/api/auth/logout', { method: 'POST' });
}

export async function listGitHubRepos(): Promise<{ repos: GitHubRepoItem[] }> {
  return apiFetch<{ repos: GitHubRepoItem[] }>('/api/github/repos', { method: 'GET' });
}

export async function inspectGitHubRepo(repo: string): Promise<{ repo: GitHubRepoItem }> {
  return apiFetch<{ repo: GitHubRepoItem }>('/api/github/inspect', {
    method: 'POST',
    body: JSON.stringify({ repo }),
  });
}

export interface ExecuteScanPayload {
  sourceType: 'github' | 'workspace';
  projectName?: string;
  repoFullName?: string;
  branch?: string;
  files?: Array<{ path: string; content: string }>;
  includeAiAudit?: boolean;
  checkDependencies?: boolean;
}

export interface ExecuteScanResponse {
  filesAnalyzed: number;
  linesAnalyzed: number;
  durationMs: number;
  findings: Array<{
    category: FindingRecord['category'];
    severity: FindingRecord['severity'];
    title: string;
    ruleId: string;
    cwe: string;
    filePath: string;
    lineNumber: number;
    snippet: string;
    description: string;
    remediation: string;
  }>;
  dependenciesChecked: number;
  dependencyAuditStatus: 'completed' | 'no_manifests' | 'upstream_unavailable';
  dependencyAuditNote?: string;
  counts: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    secret: number;
    dependency: number;
    permission: number;
  };
  deploymentGatePassed: boolean;
  aiAnalysisIncluded: boolean;
  aiSummary: string | null;
  aiFindingsCount: number;
  fileSnapshots: Record<string, string>;
}

export async function executeSecurityScan(payload: ExecuteScanPayload): Promise<ExecuteScanResponse> {
  return apiFetch<ExecuteScanResponse>('/api/scan/execute', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export interface ExplainPatchResponse {
  explanation: string;
  attackScenario: string;
  remediationSteps: string[];
  unifiedDiff: string;
  patchedCode: string;
  regressionRisks: string;
}

export async function generateAiPatch(params: {
  finding: FindingRecord;
  fileContent?: string;
  repoFullName?: string;
  branch?: string;
}): Promise<ExplainPatchResponse> {
  return apiFetch<ExplainPatchResponse>('/api/ai/explain-patch', {
    method: 'POST',
    body: JSON.stringify(params),
  });
}

export interface VerifyPatchResponse {
  passed: boolean;
  targetRuleCleared: boolean;
  newFindingsIntroduced: Array<{ ruleId: string; title: string; lineNumber: number }>;
  syntaxSanityPassed: boolean;
  checks: Array<{ name: string; passed: boolean; detail: string }>;
  aiSummary: string;
}

export async function verifyPatch(params: {
  filePath: string;
  originalCode: string;
  patchedCode: string;
  targetRuleId: string;
  findingTitle: string;
  unifiedDiff?: string;
}): Promise<VerifyPatchResponse> {
  return apiFetch<VerifyPatchResponse>('/api/verify-patch', {
    method: 'POST',
    body: JSON.stringify(params),
  });
}

export async function createPullRequest(params: {
  repoFullName: string;
  baseBranch: string;
  filePath: string;
  patchedCode: string;
  title: string;
  body: string;
  humanApproved: boolean;
}): Promise<{ prNumber: number; prUrl: string; branchName: string }> {
  return apiFetch<{ prNumber: number; prUrl: string; branchName: string }>('/api/github/pull-request', {
    method: 'POST',
    body: JSON.stringify(params),
  });
}

export interface ServerAuditLog {
  id: string;
  timestamp: string;
  actorUid: string;
  action: string;
  target: string;
  outcome: 'success' | 'denied' | 'error';
  detail: string;
}

export async function getServerAuditLogs(): Promise<{ logs: ServerAuditLog[] }> {
  return apiFetch<{ logs: ServerAuditLog[] }>('/api/audit/server', { method: 'GET' });
}

export function isTrustedOAuthOrigin(origin: string): boolean {
  return origin === window.location.origin;
}
