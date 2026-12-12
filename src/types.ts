export type NavSection =
  | 'dashboard'
  | 'projects'
  | 'scanner'
  | 'assistant'
  | 'dependencies'
  | 'pull-requests'
  | 'reports'
  | 'settings';

export type FindingCategory =
  | 'vulnerability'
  | 'secret'
  | 'permission'
  | 'dependency'
  | 'code_quality';

export type FindingSeverity = 'critical' | 'high' | 'medium' | 'low';

export type FindingStatus =
  | 'open'
  | 'patch_ready'
  | 'approved'
  | 'pr_opened'
  | 'resolved'
  | 'dismissed';

export interface UserProfile {
  uid: string;
  displayName: string;
  email: string;
  photoUrl?: string;
  githubConnected: boolean;
  githubLogin?: string;
  autoScanOnConnect: boolean;
  requireHumanApprovalForPr: boolean;
  strictDeploymentGate: boolean;
  createdAt?: unknown;
  updatedAt?: unknown;
}

export interface ProjectRecord {
  id: string;
  ownerId: string;
  name: string;
  repoFullName: string;
  sourceType: 'github' | 'workspace';
  defaultBranch: string;
  language: string;
  visibility: 'public' | 'private' | 'local';
  lastScanId?: string;
  openCriticalCount: number;
  openHighCount: number;
  openMediumCount: number;
  openLowCount: number;
  deploymentSafe: boolean;
  createdAt?: unknown;
  updatedAt?: unknown;
}

export interface ScanRecord {
  id: string;
  ownerId: string;
  projectId: string;
  projectName: string;
  branch: string;
  status: 'completed' | 'failed';
  filesAnalyzed: number;
  linesAnalyzed: number;
  durationMs: number;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  secretCount: number;
  dependencyVulnCount: number;
  deploymentGatePassed: boolean;
  summary: string;
  aiAnalysisIncluded: boolean;
  createdAt?: unknown;
}

export interface FindingRecord {
  id: string;
  ownerId: string;
  projectId: string;
  scanId: string;
  category: FindingCategory;
  severity: FindingSeverity;
  title: string;
  ruleId: string;
  cwe: string;
  filePath: string;
  lineNumber: number;
  snippet: string;
  description: string;
  remediation: string;
  status: FindingStatus;
  aiExplanation?: string;
  suggestedPatch?: string;
  patchedCode?: string;
  verificationStatus?: 'unverified' | 'passed' | 'failed';
  verificationNotes?: string;
  createdAt?: unknown;
  updatedAt?: unknown;
}

export interface PullRequestItem {
  id: string;
  ownerId: string;
  projectId: string;
  findingId: string;
  repoFullName: string;
  branchName: string;
  baseBranch: string;
  title: string;
  body: string;
  prNumber: number;
  prUrl: string;
  humanApprovedBy: string;
  verificationPassed: boolean;
  status: 'open' | 'merged' | 'closed' | 'draft';
  createdAt?: unknown;
  updatedAt?: unknown;
}

export interface AuditLogItem {
  id: string;
  ownerId: string;
  action: string;
  targetType: 'auth' | 'project' | 'scan' | 'finding' | 'patch' | 'pr' | 'settings';
  targetId: string;
  details: string;
  outcome: 'success' | 'denied' | 'error';
  createdAt?: unknown;
}

export interface GitHubOAuthStatus {
  connected: boolean;
  githubLogin: string | null;
  githubAvatarUrl: string | null;
  scope: string | null;
  oauthConfigured: boolean;
}

export interface GitHubRepoItem {
  id: number;
  name: string;
  full_name: string;
  private: boolean;
  default_branch: string;
  language: string | null;
  html_url: string;
  updated_at: string;
}
