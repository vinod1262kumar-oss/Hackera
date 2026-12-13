export interface UserProfile {
  uid: string;
  email: string;
  displayName: string;
  photoUrl: string;
  organization: string;
  roleTitle: string;
  preferredStack: string;
  emailDigestEnabled: boolean;
  createdAt: string;
  updatedAt?: string;
}

export type AssetType = 'website' | 'github' | 'snippet';

export interface Project {
  id: string;
  ownerId: string;
  name: string;
  assetType: AssetType;
  target: string;
  description: string;
  connectionVerified: boolean;
  connectionMeta: Record<string, unknown> | null;
  lastCheckedAt: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface Assessment {
  id: string;
  ownerId: string;
  projectId: string;
  triggerType:
    | 'initial_check'
    | 'manual_recheck'
    | 'fix_verification'
    | 'action_center_inspect'
    | 'agentic_audit';
  status: 'completed' | 'failed';
  summary: string;
  checksRun: number;
  findingsCount: number;
  errorDetail: string | null;
  rawSnapshot: Record<string, unknown> | null;
  createdAt: string;
}

export type FindingSeverity =
  | 'critical'
  | 'high'
  | 'medium'
  | 'low'
  | 'informational';
export type FindingConfidence = 'high' | 'medium' | 'low';
export type FindingDisposition = 'confirmed' | 'potential' | 'informational';
export type FindingStatus =
  | 'open'
  | 'in_progress'
  | 'verified_resolved'
  | 'accepted_risk';

export interface Finding {
  id: string;
  ownerId: string;
  projectId: string;
  assessmentId: string;
  ruleKey: string;
  title: string;
  severity: FindingSeverity;
  confidence?: FindingConfidence;
  disposition?: FindingDisposition;
  affectedLocation?: string;
  category: string;
  status: FindingStatus;
  priorityOrder: number;
  evidence: string;
  plainSummary: string;
  whyItMatters: string;
  nextAction: string;
  remediationGuide: string;
  fixSnippet: string;
  aiEnhanced: boolean;
  verifiedAt: string | null;
  verificationNote: string;
  createdAt: string;
  updatedAt: string;
  projectName?: string;
  projectAssetType?: AssetType;
  projectTarget?: string;
}

export interface ProtectionPolicy {
  id: string;
  ownerId: string;
  projectId: string;
  blockPromptInjection: boolean;
  redactPii: boolean;
  blockSecretLeakage: boolean;
  maxPayloadChars: number;
  rateLimitPerMin: number;
  monthlyAiBudgetUsd: number;
  allowedOrigins: string;
  guardKeyPrefix: string;
  updatedAt: string;
}

export interface ProtectionEvent {
  id: string;
  ownerId: string;
  projectId: string;
  source: 'live_guard_api' | 'policy_sandbox_test';
  decision: 'allowed' | 'blocked' | 'redacted';
  ruleTriggered: string;
  payloadPreview: string;
  estimatedTokens: number;
  createdAt: string;
}

export interface ActivityItem {
  id: string;
  ownerId: string;
  projectId?: string;
  action: string;
  detail: string;
  createdAt: string;
}

export type IntegrationState =
  | 'not_connected'
  | 'connecting'
  | 'connected'
  | 'permission_limited'
  | 'reauthorization_required'
  | 'connection_failed'
  | 'disconnected';

export interface GitHubIntegrationStatus {
  provider: 'github_app' | 'github_oauth';
  configured: boolean;
  appConfigured?: boolean;
  oauthConfigured?: boolean;
  appSlug: string | null;
  state: IntegrationState;
  accountLogin: string | null;
  accountName: string | null;
  avatarUrl: string | null;
  installationId: string | null;
  manageInstallationUrl: string | null;
  permissions: Record<string, string> | null;
  scopes?: string | null;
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

export interface SystemCapabilities {
  zeroSecretMode: boolean;
  aiConfigured: boolean;
  aiProvider: string;
  githubAppConfigured: boolean;
  githubAppOAuthConfigured?: boolean;
  githubOAuthConfigured?: boolean;
  githubConfigured?: boolean;
  githubAppSlugValid?: boolean;
  githubAppSlugError?: string | null;
  githubAppIdError?: string | null;
  githubAppClientIdError?: string | null;
  githubAppPrivateKeyError?: string | null;
  githubCallbackUrl: string;
  githubAppCallbackUrl?: string;
  githubOAuthCallbackUrl?: string;
}

export interface GithubRepoSummary {
  id: number;
  fullName: string;
  name: string;
  owner: string;
  private: boolean;
  defaultBranch: string;
  language: string | null;
  updatedAt: string;
  htmlUrl: string;
  permissions?: {
    push?: boolean;
    admin?: boolean;
    pull?: boolean;
  };
}

export interface ProposedRepoFix {
  id: string;
  ruleKey: string;
  title: string;
  severity: FindingSeverity;
  filePath: string;
  action: 'create' | 'update';
  summary: string;
  beforePreview: string;
  afterPreview: string;
  updatedContent?: string;
}

export interface GithubFixRun {
  id: string;
  ownerId: string;
  projectId?: string;
  repoFullName: string;
  baseBranch: string;
  fixBranch: string;
  prNumber: number | null;
  prUrl: string | null;
  status: 'completed' | 'failed';
  fixesAppliedCount: number;
  appliedFixes: Array<{
    ruleKey: string;
    title: string;
    filePath: string;
    severity: string;
    summary: string;
  }>;
  summary: string;
  createdAt: string;
}

export interface GithubAppIntegrationResponse {
  capabilities: SystemCapabilities;
  integration: GitHubIntegrationStatus;
}

export interface SecurityReportPayload {
  generatedAt: string;
  workspaceOwner: {
    email: string;
    displayName: string;
    organization: string;
  };
  totals: {
    projects: number;
    assessments: number;
    openFindings: number;
    verifiedResolved: number;
    criticalOpen: number;
    highOpen: number;
    pullRequestsOpened: number;
  };
  projects: Array<{
    id: string;
    name: string;
    assetType: AssetType;
    target: string;
    connectionVerified: boolean;
    lastCheckedAt: string | null;
  }>;
  findings: Array<{
    id: string;
    projectId: string;
    projectName: string;
    title: string;
    severity: FindingSeverity;
    category: string;
    status: FindingStatus;
    evidence: string;
    nextAction: string;
    verifiedAt: string | null;
  }>;
  recentActions: GithubFixRun[];
}

export type GuideTargetTab =
  | 'overview'
  | 'agentic_auditor'
  | 'projects'
  | 'findings'
  | 'integrations'
  | 'action_center'
  | 'protect'
  | 'activity'
  | 'profile';

export interface WorkspaceGuideStep {
  title: string;
  priority: 'now' | 'next' | 'optional';
  why: string;
  targetTab: GuideTargetTab;
  actionLabel: string;
  steps: string[];
}

export interface WorkspaceGuideResult {
  aiAvailable: boolean;
  headline: string;
  directAnswer: string | null;
  whatToDoNext: WorkspaceGuideStep[];
}

export interface AgenticStepRecord {
  stepNumber: number;
  id: string;
  title: string;
  status: 'completed' | 'skipped' | 'failed';
  detail: string;
  durationMs: number;
}

export interface AgenticFindingPayload {
  ruleKey: string;
  title: string;
  severity: FindingSeverity;
  confidence: FindingConfidence;
  disposition: FindingDisposition;
  affectedLocation: string;
  category: string;
  priorityOrder: number;
  evidence: string;
  plainSummary: string;
  whyItMatters: string;
  nextAction: string;
  remediationGuide: string;
  fixSnippet: string;
  aiEnhanced: boolean;
}

export interface AgenticAuditResult {
  auditId: string;
  targetType: 'website' | 'github';
  target: string;
  targetName: string;
  startedAt: string;
  completedAt: string;
  durationMs: number;
  connectionVerified: boolean;
  connectionMeta: Record<string, unknown>;
  checksRun: number;
  overallSummary: string;
  aiSummaryUsed: boolean;
  severityCounts: Record<FindingSeverity, number>;
  dispositionCounts: Record<FindingDisposition, number>;
  steps: AgenticStepRecord[];
  findings: AgenticFindingPayload[];
  remediationPriority: string[];
  checksNotPerformed: string[];
  limitations: string[];
  rawSnapshot: Record<string, unknown>;
  errorDetail?: string;
  githubFixContext?: {
    repoFullName: string;
    defaultBranch: string;
    canCreatePullRequests?: boolean;
    proposedFixes: ProposedRepoFix[];
  };
}

export interface AuditFindingFingerprint {
  ruleKey: string;
  title: string;
  severity: FindingSeverity;
  disposition?: FindingDisposition;
  affectedLocation?: string;
}

export interface AuditComparisonResult {
  previousAssessmentId: string;
  previousAuditDate: string;
  resolved: AuditFindingFingerprint[];
  newlyDetected: AuditFindingFingerprint[];
  unchanged: AuditFindingFingerprint[];
}
