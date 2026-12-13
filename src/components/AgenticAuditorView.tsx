import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Bot,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Download,
  ExternalLink,
  FileCode2,
  FileJson,
  FileText,
  GitBranch,
  GitPullRequest,
  Globe,
  History,
  Info,
  Play,
  Printer,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Wrench,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { apiFetch } from '../lib/api';
import {
  recordGithubFixRunInFirestore,
  saveAgenticAuditToFirestore,
} from '../lib/firestoreStore';
import type {
  AgenticAuditResult,
  Assessment,
  AuditComparisonResult,
  Finding,
  FindingSeverity,
  FindingStatus,
  GitHubIntegrationStatus,
  GithubRepoSummary,
  Project,
  ProposedRepoFix,
} from '../types';
import { FindingDetailPanel } from './FindingDetailPanel';

interface AgenticAuditorViewProps {
  projects: Project[];
  assessments: Assessment[];
  findings: Finding[];
  integrationStatus?: GitHubIntegrationStatus;
  onDataChanged: () => Promise<void> | void;
  onFindingUpdated: (updated: Finding) => void;
  onOpenIntegrations: () => void;
}

const SEVERITY_ORDER: Record<FindingSeverity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  informational: 4,
};

const SEVERITY_COLOR: Record<FindingSeverity, string> = {
  critical: 'text-[var(--danger)]',
  high: 'text-[var(--danger)]',
  medium: 'text-[var(--warning)]',
  low: 'text-[var(--text-secondary)]',
  informational: 'text-[var(--text-muted)]',
};

const AGENT_PIPELINE_LABELS = [
  '1. Validate target URL / repository',
  '2. Identify audit capabilities',
  '3. Select non-destructive checks',
  '4. Execute scanner & probe modules',
  '5. Collect & redact evidence',
  '6. Deduplicate findings',
  '7. Assign severity, confidence & disposition',
  '8. Generate grounded Gemini explanations',
  '9. Rank remediation priorities & boundaries',
  '10. Persist assessment & compare history',
];

function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function downloadTextFile(filename: string, content: string, mimeType: string) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

function buildMarkdownReport(
  audit: AgenticAuditResult,
  findingsForReport: Finding[],
  comparison: AuditComparisonResult | null,
): string {
  const lines: string[] = [
    `# HACKERA Security Audit Report`,
    ``,
    `- **Audit ID:** ${audit.auditId}`,
    `- **Target:** ${audit.targetName} (${audit.targetType}: ${audit.target})`,
    `- **Audit Date:** ${new Date(audit.completedAt).toLocaleString()}`,
    `- **Checks Run:** ${audit.checksRun}`,
    `- **AI Explanation Engine:** ${audit.aiSummaryUsed ? 'Google Gemini (Grounded)' : 'Deterministic Security Analyzer'}`,
    ``,
    `## Overall Assessment Summary`,
    ``,
    audit.overallSummary,
    ``,
    `## Findings Count by Severity`,
    ``,
    `- Critical: ${audit.severityCounts.critical}`,
    `- High: ${audit.severityCounts.high}`,
    `- Medium: ${audit.severityCounts.medium}`,
    `- Low: ${audit.severityCounts.low}`,
    `- Informational: ${audit.severityCounts.informational}`,
    ``,
    `## Disposition Breakdown`,
    ``,
    `- Confirmed Findings: ${audit.dispositionCounts.confirmed}`,
    `- Potential Findings: ${audit.dispositionCounts.potential}`,
    `- Informational Observations: ${audit.dispositionCounts.informational}`,
    ``,
  ];

  if (comparison) {
    lines.push(
      `## Comparison vs Previous Assessment (${comparison.previousAssessmentId})`,
      ``,
      `- Resolved since ${new Date(comparison.previousAuditDate).toLocaleString()}: ${comparison.resolved.length}`,
      `- Newly detected: ${comparison.newlyDetected.length}`,
      `- Unchanged: ${comparison.unchanged.length}`,
      ``,
    );
  }

  lines.push(`## Prioritized Remediation Order`, ``);
  audit.remediationPriority.forEach((item, idx) => {
    lines.push(`${idx + 1}. ${item}`);
  });
  lines.push(``);

  lines.push(`## Detailed Findings & Observed Evidence`, ``);
  if (findingsForReport.length === 0) {
    lines.push(`No vulnerabilities were detected in the executed checks.`, ``);
  } else {
    findingsForReport.forEach((f, idx) => {
      lines.push(
        `### ${idx + 1}. ${f.title}`,
        `- **Severity:** ${f.severity.toUpperCase()} | **Confidence:** ${f.confidence ?? 'high'} | **Disposition:** ${f.disposition ?? 'confirmed'} | **Verification Status:** ${f.status.replace('_', ' ')}`,
        `- **Affected Target / File:** ${f.affectedLocation || audit.target}`,
        `- **Evidence:** \`${f.evidence.replace(/\n/g, ' ')}\``,
        `- **Technical Explanation:** ${f.plainSummary}`,
        `- **Why It Matters:** ${f.whyItMatters}`,
        `- **Recommended Fix:** ${f.nextAction}`,
        ``,
      );
    });
  }

  lines.push(`## Checks Not Performed`, ``);
  audit.checksNotPerformed.forEach((c) => lines.push(`- ${c}`));
  lines.push(``, `## Audit Scope & Limitations`, ``);
  audit.limitations.forEach((l) => lines.push(`- ${l}`));
  lines.push(``);

  return lines.join('\n');
}

function buildPrintableHtmlReport(
  audit: AgenticAuditResult,
  findingsForReport: Finding[],
  comparison: AuditComparisonResult | null,
): string {
  const rows = findingsForReport
    .map(
      (f, idx) => `
      <div style="border:1px solid #d1ddd8;border-radius:10px;padding:14px;margin-bottom:12px;page-break-inside:avoid;">
        <div style="font-size:12px;color:#5b615a;margin-bottom:4px;">
          <strong>${escapeHtml(f.severity.toUpperCase())}</strong> · ${escapeHtml(f.disposition ?? 'confirmed')} · ${escapeHtml(f.confidence ?? 'high')} confidence · Status: ${escapeHtml(f.status.replace('_', ' '))}
        </div>
        <h3 style="margin:0 0 6px 0;font-size:15px;color:#25251f;">${idx + 1}. ${escapeHtml(f.title)}</h3>
        <div style="font-size:12px;font-family:monospace;color:#155240;margin-bottom:8px;">Affected: ${escapeHtml(f.affectedLocation || audit.target)}</div>
        <div style="background:#f4f9f7;padding:8px 10px;border-radius:6px;font-size:12px;font-family:monospace;margin-bottom:8px;white-space:pre-wrap;">${escapeHtml(f.evidence)}</div>
        <p style="margin:0 0 6px 0;font-size:13px;"><strong>Explanation:</strong> ${escapeHtml(f.plainSummary)}</p>
        <p style="margin:0 0 6px 0;font-size:13px;"><strong>Why it matters:</strong> ${escapeHtml(f.whyItMatters)}</p>
        <p style="margin:0;font-size:13px;"><strong>Recommended fix:</strong> ${escapeHtml(f.nextAction)}</p>
      </div>`,
    )
    .join('');

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>HACKERA Security Audit Report — ${escapeHtml(audit.auditId)}</title>
  <style>
    body { font-family: Inter, system-ui, -apple-system, sans-serif; color: #25251f; max-width: 900px; margin: 32px auto; padding: 0 20px; line-height: 1.5; }
    h1, h2, h3 { font-family: Manrope, system-ui, sans-serif; }
    @media print { body { margin: 12px; } .no-print-btn { display: none; } }
  </style>
</head>
<body>
  <div style="display:flex;justify-content:space-between;align-items:center;border-bottom:2px solid #2e8b6e;padding-bottom:12px;margin-bottom:20px;">
    <div>
      <div style="font-size:12px;font-weight:700;letter-spacing:0.06em;color:#1f6e58;">HACKERA SECURITY AUDIT REPORT</div>
      <h1 style="margin:4px 0 0 0;font-size:22px;">${escapeHtml(audit.targetName)}</h1>
      <div style="font-size:13px;color:#5b615a;">Target: ${escapeHtml(audit.target)} (${escapeHtml(audit.targetType)})</div>
    </div>
    <div style="text-align:right;font-size:12px;color:#5b615a;">
      <div><strong>Audit ID:</strong> ${escapeHtml(audit.auditId)}</div>
      <div><strong>Date:</strong> ${escapeHtml(new Date(audit.completedAt).toLocaleString())}</div>
      <div><strong>Checks Run:</strong> ${audit.checksRun}</div>
      <button class="no-print-btn" onclick="window.print()" style="margin-top:8px;padding:6px 12px;border:1px solid #2e8b6e;background:#e8f3ef;color:#155240;border-radius:6px;cursor:pointer;font-weight:600;">Print / Save as PDF</button>
    </div>
  </div>
  <h2>Overall Assessment Summary</h2>
  <p style="font-size:14px;">${escapeHtml(audit.overallSummary)}</p>
  <h2>Severity Counts</h2>
  <p style="font-size:13px;">Critical: <strong>${audit.severityCounts.critical}</strong> · High: <strong>${audit.severityCounts.high}</strong> · Medium: <strong>${audit.severityCounts.medium}</strong> · Low: <strong>${audit.severityCounts.low}</strong> · Informational: <strong>${audit.severityCounts.informational}</strong></p>
  ${
    comparison
      ? `<h2>Rescan Comparison</h2><p style="font-size:13px;">Compared to ${escapeHtml(comparison.previousAssessmentId)}: <strong>${comparison.resolved.length} resolved</strong>, <strong>${comparison.newlyDetected.length} newly detected</strong>, <strong>${comparison.unchanged.length} unchanged</strong>.</p>`
      : ''
  }
  <h2>Remediation Priority</h2>
  <ol style="font-size:13px;">${audit.remediationPriority.map((r) => `<li>${escapeHtml(r)}</li>`).join('')}</ol>
  <h2>Findings & Observed Evidence (${findingsForReport.length})</h2>
  ${rows || '<p style="font-size:13px;">No findings detected.</p>'}
  <h2>Checks Not Performed</h2>
  <ul style="font-size:13px;">${audit.checksNotPerformed.map((c) => `<li>${escapeHtml(c)}</li>`).join('')}</ul>
  <h2>Limitations</h2>
  <ul style="font-size:13px;">${audit.limitations.map((l) => `<li>${escapeHtml(l)}</li>`).join('')}</ul>
</body>
</html>`;
}

export function AgenticAuditorView({
  projects,
  assessments,
  findings,
  integrationStatus,
  onDataChanged,
  onFindingUpdated,
  onOpenIntegrations,
}: AgenticAuditorViewProps) {
  const { firebaseUser } = useAuth();
  const [targetType, setTargetType] = useState<'website' | 'github'>('website');
  const [websiteTarget, setWebsiteTarget] = useState('');
  const [githubTarget, setGithubTarget] = useState('');
  const [customProjectName, setCustomProjectName] = useState('');
  const [authorizedApiPathsRaw, setAuthorizedApiPathsRaw] = useState('');
  const [showAdvancedApi, setShowAdvancedApi] = useState(false);

  const [repos, setRepos] = useState<GithubRepoSummary[]>([]);
  const [loadingRepos, setLoadingRepos] = useState(false);

  const [running, setRunning] = useState(false);
  const [livePhaseIdx, setLivePhaseIdx] = useState<number>(0);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const [latestAudit, setLatestAudit] = useState<AgenticAuditResult | null>(null);
  const [activeProjectId, setActiveProjectId] = useState<string | null>(null);
  const [latestAssessmentId, setLatestAssessmentId] = useState<string | null>(null);
  const [comparison, setComparison] = useState<AuditComparisonResult | null>(null);

  const [severityFilter, setSeverityFilter] = useState<'all' | FindingSeverity>('all');
  const [categoryFilter, setCategoryFilter] = useState<string>('all');
  const [statusFilter, setStatusFilter] = useState<'all' | FindingStatus>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedFindingKey, setSelectedFindingKey] = useState<string | null>(null);
  const [showFullReport, setShowFullReport] = useState(false);
  const [showStepsDetail, setShowStepsDetail] = useState(false);

  // Direct GitHub correction option & review state
  const [autoPrepareGithubFixes, setAutoPrepareGithubFixes] = useState(true);
  const [preparedFixes, setPreparedFixes] = useState<ProposedRepoFix[]>([]);
  const [selectedFixIds, setSelectedFixIds] = useState<string[]>([]);
  const [expandedFixIds, setExpandedFixIds] = useState<Record<string, boolean>>({});
  const [humanApprovedPr, setHumanApprovedPr] = useState(false);
  const [applyingPr, setApplyingPr] = useState(false);
  const [prError, setPrError] = useState<string | null>(null);
  const [patchingRuleKey, setPatchingRuleKey] = useState<string | null>(null);
  const [patchStatusMessage, setPatchStatusMessage] = useState<string | null>(null);
  const [prResult, setPrResult] = useState<{
    repoFullName: string;
    baseBranch: string;
    fixBranch: string;
    prNumber: number;
    prUrl: string;
    summary: string;
    appliedFixes: Array<{
      ruleKey: string;
      title: string;
      filePath: string;
      severity: string;
      summary: string;
    }>;
  } | null>(null);

  const websiteProjects = useMemo(
    () => projects.filter((p) => p.assetType === 'website'),
    [projects],
  );
  const githubProjects = useMemo(
    () => projects.filter((p) => p.assetType === 'github'),
    [projects],
  );

  const githubConnected =
    integrationStatus?.state === 'connected' ||
    integrationStatus?.state === 'permission_limited';

  const loadAuthorizedRepos = useCallback(async () => {
    if (!githubConnected) {
      setRepos([]);
      return;
    }
    setLoadingRepos(true);
    try {
      const res = await apiFetch<{
        repositories?: GithubRepoSummary[];
        repos?: GithubRepoSummary[];
      }>('/api/integrations/github/repositories');
      setRepos(res.repositories ?? res.repos ?? []);
    } catch {
      setRepos([]);
    } finally {
      setLoadingRepos(false);
    }
  }, [githubConnected]);

  useEffect(() => {
    loadAuthorizedRepos();
  }, [loadAuthorizedRepos]);

  useEffect(() => {
    if (websiteProjects.length > 0 && !websiteTarget) {
      setWebsiteTarget(websiteProjects[0].target);
    }
  }, [websiteProjects, websiteTarget]);

  useEffect(() => {
    if (!githubTarget) {
      if (repos.length > 0) {
        setGithubTarget(repos[0].fullName);
      } else if (githubProjects.length > 0) {
        setGithubTarget(githubProjects[0].target);
      }
    }
  }, [repos, githubProjects, githubTarget]);

  const runAudit = async (overrideTargetType?: 'website' | 'github', overrideTarget?: string) => {
    if (!firebaseUser || running) return;
    const activeType = overrideTargetType ?? targetType;
    const rawTarget = (
      overrideTarget ?? (activeType === 'website' ? websiteTarget : githubTarget)
    ).trim();

    if (!rawTarget) {
      setErrorMsg(
        activeType === 'website'
          ? 'Enter a public website URL (e.g. https://example.com) to audit.'
          : 'Enter or select a GitHub repository (owner/repo) to audit.',
      );
      return;
    }

    setRunning(true);
    setErrorMsg(null);
    setLivePhaseIdx(0);

    const progressTimer = setInterval(() => {
      setLivePhaseIdx((prev) => (prev < 7 ? prev + 1 : prev));
    }, 900);

    try {
      const apiPaths =
        activeType === 'website' && authorizedApiPathsRaw.trim()
          ? authorizedApiPathsRaw
              .split(/[,\n]+/)
              .map((s) => s.trim())
              .filter(Boolean)
          : [];

      const res = await apiFetch<{ audit: AgenticAuditResult }>(
        '/api/agentic-audit/run',
        {
          method: 'POST',
          body: JSON.stringify({
            targetType: activeType,
            target: rawTarget,
            projectName: customProjectName.trim() || undefined,
            authorizedApiPaths: apiPaths,
            autoPrepareFixes: activeType === 'github' ? autoPrepareGithubFixes : false,
          }),
        },
      );

      setLivePhaseIdx(8);
      const saved = await saveAgenticAuditToFirestore(firebaseUser.uid, res.audit);
      setLivePhaseIdx(9);

      setLatestAudit(res.audit);
      setActiveProjectId(saved.projectId);
      setLatestAssessmentId(saved.assessmentId);
      setComparison(saved.comparison);
      setSelectedFindingKey(res.audit.findings[0]?.ruleKey ?? null);
      setSeverityFilter('all');
      setCategoryFilter('all');
      setStatusFilter('all');

      const initialFixes = res.audit.githubFixContext?.proposedFixes ?? [];
      setPreparedFixes(initialFixes);
      setSelectedFixIds(initialFixes.map((f) => f.id));
      setExpandedFixIds({});
      setHumanApprovedPr(false);
      setPrError(null);
      setPrResult(null);
      setPatchStatusMessage(null);

      await onDataChanged();
    } catch (err: unknown) {
      setErrorMsg(err instanceof Error ? err.message : 'Agentic audit failed.');
    } finally {
      clearInterval(progressTimer);
      setRunning(false);
    }
  };

  const handleToggleFixSelection = (fixId: string) => {
    setSelectedFixIds((prev) =>
      prev.includes(fixId) ? prev.filter((id) => id !== fixId) : [...prev, fixId],
    );
  };

  const handlePrepareFindingPatch = async (finding: Finding) => {
    if (!latestAudit || latestAudit.targetType !== 'github' || patchingRuleKey) return;
    setPatchingRuleKey(finding.ruleKey);
    setPrError(null);
    setPatchStatusMessage(null);
    try {
      const repoFullName =
        latestAudit.githubFixContext?.repoFullName || latestAudit.target;
      const branch = latestAudit.githubFixContext?.defaultBranch || 'main';
      const res = await apiFetch<{
        proposedFix: ProposedRepoFix;
        verification: { passed: boolean; checks: Array<{ name: string; passed: boolean; detail: string }> };
      }>('/api/agentic-audit/github-patch-finding', {
        method: 'POST',
        body: JSON.stringify({
          repoFullName,
          branch,
          finding: {
            ruleKey: finding.ruleKey,
            title: finding.title,
            severity: finding.severity,
            category: finding.category,
            affectedLocation: finding.affectedLocation,
            plainSummary: finding.plainSummary,
            nextAction: finding.nextAction,
          },
        }),
      });

      setPreparedFixes((prev) => {
        const filtered = prev.filter((p) => p.id !== res.proposedFix.id);
        return [...filtered, res.proposedFix];
      });
      setSelectedFixIds((prev) =>
        prev.includes(res.proposedFix.id) ? prev : [...prev, res.proposedFix.id],
      );
      setExpandedFixIds((prev) => ({ ...prev, [res.proposedFix.id]: true }));
      setPatchStatusMessage(
        res.verification.passed
          ? `Verified code patch ready for ${res.proposedFix.filePath} and added to your GitHub fix queue.`
          : `Patch drafted for ${res.proposedFix.filePath} — inspect the diff carefully before applying.`,
      );
    } catch (err: unknown) {
      setPrError(
        err instanceof Error
          ? err.message
          : 'Could not generate a code patch for this finding.',
      );
    } finally {
      setPatchingRuleKey(null);
    }
  };

  const handleApplyDirectFixesOnGithub = async () => {
    if (!firebaseUser || !latestAudit || latestAudit.targetType !== 'github') return;
    const chosenFixes = preparedFixes.filter((f) => selectedFixIds.includes(f.id));
    if (chosenFixes.length === 0 || !humanApprovedPr || applyingPr) return;

    setApplyingPr(true);
    setPrError(null);
    setPrResult(null);
    try {
      const repoFullName =
        latestAudit.githubFixContext?.repoFullName || latestAudit.target;
      const baseBranch = latestAudit.githubFixContext?.defaultBranch || 'main';
      const res = await apiFetch<{
        repoFullName: string;
        baseBranch: string;
        fixBranch: string;
        prNumber: number;
        prUrl: string;
        appliedFixes: Array<{
          ruleKey: string;
          title: string;
          filePath: string;
          severity: string;
          summary: string;
        }>;
        summary: string;
      }>('/api/agentic-audit/github-apply-fixes', {
        method: 'POST',
        body: JSON.stringify({
          repoFullName,
          baseBranch,
          humanApproved: true,
          fixes: chosenFixes.map((f) => ({
            id: f.id,
            ruleKey: f.ruleKey,
            title: f.title,
            severity: f.severity,
            filePath: f.filePath,
            action: f.action,
            summary: f.summary,
            updatedContent: f.updatedContent,
          })),
        }),
      });

      await recordGithubFixRunInFirestore(firebaseUser.uid, {
        repoFullName: res.repoFullName,
        baseBranch: res.baseBranch,
        fixBranch: res.fixBranch,
        prNumber: res.prNumber,
        prUrl: res.prUrl,
        status: 'completed',
        appliedFixes: res.appliedFixes,
        summary: res.summary,
      });

      setPrResult(res);
      setHumanApprovedPr(false);
      await onDataChanged();
    } catch (err: unknown) {
      setPrError(
        err instanceof Error
          ? err.message
          : 'Failed to apply fixes directly on GitHub.',
      );
    } finally {
      setApplyingPr(false);
    }
  };

  // Synchronize persisted Firestore Finding records for the audited project so Verify Fix & status edits reflect live
  const auditFindings: Finding[] = useMemo(() => {
    if (!latestAudit) return [];

    const projectFindings = activeProjectId
      ? findings.filter((f) => f.projectId === activeProjectId)
      : [];
    const persistedByRule = new Map(projectFindings.map((f) => [f.ruleKey, f]));
    const activeProject = projects.find((p) => p.id === activeProjectId);

    return latestAudit.findings
      .map((af): Finding => {
        const persisted = persistedByRule.get(af.ruleKey);
        if (persisted) {
          return {
            ...persisted,
            confidence: persisted.confidence ?? af.confidence,
            disposition: persisted.disposition ?? af.disposition,
            affectedLocation: persisted.affectedLocation ?? af.affectedLocation,
            projectName: activeProject?.name ?? latestAudit.targetName,
            projectAssetType: activeProject?.assetType ?? latestAudit.targetType,
            projectTarget: activeProject?.target ?? latestAudit.target,
          };
        }
        return {
          id: `temp_${af.ruleKey}`,
          ownerId: firebaseUser?.uid ?? '',
          projectId: activeProjectId ?? '',
          assessmentId: latestAssessmentId ?? latestAudit.auditId,
          ruleKey: af.ruleKey,
          title: af.title,
          severity: af.severity,
          confidence: af.confidence,
          disposition: af.disposition,
          affectedLocation: af.affectedLocation,
          category: af.category,
          status: 'open',
          priorityOrder: af.priorityOrder,
          evidence: af.evidence,
          plainSummary: af.plainSummary,
          whyItMatters: af.whyItMatters,
          nextAction: af.nextAction,
          remediationGuide: af.remediationGuide,
          fixSnippet: af.fixSnippet,
          aiEnhanced: af.aiEnhanced,
          verifiedAt: null,
          verificationNote: '',
          createdAt: latestAudit.completedAt,
          updatedAt: latestAudit.completedAt,
          projectName: latestAudit.targetName,
          projectAssetType: latestAudit.targetType,
          projectTarget: latestAudit.target,
        };
      })
      .sort(
        (a, b) =>
          SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity] ||
          a.priorityOrder - b.priorityOrder,
      );
  }, [
    latestAudit,
    activeProjectId,
    findings,
    projects,
    firebaseUser?.uid,
    latestAssessmentId,
  ]);

  const categories = useMemo(() => {
    const set = new Set<string>();
    for (const f of auditFindings) set.add(f.category);
    return Array.from(set).sort();
  }, [auditFindings]);

  const filteredFindings = useMemo(() => {
    return auditFindings.filter((f) => {
      if (severityFilter !== 'all' && f.severity !== severityFilter) return false;
      if (categoryFilter !== 'all' && f.category !== categoryFilter) return false;
      if (statusFilter !== 'all' && f.status !== statusFilter) return false;
      if (searchQuery.trim()) {
        const q = searchQuery.toLowerCase();
        return (
          f.title.toLowerCase().includes(q) ||
          f.evidence.toLowerCase().includes(q) ||
          (f.affectedLocation ?? '').toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [auditFindings, severityFilter, categoryFilter, statusFilter, searchQuery]);

  const activeFinding = useMemo(() => {
    return (
      filteredFindings.find((f) => f.ruleKey === selectedFindingKey) ??
      filteredFindings[0] ??
      null
    );
  }, [filteredFindings, selectedFindingKey]);

  const pastAgenticAssessments = useMemo(() => {
    const projMap = new Map(projects.map((p) => [p.id, p]));
    return assessments
      .filter((a) => a.triggerType === 'agentic_audit')
      .slice(0, 8)
      .map((a) => ({
        assessment: a,
        project: projMap.get(a.projectId) ?? null,
      }));
  }, [assessments, projects]);

  const handleExportJson = () => {
    if (!latestAudit) return;
    const payload = {
      generatedBy: 'HACKERA Agentic Auditor',
      auditId: latestAudit.auditId,
      assessmentId: latestAssessmentId,
      targetName: latestAudit.targetName,
      targetType: latestAudit.targetType,
      target: latestAudit.target,
      auditDate: latestAudit.completedAt,
      overallSummary: latestAudit.overallSummary,
      severityCounts: latestAudit.severityCounts,
      dispositionCounts: latestAudit.dispositionCounts,
      findings: auditFindings,
      remediationPriority: latestAudit.remediationPriority,
      checksNotPerformed: latestAudit.checksNotPerformed,
      limitations: latestAudit.limitations,
      comparison,
    };
    downloadTextFile(
      `hackera-audit-${latestAudit.auditId}.json`,
      JSON.stringify(payload, null, 2),
      'application/json',
    );
  };

  const handleExportMarkdown = () => {
    if (!latestAudit) return;
    downloadTextFile(
      `hackera-audit-${latestAudit.auditId}.md`,
      buildMarkdownReport(latestAudit, auditFindings, comparison),
      'text/markdown;charset=utf-8',
    );
  };

  const handleExportHtml = () => {
    if (!latestAudit) return;
    downloadTextFile(
      `hackera-audit-${latestAudit.auditId}.html`,
      buildPrintableHtmlReport(latestAudit, auditFindings, comparison),
      'text/html;charset=utf-8',
    );
  };

  const handlePrintPdf = () => {
    setShowFullReport(true);
    setTimeout(() => {
      window.print();
    }, 120);
  };

  return (
    <div className="space-y-6">
      {/* Target Selection & Launch Card */}
      <section className="no-print glass-card min-w-0 rounded-xl p-4 sm:p-5 space-y-4">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between border-b border-[var(--border)] pb-4">
          <div className="flex items-start gap-3 min-w-0">
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-[var(--border)] bg-[var(--surface-secondary)] text-[var(--sea-green-deep)]">
              <Bot className="h-4.5 w-4.5" aria-hidden="true" />
            </div>
            <div className="min-w-0">
              <h2 className="font-display text-base font-semibold text-[var(--text-primary)]">
                Target Configuration
              </h2>
              <p className="mt-0.5 text-xs text-[var(--text-secondary)]">
                Run non-destructive security checks on a public URL or GitHub repository.
              </p>
            </div>
          </div>

          <div className="grid grid-cols-2 sm:inline-flex items-center gap-1 rounded-xl bg-[var(--surface-secondary)] p-1 shrink-0">
            <button
              type="button"
              onClick={() => setTargetType('website')}
              className={`inline-flex min-h-[36px] items-center justify-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium whitespace-nowrap cursor-pointer ${
                targetType === 'website'
                  ? 'bg-[var(--surface)] text-[var(--sea-green-deep)] shadow-sm'
                  : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
              }`}
            >
              <Globe className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>Website URL</span>
            </button>
            <button
              type="button"
              onClick={() => setTargetType('github')}
              className={`inline-flex min-h-[36px] items-center justify-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium whitespace-nowrap cursor-pointer ${
                targetType === 'github'
                  ? 'bg-[var(--surface)] text-[var(--sea-green-deep)] shadow-sm'
                  : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
              }`}
            >
              <GitBranch className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>GitHub Repo</span>
            </button>
          </div>
        </div>

        {targetType === 'website' ? (
          <div className="space-y-4">
            <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
              <div className="md:col-span-2">
                <label
                  htmlFor="auditor-website-url"
                  className="block text-xs font-medium text-[var(--text-secondary)] mb-1"
                >
                  Target Website URL (SSRF-protected)
                </label>
                <input
                  id="auditor-website-url"
                  type="url"
                  value={websiteTarget}
                  onChange={(e) => setWebsiteTarget(e.target.value)}
                  placeholder="https://example.com"
                  className="w-full rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] px-3.5 py-2 text-sm text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:border-[var(--sea-green-dark)] focus:outline-none"
                />
                {websiteProjects.length > 0 && (
                  <div className="mt-2 flex flex-wrap items-center gap-1.5 text-xs">
                    <span className="text-[var(--text-muted)]">Saved targets:</span>
                    {websiteProjects.slice(0, 4).map((p) => (
                      <button
                        key={p.id}
                        type="button"
                        onClick={() => {
                          setWebsiteTarget(p.target);
                          setCustomProjectName(p.name);
                        }}
                        className="rounded-md border border-[var(--border)] bg-[var(--surface-secondary)] px-2 py-0.5 text-xs text-[var(--sea-green-deep)] hover:border-[var(--sea-green)] cursor-pointer"
                      >
                        {p.name}
                      </button>
                    ))}
                  </div>
                )}
              </div>

              <div>
                <label
                  htmlFor="auditor-project-name"
                  className="block text-xs font-medium text-[var(--text-secondary)] mb-1"
                >
                  Display Label (optional)
                </label>
                <input
                  id="auditor-project-name"
                  type="text"
                  value={customProjectName}
                  onChange={(e) => setCustomProjectName(e.target.value)}
                  placeholder="Production Web App"
                  className="w-full rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] px-3.5 py-2 text-sm text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:border-[var(--sea-green-dark)] focus:outline-none"
                />
              </div>
            </div>

            <div>
              <button
                type="button"
                onClick={() => setShowAdvancedApi((v) => !v)}
                className="inline-flex items-center gap-1 text-xs font-medium text-[var(--sea-green-dark)] hover:underline cursor-pointer"
              >
                {showAdvancedApi ? (
                  <ChevronUp className="h-3.5 w-3.5" aria-hidden="true" />
                ) : (
                  <ChevronDown className="h-3.5 w-3.5" aria-hidden="true" />
                )}
                <span>Authorized non-destructive API endpoint probes (optional)</span>
              </button>
              {showAdvancedApi && (
                <div className="mt-2 rounded-xl border border-[var(--border)] bg-[var(--surface-secondary)]/55 p-3.5 space-y-2">
                  <label
                    htmlFor="auditor-api-paths"
                    className="block text-xs text-[var(--text-secondary)]"
                  >
                    Enter comma-separated relative GET paths on your authorized domain (up to 5 paths, e.g.{' '}
                    <code className="font-mono">/api/health, /robots.txt</code>). HACKERA runs safe non-destructive GET checks only.
                  </label>
                  <input
                    id="auditor-api-paths"
                    type="text"
                    value={authorizedApiPathsRaw}
                    onChange={(e) => setAuthorizedApiPathsRaw(e.target.value)}
                    placeholder="/api/health, /robots.txt"
                    className="w-full rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] px-3 py-1.5 font-mono text-xs text-[var(--text-primary)] focus:border-[var(--sea-green-dark)] focus:outline-none"
                  />
                </div>
              )}
            </div>
          </div>
        ) : (
          <div className="space-y-4">
            <div className="flex flex-col gap-2 rounded-xl border border-[var(--border)] bg-[var(--surface-secondary)]/55 p-3.5 sm:flex-row sm:items-center sm:justify-between">
              <div className="text-xs text-[var(--text-secondary)]">
                {githubConnected ? (
                  <span>
                    Connected to GitHub as{' '}
                    <strong className="text-[var(--sea-green-deep)]">
                      @{integrationStatus?.accountLogin}
                    </strong>{' '}
                    ({repos.length} accessible repo{repos.length === 1 ? '' : 's'}).
                  </span>
                ) : (
                  <span>
                    Public GitHub repositories can be audited directly. Connect GitHub in Integrations to audit private repositories.
                  </span>
                )}
              </div>
              <button
                type="button"
                onClick={onOpenIntegrations}
                className="glass-btn-secondary rounded-lg px-3 py-1.5 text-xs font-medium whitespace-nowrap cursor-pointer"
              >
                {githubConnected ? 'Manage GitHub access' : 'Connect GitHub'}
              </button>
            </div>

            <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
              <div className="md:col-span-2 space-y-2">
                {repos.length > 0 && (
                  <div>
                    <label
                      htmlFor="auditor-github-select"
                      className="block text-xs font-medium text-[var(--text-secondary)] mb-1"
                    >
                      Select Authorized Repository
                    </label>
                    <select
                      id="auditor-github-select"
                      value={repos.some((r) => r.fullName === githubTarget) ? githubTarget : ''}
                      onChange={(e) => {
                        if (e.target.value) setGithubTarget(e.target.value);
                      }}
                      disabled={loadingRepos}
                      className="w-full rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] px-3 py-2 text-sm text-[var(--text-primary)]"
                    >
                      <option value="">Choose from connected repositories…</option>
                      {repos.map((r) => (
                        <option key={r.id} value={r.fullName}>
                          {r.fullName} {r.private ? '(private)' : '(public)'}
                        </option>
                      ))}
                    </select>
                  </div>
                )}

                <div>
                  <label
                    htmlFor="auditor-github-slug"
                    className="block text-xs font-medium text-[var(--text-secondary)] mb-1"
                  >
                    Repository Slug or URL
                  </label>
                  <input
                    id="auditor-github-slug"
                    type="text"
                    value={githubTarget}
                    onChange={(e) => setGithubTarget(e.target.value)}
                    placeholder="owner/repository or https://github.com/owner/repository"
                    className="w-full rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] px-3.5 py-2 text-sm text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:border-[var(--sea-green-dark)] focus:outline-none"
                  />
                </div>
              </div>

              <div>
                <label
                  htmlFor="auditor-github-name"
                  className="block text-xs font-medium text-[var(--text-secondary)] mb-1"
                >
                  Display Label (optional)
                </label>
                <input
                  id="auditor-github-name"
                  type="text"
                  value={customProjectName}
                  onChange={(e) => setCustomProjectName(e.target.value)}
                  placeholder="Backend API Repo"
                  className="w-full rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] px-3.5 py-2 text-sm text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:border-[var(--sea-green-dark)] focus:outline-none"
                />
              </div>
            </div>

            <label className="flex items-start gap-2.5 rounded-xl border border-[var(--sea-green)]/30 bg-[var(--sea-green-soft)]/35 px-3.5 py-2.5 text-xs cursor-pointer">
              <input
                type="checkbox"
                checked={autoPrepareGithubFixes}
                onChange={(e) => setAutoPrepareGithubFixes(e.target.checked)}
                className="mt-0.5 h-4 w-4 rounded accent-[var(--sea-green-dark)]"
              />
              <span>
                <strong className="text-[var(--sea-green-deep)]">
                  Find problems &amp; prepare direct GitHub fixes
                </strong>
                <span className="block text-[var(--text-secondary)] mt-0.5">
                  Automatically prepares reviewed code/config diffs right inside this scanner so you can push fixes to GitHub via your connected account.
                </span>
              </span>
            </label>
          </div>
        )}

        {errorMsg && (
          <div className="rounded-lg border border-[var(--danger)]/35 bg-[var(--danger)]/5 px-4 py-2.5 text-xs text-[var(--danger)] break-words">
            {errorMsg}
          </div>
        )}

        <div className="flex flex-col gap-3 pt-1 sm:flex-row sm:flex-wrap sm:items-center sm:justify-between">
          <p className="text-xs text-[var(--text-muted)]">
            Safe, non-destructive mode: SSRF blocked, secrets redacted, no arbitrary repo execution.
          </p>
          <div className="flex flex-col gap-2 sm:flex-row sm:items-center w-full sm:w-auto">
            {latestAudit && (
              <button
                type="button"
                onClick={() => runAudit(latestAudit.targetType, latestAudit.target)}
                disabled={running}
                className="glass-btn-secondary inline-flex min-h-[40px] w-full sm:w-auto items-center justify-center gap-1.5 rounded-lg px-4 py-2 text-xs font-semibold disabled:opacity-60 whitespace-nowrap cursor-pointer"
              >
                <RefreshCw
                  className={`h-3.5 w-3.5 ${running ? 'animate-spin' : ''}`}
                  aria-hidden="true"
                />
                <span>Run audit again</span>
              </button>
            )}
            <button
              type="button"
              onClick={() => runAudit()}
              disabled={running}
              className="glass-btn-primary inline-flex min-h-[40px] w-full sm:w-auto items-center justify-center gap-1.5 rounded-lg px-5 py-2 text-xs font-semibold disabled:opacity-60 whitespace-nowrap cursor-pointer"
            >
              <Play className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{running ? 'Running 10-step audit…' : 'Start Agentic Audit'}</span>
            </button>
          </div>
        </div>
      </section>

      {/* Live 10-Step Workflow Progress (expanded while running, collapsible summary after) */}
      {(running || latestAudit) && (
        <section className="no-print glass-card min-w-0 rounded-xl p-4 sm:p-5 space-y-3">
          <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
            <div className="min-w-0">
              <h3 className="font-display text-sm font-semibold text-[var(--text-primary)]">
                Audit Pipeline
              </h3>
              <p className="text-xs text-[var(--text-secondary)]">
                {running
                  ? `Executing step ${livePhaseIdx + 1} of 10…`
                  : `Completed ${latestAudit?.auditId} in ${latestAudit?.durationMs ?? 0} ms · ${latestAudit?.checksRun ?? 0} checks executed`}
              </p>
            </div>
            {!running && latestAudit && (
              <button
                type="button"
                onClick={() => setShowStepsDetail((v) => !v)}
                className="glass-btn-secondary inline-flex min-h-[34px] w-full sm:w-auto items-center justify-center gap-1.5 rounded-lg px-3 py-1 text-xs font-medium cursor-pointer shrink-0"
              >
                {showStepsDetail ? (
                  <>
                    <ChevronUp className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Hide 10 steps</span>
                  </>
                ) : (
                  <>
                    <ChevronDown className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Show 10 steps</span>
                  </>
                )}
              </button>
            )}
          </div>

          {(running || showStepsDetail) && (
            <div className="grid grid-cols-1 gap-2 border-t border-[var(--border)] pt-3 md:grid-cols-2">
              {running
                ? AGENT_PIPELINE_LABELS.map((label, idx) => {
                    const done = idx < livePhaseIdx;
                    const active = idx === livePhaseIdx;
                    return (
                      <div
                        key={label}
                        className={`flex items-center justify-between gap-2 rounded-lg border px-3 py-2 text-xs ${
                          active
                            ? 'border-[var(--sea-green)] bg-[var(--sea-green-soft)]/70 text-[var(--sea-green-deep)]'
                            : done
                              ? 'border-[var(--border)] bg-[var(--surface)] text-[var(--text-primary)]'
                              : 'border-[var(--border)] bg-[var(--surface)]/50 text-[var(--text-muted)]'
                        }`}
                      >
                        <span className="font-medium truncate">{label}</span>
                        <span className="tabular-nums shrink-0">
                          {done ? 'Done' : active ? 'Running…' : 'Pending'}
                        </span>
                      </div>
                    );
                  })
                : latestAudit?.steps.map((step) => (
                    <div
                      key={step.stepNumber}
                      className="rounded-lg border border-[var(--border)] bg-[var(--surface)]/90 px-3.5 py-2.5 text-xs space-y-1"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-semibold text-[var(--text-primary)]">
                          {step.stepNumber}. {step.title}
                        </span>
                        <span
                          className={`font-medium capitalize tabular-nums shrink-0 ${
                            step.status === 'completed'
                              ? 'text-[var(--success)]'
                              : step.status === 'failed'
                                ? 'text-[var(--danger)]'
                                : 'text-[var(--warning)]'
                          }`}
                        >
                          {step.status} · {step.durationMs}ms
                        </span>
                      </div>
                      <p className="text-[var(--text-secondary)] leading-relaxed">
                        {step.detail}
                      </p>
                    </div>
                  ))}
            </div>
          )}
        </section>
      )}

      {/* Results Dashboard */}
      {latestAudit && (
        <>
          {/* Summary & Rescan Comparison Strip */}
          <section className="no-print glass-card min-w-0 rounded-xl p-4 sm:p-5 space-y-5">
            <div className="flex flex-col gap-4 md:flex-row md:items-start md:justify-between border-b border-[var(--border)] pb-4">
              <div className="min-w-0 space-y-1">
                <div className="flex flex-wrap items-center gap-2 text-xs text-[var(--text-muted)]">
                  <span className="font-mono text-[var(--sea-green-deep)] font-semibold">
                    {latestAudit.auditId}
                  </span>
                  <span aria-hidden="true">·</span>
                  <span className="capitalize">{latestAudit.targetType}</span>
                  <span aria-hidden="true">·</span>
                  <span className="tabular-nums">
                    {new Date(latestAudit.completedAt).toLocaleString()}
                  </span>
                </div>
                <h3 className="font-display text-lg font-semibold text-[var(--text-primary)] break-words">
                  {latestAudit.targetName}
                </h3>
                <p className="text-sm leading-relaxed text-[var(--text-secondary)] max-w-3xl">
                  {latestAudit.overallSummary}
                </p>
              </div>

              <div className="flex flex-wrap items-center gap-2 shrink-0">
                <button
                  type="button"
                  onClick={handleExportJson}
                  className="glass-btn-secondary inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium cursor-pointer"
                >
                  <FileJson className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>JSON</span>
                </button>
                <button
                  type="button"
                  onClick={handleExportMarkdown}
                  className="glass-btn-secondary inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium cursor-pointer"
                >
                  <FileText className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Markdown</span>
                </button>
                <button
                  type="button"
                  onClick={handleExportHtml}
                  className="glass-btn-secondary inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium cursor-pointer"
                >
                  <FileCode2 className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>HTML</span>
                </button>
                <button
                  type="button"
                  onClick={handlePrintPdf}
                  className="glass-btn-primary inline-flex items-center gap-1.5 rounded-lg px-3.5 py-1.5 text-xs font-semibold cursor-pointer"
                >
                  <Printer className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Save as PDF</span>
                </button>
              </div>
            </div>

            {/* Structured Counts */}
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-4 lg:grid-cols-7">
              {[
                { label: 'Critical', val: latestAudit.severityCounts.critical, tone: 'text-[var(--danger)]' },
                { label: 'High', val: latestAudit.severityCounts.high, tone: 'text-[var(--danger)]' },
                { label: 'Medium', val: latestAudit.severityCounts.medium, tone: 'text-[var(--warning)]' },
                { label: 'Low', val: latestAudit.severityCounts.low, tone: 'text-[var(--text-primary)]' },
                { label: 'Informational', val: latestAudit.severityCounts.informational, tone: 'text-[var(--text-secondary)]' },
                { label: 'Confirmed', val: latestAudit.dispositionCounts.confirmed, tone: 'text-[var(--sea-green-deep)]' },
                { label: 'Potential', val: latestAudit.dispositionCounts.potential, tone: 'text-[var(--text-primary)]' },
              ].map((stat) => (
                <div
                  key={stat.label}
                  className="rounded-xl border border-[var(--border)] bg-[var(--surface)]/80 px-3.5 py-2.5"
                >
                  <p className="text-[11px] text-[var(--text-muted)]">{stat.label}</p>
                  <p className={`mt-0.5 font-display text-lg font-semibold tabular-nums ${stat.tone}`}>
                    {stat.val}
                  </p>
                </div>
              ))}
            </div>

            {/* Rescan Comparison Panel */}
            {comparison && (
              <div className="rounded-xl border border-[var(--sea-green)]/30 bg-[var(--sea-green-soft)]/40 p-4 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <History className="h-4 w-4 text-[var(--sea-green-deep)]" aria-hidden="true" />
                    <h4 className="text-xs font-semibold text-[var(--sea-green-deep)]">
                      Assessment Comparison vs Previous Run ({new Date(comparison.previousAuditDate).toLocaleString()})
                    </h4>
                  </div>
                  <div className="flex flex-wrap items-center gap-3 text-xs tabular-nums">
                    <span className="text-[var(--success)] font-semibold">
                      {comparison.resolved.length} resolved
                    </span>
                    <span className="text-[var(--danger)] font-semibold">
                      {comparison.newlyDetected.length} newly detected
                    </span>
                    <span className="text-[var(--text-secondary)]">
                      {comparison.unchanged.length} unchanged
                    </span>
                  </div>
                </div>

                <div className="grid grid-cols-1 gap-3 md:grid-cols-3 text-xs">
                  <div className="min-w-0 rounded-lg border border-[var(--border)] bg-[var(--surface)] p-3">
                    <p className="font-semibold text-[var(--success)] mb-1.5">
                      Resolved ({comparison.resolved.length})
                    </p>
                    {comparison.resolved.length === 0 ? (
                      <p className="text-[var(--text-muted)]">No resolved findings since prior run.</p>
                    ) : (
                      <ul className="space-y-1 text-[var(--text-primary)]">
                        {comparison.resolved.slice(0, 5).map((r) => (
                          <li key={r.ruleKey} className="truncate">
                            · {r.title}
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                  <div className="min-w-0 rounded-lg border border-[var(--border)] bg-[var(--surface)] p-3">
                    <p className="font-semibold text-[var(--danger)] mb-1.5">
                      Newly detected ({comparison.newlyDetected.length})
                    </p>
                    {comparison.newlyDetected.length === 0 ? (
                      <p className="text-[var(--text-muted)]">No new issues introduced.</p>
                    ) : (
                      <ul className="space-y-1 text-[var(--text-primary)]">
                        {comparison.newlyDetected.slice(0, 5).map((r) => (
                          <li key={r.ruleKey} className="truncate">
                            · [{r.severity}] {r.title}
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                  <div className="min-w-0 rounded-lg border border-[var(--border)] bg-[var(--surface)] p-3">
                    <p className="font-semibold text-[var(--text-secondary)] mb-1.5">
                      Unchanged ({comparison.unchanged.length})
                    </p>
                    {comparison.unchanged.length === 0 ? (
                      <p className="text-[var(--text-muted)]">Zero unchanged issues.</p>
                    ) : (
                      <ul className="space-y-1 text-[var(--text-primary)]">
                        {comparison.unchanged.slice(0, 5).map((r) => (
                          <li key={r.ruleKey} className="truncate">
                            · [{r.severity}] {r.title}
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                </div>
              </div>
            )}
          </section>

          {/* Direct GitHub Problem Correction Panel (via connected GitHub integration) */}
          {latestAudit.targetType === 'github' && latestAudit.connectionVerified && (
            <section className="no-print glass-card min-w-0 rounded-xl p-4 sm:p-5 space-y-4 border border-[var(--sea-green)]/35">
              <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between border-b border-[var(--border)] pb-3">
                <div className="flex items-start gap-2.5">
                  <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-[var(--sea-green)]/35 bg-[var(--sea-green-soft)] text-[var(--sea-green-deep)]">
                    <Wrench className="h-4 w-4" aria-hidden="true" />
                  </div>
                  <div>
                    <h3 className="font-display text-sm font-semibold text-[var(--text-primary)]">
                      Direct Correction on GitHub (via Connected Account)
                    </h3>
                    <p className="text-xs text-[var(--text-secondary)]">
                      Review detected fixes on{' '}
                      <span className="font-mono text-[var(--sea-green-deep)]">
                        {latestAudit.githubFixContext?.repoFullName || latestAudit.target}
                      </span>{' '}
                      (branch{' '}
                      <span className="font-mono">
                        {latestAudit.githubFixContext?.defaultBranch || 'main'}
                      </span>
                      ) and push a Pull Request with one human-approved confirmation.
                    </p>
                  </div>
                </div>

                {latestAudit.githubFixContext?.canCreatePullRequests ? (
                  <span className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--success)]/30 bg-[var(--success)]/10 px-3 py-1 text-xs font-medium text-[var(--success)] shrink-0">
                    <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>
                      PR write ready
                      {integrationStatus?.accountLogin ? ` (@${integrationStatus.accountLogin})` : ''}
                    </span>
                  </span>
                ) : (
                  <button
                    type="button"
                    onClick={onOpenIntegrations}
                    className="glass-btn-secondary inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold shrink-0 cursor-pointer"
                  >
                    <GitBranch className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>
                      {githubConnected
                        ? 'Grant GitHub write access'
                        : 'Connect GitHub to apply fixes'}
                    </span>
                  </button>
                )}
              </div>

              {patchStatusMessage && (
                <div className="rounded-lg border border-[var(--sea-green)]/40 bg-[var(--sea-green-soft)]/50 px-3.5 py-2 text-xs text-[var(--sea-green-deep)]">
                  {patchStatusMessage}
                </div>
              )}

              {prError && (
                <div className="rounded-lg border border-[var(--danger)]/35 bg-[var(--danger)]/5 px-3.5 py-2.5 text-xs text-[var(--danger)]">
                  {prError}
                </div>
              )}

              {prResult && (
                <div className="rounded-xl border border-[var(--success)]/35 bg-[var(--success)]/5 p-4 space-y-2.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <p className="text-xs font-semibold text-[var(--success)] inline-flex items-center gap-1.5">
                      <GitPullRequest className="h-4 w-4" aria-hidden="true" />
                      <span>
                        Pull Request #{prResult.prNumber} created on branch{' '}
                        <code className="font-mono">{prResult.fixBranch}</code>
                      </span>
                    </p>
                    <div className="flex flex-wrap items-center gap-2">
                      <a
                        href={prResult.prUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="glass-btn-primary inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold"
                      >
                        <span>Review &amp; Merge on GitHub</span>
                        <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
                      </a>
                      <button
                        type="button"
                        onClick={() => runAudit('github', prResult.repoFullName)}
                        disabled={running}
                        className="glass-btn-secondary inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium cursor-pointer"
                      >
                        <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>Re-run Audit to Verify</span>
                      </button>
                    </div>
                  </div>
                  <p className="text-xs text-[var(--text-secondary)]">{prResult.summary}</p>
                </div>
              )}

              {/* Prepared Fixes List */}
              {preparedFixes.length === 0 ? (
                <div className="rounded-xl border border-[var(--border)] bg-[var(--surface)]/75 p-4 text-xs text-[var(--text-secondary)] space-y-1">
                  <p className="font-medium text-[var(--text-primary)]">
                    No automatic template fixes were matched yet.
                  </p>
                  <p>
                    Use <strong>Prepare AI Fix</strong> on any file-level code finding below to generate a verified code patch and push it directly to GitHub.
                  </p>
                </div>
              ) : (
                <div className="space-y-2.5">
                  {preparedFixes.map((fix) => {
                    const checked = selectedFixIds.includes(fix.id);
                    const expanded = Boolean(expandedFixIds[fix.id]);
                    return (
                      <div
                        key={fix.id}
                        className="rounded-xl border border-[var(--border)] bg-[var(--surface)]/90 p-3.5 space-y-2.5"
                      >
                        <div className="flex items-start justify-between gap-3">
                          <label className="flex items-start gap-2.5 text-xs cursor-pointer min-w-0">
                            <input
                              type="checkbox"
                              checked={checked}
                              onChange={() => handleToggleFixSelection(fix.id)}
                              className="mt-0.5 h-4 w-4 rounded accent-[var(--sea-green-dark)] shrink-0"
                            />
                            <div className="min-w-0">
                              <div className="flex flex-wrap items-center gap-2">
                                <span className={`font-semibold uppercase ${SEVERITY_COLOR[fix.severity]}`}>
                                  {fix.severity}
                                </span>
                                <span className="font-mono text-[11px] text-[var(--sea-green-deep)]">
                                  {fix.filePath} ({fix.action})
                                </span>
                              </div>
                              <p className="mt-0.5 font-semibold text-[var(--text-primary)] text-sm">
                                {fix.title}
                              </p>
                              <p className="mt-0.5 text-[var(--text-secondary)]">{fix.summary}</p>
                            </div>
                          </label>
                          <button
                            type="button"
                            onClick={() =>
                              setExpandedFixIds((prev) => ({
                                ...prev,
                                [fix.id]: !prev[fix.id],
                              }))
                            }
                            className="glass-btn-secondary rounded-lg px-2.5 py-1 text-xs font-medium shrink-0 cursor-pointer"
                          >
                            {expanded ? 'Hide diff' : 'Preview diff'}
                          </button>
                        </div>

                        {expanded && (
                          <div className="grid grid-cols-1 gap-2.5 md:grid-cols-2 text-[11px] font-mono">
                            <div className="min-w-0 rounded-lg border border-[var(--danger)]/25 bg-[var(--danger)]/5 p-2.5 overflow-x-auto">
                              <p className="font-sans text-[11px] font-semibold text-[var(--danger)] mb-1">
                                Before
                              </p>
                              <pre className="whitespace-pre-wrap break-all text-[var(--text-secondary)]">
                                {fix.beforePreview || '(New file)'}
                              </pre>
                            </div>
                            <div className="min-w-0 rounded-lg border border-[var(--success)]/25 bg-[var(--success)]/5 p-2.5 overflow-x-auto">
                              <p className="font-sans text-[11px] font-semibold text-[var(--success)] mb-1">
                                After (Proposed Correction)
                              </p>
                              <pre className="whitespace-pre-wrap break-all text-[var(--text-primary)]">
                                {fix.afterPreview}
                              </pre>
                            </div>
                          </div>
                        )}
                      </div>
                    );
                  })}

                  <div className="flex flex-col gap-3 rounded-xl border border-[var(--sea-green)]/30 bg-[var(--sea-green-soft)]/30 p-3.5 sm:flex-row sm:items-center sm:justify-between">
                    <label className="flex items-start gap-2 text-xs text-[var(--text-primary)] cursor-pointer">
                      <input
                        type="checkbox"
                        checked={humanApprovedPr}
                        onChange={(e) => setHumanApprovedPr(e.target.checked)}
                        className="mt-0.5 h-4 w-4 rounded accent-[var(--sea-green-dark)] shrink-0"
                      />
                      <span>
                        I reviewed the selected {selectedFixIds.length} fix diff(s) and approve creating a remediation branch &amp; Pull Request on GitHub (never auto-merged).
                      </span>
                    </label>
                    <button
                      type="button"
                      onClick={handleApplyDirectFixesOnGithub}
                      disabled={
                        applyingPr ||
                        !humanApprovedPr ||
                        selectedFixIds.length === 0 ||
                        !latestAudit.githubFixContext?.canCreatePullRequests
                      }
                      className="glass-btn-primary inline-flex min-h-[40px] w-full sm:w-auto items-center justify-center gap-1.5 rounded-lg px-4 py-2 text-xs font-semibold disabled:opacity-50 whitespace-nowrap shrink-0 cursor-pointer"
                    >
                      <GitPullRequest className="h-3.5 w-3.5" aria-hidden="true" />
                      <span>
                        {applyingPr
                          ? 'Applying fixes to GitHub…'
                          : `Apply ${selectedFixIds.length} Fix${selectedFixIds.length === 1 ? '' : 'es'} on GitHub (PR)`}
                      </span>
                    </button>
                  </div>
                </div>
              )}
            </section>
          )}

          {/* Findings Dashboard + FindingDetailPanel Split */}
          <section className="no-print space-y-4">
            <div className="flex flex-col gap-2.5 lg:flex-row lg:items-center lg:justify-between">
              <div className="grid grid-cols-1 gap-2 sm:flex sm:flex-wrap sm:items-center">
                <select
                  aria-label="Filter by severity"
                  value={severityFilter}
                  onChange={(e) =>
                    setSeverityFilter(e.target.value as 'all' | FindingSeverity)
                  }
                  className="min-h-[38px] w-full sm:w-auto rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] px-3 py-1.5 text-xs text-[var(--text-primary)]"
                >
                  <option value="all">All severities</option>
                  <option value="critical">Critical</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                  <option value="low">Low</option>
                  <option value="informational">Informational</option>
                </select>

                <select
                  aria-label="Filter by category"
                  value={categoryFilter}
                  onChange={(e) => setCategoryFilter(e.target.value)}
                  className="min-h-[38px] w-full sm:w-auto rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] px-3 py-1.5 text-xs text-[var(--text-primary)]"
                >
                  <option value="all">All categories</option>
                  {categories.map((cat) => (
                    <option key={cat} value={cat}>
                      {cat.replace(/_/g, ' ')}
                    </option>
                  ))}
                </select>

                <select
                  aria-label="Filter by status"
                  value={statusFilter}
                  onChange={(e) =>
                    setStatusFilter(e.target.value as 'all' | FindingStatus)
                  }
                  className="min-h-[38px] w-full sm:w-auto rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] px-3 py-1.5 text-xs text-[var(--text-primary)]"
                >
                  <option value="all">All statuses</option>
                  <option value="open">Open</option>
                  <option value="in_progress">In progress</option>
                  <option value="verified_resolved">Verified resolved</option>
                  <option value="accepted_risk">Accepted risk</option>
                </select>
              </div>

              <input
                type="search"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search findings, files, evidence…"
                className="min-h-[38px] w-full lg:w-64 rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] px-3 py-1.5 text-xs text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:border-[var(--sea-green-dark)] focus:outline-none"
              />
            </div>

            {filteredFindings.length === 0 ? (
              <div className="glass-card rounded-xl p-8 text-center">
                <CheckCircle2
                  className="mx-auto h-7 w-7 text-[var(--success)]"
                  aria-hidden="true"
                />
                <p className="mt-2 font-display text-base font-semibold text-[var(--text-primary)]">
                  {auditFindings.length === 0
                    ? 'No security issues detected in executed checks'
                    : 'No findings match current filters'}
                </p>
                <p className="mt-1 text-xs text-[var(--text-secondary)]">
                  {auditFindings.length === 0
                    ? 'Review Checks Not Performed and Limitations below for audit coverage scope.'
                    : 'Adjust severity, category, status, or search filters to view findings.'}
                </p>
              </div>
            ) : (
              <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
                <div className="min-w-0 space-y-2.5 lg:col-span-5">
                  {filteredFindings.map((item) => {
                    const selected = activeFinding?.ruleKey === item.ruleKey;
                    return (
                      <button
                        key={item.ruleKey}
                        type="button"
                        onClick={() => setSelectedFindingKey(item.ruleKey)}
                        className={`w-full rounded-xl p-4 text-left transition-all cursor-pointer ${
                          selected
                            ? 'glass-card border-[var(--sea-green-dark)]'
                            : 'glass-card opacity-85 hover:opacity-100'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2 text-xs">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className={`font-semibold capitalize ${SEVERITY_COLOR[item.severity]}`}>
                              {item.severity}
                            </span>
                            {item.disposition && (
                              <span className="text-[var(--text-muted)] capitalize">
                                · {item.disposition}
                              </span>
                            )}
                            {item.confidence && (
                              <span className="text-[var(--text-muted)] capitalize">
                                · {item.confidence} conf.
                              </span>
                            )}
                          </div>
                          <span
                            className={`shrink-0 ${
                              item.status === 'verified_resolved'
                                ? 'font-medium text-[var(--success)]'
                                : 'text-[var(--text-muted)]'
                            }`}
                          >
                            {item.status.replace('_', ' ')}
                          </span>
                        </div>
                        <p className="mt-1.5 text-sm font-medium text-[var(--text-primary)]">
                          {item.title}
                        </p>
                        <p className="mt-1 font-mono text-[11px] text-[var(--sea-green-deep)] truncate">
                          {item.affectedLocation || latestAudit.target}
                        </p>
                        <p className="mt-1 text-xs text-[var(--text-secondary)] line-clamp-2">
                          {item.plainSummary}
                        </p>
                      </button>
                    );
                  })}
                </div>

                <div className="min-w-0 lg:col-span-7 space-y-3">
                  {activeFinding &&
                    latestAudit.targetType === 'github' &&
                    latestAudit.connectionVerified &&
                    activeFinding.affectedLocation &&
                    !activeFinding.affectedLocation.startsWith('http') &&
                    activeFinding.affectedLocation !== latestAudit.target &&
                    !preparedFixes.some(
                      (pf) =>
                        pf.ruleKey === activeFinding.ruleKey ||
                        `${pf.filePath}` === activeFinding.affectedLocation?.replace(/:\d+$/, ''),
                    ) && (
                      <div className="glass-card rounded-xl border border-[var(--sea-green)]/30 p-3.5 flex flex-wrap items-center justify-between gap-2">
                        <div className="min-w-0 text-xs text-[var(--text-secondary)]">
                          <strong className="text-[var(--sea-green-deep)]">
                            Need a direct code patch for{' '}
                            <span className="font-mono break-all">
                              {activeFinding.affectedLocation.replace(/:\d+$/, '')}
                            </span>
                            ?
                          </strong>{' '}
                          Generate a verified diff with AI and queue it into your GitHub Pull Request above.
                        </div>
                        <button
                          type="button"
                          onClick={() => handlePrepareFindingPatch(activeFinding)}
                          disabled={patchingRuleKey !== null}
                          className="glass-btn-primary inline-flex min-h-[38px] w-full sm:w-auto items-center justify-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold disabled:opacity-60 whitespace-nowrap cursor-pointer"
                        >
                          <Sparkles className="h-3.5 w-3.5" aria-hidden="true" />
                          <span>
                            {patchingRuleKey === activeFinding.ruleKey
                              ? 'Generating verified patch…'
                              : 'Prepare AI Fix for GitHub'}
                          </span>
                        </button>
                      </div>
                    )}
                  {activeFinding && (
                    <FindingDetailPanel
                      finding={activeFinding}
                      project={projects.find((p) => p.id === activeFinding.projectId)}
                      assetType={activeFinding.projectAssetType ?? latestAudit.targetType}
                      onFindingUpdated={onFindingUpdated}
                    />
                  )}
                </div>
              </div>
            )}
          </section>

          {/* Professional Audit Report Section (Screen toggle + Always visible when printing) */}
          <section className="glass-card min-w-0 rounded-xl p-4 sm:p-5 space-y-5">
            <div className="no-print flex flex-wrap items-center justify-between gap-3 border-b border-[var(--border)] pb-3">
              <div>
                <h3 className="font-display text-base font-semibold text-[var(--text-primary)]">
                  Professional Audit Report & Coverage Boundaries
                </h3>
                <p className="text-xs text-[var(--text-secondary)]">
                  Documents remediation order, non-executed checks, and exact technical limitations.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setShowFullReport((v) => !v)}
                className="glass-btn-secondary inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium cursor-pointer"
              >
                <Download className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{showFullReport ? 'Hide print layout preview' : 'Preview print report'}</span>
              </button>
            </div>

            <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
              <div className="rounded-xl border border-[var(--border)] bg-[var(--surface)]/90 p-4 space-y-2">
                <div className="flex items-center gap-2 text-xs font-semibold text-[var(--sea-green-deep)]">
                  <ShieldCheck className="h-4 w-4" aria-hidden="true" />
                  <span>Remediation Priority</span>
                </div>
                <ol className="space-y-1.5 text-xs text-[var(--text-secondary)] list-decimal pl-4">
                  {latestAudit.remediationPriority.map((item, i) => (
                    <li key={i} className="leading-relaxed">
                      {item}
                    </li>
                  ))}
                </ol>
              </div>

              <div className="rounded-xl border border-[var(--border)] bg-[var(--surface)]/90 p-4 space-y-2">
                <div className="flex items-center gap-2 text-xs font-semibold text-[var(--warning)]">
                  <ShieldAlert className="h-4 w-4" aria-hidden="true" />
                  <span>Checks Not Performed</span>
                </div>
                <ul className="space-y-1.5 text-xs text-[var(--text-secondary)] list-disc pl-4">
                  {latestAudit.checksNotPerformed.map((item, i) => (
                    <li key={i} className="leading-relaxed">
                      {item}
                    </li>
                  ))}
                </ul>
              </div>

              <div className="rounded-xl border border-[var(--border)] bg-[var(--surface)]/90 p-4 space-y-2">
                <div className="flex items-center gap-2 text-xs font-semibold text-[var(--text-primary)]">
                  <Info className="h-4 w-4" aria-hidden="true" />
                  <span>Limitations</span>
                </div>
                <ul className="space-y-1.5 text-xs text-[var(--text-secondary)] list-disc pl-4">
                  {latestAudit.limitations.map((item, i) => (
                    <li key={i} className="leading-relaxed">
                      {item}
                    </li>
                  ))}
                </ul>
              </div>
            </div>

            {/* Print-ready Report View */}
            <div className={showFullReport ? 'block space-y-5 border-t border-[var(--border)] pt-5' : 'hidden print-only-report space-y-5 pt-4'}>
              <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between border-b border-[var(--border)] pb-3">
                <div>
                  <p className="text-[11px] font-bold tracking-wider uppercase text-[var(--sea-green-dark)]">
                    HACKERA Official Security Audit Report
                  </p>
                  <h4 className="font-display text-lg font-bold text-[var(--text-primary)]">
                    {latestAudit.targetName} — {latestAudit.target}
                  </h4>
                </div>
                <div className="text-xs text-[var(--text-secondary)] tabular-nums sm:text-right">
                  <p>Audit ID: {latestAudit.auditId}</p>
                  <p>Date: {new Date(latestAudit.completedAt).toLocaleString()}</p>
                </div>
              </div>

              <p className="text-sm text-[var(--text-primary)] leading-relaxed">
                {latestAudit.overallSummary}
              </p>

              <div className="space-y-3">
                <h5 className="font-display text-sm font-semibold text-[var(--text-primary)]">
                  Confirmed & Observed Findings ({auditFindings.length})
                </h5>
                {auditFindings.map((f, idx) => (
                  <div
                    key={f.ruleKey}
                    className="rounded-lg border border-[var(--border)] p-3.5 text-xs space-y-1.5 break-inside-avoid"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-[var(--text-primary)]">
                        {idx + 1}. {f.title}
                      </span>
                      <span className="uppercase font-semibold text-[var(--sea-green-deep)]">
                        {f.severity} · {f.disposition ?? 'confirmed'}
                      </span>
                    </div>
                    <p className="font-mono text-[11px] text-[var(--text-secondary)]">
                      Affected: {f.affectedLocation || latestAudit.target}
                    </p>
                    <p className="font-mono text-[11px] bg-[var(--surface-secondary)] p-2 rounded">
                      {f.evidence}
                    </p>
                    <p className="text-[var(--text-secondary)]">
                      <strong>Why it matters:</strong> {f.whyItMatters}
                    </p>
                    <p className="text-[var(--sea-green-deep)]">
                      <strong>Recommended fix:</strong> {f.nextAction}
                    </p>
                  </div>
                ))}
              </div>
            </div>
          </section>
        </>
      )}

      {/* Recent Saved Agentic Audits History */}
      {!running && pastAgenticAssessments.length > 0 && (
        <section className="no-print glass-card min-w-0 rounded-xl p-4 sm:p-5 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="font-display text-sm font-semibold text-[var(--text-primary)]">
              Saved Agentic Audit History
            </h3>
            <span className="text-xs text-[var(--text-muted)] tabular-nums">
              {pastAgenticAssessments.length} recent run(s)
            </span>
          </div>
          <div className="divide-y divide-[var(--border)]">
            {pastAgenticAssessments.map(({ assessment, project }) => {
              const canRescan =
                project &&
                (project.assetType === 'website' || project.assetType === 'github');
              return (
                <div
                  key={assessment.id}
                  className="flex flex-col gap-2 py-3 sm:flex-row sm:items-center sm:justify-between text-xs"
                >
                  <div className="min-w-0">
                    <p className="font-medium text-[var(--text-primary)] truncate">
                      {project?.name ?? assessment.projectId} ·{' '}
                      <span className="font-mono text-[var(--text-secondary)]">
                        {String(assessment.rawSnapshot?.auditId ?? assessment.id)}
                      </span>
                    </p>
                    <p className="text-[var(--text-secondary)] truncate">
                      {assessment.summary}
                    </p>
                  </div>
                  <div className="flex items-center gap-3 shrink-0">
                    <span className="tabular-nums text-[var(--text-muted)]">
                      {assessment.checksRun} checks · {assessment.findingsCount} findings ·{' '}
                      {new Date(assessment.createdAt).toLocaleDateString()}
                    </span>
                    {canRescan && (
                      <button
                        type="button"
                        onClick={() => {
                          setTargetType(project.assetType === 'github' ? 'github' : 'website');
                          if (project.assetType === 'github') {
                            setGithubTarget(project.target);
                          } else {
                            setWebsiteTarget(project.target);
                          }
                          setCustomProjectName(project.name);
                          runAudit(
                            project.assetType === 'github' ? 'github' : 'website',
                            project.target,
                          );
                        }}
                        disabled={running}
                        className="glass-btn-secondary rounded-lg px-2.5 py-1 text-xs font-medium cursor-pointer"
                      >
                        Re-run audit
                      </button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </section>
      )}
    </div>
  );
}
