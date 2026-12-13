import { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  ExternalLink,
  FileText,
  GitBranch,
  GitPullRequest,
  Lock,
  RefreshCw,
  ShieldCheck,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { apiFetch } from '../lib/api';
import {
  buildSecurityReportPayload,
  recordGithubFixRunInFirestore,
  upsertGithubProjectFromScan,
  type ServerScanOutcome,
} from '../lib/firestoreStore';
import type {
  GitHubIntegrationStatus,
  GithubAppIntegrationResponse,
  GithubFixRun,
  GithubRepoSummary,
  IntegrationState,
  Project,
  ProposedRepoFix,
} from '../types';

interface ActionCenterViewProps {
  initialRepo?: string | null;
  fixRuns: GithubFixRun[];
  onDataChanged: () => void;
  onOpenIntegrations: () => void;
}

interface InspectState {
  project: Project;
  outcome: ServerScanOutcome;
  summary: string;
  proposedFixes: ProposedRepoFix[];
  integrationState: IntegrationState;
  canCreatePullRequests: boolean;
}

interface ApprovePrApiResponse {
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
}

export function ActionCenterView({
  initialRepo,
  fixRuns,
  onDataChanged,
  onOpenIntegrations,
}: ActionCenterViewProps) {
  const { firebaseUser, profile } = useAuth();
  const [integration, setIntegration] = useState<GitHubIntegrationStatus | null>(
    null,
  );
  const [authorizedRepos, setAuthorizedRepos] = useState<GithubRepoSummary[]>([]);
  const [repoInput, setRepoInput] = useState(initialRepo ?? '');
  const [inspecting, setInspecting] = useState(false);
  const [inspectError, setInspectError] = useState<string | null>(null);
  const [inspectResult, setInspectResult] = useState<InspectState | null>(null);
  const [selectedFixIds, setSelectedFixIds] = useState<string[]>([]);
  const [approvedByUser, setApprovedByUser] = useState(false);
  const [creatingPr, setCreatingPr] = useState(false);
  const [prError, setPrError] = useState<string | null>(null);
  const [lastPrResult, setLastPrResult] = useState<ApprovePrApiResponse | null>(
    null,
  );
  const [exportingReport, setExportingReport] = useState(false);
  const [reportError, setReportError] = useState<string | null>(null);

  const loadState = useCallback(async () => {
    try {
      const res = await apiFetch<GithubAppIntegrationResponse>(
        '/api/integrations/github/status',
      );
      setIntegration(res.integration);
      if (
        res.integration.state === 'connected' ||
        res.integration.state === 'permission_limited'
      ) {
        const repoRes = await apiFetch<{
          repositories: GithubRepoSummary[];
          selectedRepos: string[];
        }>('/api/integrations/github/repositories').catch(() => null);
        if (repoRes) {
          setAuthorizedRepos(repoRes.repositories);
          if (!repoInput && repoRes.selectedRepos[0]) {
            setRepoInput(repoRes.selectedRepos[0]);
          }
        }
      } else {
        setAuthorizedRepos([]);
      }
    } catch {
      // User can still inspect public repos manually
    }
  }, [repoInput]);

  useEffect(() => {
    loadState();
  }, [loadState]);

  const handleInspect = async (targetSlug?: string) => {
    if (!firebaseUser) return;
    const slug = (targetSlug ?? repoInput).trim();
    if (!slug) {
      setInspectError('Enter a GitHub repository URL or owner/repo slug.');
      return;
    }

    setInspecting(true);
    setInspectError(null);
    setPrError(null);
    setLastPrResult(null);
    setApprovedByUser(false);
    try {
      const res = await apiFetch<{
        repoFullName: string;
        defaultBranch: string;
        outcome: ServerScanOutcome;
        proposedFixes: ProposedRepoFix[];
        integrationState: IntegrationState;
        canCreatePullRequests: boolean;
      }>('/api/action-center/inspect', {
        method: 'POST',
        body: JSON.stringify({ repoFullName: slug }),
      });

      const persisted = await upsertGithubProjectFromScan(
        firebaseUser.uid,
        res.repoFullName,
        res.outcome,
        'action_center_inspect',
      );

      setInspectResult({
        project: persisted.project,
        outcome: res.outcome,
        summary: persisted.summary,
        proposedFixes: res.proposedFixes,
        integrationState: res.integrationState,
        canCreatePullRequests: res.canCreatePullRequests,
      });
      setSelectedFixIds(res.proposedFixes.map((f) => f.id));
      onDataChanged();
    } catch (err: unknown) {
      setInspectError(
        err instanceof Error ? err.message : 'Unable to inspect repository.',
      );
    } finally {
      setInspecting(false);
    }
  };

  useEffect(() => {
    if (initialRepo) {
      setRepoInput(initialRepo);
      handleInspect(initialRepo);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [initialRepo]);

  const toggleFixId = (id: string) => {
    setSelectedFixIds((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id],
    );
  };

  const handleApproveAndCreatePr = async () => {
    if (
      !firebaseUser ||
      !inspectResult ||
      !approvedByUser ||
      selectedFixIds.length === 0
    ) {
      return;
    }
    setCreatingPr(true);
    setPrError(null);
    try {
      const res = await apiFetch<ApprovePrApiResponse>(
        '/api/action-center/approve-pr',
        {
          method: 'POST',
          body: JSON.stringify({
            repoFullName: inspectResult.project.target,
            fixIds: selectedFixIds,
            humanApproved: true,
          }),
        },
      );

      await recordGithubFixRunInFirestore(firebaseUser.uid, {
        projectId: inspectResult.project.id,
        repoFullName: res.repoFullName,
        baseBranch: res.baseBranch,
        fixBranch: res.fixBranch,
        prNumber: res.prNumber,
        prUrl: res.prUrl,
        status: 'completed',
        appliedFixes: res.appliedFixes,
        summary: res.summary,
      });

      setLastPrResult(res);
      setApprovedByUser(false);
      onDataChanged();
    } catch (err: unknown) {
      const msg =
        err instanceof Error ? err.message : 'Failed to create Pull Request.';
      setPrError(msg);
      await recordGithubFixRunInFirestore(firebaseUser.uid, {
        projectId: inspectResult.project.id,
        repoFullName: inspectResult.project.target,
        baseBranch: 'main',
        fixBranch: 'not-created',
        prNumber: null,
        prUrl: null,
        status: 'failed',
        appliedFixes: [],
        summary: msg,
      }).catch(() => undefined);
    } finally {
      setCreatingPr(false);
    }
  };

  const triggerDownload = (filename: string, content: string, mime: string) => {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  const handleDownloadReport = async (format: 'json' | 'markdown') => {
    if (!firebaseUser || !profile) return;
    setExportingReport(true);
    setReportError(null);
    try {
      const report = await buildSecurityReportPayload(firebaseUser.uid, profile);
      const stamp = report.generatedAt.slice(0, 10);
      if (format === 'json') {
        triggerDownload(
          `hackera-security-report-${stamp}.json`,
          JSON.stringify(report, null, 2),
          'application/json',
        );
      } else {
        const lines: string[] = [
          '# HACKERA Security Report',
          '',
          `Generated: ${report.generatedAt}`,
          `Workspace: ${report.workspaceOwner.displayName || report.workspaceOwner.email}`,
          report.workspaceOwner.organization
            ? `Organization: ${report.workspaceOwner.organization}`
            : '',
          '',
          '## Recorded Totals',
          `- Connected Projects: ${report.totals.projects}`,
          `- Completed Assessments: ${report.totals.assessments}`,
          `- Open Findings: ${report.totals.openFindings} (Critical: ${report.totals.criticalOpen}, High: ${report.totals.highOpen})`,
          `- Verified Resolved Fixes: ${report.totals.verifiedResolved}`,
          `- Approved Pull Requests Opened: ${report.totals.pullRequestsOpened}`,
          '',
          '## Findings & Remediation Status',
          ...report.findings.map(
            (f) =>
              `- **[${f.severity.toUpperCase()}] ${f.title}** — ${f.projectName} · Status: \`${f.status}\` · Evidence: ${f.evidence} · Next: ${f.nextAction}`,
          ),
        ];
        triggerDownload(
          `hackera-security-report-${stamp}.md`,
          lines.filter((l) => l !== undefined).join('\n'),
          'text/markdown;charset=utf-8',
        );
      }
    } catch (err: unknown) {
      setReportError(
        err instanceof Error ? err.message : 'Unable to export security report.',
      );
    } finally {
      setExportingReport(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <p className="text-sm text-[var(--text-secondary)]">
          Inspect repositories, review code diffs, approve Pull Requests, and export reports.
        </p>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            disabled={exportingReport}
            onClick={() => handleDownloadReport('markdown')}
            className="glass-btn-secondary inline-flex min-h-[38px] flex-1 sm:flex-initial items-center justify-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-medium disabled:opacity-60 whitespace-nowrap cursor-pointer"
          >
            <FileText className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Report (.md)</span>
          </button>
          <button
            type="button"
            disabled={exportingReport}
            onClick={() => handleDownloadReport('json')}
            className="glass-btn-secondary inline-flex min-h-[38px] flex-1 sm:flex-initial items-center justify-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-medium disabled:opacity-60 whitespace-nowrap cursor-pointer"
          >
            <Download className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Export JSON</span>
          </button>
        </div>
      </div>

      {reportError && (
        <div
          role="alert"
          className="rounded-xl border border-[var(--danger)]/35 bg-[var(--danger)]/5 px-4 py-3 text-xs text-[var(--danger)]"
        >
          {reportError}
        </div>
      )}

      <section className="glass-card min-w-0 rounded-xl p-4 sm:p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <GitBranch
              className="h-4 w-4 text-[var(--sea-green-dark)]"
              aria-hidden="true"
            />
            <h2 className="font-display text-base font-semibold text-[var(--text-primary)]">
              Inspect Repository & Prepare Fix Diffs
            </h2>
          </div>
          {integration && (
            <span className="text-xs text-[var(--text-secondary)]">
              {integration.state === 'connected' && integration.accountLogin
                ? `Authorized as @${integration.accountLogin}`
                : 'Public repos supported; connect GitHub in Integrations for PRs'}
            </span>
          )}
        </div>

        <div className="flex flex-col gap-2.5 sm:flex-row sm:items-center">
          {authorizedRepos.length > 0 && (
            <select
              aria-label="Choose authorized repository"
              value={
                authorizedRepos.some((r) => r.fullName === repoInput)
                  ? repoInput
                  : ''
              }
              onChange={(e) => {
                if (e.target.value) setRepoInput(e.target.value);
              }}
              className="min-h-[40px] w-full rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] px-3 py-2 text-xs text-[var(--text-primary)] focus:border-[var(--sea-green-dark)] focus:outline-none sm:w-64"
            >
              <option value="">Authorized repositories…</option>
              {authorizedRepos.map((r) => (
                <option key={r.id} value={r.fullName}>
                  {r.fullName}
                </option>
              ))}
            </select>
          )}

          <input
            type="text"
            value={repoInput}
            onChange={(e) => setRepoInput(e.target.value)}
            placeholder="owner/repository or https://github.com/owner/repository"
            className="min-h-[40px] w-full flex-1 rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] px-3.5 py-2 text-xs text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:border-[var(--sea-green-dark)] focus:outline-none"
          />

          <button
            type="button"
            disabled={inspecting}
            onClick={() => handleInspect()}
            className="glass-btn-primary inline-flex min-h-[40px] w-full sm:w-auto items-center justify-center gap-2 rounded-lg px-4 py-2 text-xs font-semibold disabled:opacity-60 whitespace-nowrap cursor-pointer"
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${inspecting ? 'animate-spin' : ''}`}
              aria-hidden="true"
            />
            <span>{inspecting ? 'Inspecting…' : 'Inspect & Preview Fixes'}</span>
          </button>
        </div>

        {inspectError && (
          <div
            role="alert"
            className="rounded-lg border border-[var(--danger)]/35 bg-[var(--danger)]/5 px-3.5 py-2.5 text-xs text-[var(--danger)] break-words"
          >
            {inspectError}
          </div>
        )}
      </section>

      {/* Diff Previews & Human Approval Gate */}
      {inspectResult && (
        <section className="glass-card min-w-0 rounded-xl p-4 sm:p-5 space-y-5">
          <div className="flex flex-wrap items-start justify-between gap-3 border-b border-[var(--border)] pb-4">
            <div className="min-w-0">
              <div className="flex items-center gap-2 text-xs font-semibold text-[var(--sea-green-deep)]">
                <ShieldCheck className="h-4 w-4 shrink-0" aria-hidden="true" />
                <span className="break-words">Inspection summary for {inspectResult.project.target}</span>
              </div>
              <p className="mt-1 text-xs text-[var(--text-secondary)]">
                {inspectResult.summary}
              </p>
            </div>
            <span className="text-xs font-medium text-[var(--text-secondary)] tabular-nums">
              {inspectResult.outcome.findings.length} finding
              {inspectResult.outcome.findings.length === 1 ? '' : 's'} ·{' '}
              {inspectResult.proposedFixes.length} fix preview
              {inspectResult.proposedFixes.length === 1 ? '' : 's'}
            </span>
          </div>

          {inspectResult.proposedFixes.length === 0 ? (
            <div className="glass-sage rounded-xl p-6 text-center text-xs text-[var(--sea-green-deep)]">
              No automated repository file patches are needed based on this scan.
              Review any remaining findings in Priority Fixes.
            </div>
          ) : (
            <div className="space-y-4">
              {inspectResult.proposedFixes.map((fix) => {
                const selected = selectedFixIds.includes(fix.id);
                return (
                  <div
                    key={fix.id}
                    className={`min-w-0 rounded-xl border p-4 transition-colors ${
                      selected
                        ? 'border-[var(--sea-green)] bg-[var(--surface)]'
                        : 'border-[var(--border)] bg-[var(--surface-secondary)]/45 opacity-80'
                    }`}
                  >
                    <label className="flex items-start gap-3 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={selected}
                        onChange={() => toggleFixId(fix.id)}
                        className="mt-1 h-4 w-4 shrink-0 accent-[var(--sea-green-deep)] cursor-pointer"
                      />
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2 text-xs">
                          <span className="font-semibold uppercase text-[var(--sea-green-deep)]">
                            {fix.severity}
                          </span>
                          <span className="text-[var(--text-muted)]">·</span>
                          <span className="font-mono text-[var(--text-secondary)] break-all">
                            {fix.filePath} ({fix.action})
                          </span>
                        </div>
                        <p className="mt-1 text-sm font-semibold text-[var(--text-primary)]">
                          {fix.title}
                        </p>
                        <p className="mt-1 text-xs text-[var(--text-secondary)]">
                          {fix.summary}
                        </p>
                      </div>
                    </label>

                    <div className="mt-4 grid grid-cols-1 gap-3 lg:grid-cols-2">
                      <div className="min-w-0">
                        <span className="block text-[11px] font-medium text-[var(--text-secondary)] mb-1">
                          Before
                        </span>
                        <pre className="max-h-40 overflow-auto rounded-lg border border-[var(--border)] bg-[var(--surface-secondary)]/60 p-3 font-mono text-[11px] text-[var(--text-secondary)]">
                          <code>{fix.beforePreview}</code>
                        </pre>
                      </div>
                      <div className="min-w-0">
                        <span className="block text-[11px] font-medium text-[var(--sea-green-deep)] mb-1">
                          After (proposed)
                        </span>
                        <pre className="max-h-40 overflow-auto rounded-lg border border-[var(--sea-green)]/30 bg-[var(--sea-green-soft)]/35 p-3 font-mono text-[11px] text-[var(--text-primary)]">
                          <code>{fix.afterPreview}</code>
                        </pre>
                      </div>
                    </div>
                  </div>
                );
              })}

              <div className="glass-sage rounded-xl p-4 space-y-4">
                {!inspectResult.canCreatePullRequests ? (
                  <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                    <div className="flex items-start gap-2.5 text-xs text-[var(--text-secondary)]">
                      <AlertTriangle
                        className="mt-0.5 h-4 w-4 shrink-0 text-[var(--warning)]"
                        aria-hidden="true"
                      />
                      <span>
                        Read-only inspection complete. Connect GitHub in
                        Integrations with repository write permissions to open a
                        branch and Pull Request.
                      </span>
                    </div>
                    <button
                      type="button"
                      onClick={onOpenIntegrations}
                      className="glass-btn-secondary rounded-lg px-3.5 py-2 text-xs font-medium whitespace-nowrap shrink-0 cursor-pointer"
                    >
                      Configure in Integrations
                    </button>
                  </div>
                ) : (
                  <>
                    <label className="flex items-start gap-3 text-xs text-[var(--text-primary)] cursor-pointer">
                      <input
                        type="checkbox"
                        checked={approvedByUser}
                        onChange={(e) => setApprovedByUser(e.target.checked)}
                        className="mt-0.5 h-4 w-4 accent-[var(--sea-green-deep)] cursor-pointer"
                      />
                      <span>
                        <strong>Explicit human approval required:</strong> I have
                        reviewed the code diffs above and authorize HACKERA to
                        create a new branch and open a Pull Request. HACKERA
                        will never automatically merge changes into your default
                        branch.
                      </span>
                    </label>
                    <div className="flex flex-wrap items-center justify-between gap-3">
                      <span className="inline-flex items-center gap-1.5 text-xs text-[var(--text-secondary)]">
                        <Lock className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>
                          {selectedFixIds.length} fix
                          {selectedFixIds.length === 1 ? '' : 'es'} selected
                        </span>
                      </span>
                      <button
                        type="button"
                        disabled={
                          creatingPr ||
                          !approvedByUser ||
                          selectedFixIds.length === 0
                        }
                        onClick={handleApproveAndCreatePr}
                        className="glass-btn-primary inline-flex min-h-[40px] w-full sm:w-auto items-center justify-center gap-2 rounded-lg px-4 py-2 text-xs font-semibold disabled:opacity-50 whitespace-nowrap cursor-pointer"
                      >
                        <GitPullRequest className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>
                          {creatingPr
                            ? 'Creating branch & PR…'
                            : 'Approve & Create Pull Request'}
                        </span>
                      </button>
                    </div>
                  </>
                )}
              </div>

              {prError && (
                <div
                  role="alert"
                  className="rounded-lg border border-[var(--danger)]/35 bg-[var(--danger)]/5 px-3.5 py-2.5 text-xs text-[var(--danger)] break-words"
                >
                  {prError}
                </div>
              )}

              {lastPrResult && (
                <div className="rounded-xl border border-[var(--success)]/35 bg-[var(--surface)] p-4 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                  <div className="flex items-start gap-2.5 min-w-0">
                    <CheckCircle2
                      className="mt-0.5 h-4 w-4 shrink-0 text-[var(--success)]"
                      aria-hidden="true"
                    />
                    <div className="text-xs min-w-0">
                      <p className="font-semibold text-[var(--text-primary)]">
                        Pull Request #{lastPrResult.prNumber} opened on branch{' '}
                        <code className="font-mono break-all">{lastPrResult.fixBranch}</code>
                      </p>
                      <p className="mt-0.5 text-[var(--text-secondary)]">
                        Review and merge on GitHub when ready — HACKERA never
                        merges automatically.
                      </p>
                    </div>
                  </div>
                  <a
                    href={lastPrResult.prUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="glass-btn-primary inline-flex min-h-[38px] items-center justify-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-semibold whitespace-nowrap shrink-0"
                  >
                    <span>Open PR on GitHub</span>
                    <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
                  </a>
                </div>
              )}
            </div>
          )}
        </section>
      )}

      <section className="glass-card min-w-0 rounded-xl p-4 sm:p-5">
        <h2 className="font-display text-base font-semibold text-[var(--text-primary)]">
          Approved Pull Request History
        </h2>
        <p className="mt-0.5 text-xs text-[var(--text-secondary)]">
          Branches and Pull Requests created with your explicit authorization.
        </p>

        {fixRuns.length === 0 ? (
          <div className="mt-5 rounded-xl border border-dashed border-[var(--border-strong)] bg-[var(--surface-secondary)]/45 p-8 text-center text-xs text-[var(--text-secondary)]">
            No Pull Requests have been created yet. Inspect a repository above
            to preview security fixes.
          </div>
        ) : (
          <ul className="mt-4 divide-y divide-[var(--border)]">
            {fixRuns.map((run) => (
              <li
                key={run.id}
                className="flex flex-col gap-2 py-3.5 sm:flex-row sm:items-center sm:justify-between"
              >
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2 text-xs">
                    <span
                      className={`font-semibold capitalize ${
                        run.status === 'completed'
                          ? 'text-[var(--success)]'
                          : 'text-[var(--danger)]'
                      }`}
                    >
                      {run.status}
                    </span>
                    <span className="text-[var(--text-muted)]">·</span>
                    <span className="font-medium text-[var(--text-primary)]">
                      {run.repoFullName}
                    </span>
                    <span className="font-mono text-[var(--text-muted)]">
                      {run.fixBranch}
                    </span>
                  </div>
                  <p className="mt-1 text-xs text-[var(--text-secondary)]">
                    {run.summary}
                  </p>
                </div>

                <div className="flex items-center gap-3 shrink-0">
                  {run.prUrl && (
                    <a
                      href={run.prUrl}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="glass-btn-secondary inline-flex items-center gap-1 rounded-lg px-3 py-1.5 text-xs font-medium whitespace-nowrap"
                    >
                      <span>PR #{run.prNumber}</span>
                      <ExternalLink className="h-3 w-3" aria-hidden="true" />
                    </a>
                  )}
                  <span className="text-xs tabular-nums text-[var(--text-muted)] whitespace-nowrap">
                    {new Date(run.createdAt).toLocaleDateString()}
                  </span>
                </div>
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}
