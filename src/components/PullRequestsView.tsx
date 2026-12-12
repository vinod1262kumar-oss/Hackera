import { useMemo, useState } from 'react';
import { ExternalLink, GitPullRequest, ShieldCheck } from 'lucide-react';
import { createPullRequest } from '../services/api';
import { recordPullRequestCreated } from '../services/firestoreService';
import type { FindingRecord, GitHubOAuthStatus, NavSection, ProjectRecord, PullRequestItem } from '../types';
import { EmptyState, formatTimestamp, GlassButton, SeverityText, StatusText } from './ui';

interface PullRequestsViewProps {
  uid: string;
  userEmail: string;
  projects: ProjectRecord[];
  findings: FindingRecord[];
  pullRequests: PullRequestItem[];
  githubStatus: GitHubOAuthStatus | null;
  onWorkspaceChanged: () => Promise<void>;
  onNavigate: (section: NavSection) => void;
}

export function PullRequestsView({
  uid,
  userEmail,
  projects,
  findings,
  pullRequests,
  githubStatus,
  onWorkspaceChanged,
  onNavigate,
}: PullRequestsViewProps) {
  const readyFindings = useMemo(
    () =>
      findings.filter(
        (f) =>
          f.status === 'approved' &&
          Boolean(f.patchedCode) &&
          projects.some((p) => p.id === f.projectId && p.sourceType === 'github'),
      ),
    [findings, projects],
  );

  const [selectedId, setSelectedId] = useState<string>('');
  const activeFinding = readyFindings.find((f) => f.id === selectedId) || readyFindings[0] || null;
  const activeProject = projects.find((p) => p.id === activeFinding?.projectId) || null;

  const [prTitle, setPrTitle] = useState('');
  const [prBody, setPrBody] = useState('');
  const [confirmHumanApproval, setConfirmHumanApproval] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);

  const effectiveTitle = prTitle || (activeFinding ? `Security fix: ${activeFinding.title}` : '');
  const effectiveBody =
    prBody ||
    (activeFinding
      ? `Remediates ${activeFinding.ruleId} (${activeFinding.cwe}) in \`${activeFinding.filePath}\`.\n\n${activeFinding.aiExplanation || activeFinding.description}`
      : '');

  const handleOpenPullRequest = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeFinding || !activeProject || !confirmHumanApproval || !activeFinding.patchedCode) return;

    setError(null);
    setSuccessMsg(null);
    setSubmitting(true);
    try {
      const pr = await createPullRequest({
        repoFullName: activeProject.repoFullName,
        baseBranch: activeProject.defaultBranch,
        filePath: activeFinding.filePath,
        patchedCode: activeFinding.patchedCode,
        title: effectiveTitle,
        body: effectiveBody,
        humanApproved: true,
      });

      await recordPullRequestCreated({
        uid,
        projectId: activeProject.id,
        findingId: activeFinding.id,
        repoFullName: activeProject.repoFullName,
        branchName: pr.branchName,
        baseBranch: activeProject.defaultBranch,
        title: effectiveTitle,
        body: effectiveBody,
        prNumber: pr.prNumber,
        prUrl: pr.prUrl,
        humanApprovedBy: userEmail,
        verificationPassed: activeFinding.verificationStatus === 'passed',
      });

      setPrTitle('');
      setPrBody('');
      setConfirmHumanApproval(false);
      await onWorkspaceChanged();
      setSuccessMsg(`Pull Request #${pr.prNumber} opened on ${activeProject.repoFullName}.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to create GitHub Pull Request.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="space-y-5">
      {/* PR Composer */}
      <section className="glass-card rounded-xl p-5 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h1 className="font-display text-base font-semibold text-[#25251F]">
              Send Approved Fixes to GitHub
            </h1>
            <p className="text-xs text-[#5C5B52] mt-0.5">
              Once you test and approve a fix for a GitHub project, you can open a Pull Request here.
            </p>
          </div>
          {!githubStatus?.connected && (
            <GlassButton variant="glass" size="sm" onClick={() => onNavigate('projects')}>
              <span>Connect GitHub</span>
            </GlassButton>
          )}
        </div>

        {readyFindings.length === 0 ? (
          <p className="border-t border-[#EFECE2] pt-3 text-xs text-[#5C5B52]">
            No approved GitHub fixes are ready yet. First test and approve a fix in{' '}
            <button
              type="button"
              onClick={() => onNavigate('assistant')}
              className="text-[#8B7521] font-semibold underline cursor-pointer"
            >
              AI Fix Assistant
            </button>{' '}
            to send it as a Pull Request.
          </p>
        ) : (
          <form onSubmit={handleOpenPullRequest} className="space-y-3 border-t border-[#EFECE2] pt-4">
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              <div>
                <label htmlFor="pr-finding-select" className="block text-xs font-medium text-[#5C5B52] mb-1">
                  Choose Approved Fix
                </label>
                <select
                  id="pr-finding-select"
                  value={activeFinding?.id || ''}
                  onChange={(e) => {
                    setSelectedId(e.target.value);
                    setPrTitle('');
                    setPrBody('');
                  }}
                  className="w-full bg-white border border-[#E6E4DA] rounded-lg px-3 py-1.5 text-xs text-[#25251F] focus:outline-none focus:border-[#B6A34A]"
                >
                  {readyFindings.map((f) => (
                    <option key={f.id} value={f.id}>
                      {f.filePath} — {f.title}
                    </option>
                  ))}
                </select>
              </div>

              {activeProject && activeFinding && (
                <div className="bg-[#FAF9F4] border border-[#E6E4DA] rounded-lg px-3 py-2 flex items-center justify-between gap-2 text-xs">
                  <div className="min-w-0">
                    <p className="font-mono font-medium text-[#25251F] truncate">
                      {activeProject.repoFullName} ({activeProject.defaultBranch})
                    </p>
                    <div className="flex items-center gap-2 mt-0.5">
                      <SeverityText severity={activeFinding.severity} />
                      <span>·</span>
                      <span className="text-[#556139] font-medium">
                        Checks: {activeFinding.verificationStatus || 'pending'}
                      </span>
                    </div>
                  </div>
                  <ShieldCheck className="w-4 h-4 text-[#85865A] shrink-0" />
                </div>
              )}
            </div>

            <div>
              <label htmlFor="pr-title" className="block text-xs font-medium text-[#5C5B52] mb-1">
                Pull Request Title
              </label>
              <input
                id="pr-title"
                type="text"
                value={effectiveTitle}
                onChange={(e) => setPrTitle(e.target.value)}
                className="w-full bg-white border border-[#E6E4DA] rounded-lg px-3 py-1.5 text-[13px] text-[#25251F] focus:outline-none focus:border-[#B6A34A]"
              />
            </div>

            <div>
              <label htmlFor="pr-body" className="block text-xs font-medium text-[#5C5B52] mb-1">
                Pull Request Notes
              </label>
              <textarea
                id="pr-body"
                rows={4}
                value={effectiveBody}
                onChange={(e) => setPrBody(e.target.value)}
                className="w-full bg-white border border-[#E6E4DA] rounded-lg p-3 text-xs text-[#25251F] leading-relaxed focus:outline-none focus:border-[#B6A34A]"
              />
            </div>

            <label className="flex items-start gap-2 text-xs text-[#25251F] cursor-pointer">
              <input
                type="checkbox"
                checked={confirmHumanApproval}
                onChange={(e) => setConfirmHumanApproval(e.target.checked)}
                className="mt-0.5 accent-[#B6A34A]"
              />
              <span>
                Yes, create a new branch and open this Pull Request on{' '}
                <strong className="font-semibold text-[#25251F]">{activeProject?.repoFullName}</strong>.
              </span>
            </label>

            {error && (
              <p role="alert" className="text-xs text-[#991B1B] bg-[#FEF2F2] border border-[#FCA5A5] rounded-lg p-2.5">
                {error}
              </p>
            )}
            {successMsg && (
              <p className="text-xs text-[#556139] bg-[#F4F6EE] border border-[#CBD3B8] rounded-lg p-2.5">
                {successMsg}
              </p>
            )}

            <GlassButton
              type="submit"
              variant="primary"
              disabled={!confirmHumanApproval || !githubStatus?.connected || submitting}
            >
              <GitPullRequest className="w-3.5 h-3.5" />
              <span>{submitting ? 'Opening Pull Request...' : 'Open Pull Request'}</span>
            </GlassButton>
          </form>
        )}
      </section>

      {/* Persisted Pull Requests History */}
      <section className="space-y-3">
        <h2 className="font-display text-sm font-semibold text-[#25251F]">
          Opened Pull Requests ({pullRequests.length})
        </h2>
        {pullRequests.length === 0 ? (
          <EmptyState
            icon={<GitPullRequest className="w-5 h-5" />}
            title="No Pull Requests opened yet"
            description="When you send an approved fix to GitHub, a link to the Pull Request will appear here."
          />
        ) : (
          <div className="soft-3d-card rounded-xl divide-y divide-[#EFECE2]">
            {pullRequests.map((pr) => (
              <div key={pr.id} className="p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div className="space-y-0.5 min-w-0">
                  <div className="flex flex-wrap items-center gap-2 text-xs">
                    <span className="font-mono font-semibold text-[#8B7521]">#{pr.prNumber}</span>
                    <span className="text-[#C8C5B8]">·</span>
                    <StatusText status={pr.status} />
                    <span className="text-[#C8C5B8]">·</span>
                    <span className="font-mono text-[#5C5B52]">{pr.repoFullName}</span>
                    <span className="text-[#C8C5B8]">·</span>
                    <span className="text-[#6F6E64]">{formatTimestamp(pr.createdAt)}</span>
                  </div>
                  <p className="text-[13px] font-semibold text-[#25251F] truncate">{pr.title}</p>
                  <p className="text-[11px] text-[#6F6E64] font-mono truncate">
                    {pr.branchName} → {pr.baseBranch} · Approved by {pr.humanApprovedBy}
                  </p>
                </div>

                <a
                  href={pr.prUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="btn-glass-frost inline-flex items-center gap-1.5 h-8 px-3 rounded-lg text-xs font-medium whitespace-nowrap shrink-0"
                >
                  <span>View on GitHub</span>
                  <ExternalLink className="w-3.5 h-3.5" />
                </a>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
