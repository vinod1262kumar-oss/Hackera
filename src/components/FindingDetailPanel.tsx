import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  RefreshCw,
  ShieldAlert,
  Sparkles,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { apiFetch } from '../lib/api';
import {
  updateFindingStatusInFirestore,
  verifyFindingFixLive,
} from '../lib/firestoreStore';
import type { AssetType, Finding, FindingStatus, Project } from '../types';

interface FindingDetailPanelProps {
  finding: Finding;
  project?: Project;
  assetType: AssetType;
  onFindingUpdated: (updated: Finding) => void;
}

const SEVERITY_LABELS: Record<Finding['severity'], string> = {
  critical: 'Critical priority',
  high: 'High priority',
  medium: 'Medium priority',
  low: 'Low priority',
  informational: 'Informational',
};

const SEVERITY_TEXT_COLORS: Record<Finding['severity'], string> = {
  critical: 'text-[var(--danger)]',
  high: 'text-[var(--danger)]',
  medium: 'text-[var(--warning)]',
  low: 'text-[var(--text-secondary)]',
  informational: 'text-[var(--text-muted)]',
};

const STATUS_LABELS: Record<FindingStatus, string> = {
  open: 'Open',
  in_progress: 'In progress',
  verified_resolved: 'Verified resolved',
  accepted_risk: 'Accepted risk',
};

export function FindingDetailPanel({
  finding,
  project,
  assetType,
  onFindingUpdated,
}: FindingDetailPanelProps) {
  const { firebaseUser } = useAuth();
  const [question, setQuestion] = useState('');
  const [explaining, setExplaining] = useState(false);
  const [aiNote, setAiNote] = useState<{
    plainExplanation: string;
    businessImpact: string;
    stepByStepFix: string[];
    recommendedSnippet: string;
    aiAvailable: boolean;
  } | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [verifyFeedback, setVerifyFeedback] = useState<{
    verified: boolean;
    message: string;
  } | null>(null);
  const [updatedSnippet, setUpdatedSnippet] = useState('');
  const [statusBusy, setStatusBusy] = useState(false);
  const [copied, setCopied] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);

  useEffect(() => {
    setAiNote(null);
    setVerifyFeedback(null);
    setActionError(null);
    setQuestion('');
  }, [finding.id]);

  const displaySummary = aiNote?.plainExplanation ?? finding.plainSummary;
  const displayImpact = aiNote?.businessImpact ?? finding.whyItMatters;
  const displaySteps =
    aiNote?.stepByStepFix ??
    finding.remediationGuide.split('\n').filter(Boolean);
  const displaySnippet = aiNote?.recommendedSnippet ?? finding.fixSnippet ?? '';

  const handleCopy = async () => {
    if (!displaySnippet) return;
    await navigator.clipboard.writeText(displaySnippet);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  const handleExplain = async (e: React.FormEvent) => {
    e.preventDefault();
    setExplaining(true);
    setActionError(null);
    try {
      const res = await apiFetch<{
        aiAvailable: boolean;
        plainExplanation: string;
        businessImpact: string;
        stepByStepFix: string[];
        recommendedSnippet: string;
      }>('/api/findings/explain', {
        method: 'POST',
        body: JSON.stringify({
          finding,
          question: question.trim() || undefined,
        }),
      });
      setAiNote(res);
    } catch (err: unknown) {
      setActionError(
        err instanceof Error ? err.message : 'Could not tailor explanation.',
      );
    } finally {
      setExplaining(false);
    }
  };

  const handleStatusChange = async (nextStatus: FindingStatus) => {
    if (!firebaseUser) return;
    setStatusBusy(true);
    setActionError(null);
    try {
      const updated = await updateFindingStatusInFirestore(
        firebaseUser.uid,
        finding,
        nextStatus,
      );
      onFindingUpdated(updated);
    } catch (err: unknown) {
      setActionError(
        err instanceof Error ? err.message : 'Unable to update finding status.',
      );
    } finally {
      setStatusBusy(false);
    }
  };

  const handleVerifyFix = async () => {
    if (!firebaseUser || !project) return;
    setVerifying(true);
    setActionError(null);
    setVerifyFeedback(null);
    try {
      const res = await verifyFindingFixLive(
        firebaseUser.uid,
        finding,
        project,
        assetType === 'snippet' ? updatedSnippet : undefined,
      );
      setVerifyFeedback({
        verified: res.verified,
        message: res.message,
      });
      onFindingUpdated(res.finding);
    } catch (err: unknown) {
      setActionError(
        err instanceof Error ? err.message : 'Live verification failed.',
      );
    } finally {
      setVerifying(false);
    }
  };

  return (
    <div className="glass-card min-w-0 rounded-xl">
      <div className="border-b border-[var(--border)] px-4 py-4 sm:px-5">
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
          <div className="flex flex-wrap items-center gap-2">
            <span
              className={`font-semibold ${SEVERITY_TEXT_COLORS[finding.severity]}`}
            >
              {SEVERITY_LABELS[finding.severity]}
            </span>
            {finding.disposition && (
              <>
                <span className="text-[var(--text-muted)]" aria-hidden="true">
                  ·
                </span>
                <span className="capitalize text-[var(--text-secondary)]">
                  {finding.disposition}
                </span>
              </>
            )}
            {finding.confidence && (
              <>
                <span className="text-[var(--text-muted)]" aria-hidden="true">
                  ·
                </span>
                <span className="capitalize text-[var(--text-secondary)]">
                  {finding.confidence} confidence
                </span>
              </>
            )}
            <span className="text-[var(--text-muted)]" aria-hidden="true">
              ·
            </span>
            <span className="capitalize text-[var(--text-secondary)]">
              {finding.category.replace(/_/g, ' ')}
            </span>
          </div>
          <span className="text-xs font-medium text-[var(--sea-green-dark)]">
            {STATUS_LABELS[finding.status]}
          </span>
        </div>

        <h3 className="mt-2 font-display text-base sm:text-lg font-semibold text-[var(--text-primary)] break-words">
          {finding.title}
        </h3>
        {finding.affectedLocation && (
          <p className="mt-1 font-mono text-xs text-[var(--sea-green-deep)] break-all">
            Target: {finding.affectedLocation}
          </p>
        )}
        {finding.projectName && (
          <p className="mt-0.5 text-xs text-[var(--text-secondary)] break-words">
            {finding.projectName} ({finding.projectTarget})
          </p>
        )}
      </div>

      <div className="space-y-5 p-4 sm:p-5">
        <div className="glass-sage min-w-0 rounded-xl p-3.5">
          <p className="text-xs font-medium text-[var(--sea-green-deep)]">
            Observed evidence
          </p>
          <p className="mt-1.5 font-mono text-xs leading-relaxed text-[var(--text-primary)] break-words">
            {finding.evidence}
          </p>
        </div>

        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          <div className="min-w-0">
            <h4 className="text-xs font-semibold text-[var(--text-secondary)]">
              What this means
            </h4>
            <p className="mt-1.5 text-sm leading-relaxed text-[var(--text-primary)]">
              {displaySummary}
            </p>
          </div>
          <div className="min-w-0">
            <h4 className="text-xs font-semibold text-[var(--text-secondary)]">
              Why it matters
            </h4>
            <p className="mt-1.5 text-sm leading-relaxed text-[var(--text-primary)]">
              {displayImpact}
            </p>
          </div>
        </div>

        <div>
          <h4 className="text-xs font-semibold text-[var(--text-secondary)]">
            What to do next
          </h4>
          <p className="mt-1 text-sm font-medium text-[var(--sea-green-deep)]">
            {finding.nextAction}
          </p>
          <ol className="mt-2.5 space-y-1.5 text-sm text-[var(--text-secondary)]">
            {displaySteps.map((step, i) => (
              <li key={i} className="leading-relaxed">
                {step}
              </li>
            ))}
          </ol>
        </div>

        {displaySnippet && (
          <div className="min-w-0">
            <div className="flex items-center justify-between gap-2">
              <h4 className="text-xs font-semibold text-[var(--text-secondary)]">
                Recommended configuration or code
              </h4>
              <button
                type="button"
                onClick={handleCopy}
                className="inline-flex min-h-[32px] items-center gap-1.5 rounded-md px-2.5 py-1 text-xs font-medium text-[var(--sea-green-dark)] hover:bg-[var(--surface-secondary)] cursor-pointer shrink-0"
              >
                {copied ? (
                  <>
                    <Check className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Copied</span>
                  </>
                ) : (
                  <>
                    <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Copy snippet</span>
                  </>
                )}
              </button>
            </div>
            <pre className="mt-1.5 max-w-full overflow-x-auto rounded-lg border border-[var(--border)] bg-[var(--surface-secondary)]/55 p-3 font-mono text-xs leading-relaxed text-[var(--text-primary)]">
              <code>{displaySnippet}</code>
            </pre>
          </div>
        )}

        <form onSubmit={handleExplain} className="glass-sage rounded-xl p-3.5">
          <div className="flex flex-col gap-2.5 sm:flex-row sm:items-center">
            <input
              type="text"
              value={question}
              onChange={(e) => setQuestion(e.target.value)}
              placeholder="Ask how to apply this fix in your stack (e.g. Nginx, Next.js)…"
              className="min-h-[38px] flex-1 rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] px-3 py-2 text-xs text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:border-[var(--sea-green-dark)] focus:outline-none"
            />
            <button
              type="submit"
              disabled={explaining}
              className="glass-btn-secondary inline-flex min-h-[38px] w-full sm:w-auto items-center justify-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-medium disabled:opacity-60 whitespace-nowrap cursor-pointer"
            >
              <Sparkles
                className="h-3.5 w-3.5 text-[var(--sea-green-dark)]"
                aria-hidden="true"
              />
              <span>{explaining ? 'Tailoring…' : 'Tailor guidance'}</span>
            </button>
          </div>
          {aiNote && !aiNote.aiAvailable && (
            <p className="mt-2 text-xs text-[var(--text-secondary)]">
              Managed AI advisor is not configured on this server; showing verified deterministic remediation guidance.
            </p>
          )}
        </form>

        {assetType === 'snippet' && finding.status !== 'verified_resolved' && (
          <div>
            <label
              htmlFor={`verify-snippet-${finding.id}`}
              className="block text-xs font-medium text-[var(--text-secondary)] mb-1.5"
            >
              Paste updated config or code to verify your fix
            </label>
            <textarea
              id={`verify-snippet-${finding.id}`}
              rows={4}
              value={updatedSnippet}
              onChange={(e) => setUpdatedSnippet(e.target.value)}
              placeholder="Paste the updated file or configuration here before clicking Verify Fix…"
              className="w-full rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] px-3 py-2 font-mono text-xs text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:border-[var(--sea-green-dark)] focus:outline-none"
            />
          </div>
        )}

        {verifyFeedback && (
          <div
            role="status"
            className={`flex items-start gap-2.5 rounded-lg border px-4 py-3 text-xs ${
              verifyFeedback.verified
                ? 'border-[var(--success)]/35 bg-[var(--sea-green-soft)]/50 text-[var(--success)]'
                : 'border-[var(--warning)]/35 bg-[var(--warning)]/5 text-[var(--warning)]'
            }`}
          >
            {verifyFeedback.verified ? (
              <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
            ) : (
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
            )}
            <span>{verifyFeedback.message}</span>
          </div>
        )}

        {finding.verificationNote && !verifyFeedback && (
          <p className="text-xs text-[var(--text-secondary)]">
            Verification note: {finding.verificationNote}
          </p>
        )}

        {actionError && (
          <div
            role="alert"
            className="flex items-start gap-2 rounded-lg border border-[var(--danger)]/35 bg-[var(--danger)]/5 px-3.5 py-2.5 text-xs text-[var(--danger)]"
          >
            <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
            <span>{actionError}</span>
          </div>
        )}

        <div className="flex flex-col gap-3 border-t border-[var(--border)] pt-4 sm:flex-row sm:flex-wrap sm:items-center sm:justify-between">
          <div className="flex flex-wrap items-center gap-2">
            {finding.status !== 'in_progress' &&
              finding.status !== 'verified_resolved' && (
                <button
                  type="button"
                  disabled={statusBusy}
                  onClick={() => handleStatusChange('in_progress')}
                  className="glass-btn-secondary min-h-[38px] rounded-lg px-3 py-1.5 text-xs font-medium disabled:opacity-60 whitespace-nowrap cursor-pointer"
                >
                  Mark in progress
                </button>
              )}
            {finding.status !== 'accepted_risk' &&
              finding.status !== 'verified_resolved' && (
                <button
                  type="button"
                  disabled={statusBusy}
                  onClick={() => handleStatusChange('accepted_risk')}
                  className="glass-btn-secondary min-h-[38px] rounded-lg px-3 py-1.5 text-xs font-medium text-[var(--text-secondary)] disabled:opacity-60 whitespace-nowrap cursor-pointer"
                >
                  Accept risk
                </button>
              )}
            {finding.status === 'accepted_risk' && (
              <button
                type="button"
                disabled={statusBusy}
                onClick={() => handleStatusChange('open')}
                className="glass-btn-secondary min-h-[38px] rounded-lg px-3 py-1.5 text-xs font-medium disabled:opacity-60 whitespace-nowrap cursor-pointer"
              >
                Reopen finding
              </button>
            )}
          </div>

          <button
            type="button"
            disabled={verifying || !project}
            onClick={handleVerifyFix}
            className="glass-btn-primary inline-flex min-h-[40px] w-full sm:w-auto items-center justify-center gap-2 rounded-lg px-4 py-2 text-xs font-semibold disabled:opacity-60 whitespace-nowrap cursor-pointer"
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${verifying ? 'animate-spin' : ''}`}
              aria-hidden="true"
            />
            <span>{verifying ? 'Verifying live…' : 'Verify fix'}</span>
          </button>
        </div>
      </div>
    </div>
  );
}
