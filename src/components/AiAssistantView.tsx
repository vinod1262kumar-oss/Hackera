import { useEffect, useMemo, useState } from 'react';
import { Check, CheckCircle2, FileWarning, GitPullRequest, ShieldCheck, Sparkles, XCircle } from 'lucide-react';
import { generateAiPatch, verifyPatch, type ExplainPatchResponse, type VerifyPatchResponse } from '../services/api';
import {
  saveAiPatchOnFinding,
  saveVerificationOnFinding,
  updateFindingStatus,
} from '../services/firestoreService';
import type { FindingRecord, NavSection, ProjectRecord } from '../types';
import { EmptyState, GlassButton, SeverityText, StatusText } from './ui';

interface AiAssistantViewProps {
  uid: string;
  projects: ProjectRecord[];
  findings: FindingRecord[];
  selectedFindingId: string | null;
  onSelectFindingId: (id: string | null) => void;
  fileSnapshots: Record<string, string>;
  onWorkspaceChanged: () => Promise<void>;
  onNavigate: (section: NavSection) => void;
}

export function AiAssistantView({
  uid,
  projects,
  findings,
  selectedFindingId,
  onSelectFindingId,
  fileSnapshots,
  onWorkspaceChanged,
  onNavigate,
}: AiAssistantViewProps) {
  const actionableFindings = useMemo(
    () => findings.filter((f) => f.status !== 'dismissed'),
    [findings],
  );

  const selectedFinding = useMemo(
    () => actionableFindings.find((f) => f.id === selectedFindingId) || actionableFindings[0] || null,
    [actionableFindings, selectedFindingId],
  );

  const parentProject = useMemo(
    () => projects.find((p) => p.id === selectedFinding?.projectId) || null,
    [projects, selectedFinding],
  );

  const [sourceCodeInput, setSourceCodeInput] = useState('');
  const [aiPatch, setAiPatch] = useState<ExplainPatchResponse | null>(null);
  const [patchedCodeDraft, setPatchedCodeDraft] = useState('');
  const [verification, setVerification] = useState<VerifyPatchResponse | null>(null);
  const [humanApproved, setHumanApproved] = useState(false);

  const [generating, setGenerating] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [savingStatus, setSavingStatus] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    if (!selectedFinding) return;
    setError(null);
    setNotice(null);
    setHumanApproved(selectedFinding.status === 'approved');
    setVerification(null);

    const snapshot = fileSnapshots[selectedFinding.filePath] || '';
    setSourceCodeInput(snapshot);
    setPatchedCodeDraft(selectedFinding.patchedCode || '');

    if (selectedFinding.aiExplanation || selectedFinding.suggestedPatch) {
      setAiPatch({
        explanation: selectedFinding.aiExplanation || '',
        attackScenario: '',
        remediationSteps: [],
        unifiedDiff: selectedFinding.suggestedPatch || '',
        patchedCode: selectedFinding.patchedCode || '',
        regressionRisks: '',
      });
    } else {
      setAiPatch(null);
    }
  }, [selectedFinding, fileSnapshots]);

  const handleGenerateAiPatch = async () => {
    if (!selectedFinding) return;
    setError(null);
    setNotice(null);
    setGenerating(true);
    try {
      const result = await generateAiPatch({
        finding: selectedFinding,
        fileContent: sourceCodeInput || undefined,
        repoFullName: parentProject?.sourceType === 'github' ? parentProject.repoFullName : undefined,
        branch: parentProject?.defaultBranch,
      });
      setAiPatch(result);
      setPatchedCodeDraft(result.patchedCode);
      setVerification(null);
      setHumanApproved(false);

      if (selectedFinding.status !== 'resolved' && selectedFinding.status !== 'dismissed') {
        await saveAiPatchOnFinding(uid, selectedFinding.id, {
          aiExplanation: result.explanation,
          suggestedPatch: result.unifiedDiff,
          patchedCode: result.patchedCode,
        });
        await onWorkspaceChanged();
      }
      setNotice('Fix created! Next, click "Test Fix" below to check that it solves the issue safely.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to generate AI fix.');
    } finally {
      setGenerating(false);
    }
  };

  const handleRunVerification = async () => {
    if (!selectedFinding) return;
    const original = sourceCodeInput || selectedFinding.snippet;
    const candidate = patchedCodeDraft.trim();
    if (!original || !candidate) {
      setError('Both original code and updated code are needed to test the fix.');
      return;
    }

    setError(null);
    setNotice(null);
    setVerifying(true);
    try {
      const res = await verifyPatch({
        filePath: selectedFinding.filePath,
        originalCode: original,
        patchedCode: candidate,
        targetRuleId: selectedFinding.ruleId,
        findingTitle: selectedFinding.title,
        unifiedDiff: aiPatch?.unifiedDiff,
      });
      setVerification(res);
      await saveVerificationOnFinding(uid, selectedFinding.id, {
        passed: res.passed,
        notes: res.aiSummary || res.checks.map((c) => `${c.name}: ${c.passed ? 'PASS' : 'FAIL'}`).join(' | '),
      });
      await onWorkspaceChanged();
      setNotice(
        res.passed
          ? 'All checks passed! You can now check the box below and approve the fix.'
          : 'Checks found an issue in the edited fix. Review the notes below.',
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Testing failed.');
    } finally {
      setVerifying(false);
    }
  };

  const handleApprovePatch = async () => {
    if (!selectedFinding || !humanApproved) return;
    setError(null);
    setSavingStatus(true);
    try {
      await updateFindingStatus(
        uid,
        selectedFinding.id,
        'approved',
        `Approved fix for ${selectedFinding.filePath}`,
      );
      await onWorkspaceChanged();
      setNotice('Fix approved! If this is a GitHub project, you can now open a Pull Request.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to approve fix.');
    } finally {
      setSavingStatus(false);
    }
  };

  const handleResolveOrDismiss = async (status: 'resolved' | 'dismissed') => {
    if (!selectedFinding) return;
    setError(null);
    setSavingStatus(true);
    try {
      await updateFindingStatus(uid, selectedFinding.id, status, `Marked finding as ${status}`);
      await onWorkspaceChanged();
      setNotice(status === 'resolved' ? 'Marked as fixed.' : 'Issue ignored.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to update issue status.');
    } finally {
      setSavingStatus(false);
    }
  };

  if (actionableFindings.length === 0) {
    return (
      <EmptyState
        icon={<Sparkles className="w-5 h-5" />}
        title="No issues waiting to be fixed"
        description="Run a scan in Security Scanner first. Any issues found will appear here so you can create and test fixes."
        action={
          <GlassButton variant="primary" onClick={() => onNavigate('scanner')}>
            <span>Go to Security Scanner</span>
          </GlassButton>
        }
      />
    );
  }

  return (
    <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
      {/* Left Issues List */}
      <aside className="xl:col-span-4 soft-3d-card rounded-xl overflow-hidden flex flex-col max-h-[78vh]">
        <div className="px-4 py-3 border-b border-[#E6E4DA]">
          <h2 className="font-display text-sm font-semibold text-[#25251F]">
            Pick an Issue to Fix ({actionableFindings.length})
          </h2>
        </div>
        <div className="divide-y divide-[#EFECE2] overflow-y-auto flex-1">
          {actionableFindings.map((item) => {
            const active = selectedFinding?.id === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => onSelectFindingId(item.id)}
                className={`w-full text-left px-4 py-3 transition-colors cursor-pointer space-y-0.5 ${
                  active ? 'bg-[#FAF9F4]' : 'hover:bg-[#FAF9F4]/60'
                }`}
              >
                <div className="flex items-center justify-between gap-2 text-xs">
                  <SeverityText severity={item.severity} />
                  <StatusText status={item.status} />
                </div>
                <p className="text-xs font-semibold text-[#25251F] line-clamp-2">{item.title}</p>
                <p className="font-mono text-[11px] text-[#6F6E64] truncate">
                  {item.filePath}:{item.lineNumber}
                </p>
              </button>
            );
          })}
        </div>
      </aside>

      {/* Right Step-by-Step Fix Workbench */}
      {selectedFinding && (
        <section className="xl:col-span-8 space-y-4">
          {/* Step 1: Understand Issue & Generate Fix */}
          <div className="glass-card rounded-xl p-5 space-y-3">
            <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3">
              <div className="space-y-1">
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <span className="font-mono font-semibold text-[#8B7521]">Step 1</span>
                  <span className="text-[#C8C5B8]">·</span>
                  <SeverityText severity={selectedFinding.severity} />
                  <span className="text-[#C8C5B8]">·</span>
                  <span className="font-mono text-[#5C5B52]">{selectedFinding.cwe}</span>
                  <span className="text-[#C8C5B8]">·</span>
                  <StatusText status={selectedFinding.status} />
                </div>
                <h1 className="font-display text-base font-semibold text-[#25251F]">{selectedFinding.title}</h1>
                <p className="font-mono text-[11px] text-[#6F6E64]">
                  {selectedFinding.filePath}:{selectedFinding.lineNumber}
                </p>
              </div>

              <div className="flex items-center shrink-0">
                <GlassButton
                  variant="primary"
                  size="sm"
                  onClick={handleGenerateAiPatch}
                  disabled={generating || selectedFinding.status === 'resolved'}
                >
                  <Sparkles className="w-3.5 h-3.5" />
                  <span>{generating ? 'Writing Fix...' : 'Generate AI Fix'}</span>
                </GlassButton>
              </div>
            </div>

            <p className="text-xs text-[#5C5B52] leading-relaxed">{selectedFinding.description}</p>

            {!sourceCodeInput && parentProject?.sourceType !== 'github' && (
              <div className="space-y-1 pt-1">
                <label htmlFor="manual-source" className="block text-xs font-medium text-[#8B7521]">
                  Paste the file code here (needed if this issue came from an earlier session):
                </label>
                <textarea
                  id="manual-source"
                  rows={4}
                  value={sourceCodeInput}
                  onChange={(e) => setSourceCodeInput(e.target.value)}
                  placeholder="Paste the file source code here so AI can write an exact fix..."
                  className="w-full bg-white border border-[#E6E4DA] rounded-lg p-3 font-mono text-xs text-[#25251F] focus:outline-none focus:border-[#B6A34A]"
                />
              </div>
            )}

            {error && (
              <p role="alert" className="text-xs text-[#991B1B] bg-[#FEF2F2] border border-[#FCA5A5] rounded-lg p-2.5">
                {error}
              </p>
            )}
            {notice && (
              <p className="text-xs text-[#556139] bg-[#F4F6EE] border border-[#CBD3B8] rounded-lg p-2.5">
                {notice}
              </p>
            )}
          </div>

          {/* Step 2: Review & Edit Suggested Fix */}
          {aiPatch && (
            <div className="soft-3d-card rounded-xl p-5 space-y-4">
              <div className="space-y-1.5">
                <h2 className="font-display text-sm font-semibold text-[#25251F]">
                  Step 2 · Why this is risky &amp; how the fix works
                </h2>
                <p className="text-xs text-[#25251F] leading-relaxed">{aiPatch.explanation}</p>
                {aiPatch.attackScenario && (
                  <p className="text-xs text-[#5C5B52] leading-relaxed">
                    <span className="text-[#8B7521] font-semibold">How it could be abused: </span>
                    {aiPatch.attackScenario}
                  </p>
                )}
              </div>

              {aiPatch.unifiedDiff && (
                <div className="space-y-1">
                  <h3 className="text-xs font-medium text-[#5C5B52]">Changes Preview (Diff)</h3>
                  <pre className="bg-[#FAF9F4] border border-[#E6E4DA] rounded-lg p-3 font-mono text-xs text-[#25251F] overflow-x-auto leading-relaxed">
                    {aiPatch.unifiedDiff}
                  </pre>
                </div>
              )}

              <div className="space-y-1.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <label htmlFor="patched-code-editor" className="text-xs font-medium text-[#5C5B52]">
                    Updated File (you can edit before testing)
                  </label>
                  <GlassButton variant="olive" size="sm" onClick={handleRunVerification} disabled={verifying}>
                    <ShieldCheck className="w-3.5 h-3.5" />
                    <span>{verifying ? 'Testing...' : 'Test Fix'}</span>
                  </GlassButton>
                </div>
                <textarea
                  id="patched-code-editor"
                  rows={8}
                  spellCheck={false}
                  value={patchedCodeDraft}
                  onChange={(e) => {
                    setPatchedCodeDraft(e.target.value);
                    setVerification(null);
                  }}
                  className="w-full bg-[#FAF9F4] border border-[#E6E4DA] rounded-lg p-3 font-mono text-xs text-[#25251F] leading-relaxed focus:outline-none focus:border-[#B6A34A]"
                />
              </div>
            </div>
          )}

          {/* Step 3: Test Results & Approve */}
          <div className="soft-3d-card rounded-xl p-5 space-y-3">
            <div className="flex items-center justify-between gap-3">
              <h2 className="font-display text-sm font-semibold text-[#25251F]">
                Step 3 · Test Results &amp; Your Approval
              </h2>
              {selectedFinding.verificationStatus && (
                <StatusText status={selectedFinding.verificationStatus} />
              )}
            </div>

            {verification ? (
              <div className="space-y-2.5">
                <div className="divide-y divide-[#EFECE2] border border-[#E6E4DA] rounded-lg">
                  {verification.checks.map((chk) => (
                    <div key={chk.name} className="px-3.5 py-2.5 flex items-start gap-2.5">
                      {chk.passed ? (
                        <CheckCircle2 className="w-4 h-4 text-[#556139] shrink-0 mt-0.5" />
                      ) : (
                        <XCircle className="w-4 h-4 text-[#B91C1C] shrink-0 mt-0.5" />
                      )}
                      <div>
                        <p className="text-xs font-semibold text-[#25251F]">{chk.name}</p>
                        <p className="text-xs text-[#5C5B52]">{chk.detail}</p>
                      </div>
                    </div>
                  ))}
                </div>
                {verification.aiSummary && (
                  <p className="text-xs text-[#5C5B52] leading-relaxed">{verification.aiSummary}</p>
                )}
              </div>
            ) : selectedFinding.verificationNotes ? (
              <p className="text-xs text-[#5C5B52]">{selectedFinding.verificationNotes}</p>
            ) : (
              <div className="flex items-center gap-2 text-xs text-[#5C5B52]">
                <FileWarning className="w-4 h-4 text-[#B6A34A] shrink-0" />
                <span>Click "Generate AI Fix" and then "Test Fix" to unlock approval.</span>
              </div>
            )}

            {selectedFinding.status !== 'resolved' && (
              <div className="pt-3 border-t border-[#EFECE2] space-y-3">
                <label className="flex items-start gap-2 text-xs text-[#25251F] cursor-pointer">
                  <input
                    type="checkbox"
                    checked={humanApproved}
                    onChange={(e) => setHumanApproved(e.target.checked)}
                    disabled={selectedFinding.verificationStatus !== 'passed' && !verification?.passed}
                    className="mt-0.5 accent-[#85865A]"
                  />
                  <span>
                    I reviewed the fix and test results, and I approve applying this change.
                  </span>
                </label>

                <div className="flex flex-wrap items-center gap-2">
                  <GlassButton
                    variant="primary"
                    size="sm"
                    disabled={!humanApproved || savingStatus || selectedFinding.status === 'approved'}
                    onClick={handleApprovePatch}
                  >
                    <Check className="w-3.5 h-3.5" />
                    <span>{selectedFinding.status === 'approved' ? 'Approved' : 'Approve Fix'}</span>
                  </GlassButton>

                  {selectedFinding.status === 'approved' && (
                    <GlassButton variant="olive" size="sm" onClick={() => onNavigate('pull-requests')}>
                      <GitPullRequest className="w-3.5 h-3.5" />
                      <span>Open Pull Request</span>
                    </GlassButton>
                  )}

                  <GlassButton
                    variant="glass"
                    size="sm"
                    disabled={savingStatus}
                    onClick={() => handleResolveOrDismiss('resolved')}
                  >
                    <span>Mark Fixed</span>
                  </GlassButton>

                  <GlassButton
                    variant="danger"
                    size="sm"
                    disabled={savingStatus}
                    onClick={() => handleResolveOrDismiss('dismissed')}
                  >
                    <span>Ignore</span>
                  </GlassButton>
                </div>
              </div>
            )}
          </div>
        </section>
      )}
    </div>
  );
}
