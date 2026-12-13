import React, { useEffect, useState } from 'react';
import {
  Check,
  CheckCircle2,
  Copy,
  KeyRound,
  Shield,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { apiFetch } from '../lib/api';
import {
  loadProtectionPolicyAndEvents,
  recordSandboxProtectionEvent,
  saveProtectionPolicyInFirestore,
} from '../lib/firestoreStore';
import type { Project, ProtectionEvent, ProtectionPolicy } from '../types';

interface ProtectViewProps {
  projects: Project[];
  onConnectProject: () => void;
  onDataChanged: () => void;
}

export function ProtectView({
  projects,
  onConnectProject,
  onDataChanged,
}: ProtectViewProps) {
  const { firebaseUser } = useAuth();
  const [selectedProjectId, setSelectedProjectId] = useState<string>(
    projects[0]?.id ?? '',
  );
  const [policy, setPolicy] = useState<ProtectionPolicy | null>(null);
  const [events, setEvents] = useState<ProtectionEvent[]>([]);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [saveMsg, setSaveMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [newGuardKey, setNewGuardKey] = useState<string | null>(null);
  const [issuingKey, setIssuingKey] = useState(false);
  const [copiedKey, setCopiedKey] = useState(false);
  const [copiedSnippet, setCopiedSnippet] = useState(false);
  const [testPayload, setTestPayload] = useState('');
  const [evaluating, setEvaluating] = useState(false);
  const [evalResult, setEvalResult] = useState<{
    decision: 'allowed' | 'blocked' | 'redacted';
    ruleTriggered: string | null;
    sanitizedText: string;
    reasons: string[];
    estimatedTokens: number;
  } | null>(null);

  useEffect(() => {
    if (projects.length > 0 && !projects.some((p) => p.id === selectedProjectId)) {
      setSelectedProjectId(projects[0].id);
    } else if (projects.length === 0) {
      setSelectedProjectId('');
    }
  }, [projects, selectedProjectId]);

  useEffect(() => {
    if (!selectedProjectId || !firebaseUser) {
      setPolicy(null);
      setEvents([]);
      return;
    }
    let cancelled = false;
    setLoading(true);
    setError(null);
    setNewGuardKey(null);
    setEvalResult(null);

    loadProtectionPolicyAndEvents(firebaseUser.uid, selectedProjectId)
      .then((res) => {
        if (cancelled) return;
        setPolicy(res.policy);
        setEvents(res.events);
      })
      .catch((err: unknown) => {
        if (cancelled) return;
        setError(
          err instanceof Error
            ? err.message
            : 'Unable to load protection settings.',
        );
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });

    return () => {
      cancelled = true;
    };
  }, [selectedProjectId, firebaseUser]);

  if (projects.length === 0) {
    return (
      <div className="glass-card rounded-2xl p-10 text-center">
        <Shield
          className="mx-auto h-8 w-8 text-[var(--sea-green-dark)]"
          aria-hidden="true"
        />
        <h2 className="mt-4 font-display text-xl font-semibold text-[var(--text-primary)]">
          API & AI protection requires a project
        </h2>
        <p className="mx-auto mt-2 max-w-md text-sm text-[var(--text-secondary)]">
          Connect a website, API, or repository first to configure runtime
          guardrails, issue a protection key, and inspect real traffic events.
        </p>
        <button
          type="button"
          onClick={onConnectProject}
          className="glass-btn-primary mt-6 rounded-lg px-5 py-2.5 text-sm font-semibold cursor-pointer"
        >
          Connect project
        </button>
      </div>
    );
  }

  const handleSavePolicy = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedProjectId || !policy || !firebaseUser) return;
    setSaving(true);
    setSaveMsg(null);
    setError(null);
    try {
      const updated = await saveProtectionPolicyInFirestore(
        firebaseUser.uid,
        selectedProjectId,
        {
          blockPromptInjection: policy.blockPromptInjection,
          redactPii: policy.redactPii,
          blockSecretLeakage: policy.blockSecretLeakage,
          maxPayloadChars: policy.maxPayloadChars,
          rateLimitPerMin: policy.rateLimitPerMin,
          monthlyAiBudgetUsd: policy.monthlyAiBudgetUsd,
          allowedOrigins: policy.allowedOrigins,
        },
      );
      setPolicy(updated);
      setSaveMsg('Protection policy saved.');
      onDataChanged();
    } catch (err: unknown) {
      setError(
        err instanceof Error ? err.message : 'Failed to save protection policy.',
      );
    } finally {
      setSaving(false);
    }
  };

  const handleIssueKey = async () => {
    if (!selectedProjectId || !firebaseUser || !policy) return;
    setIssuingKey(true);
    setError(null);
    try {
      const res = await apiFetch<{ guardKey: string; guardKeyPrefix: string }>(
        '/api/protect/guard-key',
        {
          method: 'POST',
          body: JSON.stringify({
            projectId: selectedProjectId,
            rules: {
              blockPromptInjection: policy.blockPromptInjection,
              redactPii: policy.redactPii,
              blockSecretLeakage: policy.blockSecretLeakage,
              maxPayloadChars: policy.maxPayloadChars,
              rateLimitPerMin: policy.rateLimitPerMin,
              monthlyAiBudgetUsd: policy.monthlyAiBudgetUsd,
              allowedOrigins: policy.allowedOrigins,
            },
          }),
        },
      );
      setNewGuardKey(res.guardKey);
      const updated = await saveProtectionPolicyInFirestore(
        firebaseUser.uid,
        selectedProjectId,
        {
          blockPromptInjection: policy.blockPromptInjection,
          redactPii: policy.redactPii,
          blockSecretLeakage: policy.blockSecretLeakage,
          maxPayloadChars: policy.maxPayloadChars,
          rateLimitPerMin: policy.rateLimitPerMin,
          monthlyAiBudgetUsd: policy.monthlyAiBudgetUsd,
          allowedOrigins: policy.allowedOrigins,
        },
        res.guardKeyPrefix,
      );
      setPolicy(updated);
      onDataChanged();
    } catch (err: unknown) {
      setError(
        err instanceof Error ? err.message : 'Could not issue protection key.',
      );
    } finally {
      setIssuingKey(false);
    }
  };

  const handleEvaluate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedProjectId || !testPayload.trim() || !firebaseUser || !policy)
      return;
    setEvaluating(true);
    setError(null);
    try {
      const res = await apiFetch<{
        evaluation: {
          decision: 'allowed' | 'blocked' | 'redacted';
          ruleTriggered: string | null;
          sanitizedText: string;
          reasons: string[];
          estimatedTokens: number;
        };
        event: {
          payloadPreview: string;
          estimatedTokens: number;
        };
      }>('/api/protect/evaluate', {
        method: 'POST',
        body: JSON.stringify({
          projectId: selectedProjectId,
          payload: testPayload,
          rules: {
            blockPromptInjection: policy.blockPromptInjection,
            redactPii: policy.redactPii,
            blockSecretLeakage: policy.blockSecretLeakage,
            maxPayloadChars: policy.maxPayloadChars,
            rateLimitPerMin: policy.rateLimitPerMin,
            monthlyAiBudgetUsd: policy.monthlyAiBudgetUsd,
            allowedOrigins: policy.allowedOrigins,
          },
        }),
      });

      const savedEvent = await recordSandboxProtectionEvent(
        firebaseUser.uid,
        selectedProjectId,
        {
          decision: res.evaluation.decision,
          ruleTriggered: res.evaluation.ruleTriggered ?? '',
          payloadPreview: res.event.payloadPreview,
          estimatedTokens: res.evaluation.estimatedTokens,
        },
      );
      setEvalResult(res.evaluation);
      setEvents((prev) => [savedEvent, ...prev].slice(0, 30));
      onDataChanged();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Evaluation failed.');
    } finally {
      setEvaluating(false);
    }
  };

  const middlewareSnippet = `const guardRes = await fetch("${window.location.origin}/api/v1/guard", {\n  method: "POST",\n  headers: {\n    "Content-Type": "application/json",\n    "x-hackera-key": process.env.HACKERA_GUARD_KEY,\n  },\n  body: JSON.stringify({ payload: userPrompt }),\n});\nconst guard = await guardRes.json();\nif (!guard.allowed) throw new Error("Blocked by HACKERA policy");`;

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <p className="text-sm text-[var(--text-secondary)]">
          Enforce runtime rules before user prompts or API payloads reach your models.
        </p>
        <div className="flex items-center gap-2 shrink-0">
          <label
            htmlFor="protect-project-select"
            className="text-xs font-medium text-[var(--text-secondary)] whitespace-nowrap"
          >
            Project
          </label>
          <select
            id="protect-project-select"
            value={selectedProjectId}
            onChange={(e) => setSelectedProjectId(e.target.value)}
            className="min-h-[40px] w-full sm:w-56 rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] px-3 py-2 text-sm text-[var(--text-primary)] focus:border-[var(--sea-green-dark)] focus:outline-none"
          >
            {projects.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name}
              </option>
            ))}
          </select>
        </div>
      </div>

      {error && (
        <div
          role="alert"
          className="rounded-xl border border-[var(--danger)]/35 bg-[var(--danger)]/5 px-4 py-3 text-xs text-[var(--danger)] break-words"
        >
          {error}
        </div>
      )}

      {loading || !policy ? (
        <div className="glass-card rounded-xl p-6 text-sm text-[var(--text-secondary)]">
          Loading protection policy…
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
          <form
            onSubmit={handleSavePolicy}
            className="glass-card min-w-0 rounded-xl p-4 sm:p-5 lg:col-span-5 space-y-4"
          >
            <div className="border-b border-[var(--border)] pb-4">
              <h3 className="font-display text-base font-semibold text-[var(--text-primary)]">
                Runtime Policy Rules
              </h3>
              <p className="mt-0.5 text-xs text-[var(--text-secondary)]">
                Controls active checks on{' '}
                <code className="font-mono text-xs">/api/v1/guard</code>.
              </p>
            </div>

            <div className="space-y-3.5">
              <label className="glass-sage flex items-start gap-3 rounded-lg p-3.5 cursor-pointer">
                <input
                  type="checkbox"
                  checked={policy.blockPromptInjection}
                  onChange={(e) =>
                    setPolicy({
                      ...policy,
                      blockPromptInjection: e.target.checked,
                    })
                  }
                  className="mt-0.5 h-4 w-4 accent-[var(--sea-green-deep)]"
                />
                <div>
                  <span className="block text-sm font-medium text-[var(--text-primary)]">
                    Block prompt injection
                  </span>
                  <span className="block text-xs text-[var(--text-secondary)]">
                    Rejects system-prompt overrides, jailbreak instructions, and
                    delimiter smuggling.
                  </span>
                </div>
              </label>

              <label className="glass-sage flex items-start gap-3 rounded-lg p-3.5 cursor-pointer">
                <input
                  type="checkbox"
                  checked={policy.blockSecretLeakage}
                  onChange={(e) =>
                    setPolicy({
                      ...policy,
                      blockSecretLeakage: e.target.checked,
                    })
                  }
                  className="mt-0.5 h-4 w-4 accent-[var(--sea-green-deep)]"
                />
                <div>
                  <span className="block text-sm font-medium text-[var(--text-primary)]">
                    Block leaked API keys & secrets
                  </span>
                  <span className="block text-xs text-[var(--text-secondary)]">
                    Blocks AWS, Stripe, Google, GitHub, and private key patterns
                    in payloads.
                  </span>
                </div>
              </label>

              <label className="glass-sage flex items-start gap-3 rounded-lg p-3.5 cursor-pointer">
                <input
                  type="checkbox"
                  checked={policy.redactPii}
                  onChange={(e) =>
                    setPolicy({ ...policy, redactPii: e.target.checked })
                  }
                  className="mt-0.5 h-4 w-4 accent-[var(--sea-green-deep)]"
                />
                <div>
                  <span className="block text-sm font-medium text-[var(--text-primary)]">
                    Redact personal data (PII)
                  </span>
                  <span className="block text-xs text-[var(--text-secondary)]">
                    Masks email addresses and phone numbers before prompts reach
                    models.
                  </span>
                </div>
              </label>
            </div>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div>
                <label
                  htmlFor="max-payload-chars"
                  className="block text-xs font-medium text-[var(--text-secondary)] mb-1"
                >
                  Max payload characters
                </label>
                <input
                  id="max-payload-chars"
                  type="number"
                  min={256}
                  max={100000}
                  value={policy.maxPayloadChars}
                  onChange={(e) =>
                    setPolicy({
                      ...policy,
                      maxPayloadChars: Number(e.target.value) || 16000,
                    })
                  }
                  className="min-h-[40px] w-full rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] px-3 py-2 text-sm tabular-nums text-[var(--text-primary)]"
                />
              </div>
              <div>
                <label
                  htmlFor="rate-limit-min"
                  className="block text-xs font-medium text-[var(--text-secondary)] mb-1"
                >
                  Rate limit / min
                </label>
                <input
                  id="rate-limit-min"
                  type="number"
                  min={1}
                  max={10000}
                  value={policy.rateLimitPerMin}
                  onChange={(e) =>
                    setPolicy({
                      ...policy,
                      rateLimitPerMin: Number(e.target.value) || 60,
                    })
                  }
                  className="min-h-[40px] w-full rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] px-3 py-2 text-sm tabular-nums text-[var(--text-primary)]"
                />
              </div>
            </div>

            <div>
              <label
                htmlFor="allowed-origins"
                className="block text-xs font-medium text-[var(--text-secondary)] mb-1"
              >
                Allowed origins (comma-separated, optional)
              </label>
              <input
                id="allowed-origins"
                type="text"
                value={policy.allowedOrigins}
                onChange={(e) =>
                  setPolicy({ ...policy, allowedOrigins: e.target.value })
                }
                placeholder="https://app.example.com"
                className="min-h-[40px] w-full rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] px-3 py-2 text-xs text-[var(--text-primary)] placeholder:text-[var(--text-muted)]"
              />
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 pt-2">
              <span className="text-xs text-[var(--success)]">{saveMsg}</span>
              <button
                type="submit"
                disabled={saving}
                className="glass-btn-primary min-h-[40px] w-full sm:w-auto rounded-lg px-4 py-2 text-xs font-semibold disabled:opacity-60 whitespace-nowrap cursor-pointer"
              >
                {saving ? 'Saving…' : 'Save rules'}
              </button>
            </div>
          </form>

          <div className="min-w-0 space-y-5 lg:col-span-7">
            <div className="glass-card min-w-0 rounded-xl p-4 sm:p-5 space-y-4">
              <div className="flex items-center justify-between gap-4">
                <div>
                  <h3 className="font-display text-base font-semibold text-[var(--text-primary)]">
                    Live Endpoint Key
                  </h3>
                  <p className="mt-0.5 text-xs text-[var(--text-secondary)]">
                    {policy.guardKeyPrefix
                      ? `Active key prefix: ${policy.guardKeyPrefix}`
                      : 'No live protection key issued yet.'}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={handleIssueKey}
                  disabled={issuingKey}
                  className="glass-btn-secondary inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-medium disabled:opacity-60 whitespace-nowrap cursor-pointer"
                >
                  <KeyRound className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>{policy.guardKeyPrefix ? 'Rotate key' : 'Issue key'}</span>
                </button>
              </div>

              {newGuardKey && (
                <div className="rounded-lg border border-[var(--success)]/35 bg-[var(--sea-green-soft)]/45 p-3.5">
                  <p className="text-xs font-medium text-[var(--success)]">
                    Copy this key now — HACKERA only stores a cryptographic hash
                    and will not display it again.
                  </p>
                  <div className="mt-2 flex items-center justify-between gap-2">
                    <code className="font-mono text-xs text-[var(--text-primary)] break-all">
                      {newGuardKey}
                    </code>
                    <button
                      type="button"
                      onClick={() => {
                        navigator.clipboard.writeText(newGuardKey);
                        setCopiedKey(true);
                        setTimeout(() => setCopiedKey(false), 1800);
                      }}
                      className="rounded px-2 py-1 text-xs font-medium text-[var(--sea-green-deep)] hover:bg-[var(--surface)] whitespace-nowrap cursor-pointer"
                    >
                      {copiedKey ? 'Copied' : 'Copy'}
                    </button>
                  </div>
                </div>
              )}

              <div>
                <div className="flex items-center justify-between mb-1.5">
                  <span className="text-xs font-medium text-[var(--text-secondary)]">
                    Server middleware snippet
                  </span>
                  <button
                    type="button"
                    onClick={() => {
                      navigator.clipboard.writeText(middlewareSnippet);
                      setCopiedSnippet(true);
                      setTimeout(() => setCopiedSnippet(false), 1800);
                    }}
                    className="inline-flex items-center gap-1 text-xs font-medium text-[var(--sea-green-dark)] hover:text-[var(--text-primary)] cursor-pointer"
                  >
                    {copiedSnippet ? (
                      <>
                        <Check className="h-3.5 w-3.5" />
                        <span>Copied</span>
                      </>
                    ) : (
                      <>
                        <Copy className="h-3.5 w-3.5" />
                        <span>Copy</span>
                      </>
                    )}
                  </button>
                </div>
                <pre className="max-w-full overflow-x-auto rounded-lg border border-[var(--border)] bg-[var(--surface-secondary)]/55 p-3 font-mono text-xs text-[var(--text-primary)]">
                  <code>{middlewareSnippet}</code>
                </pre>
              </div>
            </div>

            <form
              onSubmit={handleEvaluate}
              className="glass-card min-w-0 rounded-xl p-4 sm:p-5 space-y-4"
            >
              <div>
                <h3 className="font-display text-base font-semibold text-[var(--text-primary)]">
                  Evaluate a Payload Against Your Policy
                </h3>
                <p className="mt-0.5 text-xs text-[var(--text-secondary)]">
                  Runs active policy rules and records an auditable event.
                </p>
              </div>

              <textarea
                rows={3}
                value={testPayload}
                onChange={(e) => setTestPayload(e.target.value)}
                placeholder="Paste a sample prompt or API JSON payload to evaluate…"
                className="w-full rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] p-3 font-mono text-xs text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:border-[var(--sea-green-dark)] focus:outline-none"
              />

              <div className="flex items-center justify-end">
                <button
                  type="submit"
                  disabled={evaluating || !testPayload.trim()}
                  className="glass-btn-primary min-h-[40px] w-full sm:w-auto rounded-lg px-4 py-2 text-xs font-semibold disabled:opacity-50 whitespace-nowrap cursor-pointer"
                >
                  {evaluating ? 'Evaluating…' : 'Test against policy'}
                </button>
              </div>

              {evalResult && (
                <div
                  className={`min-w-0 rounded-lg border p-3.5 text-xs ${
                    evalResult.decision === 'blocked'
                      ? 'border-[var(--danger)]/35 bg-[var(--danger)]/5'
                      : evalResult.decision === 'redacted'
                        ? 'border-[var(--warning)]/35 bg-[var(--warning)]/5'
                        : 'border-[var(--success)]/35 bg-[var(--sea-green-soft)]/50'
                  }`}
                >
                  <div className="flex flex-wrap items-center gap-2 font-semibold">
                    {evalResult.decision === 'blocked' ? (
                      <ShieldAlert className="h-4 w-4 text-[var(--danger)]" />
                    ) : evalResult.decision === 'redacted' ? (
                      <ShieldCheck className="h-4 w-4 text-[var(--warning)]" />
                    ) : (
                      <CheckCircle2 className="h-4 w-4 text-[var(--success)]" />
                    )}
                    <span className="capitalize">
                      Decision: {evalResult.decision}
                    </span>
                    <span className="text-[var(--text-muted)] font-normal">
                      · ~{evalResult.estimatedTokens} tokens
                    </span>
                  </div>
                  {evalResult.reasons.length > 0 && (
                    <ul className="mt-1.5 space-y-0.5 text-[var(--text-secondary)]">
                      {evalResult.reasons.map((r, i) => (
                        <li key={i}>{r}</li>
                      ))}
                    </ul>
                  )}
                  {evalResult.decision !== 'blocked' && (
                    <pre className="mt-2 max-w-full overflow-x-auto rounded border border-[var(--border)] bg-[var(--surface)] p-2 font-mono text-[11px] text-[var(--text-primary)]">
                      {evalResult.sanitizedText}
                    </pre>
                  )}
                </div>
              )}
            </form>

            <div className="glass-card min-w-0 rounded-xl p-4 sm:p-5">
              <h3 className="font-display text-base font-semibold text-[var(--text-primary)]">
                Recorded Guard Events
              </h3>
              <p className="mt-0.5 text-xs text-[var(--text-secondary)]">
                Recent policy evaluations and live API guard requests.
              </p>

              {events.length === 0 ? (
                <div className="mt-4 rounded-lg border border-dashed border-[var(--border-strong)] bg-[var(--surface-secondary)]/45 p-6 text-center text-sm text-[var(--text-secondary)]">
                  No guard events recorded for this project yet. Run a policy
                  evaluation above or connect your app to{' '}
                  <code className="font-mono text-xs">/api/v1/guard</code>.
                </div>
              ) : (
                <>
                  {/* Mobile cards */}
                  <ul className="mt-3 divide-y divide-[var(--border)] sm:hidden">
                    {events.map((ev) => (
                      <li key={ev.id} className="py-2.5 text-xs space-y-1">
                        <div className="flex items-center justify-between gap-2">
                          <span
                            className={`font-semibold capitalize ${
                              ev.decision === 'blocked'
                                ? 'text-[var(--danger)]'
                                : ev.decision === 'redacted'
                                  ? 'text-[var(--warning)]'
                                  : 'text-[var(--success)]'
                            }`}
                          >
                            {ev.decision} ·{' '}
                            {ev.source === 'live_guard_api' ? 'Live API' : 'Sandbox'}
                          </span>
                          <span className="tabular-nums text-[var(--text-muted)]">
                            {new Date(ev.createdAt).toLocaleTimeString([], {
                              hour: '2-digit',
                              minute: '2-digit',
                            })}
                          </span>
                        </div>
                        <p className="font-mono text-[11px] text-[var(--text-primary)] truncate">
                          {ev.payloadPreview}
                        </p>
                      </li>
                    ))}
                  </ul>

                  {/* Desktop table */}
                  <div className="mt-4 hidden sm:block overflow-x-auto">
                    <table className="w-full text-left text-xs">
                      <thead>
                        <tr className="border-b border-[var(--border)] text-[var(--text-secondary)]">
                          <th className="py-2 pr-3 font-medium">Decision</th>
                          <th className="py-2 pr-3 font-medium">Source</th>
                          <th className="py-2 pr-3 font-medium">Preview</th>
                          <th className="py-2 text-right font-medium">Time</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[var(--border)]">
                        {events.map((ev) => (
                          <tr key={ev.id}>
                            <td
                              className={`py-2.5 pr-3 font-medium capitalize ${
                                ev.decision === 'blocked'
                                  ? 'text-[var(--danger)]'
                                  : ev.decision === 'redacted'
                                    ? 'text-[var(--warning)]'
                                    : 'text-[var(--success)]'
                              }`}
                            >
                              {ev.decision}
                            </td>
                            <td className="py-2.5 pr-3 text-[var(--text-secondary)]">
                              {ev.source === 'live_guard_api'
                                ? 'Live API'
                                : 'Sandbox'}
                            </td>
                            <td className="py-2.5 pr-3 font-mono text-[var(--text-primary)] max-w-[200px] truncate">
                              {ev.payloadPreview}
                            </td>
                            <td className="py-2.5 text-right tabular-nums text-[var(--text-muted)] whitespace-nowrap">
                              {new Date(ev.createdAt).toLocaleTimeString([], {
                                hour: '2-digit',
                                minute: '2-digit',
                              })}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
