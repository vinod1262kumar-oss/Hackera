import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { ArrowRight, Bot, RefreshCw, Send } from 'lucide-react';
import { apiFetch } from '../lib/api';
import type {
  Finding,
  GuideTargetTab,
  WorkspaceGuideResult,
} from '../types';

interface AiGuidePanelProps {
  projectsCount: number;
  githubConnected: boolean;
  githubAccountLogin?: string | null;
  canCreatePullRequests: boolean;
  openFindings: Finding[];
  verifiedFixesCount: number;
  guardEventsCount: number;
  activeTab: GuideTargetTab;
  onNavigateTab: (tab: GuideTargetTab) => void;
}

const PRIORITY_BADGES: Record<'now' | 'next' | 'optional', string> = {
  now: 'bg-[var(--sea-green-soft)] text-[var(--sea-green-deep)] border-[var(--sea-green)]/35',
  next: 'bg-[var(--surface)] text-[var(--text-primary)] border-[var(--border-strong)]',
  optional: 'bg-[var(--surface-secondary)] text-[var(--text-secondary)] border-[var(--border)]',
};

const GUIDE_CACHE_KEY = 'hackera_ai_guide_cache_v1';

const VALID_GUIDE_TABS = new Set<GuideTargetTab>([
  'overview',
  'agentic_auditor',
  'projects',
  'findings',
  'integrations',
  'action_center',
  'protect',
  'activity',
  'profile',
]);

function normalizeGuideResult(raw: unknown): WorkspaceGuideResult | null {
  if (!raw || typeof raw !== 'object') return null;
  const obj = raw as Record<string, unknown>;
  const rawSteps = Array.isArray(obj['whatToDoNext']) ? obj['whatToDoNext'] : [];
  const whatToDoNext = rawSteps
    .filter((item): item is Record<string, unknown> => Boolean(item && typeof item === 'object'))
    .map((item) => {
      const rawPriority = item['priority'];
      const priority: 'now' | 'next' | 'optional' =
        rawPriority === 'now' || rawPriority === 'optional' ? rawPriority : 'next';
      const rawTab = item['targetTab'];
      const targetTab: GuideTargetTab = VALID_GUIDE_TABS.has(rawTab as GuideTargetTab)
        ? (rawTab as GuideTargetTab)
        : 'overview';
      const steps = Array.isArray(item['steps'])
        ? item['steps'].filter((s): s is string => typeof s === 'string' && s.trim().length > 0)
        : [];
      return {
        title: typeof item['title'] === 'string' && item['title'] ? item['title'] : 'Next step',
        priority,
        why: typeof item['why'] === 'string' ? item['why'] : '',
        targetTab,
        actionLabel:
          typeof item['actionLabel'] === 'string' && item['actionLabel']
            ? item['actionLabel']
            : 'Open section',
        steps,
      };
    });

  if (
    typeof obj['headline'] !== 'string' &&
    typeof obj['directAnswer'] !== 'string' &&
    whatToDoNext.length === 0
  ) {
    return null;
  }

  return {
    aiAvailable: Boolean(obj['aiAvailable']),
    headline:
      typeof obj['headline'] === 'string' && obj['headline']
        ? obj['headline']
        : 'Follow these recommended next steps for your workspace.',
    directAnswer: typeof obj['directAnswer'] === 'string' ? obj['directAnswer'] : null,
    whatToDoNext,
  };
}

export function AiGuidePanel({
  projectsCount,
  githubConnected,
  githubAccountLogin,
  canCreatePullRequests,
  openFindings,
  verifiedFixesCount,
  guardEventsCount,
  activeTab,
  onNavigateTab,
}: AiGuidePanelProps) {
  const [guide, setGuide] = useState<WorkspaceGuideResult | null>(null);
  const [loading, setLoading] = useState(false);
  const [question, setQuestion] = useState('');
  const [error, setError] = useState<string | null>(null);
  const lastFetchedSignatureRef = useRef<string | null>(null);

  const safeOpenFindings = useMemo(
    () => (Array.isArray(openFindings) ? openFindings : []),
    [openFindings],
  );

  const openFindingsKey = useMemo(
    () =>
      safeOpenFindings
        .slice(0, 6)
        .map((f) => `${f.severity}:${f.title}`)
        .join('|'),
    [safeOpenFindings],
  );

  const workspaceSignature = useMemo(
    () =>
      `${projectsCount}:${githubConnected ? 1 : 0}:${canCreatePullRequests ? 1 : 0}:${verifiedFixesCount}:${guardEventsCount}:${openFindingsKey}`,
    [
      projectsCount,
      githubConnected,
      canCreatePullRequests,
      verifiedFixesCount,
      guardEventsCount,
      openFindingsKey,
    ],
  );

  const fetchGuide = useCallback(
    async (customQuestion?: string, forceRefresh = false) => {
      const trimmedQ = customQuestion?.trim();
      if (!trimmedQ && !forceRefresh) {
        try {
          const rawCached = sessionStorage.getItem(GUIDE_CACHE_KEY);
          if (rawCached) {
            const parsed = JSON.parse(rawCached) as {
              signature?: string;
              savedAt?: number;
              result?: unknown;
            };
            const cachedGuide = normalizeGuideResult(parsed.result);
            if (
              parsed.signature === workspaceSignature &&
              cachedGuide &&
              cachedGuide.whatToDoNext.length > 0 &&
              typeof parsed.savedAt === 'number' &&
              Date.now() - parsed.savedAt < 10 * 60_000
            ) {
              setGuide(cachedGuide);
              lastFetchedSignatureRef.current = workspaceSignature;
              return;
            }
          }
        } catch {
          try {
            sessionStorage.removeItem(GUIDE_CACHE_KEY);
          } catch {
            // ignore storage errors
          }
        }
      }

      setLoading(true);
      setError(null);
      try {
        const res = await apiFetch<WorkspaceGuideResult>('/api/ai/guide', {
          method: 'POST',
          body: JSON.stringify({
            projectsCount,
            githubConnected,
            githubAccountLogin,
            canCreatePullRequests,
            openFindings: safeOpenFindings.slice(0, 10).map((f) => ({
              title: f.title,
              severity: f.severity,
              category: f.category,
              nextAction: f.nextAction,
              projectName: f.projectName,
            })),
            verifiedFixesCount,
            guardEventsCount,
            activeTab,
            question: trimmedQ || undefined,
          }),
        });
        const normalized = normalizeGuideResult(res);
        if (!normalized) {
          throw new Error('AI guide returned an unexpected response.');
        }
        setGuide(normalized);
        if (!trimmedQ) {
          lastFetchedSignatureRef.current = workspaceSignature;
          try {
            sessionStorage.setItem(
              GUIDE_CACHE_KEY,
              JSON.stringify({
                signature: workspaceSignature,
                savedAt: Date.now(),
                result: normalized,
              }),
            );
          } catch {
            // ignore storage quota
          }
        }
      } catch (err: unknown) {
        setError(
          err instanceof Error ? err.message : 'Unable to load AI guidance.',
        );
      } finally {
        setLoading(false);
      }
    },
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [workspaceSignature],
  );

  useEffect(() => {
    if (lastFetchedSignatureRef.current === workspaceSignature) return;
    fetchGuide();
  }, [workspaceSignature, fetchGuide]);

  const handleAsk = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!question.trim()) return;
    await fetchGuide(question, true);
    setQuestion('');
  };

  const guideSteps = Array.isArray(guide?.whatToDoNext) ? guide.whatToDoNext : [];

  return (
    <section className="glass-card min-w-0 rounded-xl p-4 sm:p-5 space-y-4">
      <div className="flex flex-col gap-3 border-b border-[var(--border)] pb-3.5 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex items-start gap-3 min-w-0">
          <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-[var(--border)] bg-[var(--surface-secondary)] text-[var(--sea-green-deep)]">
            <Bot className="h-4.5 w-4.5" aria-hidden="true" />
          </div>
          <div className="min-w-0">
            <div className="flex flex-wrap items-baseline gap-2">
              <h2 className="font-display text-base font-semibold text-[var(--text-primary)]">
                AI Security Guide
              </h2>
              <span className="text-[11px] font-medium text-[var(--text-muted)]">
                · {guide?.aiAvailable ? 'Gemini AI' : 'Guided coach'}
              </span>
            </div>
            <p className="mt-0.5 text-xs text-[var(--text-secondary)]">
              {guide?.headline ??
                'Analyzing your workspace for the clearest next steps…'}
            </p>
          </div>
        </div>

        <button
          type="button"
          onClick={() => fetchGuide(undefined, true)}
          disabled={loading}
          className="glass-btn-secondary inline-flex min-h-[36px] w-full sm:w-auto items-center justify-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium disabled:opacity-60 whitespace-nowrap shrink-0 cursor-pointer"
        >
          <RefreshCw
            className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`}
            aria-hidden="true"
          />
          <span>Refresh steps</span>
        </button>
      </div>

      {error && (
        <p className="rounded-lg border border-[var(--danger)]/35 bg-[var(--danger)]/5 px-3.5 py-2 text-xs text-[var(--danger)]">
          {error}
        </p>
      )}

      {guide?.directAnswer && (
        <div className="glass-sage rounded-xl p-3.5 text-xs leading-relaxed text-[var(--sea-green-deep)]">
          <p className="font-semibold mb-1">Answer:</p>
          <p className="text-[var(--text-primary)]">{guide.directAnswer}</p>
        </div>
      )}

      {guideSteps.length > 0 && (
        <div className="grid grid-cols-1 gap-3.5 md:grid-cols-2">
          {guideSteps.map((item, idx) => {
            const itemSteps = Array.isArray(item.steps) ? item.steps : [];
            const badgeClass =
              PRIORITY_BADGES[item.priority] ?? PRIORITY_BADGES.next;
            return (
              <div
                key={idx}
                className="min-w-0 rounded-xl border border-[var(--border)] bg-[var(--surface)]/95 p-4 flex flex-col justify-between gap-3"
              >
                <div>
                  <div className="flex items-center justify-between gap-2">
                    <span
                      className={`rounded-md border px-2 py-0.5 text-[11px] font-semibold uppercase ${badgeClass}`}
                    >
                      {item.priority === 'now'
                        ? 'Do first'
                        : item.priority === 'next'
                          ? 'Do next'
                          : 'Optional'}
                    </span>
                  </div>
                  <h3 className="mt-2 font-display text-sm font-semibold text-[var(--text-primary)]">
                    {item.title}
                  </h3>
                  {item.why && (
                    <p className="mt-1 text-xs text-[var(--text-secondary)]">
                      {item.why}
                    </p>
                  )}
                  {itemSteps.length > 0 && (
                    <ol className="mt-2.5 space-y-1.5 text-xs text-[var(--text-primary)]">
                      {itemSteps.map((step, sIdx) => (
                        <li key={sIdx} className="flex items-start gap-2">
                          <span className="tabular-nums font-semibold text-[var(--sea-green-deep)] shrink-0">
                            {sIdx + 1}.
                          </span>
                          <span className="leading-relaxed">{step}</span>
                        </li>
                      ))}
                    </ol>
                  )}
                </div>

                <div className="pt-1">
                  <button
                    type="button"
                    onClick={() => onNavigateTab(item.targetTab)}
                    className="glass-btn-primary inline-flex min-h-[38px] w-full sm:w-auto items-center justify-center gap-1.5 rounded-lg px-3.5 py-1.5 text-xs font-semibold whitespace-nowrap cursor-pointer"
                  >
                    <span>{item.actionLabel}</span>
                    <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      )}

      <form onSubmit={handleAsk} className="flex flex-col gap-2 sm:flex-row">
        <input
          type="text"
          value={question}
          onChange={(e) => setQuestion(e.target.value)}
          placeholder="Ask HACKERA AI (e.g. 'How do I fix missing CSP headers?')…"
          className="min-h-[40px] flex-1 rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] px-3.5 py-2 text-xs text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:border-[var(--sea-green-dark)] focus:outline-none"
        />
        <button
          type="submit"
          disabled={loading || !question.trim()}
          className="glass-btn-primary inline-flex min-h-[40px] w-full sm:w-auto items-center justify-center gap-1.5 rounded-lg px-4 py-2 text-xs font-semibold disabled:opacity-50 whitespace-nowrap cursor-pointer"
        >
          <Send className="h-3.5 w-3.5" aria-hidden="true" />
          <span>{loading ? 'Thinking…' : 'Ask AI Guide'}</span>
        </button>
      </form>
    </section>
  );
}
