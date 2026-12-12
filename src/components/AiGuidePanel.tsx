import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { ArrowRight, Bot, RefreshCw, Send, Sparkles } from 'lucide-react';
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

  const openFindingsKey = useMemo(
    () =>
      openFindings
        .slice(0, 6)
        .map((f) => `${f.severity}:${f.title}`)
        .join('|'),
    [openFindings],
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
              result?: WorkspaceGuideResult;
            };
            if (
              parsed.signature === workspaceSignature &&
              parsed.result &&
              typeof parsed.savedAt === 'number' &&
              Date.now() - parsed.savedAt < 10 * 60_000
            ) {
              setGuide(parsed.result);
              lastFetchedSignatureRef.current = workspaceSignature;
              return;
            }
          }
        } catch {
          // ignore storage cache errors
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
            openFindings: openFindings.slice(0, 10).map((f) => ({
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
        setGuide(res);
        if (!trimmedQ) {
          lastFetchedSignatureRef.current = workspaceSignature;
          try {
            sessionStorage.setItem(
              GUIDE_CACHE_KEY,
              JSON.stringify({
                signature: workspaceSignature,
                savedAt: Date.now(),
                result: res,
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

  return (
    <section className="glass-card rounded-2xl p-6 space-y-5">
      <div className="flex flex-col gap-3 border-b border-[var(--border)] pb-4 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex items-start gap-3">
          <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl border border-[var(--sea-green)]/30 bg-[var(--sea-green-soft)] text-[var(--sea-green-deep)]">
            <Bot className="h-4.5 w-4.5" aria-hidden="true" />
          </div>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="font-display text-base font-semibold text-[var(--text-primary)]">
                HACKERA AI Guide — What to do & How to do it
              </h2>
              <span className="inline-flex items-center gap-1 rounded-md border border-[var(--sea-green)]/25 bg-[var(--sea-green-soft)]/70 px-2 py-0.5 text-[11px] font-medium text-[var(--sea-green-deep)]">
                <Sparkles className="h-3 w-3" aria-hidden="true" />
                <span>{guide?.aiAvailable ? 'Gemini AI' : 'Guided coach'}</span>
              </span>
            </div>
            <p className="mt-0.5 text-xs text-[var(--text-secondary)]">
              {guide?.headline ??
                'Analyzing your current workspace to recommend the clearest next steps…'}
            </p>
          </div>
        </div>

        <button
          type="button"
          onClick={() => fetchGuide(undefined, true)}
          disabled={loading}
          className="glass-btn-secondary inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium disabled:opacity-60 whitespace-nowrap shrink-0 cursor-pointer"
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
        <div className="glass-sage rounded-xl p-4 text-xs leading-relaxed text-[var(--sea-green-deep)]">
          <p className="font-semibold mb-1">Answer to your question:</p>
          <p className="text-[var(--text-primary)]">{guide.directAnswer}</p>
        </div>
      )}

      {guide && guide.whatToDoNext.length > 0 && (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          {guide.whatToDoNext.map((item, idx) => (
            <div
              key={idx}
              className="rounded-xl border border-[var(--border)] bg-[var(--surface)]/90 p-4 flex flex-col justify-between gap-3"
            >
              <div>
                <div className="flex items-center justify-between gap-2">
                  <span
                    className={`rounded-md border px-2 py-0.5 text-[11px] font-semibold uppercase ${PRIORITY_BADGES[item.priority]}`}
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
                <ol className="mt-3 space-y-1.5 text-xs text-[var(--text-primary)]">
                  {item.steps.map((step, sIdx) => (
                    <li key={sIdx} className="flex items-start gap-2">
                      <span className="mt-0.5 inline-flex h-4 w-4 shrink-0 items-center justify-center rounded-full bg-[var(--sea-green-soft)] text-[10px] font-bold text-[var(--sea-green-deep)]">
                        {sIdx + 1}
                      </span>
                      <span className="leading-relaxed">{step}</span>
                    </li>
                  ))}
                </ol>
              </div>

              <div className="pt-2">
                <button
                  type="button"
                  onClick={() => onNavigateTab(item.targetTab)}
                  className="glass-btn-primary inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold whitespace-nowrap cursor-pointer"
                >
                  <span>{item.actionLabel}</span>
                  <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
              </div>
            </div>
          ))}
        </div>
      )}

      <form onSubmit={handleAsk} className="flex flex-col gap-2 sm:flex-row">
        <input
          type="text"
          value={question}
          onChange={(e) => setQuestion(e.target.value)}
          placeholder="Ask HACKERA AI anything (e.g. 'How do I fix missing CSP headers?' or 'How do I approve a GitHub PR?')…"
          className="flex-1 rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] px-3.5 py-2 text-xs text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:border-[var(--sea-green-dark)] focus:outline-none"
        />
        <button
          type="submit"
          disabled={loading || !question.trim()}
          className="glass-btn-primary inline-flex items-center justify-center gap-1.5 rounded-lg px-4 py-2 text-xs font-semibold disabled:opacity-50 whitespace-nowrap cursor-pointer"
        >
          <Send className="h-3.5 w-3.5" aria-hidden="true" />
          <span>{loading ? 'Thinking…' : 'Ask AI Guide'}</span>
        </button>
      </form>
    </section>
  );
}
