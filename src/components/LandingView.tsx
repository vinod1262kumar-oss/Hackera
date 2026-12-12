import { useState } from 'react';
import {
  ArrowRight,
  CheckCircle2,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';

const WORKFLOW_STEPS = [
  {
    step: '01 Connect',
    title: 'Connect a website, GitHub repository, or configuration',
    detail:
      'Add any live URL, GitHub repository, or paste config/code. HACKERA verifies connection details before any check begins.',
  },
  {
    step: '02 Understand & Ask AI',
    title: 'Plain-English guidance telling you what to do and how',
    detail:
      'Every vulnerability comes with observed evidence, business impact, and an AI Guide explaining step-by-step how to fix it.',
  },
  {
    step: '03 Approve & Verify',
    title: 'Human-approved GitHub PRs and live re-verification',
    detail:
      'Preview exact diffs, approve Pull Requests on GitHub, and re-check live targets to confirm issues are genuinely gone.',
  },
  {
    step: '04 Protect',
    title: 'Runtime protection for APIs and AI endpoints',
    detail:
      'Issue live guard keys, block prompt injection, redact PII, stop secret leaks, and log real guard decisions.',
  },
];

const CHECK_SURFACES = [
  {
    label: 'Live Website & API Inspection',
    items: [
      'HTTPS & TLS certificate enforcement',
      'CSP, HSTS, X-Frame-Options & header posture',
      'CORS origin misconfigurations',
      'Session cookie Secure & HttpOnly flags',
    ],
  },
  {
    label: 'Repository & Supply Chain',
    items: [
      'Tracked .env, keys & missing .gitignore rules',
      'Exposed API keys, tokens & private keys',
      'Live OSV.dev advisory lookup on dependencies',
      'SQL concatenation, XSS & shell execution patterns',
    ],
  },
  {
    label: 'API & AI Runtime Protection',
    items: [
      'Prompt-injection pattern detection',
      'Automatic email & phone PII redaction',
      'Secret & token leakage blocking',
      'Payload size, rate-limit & origin enforcement',
    ],
  },
];

export function LandingView({ onOpen404 }: { onOpen404?: () => void }) {
  const { signInWithGoogle, authError, clearAuthError } = useAuth();
  const [signingIn, setSigningIn] = useState(false);

  const handleSignIn = async () => {
    setSigningIn(true);
    clearAuthError();
    try {
      await signInWithGoogle();
    } finally {
      setSigningIn(false);
    }
  };

  return (
    <div className="min-h-screen ambient-canvas text-[var(--text-primary)]">
      {/* Header: 3 clear zones — brand, section links, Get started CTA */}
      <header className="sticky top-0 z-30 border-b border-[var(--border)] glass-nav">
        <div className="mx-auto flex max-w-6xl items-center justify-between gap-4 px-6 py-4">
          <a
            href="#top"
            className="flex items-center gap-2.5 text-lg font-bold tracking-tight text-[var(--text-primary)] shrink-0"
          >
            <span className="inline-flex h-7 w-7 items-center justify-center rounded-lg border border-[var(--sea-green)]/35 bg-[var(--sea-green-soft)] text-[var(--sea-green-deep)]">
              <ShieldCheck className="h-4 w-4" aria-hidden="true" />
            </span>
            <span className="font-display">HACKERA</span>
          </a>

          <nav
            aria-label="Primary navigation"
            className="hidden md:flex items-center gap-7 text-sm font-medium text-[var(--text-secondary)]"
          >
            <a
              href="#workflow"
              className="hover:text-[var(--text-primary)] transition-colors whitespace-nowrap"
            >
              How it works
            </a>
            <a
              href="#checks"
              className="hover:text-[var(--text-primary)] transition-colors whitespace-nowrap"
            >
              Real checks
            </a>
            <a
              href="#protection"
              className="hover:text-[var(--text-primary)] transition-colors whitespace-nowrap"
            >
              AI & API Guard
            </a>
          </nav>

          <div className="flex items-center gap-3 shrink-0">
            <button
              type="button"
              onClick={handleSignIn}
              disabled={signingIn}
              className="glass-btn-primary inline-flex items-center gap-2 rounded-lg px-4 py-2 text-sm font-semibold disabled:opacity-60 whitespace-nowrap shrink-0 cursor-pointer"
            >
              <span>{signingIn ? 'Opening Google…' : 'Get started'}</span>
              <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          </div>
        </div>
      </header>

      <main id="top">
        {authError && (
          <div className="mx-auto max-w-6xl px-6 pt-6">
            <div
              role="alert"
              className="flex items-center justify-between gap-4 rounded-xl border border-[var(--danger)]/35 bg-[var(--surface)] px-4 py-3 text-sm text-[var(--danger)] shadow-sm"
            >
              <span>{authError}</span>
              <button
                type="button"
                onClick={clearAuthError}
                className="text-xs font-medium underline shrink-0 cursor-pointer"
              >
                Dismiss
              </button>
            </div>
          </div>
        )}

        {/* Hero Section */}
        <section className="mx-auto max-w-6xl px-6 pt-14 pb-20 lg:pt-20 lg:pb-24">
          <div className="grid grid-cols-1 gap-12 lg:grid-cols-12 lg:items-center">
            <div className="lg:col-span-7">
              <div className="inline-flex items-center gap-2 rounded-lg border border-[var(--sea-green)]/25 bg-[var(--sea-green-soft)]/70 px-3 py-1 text-xs font-semibold text-[var(--sea-green-deep)]">
                <Sparkles className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Guided Cybersecurity & GitHub Auto-Fix Workspace</span>
              </div>
              <h1 className="mt-5 font-display text-4xl font-semibold tracking-tight text-[var(--text-primary)] sm:text-5xl text-balance leading-[1.08]">
                Understand every security risk. Fix what matters most.
              </h1>
              <p className="mt-5 max-w-xl text-base leading-relaxed text-[var(--text-secondary)]">
                HACKERA connects to your websites, GitHub repositories, and
                AI endpoints, finds real risks backed by observed evidence,
                tells you step-by-step what to do next, and opens human-approved
                fix Pull Requests.
              </p>
              <div className="mt-8 flex flex-wrap items-center gap-4">
                <button
                  type="button"
                  onClick={handleSignIn}
                  disabled={signingIn}
                  className="glass-btn-primary inline-flex items-center gap-2.5 rounded-lg px-5 py-3 text-sm font-semibold disabled:opacity-60 whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <span>
                    {signingIn ? 'Signing in…' : 'Get started with Google'}
                  </span>
                  <ArrowRight className="h-4 w-4" aria-hidden="true" />
                </button>
                <a
                  href="#workflow"
                  className="glass-btn-secondary inline-flex items-center rounded-lg px-5 py-3 text-sm font-medium whitespace-nowrap shrink-0"
                >
                  See how it works
                </a>
              </div>
              <div className="mt-8 flex flex-wrap items-center gap-x-6 gap-y-2 text-xs text-[var(--text-secondary)]">
                <span>Real HTTP, GitHub & OSV.dev checks</span>
                <span aria-hidden="true">·</span>
                <span>AI step-by-step action guide</span>
                <span aria-hidden="true">·</span>
                <span>Human-approved GitHub PRs</span>
              </div>
            </div>

            <div className="lg:col-span-5">
              <div className="glass-card relative h-full min-h-[290px] overflow-hidden rounded-2xl p-2">
                <img
                  src="/src/assets/images/hackera_hero_prism.jpg"
                  alt="Clean sea-green architectural glass layers representing verified security"
                  referrerPolicy="no-referrer"
                  className="h-full w-full rounded-xl object-cover"
                />
              </div>
            </div>
          </div>
        </section>

        {/* Workflow Section */}
        <section
          id="workflow"
          className="border-t border-[var(--border)] bg-[var(--surface-secondary)]/55 py-16 lg:py-20"
        >
          <div className="mx-auto max-w-6xl px-6">
            <div className="max-w-2xl">
              <p className="text-sm font-semibold text-[var(--sea-green-dark)]">
                Simple Guided Workflow
              </p>
              <h2 className="mt-2 font-display text-3xl font-semibold tracking-tight text-[var(--text-primary)] text-balance">
                Clear stages from discovery to verified protection
              </h2>
              <p className="mt-3 text-base text-[var(--text-secondary)]">
                Connect → Check → Understand with AI → Fix via GitHub PR →
                Verify Live → Guard Runtime. Every step explains what to do and
                how to do it.
              </p>
            </div>

            <div className="mt-10 grid grid-cols-1 gap-6 md:grid-cols-2">
              {WORKFLOW_STEPS.map((item) => (
                <div key={item.step} className="glass-card rounded-xl p-6">
                  <p className="text-sm font-semibold text-[var(--sea-green-dark)]">
                    {item.step}
                  </p>
                  <h3 className="mt-2 font-display text-lg font-semibold text-[var(--text-primary)]">
                    {item.title}
                  </h3>
                  <p className="mt-2 text-sm leading-relaxed text-[var(--text-secondary)]">
                    {item.detail}
                  </p>
                </div>
              ))}
            </div>
          </div>
        </section>

        {/* Real Checks Section */}
        <section id="checks" className="border-t border-[var(--border)] py-16 lg:py-20">
          <div className="mx-auto max-w-6xl px-6">
            <div className="max-w-2xl">
              <p className="text-sm font-semibold text-[var(--sea-green-dark)]">
                Grounded Diagnostics
              </p>
              <h2 className="mt-2 font-display text-3xl font-semibold tracking-tight text-[var(--text-primary)] text-balance">
                Checks backed by real evidence, never simulated numbers
              </h2>
            </div>

            <div className="mt-10 grid grid-cols-1 gap-6 lg:grid-cols-3">
              {CHECK_SURFACES.map((surface) => (
                <div key={surface.label} className="glass-card rounded-xl p-6">
                  <h3 className="font-display text-base font-semibold text-[var(--text-primary)]">
                    {surface.label}
                  </h3>
                  <ul className="mt-4 space-y-2.5">
                    {surface.items.map((point) => (
                      <li
                        key={point}
                        className="flex items-start gap-2.5 text-sm leading-relaxed text-[var(--text-secondary)]"
                      >
                        <CheckCircle2
                          className="mt-0.5 h-4 w-4 shrink-0 text-[var(--sea-green-dark)]"
                          aria-hidden="true"
                        />
                        <span>{point}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              ))}
            </div>
          </div>
        </section>

        {/* Truthfulness Guarantee */}
        <section
          id="protection"
          className="border-t border-[var(--border)] bg-[var(--surface-secondary)]/45 py-16 lg:py-20"
        >
          <div className="mx-auto grid max-w-6xl grid-cols-1 gap-10 px-6 lg:grid-cols-12 lg:items-center">
            <div className="lg:col-span-5">
              <div className="overflow-hidden rounded-2xl border border-[var(--border)] bg-[var(--surface)] p-2">
                <img
                  src="/src/assets/images/hackera_calm_vault.jpg"
                  alt="Balanced architectural glass vault representing verified safety"
                  referrerPolicy="no-referrer"
                  className="h-full w-full rounded-xl object-cover"
                />
              </div>
            </div>

            <div className="lg:col-span-7">
              <div className="inline-flex items-center gap-2 text-sm font-semibold text-[var(--sea-green-dark)]">
                <ShieldCheck className="h-4 w-4" aria-hidden="true" />
                <span>Truthfulness & Human Control Guarantee</span>
              </div>
              <h2 className="mt-3 font-display text-3xl font-semibold tracking-tight text-[var(--text-primary)] text-balance">
                Empty states when nothing is connected. Proof when something is.
              </h2>
              <p className="mt-4 text-base leading-relaxed text-[var(--text-secondary)]">
                New workspaces start clean—never with a fabricated score or
                synthetic alert stream. Every finding cites the exact header,
                advisory, or source line observed, and repository pull requests
                are only opened after your explicit review and approval.
              </p>
              <div className="mt-7">
                <button
                  type="button"
                  onClick={handleSignIn}
                  disabled={signingIn}
                  className="glass-btn-primary inline-flex items-center gap-2 rounded-lg px-5 py-2.5 text-sm font-semibold disabled:opacity-60 whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <span>Open your workspace</span>
                  <ArrowRight className="h-4 w-4" aria-hidden="true" />
                </button>
              </div>
            </div>
          </div>
        </section>
      </main>

      <footer className="border-t border-[var(--border)] bg-[var(--surface)] py-8">
        <div className="mx-auto flex max-w-6xl flex-col items-start justify-between gap-4 px-6 text-sm text-[var(--text-secondary)] sm:flex-row sm:items-center">
          <div className="flex items-center gap-3">
            <span className="font-display font-semibold text-[var(--text-primary)]">
              HACKERA
            </span>
            <span aria-hidden="true">·</span>
            <span>Real checks. Clear guidance.</span>
          </div>
          <div className="flex items-center gap-4 text-xs text-[var(--text-muted)]">
            <span>Live diagnostics, AI guidance, and human-approved GitHub PRs.</span>
            {onOpen404 && (
              <>
                <span aria-hidden="true">·</span>
                <button
                  type="button"
                  onClick={onOpen404}
                  className="glass-btn-secondary rounded-lg px-3 py-1.5 font-medium text-[var(--sea-green-deep)] cursor-pointer"
                >
                  3D 404 overview
                </button>
              </>
            )}
          </div>
        </div>
      </footer>
    </div>
  );
}
