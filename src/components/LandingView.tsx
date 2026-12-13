import { useState } from 'react';
import {
  ArrowRight,
  CheckCircle2,
  ShieldCheck,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';

const WORKFLOW_STEPS = [
  {
    step: '01 · Connect',
    title: 'Add a website, GitHub repository, or config',
    detail:
      'HACKERA verifies target connectivity and permissions before running any check.',
  },
  {
    step: '02 · Understand',
    title: 'Review evidence and plain-English fix steps',
    detail:
      'Every finding cites observed headers, advisories, or source lines with clear next actions.',
  },
  {
    step: '03 · Approve',
    title: 'Open human-approved GitHub Pull Requests',
    detail:
      'Inspect exact code diffs, approve Pull Requests manually, and re-verify fixes live.',
  },
  {
    step: '04 · Protect',
    title: 'Enforce runtime guardrails on APIs and AI',
    detail:
      'Issue guard keys to block prompt injection, redact PII, and stop secret leaks.',
  },
];

const CHECK_SURFACES = [
  {
    label: 'Website & API Checks',
    items: [
      'HTTPS & TLS enforcement',
      'CSP, HSTS & security headers',
      'CORS origin configuration',
      'Cookie Secure & HttpOnly flags',
    ],
  },
  {
    label: 'Repository & Dependencies',
    items: [
      'Tracked .env files & missing .gitignore rules',
      'Exposed API keys, tokens & private keys',
      'Live OSV.dev vulnerability lookup',
      'Injection & unsafe shell execution patterns',
    ],
  },
  {
    label: 'Runtime Guardrails',
    items: [
      'Prompt-injection blocking',
      'Email & phone PII redaction',
      'Secret leakage prevention',
      'Payload size, rate-limit & origin checks',
    ],
  },
];

export function LandingView(_props: { onOpen404?: () => void }) {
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
      <header className="sticky top-0 z-30 border-b border-[var(--border)] glass-nav">
        <div className="mx-auto flex h-14 max-w-6xl items-center justify-between gap-4 px-4 sm:px-6">
          <a
            href="#top"
            className="flex items-center gap-2 text-base font-bold tracking-tight text-[var(--text-primary)] whitespace-nowrap shrink-0"
          >
            <span className="inline-flex h-7 w-7 items-center justify-center rounded-md border border-[var(--border-strong)] bg-[var(--olive-soft)] text-[var(--olive-deep)]">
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
              Workflow
            </a>
            <a
              href="#checks"
              className="hover:text-[var(--text-primary)] transition-colors whitespace-nowrap"
            >
              Checks
            </a>
            <a
              href="#protection"
              className="hover:text-[var(--text-primary)] transition-colors whitespace-nowrap"
            >
              Control
            </a>
          </nav>

          <div className="flex items-center shrink-0">
            <button
              type="button"
              onClick={handleSignIn}
              disabled={signingIn}
              className="glass-btn-primary inline-flex min-h-[36px] items-center gap-2 rounded-lg px-3.5 py-1.5 text-xs font-semibold disabled:opacity-60 whitespace-nowrap shrink-0 cursor-pointer sm:text-sm sm:px-4"
            >
              <span>{signingIn ? 'Opening…' : 'Sign in'}</span>
              <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          </div>
        </div>
      </header>

      <main id="top">
        {authError && (
          <div className="mx-auto max-w-6xl px-4 pt-4 sm:px-6">
            <div
              role="alert"
              className="flex items-center justify-between gap-3 rounded-lg border border-[var(--danger)]/35 bg-[var(--surface)] px-4 py-3 text-xs text-[var(--danger)] sm:text-sm"
            >
              <span className="min-w-0 break-words">{authError}</span>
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
        <section className="mx-auto max-w-6xl px-4 py-10 sm:px-6 sm:py-14 lg:py-16">
          <div className="grid grid-cols-1 gap-8 lg:grid-cols-12 lg:items-center lg:gap-10">
            <div className="lg:col-span-7 min-w-0">
              <p className="text-xs font-semibold tracking-wide text-[var(--olive-dark)]">
                Security Auditing &amp; GitHub Remediation
              </p>
              <h1 className="mt-2 font-display text-2xl font-semibold tracking-tight text-[var(--text-primary)] sm:text-4xl text-balance leading-[1.14]">
                Inspect real security risks. Approve fixes with confidence.
              </h1>
              <p className="mt-3 max-w-xl text-sm leading-relaxed text-[var(--text-secondary)] sm:text-base">
                Audit live websites, connected GitHub repositories, and AI
                endpoints using verified checks, step-by-step guidance, and
                human-approved Pull Requests.
              </p>
              <div className="mt-6 flex flex-col gap-2.5 sm:flex-row sm:flex-wrap sm:items-center sm:gap-3">
                <button
                  type="button"
                  onClick={handleSignIn}
                  disabled={signingIn}
                  className="glass-btn-primary inline-flex min-h-[44px] w-full items-center justify-center gap-2 rounded-lg px-5 py-2.5 text-sm font-semibold disabled:opacity-60 whitespace-nowrap cursor-pointer sm:w-auto"
                >
                  <span>
                    {signingIn ? 'Signing in…' : 'Continue with Google'}
                  </span>
                  <ArrowRight className="h-4 w-4" aria-hidden="true" />
                </button>
                <a
                  href="#workflow"
                  className="glass-btn-secondary inline-flex min-h-[44px] w-full items-center justify-center rounded-lg px-5 py-2.5 text-sm font-medium whitespace-nowrap sm:w-auto"
                >
                  See how it works
                </a>
              </div>
              <div className="mt-6 flex flex-wrap items-center gap-x-4 gap-y-1.5 text-xs text-[var(--text-muted)]">
                <span>HTTP &amp; OSV.dev checks</span>
                <span aria-hidden="true">·</span>
                <span>Guided fix steps</span>
                <span aria-hidden="true">·</span>
                <span>Human-approved PRs</span>
              </div>
            </div>

            <div className="lg:col-span-5">
              <div className="glass-card overflow-hidden rounded-xl p-1.5">
                <img
                  src="/src/assets/images/hackera_hero_prism.jpg"
                  alt="Architectural glass structure representing security verification"
                  referrerPolicy="no-referrer"
                  className="aspect-[4/3] w-full rounded-lg object-cover"
                />
              </div>
            </div>
          </div>
        </section>

        {/* Workflow Section */}
        <section
          id="workflow"
          className="border-t border-[var(--border)] bg-[var(--surface-secondary)] py-10 sm:py-14"
        >
          <div className="mx-auto max-w-6xl px-4 sm:px-6">
            <div className="max-w-xl">
              <h2 className="font-display text-xl font-semibold tracking-tight text-[var(--text-primary)] sm:text-2xl text-balance">
                Four stages from check to verified fix
              </h2>
            </div>

            <div className="mt-6 grid grid-cols-1 gap-4 md:grid-cols-2">
              {WORKFLOW_STEPS.map((item) => (
                <div key={item.step} className="glass-card rounded-xl p-5">
                  <p className="text-xs font-semibold text-[var(--olive-dark)]">
                    {item.step}
                  </p>
                  <h3 className="mt-1.5 font-display text-base font-semibold text-[var(--text-primary)]">
                    {item.title}
                  </h3>
                  <p className="mt-1.5 text-sm leading-relaxed text-[var(--text-secondary)]">
                    {item.detail}
                  </p>
                </div>
              ))}
            </div>
          </div>
        </section>

        {/* Real Checks Section */}
        <section id="checks" className="border-t border-[var(--border)] py-10 sm:py-14">
          <div className="mx-auto max-w-6xl px-4 sm:px-6">
            <div className="max-w-xl">
              <h2 className="font-display text-xl font-semibold tracking-tight text-[var(--text-primary)] sm:text-2xl text-balance">
                Evidence-backed inspection surfaces
              </h2>
            </div>

            <div className="mt-6 grid grid-cols-1 gap-4 lg:grid-cols-3">
              {CHECK_SURFACES.map((surface) => (
                <div key={surface.label} className="glass-card rounded-xl p-5">
                  <h3 className="font-display text-base font-semibold text-[var(--text-primary)]">
                    {surface.label}
                  </h3>
                  <ul className="mt-3 space-y-2">
                    {surface.items.map((point) => (
                      <li
                        key={point}
                        className="flex items-start gap-2 text-sm leading-relaxed text-[var(--text-secondary)]"
                      >
                        <CheckCircle2
                          className="mt-0.5 h-4 w-4 shrink-0 text-[var(--olive)]"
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

        {/* Control & Truthfulness Guarantee */}
        <section
          id="protection"
          className="border-t border-[var(--border)] bg-[var(--surface-secondary)] py-10 sm:py-14"
        >
          <div className="mx-auto grid max-w-6xl grid-cols-1 gap-8 px-4 sm:px-6 lg:grid-cols-12 lg:items-center">
            <div className="lg:col-span-5">
              <div className="glass-card overflow-hidden rounded-xl p-1.5">
                <img
                  src="/src/assets/images/hackera_calm_vault.jpg"
                  alt="Balanced architectural vault representing controlled access"
                  referrerPolicy="no-referrer"
                  className="aspect-[4/3] w-full rounded-lg object-cover"
                />
              </div>
            </div>

            <div className="lg:col-span-7 min-w-0">
              <p className="text-xs font-semibold text-[var(--olive-dark)]">
                Human Approval &amp; Evidence First
              </p>
              <h2 className="mt-2 font-display text-xl font-semibold tracking-tight text-[var(--text-primary)] sm:text-2xl text-balance">
                No simulated scores. Pull requests require your review.
              </h2>
              <p className="mt-3 text-sm leading-relaxed text-[var(--text-secondary)] sm:text-base">
                Workspaces start clean until you connect a target. Every finding
                cites the exact header, advisory, or file line observed, and
                repository Pull Requests are only opened after explicit review.
              </p>
              <div className="mt-5">
                <button
                  type="button"
                  onClick={handleSignIn}
                  disabled={signingIn}
                  className="glass-btn-primary inline-flex min-h-[44px] w-full items-center justify-center gap-2 rounded-lg px-5 py-2.5 text-sm font-semibold disabled:opacity-60 whitespace-nowrap cursor-pointer sm:w-auto"
                >
                  <span>Open workspace</span>
                  <ArrowRight className="h-4 w-4" aria-hidden="true" />
                </button>
              </div>
            </div>
          </div>
        </section>
      </main>

      <footer className="border-t border-[var(--border)] bg-[var(--surface)] py-6">
        <div className="mx-auto flex max-w-6xl flex-col items-start justify-between gap-2 px-4 text-xs text-[var(--text-secondary)] sm:flex-row sm:items-center sm:px-6">
          <span className="font-display font-semibold text-[var(--text-primary)]">
            HACKERA
          </span>
          <span className="text-[var(--text-muted)]">
            Live security checks, guided remediation, and human-approved GitHub PRs.
          </span>
        </div>
      </footer>
    </div>
  );
}
