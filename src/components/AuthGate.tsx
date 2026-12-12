import { useState } from 'react';
import { ArrowRight } from 'lucide-react';
import { signInWithGoogle } from '../firebase';
import { HackeraShieldMark } from './ui';

export function AuthGate() {
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSignIn = async () => {
    setError(null);
    setLoading(true);
    try {
      await signInWithGoogle();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to complete sign-in.');
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#FFFFFF] text-[#25251F] flex flex-col justify-between px-4 py-5 sm:px-8 sm:py-6">
      <header className="max-w-5xl w-full mx-auto flex items-center justify-between gap-4">
        <div className="flex items-center gap-2 whitespace-nowrap shrink-0">
          <HackeraShieldMark size="sm" />
          <span className="font-display text-base font-bold tracking-tight text-[#25251F]">
            HACKERA
          </span>
        </div>
        <button
          type="button"
          onClick={handleSignIn}
          disabled={loading}
          className="btn-3d-mustard h-9 inline-flex items-center justify-center gap-1.5 px-4 rounded-lg text-xs font-semibold transition-colors cursor-pointer disabled:opacity-60 whitespace-nowrap shrink-0 focus-visible:outline-2 focus-visible:outline-[#B6A34A] focus-visible:outline-offset-2"
        >
          <span>{loading ? 'Signing in...' : 'Get Started'}</span>
          <ArrowRight className="w-3.5 h-3.5" />
        </button>
      </header>

      <main className="max-w-5xl w-full mx-auto my-8 grid grid-cols-1 lg:grid-cols-12 gap-8 items-center">
        {/* Clear Plain-Language Overview */}
        <section className="lg:col-span-7 space-y-5">
          <div className="space-y-2.5">
            <h1 className="font-display text-2xl sm:text-3xl font-bold tracking-tight text-[#25251F] text-balance">
              Find and fix code security issues in minutes
            </h1>
            <p className="text-sm text-[#5C5B52] leading-relaxed max-w-xl">
              HACKERA checks your GitHub repositories or pasted code for security bugs, leaked passwords, and risky
              packages. It writes clear fixes you can test and approve before anything changes.
            </p>
          </div>

          <div className="space-y-3 pt-4 border-t border-[#EFECE2]">
            <h2 className="text-xs font-semibold text-[#8B7521]">How it works in 3 simple steps</h2>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
              <div className="space-y-1">
                <p className="text-xs font-semibold text-[#25251F]">1. Add your code</p>
                <p className="text-xs text-[#5C5B52] leading-relaxed">
                  Paste files, upload code, or connect a GitHub repository.
                </p>
              </div>
              <div className="space-y-1">
                <p className="text-xs font-semibold text-[#25251F]">2. Run a scan</p>
                <p className="text-xs text-[#5C5B52] leading-relaxed">
                  Find vulnerabilities, leaked keys, and outdated packages automatically.
                </p>
              </div>
              <div className="space-y-1">
                <p className="text-xs font-semibold text-[#25251F]">3. Review &amp; approve</p>
                <p className="text-xs text-[#5C5B52] leading-relaxed">
                  See plain-English AI fixes, test them, and open a Pull Request when ready.
                </p>
              </div>
            </div>
          </div>
        </section>

        {/* Sign-In Card */}
        <section className="lg:col-span-5 glass-card rounded-2xl p-6 sm:p-7 space-y-5">
          <div className="flex flex-col items-center text-center space-y-2.5">
            <HackeraShieldMark size="lg" />
            <div className="space-y-1">
              <h2 className="font-display text-lg font-bold tracking-tight text-[#25251F]">
                Open your workspace
              </h2>
              <p className="text-xs text-[#5C5B52] leading-relaxed">
                Sign in with Google to save your projects, scans, and fixes privately.
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={handleSignIn}
            disabled={loading}
            className="btn-3d-mustard w-full h-10 inline-flex items-center justify-center gap-2 px-4 rounded-lg text-xs font-semibold transition-colors cursor-pointer disabled:opacity-60 whitespace-nowrap focus-visible:outline-2 focus-visible:outline-[#B6A34A] focus-visible:outline-offset-2"
          >
            <span>{loading ? 'Signing in...' : 'Continue with Google'}</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </button>

          {error && (
            <p
              role="alert"
              className="text-xs text-[#991B1B] bg-[#FEF2F2] border border-[#FCA5A5] rounded-lg px-3 py-2 text-center"
            >
              {error}
            </p>
          )}

          <div className="border-t border-[#EFECE2] pt-3.5 space-y-1.5 text-xs text-[#5C5B52]">
            <div className="flex items-center justify-between gap-2">
              <span className="font-medium text-[#25251F]">Safe by default</span>
              <span>Your code is never executed</span>
            </div>
            <div className="flex items-center justify-between gap-2">
              <span className="font-medium text-[#25251F]">You stay in control</span>
              <span>No PRs created without your click</span>
            </div>
          </div>
        </section>
      </main>

      <footer className="max-w-5xl w-full mx-auto flex items-center justify-between text-[11px] text-[#6F6E64] border-t border-[#EFECE2] pt-4">
        <span>HACKERA</span>
        <span>Code Security &amp; Safe Fixes</span>
      </footer>
    </div>
  );
}
