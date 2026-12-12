import { useCallback, useEffect, useState } from 'react';
import { MotionConfig } from 'motion/react';
import { AuthProvider, useAuth } from './context/AuthContext';
import { ErrorBoundary } from './components/ErrorBoundary';
import { LandingView } from './components/LandingView';
import { NotFound3DView } from './components/NotFound3DView';
import { Workspace } from './components/Workspace';

function HackeraRouter() {
  const { firebaseUser, profile, loading } = useAuth();
  const [pathname, setPathname] = useState<string>(
    () => window.location.pathname || '/',
  );
  const [fatalError, setFatalError] = useState<string | null>(null);

  useEffect(() => {
    const handlePopState = () => {
      setPathname(window.location.pathname || '/');
    };
    window.addEventListener('popstate', handlePopState);
    return () => window.removeEventListener('popstate', handlePopState);
  }, []);

  useEffect(() => {
    const isIgnoredNoise = (msg: string) =>
      /WebSocket|hmr|ResizeObserver loop/i.test(msg);

    const onWindowError = (event: ErrorEvent) => {
      const msg = event.message || event.error?.message || 'Unexpected error.';
      if (!isIgnoredNoise(msg)) {
        setFatalError(msg);
      }
    };

    const onUnhandledRejection = (event: PromiseRejectionEvent) => {
      const reason = event.reason;
      const msg =
        reason instanceof Error
          ? reason.message
          : typeof reason === 'string'
            ? reason
            : 'Unexpected asynchronous error.';
      if (!isIgnoredNoise(msg)) {
        setFatalError(msg);
      }
    };

    window.addEventListener('error', onWindowError);
    window.addEventListener('unhandledrejection', onUnhandledRejection);
    return () => {
      window.removeEventListener('error', onWindowError);
      window.removeEventListener('unhandledrejection', onUnhandledRejection);
    };
  }, []);

  const navigateTo = useCallback((nextPath: string) => {
    if (window.location.pathname !== nextPath) {
      window.history.pushState({}, '', nextPath);
    }
    setFatalError(null);
    setPathname(nextPath);
    window.scrollTo({ top: 0, behavior: 'auto' });
  }, []);

  if (fatalError) {
    return (
      <NotFound3DView
        requestedPath={pathname}
        errorTitle="Unexpected page error"
        errorMessage={fatalError}
        onReturnHome={() => navigateTo('/')}
      />
    );
  }

  const isKnownHome = pathname === '/' || pathname === '';
  if (!isKnownHome) {
    return (
      <NotFound3DView
        requestedPath={pathname}
        onReturnHome={() => navigateTo('/')}
      />
    );
  }

  if (loading) {
    return (
      <div className="flex min-h-screen items-center justify-center ambient-canvas">
        <div className="glass-card rounded-2xl px-8 py-6 text-center">
          <p className="font-display text-lg font-semibold tracking-tight text-[var(--text-primary)]">
            HACKERA
          </p>
          <p className="mt-1 text-xs text-[var(--text-secondary)]">
            Verifying session…
          </p>
        </div>
      </div>
    );
  }

  if (!firebaseUser || !profile) {
    return <LandingView onOpen404={() => navigateTo('/404')} />;
  }

  return <Workspace onOpen404={() => navigateTo('/404')} />;
}

export default function App() {
  return (
    <MotionConfig reducedMotion="user">
      <ErrorBoundary>
        <AuthProvider>
          <HackeraRouter />
        </AuthProvider>
      </ErrorBoundary>
    </MotionConfig>
  );
}
