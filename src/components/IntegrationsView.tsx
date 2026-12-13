import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertCircle,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  ExternalLink,
  GitBranch,
  Lock,
  RefreshCw,
  Search,
  Settings,
  ShieldCheck,
  Sparkles,
  Unplug,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { apiFetch } from '../lib/api';
import {
  recordActivity,
  upsertGithubProjectFromScan,
  type ServerScanOutcome,
} from '../lib/firestoreStore';
import type {
  Finding,
  GitHubIntegrationStatus,
  GithubAppIntegrationResponse,
  GithubRepoSummary,
  IntegrationState,
  Project,
  ProposedRepoFix,
  SystemCapabilities,
} from '../types';

interface IntegrationsViewProps {
  projects: Project[];
  findings: Finding[];
  onDataChanged: () => void;
  onOpenActionCenter: (repoFullName: string) => void;
  onInspectFindings: (projectId: string) => void;
}

const STATE_BADGE_MAP: Record<
  IntegrationState,
  { label: string; colorClass: string }
> = {
  not_connected: {
    label: 'Not connected',
    colorClass: 'text-[var(--text-secondary)]',
  },
  connecting: {
    label: 'Connecting…',
    colorClass: 'text-[var(--warning)]',
  },
  connected: {
    label: 'Connected',
    colorClass: 'text-[var(--success)]',
  },
  permission_limited: {
    label: 'Permission limited',
    colorClass: 'text-[var(--warning)]',
  },
  reauthorization_required: {
    label: 'Reauthorization required',
    colorClass: 'text-[var(--danger)]',
  },
  connection_failed: {
    label: 'Connection failed',
    colorClass: 'text-[var(--danger)]',
  },
  disconnected: {
    label: 'Disconnected',
    colorClass: 'text-[var(--text-secondary)]',
  },
};

export function Integrations({
  projects,
  findings,
  onDataChanged,
  onOpenActionCenter,
  onInspectFindings,
}: IntegrationsViewProps) {
  const { firebaseUser } = useAuth();
  const [capabilities, setCapabilities] = useState<SystemCapabilities | null>(null);
  const [integration, setIntegration] = useState<GitHubIntegrationStatus | null>(
    null,
  );
  const [loadingStatus, setLoadingStatus] = useState(true);
  const [statusError, setStatusError] = useState<string | null>(null);
  const [startingAuth, setStartingAuth] = useState(false);
  const [scopeMode, setScopeMode] = useState<'public' | 'full'>('public');
  const [fallbackAuthorizeUrl, setFallbackAuthorizeUrl] = useState<string | null>(
    null,
  );
  const [disconnecting, setDisconnecting] = useState(false);
  const authResultReceivedRef = useRef(false);
  const popupPollTimerRef = useRef<number | null>(null);

  const [repos, setRepos] = useState<GithubRepoSummary[]>([]);
  const [selectedRepos, setSelectedRepos] = useState<string[]>([]);
  const [loadingRepos, setLoadingRepos] = useState(false);
  const [savingSelection, setSavingSelection] = useState(false);
  const [reposError, setReposError] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [visibilityFilter, setVisibilityFilter] = useState<
    'all' | 'private' | 'public'
  >('all');

  const [scanningRepo, setScanningRepo] = useState<string | null>(null);
  const [scanError, setScanError] = useState<string | null>(null);
  const [lastScanResult, setLastScanResult] = useState<{
    project: Project;
    summary: string;
    proposedFixes: ProposedRepoFix[];
  } | null>(null);
  const [feedback, setFeedback] = useState<string | null>(null);

  const loadRepositories = useCallback(async () => {
    setLoadingRepos(true);
    setReposError(null);
    try {
      const res = await apiFetch<{
        repositories: GithubRepoSummary[];
        selectedRepos: string[];
        state: IntegrationState;
        permissions: Record<string, string> | null;
      }>('/api/integrations/github/repositories');
      setRepos(res.repositories);
      setSelectedRepos(res.selectedRepos);
    } catch (err: unknown) {
      setReposError(
        err instanceof Error ? err.message : 'Unable to fetch GitHub repositories.',
      );
    } finally {
      setLoadingRepos(false);
    }
  }, []);

  const loadStatus = useCallback(async () => {
    setLoadingStatus(true);
    setStatusError(null);
    try {
      const res = await apiFetch<GithubAppIntegrationResponse>(
        '/api/integrations/github/status',
      );
      setCapabilities(res.capabilities);
      setIntegration(res.integration);
      setSelectedRepos(res.integration.selectedRepos ?? []);

      if (
        res.integration.state === 'connected' ||
        res.integration.state === 'permission_limited'
      ) {
        await loadRepositories();
      } else {
        setRepos([]);
      }
    } catch (err: unknown) {
      setStatusError(
        err instanceof Error ? err.message : 'Failed to load integration status.',
      );
    } finally {
      setLoadingStatus(false);
    }
  }, [loadRepositories]);

  useEffect(() => {
    loadStatus();
  }, [loadStatus]);

  useEffect(() => {
    return () => {
      if (popupPollTimerRef.current !== null) {
        window.clearInterval(popupPollTimerRef.current);
        popupPollTimerRef.current = null;
      }
    };
  }, []);

  useEffect(() => {
    const handleMessage = (event: MessageEvent) => {
      if (event.origin !== window.location.origin) return;
      if (
        event.data?.type === 'GITHUB_APP_OAUTH_RESULT' ||
        event.data?.type === 'GITHUB_APP_INSTALLATION_RESULT' ||
        event.data?.type === 'OAUTH_AUTH_SUCCESS' ||
        event.data?.type === 'OAUTH_AUTH_ERROR'
      ) {
        authResultReceivedRef.current = true;
        if (popupPollTimerRef.current !== null) {
          window.clearInterval(popupPollTimerRef.current);
          popupPollTimerRef.current = null;
        }
        setStartingAuth(false);
        setFallbackAuthorizeUrl(null);
        if (event.data.ok || event.data?.type === 'OAUTH_AUTH_SUCCESS') {
          if (event.data.requested) {
            setFeedback(
              'GitHub App installation request submitted to your organization administrator.',
            );
          } else if (event.data.needsInstallation) {
            setFeedback(
              `GitHub account @${event.data.login || 'authorized'} linked! Please complete repository installation on GitHub.`,
            );
          } else {
            setFeedback(
              event.data.login
                ? `Connected GitHub as @${event.data.login}.`
                : 'GitHub connected successfully.',
            );
          }
        } else if (event.data.error) {
          const stepLabel = event.data.errorStep
            ? `Failed step: ${String(event.data.errorStep).replace(/_/g, ' ')}`
            : null;
          const refLabel = event.data.correlationId
            ? `Ref: ${String(event.data.correlationId)}`
            : null;
          const suffix = [stepLabel, refLabel].filter(Boolean).join(' · ');
          setStatusError(
            suffix ? `${String(event.data.error)} (${suffix})` : String(event.data.error),
          );
        }
        loadStatus();
        onDataChanged();
      }
    };
    window.addEventListener('message', handleMessage);
    return () => window.removeEventListener('message', handleMessage);
  }, [loadStatus, onDataChanged]);

  useEffect(() => {
    if (typeof window !== 'undefined') {
      const search = window.location.search;
      if (search) {
        const params = new URLSearchParams(search);
        if (params.get('integration') === 'github') {
          const status = params.get('status');
          const setupAction = params.get('setup_action');
          const err = params.get('error');
          const errStep = params.get('errorStep');
          const corrId = params.get('correlationId');
          if (status === 'connected') {
            setFeedback(
              setupAction === 'update'
                ? 'GitHub App repository access updated.'
                : 'GitHub App installed and connected successfully.',
            );
            loadStatus();
            onDataChanged();
          } else if (status === 'requested') {
            setFeedback(
              'GitHub App installation request submitted to your organization administrator.',
            );
            loadStatus();
          } else if (status === 'error') {
            const baseMsg = err
              ? decodeURIComponent(err)
              : 'GitHub App installation or authorization failed.';
            const suffix = [
              errStep ? `Failed step: ${errStep.replace(/_/g, ' ')}` : null,
              corrId ? `Ref: ${corrId}` : null,
            ]
              .filter(Boolean)
              .join(' · ');
            setStatusError(suffix ? `${baseMsg} (${suffix})` : baseMsg);
            loadStatus();
          }
          const cleanUrl = window.location.pathname + window.location.hash;
          window.history.replaceState({}, '', cleanUrl);
        }
      }
    }
  }, [loadStatus, onDataChanged]);

  const handleCancelConnecting = useCallback(async () => {
    if (popupPollTimerRef.current !== null) {
      window.clearInterval(popupPollTimerRef.current);
      popupPollTimerRef.current = null;
    }
    setStartingAuth(false);
    setFallbackAuthorizeUrl(null);
    try {
      const res = await apiFetch<GithubAppIntegrationResponse>(
        '/api/integrations/github/connect/cancel',
        { method: 'POST' },
      );
      setCapabilities(res.capabilities);
      setIntegration(res.integration);
    } catch {
      await loadStatus();
    }
  }, [loadStatus]);

  const handleStartGithubAuth = async (mode: 'install' | 'authorize' = 'install') => {
    if (popupPollTimerRef.current !== null) {
      window.clearInterval(popupPollTimerRef.current);
      popupPollTimerRef.current = null;
    }
    authResultReceivedRef.current = false;
    setStartingAuth(true);
    setStatusError(null);
    setFeedback(null);
    setFallbackAuthorizeUrl(null);
    try {
      let targetUrl: string;
      // In GitHub App mode, primary install action strictly opens installUrl; authorizeUrl is used when linking an existing installation or in OAuth fallback mode
      if (capabilities?.githubAppConfigured !== false) {
        const res = await apiFetch<{
          provider: 'github_app' | 'github_oauth';
          authorizeUrl: string | null;
          installUrl: string | null;
        }>('/api/integrations/github/connect/start', {
          method: 'POST',
          body: JSON.stringify({ scopeMode, mode }),
        });

        if (res.provider === 'github_app') {
          if (mode === 'authorize') {
            if (!res.authorizeUrl) {
              throw new Error(
                'GitHub App OAuth authorization URL is unavailable. Verify GITHUB_APP_CLIENT_ID and GITHUB_APP_CLIENT_SECRET on the server.',
              );
            }
            targetUrl = res.authorizeUrl;
          } else {
            if (!res.installUrl) {
              throw new Error(
                'GitHub App installation URL is missing. Verify GITHUB_APP_SLUG on the server.',
              );
            }
            targetUrl = res.installUrl;
          }
        } else {
          if (!res.authorizeUrl) {
            throw new Error(
              'GitHub OAuth authorization URL is missing. Check server credentials.',
            );
          }
          targetUrl = res.authorizeUrl;
        }
      } else {
        const res = await apiFetch<{ url: string }>(
          `/api/auth/url?scopeMode=${scopeMode}`,
        );
        targetUrl = res.url;
      }

      setIntegration((prev) => (prev ? { ...prev, state: 'connecting' } : prev));
      const isMobile =
        typeof navigator !== 'undefined' &&
        /Mobi|Android|iPhone|iPad|iPod/i.test(navigator.userAgent);

      if (isMobile) {
        window.location.href = targetUrl;
        return;
      }

      const width = 640;
      const height = 760;
      const left = window.screenX + Math.max(0, (window.outerWidth - width) / 2);
      const top = window.screenY + Math.max(0, (window.outerHeight - height) / 2);
      const popup = window.open(
        targetUrl,
        'hackera-github-install',
        `width=${width},height=${height},left=${left},top=${top},resizable=yes,scrollbars=yes`,
      );
      if (!popup) {
        setFallbackAuthorizeUrl(targetUrl);
        setStartingAuth(false);
      } else {
        popupPollTimerRef.current = window.setInterval(() => {
          try {
            if (popup.closed) {
              if (popupPollTimerRef.current !== null) {
                window.clearInterval(popupPollTimerRef.current);
                popupPollTimerRef.current = null;
              }
              setStartingAuth(false);
              window.setTimeout(async () => {
                if (authResultReceivedRef.current) return;
                try {
                  const statusRes = await apiFetch<GithubAppIntegrationResponse>(
                    '/api/integrations/github/status',
                  );
                  setCapabilities(statusRes.capabilities);
                  setIntegration(statusRes.integration);

                  if (statusRes.integration.state === 'connecting') {
                    const cancelled = await apiFetch<GithubAppIntegrationResponse>(
                      '/api/integrations/github/connect/cancel',
                      { method: 'POST' },
                    );
                    setCapabilities(cancelled.capabilities);
                    setIntegration(cancelled.integration);
                    setStatusError(
                      cancelled.capabilities.githubAppConfigured
                        ? cancelled.capabilities.githubAppOAuthConfigured
                          ? 'GitHub setup window closed before completing the callback. If Hackera v2 is already installed on your account, click "Connect Existing Installation" below or save permissions on GitHub with "Redirect on update" enabled.'
                          : 'GitHub setup window closed before completing the callback. If Hackera v2 is already installed on your GitHub account, open Configure on GitHub, ensure "Redirect on update" is enabled in your GitHub App settings, and click Save.'
                        : 'GitHub authorization window closed before completing sign-in.',
                    );
                  } else if (
                    statusRes.integration.state === 'connected' ||
                    statusRes.integration.state === 'permission_limited'
                  ) {
                    await loadRepositories();
                    onDataChanged();
                  }
                } catch {
                  await loadStatus();
                }
              }, 450);
            }
          } catch {
            if (popupPollTimerRef.current !== null) {
              window.clearInterval(popupPollTimerRef.current);
              popupPollTimerRef.current = null;
            }
            setStartingAuth(false);
          }
        }, 700);
      }
    } catch (err: unknown) {
      await apiFetch('/api/integrations/github/connect/cancel', {
        method: 'POST',
      }).catch(() => undefined);
      setStatusError(
        err instanceof Error ? err.message : 'Unable to start GitHub authorization.',
      );
      setStartingAuth(false);
    }
  };

  const handleToggleRepoSelection = (fullName: string) => {
    setSelectedRepos((prev) =>
      prev.includes(fullName)
        ? prev.filter((r) => r !== fullName)
        : [...prev, fullName],
    );
  };

  const handleSaveSelection = async () => {
    setSavingSelection(true);
    setFeedback(null);
    setReposError(null);
    try {
      const res = await apiFetch<{ selectedRepos: string[] }>(
        '/api/integrations/github/repositories/selection',
        {
          method: 'PUT',
          body: JSON.stringify({ selectedRepos }),
        },
      );
      setSelectedRepos(res.selectedRepos);
      if (firebaseUser) {
        await recordActivity(
          firebaseUser.uid,
          'github_repos_selected',
          `Updated selected GitHub repositories (${res.selectedRepos.length} enabled).`,
        );
      }
      setFeedback(
        `Saved ${res.selectedRepos.length} selected repository${res.selectedRepos.length === 1 ? '' : 'ies'}.`,
      );
      onDataChanged();
    } catch (err: unknown) {
      setReposError(
        err instanceof Error ? err.message : 'Failed to save repository selection.',
      );
    } finally {
      setSavingSelection(false);
    }
  };

  const handleRunScan = async (fullName: string) => {
    if (!firebaseUser) return;
    setScanningRepo(fullName);
    setScanError(null);
    setLastScanResult(null);
    try {
      const res = await apiFetch<{
        repoFullName: string;
        outcome: ServerScanOutcome;
        proposedFixes: ProposedRepoFix[];
      }>('/api/action-center/inspect', {
        method: 'POST',
        body: JSON.stringify({ repoFullName: fullName }),
      });
      const persisted = await upsertGithubProjectFromScan(
        firebaseUser.uid,
        res.repoFullName,
        res.outcome,
        'action_center_inspect',
      );
      setLastScanResult({
        project: persisted.project,
        summary: persisted.summary,
        proposedFixes: res.proposedFixes,
      });
      onDataChanged();
    } catch (err: unknown) {
      setScanError(
        err instanceof Error ? err.message : `Scan failed for ${fullName}.`,
      );
    } finally {
      setScanningRepo(null);
    }
  };

  const handleDisconnect = async () => {
    setDisconnecting(true);
    setStatusError(null);
    setFeedback(null);
    try {
      const res = await apiFetch<{
        disconnected: boolean;
        revokedUpstream: boolean;
        integration: GitHubIntegrationStatus;
      }>('/api/integrations/github/disconnect', { method: 'POST' });
      setIntegration(res.integration);
      setRepos([]);
      setSelectedRepos([]);
      setLastScanResult(null);
      setFeedback(
        res.revokedUpstream
          ? 'GitHub disconnected and upstream access grant revoked.'
          : 'GitHub disconnected from your HACKERA workspace.',
      );
      if (firebaseUser) {
        await recordActivity(
          firebaseUser.uid,
          'github_disconnected',
          'Disconnected GitHub repository integration.',
        );
      }
      onDataChanged();
    } catch (err: unknown) {
      setStatusError(
        err instanceof Error ? err.message : 'Failed to disconnect GitHub.',
      );
    } finally {
      setDisconnecting(false);
    }
  };

  const connectedProjectMap = useMemo(() => {
    const map = new Map<string, Project>();
    for (const p of projects) {
      if (p.assetType === 'github') {
        map.set(p.target.toLowerCase(), p);
      }
    }
    return map;
  }, [projects]);

  const openFindingsByProject = useMemo(() => {
    const counts = new Map<string, number>();
    for (const f of findings) {
      if (f.status === 'open' || f.status === 'in_progress') {
        counts.set(f.projectId, (counts.get(f.projectId) ?? 0) + 1);
      }
    }
    return counts;
  }, [findings]);

  const filteredRepos = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return repos.filter((r) => {
      if (visibilityFilter === 'private' && !r.private) return false;
      if (visibilityFilter === 'public' && r.private) return false;
      if (q && !r.fullName.toLowerCase().includes(q)) return false;
      return true;
    });
  }, [repos, searchQuery, visibilityFilter]);

  const currentState: IntegrationState = integration?.state ?? 'not_connected';
  const stateBadge = STATE_BADGE_MAP[currentState];
  const isConnectedOrLimited =
    currentState === 'connected' || currentState === 'permission_limited';

  return (
    <div className="space-y-6">
      {feedback && (
        <div
          role="status"
          className="glass-sage flex items-center justify-between gap-3 rounded-xl px-4 py-3 text-xs text-[var(--sea-green-deep)]"
        >
          <span className="min-w-0 break-words">{feedback}</span>
          <button
            type="button"
            onClick={() => setFeedback(null)}
            className="shrink-0 font-medium underline cursor-pointer"
          >
            Dismiss
          </button>
        </div>
      )}

      {statusError &&
        (!integration?.lastError || !statusError.includes(integration.lastError)) && (
          <div
            role="alert"
            className="rounded-xl border border-[var(--danger)]/35 bg-[var(--danger)]/5 px-4 py-3 text-xs text-[var(--danger)] break-words"
          >
            {statusError}
          </div>
        )}

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        <section className="glass-card min-w-0 rounded-xl p-4 sm:p-5 lg:col-span-8 space-y-4">
          <div className="flex flex-col gap-3 border-b border-[var(--border)] pb-4 sm:flex-row sm:items-start sm:justify-between">
            <div className="flex items-start gap-3 min-w-0">
              <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-[var(--border)] bg-[var(--surface-secondary)] text-[var(--sea-green-deep)]">
                <GitBranch className="h-4.5 w-4.5" aria-hidden="true" />
              </div>
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <h2 className="font-display text-base font-semibold text-[var(--text-primary)]">
                    GitHub Repository Connection
                  </h2>
                  <span className={`text-xs font-semibold ${stateBadge.colorClass}`}>
                    {loadingStatus ? 'Checking…' : stateBadge.label}
                  </span>
                </div>
                <p className="mt-1 text-xs text-[var(--text-secondary)]">
                  Connect once via GitHub {capabilities?.githubAppConfigured ? 'App' : 'OAuth'}—tokens stay encrypted server-side.
                </p>
              </div>
            </div>

            {isConnectedOrLimited && integration?.accountLogin && (
              <div className="flex items-center gap-2.5 shrink-0">
                {integration.avatarUrl && (
                  <img
                    src={integration.avatarUrl}
                    alt={integration.accountLogin}
                    referrerPolicy="no-referrer"
                    className="h-8 w-8 rounded-full border border-[var(--border-strong)]"
                  />
                )}
                <div className="text-left sm:text-right">
                  <p className="text-xs font-semibold text-[var(--text-primary)]">
                    @{integration.accountLogin}
                  </p>
                  <p className="text-[11px] text-[var(--text-secondary)]">
                    {integration.canCreatePullRequests
                      ? 'PR write verified'
                      : 'Read-only access'}
                  </p>
                </div>
              </div>
            )}
          </div>

          {!isConnectedOrLimited && !capabilities?.githubAppConfigured && (
            <div className="flex flex-col gap-3 rounded-xl border border-[var(--border)] bg-[var(--surface-secondary)]/55 p-3.5 text-xs sm:flex-row sm:items-center sm:justify-between">
              <div>
                <span className="font-semibold text-[var(--text-primary)]">
                  OAuth Scope Mode
                </span>
                <p className="text-[var(--text-secondary)]">
                  Choose public-only or full private + PR access.
                </p>
              </div>
              <div className="grid grid-cols-2 gap-1 rounded-lg bg-[var(--surface)] p-1 border border-[var(--border)] sm:inline-flex">
                <button
                  type="button"
                  onClick={() => setScopeMode('public')}
                  className={`rounded-md px-3 py-1.5 font-medium cursor-pointer ${
                    scopeMode === 'public'
                      ? 'bg-[var(--sea-green-soft)] text-[var(--sea-green-deep)]'
                      : 'text-[var(--text-secondary)]'
                  }`}
                >
                  Public repos
                </button>
                <button
                  type="button"
                  onClick={() => setScopeMode('full')}
                  className={`rounded-md px-3 py-1.5 font-medium cursor-pointer ${
                    scopeMode === 'full'
                      ? 'bg-[var(--sea-green-soft)] text-[var(--sea-green-deep)]'
                      : 'text-[var(--text-secondary)]'
                  }`}
                >
                  All repos + PR
                </button>
              </div>
            </div>
          )}

          {(integration && !integration.configured) ||
          capabilities?.githubAppSlugError ||
          capabilities?.githubAppIdError ||
          capabilities?.githubAppClientIdError ||
          capabilities?.githubAppPrivateKeyError ? (
            <div className="glass-sage rounded-xl p-4 text-xs text-[var(--text-secondary)] space-y-2">
              <p className="font-semibold text-[var(--sea-green-deep)]">
                {capabilities?.githubAppSlugError ||
                capabilities?.githubAppIdError ||
                capabilities?.githubAppClientIdError ||
                capabilities?.githubAppPrivateKeyError
                  ? 'GitHub App configuration needs attention'
                  : 'GitHub App / OAuth credentials not configured yet'}
              </p>
              {capabilities?.githubAppSlugError && (
                <p className="text-[var(--danger)]">{capabilities.githubAppSlugError}</p>
              )}
              {capabilities?.githubAppIdError && (
                <p className="text-[var(--danger)]">{capabilities.githubAppIdError}</p>
              )}
              {capabilities?.githubAppClientIdError && (
                <p className="text-[var(--danger)]">{capabilities.githubAppClientIdError}</p>
              )}
              {capabilities?.githubAppPrivateKeyError && (
                <p className="text-[var(--danger)]">{capabilities.githubAppPrivateKeyError}</p>
              )}
              <p>
                For GitHub App mode, set{' '}
                <code className="font-mono text-[var(--text-primary)]">GITHUB_APP_ID</code>,{' '}
                <code className="font-mono text-[var(--text-primary)]">
                  GITHUB_APP_PRIVATE_KEY
                </code>
                , and{' '}
                <code className="font-mono text-[var(--text-primary)]">GITHUB_APP_SLUG</code>{' '}
                (or OAuth fallback{' '}
                <code className="font-mono text-[var(--text-primary)]">GITHUB_CLIENT_ID</code> &{' '}
                <code className="font-mono text-[var(--text-primary)]">
                  GITHUB_CLIENT_SECRET
                </code>
                ).
              </p>
              {capabilities && (
                <p>
                  Setup / Callback URL:{' '}
                  <code className="font-mono text-[var(--text-primary)] break-all">
                    {capabilities.githubAppConfigured
                      ? capabilities.githubAppCallbackUrl || capabilities.githubCallbackUrl
                      : capabilities.githubOAuthCallbackUrl || capabilities.githubCallbackUrl}
                  </code>
                </p>
              )}
              <p>
                Public GitHub repository URLs can still be inspected and previewed
                right now in <strong className="text-[var(--text-primary)]">Action Center</strong>.
              </p>
            </div>
          ) : null}

          {integration?.lastError && (
            <div
              role="alert"
              className={`flex items-start gap-2.5 rounded-xl border p-3.5 text-xs ${
                currentState === 'connection_failed' ||
                currentState === 'reauthorization_required'
                  ? 'border-[var(--danger)]/35 bg-[var(--danger)]/5 text-[var(--danger)]'
                  : 'border-[var(--warning)]/35 bg-[var(--warning)]/5 text-[var(--warning)]'
              }`}
            >
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
              <div className="min-w-0 space-y-1">
                {(integration.lastErrorStep || integration.lastErrorCategory) && (
                  <p className="font-semibold">
                    {integration.lastErrorStep
                      ? `Failed step: ${integration.lastErrorStep.replace(/_/g, ' ')}`
                      : 'Authorization failed'}
                    {integration.lastErrorCategory
                      ? ` · ${integration.lastErrorCategory}`
                      : ''}
                  </p>
                )}
                <p className="break-words">{integration.lastError}</p>
                {integration.lastCorrelationId && (
                  <p className="text-[11px] opacity-80 font-mono">
                    Ref: {integration.lastCorrelationId}
                  </p>
                )}
              </div>
            </div>
          )}

          {isConnectedOrLimited && (
            <div className="glass-sage rounded-xl p-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <p className="text-xs font-semibold text-[var(--sea-green-deep)]">
                  Permission Transparency
                </p>
                <span className="text-[11px] text-[var(--text-secondary)]">
                  {integration?.lastVerifiedAt
                    ? `Verified ${new Date(integration.lastVerifiedAt).toLocaleString()}`
                    : 'Verified session'}
                </span>
              </div>
              <div className="grid grid-cols-1 gap-2 text-xs sm:grid-cols-3">
                <div className="rounded-lg border border-[var(--border)] bg-[var(--surface)]/80 px-3 py-2">
                  <span className="block text-[11px] text-[var(--text-secondary)]">
                    Code contents
                  </span>
                  <span className="font-semibold capitalize text-[var(--text-primary)]">
                    {integration?.permissions?.contents ??
                      (integration?.canCreatePullRequests ? 'write' : 'read')}
                  </span>
                </div>
                <div className="rounded-lg border border-[var(--border)] bg-[var(--surface)]/80 px-3 py-2">
                  <span className="block text-[11px] text-[var(--text-secondary)]">
                    Pull requests
                  </span>
                  <span className="font-semibold capitalize text-[var(--text-primary)]">
                    {integration?.permissions?.pull_requests ??
                      (integration?.canCreatePullRequests ? 'write' : 'read')}
                  </span>
                </div>
                <div className="rounded-lg border border-[var(--border)] bg-[var(--surface)]/80 px-3 py-2">
                  <span className="block text-[11px] text-[var(--text-secondary)]">
                    Human approval
                  </span>
                  <span className="font-semibold text-[var(--success)]">
                    Always required
                  </span>
                </div>
              </div>
            </div>
          )}

          <div className="flex flex-wrap items-center gap-2.5">
            {!isConnectedOrLimited ? (
              <>
                <button
                  type="button"
                  disabled={startingAuth || loadingStatus}
                  onClick={() => handleStartGithubAuth('install')}
                  className="glass-btn-primary inline-flex min-h-[40px] w-full sm:w-auto items-center justify-center gap-2 rounded-lg px-4 py-2 text-xs font-semibold disabled:opacity-60 whitespace-nowrap cursor-pointer"
                >
                  <GitBranch className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>
                    {startingAuth
                      ? capabilities?.githubAppConfigured
                        ? 'Opening GitHub App…'
                        : 'Opening GitHub…'
                      : currentState === 'reauthorization_required' ||
                          currentState === 'connection_failed' ||
                          currentState === 'disconnected'
                        ? capabilities?.githubAppConfigured
                          ? 'Reconnect GitHub App'
                          : 'Reconnect GitHub'
                        : capabilities?.githubAppConfigured
                          ? 'Install GitHub App'
                          : 'Connect GitHub'}
                  </span>
                </button>
                {capabilities?.githubAppConfigured &&
                  capabilities?.githubAppOAuthConfigured && (
                    <button
                      type="button"
                      disabled={startingAuth || loadingStatus}
                      onClick={() => handleStartGithubAuth('authorize')}
                      className="glass-btn-secondary inline-flex min-h-[40px] w-full sm:w-auto items-center justify-center gap-2 rounded-lg px-4 py-2 text-xs font-medium disabled:opacity-60 whitespace-nowrap cursor-pointer"
                    >
                      <span>Connect Existing Installation</span>
                    </button>
                  )}
                {(currentState === 'connecting' || startingAuth) && (
                  <button
                    type="button"
                    onClick={handleCancelConnecting}
                    className="glass-btn-secondary inline-flex min-h-[40px] items-center justify-center rounded-lg px-3 py-2 text-xs font-medium text-[var(--text-secondary)] whitespace-nowrap cursor-pointer"
                  >
                    Cancel
                  </button>
                )}
              </>
            ) : (
              <>
                <button
                  type="button"
                  onClick={loadRepositories}
                  disabled={loadingRepos}
                  className="glass-btn-secondary inline-flex min-h-[38px] flex-1 sm:flex-initial items-center justify-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-medium disabled:opacity-60 whitespace-nowrap cursor-pointer"
                >
                  <RefreshCw
                    className={`h-3.5 w-3.5 ${loadingRepos ? 'animate-spin' : ''}`}
                    aria-hidden="true"
                  />
                  <span>Refresh Repositories</span>
                </button>
                {integration?.manageInstallationUrl && (
                  <a
                    href={integration.manageInstallationUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="glass-btn-secondary inline-flex min-h-[38px] flex-1 sm:flex-initial items-center justify-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-medium whitespace-nowrap"
                  >
                    <Settings className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>
                      {integration.installationId
                        ? 'Manage GitHub Access'
                        : 'Install on Repositories'}
                    </span>
                    <ExternalLink className="h-3 w-3" aria-hidden="true" />
                  </a>
                )}
                <button
                  type="button"
                  disabled={disconnecting}
                  onClick={handleDisconnect}
                  className="glass-btn-secondary inline-flex min-h-[38px] items-center justify-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-medium text-[var(--danger)] disabled:opacity-60 whitespace-nowrap cursor-pointer"
                >
                  <Unplug className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>{disconnecting ? 'Disconnecting…' : 'Disconnect'}</span>
                </button>
              </>
            )}

            {fallbackAuthorizeUrl && (
              <a
                href={fallbackAuthorizeUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="glass-btn-primary inline-flex min-h-[40px] items-center justify-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-medium whitespace-nowrap"
              >
                <span>Open GitHub authorization window</span>
                <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
              </a>
            )}
          </div>
        </section>

        <section className="glass-card min-w-0 rounded-xl p-4 sm:p-5 lg:col-span-4 space-y-4">
          <div className="flex items-start gap-3">
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-[var(--border)] bg-[var(--surface-secondary)] text-[var(--sea-green-deep)]">
              <Sparkles className="h-4.5 w-4.5" aria-hidden="true" />
            </div>
            <div className="min-w-0">
              <h2 className="font-display text-base font-semibold text-[var(--text-primary)]">
                HACKERA Managed AI
              </h2>
              <p className="mt-0.5 text-xs text-[var(--text-secondary)]">
                Server-managed AI Security Coach & Guide.
              </p>
            </div>
          </div>

          <div className="glass-sage rounded-xl p-3.5 text-xs flex items-center justify-between gap-2">
            <span className="text-[var(--text-secondary)]">Status</span>
            <span
              className={`font-semibold ${
                capabilities?.aiConfigured
                  ? 'text-[var(--success)]'
                  : 'text-[var(--warning)]'
              }`}
            >
              {capabilities?.aiConfigured
                ? 'Active (Server-managed)'
                : 'Deterministic fallback'}
            </span>
          </div>

          <div className="flex items-start gap-2 text-xs text-[var(--text-secondary)]">
            <Lock className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[var(--sea-green-dark)]" aria-hidden="true" />
            <span>
              Sensitive tokens and PII are automatically redacted before any
              finding context is sent to Gemini.
            </span>
          </div>
        </section>
      </div>

      {isConnectedOrLimited && (
        <section className="glass-card min-w-0 rounded-xl p-4 sm:p-5 space-y-4">
          <div className="flex flex-col gap-3 border-b border-[var(--border)] pb-4 sm:flex-row sm:items-center sm:justify-between">
            <div className="min-w-0">
              <h2 className="font-display text-base font-semibold text-[var(--text-primary)]">
                Authorized Repositories ({repos.length})
              </h2>
              <p className="mt-0.5 text-xs text-[var(--text-secondary)]">
                Select repositories to monitor, run a security scan, or open Action Center to preview fixes.
              </p>
            </div>
            <button
              type="button"
              disabled={savingSelection || repos.length === 0}
              onClick={handleSaveSelection}
              className="glass-btn-primary min-h-[40px] w-full sm:w-auto rounded-lg px-4 py-2 text-xs font-semibold disabled:opacity-50 whitespace-nowrap cursor-pointer"
            >
              {savingSelection ? 'Saving…' : 'Save selected repositories'}
            </button>
          </div>

          <div className="flex flex-col gap-2.5 sm:flex-row sm:items-center sm:justify-between">
            <div className="relative flex-1 sm:max-w-md">
              <Search
                className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[var(--text-muted)]"
                aria-hidden="true"
              />
              <input
                type="search"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Filter repositories…"
                className="min-h-[38px] w-full rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] pl-9 pr-3 py-2 text-xs text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:border-[var(--sea-green-dark)] focus:outline-none"
              />
            </div>

            <div className="grid grid-cols-3 sm:inline-flex items-center gap-1 rounded-lg bg-[var(--surface-secondary)] p-1">
              {(['all', 'private', 'public'] as const).map((vis) => (
                <button
                  key={vis}
                  type="button"
                  onClick={() => setVisibilityFilter(vis)}
                  className={`rounded-md px-3 py-1.5 text-xs font-medium capitalize whitespace-nowrap cursor-pointer ${
                    visibilityFilter === vis
                      ? 'bg-[var(--surface)] text-[var(--sea-green-deep)] shadow-sm'
                      : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
                  }`}
                >
                  {vis}
                </button>
              ))}
            </div>
          </div>

          {reposError && (
            <div className="rounded-lg border border-[var(--danger)]/35 bg-[var(--danger)]/5 px-3.5 py-2.5 text-xs text-[var(--danger)]">
              {reposError}
            </div>
          )}

          {scanError && (
            <div className="rounded-lg border border-[var(--danger)]/35 bg-[var(--danger)]/5 px-3.5 py-2.5 text-xs text-[var(--danger)]">
              {scanError}
            </div>
          )}

          {lastScanResult && (
            <div className="glass-sage rounded-xl p-4 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
              <div className="min-w-0">
                <div className="flex items-center gap-2 text-xs font-semibold text-[var(--sea-green-deep)]">
                  <ShieldCheck className="h-4 w-4 shrink-0" aria-hidden="true" />
                  <span>Scan completed for {lastScanResult.project.target}</span>
                </div>
                <p className="mt-1 text-xs text-[var(--text-secondary)]">
                  {lastScanResult.summary} ({lastScanResult.proposedFixes.length} fix preview
                  {lastScanResult.proposedFixes.length === 1 ? '' : 's'} ready)
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2 shrink-0">
                <button
                  type="button"
                  onClick={() => onInspectFindings(lastScanResult.project.id)}
                  className="glass-btn-secondary rounded-lg px-3 py-1.5 text-xs font-medium whitespace-nowrap cursor-pointer"
                >
                  Inspect findings
                </button>
                <button
                  type="button"
                  onClick={() => onOpenActionCenter(lastScanResult.project.target)}
                  className="glass-btn-primary inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold whitespace-nowrap cursor-pointer"
                >
                  <span>Review fixes</span>
                  <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
              </div>
            </div>
          )}

          {loadingRepos && repos.length === 0 ? (
            <div className="rounded-xl border border-dashed border-[var(--border-strong)] bg-[var(--surface-secondary)]/45 p-8 text-center text-xs text-[var(--text-secondary)]">
              Loading authorized repositories…
            </div>
          ) : filteredRepos.length === 0 ? (
            <div className="rounded-xl border border-dashed border-[var(--border-strong)] bg-[var(--surface-secondary)]/45 p-8 text-center text-xs text-[var(--text-secondary)]">
              {repos.length === 0
                ? 'No repositories were exposed to the GitHub authorization yet.'
                : 'No repositories match your current filter.'}
            </div>
          ) : (
            <ul className="divide-y divide-[var(--border)]">
              {filteredRepos.map((repo) => {
                const checked = selectedRepos.includes(repo.fullName);
                const connectedProj = connectedProjectMap.get(repo.fullName.toLowerCase());
                const openCount = connectedProj
                  ? openFindingsByProject.get(connectedProj.id) ?? 0
                  : 0;
                const isScanning = scanningRepo === repo.fullName;

                return (
                  <li
                    key={repo.id}
                    className="flex flex-col gap-3 py-4 sm:flex-row sm:items-center sm:justify-between"
                  >
                    <div className="flex items-start gap-3 min-w-0">
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => handleToggleRepoSelection(repo.fullName)}
                        aria-label={`Select ${repo.fullName}`}
                        className="mt-1 h-4 w-4 accent-[var(--sea-green-deep)] cursor-pointer"
                      />
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-2 text-sm font-medium text-[var(--text-primary)]">
                          <span className="truncate">{repo.fullName}</span>
                          <span className="text-xs font-normal text-[var(--text-muted)]">
                            {repo.private ? 'Private' : 'Public'}
                          </span>
                          {repo.language && (
                            <span className="text-xs font-normal text-[var(--text-secondary)]">
                              · {repo.language}
                            </span>
                          )}
                        </div>
                        <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-[var(--text-secondary)]">
                          <span>Branch: {repo.defaultBranch}</span>
                          {repo.permissions && (
                            <span>
                              Access: {repo.permissions.push || repo.permissions.admin ? 'Read/Write' : 'Read-only'}
                            </span>
                          )}
                          {connectedProj ? (
                            <span className="inline-flex items-center gap-1 text-[var(--success)]">
                              <CheckCircle2 className="h-3 w-3" aria-hidden="true" />
                              {openCount} open finding{openCount === 1 ? '' : 's'}
                            </span>
                          ) : (
                            <span className="inline-flex items-center gap-1 text-[var(--text-muted)]">
                              <AlertCircle className="h-3 w-3" aria-hidden="true" />
                              Not scanned yet
                            </span>
                          )}
                        </div>
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-2 shrink-0 w-full sm:w-auto">
                      <button
                        type="button"
                        disabled={isScanning}
                        onClick={() => handleRunScan(repo.fullName)}
                        className="glass-btn-primary inline-flex min-h-[38px] flex-1 sm:flex-initial items-center justify-center gap-1.5 rounded-lg px-3.5 py-1.5 text-xs font-semibold disabled:opacity-60 whitespace-nowrap cursor-pointer"
                      >
                        <RefreshCw
                          className={`h-3.5 w-3.5 ${isScanning ? 'animate-spin' : ''}`}
                          aria-hidden="true"
                        />
                        <span>{isScanning ? 'Scanning…' : 'Run Security Scan'}</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => onOpenActionCenter(repo.fullName)}
                        className="glass-btn-secondary min-h-[38px] flex-1 sm:flex-initial rounded-lg px-3 py-1.5 text-xs font-medium whitespace-nowrap cursor-pointer"
                      >
                        Action Center
                      </button>
                    </div>
                  </li>
                );
              })}
            </ul>
          )}
        </section>
      )}
    </div>
  );
}
