import { useCallback, useEffect, useMemo, useState } from 'react';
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
    label: 'Installing…',
    colorClass: 'text-[var(--warning)]',
  },
  connected: {
    label: 'Connected',
    colorClass: 'text-[var(--success)]',
  },
  permission_limited: {
    label: 'Permission limited (read-only)',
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
    const handleMessage = (event: MessageEvent) => {
      if (event.origin !== window.location.origin) return;
      if (
        event.data?.type === 'GITHUB_APP_OAUTH_RESULT' ||
        event.data?.type === 'GITHUB_APP_INSTALLATION_RESULT' ||
        event.data?.type === 'OAUTH_AUTH_SUCCESS' ||
        event.data?.type === 'OAUTH_AUTH_ERROR'
      ) {
        setStartingAuth(false);
        setFallbackAuthorizeUrl(null);
        if (event.data.ok || event.data?.type === 'OAUTH_AUTH_SUCCESS') {
          if (event.data.needsInstallation) {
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
          setStatusError(String(event.data.error));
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
          const err = params.get('error');
          if (status === 'connected') {
            setFeedback('GitHub App installed and connected successfully.');
            loadStatus();
            onDataChanged();
          } else if (status === 'error' && err) {
            setStatusError(decodeURIComponent(err));
          }
          const cleanUrl = window.location.pathname + window.location.hash;
          window.history.replaceState({}, '', cleanUrl);
        }
      }
    }
  }, [loadStatus, onDataChanged]);

  const handleStartGithubAuth = async () => {
    setStartingAuth(true);
    setStatusError(null);
    setFeedback(null);
    setFallbackAuthorizeUrl(null);
    try {
      let targetUrl: string;
      // In GitHub App mode, open installUrl; fallback to OAuth authorizeUrl only when App mode is not configured
      if (capabilities?.githubAppConfigured) {
        const res = await apiFetch<{
          authorizeUrl: string | null;
          installUrl: string | null;
        }>('/api/integrations/github/connect/start', {
          method: 'POST',
          body: JSON.stringify({ scopeMode }),
        });
        if (!res.installUrl) {
          throw new Error('GitHub App installation URL is missing. Check GITHUB_APP_SLUG.');
        }
        targetUrl = res.installUrl;
      } else if (capabilities?.githubOAuthConfigured) {
        const res = await apiFetch<{ url: string }>(
          `/api/auth/url?scopeMode=${scopeMode}`,
        );
        targetUrl = res.url;
      } else {
        const res = await apiFetch<{ authorizeUrl: string; installUrl: string | null }>(
          '/api/integrations/github/connect/start',
          {
            method: 'POST',
            body: JSON.stringify({ scopeMode }),
          },
        );
        targetUrl = res.installUrl || res.authorizeUrl;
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
        const pollInterval = window.setInterval(() => {
          try {
            if (popup.closed) {
              window.clearInterval(pollInterval);
              setStartingAuth(false);
              loadStatus();
            }
          } catch {
            window.clearInterval(pollInterval);
            setStartingAuth(false);
          }
        }, 1000);
      }
    } catch (err: unknown) {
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
    <div className="space-y-8">
      <div>
        <h2 className="font-display text-xl font-semibold text-[var(--text-primary)]">
          GitHub & Managed AI Integrations
        </h2>
        <p className="mt-1 text-sm text-[var(--text-secondary)]">
          Connect GitHub with one click using least-privilege OAuth scopes or
          GitHub App authorization—zero personal access tokens to copy or store.
        </p>
      </div>

      {feedback && (
        <div
          role="status"
          className="glass-sage flex items-center justify-between gap-3 rounded-xl px-4 py-3 text-xs text-[var(--sea-green-deep)]"
        >
          <span>{feedback}</span>
          <button
            type="button"
            onClick={() => setFeedback(null)}
            className="font-medium underline cursor-pointer"
          >
            Dismiss
          </button>
        </div>
      )}

      {statusError && (
        <div
          role="alert"
          className="rounded-xl border border-[var(--danger)]/35 bg-[var(--danger)]/5 px-4 py-3 text-xs text-[var(--danger)]"
        >
          {statusError}
        </div>
      )}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <section className="glass-card rounded-2xl p-6 lg:col-span-8 space-y-5">
          <div className="flex flex-col gap-4 border-b border-[var(--border)] pb-5 sm:flex-row sm:items-start sm:justify-between">
            <div className="flex items-start gap-3">
              <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-[var(--sea-green-soft)] text-[var(--sea-green-deep)]">
                <GitBranch className="h-5 w-5" aria-hidden="true" />
              </div>
              <div>
                <div className="flex flex-wrap items-center gap-2.5">
                  <h3 className="font-display text-base font-semibold text-[var(--text-primary)]">
                    GitHub Repository Connection
                  </h3>
                  <span className={`text-xs font-semibold ${stateBadge.colorClass}`}>
                    {loadingStatus ? 'Checking…' : stateBadge.label}
                  </span>
                </div>
                <p className="mt-1 text-xs text-[var(--text-secondary)]">
                  Authorize read & PR permissions via GitHub OAuth or GitHub App.
                  Tokens stay encrypted server-side and are never sent to the browser.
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
                <div className="text-right">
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

          {!isConnectedOrLimited && (
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[var(--border)] bg-[var(--surface-secondary)]/45 p-3.5 text-xs">
              <div>
                <span className="font-semibold text-[var(--text-primary)]">
                  OAuth Scope Mode
                </span>
                <p className="text-[var(--text-secondary)]">
                  Choose least-privilege public repos or full private + public repo access.
                </p>
              </div>
              <div className="flex items-center gap-1 rounded-lg bg-[var(--surface)] p-1 border border-[var(--border)]">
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
                  All repos (private + PR)
                </button>
              </div>
            </div>
          )}

          {integration && !integration.configured && (
            <div className="glass-sage rounded-xl p-4 text-xs text-[var(--text-secondary)] space-y-2">
              <p className="font-semibold text-[var(--sea-green-deep)]">
                GitHub OAuth / App credentials not set yet
              </p>
              <p>
                Configure{' '}
                <code className="font-mono text-[var(--text-primary)]">
                  GITHUB_CLIENT_ID
                </code>{' '}
                &{' '}
                <code className="font-mono text-[var(--text-primary)]">
                  GITHUB_CLIENT_SECRET
                </code>{' '}
                (or{' '}
                <code className="font-mono text-[var(--text-primary)]">
                  GITHUB_APP_CLIENT_ID
                </code>{' '}
                &{' '}
                <code className="font-mono text-[var(--text-primary)]">
                  GITHUB_APP_CLIENT_SECRET
                </code>
                ) to enable private repository scans & PR workflows.
              </p>
              {capabilities && (
                <p>
                  Callback URL:{' '}
                  <code className="font-mono text-[var(--text-primary)] break-all">
                    {capabilities.githubOAuthCallbackUrl || capabilities.githubCallbackUrl}
                  </code>
                </p>
              )}
              <p>
                Public GitHub repository URLs can still be inspected and previewed
                right now in <strong className="text-[var(--text-primary)]">Action Center</strong>.
              </p>
            </div>
          )}

          {integration?.lastError && (
            <div className="flex items-start gap-2.5 rounded-xl border border-[var(--warning)]/35 bg-[var(--warning)]/5 p-3.5 text-xs text-[var(--warning)]">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
              <span>{integration.lastError}</span>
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

          <div className="flex flex-wrap items-center gap-3">
            {!isConnectedOrLimited ? (
              <button
                type="button"
                disabled={startingAuth}
                onClick={handleStartGithubAuth}
                className="glass-btn-primary inline-flex items-center gap-2 rounded-lg px-4 py-2 text-xs font-semibold disabled:opacity-60 whitespace-nowrap cursor-pointer"
              >
                <GitBranch className="h-3.5 w-3.5" aria-hidden="true" />
                <span>
                  {startingAuth
                    ? (capabilities?.githubAppConfigured ? 'Opening GitHub App…' : 'Opening GitHub…')
                    : currentState === 'reauthorization_required'
                      ? 'Reauthorize GitHub'
                      : (capabilities?.githubAppConfigured ? 'Install GitHub App' : 'Connect GitHub')}
                </span>
              </button>
            ) : (
              <>
                <button
                  type="button"
                  onClick={loadRepositories}
                  disabled={loadingRepos}
                  className="glass-btn-secondary inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-medium disabled:opacity-60 whitespace-nowrap cursor-pointer"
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
                    className="glass-btn-secondary inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-medium whitespace-nowrap"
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
                  className="glass-btn-secondary inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-medium text-[var(--danger)] disabled:opacity-60 whitespace-nowrap cursor-pointer"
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
                className="glass-btn-primary inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-medium whitespace-nowrap"
              >
                <span>Open GitHub authorization window</span>
                <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
              </a>
            )}
          </div>
        </section>

        {/* Managed AI Capability Card */}
        <section className="glass-card rounded-2xl p-6 lg:col-span-4 space-y-4">
          <div className="flex items-start gap-3">
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-[var(--sea-green-soft)] text-[var(--sea-green-deep)]">
              <Sparkles className="h-5 w-5" aria-hidden="true" />
            </div>
            <div>
              <h3 className="font-display text-base font-semibold text-[var(--text-primary)]">
                HACKERA Managed AI
              </h3>
              <p className="mt-0.5 text-xs text-[var(--text-secondary)]">
                Server-managed AI Security Coach & Guide.
              </p>
            </div>
          </div>

          <div className="glass-sage rounded-xl p-4 space-y-2 text-xs">
            <div className="flex items-center justify-between">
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
            <div className="flex items-center justify-between">
              <span className="text-[var(--text-secondary)]">Zero-secret UX</span>
              <span className="font-medium text-[var(--text-primary)]">
                No user API key required
              </span>
            </div>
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
        <section className="glass-card rounded-2xl p-6 space-y-5">
          <div className="flex flex-col gap-4 border-b border-[var(--border)] pb-4 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <h3 className="font-display text-base font-semibold text-[var(--text-primary)]">
                Authorized Repositories ({repos.length})
              </h3>
              <p className="mt-0.5 text-xs text-[var(--text-secondary)]">
                Choose which repositories HACKERA monitors, run a live security
                scan, or open Action Center to preview fixes.
              </p>
            </div>
            <button
              type="button"
              disabled={savingSelection || repos.length === 0}
              onClick={handleSaveSelection}
              className="glass-btn-primary rounded-lg px-4 py-2 text-xs font-semibold disabled:opacity-50 whitespace-nowrap cursor-pointer"
            >
              {savingSelection ? 'Saving…' : 'Save selected repositories'}
            </button>
          </div>

          <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <div className="relative flex-1 max-w-md">
              <Search
                className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[var(--text-muted)]"
                aria-hidden="true"
              />
              <input
                type="search"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Filter repositories…"
                className="w-full rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] pl-9 pr-3 py-2 text-xs text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:border-[var(--sea-green-dark)] focus:outline-none"
              />
            </div>

            <div className="flex items-center gap-1 rounded-lg bg-[var(--surface-secondary)] p-1">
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

          {filteredRepos.length === 0 ? (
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

                    <div className="flex flex-wrap items-center gap-2 shrink-0">
                      <button
                        type="button"
                        disabled={isScanning}
                        onClick={() => handleRunScan(repo.fullName)}
                        className="glass-btn-primary inline-flex items-center gap-1.5 rounded-lg px-3.5 py-1.5 text-xs font-semibold disabled:opacity-60 whitespace-nowrap cursor-pointer"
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
                        className="glass-btn-secondary rounded-lg px-3 py-1.5 text-xs font-medium whitespace-nowrap cursor-pointer"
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
