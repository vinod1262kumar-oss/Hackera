import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertCircle,
  ArrowRight,
  Bot,
  CheckCircle2,
  FolderKanban,
  GitPullRequest,
  HelpCircle,
  LayoutDashboard,
  ListChecks,
  LogOut,
  Menu,
  Plug,
  Plus,
  RefreshCw,
  ScanSearch,
  Shield,
  ShieldCheck,
  Trash2,
  User,
  X,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { apiFetch } from '../lib/api';
import {
  deleteProjectAndData,
  loadWorkspaceOverview,
  runProjectRecheck,
} from '../lib/firestoreStore';
import type {
  ActivityItem,
  Assessment,
  Finding,
  FindingStatus,
  GitHubIntegrationStatus,
  GithubFixRun,
  GuideTargetTab,
  Project,
  ProtectionEvent,
  SystemCapabilities,
} from '../types';
import { ActionCenterView } from './ActionCenterView';
import { AgenticAuditorView } from './AgenticAuditorView';
import { AiGuidePanel } from './AiGuidePanel';
import { ConnectProjectModal } from './ConnectProjectModal';
import { ErrorBoundary } from './ErrorBoundary';
import { FindingDetailPanel } from './FindingDetailPanel';
import { Integrations } from './IntegrationsView';
import { NotFound3DView } from './NotFound3DView';
import { ProfileView } from './ProfileView';
import { ProtectView } from './ProtectView';

interface WorkspaceDataState {
  projects: Project[];
  findings: Finding[];
  assessments: Assessment[];
  protectionEvents: ProtectionEvent[];
  activity: ActivityItem[];
  githubFixRuns: GithubFixRun[];
  capabilities?: SystemCapabilities;
  integrationStatus?: GitHubIntegrationStatus;
}

export function Workspace(_props: { onOpen404?: () => void }) {
  const { firebaseUser, profile, signOut } = useAuth();
  const [activeTab, setActiveTab] = useState<GuideTargetTab>(() => {
    if (typeof window !== 'undefined') {
      const params = new URLSearchParams(window.location.search);
      if (params.get('integration') === 'github') {
        return 'integrations';
      }
    }
    return 'overview';
  });
  const [actionCenterRepo, setActionCenterRepo] = useState<string | null>(null);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [connectOpen, setConnectOpen] = useState(false);
  const [howItWorksOpen, setHowItWorksOpen] = useState(false);
  const [aiGuideDrawerOpen, setAiGuideDrawerOpen] = useState(false);

  const [data, setData] = useState<WorkspaceDataState>({
    projects: [],
    findings: [],
    assessments: [],
    protectionEvents: [],
    activity: [],
    githubFixRuns: [],
  });
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);

  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(
    null,
  );
  const [findingFilter, setFindingFilter] = useState<'all' | FindingStatus>(
    'open',
  );
  const [findingSearch, setFindingSearch] = useState('');
  const [projectFilterId, setProjectFilterId] = useState<string | 'all'>('all');

  const [checkingProjectId, setCheckingProjectId] = useState<string | null>(
    null,
  );
  const [deletingProjectId, setDeletingProjectId] = useState<string | null>(
    null,
  );
  const [snippetRecheckProject, setSnippetRecheckProject] =
    useState<Project | null>(null);
  const [snippetRecheckText, setSnippetRecheckText] = useState('');
  const [projectActionMsg, setProjectActionMsg] = useState<string | null>(null);

  const loadOverview = useCallback(async () => {
    if (!firebaseUser) return;
    setLoadError(null);
    try {
      const [fsData, ghRes] = await Promise.all([
        loadWorkspaceOverview(firebaseUser.uid),
        apiFetch<{
          integration: GitHubIntegrationStatus;
          capabilities: SystemCapabilities;
        }>('/api/integrations/github/status').catch(() => null),
      ]);

      setData({
        ...fsData,
        integrationStatus: ghRes?.integration,
        capabilities: ghRes?.capabilities,
      });

      if (fsData.findings.length > 0 && !selectedFindingId) {
        setSelectedFindingId(fsData.findings[0].id);
      }
    } catch (err: unknown) {
      setLoadError(
        err instanceof Error
          ? err.message
          : 'Unable to load security workspace.',
      );
    } finally {
      setLoading(false);
    }
  }, [firebaseUser, selectedFindingId]);

  useEffect(() => {
    loadOverview();
  }, [loadOverview]);

  const projectMap = useMemo(
    () => new Map(data.projects.map((p) => [p.id, p])),
    [data.projects],
  );

  const enrichedFindings = useMemo(
    () =>
      data.findings.map((f) => {
        const p = projectMap.get(f.projectId);
        return {
          ...f,
          projectName: p?.name ?? 'Project',
          projectAssetType: p?.assetType ?? 'website',
          projectTarget: p?.target ?? '',
        };
      }),
    [data.findings, projectMap],
  );

  const openFindings = useMemo(
    () =>
      enrichedFindings.filter(
        (f) => f.status === 'open' || f.status === 'in_progress',
      ),
    [enrichedFindings],
  );

  const verifiedFixes = useMemo(
    () => enrichedFindings.filter((f) => f.status === 'verified_resolved'),
    [enrichedFindings],
  );

  const filteredFindings = useMemo(() => {
    return enrichedFindings.filter((f) => {
      if (projectFilterId !== 'all' && f.projectId !== projectFilterId) {
        return false;
      }
      if (findingFilter === 'open') {
        if (f.status !== 'open' && f.status !== 'in_progress') return false;
      } else if (findingFilter !== 'all' && f.status !== findingFilter) {
        return false;
      }
      if (findingSearch.trim()) {
        const q = findingSearch.toLowerCase();
        return (
          f.title.toLowerCase().includes(q) ||
          f.evidence.toLowerCase().includes(q) ||
          (f.projectName ?? '').toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [enrichedFindings, projectFilterId, findingFilter, findingSearch]);

  const activeFinding = useMemo(() => {
    return (
      filteredFindings.find((f) => f.id === selectedFindingId) ??
      filteredFindings[0] ??
      null
    );
  }, [filteredFindings, selectedFindingId]);

  const handleRunProjectCheck = async (
    project: Project,
    snippetContent?: string,
  ) => {
    if (!firebaseUser) return;
    if (project.assetType === 'snippet' && !snippetContent) {
      setSnippetRecheckProject(project);
      setSnippetRecheckText('');
      return;
    }
    setCheckingProjectId(project.id);
    setProjectActionMsg(null);
    try {
      const res = await runProjectRecheck(
        firebaseUser.uid,
        project,
        snippetContent,
      );
      setSnippetRecheckProject(null);
      setSnippetRecheckText('');
      setProjectActionMsg(res.summary);
      await loadOverview();
    } catch (err: unknown) {
      setProjectActionMsg(
        err instanceof Error ? err.message : 'Security check failed.',
      );
    } finally {
      setCheckingProjectId(null);
    }
  };

  const handleDeleteProject = async (project: Project) => {
    if (!firebaseUser || deletingProjectId === project.id) return;
    setDeletingProjectId(project.id);
    setProjectActionMsg(null);
    try {
      await deleteProjectAndData(firebaseUser.uid, project.id);
      await loadOverview();
    } catch (err: unknown) {
      setProjectActionMsg(
        err instanceof Error ? err.message : 'Could not delete project.',
      );
    } finally {
      setDeletingProjectId(null);
    }
  };

  const handleFindingUpdated = (updated: Finding) => {
    setData((prev) => ({
      ...prev,
      findings: prev.findings.map((f) =>
        f.id === updated.id ? { ...f, ...updated } : f,
      ),
    }));
    loadOverview();
  };

  const navItems: Array<{
    id: GuideTargetTab;
    label: string;
    icon: typeof LayoutDashboard;
  }> = [
    { id: 'overview', label: 'Overview', icon: LayoutDashboard },
    { id: 'agentic_auditor', label: 'Agentic Auditor', icon: ScanSearch },
    { id: 'projects', label: 'Projects', icon: FolderKanban },
    { id: 'findings', label: 'Priority Fixes', icon: ListChecks },
    { id: 'integrations', label: 'Integrations', icon: Plug },
    { id: 'action_center', label: 'Action Center', icon: GitPullRequest },
    { id: 'protect', label: 'API & AI Guard', icon: Shield },
    { id: 'activity', label: 'Activity Log', icon: Activity },
    { id: 'profile', label: 'Profile', icon: User },
  ];

  const pageHeading: Record<GuideTargetTab, string> = {
    overview: 'Overview',
    agentic_auditor: 'Agentic Auditor',
    projects: 'Projects',
    findings: 'Priority Fixes',
    integrations: 'Integrations',
    action_center: 'Action Center',
    protect: 'API & AI Guard',
    activity: 'Activity Log',
    profile: 'Profile',
  };

  const githubConnected =
    data.integrationStatus?.state === 'connected' ||
    data.integrationStatus?.state === 'permission_limited';

  if (loadError) {
    return (
      <NotFound3DView
        requestedPath={window.location.pathname || '/'}
        errorTitle="Unable to load workspace"
        errorMessage={loadError}
        returnLabel="Retry & return to workspace"
        onReturnHome={() => {
          setLoadError(null);
          setLoading(true);
          loadOverview();
        }}
      />
    );
  }

  return (
    <div className="min-h-screen ambient-canvas text-[var(--text-primary)] flex">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:flex lg:w-60 lg:shrink-0 lg:flex-col border-r border-[var(--border)] bg-[var(--surface-secondary)]/65">
        <div className="flex h-14 items-center px-5 border-b border-[var(--border)]">
          <div className="flex items-center gap-2.5">
            <span className="inline-flex h-7 w-7 items-center justify-center rounded-md border border-[var(--border-strong)] bg-[var(--olive-soft)] text-[var(--olive-deep)]">
              <ShieldCheck className="h-4 w-4" aria-hidden="true" />
            </span>
            <span className="font-display text-base font-bold tracking-tight text-[var(--text-primary)]">
              HACKERA
            </span>
          </div>
        </div>

        <nav
          aria-label="Workspace sections"
          className="flex-1 space-y-1 overflow-y-auto px-3 py-4"
        >
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setActiveTab(item.id)}
                className={`flex min-h-[40px] w-full items-center justify-between rounded-lg px-3 py-2 text-sm font-medium transition-colors cursor-pointer ${
                  active
                    ? 'glass-btn-sage text-[var(--text-primary)] font-semibold'
                    : 'text-[var(--text-secondary)] hover:bg-[var(--surface)] hover:text-[var(--text-primary)]'
                }`}
              >
                <span className="flex items-center gap-2.5 min-w-0">
                  <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                  <span className="truncate">{item.label}</span>
                </span>
                {item.id === 'findings' && openFindings.length > 0 && (
                  <span className="ml-2 text-xs font-semibold tabular-nums text-[var(--olive-deep)]">
                    {openFindings.length}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        <div className="border-t border-[var(--border)] p-3">
          <div className="flex items-center justify-between gap-2">
            <button
              type="button"
              onClick={() => setActiveTab('profile')}
              className="min-w-0 flex-1 text-left rounded-lg px-2 py-1.5 hover:bg-[var(--surface)] transition-colors cursor-pointer"
              title="Open profile & preferences"
            >
              <p className="truncate text-xs font-medium text-[var(--text-primary)]">
                {profile?.displayName || 'Account'}
              </p>
              <p className="truncate text-[11px] text-[var(--text-muted)]">
                {profile?.email}
              </p>
            </button>
            <button
              type="button"
              onClick={signOut}
              aria-label="Sign out"
              title="Sign out"
              className="inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-lg text-[var(--text-secondary)] hover:bg-[var(--surface)] hover:text-[var(--text-primary)] cursor-pointer"
            >
              <LogOut className="h-4 w-4" />
            </button>
          </div>
        </div>
      </aside>

      {/* Mobile Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-40 flex lg:hidden">
          <div
            className="fixed inset-0 bg-[#25251F]/25 backdrop-blur-[2px]"
            onClick={() => setMobileMenuOpen(false)}
          />
          <div className="relative z-50 flex w-72 max-w-[85vw] flex-col glass-modal border-0 border-r border-[var(--border)] p-4">
            <div className="flex items-center justify-between border-b border-[var(--border)] pb-3">
              <div className="flex items-center gap-2">
                <ShieldCheck className="h-4 w-4 text-[var(--olive-dark)]" aria-hidden="true" />
                <span className="font-display text-base font-bold">HACKERA</span>
              </div>
              <button
                type="button"
                onClick={() => setMobileMenuOpen(false)}
                aria-label="Close navigation"
                className="inline-flex h-10 w-10 items-center justify-center rounded-lg text-[var(--text-secondary)] hover:bg-[var(--surface-secondary)] cursor-pointer"
              >
                <X className="h-5 w-5" />
              </button>
            </div>
            <nav className="mt-3 flex-1 space-y-1 overflow-y-auto">
              {navItems.map((item) => {
                const Icon = item.icon;
                const active = activeTab === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => {
                      setActiveTab(item.id);
                      setMobileMenuOpen(false);
                    }}
                    className={`flex min-h-[44px] w-full items-center justify-between rounded-lg px-3 py-2 text-sm font-medium cursor-pointer ${
                      active
                        ? 'glass-btn-sage text-[var(--text-primary)] font-semibold'
                        : 'text-[var(--text-secondary)] hover:bg-[var(--surface-secondary)]'
                    }`}
                  >
                    <span className="flex items-center gap-3 min-w-0">
                      <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                      <span className="truncate">{item.label}</span>
                    </span>
                    {item.id === 'findings' && openFindings.length > 0 && (
                      <span className="text-xs font-semibold tabular-nums text-[var(--olive-deep)]">
                        {openFindings.length}
                      </span>
                    )}
                  </button>
                );
              })}
            </nav>
            <div className="border-t border-[var(--border)] pt-3">
              <button
                type="button"
                onClick={signOut}
                className="glass-btn-secondary flex min-h-[44px] w-full items-center justify-center gap-2 rounded-lg px-3.5 py-2 text-sm font-medium text-[var(--text-secondary)] cursor-pointer"
              >
                <LogOut className="h-4 w-4" />
                <span>Sign out</span>
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Main Content */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="sticky top-0 z-20 border-b border-[var(--border)] glass-nav px-4 sm:px-6">
          <div className="mx-auto flex h-14 max-w-6xl items-center justify-between gap-2 sm:gap-4">
            <div className="flex items-center gap-2 min-w-0">
              <button
                type="button"
                onClick={() => setMobileMenuOpen(true)}
                aria-label="Open menu"
                className="inline-flex h-10 w-10 shrink-0 items-center justify-center rounded-lg text-[var(--text-secondary)] hover:bg-[var(--surface-secondary)] lg:hidden cursor-pointer"
              >
                <Menu className="h-5 w-5" />
              </button>
              <h1 className="truncate font-display text-base font-semibold text-[var(--text-primary)] sm:text-lg">
                {pageHeading[activeTab]}
              </h1>
            </div>

            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={() => setAiGuideDrawerOpen((v) => !v)}
                aria-label="Toggle AI Guide"
                className="glass-btn-secondary inline-flex min-h-[36px] items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-xs font-medium whitespace-nowrap shrink-0 cursor-pointer sm:px-3"
              >
                <Bot
                  className="h-3.5 w-3.5 text-[var(--olive-dark)]"
                  aria-hidden="true"
                />
                <span className="hidden sm:inline">AI Guide</span>
              </button>
              <button
                type="button"
                onClick={() => setHowItWorksOpen(true)}
                className="glass-btn-secondary hidden md:inline-flex min-h-[36px] items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)] whitespace-nowrap shrink-0 cursor-pointer"
              >
                <HelpCircle className="h-3.5 w-3.5" aria-hidden="true" />
                <span>How it works</span>
              </button>
              <button
                type="button"
                onClick={() => setConnectOpen(true)}
                className="glass-btn-primary inline-flex min-h-[36px] items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold whitespace-nowrap shrink-0 cursor-pointer sm:px-3.5"
              >
                <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                <span className="hidden sm:inline">Connect project</span>
                <span className="sm:hidden">Connect</span>
              </button>
            </div>
          </div>
        </header>

        <main className="mx-auto w-full max-w-6xl flex-1 px-4 py-5 sm:px-6 sm:py-6 space-y-6">
          <ErrorBoundary onReset={() => setActiveTab('overview')}>
            {aiGuideDrawerOpen && activeTab !== 'overview' && (
              <AiGuidePanel
                projectsCount={data.projects.length}
                githubConnected={githubConnected}
                githubAccountLogin={data.integrationStatus?.accountLogin}
                canCreatePullRequests={Boolean(
                  data.integrationStatus?.canCreatePullRequests,
                )}
                openFindings={openFindings}
                verifiedFixesCount={verifiedFixes.length}
                guardEventsCount={data.protectionEvents.length}
                activeTab={activeTab}
                onNavigateTab={(tab) => {
                  setActiveTab(tab);
                  setAiGuideDrawerOpen(false);
                }}
              />
            )}

            {loading ? (
              <div className="glass-card rounded-xl p-6 text-sm text-[var(--text-secondary)]">
                Loading workspace…
              </div>
            ) : (
              <>
                {/* OVERVIEW TAB */}
                {activeTab === 'overview' && (
                  <div className="space-y-6">
                    {data.projects.length === 0 ? (
                      <section className="rounded-xl glass-card p-5 sm:p-7">
                        <h2 className="font-display text-lg font-semibold text-[var(--text-primary)] sm:text-xl">
                          No security assessments yet
                        </h2>
                        <p className="mt-2 max-w-xl text-sm leading-relaxed text-[var(--text-secondary)]">
                          Connect a live website, GitHub repository, or code
                          snippet to begin running evidence-backed security
                          checks.
                        </p>
                        <div className="mt-5 flex flex-col gap-2.5 sm:flex-row sm:flex-wrap sm:items-center sm:gap-3">
                          <button
                            type="button"
                            onClick={() => setConnectOpen(true)}
                            className="glass-btn-primary inline-flex min-h-[40px] w-full items-center justify-center gap-2 rounded-lg px-4 py-2 text-sm font-semibold whitespace-nowrap cursor-pointer sm:w-auto"
                          >
                            <span>Connect project</span>
                            <ArrowRight
                              className="h-4 w-4"
                              aria-hidden="true"
                            />
                          </button>
                          <button
                            type="button"
                            onClick={() => setActiveTab('integrations')}
                            className="glass-btn-secondary inline-flex min-h-[40px] w-full items-center justify-center rounded-lg px-4 py-2 text-sm font-medium whitespace-nowrap cursor-pointer sm:w-auto"
                          >
                            Connect GitHub
                          </button>
                        </div>
                      </section>
                    ) : (
                      <div className="space-y-6">
                        <div className="grid grid-cols-2 gap-3 sm:gap-4 lg:grid-cols-4">
                          <div className="rounded-xl glass-card p-4">
                            <p className="text-xs text-[var(--text-secondary)]">
                              Projects
                            </p>
                            <p className="mt-1.5 font-display text-2xl font-semibold tabular-nums text-[var(--text-primary)]">
                              {data.projects.length}
                            </p>
                          </div>
                          <div className="rounded-xl glass-card p-4">
                            <p className="text-xs text-[var(--text-secondary)]">
                              Open priorities
                            </p>
                            <p className="mt-1.5 font-display text-2xl font-semibold tabular-nums text-[var(--text-primary)]">
                              {openFindings.length}
                            </p>
                          </div>
                          <div className="rounded-xl glass-card p-4">
                            <p className="text-xs text-[var(--text-secondary)]">
                              Verified fixes
                            </p>
                            <p className="mt-1.5 font-display text-2xl font-semibold tabular-nums text-[var(--success)]">
                              {verifiedFixes.length}
                            </p>
                          </div>
                          <div className="rounded-xl glass-card p-4">
                            <p className="text-xs text-[var(--text-secondary)]">
                              Guard checks
                            </p>
                            <p className="mt-1.5 font-display text-2xl font-semibold tabular-nums text-[var(--text-primary)]">
                              {data.protectionEvents.length}
                            </p>
                          </div>
                        </div>

                        <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
                          <div className="rounded-xl glass-card p-4 sm:p-5 lg:col-span-7 min-w-0">
                            <div className="flex items-center justify-between gap-2 border-b border-[var(--border)] pb-3">
                              <div className="min-w-0">
                                <h2 className="font-display text-base font-semibold text-[var(--text-primary)]">
                                  Recommended next actions
                                </h2>
                                <p className="text-xs text-[var(--text-secondary)]">
                                  Ordered by risk level and practical impact.
                                </p>
                              </div>
                              <button
                                type="button"
                                onClick={() => setActiveTab('findings')}
                                className="text-xs font-semibold text-[var(--sea-green-dark)] hover:text-[var(--text-primary)] cursor-pointer"
                              >
                                View all
                              </button>
                            </div>

                            {openFindings.length === 0 ? (
                              <div className="py-10 text-center">
                                <CheckCircle2
                                  className="mx-auto h-7 w-7 text-[var(--success)]"
                                  aria-hidden="true"
                                />
                                <p className="mt-3 text-sm font-medium text-[var(--text-primary)]">
                                  No open issues detected across your checked
                                  projects.
                                </p>
                                <p className="mt-1 text-xs text-[var(--text-secondary)]">
                                  Run a fresh check anytime from the Projects tab.
                                </p>
                              </div>
                            ) : (
                              <ul className="divide-y divide-[var(--border)]">
                                {openFindings.slice(0, 5).map((finding) => (
                                  <li key={finding.id} className="py-4">
                                    <button
                                      type="button"
                                      onClick={() => {
                                        setSelectedFindingId(finding.id);
                                        setFindingFilter('open');
                                        setActiveTab('findings');
                                      }}
                                      className="flex w-full items-start justify-between gap-4 text-left group cursor-pointer"
                                    >
                                      <div className="min-w-0">
                                        <div className="flex items-center gap-2 text-xs">
                                          <span
                                            className={`font-semibold capitalize ${
                                              finding.severity === 'critical' ||
                                              finding.severity === 'high'
                                                ? 'text-[var(--danger)]'
                                                : finding.severity === 'medium'
                                                  ? 'text-[var(--warning)]'
                                                  : 'text-[var(--text-secondary)]'
                                            }`}
                                          >
                                            {finding.severity}
                                          </span>
                                          <span className="text-[var(--text-muted)]">
                                            ·
                                          </span>
                                          <span className="text-[var(--text-secondary)] truncate">
                                            {finding.projectName}
                                          </span>
                                        </div>
                                        <p className="mt-1 text-sm font-medium text-[var(--text-primary)] group-hover:text-[var(--sea-green-deep)]">
                                          {finding.title}
                                        </p>
                                        <p className="mt-0.5 text-xs text-[var(--text-secondary)]">
                                          {finding.nextAction}
                                        </p>
                                      </div>
                                      <ArrowRight
                                        className="mt-1 h-4 w-4 shrink-0 text-[var(--text-muted)] group-hover:text-[var(--sea-green-deep)]"
                                        aria-hidden="true"
                                      />
                                    </button>
                                  </li>
                                ))}
                              </ul>
                            )}
                          </div>

                          <div className="rounded-xl glass-card p-4 sm:p-5 lg:col-span-5 min-w-0">
                            <div className="flex items-center justify-between gap-2 border-b border-[var(--border)] pb-3">
                              <div>
                                <h2 className="font-display text-base font-semibold text-[var(--text-primary)]">
                                  Recent assessments
                                </h2>
                                <p className="text-xs text-[var(--text-secondary)]">
                                  Verified runs recorded in your workspace.
                                </p>
                              </div>
                              <button
                                type="button"
                                onClick={() => setActiveTab('action_center')}
                                className="text-xs font-semibold text-[var(--sea-green-dark)] hover:text-[var(--text-primary)] whitespace-nowrap cursor-pointer"
                              >
                                Security report
                              </button>
                            </div>
                            <ul className="divide-y divide-[var(--border)]">
                              {data.assessments.slice(0, 5).map((assessment) => {
                                const proj = projectMap.get(assessment.projectId);
                                return (
                                  <li key={assessment.id} className="py-3.5">
                                    <div className="flex items-center justify-between gap-2 text-xs">
                                      <span className="font-medium text-[var(--text-primary)] truncate">
                                        {proj?.name ?? 'Project'}
                                      </span>
                                      <span className="tabular-nums text-[var(--text-muted)] whitespace-nowrap">
                                        {new Date(
                                          assessment.createdAt,
                                        ).toLocaleDateString()}
                                      </span>
                                    </div>
                                    <p className="mt-1 text-xs leading-relaxed text-[var(--text-secondary)]">
                                      {assessment.summary}
                                    </p>
                                  </li>
                                );
                              })}
                            </ul>
                          </div>
                        </div>

                        <div className="rounded-xl glass-card px-4 py-3 flex flex-wrap items-center justify-between gap-3 text-xs">
                          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[var(--text-secondary)]">
                            <span>
                              GitHub:{' '}
                              <strong className="font-medium text-[var(--text-primary)] capitalize">
                                {(
                                  data.integrationStatus?.state ?? 'not_connected'
                                ).replace(/_/g, ' ')}
                              </strong>
                            </span>
                            <span aria-hidden="true">·</span>
                            <span>
                              AI Guide:{' '}
                              <strong className="font-medium text-[var(--text-primary)]">
                                {data.capabilities?.aiConfigured
                                  ? 'Active'
                                  : 'Guided mode'}
                              </strong>
                            </span>
                          </div>
                          <button
                            type="button"
                            onClick={() => setActiveTab('integrations')}
                            className="font-semibold text-[var(--olive-dark)] hover:underline whitespace-nowrap cursor-pointer"
                          >
                            Manage integrations
                          </button>
                        </div>
                      </div>
                    )}

                    {/* Always-accessible AI Guide telling users What to do & How to do it */}
                    <AiGuidePanel
                      projectsCount={data.projects.length}
                      githubConnected={githubConnected}
                      githubAccountLogin={data.integrationStatus?.accountLogin}
                      canCreatePullRequests={Boolean(
                        data.integrationStatus?.canCreatePullRequests,
                      )}
                      openFindings={openFindings}
                      verifiedFixesCount={verifiedFixes.length}
                      guardEventsCount={data.protectionEvents.length}
                      activeTab={activeTab}
                      onNavigateTab={(tab) => setActiveTab(tab)}
                    />
                  </div>
                )}

                {/* PROJECTS TAB */}
                {activeTab === 'projects' && (
                  <div className="space-y-6">
                    {projectActionMsg && (
                      <div className="rounded-xl border border-[var(--border-strong)] bg-[var(--surface)] px-4 py-3 text-sm text-[var(--text-primary)]">
                        {projectActionMsg}
                      </div>
                    )}

                    {snippetRecheckProject && (
                      <div className="rounded-xl border border-[var(--border-strong)] bg-[var(--surface)] p-5 space-y-3">
                        <div className="flex items-center justify-between">
                          <h3 className="font-display text-sm font-semibold">
                            Paste updated snippet for {snippetRecheckProject.name}
                          </h3>
                          <button
                            type="button"
                            onClick={() => setSnippetRecheckProject(null)}
                            className="text-xs text-[var(--text-secondary)] cursor-pointer"
                          >
                            Cancel
                          </button>
                        </div>
                        <textarea
                          rows={5}
                          value={snippetRecheckText}
                          onChange={(e) => setSnippetRecheckText(e.target.value)}
                          placeholder="Paste updated configuration or code…"
                          className="w-full rounded-lg border border-[var(--border-strong)] p-3 font-mono text-xs"
                        />
                        <div className="flex justify-end">
                          <button
                            type="button"
                            disabled={
                              !snippetRecheckText.trim() ||
                              checkingProjectId === snippetRecheckProject.id
                            }
                            onClick={() =>
                              handleRunProjectCheck(
                                snippetRecheckProject,
                                snippetRecheckText,
                              )
                            }
                            className="glass-btn-primary rounded-lg px-4 py-2 text-xs font-semibold disabled:opacity-60 cursor-pointer"
                          >
                            Run fresh check
                          </button>
                        </div>
                      </div>
                    )}

                    {data.projects.length === 0 ? (
                      <div className="rounded-xl glass-card p-6 sm:p-8 text-center">
                        <p className="font-display text-base font-semibold text-[var(--text-primary)] sm:text-lg">
                          No projects connected yet
                        </p>
                        <p className="mt-1.5 text-sm text-[var(--text-secondary)]">
                          Connect a website URL, GitHub repository, or code snippet to run real checks.
                        </p>
                        <button
                          type="button"
                          onClick={() => setConnectOpen(true)}
                          className="glass-btn-primary mt-4 min-h-[40px] rounded-lg px-5 py-2 text-sm font-semibold cursor-pointer"
                        >
                          Connect project
                        </button>
                      </div>
                    ) : (
                      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                        {data.projects.map((project) => {
                          const pOpen = data.findings.filter(
                            (f) =>
                              f.projectId === project.id &&
                              (f.status === 'open' || f.status === 'in_progress'),
                          ).length;
                          const pResolved = data.findings.filter(
                            (f) =>
                              f.projectId === project.id &&
                              f.status === 'verified_resolved',
                          ).length;

                          return (
                            <div
                              key={project.id}
                              className="flex flex-col justify-between rounded-xl glass-card p-4 sm:p-5 min-w-0"
                            >
                              <div>
                                <div className="flex items-center justify-between gap-2 text-xs">
                                  <span className="text-[var(--text-secondary)] capitalize">
                                    {project.assetType}
                                  </span>
                                  {project.connectionVerified ? (
                                    <span className="inline-flex items-center gap-1 font-medium text-[var(--success)]">
                                      <CheckCircle2
                                        className="h-3.5 w-3.5"
                                        aria-hidden="true"
                                      />
                                      Connected
                                    </span>
                                  ) : (
                                    <span className="inline-flex items-center gap-1 font-medium text-[var(--danger)]">
                                      <AlertCircle
                                        className="h-3.5 w-3.5"
                                        aria-hidden="true"
                                      />
                                      Check failed
                                    </span>
                                  )}
                                </div>

                                <h3 className="mt-2 font-display text-base font-semibold text-[var(--text-primary)]">
                                  {project.name}
                                </h3>
                                <p className="mt-0.5 truncate font-mono text-xs text-[var(--text-secondary)]">
                                  {project.target}
                                </p>
                                {project.description && (
                                  <p className="mt-2 text-xs text-[var(--text-secondary)]">
                                    {project.description}
                                  </p>
                                )}
                              </div>

                              <div className="mt-5 flex flex-wrap items-center justify-between gap-3 border-t border-[var(--border)] pt-4">
                                <div className="flex items-center gap-4 text-xs tabular-nums">
                                  <span className="text-[var(--text-primary)]">
                                    <strong>{pOpen}</strong> open
                                  </span>
                                  <span className="text-[var(--success)]">
                                    <strong>{pResolved}</strong> verified
                                  </span>
                                </div>

                                <div className="flex items-center gap-2">
                                  <button
                                    type="button"
                                    disabled={checkingProjectId === project.id}
                                    onClick={() => handleRunProjectCheck(project)}
                                    className="glass-btn-secondary inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium disabled:opacity-60 whitespace-nowrap cursor-pointer"
                                  >
                                    <RefreshCw
                                      className={`h-3 w-3 ${
                                        checkingProjectId === project.id
                                          ? 'animate-spin'
                                          : ''
                                      }`}
                                      aria-hidden="true"
                                    />
                                    <span>Re-check</span>
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() => {
                                      setProjectFilterId(project.id);
                                      setFindingFilter('open');
                                      setActiveTab('findings');
                                    }}
                                    className="glass-btn-primary rounded-lg px-3 py-1.5 text-xs font-semibold whitespace-nowrap cursor-pointer"
                                  >
                                    Findings
                                  </button>
                                  <button
                                    type="button"
                                    disabled={deletingProjectId === project.id}
                                    aria-label={`Delete ${project.name}`}
                                    onClick={() => handleDeleteProject(project)}
                                    className="rounded-lg p-1.5 text-[var(--text-muted)] hover:bg-[var(--surface-secondary)] hover:text-[var(--danger)] disabled:opacity-50 cursor-pointer"
                                  >
                                    <Trash2 className="h-3.5 w-3.5" />
                                  </button>
                                </div>
                              </div>
                            </div>
                          );
                        })}
                      </div>
                    )}
                  </div>
                )}

                {/* FINDINGS TAB */}
                {activeTab === 'findings' && (
                  <div className="space-y-5">
                    <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                      <div className="flex flex-wrap items-center gap-1 rounded-lg border border-[var(--border)] bg-[var(--surface-secondary)] p-1">
                        {(
                          [
                            { id: 'open', label: 'Open' },
                            { id: 'verified_resolved', label: 'Verified' },
                            { id: 'accepted_risk', label: 'Accepted' },
                            { id: 'all', label: 'All' },
                          ] as const
                        ).map((tab) => (
                          <button
                            key={tab.id}
                            type="button"
                            onClick={() => setFindingFilter(tab.id)}
                            className={`rounded-md px-3 py-1.5 text-xs font-medium whitespace-nowrap cursor-pointer ${
                              findingFilter === tab.id
                                ? 'bg-[var(--surface)] text-[var(--text-primary)] shadow-xs'
                                : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
                            }`}
                          >
                            {tab.label}
                          </button>
                        ))}
                      </div>

                      <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
                        {data.projects.length > 0 && (
                          <select
                            aria-label="Filter by project"
                            value={projectFilterId}
                            onChange={(e) => setProjectFilterId(e.target.value)}
                            className="w-full min-h-[38px] rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] px-3 py-1.5 text-xs text-[var(--text-primary)] sm:w-auto"
                          >
                            <option value="all">All projects</option>
                            {data.projects.map((p) => (
                              <option key={p.id} value={p.id}>
                                {p.name}
                              </option>
                            ))}
                          </select>
                        )}
                        <input
                          type="search"
                          value={findingSearch}
                          onChange={(e) => setFindingSearch(e.target.value)}
                          placeholder="Search findings…"
                          className="w-full min-h-[38px] rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] px-3 py-1.5 text-xs text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:border-[var(--olive)] focus:outline-none sm:w-52"
                        />
                      </div>
                    </div>

                    {filteredFindings.length === 0 ? (
                      <div className="rounded-xl glass-card p-6 sm:p-8 text-center">
                        <p className="font-display text-base font-semibold text-[var(--text-primary)]">
                          {data.projects.length === 0
                            ? 'No findings yet'
                            : 'No findings match the current filter'}
                        </p>
                        <p className="mt-1.5 text-sm text-[var(--text-secondary)]">
                          {data.projects.length === 0
                            ? 'Connect a project to start running security checks.'
                            : 'Try switching status filters or clearing your search.'}
                        </p>
                        {data.projects.length === 0 && (
                          <button
                            type="button"
                            onClick={() => setConnectOpen(true)}
                            className="glass-btn-primary mt-4 min-h-[40px] rounded-lg px-5 py-2 text-sm font-semibold cursor-pointer"
                          >
                            Connect project
                          </button>
                        )}
                      </div>
                    ) : (
                      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
                        <div className="space-y-2 lg:col-span-5 min-w-0">
                          {filteredFindings.map((item) => {
                            const selected = activeFinding?.id === item.id;
                            return (
                              <button
                                key={item.id}
                                type="button"
                                onClick={() => setSelectedFindingId(item.id)}
                                className={`w-full rounded-xl p-4 text-left transition-colors cursor-pointer ${
                                  selected
                                    ? 'glass-card border-[var(--olive)] bg-[var(--surface-secondary)]/50'
                                    : 'glass-card hover:bg-[var(--surface-secondary)]/40'
                                }`}
                              >
                                <div className="flex items-center justify-between gap-2 text-xs">
                                  <span
                                    className={`font-semibold capitalize ${
                                      item.severity === 'critical' ||
                                      item.severity === 'high'
                                        ? 'text-[var(--danger)]'
                                        : item.severity === 'medium'
                                          ? 'text-[var(--warning)]'
                                          : 'text-[var(--text-secondary)]'
                                    }`}
                                  >
                                    {item.severity}
                                  </span>
                                  <span
                                    className={
                                      item.status === 'verified_resolved'
                                        ? 'font-medium text-[var(--success)]'
                                        : 'text-[var(--text-muted)]'
                                    }
                                  >
                                    {item.status.replace('_', ' ')}
                                  </span>
                                </div>
                                <p className="mt-1 text-sm font-medium text-[var(--text-primary)] break-words">
                                  {item.title}
                                </p>
                                <p className="mt-1 text-xs text-[var(--text-secondary)] truncate">
                                  {item.projectName} ·{' '}
                                  {item.category.replace('_', ' ')}
                                </p>
                              </button>
                            );
                          })}
                        </div>

                        <div className="lg:col-span-7 min-w-0">
                          {activeFinding && (
                            <FindingDetailPanel
                              finding={activeFinding}
                              project={projectMap.get(activeFinding.projectId)}
                              assetType={
                                activeFinding.projectAssetType ?? 'website'
                              }
                              onFindingUpdated={handleFindingUpdated}
                            />
                          )}
                        </div>
                      </div>
                    )}
                  </div>
                )}

                {/* AGENTIC AUDITOR TAB */}
                {activeTab === 'agentic_auditor' && (
                  <AgenticAuditorView
                    projects={data.projects}
                    assessments={data.assessments}
                    findings={enrichedFindings}
                    integrationStatus={data.integrationStatus}
                    onDataChanged={loadOverview}
                    onFindingUpdated={handleFindingUpdated}
                    onOpenIntegrations={() => setActiveTab('integrations')}
                  />
                )}

                {/* INTEGRATIONS TAB */}
                {activeTab === 'integrations' && (
                  <Integrations
                    projects={data.projects}
                    findings={data.findings}
                    onDataChanged={loadOverview}
                    onInspectFindings={(projectId) => {
                      setProjectFilterId(projectId);
                      setFindingFilter('all');
                      setActiveTab('findings');
                    }}
                    onOpenActionCenter={(repoSlug) => {
                      setActionCenterRepo(repoSlug ?? null);
                      setActiveTab('action_center');
                    }}
                  />
                )}

                {/* ACTION CENTER TAB */}
                {activeTab === 'action_center' && (
                  <ActionCenterView
                    initialRepo={actionCenterRepo}
                    fixRuns={data.githubFixRuns}
                    onDataChanged={loadOverview}
                    onOpenIntegrations={() => setActiveTab('integrations')}
                  />
                )}

                {/* PROTECT TAB */}
                {activeTab === 'protect' && (
                  <ProtectView
                    projects={data.projects}
                    onConnectProject={() => setConnectOpen(true)}
                    onDataChanged={loadOverview}
                  />
                )}

                {/* ACTIVITY TAB */}
                {activeTab === 'activity' && (
                  <div className="rounded-xl glass-card p-4 sm:p-6">
                    <h2 className="font-display text-base font-semibold text-[var(--text-primary)]">
                      Workspace Audit Trail
                    </h2>
                    <p className="mt-0.5 text-xs text-[var(--text-secondary)]">
                      Recorded connections, security checks, policy updates, and fix verifications.
                    </p>
                    {data.activity.length === 0 ? (
                      <div className="mt-5 rounded-lg border border-dashed border-[var(--border-strong)] bg-[var(--surface-secondary)] p-6 text-center text-sm text-[var(--text-secondary)]">
                        No activity recorded yet. Connect a project to begin.
                      </div>
                    ) : (
                      <ul className="mt-4 divide-y divide-[var(--border)]">
                        {data.activity.map((entry) => (
                          <li
                            key={entry.id}
                            className="flex flex-col justify-between gap-1.5 py-3 sm:flex-row sm:items-center"
                          >
                            <div className="min-w-0">
                              <p className="text-sm text-[var(--text-primary)] break-words">
                                {entry.detail}
                              </p>
                              <p className="text-xs text-[var(--text-muted)]">
                                {entry.action.replace(/_/g, ' ')}
                              </p>
                            </div>
                            <span className="text-xs tabular-nums text-[var(--text-secondary)] whitespace-nowrap shrink-0">
                              {new Date(entry.createdAt).toLocaleString()}
                            </span>
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                )}

                {/* PROFILE TAB */}
                {activeTab === 'profile' && (
                  <ProfileView
                    stats={{
                      projectsCount: data.projects.length,
                      assessmentsCount: data.assessments.length,
                      verifiedFixesCount: verifiedFixes.length,
                    }}
                  />
                )}
              </>
            )}
          </ErrorBoundary>
        </main>
      </div>

      <ConnectProjectModal
        open={connectOpen}
        onClose={() => setConnectOpen(false)}
        onCreated={() => {
          loadOverview();
          setActiveTab('findings');
        }}
      />

      {howItWorksOpen && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="how-it-works-title"
          className="fixed inset-0 z-50 flex items-center justify-center bg-[#25251F]/25 p-3 sm:p-4 backdrop-blur-[2px]"
        >
          <div className="w-full max-w-lg max-h-[90dvh] overflow-y-auto rounded-xl glass-modal p-4 sm:p-6">
            <div className="flex items-center justify-between border-b border-[var(--border)] pb-3">
              <h2
                id="how-it-works-title"
                className="font-display text-base font-semibold text-[var(--text-primary)] sm:text-lg"
              >
                How HACKERA works
              </h2>
              <button
                type="button"
                onClick={() => setHowItWorksOpen(false)}
                aria-label="Close"
                className="inline-flex h-9 w-9 items-center justify-center rounded-lg text-[var(--text-secondary)] hover:bg-[var(--surface-secondary)] cursor-pointer"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <ol className="mt-4 space-y-3 text-sm text-[var(--text-secondary)]">
              <li>
                <strong className="text-[var(--text-primary)]">
                  1. Connect &amp; Check:
                </strong>{' '}
                Add a live website URL, GitHub repository, or config snippet to
                run deterministic header, secret, and OSV.dev advisory checks.
              </li>
              <li>
                <strong className="text-[var(--text-primary)]">
                  2. Ask AI Guide:
                </strong>{' '}
                Get step-by-step explanations of what to fix next and how.
              </li>
              <li>
                <strong className="text-[var(--text-primary)]">
                  3. Approve GitHub PRs &amp; Verify:
                </strong>{' '}
                Review diffs in Action Center, approve Pull Requests on GitHub,
                and re-verify fixes live.
              </li>
              <li>
                <strong className="text-[var(--text-primary)]">
                  4. Protect Runtime:
                </strong>{' '}
                Configure runtime guardrails for prompt injection, PII
                redaction, secret leakage, and rate limits via{' '}
                <code className="font-mono text-xs">/api/v1/guard</code>.
              </li>
            </ol>
            <div className="mt-5 flex justify-end">
              <button
                type="button"
                onClick={() => setHowItWorksOpen(false)}
                className="glass-btn-primary min-h-[40px] rounded-lg px-4 py-2 text-sm font-semibold cursor-pointer"
              >
                Got it
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
