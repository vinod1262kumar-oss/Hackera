import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertCircle,
  ArrowRight,
  Bot,
  Box,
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

export function Workspace({ onOpen404 }: { onOpen404?: () => void }) {
  const { firebaseUser, profile, signOut } = useAuth();
  const [activeTab, setActiveTab] = useState<GuideTargetTab>('overview');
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
    { id: 'protect', label: 'API & AI Protection', icon: Shield },
    { id: 'activity', label: 'Activity Log', icon: Activity },
    { id: 'profile', label: 'Profile', icon: User },
  ];

  const pageHeading: Record<GuideTargetTab, string> = {
    overview: 'Security overview',
    agentic_auditor: 'Agentic Website & Application Auditor',
    projects: 'Connected projects',
    findings: 'Prioritized findings & fixes',
    integrations: 'GitHub & AI integrations',
    action_center: 'Action Center & Security Reports',
    protect: 'Runtime protection',
    activity: 'Audit activity',
    profile: 'Profile & preferences',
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
      <aside className="hidden lg:flex lg:w-64 lg:flex-col glass-card border-0 border-r border-[var(--border)] shadow-none">
        <div className="flex items-center justify-between px-6 py-5 border-b border-[var(--border)]">
          <div className="flex items-center gap-2.5">
            <span className="inline-flex h-7 w-7 items-center justify-center rounded-lg border border-[var(--sea-green)]/35 bg-[var(--sea-green-soft)] text-[var(--sea-green-deep)]">
              <ShieldCheck className="h-4 w-4" aria-hidden="true" />
            </span>
            <div>
              <span className="font-display text-lg font-bold tracking-tight text-[var(--text-primary)]">
                HACKERA
              </span>
              <span className="block text-[11px] text-[var(--text-muted)]">
                Security Workspace
              </span>
            </div>
          </div>
        </div>

        <nav
          aria-label="Workspace sections"
          className="flex-1 space-y-1 px-3 py-5"
        >
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setActiveTab(item.id)}
                className={`flex w-full items-center justify-between rounded-lg px-3.5 py-2.5 text-sm font-medium transition-colors cursor-pointer ${
                  active
                    ? 'glass-btn-sage text-[var(--sea-green-deep)]'
                    : 'text-[var(--text-secondary)] hover:bg-[var(--surface-secondary)] hover:text-[var(--text-primary)]'
                }`}
              >
                <span className="flex items-center gap-3">
                  <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                  <span>{item.label}</span>
                </span>
                {item.id === 'findings' && openFindings.length > 0 && (
                  <span className="text-xs font-semibold tabular-nums text-[var(--sea-green-deep)]">
                    {openFindings.length}
                  </span>
                )}
              </button>
            );
          })}

          {onOpen404 && (
            <button
              type="button"
              onClick={onOpen404}
              className="mt-2 flex w-full items-center gap-3 rounded-lg px-3.5 py-2 text-xs font-medium text-[var(--text-muted)] hover:bg-[var(--surface-secondary)] hover:text-[var(--text-primary)] cursor-pointer"
            >
              <Box className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>3D 404 overview</span>
            </button>
          )}
        </nav>

        <div className="border-t border-[var(--border)] p-4">
          <div className="flex items-center justify-between gap-2">
            <button
              type="button"
              onClick={() => setActiveTab('profile')}
              className="min-w-0 flex-1 text-left rounded-lg px-1.5 py-1 hover:bg-[var(--surface-secondary)] transition-colors cursor-pointer"
              title="Open profile & preferences"
            >
              <p className="truncate text-xs font-medium text-[var(--text-primary)]">
                {profile?.displayName || 'Account'}
              </p>
              <p className="truncate text-xs text-[var(--text-muted)]">
                {profile?.email}
              </p>
            </button>
            <button
              type="button"
              onClick={signOut}
              aria-label="Sign out"
              title="Sign out"
              className="rounded-lg p-2 text-[var(--text-secondary)] hover:bg-[var(--surface-secondary)] hover:text-[var(--text-primary)] cursor-pointer"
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
            className="fixed inset-0 bg-[#155240]/20 backdrop-blur-[2px]"
            onClick={() => setMobileMenuOpen(false)}
          />
          <div className="relative z-50 flex w-72 flex-col glass-modal border-0 border-r border-[var(--border)] p-4">
            <div className="flex items-center justify-between border-b border-[var(--border)] pb-3">
              <span className="font-display text-lg font-bold">HACKERA</span>
              <button
                type="button"
                onClick={() => setMobileMenuOpen(false)}
                aria-label="Close navigation"
                className="rounded-lg p-1.5 text-[var(--text-secondary)] cursor-pointer"
              >
                <X className="h-5 w-5" />
              </button>
            </div>
            <nav className="mt-4 flex-1 space-y-1">
              {navItems.map((item) => {
                const Icon = item.icon;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => {
                      setActiveTab(item.id);
                      setMobileMenuOpen(false);
                    }}
                    className={`flex w-full items-center gap-3 rounded-lg px-3.5 py-2.5 text-sm font-medium cursor-pointer ${
                      activeTab === item.id
                        ? 'glass-btn-sage text-[var(--sea-green-deep)]'
                        : 'text-[var(--text-secondary)]'
                    }`}
                  >
                    <Icon className="h-4 w-4" aria-hidden="true" />
                    <span>{item.label}</span>
                  </button>
                );
              })}
            </nav>
            <button
              type="button"
              onClick={signOut}
              className="glass-btn-secondary flex items-center gap-2 rounded-lg px-3.5 py-2.5 text-sm font-medium text-[var(--text-secondary)] cursor-pointer"
            >
              <LogOut className="h-4 w-4" />
              <span>Sign out</span>
            </button>
          </div>
        </div>
      )}

      {/* Main Content */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="sticky top-0 z-20 border-b border-[var(--border)] glass-nav px-6 py-4">
          <div className="mx-auto flex max-w-6xl items-center justify-between gap-4">
            <div className="flex items-center gap-3">
              <button
                type="button"
                onClick={() => setMobileMenuOpen(true)}
                aria-label="Open menu"
                className="rounded-lg p-2 text-[var(--text-secondary)] hover:bg-[var(--surface-secondary)] lg:hidden cursor-pointer"
              >
                <Menu className="h-5 w-5" />
              </button>
              <h1 className="font-display text-lg font-semibold text-[var(--text-primary)] sm:text-xl">
                {pageHeading[activeTab]}
              </h1>
            </div>

            <div className="flex items-center gap-2.5 shrink-0">
              <button
                type="button"
                onClick={() => setAiGuideDrawerOpen((v) => !v)}
                className="glass-btn-secondary inline-flex items-center gap-1.5 rounded-lg px-3 py-2 text-xs font-medium whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Bot
                  className="h-3.5 w-3.5 text-[var(--sea-green-dark)]"
                  aria-hidden="true"
                />
                <span>AI Guide</span>
              </button>
              <button
                type="button"
                onClick={() => setHowItWorksOpen(true)}
                className="glass-btn-secondary hidden sm:inline-flex items-center gap-1.5 rounded-lg px-3 py-2 text-xs font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)] whitespace-nowrap shrink-0 cursor-pointer"
              >
                <HelpCircle className="h-3.5 w-3.5" aria-hidden="true" />
                <span>How it works</span>
              </button>
              <button
                type="button"
                onClick={() => setConnectOpen(true)}
                className="glass-btn-primary inline-flex items-center gap-1.5 rounded-lg px-4 py-2 text-xs font-semibold whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Connect project</span>
              </button>
            </div>
          </div>
        </header>

        <main className="mx-auto w-full max-w-6xl flex-1 px-6 py-8 space-y-8">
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
              <div className="glass-card rounded-2xl p-10 text-sm text-[var(--text-secondary)]">
                Loading your security workspace…
              </div>
            ) : (
              <>
                {/* OVERVIEW TAB */}
                {activeTab === 'overview' && (
                  <div className="space-y-8">
                    {data.projects.length === 0 ? (
                      <section className="grid grid-cols-1 items-center gap-10 rounded-2xl glass-card p-8 lg:grid-cols-12 lg:p-10">
                        <div className="lg:col-span-7">
                          <p className="text-xs font-semibold text-[var(--sea-green-dark)]">
                            Your security overview
                          </p>
                          <h2 className="mt-2 font-display text-2xl font-semibold text-[var(--text-primary)] sm:text-3xl text-balance">
                            No security assessments yet.
                          </h2>
                          <p className="mt-3 max-w-lg text-sm leading-relaxed text-[var(--text-secondary)]">
                            Connect a project to begin evaluating its security.
                            HACKERA never displays placeholder scores or
                            synthetic alerts—every finding comes from a real
                            check on your website, GitHub repository, or code.
                          </p>
                          <div className="mt-7 flex flex-wrap items-center gap-3">
                            <button
                              type="button"
                              onClick={() => setConnectOpen(true)}
                              className="glass-btn-primary inline-flex items-center gap-2 rounded-lg px-5 py-2.5 text-sm font-semibold whitespace-nowrap cursor-pointer"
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
                              className="glass-btn-secondary rounded-lg px-4 py-2.5 text-sm font-medium whitespace-nowrap cursor-pointer"
                            >
                              Connect GitHub
                            </button>
                          </div>
                        </div>
                        <div className="lg:col-span-5">
                          <div className="overflow-hidden rounded-xl border border-[var(--border)] bg-[var(--surface-secondary)] p-1.5">
                            <img
                              src="/src/assets/images/hackera_calm_vault.jpg"
                              alt="Balanced sea-green architectural calm"
                              referrerPolicy="no-referrer"
                              className="h-56 w-full rounded-lg object-cover"
                            />
                          </div>
                        </div>
                      </section>
                    ) : (
                      <div className="space-y-8">
                        <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
                          <div className="rounded-xl glass-card p-5">
                            <p className="text-xs text-[var(--text-secondary)]">
                              Connected projects
                            </p>
                            <p className="mt-2 font-display text-2xl font-semibold tabular-nums text-[var(--text-primary)]">
                              {data.projects.length}
                            </p>
                          </div>
                          <div className="rounded-xl glass-card p-5">
                            <p className="text-xs text-[var(--text-secondary)]">
                              Open priorities
                            </p>
                            <p className="mt-2 font-display text-2xl font-semibold tabular-nums text-[var(--text-primary)]">
                              {openFindings.length}
                            </p>
                          </div>
                          <div className="rounded-xl glass-card p-5">
                            <p className="text-xs text-[var(--text-secondary)]">
                              Verified fixes
                            </p>
                            <p className="mt-2 font-display text-2xl font-semibold tabular-nums text-[var(--success)]">
                              {verifiedFixes.length}
                            </p>
                          </div>
                          <div className="rounded-xl glass-card p-5">
                            <p className="text-xs text-[var(--text-secondary)]">
                              Guard checks logged
                            </p>
                            <p className="mt-2 font-display text-2xl font-semibold tabular-nums text-[var(--text-primary)]">
                              {data.protectionEvents.length}
                            </p>
                          </div>
                        </div>

                        <div className="grid grid-cols-1 gap-8 lg:grid-cols-12">
                          <div className="rounded-xl glass-card p-6 lg:col-span-7">
                            <div className="flex items-center justify-between border-b border-[var(--border)] pb-4">
                              <div>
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

                          <div className="rounded-xl glass-card p-6 lg:col-span-5">
                            <div className="flex items-center justify-between border-b border-[var(--border)] pb-4">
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

                        <div className="rounded-xl glass-card px-5 py-3.5 flex flex-wrap items-center justify-between gap-3 text-xs">
                          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[var(--text-secondary)]">
                            <span>
                              GitHub integration:{' '}
                              <strong className="font-medium text-[var(--text-primary)]">
                                {(
                                  data.integrationStatus?.state ?? 'not_connected'
                                ).replace(/_/g, ' ')}
                              </strong>
                            </span>
                            <span aria-hidden="true">·</span>
                            <span>
                              Managed AI:{' '}
                              <strong className="font-medium text-[var(--text-primary)]">
                                {data.capabilities?.aiConfigured
                                  ? 'Active (server-managed)'
                                  : 'Deterministic coach active'}
                              </strong>
                            </span>
                          </div>
                          <button
                            type="button"
                            onClick={() => setActiveTab('integrations')}
                            className="font-semibold text-[var(--sea-green-deep)] hover:underline whitespace-nowrap cursor-pointer"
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
                      <div className="rounded-2xl glass-card p-10 text-center">
                        <p className="font-display text-lg font-semibold text-[var(--text-primary)]">
                          No projects connected yet
                        </p>
                        <p className="mt-2 text-sm text-[var(--text-secondary)]">
                          Connect a live website URL, GitHub repository, or
                          configuration file to run real checks.
                        </p>
                        <button
                          type="button"
                          onClick={() => setConnectOpen(true)}
                          className="glass-btn-primary mt-5 rounded-lg px-5 py-2.5 text-sm font-semibold cursor-pointer"
                        >
                          Connect project
                        </button>
                      </div>
                    ) : (
                      <div className="grid grid-cols-1 gap-5 md:grid-cols-2">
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
                              className="flex flex-col justify-between rounded-xl glass-card p-6"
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
                  <div className="space-y-6">
                    <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                      <div className="flex flex-wrap items-center gap-1 rounded-xl bg-[var(--surface-secondary)] p-1">
                        {(
                          [
                            { id: 'open', label: 'Open' },
                            { id: 'verified_resolved', label: 'Verified resolved' },
                            { id: 'accepted_risk', label: 'Accepted' },
                            { id: 'all', label: 'All' },
                          ] as const
                        ).map((tab) => (
                          <button
                            key={tab.id}
                            type="button"
                            onClick={() => setFindingFilter(tab.id)}
                            className={`rounded-lg px-3 py-1.5 text-xs font-medium whitespace-nowrap cursor-pointer ${
                              findingFilter === tab.id
                                ? 'bg-[var(--surface)] text-[var(--sea-green-deep)] shadow-sm'
                                : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
                            }`}
                          >
                            {tab.label}
                          </button>
                        ))}
                      </div>

                      <div className="flex flex-wrap items-center gap-2">
                        {data.projects.length > 0 && (
                          <select
                            aria-label="Filter by project"
                            value={projectFilterId}
                            onChange={(e) => setProjectFilterId(e.target.value)}
                            className="rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] px-3 py-1.5 text-xs text-[var(--text-primary)]"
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
                          className="rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] px-3 py-1.5 text-xs text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:border-[var(--sea-green-dark)] focus:outline-none"
                        />
                      </div>
                    </div>

                    {filteredFindings.length === 0 ? (
                      <div className="rounded-2xl glass-card p-10 text-center">
                        <p className="font-display text-base font-semibold text-[var(--text-primary)]">
                          {data.projects.length === 0
                            ? 'No findings yet — connect a project first'
                            : 'No findings match the current filter'}
                        </p>
                        <p className="mt-1.5 text-sm text-[var(--text-secondary)]">
                          {data.projects.length === 0
                            ? 'Real security findings will appear here after your first project check.'
                            : 'Try switching status filters or clearing your search.'}
                        </p>
                        {data.projects.length === 0 && (
                          <button
                            type="button"
                            onClick={() => setConnectOpen(true)}
                            className="glass-btn-primary mt-5 rounded-lg px-5 py-2 text-sm font-semibold cursor-pointer"
                          >
                            Connect project
                          </button>
                        )}
                      </div>
                    ) : (
                      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
                        <div className="space-y-2 lg:col-span-5">
                          {filteredFindings.map((item) => {
                            const selected = activeFinding?.id === item.id;
                            return (
                              <button
                                key={item.id}
                                type="button"
                                onClick={() => setSelectedFindingId(item.id)}
                                className={`w-full rounded-xl p-4 text-left transition-all cursor-pointer ${
                                  selected
                                    ? 'glass-card border-[var(--sea-green-dark)]'
                                    : 'glass-card opacity-85 hover:opacity-100'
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
                                <p className="mt-1.5 text-sm font-medium text-[var(--text-primary)]">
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

                        <div className="lg:col-span-7">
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
                  <div className="rounded-xl glass-card p-6">
                    <h2 className="font-display text-base font-semibold text-[var(--text-primary)]">
                      Workspace Audit Trail
                    </h2>
                    <p className="mt-0.5 text-xs text-[var(--text-secondary)]">
                      Every project connection, security check, policy update,
                      and fix verification recorded for your account.
                    </p>
                    {data.activity.length === 0 ? (
                      <div className="mt-6 rounded-lg border border-dashed border-[var(--border-strong)] bg-[var(--surface-secondary)]/45 p-8 text-center text-sm text-[var(--text-secondary)]">
                        No activity recorded yet. Connect a project to begin.
                      </div>
                    ) : (
                      <ul className="mt-4 divide-y divide-[var(--border)]">
                        {data.activity.map((entry) => (
                          <li
                            key={entry.id}
                            className="flex flex-col justify-between gap-2 py-3.5 sm:flex-row sm:items-center"
                          >
                            <div>
                              <p className="text-sm text-[var(--text-primary)]">
                                {entry.detail}
                              </p>
                              <p className="text-xs text-[var(--text-muted)]">
                                {entry.action.replace(/_/g, ' ')}
                              </p>
                            </div>
                            <span className="text-xs tabular-nums text-[var(--text-secondary)] whitespace-nowrap">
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
          className="fixed inset-0 z-50 flex items-center justify-center bg-[#155240]/15 p-4 backdrop-blur-[2px]"
        >
          <div className="w-full max-w-lg rounded-2xl glass-modal p-6">
            <div className="flex items-center justify-between border-b border-[var(--border)] pb-3">
              <h2
                id="how-it-works-title"
                className="font-display text-lg font-semibold text-[var(--text-primary)]"
              >
                How HACKERA works
              </h2>
              <button
                type="button"
                onClick={() => setHowItWorksOpen(false)}
                aria-label="Close"
                className="rounded-lg p-1.5 text-[var(--text-secondary)] hover:bg-[var(--surface-secondary)] cursor-pointer"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <ol className="mt-4 space-y-3 text-sm text-[var(--text-secondary)]">
              <li>
                <strong className="text-[var(--text-primary)]">
                  1. Connect & Check:
                </strong>{' '}
                Add a live website URL, GitHub repository, or config snippet.
                HACKERA verifies reachability and runs deterministic header,
                secret, and OSV.dev advisory checks.
              </li>
              <li>
                <strong className="text-[var(--text-primary)]">
                  2. Ask AI Guide:
                </strong>{' '}
                Use the AI Guide anytime to get clear, beginner-friendly steps
                telling you exactly what to do next and how to do it.
              </li>
              <li>
                <strong className="text-[var(--text-primary)]">
                  3. Approve GitHub PRs & Verify:
                </strong>{' '}
                Preview diffs in Action Center, approve Pull Requests on GitHub,
                and click Verify fix to confirm the issue is resolved live.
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
            <div className="mt-6 flex justify-end">
              <button
                type="button"
                onClick={() => setHowItWorksOpen(false)}
                className="glass-btn-primary rounded-lg px-4 py-2 text-sm font-semibold cursor-pointer"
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
