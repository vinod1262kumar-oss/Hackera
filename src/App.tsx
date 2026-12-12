import { useCallback, useEffect, useState } from 'react';
import { onAuthStateChanged, type User } from 'firebase/auth';
import {
  FileText,
  FolderGit2,
  GitPullRequest,
  LayoutDashboard,
  LogOut,
  Menu,
  Package,
  ScanSearch,
  Settings,
  Sparkles,
  X,
} from 'lucide-react';
import { AiAssistantView } from './components/AiAssistantView';
import { AuthGate } from './components/AuthGate';
import { DashboardView } from './components/DashboardView';
import { DependenciesView } from './components/DependenciesView';
import { ErrorBoundary } from './components/ErrorBoundary';
import { ProjectsView } from './components/ProjectsView';
import { PullRequestsView } from './components/PullRequestsView';
import { ReportsView } from './components/ReportsView';
import { ScannerView } from './components/ScannerView';
import { SettingsView } from './components/SettingsView';
import { GlassButton, HackeraShieldMark } from './components/ui';
import { auth, signOutFirebase, testFirestoreConnection } from './firebase';
import { getGitHubOAuthStatus } from './services/api';
import { ensureUserProfile, loadWorkspaceData } from './services/firestoreService';
import type {
  AuditLogItem,
  FindingRecord,
  GitHubOAuthStatus,
  NavSection,
  ProjectRecord,
  PullRequestItem,
  ScanRecord,
  UserProfile,
} from './types';

const NAV_ITEMS: Array<{ id: NavSection; label: string; Icon: typeof LayoutDashboard }> = [
  { id: 'dashboard', label: 'Dashboard', Icon: LayoutDashboard },
  { id: 'projects', label: 'Projects', Icon: FolderGit2 },
  { id: 'scanner', label: 'Security Scanner', Icon: ScanSearch },
  { id: 'assistant', label: 'AI Fix Assistant', Icon: Sparkles },
  { id: 'dependencies', label: 'Dependencies', Icon: Package },
  { id: 'pull-requests', label: 'Pull Requests', Icon: GitPullRequest },
  { id: 'reports', label: 'Reports', Icon: FileText },
  { id: 'settings', label: 'Settings', Icon: Settings },
];

function HackeraWorkspace() {
  const [authReady, setAuthReady] = useState(false);
  const [user, setUser] = useState<User | null>(null);
  const [profile, setProfile] = useState<UserProfile | null>(null);
  const [githubStatus, setGithubStatus] = useState<GitHubOAuthStatus | null>(null);

  const [projects, setProjects] = useState<ProjectRecord[]>([]);
  const [scans, setScans] = useState<ScanRecord[]>([]);
  const [findings, setFindings] = useState<FindingRecord[]>([]);
  const [pullRequests, setPullRequests] = useState<PullRequestItem[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogItem[]>([]);
  const [fileSnapshots, setFileSnapshots] = useState<Record<string, string>>({});

  const [loadingWorkspace, setLoadingWorkspace] = useState(false);
  const [workspaceError, setWorkspaceError] = useState<string | null>(null);

  const [activeSection, setActiveSection] = useState<NavSection>('dashboard');
  const [selectedProjectId, setSelectedProjectId] = useState<string | null>(null);
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(null);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const refreshGitHubStatus = useCallback(async () => {
    if (!auth.currentUser) return;
    try {
      const status = await getGitHubOAuthStatus();
      setGithubStatus(status);
    } catch {
      // Non-blocking if backend is warming
    }
  }, []);

  const refreshWorkspace = useCallback(async () => {
    const current = auth.currentUser;
    if (!current) return;
    setLoadingWorkspace(true);
    setWorkspaceError(null);
    try {
      const [userProf, data] = await Promise.all([
        ensureUserProfile(current),
        loadWorkspaceData(current.uid),
      ]);
      setProfile(userProf);
      setProjects(data.projects);
      setScans(data.scans);
      setFindings(data.findings);
      setPullRequests(data.pullRequests);
      setAuditLogs(data.auditLogs);
    } catch (err) {
      setWorkspaceError(err instanceof Error ? err.message : 'Unable to load workspace records.');
    } finally {
      setLoadingWorkspace(false);
    }
  }, []);

  useEffect(() => {
    testFirestoreConnection();
    const unsub = onAuthStateChanged(auth, async (firebaseUser) => {
      setUser(firebaseUser);
      setAuthReady(true);
      if (firebaseUser) {
        await Promise.all([refreshWorkspace(), refreshGitHubStatus()]);
      } else {
        setProfile(null);
        setProjects([]);
        setScans([]);
        setFindings([]);
        setPullRequests([]);
        setAuditLogs([]);
        setGithubStatus(null);
      }
    });
    return unsub;
  }, [refreshGitHubStatus, refreshWorkspace]);

  if (!authReady) {
    return (
      <div className="min-h-screen bg-[#FFFFFF] flex items-center justify-center text-xs text-[#5C5B52]">
        Initializing HACKERA workspace...
      </div>
    );
  }

  if (!user) {
    return <AuthGate />;
  }

  const activeNavLabel = NAV_ITEMS.find((n) => n.id === activeSection)?.label || 'Dashboard';

  const handleOpenScannerForProject = (project: ProjectRecord) => {
    setSelectedProjectId(project.id);
    setActiveSection('scanner');
    setMobileMenuOpen(false);
  };

  const handleSelectFindingForAi = (finding: FindingRecord) => {
    setSelectedFindingId(finding.id);
    setActiveSection('assistant');
    setMobileMenuOpen(false);
  };

  const handleScanCompleted = async (snapshots: Record<string, string>) => {
    setFileSnapshots((prev) => ({ ...prev, ...snapshots }));
    await refreshWorkspace();
  };

  return (
    <div className="min-h-screen bg-[#FFFFFF] text-[#25251F] flex">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:flex lg:w-60 lg:flex-col border-r border-[#E6E4DA] bg-[#FAF9F5] shrink-0">
        <div className="h-14 px-4 flex items-center border-b border-[#E6E4DA]">
          <button
            type="button"
            onClick={() => setActiveSection('dashboard')}
            className="flex items-center gap-2.5 cursor-pointer whitespace-nowrap"
          >
            <HackeraShieldMark size="sm" />
            <span className="font-display text-base font-bold tracking-tight text-[#25251F]">
              HACKERA
            </span>
          </button>
        </div>

        <nav className="flex-1 p-3 space-y-1" aria-label="Main navigation">
          {NAV_ITEMS.map(({ id, label, Icon }) => {
            const active = activeSection === id;
            return (
              <button
                key={id}
                type="button"
                onClick={() => setActiveSection(id)}
                className={`w-full flex items-center gap-2.5 px-3 py-2 rounded-lg text-[13px] font-medium transition-colors duration-150 cursor-pointer whitespace-nowrap ${
                  active
                    ? 'bg-white text-[#25251F] border border-[#B6A34A]/50 shadow-[0_1px_3px_rgba(37,37,31,0.06)]'
                    : 'text-[#5C5B52] hover:text-[#25251F] hover:bg-white/60 border border-transparent'
                }`}
              >
                <Icon className={`w-4 h-4 shrink-0 ${active ? 'text-[#8B7521]' : 'text-[#85865A]'}`} />
                <span>{label}</span>
              </button>
            );
          })}
        </nav>

        <div className="p-3 border-t border-[#E6E4DA] space-y-2">
          <div className="px-2">
            <p className="text-xs font-semibold text-[#25251F] truncate">{profile?.displayName || user.email}</p>
            <p className="text-[11px] text-[#5C5B52] truncate">
              {githubStatus?.connected ? `GitHub @${githubStatus.githubLogin}` : 'GitHub not connected'}
            </p>
          </div>
          <button
            type="button"
            onClick={() => signOutFirebase()}
            className="w-full flex items-center gap-2 px-2.5 py-1.5 rounded-lg text-xs font-medium text-[#5C5B52] hover:text-[#B91C1C] hover:bg-[#FEF2F2] transition-colors cursor-pointer"
          >
            <LogOut className="w-3.5 h-3.5" />
            <span>Sign out</span>
          </button>
        </div>
      </aside>

      {/* Mobile Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-[#25251F]/20 backdrop-blur-xs"
            onClick={() => setMobileMenuOpen(false)}
          />
          <aside className="relative w-64 max-w-[80vw] bg-[#FFFFFF] border-r border-[#E6E4DA] flex flex-col z-10 shadow-lg">
            <div className="h-14 px-4 flex items-center justify-between border-b border-[#E6E4DA]">
              <div className="flex items-center gap-2">
                <HackeraShieldMark size="sm" />
                <span className="font-display text-base font-bold text-[#25251F]">HACKERA</span>
              </div>
              <button
                type="button"
                onClick={() => setMobileMenuOpen(false)}
                className="p-1.5 text-[#5C5B52] hover:text-[#25251F]"
                aria-label="Close navigation"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <nav className="flex-1 p-2.5 space-y-1">
              {NAV_ITEMS.map(({ id, label, Icon }) => {
                const active = activeSection === id;
                return (
                  <button
                    key={id}
                    type="button"
                    onClick={() => {
                      setActiveSection(id);
                      setMobileMenuOpen(false);
                    }}
                    className={`w-full flex items-center gap-2.5 px-3 py-2 rounded-lg text-[13px] font-medium cursor-pointer ${
                      active
                        ? 'bg-[#FAF9F4] text-[#25251F] border border-[#B6A34A]/50'
                        : 'text-[#5C5B52] hover:text-[#25251F]'
                    }`}
                  >
                    <Icon className={`w-4 h-4 ${active ? 'text-[#8B7521]' : 'text-[#85865A]'}`} />
                    <span>{label}</span>
                  </button>
                );
              })}
            </nav>
            <div className="p-3 border-t border-[#E6E4DA]">
              <button
                type="button"
                onClick={() => signOutFirebase()}
                className="w-full flex items-center gap-2 px-3 py-2 text-xs font-medium text-[#5C5B52] hover:text-[#B91C1C] cursor-pointer"
              >
                <LogOut className="w-3.5 h-3.5" />
                <span>Sign out</span>
              </button>
            </div>
          </aside>
        </div>
      )}

      {/* Main Content Shell */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-14 px-4 sm:px-6 border-b border-[#E6E4DA] bg-white/90 backdrop-blur-md flex items-center justify-between gap-4 sticky top-0 z-30">
          <div className="flex items-center gap-2.5 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              className="lg:hidden p-1.5 -ml-1.5 text-[#5C5B52] hover:text-[#25251F]"
              aria-label="Open navigation"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="flex items-center gap-2 text-xs text-[#6F6E64] whitespace-nowrap truncate">
              <span className="lg:hidden font-display font-bold text-[#25251F]">HACKERA</span>
              <span className="lg:hidden">/</span>
              <span className="text-sm font-semibold text-[#25251F]">{activeNavLabel}</span>
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <GlassButton variant="primary" size="sm" onClick={() => setActiveSection('scanner')}>
              <ScanSearch className="w-3.5 h-3.5" />
              <span>New Scan</span>
            </GlassButton>
          </div>
        </header>

        <main className="flex-1 p-4 sm:p-6 max-w-[1280px] w-full mx-auto space-y-5">
          {workspaceError && (
            <div role="alert" className="bg-[#FEF2F2] border border-[#FCA5A5] rounded-xl p-3 text-xs text-[#991B1B]">
              {workspaceError}
            </div>
          )}

          {loadingWorkspace && projects.length === 0 && scans.length === 0 ? (
            <div className="h-20 soft-3d-card rounded-xl animate-pulse" />
          ) : (
            <>
              {activeSection === 'dashboard' && (
                <DashboardView
                  projects={projects}
                  scans={scans}
                  findings={findings}
                  pullRequests={pullRequests}
                  onNavigate={setActiveSection}
                  onSelectFindingForAi={handleSelectFindingForAi}
                />
              )}

              {activeSection === 'projects' && (
                <ProjectsView
                  uid={user.uid}
                  projects={projects}
                  githubStatus={githubStatus}
                  onRefreshGitHubStatus={refreshGitHubStatus}
                  onWorkspaceChanged={refreshWorkspace}
                  onOpenScannerForProject={handleOpenScannerForProject}
                  onNavigate={setActiveSection}
                />
              )}

              {activeSection === 'scanner' && (
                <ScannerView
                  uid={user.uid}
                  projects={projects}
                  findings={findings}
                  selectedProjectId={selectedProjectId}
                  onSelectProjectId={setSelectedProjectId}
                  onScanCompleted={handleScanCompleted}
                  onSelectFindingForAi={handleSelectFindingForAi}
                />
              )}

              {activeSection === 'assistant' && (
                <AiAssistantView
                  uid={user.uid}
                  projects={projects}
                  findings={findings}
                  selectedFindingId={selectedFindingId}
                  onSelectFindingId={setSelectedFindingId}
                  fileSnapshots={fileSnapshots}
                  onWorkspaceChanged={refreshWorkspace}
                  onNavigate={setActiveSection}
                />
              )}

              {activeSection === 'dependencies' && (
                <DependenciesView
                  projects={projects}
                  findings={findings}
                  onSelectFindingForAi={handleSelectFindingForAi}
                  onNavigate={setActiveSection}
                />
              )}

              {activeSection === 'pull-requests' && (
                <PullRequestsView
                  uid={user.uid}
                  userEmail={user.email || 'reviewer'}
                  projects={projects}
                  findings={findings}
                  pullRequests={pullRequests}
                  githubStatus={githubStatus}
                  onWorkspaceChanged={refreshWorkspace}
                  onNavigate={setActiveSection}
                />
              )}

              {activeSection === 'reports' && (
                <ReportsView
                  projects={projects}
                  scans={scans}
                  findings={findings}
                  pullRequests={pullRequests}
                  auditLogs={auditLogs}
                />
              )}

              {activeSection === 'settings' && (
                <SettingsView
                  profile={profile}
                  githubStatus={githubStatus}
                  onProfileUpdated={refreshWorkspace}
                  onNavigate={setActiveSection}
                />
              )}
            </>
          )}
        </main>
      </div>
    </div>
  );
}

export default function App() {
  return (
    <ErrorBoundary>
      <HackeraWorkspace />
    </ErrorBoundary>
  );
}
