import { useCallback, useEffect, useRef, useState } from 'react';
import { Code2, ExternalLink, FolderGit2, GitBranch, Globe, Lock, Plus, RefreshCw, Trash2, Unlink } from 'lucide-react';
import {
  disconnectGitHubOAuth,
  getGitHubOAuthUrl,
  inspectGitHubRepo,
  isTrustedOAuthOrigin,
  listGitHubRepos,
} from '../services/api';
import { createProjectRecord, deleteProjectRecord } from '../services/firestoreService';
import type { GitHubOAuthStatus, GitHubRepoItem, NavSection, ProjectRecord } from '../types';
import { EmptyState, formatTimestamp, GateBadge, GlassButton } from './ui';

interface ProjectsViewProps {
  uid: string;
  projects: ProjectRecord[];
  githubStatus: GitHubOAuthStatus | null;
  onRefreshGitHubStatus: () => Promise<void>;
  onWorkspaceChanged: () => Promise<void>;
  onOpenScannerForProject: (project: ProjectRecord) => void;
  onNavigate: (section: NavSection) => void;
}

export function ProjectsView({
  uid,
  projects,
  githubStatus,
  onRefreshGitHubStatus,
  onWorkspaceChanged,
  onOpenScannerForProject,
}: ProjectsViewProps) {
  const [scopeMode, setScopeMode] = useState<'public' | 'full'>('public');
  const [connectingOAuth, setConnectingOAuth] = useState(false);
  const [oauthError, setOauthError] = useState<string | null>(null);
  const [ghRepos, setGhRepos] = useState<GitHubRepoItem[]>([]);
  const [loadingRepos, setLoadingRepos] = useState(false);

  const [repoInput, setRepoInput] = useState('');
  const [addingRepo, setAddingRepo] = useState(false);
  const [workspaceName, setWorkspaceName] = useState('');
  const [creatingWorkspace, setCreatingWorkspace] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [actionSuccess, setActionSuccess] = useState<string | null>(null);

  const popupRef = useRef<Window | null>(null);
  const pollTimerRef = useRef<number | null>(null);

  const stopPolling = useCallback(() => {
    if (pollTimerRef.current !== null) {
      window.clearInterval(pollTimerRef.current);
      pollTimerRef.current = null;
    }
  }, []);

  const loadAuthenticatedRepos = useCallback(async () => {
    if (!githubStatus?.connected) {
      setGhRepos([]);
      return;
    }
    setLoadingRepos(true);
    try {
      const res = await listGitHubRepos();
      setGhRepos(res.repos || []);
    } catch (err) {
      setOauthError(err instanceof Error ? err.message : 'Unable to load GitHub repositories.');
    } finally {
      setLoadingRepos(false);
    }
  }, [githubStatus?.connected]);

  useEffect(() => {
    loadAuthenticatedRepos();
  }, [loadAuthenticatedRepos]);

  useEffect(() => {
    const handleMessage = async (event: MessageEvent) => {
      if (!isTrustedOAuthOrigin(event.origin)) return;
      if (!popupRef.current || event.source !== popupRef.current) return;

      if (event.data?.type === 'OAUTH_AUTH_SUCCESS') {
        stopPolling();
        popupRef.current = null;
        setConnectingOAuth(false);
        setOauthError(null);
        await onRefreshGitHubStatus();
        setActionSuccess('GitHub account connected.');
      } else if (event.data?.type === 'OAUTH_AUTH_ERROR') {
        stopPolling();
        popupRef.current = null;
        setConnectingOAuth(false);
        setOauthError(event.data.error || 'GitHub authorization failed.');
      }
    };

    window.addEventListener('message', handleMessage);
    return () => {
      window.removeEventListener('message', handleMessage);
      stopPolling();
    };
  }, [onRefreshGitHubStatus, stopPolling]);

  const handleConnectGitHub = async () => {
    setOauthError(null);
    setActionSuccess(null);
    setConnectingOAuth(true);
    try {
      const { url } = await getGitHubOAuthUrl(scopeMode);
      const popup = window.open(url, 'hackera_github_oauth', 'width=620,height=720');
      if (!popup) {
        setConnectingOAuth(false);
        setOauthError('Popup blocked by browser. Allow popups for this site to connect GitHub.');
        return;
      }
      popupRef.current = popup;
      stopPolling();
      pollTimerRef.current = window.setInterval(async () => {
        if (!popup.closed) return;
        stopPolling();
        popupRef.current = null;
        setConnectingOAuth(false);
        await onRefreshGitHubStatus();
      }, 500);
    } catch (err) {
      setConnectingOAuth(false);
      setOauthError(err instanceof Error ? err.message : 'Unable to start GitHub OAuth.');
    }
  };

  const handleDisconnectGitHub = async () => {
    setOauthError(null);
    try {
      await disconnectGitHubOAuth();
      setGhRepos([]);
      await onRefreshGitHubStatus();
      setActionSuccess('GitHub account disconnected.');
    } catch (err) {
      setOauthError(err instanceof Error ? err.message : 'Failed to disconnect GitHub.');
    }
  };

  const handleInspectAndConnectRepo = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!repoInput.trim()) return;
    setActionError(null);
    setActionSuccess(null);
    setAddingRepo(true);
    try {
      const { repo } = await inspectGitHubRepo(repoInput.trim());
      await createProjectRecord(uid, {
        name: repo.name,
        repoFullName: repo.full_name,
        sourceType: 'github',
        defaultBranch: repo.default_branch || 'main',
        language: repo.language || 'Unknown',
        visibility: repo.private ? 'private' : 'public',
      });
      setRepoInput('');
      await onWorkspaceChanged();
      setActionSuccess(`Added ${repo.full_name}. Click "Scan Code" below to check it.`);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Unable to find that repository.');
    } finally {
      setAddingRepo(false);
    }
  };

  const handleConnectFromList = async (repo: GitHubRepoItem) => {
    setActionError(null);
    setActionSuccess(null);
    try {
      await createProjectRecord(uid, {
        name: repo.name,
        repoFullName: repo.full_name,
        sourceType: 'github',
        defaultBranch: repo.default_branch || 'main',
        language: repo.language || 'Unknown',
        visibility: repo.private ? 'private' : 'public',
      });
      await onWorkspaceChanged();
      setActionSuccess(`Added ${repo.full_name} to your projects.`);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Failed to add repository.');
    }
  };

  const handleCreateWorkspace = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!workspaceName.trim()) return;
    setActionError(null);
    setActionSuccess(null);
    setCreatingWorkspace(true);
    try {
      const cleanName = workspaceName.trim();
      await createProjectRecord(uid, {
        name: cleanName,
        repoFullName: `workspace/${cleanName.toLowerCase().replace(/[^a-z0-9_-]+/g, '-')}`,
        sourceType: 'workspace',
        defaultBranch: 'main',
        language: 'TypeScript',
        visibility: 'local',
      });
      setWorkspaceName('');
      await onWorkspaceChanged();
      setActionSuccess(`Created "${cleanName}". Click "Scan Code" below to paste or upload files.`);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Failed to create workspace.');
    } finally {
      setCreatingWorkspace(false);
    }
  };

  const handleDeleteProject = async (project: ProjectRecord) => {
    setActionError(null);
    try {
      await deleteProjectRecord(uid, project.id);
      await onWorkspaceChanged();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Failed to remove project.');
    }
  };

  const callbackUrl = `${window.location.origin}/auth/callback`;

  return (
    <div className="space-y-5">
      {/* Add Project & Optional GitHub Login */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        {/* Add Public Repo or Local Workspace */}
        <section className="lg:col-span-7 soft-3d-card rounded-xl p-5 space-y-4">
          <div>
            <h1 className="font-display text-base font-semibold text-[#25251F]">Add a Project to Scan</h1>
            <p className="text-xs text-[#5C5B52] mt-0.5">
              Paste any public GitHub link, or make a local folder to upload and paste code directly.
            </p>
          </div>

          <form onSubmit={handleInspectAndConnectRepo} className="space-y-1.5">
            <label htmlFor="repo-input" className="block text-xs font-medium text-[#5C5B52]">
              Option A: Public GitHub Repository (owner/repo or URL)
            </label>
            <div className="flex flex-col sm:flex-row gap-2.5">
              <input
                id="repo-input"
                type="text"
                value={repoInput}
                onChange={(e) => setRepoInput(e.target.value)}
                placeholder="e.g. expressjs/express or https://github.com/owner/repo"
                className="flex-1 bg-white border border-[#E6E4DA] rounded-lg px-3 py-2 text-[13px] text-[#25251F] placeholder:text-[#8C8B80] focus:outline-none focus:border-[#B6A34A]"
              />
              <GlassButton type="submit" variant="primary" disabled={addingRepo || !repoInput.trim()}>
                <Plus className="w-3.5 h-3.5" />
                <span>{addingRepo ? 'Adding...' : 'Add GitHub Repo'}</span>
              </GlassButton>
            </div>
          </form>

          <form onSubmit={handleCreateWorkspace} className="border-t border-[#EFECE2] pt-4 space-y-1.5">
            <label htmlFor="workspace-input" className="block text-xs font-medium text-[#5C5B52]">
              Option B: Local Folder (Paste or Upload Files)
            </label>
            <div className="flex flex-col sm:flex-row gap-2.5">
              <input
                id="workspace-input"
                type="text"
                value={workspaceName}
                onChange={(e) => setWorkspaceName(e.target.value)}
                placeholder="e.g. Payments API"
                className="flex-1 bg-white border border-[#E6E4DA] rounded-lg px-3 py-2 text-[13px] text-[#25251F] placeholder:text-[#8C8B80] focus:outline-none focus:border-[#B6A34A]"
              />
              <GlassButton type="submit" variant="glass" disabled={creatingWorkspace || !workspaceName.trim()}>
                <Code2 className="w-3.5 h-3.5 text-[#85865A]" />
                <span>{creatingWorkspace ? 'Creating...' : 'Create Folder'}</span>
              </GlassButton>
            </div>
          </form>

          {actionError && (
            <p role="alert" className="text-xs text-[#991B1B] bg-[#FEF2F2] border border-[#FCA5A5] rounded-lg p-2.5">
              {actionError}
            </p>
          )}
          {actionSuccess && (
            <p className="text-xs text-[#556139] bg-[#F4F6EE] border border-[#CBD3B8] rounded-lg p-2.5">
              {actionSuccess}
            </p>
          )}
        </section>

        {/* GitHub OAuth (Optional) */}
        <section className="lg:col-span-5 glass-card rounded-xl p-5 space-y-4">
          <div>
            <h2 className="font-display text-base font-semibold text-[#25251F]">Connect GitHub (Optional)</h2>
            <p className="text-xs text-[#5C5B52] mt-0.5 leading-relaxed">
              Only needed for private repos or opening Pull Requests. Public repos and pasted code work without connecting.
            </p>
          </div>

          {githubStatus?.connected ? (
            <div className="border-t border-[#EFECE2] pt-4 flex items-center justify-between gap-3">
              <div className="min-w-0">
                <p className="text-sm font-semibold text-[#25251F] truncate">Connected as @{githubStatus.githubLogin}</p>
                <p className="font-mono text-xs text-[#556139] truncate">
                  Access: {githubStatus.scope || 'read:user'}
                </p>
              </div>
              <GlassButton variant="danger" size="sm" onClick={handleDisconnectGitHub}>
                <Unlink className="w-3.5 h-3.5" />
                <span>Disconnect</span>
              </GlassButton>
            </div>
          ) : (
            <div className="space-y-3">
              <div className="space-y-1.5">
                <span className="text-xs font-medium text-[#5C5B52]">Choose Access Level</span>
                <div className="grid grid-cols-2 gap-1 p-1 bg-[#F7F6F0] border border-[#E6E4DA] rounded-lg">
                  <button
                    type="button"
                    onClick={() => setScopeMode('public')}
                    className={`px-2.5 py-1.5 text-xs font-medium rounded-md transition-colors cursor-pointer whitespace-nowrap ${
                      scopeMode === 'public'
                        ? 'bg-white text-[#25251F] shadow-xs border border-[#E6E4DA]'
                        : 'text-[#5C5B52] hover:text-[#25251F]'
                    }`}
                  >
                    Public Repos Only
                  </button>
                  <button
                    type="button"
                    onClick={() => setScopeMode('full')}
                    className={`px-2.5 py-1.5 text-xs font-medium rounded-md transition-colors cursor-pointer whitespace-nowrap ${
                      scopeMode === 'full'
                        ? 'bg-white text-[#25251F] shadow-xs border border-[#E6E4DA]'
                        : 'text-[#5C5B52] hover:text-[#25251F]'
                    }`}
                  >
                    Include Private Repos
                  </button>
                </div>
              </div>

              <GlassButton
                variant="glass"
                onClick={handleConnectGitHub}
                disabled={connectingOAuth}
                className="w-full"
              >
                <GitBranch className="w-3.5 h-3.5 text-[#8B7521]" />
                <span>{connectingOAuth ? 'Waiting for GitHub...' : 'Connect GitHub Account'}</span>
              </GlassButton>

              {!githubStatus?.oauthConfigured && (
                <div className="text-[11px] text-[#5C5B52] border-t border-[#EFECE2] pt-3 space-y-1">
                  <p className="text-[#8B7521] font-semibold">Admin setup note (OAuth keys not configured yet)</p>
                  <p>
                    Add <code className="text-[#25251F] font-semibold">GITHUB_CLIENT_ID</code> and{' '}
                    <code className="text-[#25251F] font-semibold">GITHUB_CLIENT_SECRET</code> with callback:
                  </p>
                  <p className="font-mono text-[#25251F] break-all select-all">{callbackUrl}</p>
                </div>
              )}
            </div>
          )}

          {oauthError && (
            <p role="alert" className="text-xs text-[#991B1B] bg-[#FEF2F2] border border-[#FCA5A5] rounded-lg p-2.5">
              {oauthError}
            </p>
          )}
        </section>
      </div>

      {/* Authenticated GitHub Repositories Picker */}
      {githubStatus?.connected && (
        <section className="soft-3d-card rounded-xl overflow-hidden">
          <div className="px-4 py-3 border-b border-[#E6E4DA] flex items-center justify-between gap-3">
            <div>
              <h2 className="font-display text-sm font-semibold text-[#25251F]">Import from Your GitHub</h2>
              <p className="text-xs text-[#5C5B52]">Pick any repository from @{githubStatus.githubLogin} to add it</p>
            </div>
            <GlassButton variant="glass" size="sm" onClick={loadAuthenticatedRepos} disabled={loadingRepos}>
              <RefreshCw className={`w-3.5 h-3.5 ${loadingRepos ? 'animate-spin' : ''}`} />
              <span>Refresh</span>
            </GlassButton>
          </div>

          {ghRepos.length === 0 ? (
            <div className="p-4 text-xs text-[#5C5B52]">
              {loadingRepos ? 'Loading repositories from GitHub...' : 'No repositories found for this account.'}
            </div>
          ) : (
            <div className="divide-y divide-[#EFECE2] max-h-64 overflow-y-auto">
              {ghRepos.map((repo) => {
                const alreadyAdded = projects.some((p) => p.repoFullName === repo.full_name);
                return (
                  <div key={repo.id} className="px-4 py-2.5 flex items-center justify-between gap-3 hover:bg-[#FAF9F4]">
                    <div className="min-w-0">
                      <div className="flex items-center gap-1.5 text-[13px] font-medium text-[#25251F]">
                        {repo.private ? <Lock className="w-3.5 h-3.5 text-[#B6A34A]" /> : <Globe className="w-3.5 h-3.5 text-[#85865A]" />}
                        <span className="truncate">{repo.full_name}</span>
                      </div>
                      <p className="text-[11px] text-[#5C5B52]">
                        {repo.language || 'Mixed'} · {repo.default_branch}
                      </p>
                    </div>
                    <GlassButton
                      variant={alreadyAdded ? 'glass' : 'olive'}
                      size="sm"
                      disabled={alreadyAdded}
                      onClick={() => handleConnectFromList(repo)}
                    >
                      <span>{alreadyAdded ? 'Added' : 'Add'}</span>
                    </GlassButton>
                  </div>
                );
              })}
            </div>
          )}
        </section>
      )}

      {/* Connected Workspace Projects */}
      <section className="space-y-3">
        <h2 className="font-display text-sm font-semibold text-[#25251F]">Your Projects ({projects.length})</h2>
        {projects.length === 0 ? (
          <EmptyState
            icon={<FolderGit2 className="w-5 h-5" />}
            title="No projects added yet"
            description="Add a public GitHub repo or create a local folder above, then click Scan Code."
          />
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
            {projects.map((project) => (
              <div
                key={project.id}
                className="soft-3d-card rounded-xl p-4 flex flex-col justify-between gap-3 transition-colors hover:border-[#B6A34A]/60"
              >
                <div className="space-y-2">
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <h3 className="font-display text-sm font-semibold text-[#25251F] truncate">{project.name}</h3>
                      <p className="font-mono text-[11px] text-[#5C5B52] truncate">{project.repoFullName}</p>
                    </div>
                    <GateBadge passed={project.deploymentSafe} />
                  </div>

                  <div className="flex flex-wrap items-center gap-1.5 text-[11px] text-[#5C5B52] tabular-nums">
                    <span>{project.sourceType === 'github' ? 'GitHub' : 'Local Folder'}</span>
                    <span>·</span>
                    <span className="font-mono">{project.defaultBranch}</span>
                    <span>·</span>
                    <span>{project.language}</span>
                  </div>

                  <div className="grid grid-cols-4 gap-2 pt-2 border-t border-[#EFECE2] text-center font-mono text-xs tabular-nums">
                    <div>
                      <p className="text-[#B91C1C] font-semibold">{project.openCriticalCount}</p>
                      <p className="text-[10px] text-[#6F6E64]">Critical</p>
                    </div>
                    <div>
                      <p className="text-[#9A6700] font-semibold">{project.openHighCount}</p>
                      <p className="text-[10px] text-[#6F6E64]">High</p>
                    </div>
                    <div>
                      <p className="text-[#8B7521] font-semibold">{project.openMediumCount}</p>
                      <p className="text-[10px] text-[#6F6E64]">Medium</p>
                    </div>
                    <div>
                      <p className="text-[#556139] font-semibold">{project.openLowCount}</p>
                      <p className="text-[10px] text-[#6F6E64]">Low</p>
                    </div>
                  </div>
                </div>

                <div className="flex items-center justify-between gap-2 pt-2 border-t border-[#EFECE2]">
                  <span className="text-[11px] text-[#6F6E64]">{formatTimestamp(project.updatedAt)}</span>
                  <div className="flex items-center gap-1.5">
                    {project.sourceType === 'github' && (
                      <a
                        href={`https://github.com/${project.repoFullName}`}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="p-1.5 text-[#5C5B52] hover:text-[#25251F] transition-colors"
                        aria-label={`View ${project.repoFullName} on GitHub`}
                      >
                        <ExternalLink className="w-3.5 h-3.5" />
                      </a>
                    )}
                    <button
                      type="button"
                      onClick={() => handleDeleteProject(project)}
                      className="p-1.5 text-[#5C5B52] hover:text-[#B91C1C] transition-colors cursor-pointer"
                      aria-label={`Remove ${project.name}`}
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                    <GlassButton variant="olive" size="sm" onClick={() => onOpenScannerForProject(project)}>
                      <span>Scan Code</span>
                    </GlassButton>
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
