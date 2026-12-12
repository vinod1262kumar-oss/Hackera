import React, { useEffect, useState } from 'react';
import { Code2, GitBranch, Globe, X } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { apiFetch } from '../lib/api';
import { connectAndScanProject } from '../lib/firestoreStore';
import type { AssetType, GithubRepoSummary } from '../types';

interface ConnectProjectModalProps {
  open: boolean;
  onClose: () => void;
  onCreated: () => void;
}

export function ConnectProjectModal({
  open,
  onClose,
  onCreated,
}: ConnectProjectModalProps) {
  const { firebaseUser } = useAuth();
  const [assetType, setAssetType] = useState<AssetType>('website');
  const [name, setName] = useState('');
  const [target, setTarget] = useState('');
  const [description, setDescription] = useState('');
  const [snippetContent, setSnippetContent] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [githubRepos, setGithubRepos] = useState<GithubRepoSummary[]>([]);

  useEffect(() => {
    if (!open || assetType !== 'github') return;
    apiFetch<{ repositories: GithubRepoSummary[] }>('/api/integrations/github/repositories')
      .then((res) => setGithubRepos(res.repositories || []))
      .catch(() => setGithubRepos([]));
  }, [open, assetType]);

  if (!open) return null;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!firebaseUser) return;
    setError(null);
    setSubmitting(true);
    try {
      await connectAndScanProject(firebaseUser.uid, {
        name: name.trim() || target.trim(),
        assetType,
        target: target.trim(),
        description: description.trim() || undefined,
        snippetContent: assetType === 'snippet' ? snippetContent : undefined,
      });
      setName('');
      setTarget('');
      setDescription('');
      setSnippetContent('');
      onCreated();
      onClose();
    } catch (err: unknown) {
      setError(
        err instanceof Error ? err.message : 'Unable to connect project.',
      );
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-[#155240]/15 p-4 backdrop-blur-sm"
      role="dialog"
      aria-modal="true"
      aria-labelledby="connect-project-title"
    >
      <div className="glass-modal w-full max-w-lg rounded-2xl">
        <div className="flex items-center justify-between border-b border-[var(--border)] px-6 py-4">
          <div>
            <h2
              id="connect-project-title"
              className="font-display text-lg font-semibold text-[var(--text-primary)]"
            >
              Connect a project
            </h2>
            <p className="text-xs text-[var(--text-secondary)]">
              HACKERA runs a real security check as soon as you connect.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close modal"
            className="rounded-lg p-1.5 text-[var(--text-secondary)] hover:bg-[var(--surface-secondary)] cursor-pointer"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4 p-6">
          <div>
            <span className="block text-xs font-medium text-[var(--text-secondary)] mb-2">
              What are you checking?
            </span>
            <div className="grid grid-cols-3 gap-2 rounded-xl bg-[var(--surface-secondary)] p-1">
              <button
                type="button"
                onClick={() => {
                  setAssetType('website');
                  setError(null);
                }}
                className={`flex items-center justify-center gap-1.5 rounded-lg px-3 py-2 text-xs font-medium transition-colors whitespace-nowrap cursor-pointer ${
                  assetType === 'website'
                    ? 'bg-[var(--surface)] text-[var(--sea-green-deep)] shadow-sm'
                    : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
                }`}
              >
                <Globe className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Website / API</span>
              </button>
              <button
                type="button"
                onClick={() => {
                  setAssetType('github');
                  setError(null);
                }}
                className={`flex items-center justify-center gap-1.5 rounded-lg px-3 py-2 text-xs font-medium transition-colors whitespace-nowrap cursor-pointer ${
                  assetType === 'github'
                    ? 'bg-[var(--surface)] text-[var(--sea-green-deep)] shadow-sm'
                    : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
                }`}
              >
                <GitBranch className="h-3.5 w-3.5" aria-hidden="true" />
                <span>GitHub Repo</span>
              </button>
              <button
                type="button"
                onClick={() => {
                  setAssetType('snippet');
                  setError(null);
                }}
                className={`flex items-center justify-center gap-1.5 rounded-lg px-3 py-2 text-xs font-medium transition-colors whitespace-nowrap cursor-pointer ${
                  assetType === 'snippet'
                    ? 'bg-[var(--surface)] text-[var(--sea-green-deep)] shadow-sm'
                    : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
                }`}
              >
                <Code2 className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Config / Code</span>
              </button>
            </div>
          </div>

          {assetType === 'github' && githubRepos.length > 0 && (
            <div>
              <label
                htmlFor="connected-gh-picker"
                className="block text-xs font-medium text-[var(--text-secondary)] mb-1.5"
              >
                Quick pick from your connected GitHub account
              </label>
              <select
                id="connected-gh-picker"
                value={githubRepos.some((r) => r.fullName === target) ? target : ''}
                onChange={(e) => {
                  const chosen = e.target.value;
                  if (chosen) {
                    setTarget(chosen);
                    if (!name.trim()) setName(chosen.split('/')[1] || chosen);
                  }
                }}
                className="w-full rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] px-3.5 py-2 text-xs text-[var(--text-primary)] focus:border-[var(--sea-green-dark)] focus:outline-none"
              >
                <option value="">Choose a connected repository or type manually below…</option>
                {githubRepos.map((repo) => (
                  <option key={repo.id} value={repo.fullName}>
                    {repo.fullName} ({repo.private ? 'Private' : 'Public'})
                  </option>
                ))}
              </select>
            </div>
          )}

          <div>
            <label
              htmlFor="project-name"
              className="block text-xs font-medium text-[var(--text-secondary)] mb-1.5"
            >
              Project name
            </label>
            <input
              id="project-name"
              type="text"
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="e.g. Marketing Site or Customer API"
              className="w-full rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] px-3.5 py-2.5 text-sm text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:border-[var(--sea-green-dark)] focus:outline-none"
            />
          </div>

          <div>
            <label
              htmlFor="project-target"
              className="block text-xs font-medium text-[var(--text-secondary)] mb-1.5"
            >
              {assetType === 'website'
                ? 'Live URL'
                : assetType === 'github'
                  ? 'GitHub repository'
                  : 'Configuration or file label'}
            </label>
            <input
              id="project-target"
              type="text"
              required
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              placeholder={
                assetType === 'website'
                  ? 'https://example.com'
                  : assetType === 'github'
                    ? 'owner/repository or https://github.com/owner/repository'
                    : 'e.g. package.json or api/auth.ts'
              }
              className="w-full rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] px-3.5 py-2.5 text-sm text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:border-[var(--sea-green-dark)] focus:outline-none"
            />
            {assetType === 'github' && (
              <p className="mt-1.5 text-xs text-[var(--text-secondary)]">
                Connect GitHub in <strong className="text-[var(--text-primary)]">Integrations</strong> to scan private repositories and create human-approved fix Pull Requests.
              </p>
            )}
          </div>

          {assetType === 'snippet' && (
            <div>
              <label
                htmlFor="snippet-content"
                className="block text-xs font-medium text-[var(--text-secondary)] mb-1.5"
              >
                Paste package.json, HTTP config, or server code
              </label>
              <textarea
                id="snippet-content"
                rows={5}
                required
                value={snippetContent}
                onChange={(e) => setSnippetContent(e.target.value)}
                placeholder="Paste your configuration or code to scan for exposed secrets, injection patterns, and OSV dependency advisories…"
                className="w-full rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] px-3.5 py-2.5 font-mono text-xs text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:border-[var(--sea-green-dark)] focus:outline-none"
              />
            </div>
          )}

          <div>
            <label
              htmlFor="project-description"
              className="block text-xs font-medium text-[var(--text-secondary)] mb-1.5"
            >
              Notes (optional)
            </label>
            <input
              id="project-description"
              type="text"
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Production customer portal, public API, etc."
              className="w-full rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] px-3.5 py-2.5 text-sm text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:border-[var(--sea-green-dark)] focus:outline-none"
            />
          </div>

          {error && (
            <div
              role="alert"
              className="rounded-lg border border-[var(--danger)]/35 bg-[var(--danger)]/5 px-3.5 py-2.5 text-xs text-[var(--danger)]"
            >
              {error}
            </div>
          )}

          <div className="flex items-center justify-end gap-3 border-t border-[var(--border)] pt-4">
            <button
              type="button"
              onClick={onClose}
              className="glass-btn-secondary rounded-lg px-4 py-2 text-sm font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting}
              className="glass-btn-primary rounded-lg px-5 py-2 text-sm font-semibold disabled:opacity-60 whitespace-nowrap cursor-pointer"
            >
              {submitting ? 'Connecting & checking…' : 'Connect & run check'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
