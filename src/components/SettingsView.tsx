import { useState } from 'react';
import { Check, Copy } from 'lucide-react';
import { updateUserProfileSettings } from '../services/firestoreService';
import type { GitHubOAuthStatus, NavSection, UserProfile } from '../types';
import { GlassButton } from './ui';

interface SettingsViewProps {
  profile: UserProfile | null;
  githubStatus: GitHubOAuthStatus | null;
  onProfileUpdated: () => Promise<void>;
  onNavigate: (section: NavSection) => void;
}

export function SettingsView({
  profile,
  githubStatus,
  onProfileUpdated,
  onNavigate,
}: SettingsViewProps) {
  const [autoScan, setAutoScan] = useState(profile?.autoScanOnConnect ?? true);
  const [requireHumanApproval, setRequireHumanApproval] = useState(profile?.requireHumanApprovalForPr ?? true);
  const [strictGate, setStrictGate] = useState(profile?.strictDeploymentGate ?? true);
  const [saving, setSaving] = useState(false);
  const [savedNotice, setSavedNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [copiedUri, setCopiedUri] = useState(false);

  const callbackUrl = `${window.location.origin}/auth/callback`;

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!profile) return;
    setSaving(true);
    setSavedNotice(null);
    setError(null);
    try {
      await updateUserProfileSettings(profile.uid, {
        autoScanOnConnect: autoScan,
        requireHumanApprovalForPr: requireHumanApproval,
        strictDeploymentGate: strictGate,
      });
      await onProfileUpdated();
      setSavedNotice('Settings saved.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to save settings.');
    } finally {
      setSaving(false);
    }
  };

  const handleCopyCallback = async () => {
    try {
      await navigator.clipboard.writeText(callbackUrl);
      setCopiedUri(true);
      setTimeout(() => setCopiedUri(false), 1800);
    } catch {
      // Clipboard blocked
    }
  };

  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
      <section className="lg:col-span-7 glass-card rounded-xl p-5 space-y-4">
        <div>
          <h1 className="font-display text-base font-semibold text-[#25251F]">
            Safety &amp; Workflow Settings
          </h1>
          <p className="text-xs text-[#5C5B52] mt-0.5">
            Choose how strict scans should be and when approval is required.
          </p>
        </div>

        <form onSubmit={handleSave} className="space-y-4">
          <div className="divide-y divide-[#EFECE2] border-y border-[#EFECE2]">
            <label className="flex items-start justify-between gap-4 py-3 cursor-pointer">
              <div>
                <p className="text-[13px] font-semibold text-[#25251F]">Always Ask Before Opening a Pull Request</p>
                <p className="text-xs text-[#5C5B52] mt-0.5">
                  Requires your explicit confirmation before creating branches or Pull Requests on GitHub.
                </p>
              </div>
              <input
                type="checkbox"
                checked={requireHumanApproval}
                onChange={(e) => setRequireHumanApproval(e.target.checked)}
                className="mt-1 accent-[#B6A34A]"
              />
            </label>

            <label className="flex items-start justify-between gap-4 py-3 cursor-pointer">
              <div>
                <p className="text-[13px] font-semibold text-[#25251F]">Strict Readiness Check</p>
                <p className="text-xs text-[#5C5B52] mt-0.5">
                  Marks a project as "Fixes needed" whenever any urgent security bug or exposed password is open.
                </p>
              </div>
              <input
                type="checkbox"
                checked={strictGate}
                onChange={(e) => setStrictGate(e.target.checked)}
                className="mt-1 accent-[#B6A34A]"
              />
            </label>

            <label className="flex items-start justify-between gap-4 py-3 cursor-pointer">
              <div>
                <p className="text-[13px] font-semibold text-[#25251F]">Jump to Scanner After Adding a Repo</p>
                <p className="text-xs text-[#5C5B52] mt-0.5">
                  Guides you straight to the Security Scanner when you add a new repository.
                </p>
              </div>
              <input
                type="checkbox"
                checked={autoScan}
                onChange={(e) => setAutoScan(e.target.checked)}
                className="mt-1 accent-[#85865A]"
              />
            </label>
          </div>

          {error && (
            <p role="alert" className="text-xs text-[#991B1B] bg-[#FEF2F2] border border-[#FCA5A5] rounded-lg p-2.5">
              {error}
            </p>
          )}
          {savedNotice && (
            <p className="text-xs text-[#556139] bg-[#F4F6EE] border border-[#CBD3B8] rounded-lg p-2.5">
              {savedNotice}
            </p>
          )}

          <GlassButton type="submit" variant="primary" disabled={saving}>
            <span>{saving ? 'Saving...' : 'Save Settings'}</span>
          </GlassButton>
        </form>
      </section>

      <section className="lg:col-span-5 soft-3d-card rounded-xl p-5 space-y-4">
        <div>
          <h2 className="font-display text-base font-semibold text-[#25251F]">Account &amp; GitHub Connection</h2>
          <p className="text-xs text-[#5C5B52] mt-0.5">
            Your sign-in email and GitHub connection status.
          </p>
        </div>

        <div className="divide-y divide-[#EFECE2] border-y border-[#EFECE2] text-xs">
          <div className="py-2.5 flex items-center justify-between gap-2">
            <span className="text-[#5C5B52]">Signed-in Email</span>
            <span className="text-[#25251F] font-semibold truncate">{profile?.email}</span>
          </div>
          <div className="py-2.5 flex items-center justify-between gap-2">
            <span className="text-[#5C5B52]">GitHub Account</span>
            <span className={githubStatus?.connected ? 'text-[#556139] font-semibold' : 'text-[#8B7521] font-semibold'}>
              {githubStatus?.connected ? `Connected (@${githubStatus.githubLogin})` : 'Not connected'}
            </span>
          </div>
          <div className="py-2.5 flex items-center justify-between gap-2">
            <span className="text-[#5C5B52]">GitHub Permissions</span>
            <span className="font-mono text-[#25251F]">{githubStatus?.scope || 'None'}</span>
          </div>
        </div>

        <div className="space-y-2">
          <p className="text-xs font-semibold text-[#25251F]">GitHub OAuth Callback URL</p>
          <p className="font-mono text-[11px] text-[#5C5B52] break-all">{callbackUrl}</p>
          <div className="pt-1 flex flex-wrap items-center gap-2">
            <GlassButton variant="glass" size="sm" onClick={handleCopyCallback}>
              {copiedUri ? <Check className="w-3.5 h-3.5 text-[#556139]" /> : <Copy className="w-3.5 h-3.5" />}
              <span>{copiedUri ? 'Copied' : 'Copy Callback URL'}</span>
            </GlassButton>
            <GlassButton variant="olive" size="sm" onClick={() => onNavigate('projects')}>
              <span>Manage GitHub</span>
            </GlassButton>
          </div>
        </div>
      </section>
    </div>
  );
}
