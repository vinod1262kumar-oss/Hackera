import React, { useState } from 'react';
import {
  CheckCircle2,
  LogOut,
  Mail,
  ShieldCheck,
  User as UserIcon,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { updateUserProfileInFirestore } from '../lib/firestoreStore';

interface ProfileViewProps {
  stats: {
    projectsCount: number;
    assessmentsCount: number;
    verifiedFixesCount: number;
  };
}

export function ProfileView({ stats }: ProfileViewProps) {
  const { firebaseUser, profile, setProfileState, signOut } = useAuth();
  const [displayName, setDisplayName] = useState(profile?.displayName ?? '');
  const [organization, setOrganization] = useState(profile?.organization ?? '');
  const [roleTitle, setRoleTitle] = useState(profile?.roleTitle ?? '');
  const [preferredStack, setPreferredStack] = useState(
    profile?.preferredStack ?? '',
  );
  const [emailDigestEnabled, setEmailDigestEnabled] = useState(
    profile?.emailDigestEnabled ?? true,
  );
  const [saving, setSaving] = useState(false);
  const [savedMsg, setSavedMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  if (!profile || !firebaseUser) return null;

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setSavedMsg(null);
    setError(null);
    try {
      const updated = await updateUserProfileInFirestore(firebaseUser.uid, {
        displayName,
        organization,
        roleTitle,
        preferredStack,
        emailDigestEnabled,
      });
      setProfileState(updated);
      setSavedMsg('Profile updated.');
    } catch (err: unknown) {
      setError(
        err instanceof Error ? err.message : 'Unable to save profile.',
      );
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="space-y-8">
      <div>
        <h2 className="font-display text-xl font-semibold text-[var(--text-primary)]">
          Account & Security Profile
        </h2>
        <p className="mt-1 text-sm text-[var(--text-secondary)]">
          Your workspace identity and preferences are stored under your verified
          Google account.
        </p>
      </div>

      <div className="grid grid-cols-1 gap-8 lg:grid-cols-12">
        <div className="glass-card rounded-2xl p-6 lg:col-span-4 space-y-5">
          <div className="flex items-center gap-4">
            {profile.photoUrl ? (
              <img
                src={profile.photoUrl}
                alt={profile.displayName || profile.email}
                referrerPolicy="no-referrer"
                className="h-14 w-14 rounded-full border border-[var(--border-strong)] object-cover"
              />
            ) : (
              <div className="flex h-14 w-14 items-center justify-center rounded-full bg-[var(--sea-green-soft)] text-lg font-semibold text-[var(--sea-green-deep)]">
                {(profile.displayName || profile.email)[0]?.toUpperCase()}
              </div>
            )}
            <div className="min-w-0">
              <p className="truncate font-display text-base font-semibold text-[var(--text-primary)]">
                {profile.displayName || 'Workspace Owner'}
              </p>
              <p className="truncate text-xs text-[var(--text-secondary)]">
                {profile.roleTitle || 'Security Administrator'}
              </p>
            </div>
          </div>

          <div className="space-y-3 border-t border-[var(--border)] pt-4 text-xs">
            <div className="flex items-center gap-2 text-[var(--text-secondary)]">
              <Mail
                className="h-3.5 w-3.5 shrink-0 text-[var(--sea-green-dark)]"
                aria-hidden="true"
              />
              <span className="truncate">{profile.email}</span>
            </div>
            <div className="flex items-center gap-2 text-[var(--text-secondary)]">
              <ShieldCheck
                className="h-3.5 w-3.5 shrink-0 text-[var(--success)]"
                aria-hidden="true"
              />
              <span>Authenticated via Google Sign-In</span>
            </div>
            <div className="flex items-center gap-2 text-[var(--text-secondary)]">
              <UserIcon
                className="h-3.5 w-3.5 shrink-0 text-[var(--sea-green-dark)]"
                aria-hidden="true"
              />
              <span className="tabular-nums">
                Joined {new Date(profile.createdAt).toLocaleDateString()}
              </span>
            </div>
          </div>

          <div className="glass-sage rounded-xl p-4">
            <p className="text-xs font-medium text-[var(--sea-green-deep)]">
              Recorded workspace totals
            </p>
            <div className="mt-3 grid grid-cols-3 gap-2 text-center">
              <div>
                <p className="font-display text-lg font-semibold tabular-nums text-[var(--text-primary)]">
                  {stats.projectsCount}
                </p>
                <p className="text-[11px] text-[var(--text-secondary)]">
                  Projects
                </p>
              </div>
              <div>
                <p className="font-display text-lg font-semibold tabular-nums text-[var(--text-primary)]">
                  {stats.assessmentsCount}
                </p>
                <p className="text-[11px] text-[var(--text-secondary)]">
                  Checks
                </p>
              </div>
              <div>
                <p className="font-display text-lg font-semibold tabular-nums text-[var(--success)]">
                  {stats.verifiedFixesCount}
                </p>
                <p className="text-[11px] text-[var(--text-secondary)]">
                  Verified
                </p>
              </div>
            </div>
          </div>

          <button
            type="button"
            onClick={signOut}
            className="glass-btn-secondary flex w-full items-center justify-center gap-2 rounded-lg px-4 py-2 text-xs font-medium cursor-pointer"
          >
            <LogOut className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Sign out of HACKERA</span>
          </button>
        </div>

        <form
          onSubmit={handleSave}
          className="glass-card rounded-2xl p-6 lg:col-span-8 space-y-5"
        >
          <div className="border-b border-[var(--border)] pb-4">
            <h3 className="font-display text-base font-semibold text-[var(--text-primary)]">
              Profile & Guidance Preferences
            </h3>
            <p className="mt-0.5 text-xs text-[var(--text-secondary)]">
              Customize how HACKERA addresses your team and tailors code fixes
              to your stack.
            </p>
          </div>

          <div className="grid grid-cols-1 gap-5 sm:grid-cols-2">
            <div>
              <label
                htmlFor="profile-display-name"
                className="block text-xs font-medium text-[var(--text-secondary)] mb-1.5"
              >
                Display name
              </label>
              <input
                id="profile-display-name"
                type="text"
                maxLength={80}
                value={displayName}
                onChange={(e) => setDisplayName(e.target.value)}
                placeholder="Your name"
                className="w-full rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] px-3.5 py-2 text-sm text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:border-[var(--sea-green-dark)] focus:outline-none"
              />
            </div>

            <div>
              <label
                htmlFor="profile-org"
                className="block text-xs font-medium text-[var(--text-secondary)] mb-1.5"
              >
                Organization or team
              </label>
              <input
                id="profile-org"
                type="text"
                maxLength={120}
                value={organization}
                onChange={(e) => setOrganization(e.target.value)}
                placeholder="e.g. Northwind Studio"
                className="w-full rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] px-3.5 py-2 text-sm text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:border-[var(--sea-green-dark)] focus:outline-none"
              />
            </div>

            <div>
              <label
                htmlFor="profile-role"
                className="block text-xs font-medium text-[var(--text-secondary)] mb-1.5"
              >
                Role
              </label>
              <input
                id="profile-role"
                type="text"
                maxLength={80}
                value={roleTitle}
                onChange={(e) => setRoleTitle(e.target.value)}
                placeholder="e.g. Founder, Backend Lead"
                className="w-full rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] px-3.5 py-2 text-sm text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:border-[var(--sea-green-dark)] focus:outline-none"
              />
            </div>

            <div>
              <label
                htmlFor="profile-stack"
                className="block text-xs font-medium text-[var(--text-secondary)] mb-1.5"
              >
                Primary technology stack
              </label>
              <input
                id="profile-stack"
                type="text"
                maxLength={160}
                value={preferredStack}
                onChange={(e) => setPreferredStack(e.target.value)}
                placeholder="e.g. Next.js, Node/Express, Cloudflare"
                className="w-full rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] px-3.5 py-2 text-sm text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:border-[var(--sea-green-dark)] focus:outline-none"
              />
            </div>
          </div>

          <label className="glass-sage flex items-start gap-3 rounded-xl p-4 cursor-pointer">
            <input
              type="checkbox"
              checked={emailDigestEnabled}
              onChange={(e) => setEmailDigestEnabled(e.target.checked)}
              className="mt-0.5 h-4 w-4 accent-[var(--sea-green-deep)]"
            />
            <div>
              <span className="block text-sm font-medium text-[var(--text-primary)]">
                Include remediation summaries in workspace updates
              </span>
              <span className="block text-xs text-[var(--text-secondary)]">
                Tracks your preference for plain-language fix summaries across
                verified checks.
              </span>
            </div>
          </label>

          {error && (
            <div
              role="alert"
              className="rounded-lg border border-[var(--danger)]/35 bg-[var(--danger)]/5 px-3.5 py-2.5 text-xs text-[var(--danger)]"
            >
              {error}
            </div>
          )}

          <div className="flex items-center justify-between border-t border-[var(--border)] pt-4">
            <span className="inline-flex items-center gap-1.5 text-xs text-[var(--success)]">
              {savedMsg && (
                <>
                  <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>{savedMsg}</span>
                </>
              )}
            </span>
            <button
              type="submit"
              disabled={saving}
              className="glass-btn-primary rounded-lg px-5 py-2 text-sm font-semibold disabled:opacity-60 whitespace-nowrap cursor-pointer"
            >
              {saving ? 'Saving…' : 'Save profile'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
