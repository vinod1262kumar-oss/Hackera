import { ArrowRight, FolderGit2, ScanSearch, ShieldCheck } from 'lucide-react';
import type { FindingRecord, NavSection, ProjectRecord, PullRequestItem, ScanRecord } from '../types';
import { EmptyState, formatTimestamp, GateBadge, GlassButton, SeverityText, StatusText } from './ui';

interface DashboardViewProps {
  projects: ProjectRecord[];
  scans: ScanRecord[];
  findings: FindingRecord[];
  pullRequests: PullRequestItem[];
  onNavigate: (section: NavSection) => void;
  onSelectFindingForAi: (finding: FindingRecord) => void;
}

export function DashboardView({
  projects,
  scans,
  findings,
  pullRequests,
  onNavigate,
  onSelectFindingForAi,
}: DashboardViewProps) {
  const activeFindings = findings.filter((f) => f.status !== 'resolved' && f.status !== 'dismissed');
  const criticalAndHigh = activeFindings.filter((f) => f.severity === 'critical' || f.severity === 'high');
  const secretsAndPerms = activeFindings.filter((f) => f.category === 'secret' || f.category === 'permission');
  const verifiedFixes = findings.filter((f) => f.verificationStatus === 'passed');
  const approvedFixes = findings.filter((f) => f.status === 'approved');
  const latestScan = scans[0];
  const allProjectsSafe = projects.length > 0 && projects.every((p) => p.deploymentSafe);

  const steps: Array<{
    step: string;
    title: string;
    hint: string;
    section: NavSection;
    done: boolean;
  }> = [
    {
      step: '01',
      title: 'Add Project or Code',
      hint: projects.length > 0 ? `${projects.length} added` : 'Connect repo or paste code',
      section: 'projects',
      done: projects.length > 0,
    },
    {
      step: '02',
      title: 'Run Security Scan',
      hint: scans.length > 0 ? `${scans.length} completed` : 'Check for bugs & secrets',
      section: 'scanner',
      done: scans.length > 0,
    },
    {
      step: '03',
      title: 'Fix & Test Issues',
      hint: activeFindings.length > 0 ? `${activeFindings.length} waiting` : 'Generate & test AI patch',
      section: 'assistant',
      done: verifiedFixes.length > 0,
    },
    {
      step: '04',
      title: 'Approve Pull Request',
      hint:
        pullRequests.length > 0
          ? `${pullRequests.length} opened`
          : approvedFixes.length > 0
          ? `${approvedFixes.length} ready for PR`
          : 'Confirm & open on GitHub',
      section: 'pull-requests',
      done: pullRequests.length > 0,
    },
  ];

  return (
    <div className="space-y-5">
      {/* Main Action Summary */}
      <section className="glass-card rounded-xl px-5 py-4 flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div className="space-y-1 min-w-0">
          <h1 className="font-display text-lg font-bold tracking-tight text-[#25251F] text-balance">
            {scans.length === 0
              ? 'Start by scanning code or connecting a repository'
              : allProjectsSafe
              ? 'All monitored projects pass safety checks'
              : `${criticalAndHigh.length} urgent issue${criticalAndHigh.length === 1 ? '' : 's'} need attention`}
          </h1>
          <p className="text-xs text-[#5C5B52] leading-relaxed">
            {scans.length === 0
              ? 'Paste code directly in the Scanner (no setup needed) or add a GitHub repository in Projects.'
              : `Last scan checked ${latestScan.filesAnalyzed} files in ${latestScan.projectName}.`}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          <GlassButton variant="glass" onClick={() => onNavigate('projects')}>
            <FolderGit2 className="w-3.5 h-3.5 text-[#8B7521]" />
            <span>Add Project</span>
          </GlassButton>
          <GlassButton variant="primary" onClick={() => onNavigate('scanner')}>
            <ScanSearch className="w-3.5 h-3.5" />
            <span>Scan Code Now</span>
          </GlassButton>
        </div>
      </section>

      {/* Guided 4-Step Workflow */}
      <section
        aria-label="How to use HACKERA"
        className="soft-3d-card rounded-xl grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x divide-[#EFECE2]"
      >
        {steps.map((item) => (
          <button
            key={item.step}
            type="button"
            onClick={() => onNavigate(item.section)}
            className="p-4 text-left hover:bg-[#FAF9F4] transition-colors cursor-pointer flex items-start justify-between gap-2 group"
          >
            <div className="space-y-0.5 min-w-0">
              <p className="text-[11px] font-mono font-semibold text-[#8B7521]">
                Step {item.step} {item.done ? '· Done' : ''}
              </p>
              <p className="text-[13px] font-semibold text-[#25251F]">{item.title}</p>
              <p className="text-xs text-[#5C5B52] truncate">{item.hint}</p>
            </div>
            <ArrowRight className="w-3.5 h-3.5 text-[#85865A] shrink-0 mt-1 group-hover:translate-x-0.5 transition-transform" />
          </button>
        ))}
      </section>

      {/* Key Numbers Strip */}
      <section
        aria-label="Security overview"
        className="soft-3d-card rounded-xl grid grid-cols-2 lg:grid-cols-4 divide-y lg:divide-y-0 sm:divide-x divide-[#EFECE2]"
      >
        <div className="p-4 space-y-1">
          <p className="text-xs font-medium text-[#5C5B52]">Projects</p>
          <p className="font-mono text-2xl font-semibold text-[#25251F] tabular-nums">{projects.length}</p>
          <p className="text-[11px] text-[#6F6E64] tabular-nums">
            {scans.length} scan{scans.length === 1 ? '' : 's'} completed
          </p>
        </div>

        <div className="p-4 space-y-1">
          <p className="text-xs font-medium text-[#5C5B52]">Urgent Issues</p>
          <p className="font-mono text-2xl font-semibold text-[#25251F] tabular-nums">{criticalAndHigh.length}</p>
          <p className="text-[11px] text-[#6F6E64] tabular-nums">
            {activeFindings.length} total open
          </p>
        </div>

        <div className="p-4 space-y-1">
          <p className="text-xs font-medium text-[#5C5B52]">Secrets &amp; Access</p>
          <p className="font-mono text-2xl font-semibold text-[#25251F] tabular-nums">{secretsAndPerms.length}</p>
          <p className="text-[11px] text-[#6F6E64]">Auto-hidden for safety</p>
        </div>

        <div className="p-4 space-y-1">
          <p className="text-xs font-medium text-[#5C5B52]">Tested Fixes / PRs</p>
          <p className="font-mono text-2xl font-semibold text-[#25251F] tabular-nums">
            {verifiedFixes.length} / {pullRequests.length}
          </p>
          <p className="text-[11px] text-[#6F6E64]">Verified · Opened PRs</p>
        </div>
      </section>

      {/* Main Content Split */}
      {scans.length === 0 ? (
        <EmptyState
          icon={<ShieldCheck className="w-5 h-5" />}
          title="No scans run yet"
          description="Open the Security Scanner and click 'Load Sample Code' to test HACKERA in one click, or paste your own code."
          action={
            <GlassButton variant="primary" onClick={() => onNavigate('scanner')}>
              <span>Try Security Scanner</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </GlassButton>
          }
        />
      ) : (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
          {/* Issues To Fix */}
          <section className="xl:col-span-7 soft-3d-card rounded-xl overflow-hidden">
            <div className="px-4 py-3 border-b border-[#E6E4DA] flex items-center justify-between gap-3">
              <div>
                <h2 className="font-display text-sm font-semibold text-[#25251F]">Issues to Fix</h2>
                <p className="text-xs text-[#5C5B52]">Click Fix with AI to see an explanation and suggested patch</p>
              </div>
              <GlassButton variant="glass" size="sm" onClick={() => onNavigate('assistant')}>
                <span>Open Fix Assistant</span>
              </GlassButton>
            </div>

            {activeFindings.length === 0 ? (
              <div className="p-6 text-center text-xs text-[#556139] font-medium">
                Great job — all found issues have been fixed or ignored.
              </div>
            ) : (
              <div className="divide-y divide-[#EFECE2]">
                {activeFindings.slice(0, 6).map((finding) => (
                  <div
                    key={finding.id}
                    className="px-4 py-3 hover:bg-[#FAF9F4] transition-colors flex flex-col sm:flex-row sm:items-center justify-between gap-3"
                  >
                    <div className="min-w-0 space-y-0.5">
                      <div className="flex items-center gap-2 text-xs">
                        <SeverityText severity={finding.severity} />
                        <span className="text-[#C8C5B8]">·</span>
                        <span className="font-mono text-[#5C5B52]">{finding.cwe}</span>
                        <span className="text-[#C8C5B8]">·</span>
                        <StatusText status={finding.status} />
                      </div>
                      <p className="text-[13px] font-semibold text-[#25251F] truncate">{finding.title}</p>
                      <p className="font-mono text-[11px] text-[#6F6E64] truncate">
                        {finding.filePath}:{finding.lineNumber}
                      </p>
                    </div>
                    <GlassButton
                      variant="glass"
                      size="sm"
                      onClick={() => onSelectFindingForAi(finding)}
                      className="shrink-0"
                    >
                      <span>Fix with AI</span>
                    </GlassButton>
                  </div>
                ))}
              </div>
            )}
          </section>

          {/* Recent Scans */}
          <section className="xl:col-span-5 soft-3d-card rounded-xl overflow-hidden flex flex-col">
            <div className="px-4 py-3 border-b border-[#E6E4DA] flex items-center justify-between gap-3">
              <div>
                <h2 className="font-display text-sm font-semibold text-[#25251F]">Recent Scans</h2>
                <p className="text-xs text-[#5C5B52]">Files checked and readiness status</p>
              </div>
              <GlassButton variant="glass" size="sm" onClick={() => onNavigate('reports')}>
                <span>View Reports</span>
              </GlassButton>
            </div>

            <div className="divide-y divide-[#EFECE2] flex-1">
              {scans.slice(0, 5).map((scan) => (
                <div key={scan.id} className="px-4 py-3 space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[13px] font-semibold text-[#25251F] truncate">{scan.projectName}</span>
                    <GateBadge passed={scan.deploymentGatePassed} />
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5 text-[11px] text-[#5C5B52] tabular-nums">
                    <span className="font-mono">{scan.branch}</span>
                    <span>·</span>
                    <span>{scan.filesAnalyzed} files</span>
                    <span>·</span>
                    <span>
                      {scan.criticalCount}C / {scan.highCount}H / {scan.mediumCount}M
                    </span>
                    <span>·</span>
                    <span>{formatTimestamp(scan.createdAt)}</span>
                  </div>
                </div>
              ))}
            </div>
          </section>
        </div>
      )}
    </div>
  );
}
