import { useEffect, useState } from 'react';
import { Download, FileText, RefreshCw, Shield } from 'lucide-react';
import { getServerAuditLogs, type ServerAuditLog } from '../services/api';
import type { AuditLogItem, FindingRecord, ProjectRecord, PullRequestItem, ScanRecord } from '../types';
import { formatTimestamp, GateBadge, GlassButton } from './ui';

interface ReportsViewProps {
  projects: ProjectRecord[];
  scans: ScanRecord[];
  findings: FindingRecord[];
  pullRequests: PullRequestItem[];
  auditLogs: AuditLogItem[];
}

export function ReportsView({
  projects,
  scans,
  findings,
  pullRequests,
  auditLogs,
}: ReportsViewProps) {
  const [serverLogs, setServerLogs] = useState<ServerAuditLog[]>([]);
  const [loadingLogs, setLoadingLogs] = useState(false);

  const loadServerLogs = async () => {
    setLoadingLogs(true);
    try {
      const res = await getServerAuditLogs();
      setServerLogs(res.logs || []);
    } catch {
      // Non-blocking
    } finally {
      setLoadingLogs(false);
    }
  };

  useEffect(() => {
    loadServerLogs();
  }, []);

  const downloadFile = (filename: string, content: string, mimeType: string) => {
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const handleExportJson = () => {
    const report = {
      generatedAt: new Date().toISOString(),
      platform: 'HACKERA',
      summary: {
        projects: projects.length,
        scans: scans.length,
        findings: findings.length,
        pullRequests: pullRequests.length,
      },
      projects,
      scans,
      findings,
      pullRequests,
    };
    downloadFile(`hackera-security-report-${Date.now()}.json`, JSON.stringify(report, null, 2), 'application/json');
  };

  const handleExportMarkdown = () => {
    const lines = [
      '# HACKERA Security Audit Report',
      `Generated: ${new Date().toISOString()}`,
      '',
      `## Executive Summary`,
      `- Monitored Projects: ${projects.length}`,
      `- Completed Scans: ${scans.length}`,
      `- Total Findings: ${findings.length}`,
      `- Opened Pull Requests: ${pullRequests.length}`,
      '',
      '## Recent Scans',
      ...scans.slice(0, 15).map(
        (s) =>
          `- **${s.projectName}** (${s.branch}) — ${s.filesAnalyzed} files · ${s.criticalCount}C/${s.highCount}H/${s.mediumCount}M/${s.lowCount}L · Gate: ${s.deploymentGatePassed ? 'PASSED' : 'BLOCKED'}`,
      ),
      '',
      '## Open Findings',
      ...findings
        .filter((f) => f.status !== 'resolved' && f.status !== 'dismissed')
        .slice(0, 40)
        .map(
          (f) =>
            `- [${f.severity.toUpperCase()}] **${f.title}** (${f.ruleId} / ${f.cwe}) — \`${f.filePath}:${f.lineNumber}\` — Status: ${f.status}`,
        ),
    ];
    downloadFile(`hackera-security-report-${Date.now()}.md`, lines.join('\n'), 'text/markdown');
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-1">
        <div>
          <h1 className="font-display text-lg font-bold tracking-tight text-[#25251F]">
            Reports &amp; Activity History
          </h1>
          <p className="text-xs text-[#5C5B52] mt-0.5">
            Download your scan results as Markdown or JSON, and review past actions.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <GlassButton variant="glass" size="sm" onClick={handleExportMarkdown}>
            <FileText className="w-3.5 h-3.5 text-[#8B7521]" />
            <span>Download Markdown</span>
          </GlassButton>
          <GlassButton variant="primary" size="sm" onClick={handleExportJson}>
            <Download className="w-3.5 h-3.5" />
            <span>Download JSON</span>
          </GlassButton>
        </div>
      </div>

      {/* Scan History Table */}
      <section className="soft-3d-card rounded-xl overflow-hidden">
        <div className="px-4 py-3 border-b border-[#E6E4DA]">
          <h2 className="font-display text-sm font-semibold text-[#25251F]">Past Scans ({scans.length})</h2>
        </div>

        {scans.length === 0 ? (
          <div className="p-8 text-center flex flex-col items-center justify-center">
            <Shield className="w-5 h-5 text-[#85865A] mb-2" />
            <p className="font-display text-sm font-semibold text-[#25251F]">No scans recorded yet</p>
            <p className="text-xs text-[#5C5B52] mt-1 max-w-md">
              Once you run a scan, its file count, issue breakdown, and status will be saved here.
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-[#E6E4DA] text-xs text-[#5C5B52] bg-[#FAF9F4]">
                  <th className="py-2.5 px-4 font-semibold">Project</th>
                  <th className="py-2.5 px-4 font-semibold">Branch</th>
                  <th className="py-2.5 px-4 font-semibold text-right">Files</th>
                  <th className="py-2.5 px-4 font-semibold text-right">Issues (C/H/M/L)</th>
                  <th className="py-2.5 px-4 font-semibold">Readiness</th>
                  <th className="py-2.5 px-4 font-semibold text-right">Date</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#EFECE2] text-xs tabular-nums">
                {scans.map((scan) => (
                  <tr key={scan.id} className="hover:bg-[#FAF9F4]/80">
                    <td className="py-2.5 px-4 font-semibold text-[#25251F]">{scan.projectName}</td>
                    <td className="py-2.5 px-4 font-mono text-[#5C5B52]">{scan.branch}</td>
                    <td className="py-2.5 px-4 font-mono text-right text-[#25251F]">{scan.filesAnalyzed}</td>
                    <td className="py-2.5 px-4 font-mono text-right text-[#25251F]">
                      {scan.criticalCount} / {scan.highCount} / {scan.mediumCount} / {scan.lowCount}
                    </td>
                    <td className="py-2.5 px-4">
                      <GateBadge passed={scan.deploymentGatePassed} />
                    </td>
                    <td className="py-2.5 px-4 text-right text-[#6F6E64]">{formatTimestamp(scan.createdAt)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Activity Logs Split */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <section className="soft-3d-card rounded-xl overflow-hidden">
          <div className="px-4 py-3 border-b border-[#E6E4DA]">
            <h2 className="font-display text-sm font-semibold text-[#25251F]">Your Activity Log</h2>
          </div>
          {auditLogs.length === 0 ? (
            <div className="p-4 text-xs text-[#6F6E64]">No actions recorded yet.</div>
          ) : (
            <div className="divide-y divide-[#EFECE2] max-h-72 overflow-y-auto">
              {auditLogs.map((log) => (
                <div key={log.id} className="px-4 py-2.5 text-xs space-y-0.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono font-semibold text-[#8B7521]">{log.action}</span>
                    <span className="text-[#6F6E64] tabular-nums">{formatTimestamp(log.createdAt)}</span>
                  </div>
                  <p className="text-[#25251F]">{log.details}</p>
                </div>
              ))}
            </div>
          )}
        </section>

        <section className="soft-3d-card rounded-xl overflow-hidden">
          <div className="px-4 py-3 border-b border-[#E6E4DA] flex items-center justify-between gap-2">
            <h2 className="font-display text-sm font-semibold text-[#25251F]">Recent Server Events</h2>
            <GlassButton variant="glass" size="sm" onClick={loadServerLogs} disabled={loadingLogs}>
              <RefreshCw className={`w-3.5 h-3.5 ${loadingLogs ? 'animate-spin' : ''}`} />
              <span>Refresh</span>
            </GlassButton>
          </div>
          {serverLogs.length === 0 ? (
            <div className="p-4 text-xs text-[#6F6E64]">No recent server events yet.</div>
          ) : (
            <div className="divide-y divide-[#EFECE2] max-h-72 overflow-y-auto">
              {serverLogs.map((log) => (
                <div key={log.id} className="px-4 py-2.5 text-xs space-y-0.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono font-semibold text-[#556139]">{log.action}</span>
                    <span className="text-[#6F6E64] tabular-nums">{formatTimestamp(log.timestamp)}</span>
                  </div>
                  <p className="text-[#25251F]">
                    {log.target} — {log.detail}
                  </p>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
