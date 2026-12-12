import { useMemo, useState } from 'react';
import { FileCode2, Play, Plus, Search, Sparkles, Trash2, Upload } from 'lucide-react';
import { executeSecurityScan } from '../services/api';
import { createProjectRecord, persistScanAndFindings } from '../services/firestoreService';
import type { FindingCategory, FindingRecord, ProjectRecord } from '../types';
import { GateBadge, GlassButton, SeverityText, StatusText } from './ui';

interface ScannerViewProps {
  uid: string;
  projects: ProjectRecord[];
  findings: FindingRecord[];
  selectedProjectId: string | null;
  onSelectProjectId: (id: string | null) => void;
  onScanCompleted: (fileSnapshots: Record<string, string>) => Promise<void>;
  onSelectFindingForAi: (finding: FindingRecord) => void;
}

interface WorkspaceFile {
  path: string;
  content: string;
}

const SAMPLE_AUDIT_FILES: WorkspaceFile[] = [
  {
    path: 'src/routes/users.ts',
    content: `import express from 'express';
import { db } from '../db';

const router = express.Router();

router.get('/api/users/search', async (req, res) => {
  const term = String(req.query.q || '');
  const result = await db.query(\`SELECT id, email FROM users WHERE name LIKE '%\${term}%'\`);
  res.json(result.rows);
});

router.post('/api/users/role', async (req, res) => {
  const updated = { role: req.body.role, userId: req.body.userId };
  res.json(updated);
});

export default router;
`,
  },
  {
    path: 'package.json',
    content: `{
  "name": "sample-service",
  "version": "1.0.0",
  "dependencies": {
    "express": "4.18.2",
    "lodash": "4.17.20"
  }
}
`,
  },
];

export function ScannerView({
  uid,
  projects,
  findings,
  selectedProjectId,
  onSelectProjectId,
  onScanCompleted,
  onSelectFindingForAi,
}: ScannerViewProps) {
  const activeProject = useMemo(
    () => projects.find((p) => p.id === selectedProjectId) || projects[0] || null,
    [projects, selectedProjectId],
  );

  const [scanMode, setScanMode] = useState<'github' | 'workspace'>(
    activeProject?.sourceType === 'github' ? 'github' : 'workspace',
  );
  const [branch, setBranch] = useState(activeProject?.defaultBranch || 'main');
  const [includeAiAudit, setIncludeAiAudit] = useState(true);
  const [checkDependencies, setCheckDependencies] = useState(true);

  const [workspaceFiles, setWorkspaceFiles] = useState<WorkspaceFile[]>([
    {
      path: 'src/handler.ts',
      content: '// Paste or upload your code below, or click "Load Sample Code" to try a demo scan\nexport function health() {\n  return { ok: true };\n}\n',
    },
  ]);
  const [activeFileIdx, setActiveFileIdx] = useState(0);
  const [newFilePath, setNewFilePath] = useState('');

  const [scanning, setScanning] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);
  const [lastRunSummary, setLastRunSummary] = useState<{
    filesAnalyzed: number;
    linesAnalyzed: number;
    durationMs: number;
    dependenciesChecked: number;
    dependencyAuditStatus: string;
    aiSummary: string | null;
    deploymentGatePassed: boolean;
  } | null>(null);

  const [categoryFilter, setCategoryFilter] = useState<'all' | FindingCategory>('all');
  const [searchQuery, setSearchQuery] = useState('');

  const handleProjectChange = (projectId: string) => {
    onSelectProjectId(projectId);
    const chosen = projects.find((p) => p.id === projectId);
    if (chosen) {
      setBranch(chosen.defaultBranch);
      setScanMode(chosen.sourceType);
    }
  };

  const handleUploadFiles = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const fileList = e.target.files;
    if (!fileList || fileList.length === 0) return;

    const loaded: WorkspaceFile[] = [];
    for (const file of Array.from(fileList).slice(0, 20)) {
      if (file.size > 150_000) continue;
      const text = await file.text();
      loaded.push({ path: file.name, content: text });
    }
    if (loaded.length > 0) {
      setWorkspaceFiles(loaded);
      setActiveFileIdx(0);
      setScanMode('workspace');
    }
    e.target.value = '';
  };

  const handleAddWorkspaceFile = () => {
    const clean = newFilePath.trim().replace(/^\/+/, '');
    if (!clean) return;
    setWorkspaceFiles((prev) => [...prev, { path: clean, content: '' }]);
    setActiveFileIdx(workspaceFiles.length);
    setNewFilePath('');
  };

  const handleRunScan = async () => {
    setScanError(null);
    setScanning(true);
    try {
      let targetProject = activeProject;
      if (!targetProject) {
        targetProject = await createProjectRecord(uid, {
          name: 'Code Audit Workspace',
          repoFullName: 'workspace/code-audit',
          sourceType: 'workspace',
          defaultBranch: 'main',
          language: 'TypeScript',
          visibility: 'local',
        });
        onSelectProjectId(targetProject.id);
      }

      const useGitHub = scanMode === 'github' && targetProject.sourceType === 'github';
      const scanResponse = await executeSecurityScan({
        sourceType: useGitHub ? 'github' : 'workspace',
        projectName: targetProject.name,
        repoFullName: useGitHub ? targetProject.repoFullName : undefined,
        branch: useGitHub ? branch || targetProject.defaultBranch : 'main',
        files: useGitHub ? undefined : workspaceFiles,
        includeAiAudit,
        checkDependencies,
      });

      await persistScanAndFindings({
        uid,
        project: targetProject,
        branch: useGitHub ? branch || targetProject.defaultBranch : 'main',
        scanResponse,
      });

      setLastRunSummary({
        filesAnalyzed: scanResponse.filesAnalyzed,
        linesAnalyzed: scanResponse.linesAnalyzed,
        durationMs: scanResponse.durationMs,
        dependenciesChecked: scanResponse.dependenciesChecked,
        dependencyAuditStatus: scanResponse.dependencyAuditStatus,
        aiSummary: scanResponse.aiSummary,
        deploymentGatePassed: scanResponse.deploymentGatePassed,
      });

      await onScanCompleted(scanResponse.fileSnapshots);
    } catch (err) {
      setScanError(err instanceof Error ? err.message : 'Security scan failed.');
    } finally {
      setScanning(false);
    }
  };

  const projectFindings = useMemo(() => {
    return findings.filter((f) => {
      if (activeProject && f.projectId !== activeProject.id) return false;
      if (categoryFilter !== 'all' && f.category !== categoryFilter) return false;
      if (searchQuery.trim()) {
        const q = searchQuery.toLowerCase();
        return (
          f.title.toLowerCase().includes(q) ||
          f.filePath.toLowerCase().includes(q) ||
          f.cwe.toLowerCase().includes(q) ||
          f.ruleId.toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [activeProject, categoryFilter, findings, searchQuery]);

  const currentFile = workspaceFiles[activeFileIdx] || workspaceFiles[0];

  return (
    <div className="space-y-5">
      {/* Scan Setup */}
      <section className="glass-card rounded-xl p-5 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div>
            <h1 className="font-display text-base font-semibold text-[#25251F]">
              Scan Your Code for Security Issues
            </h1>
            <p className="text-xs text-[#5C5B52] mt-0.5">
              Choose a GitHub project or paste/upload code files below, then click Run Scan.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <div className="flex items-center gap-1 p-1 bg-[#F7F6F0] border border-[#E6E4DA] rounded-lg">
              <button
                type="button"
                onClick={() => setScanMode('github')}
                disabled={!activeProject || activeProject.sourceType !== 'github'}
                className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors cursor-pointer disabled:opacity-40 whitespace-nowrap ${
                  scanMode === 'github' ? 'bg-white text-[#25251F] shadow-xs border border-[#E6E4DA]' : 'text-[#5C5B52]'
                }`}
              >
                GitHub Repo
              </button>
              <button
                type="button"
                onClick={() => setScanMode('workspace')}
                className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors cursor-pointer whitespace-nowrap ${
                  scanMode === 'workspace' ? 'bg-white text-[#25251F] shadow-xs border border-[#E6E4DA]' : 'text-[#5C5B52]'
                }`}
              >
                Paste / Upload Code
              </button>
            </div>

            <GlassButton variant="primary" onClick={handleRunScan} disabled={scanning}>
              <Play className="w-3.5 h-3.5" />
              <span>{scanning ? 'Scanning...' : 'Run Scan'}</span>
            </GlassButton>
          </div>
        </div>

        {/* Target Controls */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 pt-3 border-t border-[#EFECE2]">
          <div>
            <label htmlFor="scanner-project" className="block text-xs font-medium text-[#5C5B52] mb-1">
              Project
            </label>
            <select
              id="scanner-project"
              value={activeProject?.id || ''}
              onChange={(e) => handleProjectChange(e.target.value)}
              className="w-full bg-white border border-[#E6E4DA] rounded-lg px-3 py-1.5 text-[13px] text-[#25251F] focus:outline-none focus:border-[#B6A34A]"
            >
              {projects.length === 0 ? (
                <option value="">Default Code Workspace (auto-created)</option>
              ) : (
                projects.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name} ({p.repoFullName})
                  </option>
                ))
              )}
            </select>
          </div>

          <div>
            <label htmlFor="scanner-branch" className="block text-xs font-medium text-[#5C5B52] mb-1">
              GitHub Branch
            </label>
            <input
              id="scanner-branch"
              type="text"
              value={branch}
              onChange={(e) => setBranch(e.target.value)}
              disabled={scanMode !== 'github'}
              className="w-full bg-white border border-[#E6E4DA] rounded-lg px-3 py-1.5 text-[13px] font-mono text-[#25251F] disabled:opacity-50 focus:outline-none focus:border-[#B6A34A]"
            />
          </div>

          <div className="flex flex-col justify-end gap-1.5">
            <label className="inline-flex items-center gap-2 text-xs text-[#25251F] cursor-pointer">
              <input
                type="checkbox"
                checked={checkDependencies}
                onChange={(e) => setCheckDependencies(e.target.checked)}
                className="accent-[#B6A34A]"
              />
              <span>Check packages for known vulnerabilities</span>
            </label>
            <label className="inline-flex items-center gap-2 text-xs text-[#25251F] cursor-pointer">
              <input
                type="checkbox"
                checked={includeAiAudit}
                onChange={(e) => setIncludeAiAudit(e.target.checked)}
                className="accent-[#85865A]"
              />
              <span>Include AI security review</span>
            </label>
          </div>
        </div>

        {/* Workspace File Editor */}
        {scanMode === 'workspace' && (
          <div className="border-t border-[#EFECE2] pt-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-1.5">
                {workspaceFiles.map((f, idx) => (
                  <div
                    key={`${f.path}-${idx}`}
                    className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-xs font-mono border transition-colors ${
                      idx === activeFileIdx
                        ? 'bg-white border-[#B6A34A] text-[#25251F]'
                        : 'bg-[#FAF9F4] border-[#E6E4DA] text-[#5C5B52]'
                    }`}
                  >
                    <button
                      type="button"
                      onClick={() => setActiveFileIdx(idx)}
                      className="cursor-pointer whitespace-nowrap"
                    >
                      {f.path}
                    </button>
                    {workspaceFiles.length > 1 && (
                      <button
                        type="button"
                        onClick={() => {
                          setWorkspaceFiles((prev) => prev.filter((_, i) => i !== idx));
                          setActiveFileIdx(0);
                        }}
                        className="text-[#8C8B80] hover:text-[#B91C1C] cursor-pointer"
                        aria-label={`Remove ${f.path}`}
                      >
                        <Trash2 className="w-3 h-3" />
                      </button>
                    )}
                  </div>
                ))}
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <label className="btn-glass-frost inline-flex items-center gap-1.5 h-8 px-3 rounded-lg text-xs font-medium cursor-pointer whitespace-nowrap">
                  <Upload className="w-3.5 h-3.5 text-[#8B7521]" />
                  <span>Upload Files</span>
                  <input type="file" multiple className="hidden" onChange={handleUploadFiles} />
                </label>
                <GlassButton
                  type="button"
                  variant="glass"
                  size="sm"
                  onClick={() => {
                    setWorkspaceFiles(SAMPLE_AUDIT_FILES);
                    setActiveFileIdx(0);
                  }}
                >
                  <Sparkles className="w-3.5 h-3.5 text-[#85865A]" />
                  <span>Load Sample Code</span>
                </GlassButton>
              </div>
            </div>

            <div className="flex flex-col sm:flex-row gap-2">
              <input
                type="text"
                value={newFilePath}
                onChange={(e) => setNewFilePath(e.target.value)}
                placeholder="New file name (e.g. src/auth.ts or package.json)"
                className="flex-1 bg-white border border-[#E6E4DA] rounded-lg px-3 py-1.5 text-xs font-mono text-[#25251F] placeholder:text-[#8C8B80] focus:outline-none focus:border-[#B6A34A]"
              />
              <GlassButton variant="glass" size="sm" onClick={handleAddWorkspaceFile} disabled={!newFilePath.trim()}>
                <Plus className="w-3.5 h-3.5" />
                <span>Add File</span>
              </GlassButton>
            </div>

            {currentFile && (
              <textarea
                value={currentFile.content}
                onChange={(e) => {
                  const val = e.target.value;
                  setWorkspaceFiles((prev) =>
                    prev.map((item, idx) => (idx === activeFileIdx ? { ...item, content: val } : item)),
                  );
                }}
                rows={8}
                spellCheck={false}
                aria-label={`Source code editor for ${currentFile.path}`}
                className="w-full bg-[#FAF9F4] border border-[#E6E4DA] rounded-lg p-3 font-mono text-xs leading-relaxed text-[#25251F] focus:outline-none focus:border-[#B6A34A]"
              />
            )}
          </div>
        )}

        {scanError && (
          <p role="alert" className="text-xs text-[#991B1B] bg-[#FEF2F2] border border-[#FCA5A5] rounded-lg p-2.5">
            {scanError}
          </p>
        )}

        {lastRunSummary && (
          <div className="border-t border-[#EFECE2] pt-3 space-y-1.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2 text-xs text-[#5C5B52] tabular-nums">
                <span className="font-semibold text-[#25251F]">Scan Finished</span>
                <span>·</span>
                <span>{lastRunSummary.filesAnalyzed} files</span>
                <span>·</span>
                <span>{lastRunSummary.linesAnalyzed} lines</span>
                <span>·</span>
                <span>{lastRunSummary.dependenciesChecked} packages</span>
                <span>·</span>
                <span className="font-mono">{lastRunSummary.durationMs}ms</span>
              </div>
              <GateBadge passed={lastRunSummary.deploymentGatePassed} />
            </div>
            {lastRunSummary.aiSummary && (
              <p className="text-xs text-[#5C5B52] leading-relaxed">{lastRunSummary.aiSummary}</p>
            )}
          </div>
        )}
      </section>

      {/* Found Issues List */}
      <section className="soft-3d-card rounded-xl overflow-hidden">
        <div className="px-4 py-3 border-b border-[#E6E4DA] flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-1 p-1 bg-[#F7F6F0] border border-[#E6E4DA] rounded-lg">
            {(
              [
                { id: 'all', label: 'All' },
                { id: 'vulnerability', label: 'Security Bugs' },
                { id: 'secret', label: 'Passwords & Keys' },
                { id: 'permission', label: 'Access Control' },
                { id: 'dependency', label: 'Packages' },
                { id: 'code_quality', label: 'Code Quality' },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setCategoryFilter(tab.id)}
                className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors cursor-pointer whitespace-nowrap ${
                  categoryFilter === tab.id
                    ? 'bg-white text-[#25251F] shadow-xs border border-[#E6E4DA]'
                    : 'text-[#5C5B52] hover:text-[#25251F]'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          <div className="relative w-full lg:w-64">
            <Search className="w-3.5 h-3.5 text-[#8C8B80] absolute left-2.5 top-1/2 -translate-y-1/2" />
            <input
              type="search"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search file or issue..."
              className="w-full bg-white border border-[#E6E4DA] rounded-lg pl-8 pr-3 py-1.5 text-xs text-[#25251F] placeholder:text-[#8C8B80] focus:outline-none focus:border-[#B6A34A]"
            />
          </div>
        </div>

        {projectFindings.length === 0 ? (
          <div className="p-8 text-center flex flex-col items-center justify-center">
            <FileCode2 className="w-5 h-5 text-[#85865A] mb-2" />
            <p className="font-display text-sm font-semibold text-[#25251F]">No issues to show</p>
            <p className="text-xs text-[#5C5B52] mt-1 max-w-md">
              {findings.length === 0
                ? 'Click "Load Sample Code" and then "Run Scan" above to see how HACKERA finds and fixes issues.'
                : 'No issues match this filter. Try selecting "All" or clearing the search box.'}
            </p>
          </div>
        ) : (
          <div className="divide-y divide-[#EFECE2]">
            {projectFindings.map((finding) => (
              <div key={finding.id} className="p-4 flex flex-col lg:flex-row lg:items-center justify-between gap-3 hover:bg-[#FAF9F4]">
                <div className="min-w-0 space-y-1">
                  <div className="flex flex-wrap items-center gap-2 text-xs">
                    <SeverityText severity={finding.severity} />
                    <span className="text-[#C8C5B8]">·</span>
                    <span className="text-[#8B7521] font-medium capitalize">{finding.category.replace('_', ' ')}</span>
                    <span className="text-[#C8C5B8]">·</span>
                    <span className="font-mono text-[#5C5B52]">{finding.cwe}</span>
                    <span className="text-[#C8C5B8]">·</span>
                    <StatusText status={finding.status} />
                  </div>
                  <h3 className="text-[13px] font-semibold text-[#25251F]">{finding.title}</h3>
                  <p className="text-xs text-[#5C5B52] leading-relaxed">{finding.description}</p>
                  <div className="font-mono text-[11px] text-[#25251F] bg-[#FAF9F4] border border-[#E6E4DA] rounded-md px-2.5 py-1.5 overflow-x-auto">
                    {finding.filePath}:{finding.lineNumber} — {finding.snippet}
                  </div>
                </div>

                <div className="flex items-center shrink-0">
                  <GlassButton variant="olive" size="sm" onClick={() => onSelectFindingForAi(finding)}>
                    <Sparkles className="w-3.5 h-3.5" />
                    <span>Fix with AI</span>
                  </GlassButton>
                </div>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
