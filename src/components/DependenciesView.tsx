import { PackageSearch, Sparkles } from 'lucide-react';
import type { FindingRecord, NavSection, ProjectRecord } from '../types';
import { EmptyState, GlassButton, SeverityText, StatusText } from './ui';

interface DependenciesViewProps {
  projects: ProjectRecord[];
  findings: FindingRecord[];
  onSelectFindingForAi: (finding: FindingRecord) => void;
  onNavigate: (section: NavSection) => void;
}

export function DependenciesView({
  projects,
  findings,
  onSelectFindingForAi,
  onNavigate,
}: DependenciesViewProps) {
  const depFindings = findings.filter((f) => f.category === 'dependency');

  const getProjectName = (projectId: string) =>
    projects.find((p) => p.id === projectId)?.name || 'Workspace';

  return (
    <div className="space-y-4">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-1">
        <div>
          <h1 className="font-display text-lg font-bold tracking-tight text-[#25251F]">
            Outdated &amp; Unsafe Packages
          </h1>
          <p className="text-xs text-[#5C5B52] mt-0.5">
            Lists vulnerable libraries found in <code className="text-[#25251F] font-semibold">package.json</code> or{' '}
            <code className="text-[#25251F] font-semibold">requirements.txt</code>.
          </p>
        </div>
        <GlassButton variant="primary" size="sm" onClick={() => onNavigate('scanner')}>
          <span>Scan Packages</span>
        </GlassButton>
      </div>

      {depFindings.length === 0 ? (
        <EmptyState
          icon={<PackageSearch className="w-5 h-5" />}
          title="No unsafe packages found yet"
          description="Include a package.json or requirements.txt file when scanning in Security Scanner to check your packages for known issues."
          action={
            <GlassButton variant="glass" size="sm" onClick={() => onNavigate('scanner')}>
              <span>Go to Security Scanner</span>
            </GlassButton>
          }
        />
      ) : (
        <div className="soft-3d-card rounded-xl overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-[#E6E4DA] text-xs text-[#5C5B52] bg-[#FAF9F4]">
                  <th className="py-2.5 px-4 font-semibold">Risk</th>
                  <th className="py-2.5 px-4 font-semibold">Package Issue</th>
                  <th className="py-2.5 px-4 font-semibold">Project &amp; File</th>
                  <th className="py-2.5 px-4 font-semibold">Status</th>
                  <th className="py-2.5 px-4 font-semibold text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#EFECE2] text-xs">
                {depFindings.map((f) => (
                  <tr key={f.id} className="hover:bg-[#FAF9F4]/80">
                    <td className="py-3 px-4 align-top">
                      <SeverityText severity={f.severity} />
                    </td>
                    <td className="py-3 px-4 align-top max-w-md space-y-0.5">
                      <p className="text-[13px] font-semibold text-[#25251F]">{f.title}</p>
                      <p className="text-[#5C5B52] leading-relaxed">{f.description}</p>
                      <p className="font-mono font-medium text-[#8B7521]">{f.cwe}</p>
                    </td>
                    <td className="py-3 px-4 align-top">
                      <p className="text-[#25251F] font-medium">{getProjectName(f.projectId)}</p>
                      <p className="font-mono text-[#6F6E64] mt-0.5">
                        {f.filePath}:{f.lineNumber}
                      </p>
                    </td>
                    <td className="py-3 px-4 align-top">
                      <StatusText status={f.status} />
                    </td>
                    <td className="py-3 px-4 align-top text-right">
                      <GlassButton variant="olive" size="sm" onClick={() => onSelectFindingForAi(f)}>
                        <Sparkles className="w-3.5 h-3.5" />
                        <span>Fix with AI</span>
                      </GlassButton>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
