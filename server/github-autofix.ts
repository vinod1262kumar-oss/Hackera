import type { DetectedFinding, Severity } from './scanner.ts';

export interface GithubAccountInfo {
  login: string;
  name: string | null;
  avatarUrl: string | null;
  scopes: string;
}

export interface GithubRepoSummary {
  id: number;
  fullName: string;
  name: string;
  owner: string;
  private: boolean;
  defaultBranch: string;
  language: string | null;
  updatedAt: string;
  htmlUrl: string;
  permissions?: {
    push?: boolean;
    admin?: boolean;
    pull?: boolean;
  };
}

export interface ProposedRepoFix {
  id: string;
  ruleKey: string;
  title: string;
  severity: Severity;
  filePath: string;
  action: 'create' | 'update';
  summary: string;
  beforePreview: string;
  afterPreview: string;
  updatedContent: string;
}

const VALID_SEGMENT = /^[a-zA-Z0-9._-]+$/;

export function parseRepoSlug(raw: string): { owner: string; repo: string; slug: string } {
  const cleaned = raw
    .trim()
    .replace(/^https?:\/\/(www\.)?github\.com\//i, '')
    .replace(/\.git$/i, '')
    .replace(/^\/+|\/+$/g, '');
  const parts = cleaned.split('/');
  if (
    parts.length < 2 ||
    !VALID_SEGMENT.test(parts[0]) ||
    !VALID_SEGMENT.test(parts[1])
  ) {
    throw new Error('Enter a valid GitHub repository (e.g. owner/repository).');
  }
  return {
    owner: parts[0],
    repo: parts[1],
    slug: `${parts[0]}/${parts[1]}`,
  };
}

function ghHeaders(token?: string | null): Record<string, string> {
  const headers: Record<string, string> = {
    Accept: 'application/vnd.github+json',
    'User-Agent': 'HACKERA-Security-AutoFix/1.0',
  };
  if (token) {
    headers['Authorization'] = `Bearer ${token}`;
  }
  return headers;
}

function assertSafeRepoFilePath(filePath: string): string {
  const normalized = filePath.replace(/^\/+/, '');
  if (!normalized || normalized.includes('..') || normalized.includes('\0')) {
    throw new Error(`Unsafe repository file path: ${filePath}`);
  }
  return normalized;
}

export async function fetchGithubAccount(token: string): Promise<GithubAccountInfo> {
  const res = await fetch('https://api.github.com/user', {
    headers: ghHeaders(token),
    signal: AbortSignal.timeout(10_000),
  });
  if (!res.ok) {
    if (res.status === 401) {
      throw new Error('GitHub token was rejected or has expired.');
    }
    throw new Error(`GitHub API returned HTTP ${res.status}.`);
  }
  const data = (await res.json()) as {
    login: string;
    name?: string | null;
    avatar_url?: string | null;
  };
  const scopes = res.headers.get('x-oauth-scopes') || 'fine-grained-token';
  return {
    login: data.login,
    name: data.name ?? null,
    avatarUrl: data.avatar_url ?? null,
    scopes,
  };
}

export async function listUserRepositories(
  token: string,
): Promise<GithubRepoSummary[]> {
  const res = await fetch(
    'https://api.github.com/user/repos?sort=updated&per_page=40&affiliation=owner,collaborator,organization_member',
    {
      headers: ghHeaders(token),
      signal: AbortSignal.timeout(10_000),
    },
  );
  if (!res.ok) {
    throw new Error(`Unable to fetch GitHub repositories (HTTP ${res.status}).`);
  }
  const rows = (await res.json()) as Array<{
    id: number;
    full_name: string;
    name: string;
    owner: { login: string };
    private: boolean;
    default_branch: string;
    language: string | null;
    updated_at: string;
    html_url: string;
    permissions?: { push?: boolean; admin?: boolean; pull?: boolean };
  }>;
  return rows.map((r) => ({
    id: r.id,
    fullName: r.full_name,
    name: r.name,
    owner: r.owner.login,
    private: r.private,
    defaultBranch: r.default_branch,
    language: r.language,
    updatedAt: r.updated_at,
    htmlUrl: r.html_url,
    permissions: r.permissions,
  }));
}

async function getRepoFile(
  token: string | null | undefined,
  slug: string,
  filePath: string,
  ref: string,
): Promise<{ exists: boolean; content: string; sha: string | null }> {
  const safePath = assertSafeRepoFilePath(filePath);
  const encodedPath = safePath.split('/').map(encodeURIComponent).join('/');
  const res = await fetch(
    `https://api.github.com/repos/${slug}/contents/${encodedPath}?ref=${encodeURIComponent(ref)}`,
    { headers: ghHeaders(token), signal: AbortSignal.timeout(10_000) },
  );
  if (res.status === 404) {
    return { exists: false, content: '', sha: null };
  }
  if (!res.ok) {
    throw new Error(`Failed reading ${safePath} from GitHub (HTTP ${res.status}).`);
  }
  const json = (await res.json()) as {
    content?: string;
    encoding?: string;
    sha?: string;
  };
  const decoded =
    json.content && json.encoding === 'base64'
      ? Buffer.from(json.content.replace(/\n/g, ''), 'base64').toString('utf8')
      : '';
  return {
    exists: true,
    content: decoded,
    sha: json.sha ?? null,
  };
}

async function fetchNpmLatestVersion(pkgName: string): Promise<string | null> {
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    const res = await fetch(
      `https://registry.npmjs.org/${encodeURIComponent(pkgName)}/latest`,
      { signal: controller.signal },
    );
    clearTimeout(timer);
    if (!res.ok) return null;
    const data = (await res.json()) as { version?: string };
    return typeof data.version === 'string' && /^\d+\.\d+\.\d+/.test(data.version)
      ? data.version
      : null;
  } catch {
    return null;
  }
}

export async function planImportantRepoFixes(opts: {
  token?: string | null;
  slug: string;
  defaultBranch: string;
  treePaths: string[];
  findings: DetectedFinding[];
  prefetchedFiles?: Array<{ path: string; content: string }>;
}): Promise<ProposedRepoFix[]> {
  const { token, slug, defaultBranch, treePaths, findings, prefetchedFiles } = opts;
  const proposed: ProposedRepoFix[] = [];
  const fileCache = new Map<string, { exists: boolean; content: string; sha: string | null }>();
  if (prefetchedFiles) {
    for (const pf of prefetchedFiles) {
      fileCache.set(assertSafeRepoFilePath(pf.path), {
        exists: true,
        content: pf.content,
        sha: null,
      });
    }
  }

  const readRepoFile = async (filePath: string) => {
    const safePath = assertSafeRepoFilePath(filePath);
    const cached = fileCache.get(safePath);
    if (cached) return cached;
    const fetched = await getRepoFile(token, slug, safePath, defaultBranch);
    fileCache.set(safePath, fetched);
    return fetched;
  };

  // 1. Root .gitignore protection (missing .gitignore or missing secret exclusions)
  const hasGitignoreFinding = findings.some(
    (f) =>
      f.ruleKey === 'repo_missing_gitignore' ||
      f.ruleKey === 'repo_tracked_env_or_keys',
  );
  const gitignoreFile = await readRepoFile('.gitignore');
  const requiredIgnoreRules = [
    'node_modules/',
    '.env',
    '.env.local',
    '.env.*.local',
    '*.pem',
    '*.key',
    'id_rsa',
    'dist/',
  ];
  if (!gitignoreFile.exists) {
    const newGitignore = `${requiredIgnoreRules.join('\n')}\n`;
    proposed.push({
      id: 'fix_gitignore_create',
      ruleKey: 'repo_missing_gitignore',
      title: 'Create root .gitignore to prevent secret and key leaks',
      severity: hasGitignoreFinding ? 'high' : 'medium',
      filePath: '.gitignore',
      action: 'create',
      summary:
        'Adds a standard .gitignore file excluding .env files, private keys (*.pem, *.key), node_modules, and build artifacts.',
      beforePreview: '(File does not exist)',
      afterPreview: newGitignore.trim(),
      updatedContent: newGitignore,
    });
  } else {
    const existingLines = new Set(
      gitignoreFile.content.split(/\r?\n/).map((l) => l.trim()),
    );
    const missingLines = requiredIgnoreRules.filter(
      (rule) => !existingLines.has(rule),
    );
    if (missingLines.length > 0 && hasGitignoreFinding) {
      const updatedGitignore = `${gitignoreFile.content.trimEnd()}\n\n# Added by HACKERA security hardening\n${missingLines.join('\n')}\n`;
      proposed.push({
        id: 'fix_gitignore_harden',
        ruleKey: 'repo_tracked_env_or_keys',
        title: 'Harden .gitignore with private key and .env exclusions',
        severity: 'high',
        filePath: '.gitignore',
        action: 'update',
        summary: `Adds missing ignore rules (${missingLines.join(', ')}) to prevent future credential commits.`,
        beforePreview: gitignoreFile.content.slice(0, 400),
        afterPreview: updatedGitignore.slice(0, 500),
        updatedContent: updatedGitignore,
      });
    }
  }

  // 2. Package.json dependency upgrades (OSV advisories + unpinned versions)
  const osvFindings = findings.filter((f) => f.ruleKey.startsWith('osv_'));
  const unpinnedFinding = findings.find(
    (f) => f.ruleKey === 'unpinned_or_insecure_deps',
  );
  if ((osvFindings.length > 0 || unpinnedFinding) && treePaths.includes('package.json')) {
    const pkgFile = await readRepoFile('package.json');
    if (pkgFile.exists && pkgFile.content) {
      try {
        const parsed = JSON.parse(pkgFile.content) as {
          dependencies?: Record<string, string>;
          devDependencies?: Record<string, string>;
        };
        const updatedDeps = { ...(parsed.dependencies ?? {}) };
        const updatedDevDeps = { ...(parsed.devDependencies ?? {}) };
        const changes: string[] = [];

        for (const osv of osvFindings) {
          const pkgMatch = osv.title.match(/in\s+(.+?)@[^\s]+$/);
          const pkgName = pkgMatch?.[1];
          if (!pkgName) continue;
          const latest = await fetchNpmLatestVersion(pkgName);
          if (latest) {
            if (updatedDeps[pkgName]) {
              changes.push(`${pkgName}: ${updatedDeps[pkgName]} -> ^${latest}`);
              updatedDeps[pkgName] = `^${latest}`;
            } else if (updatedDevDeps[pkgName]) {
              changes.push(`${pkgName}: ${updatedDevDeps[pkgName]} -> ^${latest}`);
              updatedDevDeps[pkgName] = `^${latest}`;
            }
          }
        }

        for (const [pkgName, ver] of Object.entries(updatedDeps)) {
          if (ver === '*' || ver === 'latest' || ver.startsWith('http://')) {
            const latest = await fetchNpmLatestVersion(pkgName);
            if (latest) {
              changes.push(`${pkgName}: ${ver} -> ^${latest}`);
              updatedDeps[pkgName] = `^${latest}`;
            }
          }
        }
        for (const [pkgName, ver] of Object.entries(updatedDevDeps)) {
          if (ver === '*' || ver === 'latest' || ver.startsWith('http://')) {
            const latest = await fetchNpmLatestVersion(pkgName);
            if (latest) {
              changes.push(`${pkgName}: ${ver} -> ^${latest}`);
              updatedDevDeps[pkgName] = `^${latest}`;
            }
          }
        }

        if (changes.length > 0) {
          const nextObj = {
            ...parsed,
            ...(parsed.dependencies ? { dependencies: updatedDeps } : {}),
            ...(parsed.devDependencies ? { devDependencies: updatedDevDeps } : {}),
          };
          const nextPkgContent = `${JSON.stringify(nextObj, null, 2)}\n`;
          proposed.push({
            id: 'fix_package_json_deps',
            ruleKey: osvFindings[0]?.ruleKey ?? 'unpinned_or_insecure_deps',
            title: `Update ${changes.length} vulnerable or unpinned package${changes.length === 1 ? '' : 's'} in package.json`,
            severity: osvFindings.length > 0 ? 'high' : 'medium',
            filePath: 'package.json',
            action: 'update',
            summary: `Pins and updates dependencies using live npm releases: ${changes.join('; ')}.`,
            beforePreview: pkgFile.content.slice(0, 600),
            afterPreview: nextPkgContent.slice(0, 600),
            updatedContent: nextPkgContent,
          });
        }
      } catch {
        // Ignore unparseable package.json
      }
    }
  }

  // 3. Express X-Powered-By header hardening
  const expressFindings = findings.filter((f) =>
    f.ruleKey.startsWith('express_x_powered_by_'),
  );
  for (const ef of expressFindings) {
    const filePath = ef.ruleKey.replace('express_x_powered_by_', '');
    const file = await readRepoFile(filePath);
    if (file.exists && file.content) {
      const expressDeclRegex =
        /(const|let|var)\s+([a-zA-Z0-9_$]+)\s*=\s*express\s*\(\s*\)\s*;?/;
      const match = file.content.match(expressDeclRegex);
      if (match) {
        const appVar = match[2];
        const nextContent = file.content.replace(
          expressDeclRegex,
          `${match[0]}\n${appVar}.disable('x-powered-by');`,
        );
        proposed.push({
          id: `fix_express_powered_by_${filePath}`,
          ruleKey: ef.ruleKey,
          title: `Disable X-Powered-By framework header in ${filePath}`,
          severity: 'low',
          filePath,
          action: 'update',
          summary: `Adds ${appVar}.disable('x-powered-by') right after Express app creation to prevent framework fingerprinting.`,
          beforePreview: match[0],
          afterPreview: `${match[0]}\n${appVar}.disable('x-powered-by');`,
          updatedContent: nextContent,
        });
      }
    }
  }

  // 4. Hardcoded secret replacements, unsafe shell: true, and TLS verify fixes across scanned files
  const secretRuleConfigs: Array<{
    prefixes: string[];
    regex: RegExp;
    envName: string;
    title: string;
  }> = [
    {
      prefixes: ['secret_google_api_key_', 'SECRET-GOOGLE-001_'],
      regex: /(?:['"`])?AIza[0-9A-Za-z\-_]{35}(?:['"`])?/g,
      envName: 'GOOGLE_API_KEY',
      title: 'Replace hardcoded Google API key with environment variable',
    },
    {
      prefixes: ['secret_stripe_live_', 'SECRET-STRIPE-001_'],
      regex: /['"`](?:sk|rk)_live_[0-9a-zA-Z]{20,}['"`]/g,
      envName: 'STRIPE_SECRET_KEY',
      title: 'Replace hardcoded Stripe key with environment variable',
    },
    {
      prefixes: ['secret_github_pat_', 'SECRET-GH-001_'],
      regex: /['"`](?:ghp_[0-9a-zA-Z]{30,}|github_pat_[0-9a-zA-Z_]{30,})['"`]/g,
      envName: 'GITHUB_TOKEN',
      title: 'Replace hardcoded GitHub token with environment variable',
    },
    {
      prefixes: ['secret_aws_key_', 'SECRET-AWS-001_'],
      regex: /['"`]AKIA[0-9A-Z]{16}['"`]/g,
      envName: 'AWS_ACCESS_KEY_ID',
      title: 'Replace hardcoded AWS access key with environment variable',
    },
  ];

  const trackedSecretFiles = new Set<string>();
  const trackedShellFiles = new Set<string>();
  const trackedTlsFiles = new Set<string>();
  const envExampleVars = new Set<string>();

  for (const f of findings) {
    for (const cfg of secretRuleConfigs) {
      const matchedPrefix = cfg.prefixes.find((p) => f.ruleKey.startsWith(p));
      if (matchedPrefix) {
        const filePath = f.ruleKey.slice(matchedPrefix.length);
        if (!filePath || trackedSecretFiles.has(`${filePath}:${cfg.envName}`)) continue;
        const file = await readRepoFile(filePath);
        if (file.exists && cfg.regex.test(file.content)) {
          cfg.regex.lastIndex = 0;
          const nextContent = file.content.replace(
            cfg.regex,
            `process.env.${cfg.envName}`,
          );
          trackedSecretFiles.add(`${filePath}:${cfg.envName}`);
          envExampleVars.add(cfg.envName);
          proposed.push({
            id: `fix_secret_${cfg.envName}_${filePath}`,
            ruleKey: f.ruleKey,
            title: `${cfg.title} (${filePath})`,
            severity: 'critical',
            filePath,
            action: 'update',
            summary: `Replaces literal secret in ${filePath} with process.env.${cfg.envName}. Remember to revoke and rotate the exposed credential.`,
            beforePreview: `Hardcoded credential literal in ${filePath}`,
            afterPreview: `process.env.${cfg.envName}`,
            updatedContent: nextContent,
          });
        }
      }
    }

    const shellPrefix = f.ruleKey.startsWith('unsafe_exec_eval_')
      ? 'unsafe_exec_eval_'
      : f.ruleKey.startsWith('SEC-CMDI-001_')
        ? 'SEC-CMDI-001_'
        : null;
    if (shellPrefix) {
      const filePath = f.ruleKey.slice(shellPrefix.length);
      if (filePath && !trackedShellFiles.has(filePath)) {
        const file = await readRepoFile(filePath);
        if (file.exists && /shell\s*:\s*true/.test(file.content)) {
          trackedShellFiles.add(filePath);
          const nextContent = file.content.replace(/shell\s*:\s*true/g, 'shell: false');
          proposed.push({
            id: `fix_shell_false_${filePath}`,
            ruleKey: f.ruleKey,
            title: `Disable shell execution (shell: false) in ${filePath}`,
            severity: 'high',
            filePath,
            action: 'update',
            summary: `Updates child_process options from shell: true to shell: false in ${filePath} to block shell command injection.`,
            beforePreview: 'shell: true',
            afterPreview: 'shell: false',
            updatedContent: nextContent,
          });
        }
      }
    }

    if (f.ruleKey.startsWith('SEC-TLS-001_')) {
      const filePath = f.ruleKey.slice('SEC-TLS-001_'.length);
      if (filePath && !trackedTlsFiles.has(filePath)) {
        const file = await readRepoFile(filePath);
        if (file.exists && /rejectUnauthorized\s*:\s*false/.test(file.content)) {
          trackedTlsFiles.add(filePath);
          const nextContent = file.content.replace(
            /rejectUnauthorized\s*:\s*false/g,
            'rejectUnauthorized: true',
          );
          proposed.push({
            id: `fix_tls_verify_${filePath}`,
            ruleKey: f.ruleKey,
            title: `Enforce TLS certificate validation in ${filePath}`,
            severity: 'high',
            filePath,
            action: 'update',
            summary: `Replaces rejectUnauthorized: false with rejectUnauthorized: true in ${filePath} to prevent man-in-the-middle interception.`,
            beforePreview: 'rejectUnauthorized: false',
            afterPreview: 'rejectUnauthorized: true',
            updatedContent: nextContent,
          });
        }
      }
    }
  }

  if (envExampleVars.size > 0) {
    const envExample = await readRepoFile('.env.example');
    const missingEnvLines = Array.from(envExampleVars)
      .filter((v) => !envExample.content.includes(`${v}=`))
      .map((v) => `${v}=`);
    if (missingEnvLines.length > 0) {
      const nextEnvExample = envExample.exists
        ? `${envExample.content.trimEnd()}\n${missingEnvLines.join('\n')}\n`
        : `${missingEnvLines.join('\n')}\n`;
      proposed.push({
        id: 'fix_env_example_vars',
        ruleKey: 'repo_env_example_sync',
        title: 'Document extracted environment variable names in .env.example',
        severity: 'medium',
        filePath: '.env.example',
        action: envExample.exists ? 'update' : 'create',
        summary: `Adds placeholder keys (${Array.from(envExampleVars).join(', ')}) to .env.example without secrets.`,
        beforePreview: envExample.exists
          ? envExample.content.slice(0, 300)
          : '(File does not exist)',
        afterPreview: nextEnvExample.slice(0, 300),
        updatedContent: nextEnvExample,
      });
    }
  }

  // 5. Dependabot automated dependency security updates if package.json exists and no dependabot.yml
  if (
    treePaths.includes('package.json') &&
    !treePaths.includes('.github/dependabot.yml') &&
    !treePaths.includes('.github/dependabot.yaml')
  ) {
    const dependabotConfig = `version: 2\nupdates:\n  - package-ecosystem: "npm"\n    directory: "/"\n    schedule:\n      interval: "weekly"\n    open-pull-requests-limit: 5\n`;
    proposed.push({
      id: 'fix_dependabot_config',
      ruleKey: 'repo_dependabot_missing',
      title: 'Enable weekly automated npm security updates (.github/dependabot.yml)',
      severity: 'medium',
      filePath: '.github/dependabot.yml',
      action: 'create',
      summary:
        'Adds a Dependabot configuration so vulnerable npm dependencies receive automated security pull requests every week.',
      beforePreview: '(File does not exist)',
      afterPreview: dependabotConfig.trim(),
      updatedContent: dependabotConfig,
    });
  }

  return proposed;
}

export async function applyImportantRepoFixes(opts: {
  token: string;
  slug: string;
  defaultBranch: string;
  fixes: ProposedRepoFix[];
}): Promise<{
  fixBranch: string;
  prNumber: number;
  prUrl: string;
  appliedFixes: Array<{
    ruleKey: string;
    title: string;
    filePath: string;
    severity: string;
    summary: string;
  }>;
}> {
  const { token, slug, defaultBranch, fixes } = opts;
  if (fixes.length === 0) {
    throw new Error('Select at least one fix to apply.');
  }

  const headers = ghHeaders(token);

  const refRes = await fetch(
    `https://api.github.com/repos/${slug}/git/ref/heads/${encodeURIComponent(defaultBranch)}`,
    { headers, signal: AbortSignal.timeout(10_000) },
  );
  if (!refRes.ok) {
    const errText = await refRes.text();
    throw new Error(
      `Unable to read branch "${defaultBranch}" (HTTP ${refRes.status}): ${errText.slice(0, 140)}`,
    );
  }
  const refData = (await refRes.json()) as { object?: { sha?: string } };
  const baseSha = refData.object?.sha;
  if (!baseSha) {
    throw new Error(`Could not resolve commit SHA for branch ${defaultBranch}.`);
  }

  const fixBranch = `hackera/security-fixes-${Date.now()}`;
  const createRefRes = await fetch(`https://api.github.com/repos/${slug}/git/refs`, {
    method: 'POST',
    headers: {
      ...headers,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      ref: `refs/heads/${fixBranch}`,
      sha: baseSha,
    }),
    signal: AbortSignal.timeout(10_000),
  });
  if (!createRefRes.ok) {
    const errJson = (await createRefRes.json().catch(() => ({}))) as {
      message?: string;
    };
    throw new Error(
      errJson.message ||
        `Unable to create branch on ${slug}. Ensure your GitHub connection has repository write (Contents & Pull requests) permission.`,
    );
  }

  const appliedByFile = new Map<string, ProposedRepoFix>();
  for (const fix of fixes) {
    appliedByFile.set(assertSafeRepoFilePath(fix.filePath), fix);
  }

  for (const [filePath, fix] of appliedByFile.entries()) {
    const existing = await getRepoFile(token, slug, filePath, fixBranch);
    const encodedPath = filePath.split('/').map(encodeURIComponent).join('/');
    const putRes = await fetch(
      `https://api.github.com/repos/${slug}/contents/${encodedPath}`,
      {
        method: 'PUT',
        headers: {
          ...headers,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          message: `security(hackera): ${fix.title}`,
          content: Buffer.from(fix.updatedContent, 'utf8').toString('base64'),
          branch: fixBranch,
          ...(existing.sha ? { sha: existing.sha } : {}),
        }),
        signal: AbortSignal.timeout(10_000),
      },
    );
    if (!putRes.ok) {
      const errJson = (await putRes.json().catch(() => ({}))) as {
        message?: string;
      };
      throw new Error(
        `Failed committing ${filePath}: ${errJson.message ?? `HTTP ${putRes.status}`}`,
      );
    }
  }

  const prBodyLines = [
    '### HACKERA Automated Security Remediation',
    '',
    'This pull request applies human-reviewed security fixes prepared by HACKERA:',
    '',
    ...fixes.map(
      (f) => `- **[${f.severity.toUpperCase()}] ${f.title}** (\`${f.filePath}\`): ${f.summary}`,
    ),
    '',
    '> After merging this pull request, click **Re-check** or **Verify fix** in HACKERA to confirm every finding is resolved on your default branch.',
  ];

  const prRes = await fetch(`https://api.github.com/repos/${slug}/pulls`, {
    method: 'POST',
    headers: {
      ...headers,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      title: `HACKERA: Apply ${fixes.length} security fix${fixes.length === 1 ? '' : 'es'}`,
      head: fixBranch,
      base: defaultBranch,
      body: prBodyLines.join('\n'),
    }),
    signal: AbortSignal.timeout(10_000),
  });
  if (!prRes.ok) {
    const errJson = (await prRes.json().catch(() => ({}))) as {
      message?: string;
    };
    throw new Error(
      `Commits pushed to branch "${fixBranch}", but opening Pull Request failed: ${errJson.message ?? `HTTP ${prRes.status}`}`,
    );
  }

  const prJson = (await prRes.json()) as {
    number: number;
    html_url: string;
  };

  return {
    fixBranch,
    prNumber: prJson.number,
    prUrl: prJson.html_url,
    appliedFixes: fixes.map((f) => ({
      ruleKey: f.ruleKey,
      title: f.title,
      filePath: f.filePath,
      severity: f.severity,
      summary: f.summary,
    })),
  };
}
