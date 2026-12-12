import type { ScannedFileInput } from './scanners.ts';
import { validateBranchName, validateRepoFilePath } from './security.ts';

const GITHUB_API_BASE = 'https://api.github.com';

function githubHeaders(token?: string): Record<string, string> {
  const headers: Record<string, string> = {
    Accept: 'application/vnd.github+json',
    'X-GitHub-Api-Version': '2022-11-28',
    'User-Agent': 'HACKERA-Security-Platform',
  };
  if (token) {
    headers['Authorization'] = `Bearer ${token}`;
  }
  return headers;
}

export interface GitHubUser {
  login: string;
  avatar_url: string;
  name?: string | null;
}

export interface GitHubRepoSummary {
  id: number;
  name: string;
  full_name: string;
  private: boolean;
  default_branch: string;
  language: string | null;
  html_url: string;
  updated_at: string;
  permissions?: {
    admin?: boolean;
    push?: boolean;
    pull?: boolean;
  };
}

export async function fetchGitHubUser(token: string): Promise<GitHubUser> {
  const resp = await fetch(`${GITHUB_API_BASE}/user`, {
    headers: githubHeaders(token),
    signal: AbortSignal.timeout(10000),
  });
  if (!resp.ok) {
    throw new Error(`GitHub user lookup failed (${resp.status}).`);
  }
  return (await resp.json()) as GitHubUser;
}

export async function fetchUserRepositories(token: string): Promise<GitHubRepoSummary[]> {
  const resp = await fetch(`${GITHUB_API_BASE}/user/repos?sort=updated&per_page=30&affiliation=owner,collaborator`, {
    headers: githubHeaders(token),
    signal: AbortSignal.timeout(12000),
  });
  if (!resp.ok) {
    throw new Error(`Failed to load repositories from GitHub (${resp.status}).`);
  }
  return (await resp.json()) as GitHubRepoSummary[];
}

export async function fetchRepoInfo(owner: string, repo: string, token?: string): Promise<GitHubRepoSummary> {
  const resp = await fetch(
    `${GITHUB_API_BASE}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`,
    {
      headers: githubHeaders(token),
      signal: AbortSignal.timeout(10000),
    },
  );
  if (!resp.ok) {
    throw new Error(
      resp.status === 404
        ? 'Repository not found or requires GitHub OAuth authorization for private access.'
        : `GitHub repository lookup failed (${resp.status}).`,
    );
  }
  return (await resp.json()) as GitHubRepoSummary;
}

const SCANNABLE_EXT = /\.(ts|tsx|js|jsx|mjs|cjs|py|go|java|rb|php|sql|rules|json|yml|yaml|sh|txt)$/i;
const IGNORED_PATH = /(^|\/)(node_modules|dist|build|\.git|\.next|coverage|vendor|__pycache__)\//i;

export async function fetchRepositoryFiles(
  owner: string,
  repo: string,
  branch: string,
  token?: string,
): Promise<ScannedFileInput[]> {
  const safeBranch = validateBranchName(branch);
  const treeResp = await fetch(
    `${GITHUB_API_BASE}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/git/trees/${encodeURIComponent(safeBranch)}?recursive=1`,
    {
      headers: githubHeaders(token),
      signal: AbortSignal.timeout(15000),
    },
  );
  if (!treeResp.ok) {
    throw new Error(`Failed to fetch repository tree (${treeResp.status}).`);
  }
  const treeData = (await treeResp.json()) as {
    tree?: Array<{ path: string; type: string; size?: number }>;
  };

  const candidates = (treeData.tree || [])
    .filter(
      (item) =>
        item.type === 'blob' &&
        !IGNORED_PATH.test(item.path) &&
        SCANNABLE_EXT.test(item.path) &&
        !item.path.endsWith('package-lock.json') &&
        (item.size ?? 0) <= 120_000,
    )
    .slice(0, 35);

  const files: ScannedFileInput[] = [];
  for (const item of candidates) {
    const safePath = validateRepoFilePath(item.path);
    const contentResp = await fetch(
      `${GITHUB_API_BASE}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/contents/${safePath
        .split('/')
        .map(encodeURIComponent)
        .join('/')}?ref=${encodeURIComponent(safeBranch)}`,
      {
        headers: githubHeaders(token),
        signal: AbortSignal.timeout(10000),
      },
    );
    if (!contentResp.ok) continue;
    const fileJson = (await contentResp.json()) as { content?: string; encoding?: string };
    if (fileJson.content && fileJson.encoding === 'base64') {
      const decoded = Buffer.from(fileJson.content.replace(/\n/g, ''), 'base64').toString('utf8');
      files.push({ path: safePath, content: decoded });
    }
  }

  return files;
}

export async function fetchSingleRepoFile(
  owner: string,
  repo: string,
  filePath: string,
  branch: string,
  token?: string,
): Promise<{ content: string; sha: string }> {
  const safeBranch = validateBranchName(branch);
  const safePath = validateRepoFilePath(filePath);
  const resp = await fetch(
    `${GITHUB_API_BASE}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/contents/${safePath
      .split('/')
      .map(encodeURIComponent)
      .join('/')}?ref=${encodeURIComponent(safeBranch)}`,
    {
      headers: githubHeaders(token),
      signal: AbortSignal.timeout(10000),
    },
  );
  if (!resp.ok) {
    throw new Error(`Unable to fetch ${safePath} from GitHub (${resp.status}).`);
  }
  const json = (await resp.json()) as { content?: string; encoding?: string; sha?: string };
  if (!json.content || !json.sha || json.encoding !== 'base64') {
    throw new Error('Unsupported GitHub file encoding.');
  }
  return {
    content: Buffer.from(json.content.replace(/\n/g, ''), 'base64').toString('utf8'),
    sha: json.sha,
  };
}

export async function createGitHubPullRequest(params: {
  token: string;
  owner: string;
  repo: string;
  baseBranch: string;
  newBranchName: string;
  filePath: string;
  patchedContent: string;
  commitMessage: string;
  prTitle: string;
  prBody: string;
}): Promise<{ prNumber: number; prUrl: string; branchName: string }> {
  const safeBase = validateBranchName(params.baseBranch);
  const safeNewBranch = validateBranchName(params.newBranchName);
  const safePath = validateRepoFilePath(params.filePath);

  // 1. Get base branch SHA
  const refResp = await fetch(
    `${GITHUB_API_BASE}/repos/${encodeURIComponent(params.owner)}/${encodeURIComponent(params.repo)}/git/ref/heads/${encodeURIComponent(safeBase)}`,
    { headers: githubHeaders(params.token), signal: AbortSignal.timeout(10000) },
  );
  if (!refResp.ok) {
    throw new Error(`Failed to resolve base branch "${safeBase}" (${refResp.status}).`);
  }
  const refData = (await refResp.json()) as { object?: { sha?: string } };
  const baseSha = refData.object?.sha;
  if (!baseSha) throw new Error('Base branch SHA missing.');

  // 2. Create remediation branch
  const createRefResp = await fetch(
    `${GITHUB_API_BASE}/repos/${encodeURIComponent(params.owner)}/${encodeURIComponent(params.repo)}/git/refs`,
    {
      method: 'POST',
      headers: { ...githubHeaders(params.token), 'Content-Type': 'application/json' },
      body: JSON.stringify({ ref: `refs/heads/${safeNewBranch}`, sha: baseSha }),
      signal: AbortSignal.timeout(10000),
    },
  );
  if (!createRefResp.ok) {
    const errText = await createRefResp.text();
    throw new Error(`Failed to create branch "${safeNewBranch}": ${errText.slice(0, 180)}`);
  }

  // 3. Get current file SHA on base branch
  const currentFile = await fetchSingleRepoFile(params.owner, params.repo, safePath, safeBase, params.token);

  // 4. Commit patched file to remediation branch
  const putFileResp = await fetch(
    `${GITHUB_API_BASE}/repos/${encodeURIComponent(params.owner)}/${encodeURIComponent(params.repo)}/contents/${safePath
      .split('/')
      .map(encodeURIComponent)
      .join('/')}`,
    {
      method: 'PUT',
      headers: { ...githubHeaders(params.token), 'Content-Type': 'application/json' },
      body: JSON.stringify({
        message: params.commitMessage.slice(0, 180),
        content: Buffer.from(params.patchedContent, 'utf8').toString('base64'),
        sha: currentFile.sha,
        branch: safeNewBranch,
      }),
      signal: AbortSignal.timeout(12000),
    },
  );
  if (!putFileResp.ok) {
    const errText = await putFileResp.text();
    throw new Error(`Failed to commit security fix: ${errText.slice(0, 180)}`);
  }

  // 5. Open Pull Request
  const prResp = await fetch(
    `${GITHUB_API_BASE}/repos/${encodeURIComponent(params.owner)}/${encodeURIComponent(params.repo)}/pulls`,
    {
      method: 'POST',
      headers: { ...githubHeaders(params.token), 'Content-Type': 'application/json' },
      body: JSON.stringify({
        title: params.prTitle.slice(0, 180),
        body: params.prBody.slice(0, 3500),
        head: safeNewBranch,
        base: safeBase,
      }),
      signal: AbortSignal.timeout(12000),
    },
  );
  if (!prResp.ok) {
    const errText = await prResp.text();
    throw new Error(`Failed to open Pull Request: ${errText.slice(0, 180)}`);
  }

  const prData = (await prResp.json()) as { number: number; html_url: string };
  return {
    prNumber: prData.number,
    prUrl: prData.html_url,
    branchName: safeNewBranch,
  };
}
