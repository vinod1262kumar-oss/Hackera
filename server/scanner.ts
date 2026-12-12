import crypto from 'node:crypto';
import { validateSafeExternalUrl } from './ssrf.ts';

export type Severity = 'critical' | 'high' | 'medium' | 'low';

export interface DetectedFinding {
  ruleKey: string;
  title: string;
  severity: Severity;
  category:
    | 'transport'
    | 'headers'
    | 'secrets'
    | 'dependencies'
    | 'access_control'
    | 'ai_protection';
  priorityOrder: number;
  evidence: string;
  plainSummary: string;
  whyItMatters: string;
  nextAction: string;
  remediationGuide: string;
  fixSnippet: string;
}

export interface ScanOutcome {
  connectionVerified: boolean;
  connectionMeta: Record<string, unknown>;
  checksRun: number;
  summary: string;
  rawSnapshot: Record<string, unknown>;
  findings: DetectedFinding[];
  errorDetail?: string;
}

async function safeFetchFollowingRedirects(initialUrl: URL, maxRedirects = 3) {
  let currentUrl = initialUrl;
  const redirectChain: string[] = [];

  for (let hop = 0; hop <= maxRedirects; hop += 1) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 10000);

    let response: Response;
    try {
      response = await fetch(currentUrl.toString(), {
        method: 'GET',
        redirect: 'manual',
        signal: controller.signal,
        headers: {
          'User-Agent': 'HACKERA-Security-Check/1.0',
          Accept: 'text/html,application/json;q=0.9,*/*;q=0.8',
        },
      });
    } finally {
      clearTimeout(timer);
    }

    if (response.status >= 300 && response.status < 400) {
      const location = response.headers.get('location');
      if (!location) {
        return { response, finalUrl: currentUrl, redirectChain };
      }
      const nextRaw = new URL(location, currentUrl).toString();
      const validatedNext = await validateSafeExternalUrl(nextRaw);
      redirectChain.push(`${currentUrl.toString()} -> ${validatedNext.toString()}`);
      currentUrl = validatedNext;
      continue;
    }

    return { response, finalUrl: currentUrl, redirectChain };
  }

  throw new Error('Target exceeded maximum redirect limit.');
}

export async function runWebsiteCheck(targetInput: string): Promise<ScanOutcome> {
  const initialUrl = await validateSafeExternalUrl(targetInput);
  const findings: DetectedFinding[] = [];
  let checksRun = 0;

  let fetchResult: Awaited<ReturnType<typeof safeFetchFollowingRedirects>>;
  try {
    fetchResult = await safeFetchFollowingRedirects(initialUrl);
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : 'Unable to reach target URL.';
    return {
      connectionVerified: false,
      connectionMeta: { target: initialUrl.toString(), reachable: false },
      checksRun: 1,
      summary: `Connection check failed: ${message}`,
      rawSnapshot: { error: message, target: initialUrl.toString() },
      findings: [],
      errorDetail: message,
    };
  }

  const { response, finalUrl, redirectChain } = fetchResult;
  const headersObj: Record<string, string> = {};
  response.headers.forEach((value, key) => {
    headersObj[key.toLowerCase()] = value;
  });

  // 1. HTTPS enforcement check
  checksRun += 1;
  if (finalUrl.protocol !== 'https:') {
    findings.push({
      ruleKey: 'http_not_encrypted',
      title: 'Site served without HTTPS encryption',
      severity: 'critical',
      category: 'transport',
      priorityOrder: 10,
      evidence: `Final resolved URL uses unencrypted protocol: ${finalUrl.toString()} (HTTP ${response.status})`,
      plainSummary:
        'Visitors and login sessions travel over an unencrypted connection that anyone on the same network can read or alter.',
      whyItMatters:
        'Passwords, API tokens, and user data sent over plain HTTP can be intercepted on public Wi-Fi or compromised networks.',
      nextAction: 'Enable TLS/HTTPS on your host or CDN and redirect all HTTP traffic to HTTPS.',
      remediationGuide:
        '1. Provision a free TLS certificate (Let’s Encrypt, Cloudflare, or your cloud load balancer).\n2. Configure a permanent 301 redirect from http:// to https://.\n3. Re-run this check in HACKERA to confirm.',
      fixSnippet: `server {\n  listen 80;\n  server_name ${finalUrl.hostname};\n  return 301 https://$host$request_uri;\n}`,
    });
  }

  // 2. HSTS check (when HTTPS)
  checksRun += 1;
  if (finalUrl.protocol === 'https:' && !headersObj['strict-transport-security']) {
    findings.push({
      ruleKey: 'missing_hsts',
      title: 'Missing Strict-Transport-Security (HSTS) header',
      severity: 'medium',
      category: 'transport',
      priorityOrder: 35,
      evidence: `Response from ${finalUrl.toString()} did not include a "strict-transport-security" header.`,
      plainSummary:
        'Browsers are not instructed to always remember to connect using HTTPS, leaving the very first visit open to downgrade tricks.',
      whyItMatters:
        'Without HSTS, attackers on shared networks can intercept the initial plain HTTP request before a redirect occurs.',
      nextAction: 'Add the Strict-Transport-Security header with a max-age of at least 1 year.',
      remediationGuide:
        '1. Add the Strict-Transport-Security header on all HTTPS responses.\n2. Verify your subdomains also support HTTPS before adding includeSubDomains.\n3. Click Verify Fix in HACKERA.',
      fixSnippet: `Strict-Transport-Security: max-age=31536000; includeSubDomains`,
    });
  }

  // 3. Content-Security-Policy
  checksRun += 1;
  const csp = headersObj['content-security-policy'];
  if (!csp) {
    findings.push({
      ruleKey: 'missing_csp',
      title: 'Missing Content-Security-Policy (CSP) header',
      severity: 'high',
      category: 'headers',
      priorityOrder: 20,
      evidence: `Header "content-security-policy" was absent in HTTP ${response.status} response from ${finalUrl.origin}.`,
      plainSummary:
        'Your site does not tell browsers which scripts and resources are trusted, making cross-site scripting (XSS) much harder to contain.',
      whyItMatters:
        'If an attacker injects a script or compromises a third-party widget, browsers will execute it freely and access user sessions.',
      nextAction: 'Define a baseline Content-Security-Policy restricting script-src and object-src.',
      remediationGuide:
        '1. Start with a strict baseline policy or Content-Security-Policy-Report-Only.\n2. Whitelist only your own origin and known trusted script domains.\n3. Re-verify in HACKERA.',
      fixSnippet: `Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'`,
    });
  }

  // 4. X-Content-Type-Options
  checksRun += 1;
  if (headersObj['x-content-type-options']?.toLowerCase() !== 'nosniff') {
    findings.push({
      ruleKey: 'missing_nosniff',
      title: 'Missing X-Content-Type-Options: nosniff header',
      severity: 'low',
      category: 'headers',
      priorityOrder: 55,
      evidence: `Observed x-content-type-options: ${headersObj['x-content-type-options'] ?? '(missing)'}`,
      plainSummary:
        'Browsers may try to guess file types instead of trusting your server, which can turn harmless uploads into executable scripts.',
      whyItMatters:
        'MIME-type sniffing allows specially crafted files (like disguised images) to run as JavaScript in older or permissive browsers.',
      nextAction: 'Send X-Content-Type-Options: nosniff on all HTTP responses.',
      remediationGuide:
        '1. Add X-Content-Type-Options: nosniff in your web server, CDN, or Express middleware.\n2. Re-run verification.',
      fixSnippet: `X-Content-Type-Options: nosniff`,
    });
  }

  // 5. Clickjacking protection
  checksRun += 1;
  const hasFrameAncestors = csp?.toLowerCase().includes('frame-ancestors') ?? false;
  if (!headersObj['x-frame-options'] && !hasFrameAncestors) {
    findings.push({
      ruleKey: 'missing_frame_protection',
      title: 'Missing clickjacking protection (X-Frame-Options or CSP frame-ancestors)',
      severity: 'medium',
      category: 'headers',
      priorityOrder: 40,
      evidence: `Neither "x-frame-options" nor CSP "frame-ancestors" directive was found in response headers.`,
      plainSummary:
        'Other websites can embed your app inside an invisible frame and trick visitors into clicking buttons they cannot see.',
      whyItMatters:
        'Clickjacking can lead users to unintentionally change account settings, authorize payments, or grant permissions.',
      nextAction: 'Set X-Frame-Options: DENY (or SAMEORIGIN) and CSP frame-ancestors.',
      remediationGuide:
        '1. Add X-Frame-Options: DENY (or SAMEORIGIN if you embed your own pages).\n2. Add frame-ancestors \'none\' to your CSP.',
      fixSnippet: `X-Frame-Options: DENY`,
    });
  }

  // 6. Referrer-Policy
  checksRun += 1;
  if (!headersObj['referrer-policy']) {
    findings.push({
      ruleKey: 'missing_referrer_policy',
      title: 'Missing Referrer-Policy header',
      severity: 'low',
      category: 'headers',
      priorityOrder: 60,
      evidence: `Header "referrer-policy" was not present on ${finalUrl.toString()}.`,
      plainSummary:
        'When users click external links on your site, browsers may share full page URLs (including query parameters) with third-party sites.',
      whyItMatters:
        'Reset tokens, internal IDs, or sensitive search terms in URLs can accidentally leak in Referer headers.',
      nextAction: 'Add Referrer-Policy: strict-origin-when-cross-origin.',
      remediationGuide: '1. Configure Referrer-Policy on your server or CDN response headers.',
      fixSnippet: `Referrer-Policy: strict-origin-when-cross-origin`,
    });
  }

  // 7. Wildcard CORS with credentials or overly open CORS
  checksRun += 1;
  const acao = headersObj['access-control-allow-origin'];
  const acac = headersObj['access-control-allow-credentials'];
  if (acao === '*' && acac === 'true') {
    findings.push({
      ruleKey: 'cors_wildcard_credentials',
      title: 'Permissive CORS policy combined with credentials',
      severity: 'high',
      category: 'access_control',
      priorityOrder: 15,
      evidence: `Observed access-control-allow-origin: "${acao}" alongside access-control-allow-credentials: "${acac}"`,
      plainSummary:
        'Your server signals that any website on the internet can make credentialed requests to your endpoints.',
      whyItMatters:
        'Malicious sites visited by your logged-in users may attempt cross-origin data reads if misconfigured.',
      nextAction: 'Restrict Access-Control-Allow-Origin to your exact trusted frontend domains.',
      remediationGuide:
        '1. Replace wildcard "*" with an explicit allowlist of your production origins.\n2. Only send Access-Control-Allow-Credentials: true for trusted origins.',
      fixSnippet: `Access-Control-Allow-Origin: https://your-app.example.com\nVary: Origin`,
    });
  }

  // 8. Technology fingerprint header leakage
  checksRun += 1;
  if (headersObj['x-powered-by']) {
    findings.push({
      ruleKey: 'header_tech_leak',
      title: 'Server framework exposed via X-Powered-By header',
      severity: 'low',
      category: 'headers',
      priorityOrder: 65,
      evidence: `Observed x-powered-by: "${headersObj['x-powered-by']}"`,
      plainSummary:
        'Your server announces the exact framework powering your backend, making automated reconnaissance easier.',
      whyItMatters:
        'Attackers scan for specific framework headers to quickly match known exploits against your stack.',
      nextAction: 'Disable the X-Powered-By header in your application framework.',
      remediationGuide:
        '1. In Express, call app.disable("x-powered-by").\n2. In Next.js, set poweredByHeader: false in next.config.',
      fixSnippet: `app.disable("x-powered-by");`,
    });
  }

  // 9. Cookie security flags check
  checksRun += 1;
  const rawSetCookie = response.headers.get('set-cookie');
  if (rawSetCookie) {
    const lowerCookie = rawSetCookie.toLowerCase();
    const missingFlags: string[] = [];
    if (!lowerCookie.includes('httponly')) missingFlags.push('HttpOnly');
    if (finalUrl.protocol === 'https:' && !lowerCookie.includes('secure')) {
      missingFlags.push('Secure');
    }
    if (!lowerCookie.includes('samesite')) missingFlags.push('SameSite');

    if (missingFlags.length > 0) {
      findings.push({
        ruleKey: 'insecure_cookie_flags',
        title: `Cookie missing security flags (${missingFlags.join(', ')})`,
        severity: missingFlags.includes('HttpOnly') ? 'high' : 'medium',
        category: 'access_control',
        priorityOrder: 25,
        evidence: `Set-Cookie header is missing: ${missingFlags.join(', ')}.`,
        plainSummary:
          'Cookies issued by your server lack browser safeguards, making them easier to read from scripts or intercept.',
        whyItMatters:
          'Session cookies without HttpOnly, Secure, and SameSite are exposed to XSS theft and cross-site request forgery.',
        nextAction: `Add ${missingFlags.join(', ')} attributes to your Set-Cookie directives.`,
        remediationGuide:
          '1. Update cookie options in your auth/session layer to include httpOnly: true, secure: true, sameSite: "lax" (or "none" with Partitioned if embedded).',
        fixSnippet: `res.cookie("session", token, { httpOnly: true, secure: true, sameSite: "lax" });`,
      });
    }
  }

  return {
    connectionVerified: true,
    connectionMeta: {
      target: finalUrl.toString(),
      httpStatus: response.status,
      https: finalUrl.protocol === 'https:',
      redirectCount: redirectChain.length,
    },
    checksRun,
    summary:
      findings.length === 0
        ? `Completed ${checksRun} real HTTP & transport checks on ${finalUrl.hostname}. No issues found in checked headers.`
        : `Completed ${checksRun} real HTTP & transport checks on ${finalUrl.hostname}; found ${findings.length} issue${findings.length === 1 ? '' : 's'} to review.`,
    rawSnapshot: {
      finalUrl: finalUrl.toString(),
      status: response.status,
      redirectChain,
      headers: headersObj,
    },
    findings,
  };
}

interface OsvQueryResult {
  vulns?: Array<{ id: string; summary?: string }>;
}

async function queryOsvPackages(
  deps: Record<string, string>
): Promise<Array<{ pkg: string; version: string; vulnId: string; summary: string }>> {
  const entries = Object.entries(deps)
    .map(([pkg, ver]) => ({
      pkg,
      cleanVer: ver.replace(/^[^0-9]*/, '').split(' ')[0],
    }))
    .filter((item) => /^\d+\.\d+\.\d+/.test(item.cleanVer))
    .slice(0, 30);

  if (entries.length === 0) return [];

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 8000);
    const res = await fetch('https://api.osv.dev/v1/querybatch', {
      method: 'POST',
      signal: controller.signal,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        queries: entries.map((e) => ({
          package: { name: e.pkg, ecosystem: 'npm' },
          version: e.cleanVer,
        })),
      }),
    });
    clearTimeout(timer);

    if (!res.ok) return [];
    const data = (await res.json()) as { results?: OsvQueryResult[] };
    const results = data.results ?? [];
    const matches: Array<{ pkg: string; version: string; vulnId: string; summary: string }> = [];

    results.forEach((result, idx) => {
      const vulns = result.vulns ?? [];
      if (vulns.length > 0 && entries[idx]) {
        matches.push({
          pkg: entries[idx].pkg,
          version: entries[idx].cleanVer,
          vulnId: vulns[0].id,
          summary: vulns[0].summary ?? `Known advisory ${vulns[0].id}`,
        });
      }
    });

    return matches;
  } catch {
    return [];
  }
}

const SECRET_PATTERNS: Array<{
  ruleKey: string;
  title: string;
  regex: RegExp;
  severity: Severity;
}> = [
  {
    ruleKey: 'secret_google_api_key',
    title: 'Hardcoded Google API key detected',
    regex: /AIza[0-9A-Za-z\-_]{35}/g,
    severity: 'high',
  },
  {
    ruleKey: 'secret_stripe_live',
    title: 'Live Stripe secret key exposed',
    regex: /sk_live_[0-9a-zA-Z]{20,}/g,
    severity: 'critical',
  },
  {
    ruleKey: 'secret_github_pat',
    title: 'GitHub personal access token exposed',
    regex: /ghp_[0-9a-zA-Z]{30,}/g,
    severity: 'critical',
  },
  {
    ruleKey: 'secret_aws_key',
    title: 'AWS access key ID exposed',
    regex: /AKIA[0-9A-Z]{16}/g,
    severity: 'critical',
  },
  {
    ruleKey: 'secret_private_key',
    title: 'Private cryptographic key block exposed',
    regex: /-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----/g,
    severity: 'critical',
  },
];

function fingerprintSecret(raw: string): string {
  const hash = crypto.createHash('sha256').update(raw).digest('hex').slice(0, 12);
  return `fp:sha256:${hash}`;
}

export function scanTextContent(
  content: string,
  sourceLabel: string
): { findings: DetectedFinding[]; checksRun: number } {
  const findings: DetectedFinding[] = [];
  let checksRun = 0;

  // 1. Secret patterns
  for (const pattern of SECRET_PATTERNS) {
    checksRun += 1;
    const match = content.match(pattern.regex);
    if (match && match.length > 0) {
      findings.push({
        ruleKey: `${pattern.ruleKey}_${sourceLabel}`,
        title: pattern.title,
        severity: pattern.severity,
        category: 'secrets',
        priorityOrder: 5,
        evidence: `Found matching credential pattern (${fingerprintSecret(match[0])}) in ${sourceLabel}.`,
        plainSummary:
          'A real-looking secret key or private token is written directly inside your code or config.',
        whyItMatters:
          'Anyone with read access to this repository or bundle can steal the key, access private data, or incur unauthorized charges.',
        nextAction: 'Revoke and rotate this key immediately, then move it to environment secrets.',
        remediationGuide:
          '1. Revoke the exposed key in your provider dashboard.\n2. Generate a new key and store it in server-side environment variables.\n3. Remove it from code and commit history.',
        fixSnippet: `const apiKey = process.env.SERVICE_API_KEY;`,
      });
    }
  }

  // 2. SQL string interpolation
  checksRun += 1;
  if (/(SELECT|INSERT|UPDATE|DELETE)\s+[^`'"\n]*\$\{/i.test(content)) {
    findings.push({
      ruleKey: `sql_string_interpolation_${sourceLabel}`,
      title: 'Potential SQL injection via string interpolation',
      severity: 'critical',
      category: 'access_control',
      priorityOrder: 8,
      evidence: `Detected SQL statement with template interpolation (\${...}) in ${sourceLabel}.`,
      plainSummary:
        'User values appear to be stitched directly into a database query string instead of passed safely as parameters.',
      whyItMatters:
        'Attackers can alter query logic to bypass login checks, read other users’ records, or modify tables.',
      nextAction: 'Replace template string SQL with parameterized queries or ORM query builders.',
      remediationGuide:
        '1. Use Drizzle query builders (eq, and) or parameterized $1/$2 placeholders.\n2. Never interpolate user input directly into SQL strings.',
      fixSnippet: `await db.select().from(users).where(eq(users.email, email));`,
    });
  }

  // 3. Unsafe HTML injection
  checksRun += 1;
  if (/dangerouslySetInnerHTML|innerHTML\s*=|document\.write\(/i.test(content)) {
    findings.push({
      ruleKey: `unsafe_html_sink_${sourceLabel}`,
      title: 'Unsafe raw HTML rendering sink detected',
      severity: 'high',
      category: 'access_control',
      priorityOrder: 22,
      evidence: `Found raw DOM HTML sink (dangerouslySetInnerHTML / innerHTML / document.write) in ${sourceLabel}.`,
      plainSummary:
        'Code inserts raw HTML into the page, which can execute malicious scripts if the content comes from users or external APIs.',
      whyItMatters:
        'Cross-site scripting (XSS) lets attackers hijack active sessions and act as your logged-in users.',
      nextAction: 'Use standard React JSX text binding or sanitize HTML with DOMPurify first.',
      remediationGuide:
        '1. Render text directly with {value} in JSX instead of dangerouslySetInnerHTML.\n2. If rich HTML is required, sanitize strictly first.',
      fixSnippet: `<div>{safeTextContent}</div>`,
    });
  }

  // 4. Shell execution with shell: true or eval
  checksRun += 1;
  if (/shell\s*:\s*true|\beval\s*\(/i.test(content)) {
    findings.push({
      ruleKey: `unsafe_exec_eval_${sourceLabel}`,
      title: 'Dynamic code or shell execution detected',
      severity: 'high',
      category: 'access_control',
      priorityOrder: 18,
      evidence: `Found eval() or child_process shell: true usage in ${sourceLabel}.`,
      plainSummary:
        'The code runs dynamic strings as executable code or shell commands, which becomes dangerous if inputs are not strictly fixed.',
      whyItMatters:
        'Command injection or eval abuse can give attackers full control over your server.',
      nextAction: 'Remove eval() and avoid shell: true; use fixed argument arrays instead.',
      remediationGuide:
        '1. Replace eval() with JSON.parse() or explicit functions.\n2. Use execFile with shell: false and validated arguments.',
      fixSnippet: `execFile('git', ['status'], { shell: false });`,
    });
  }

  return { findings, checksRun };
}

export async function runGithubCheck(
  repoInput: string,
  githubToken?: string
): Promise<ScanOutcome> {
  const cleaned = repoInput
    .trim()
    .replace(/^https?:\/\/(www\.)?github\.com\//i, '')
    .replace(/\.git$/i, '')
    .replace(/^\/+|\/+$/g, '');

  const parts = cleaned.split('/');
  if (parts.length < 2 || !/^[a-zA-Z0-9._-]+$/.test(parts[0]) || !/^[a-zA-Z0-9._-]+$/.test(parts[1])) {
    throw new Error('Enter a valid GitHub repository (e.g. owner/repo or https://github.com/owner/repo).');
  }

  const slug = `${parts[0]}/${parts[1]}`;
  const findings: DetectedFinding[] = [];
  let checksRun = 0;

  const ghHeaders: Record<string, string> = {
    Accept: 'application/vnd.github+json',
    'User-Agent': 'HACKERA-Security-Check/1.0',
  };
  if (githubToken) {
    ghHeaders.Authorization = `Bearer ${githubToken}`;
  }

  let repoJson: {
    full_name: string;
    default_branch: string;
    private: boolean;
    stargazers_count: number;
    language: string | null;
    html_url: string;
  };

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 10000);
    const repoRes = await fetch(`https://api.github.com/repos/${slug}`, {
      headers: ghHeaders,
      signal: controller.signal,
    });
    clearTimeout(timer);

    if (!repoRes.ok) {
      const reason =
        repoRes.status === 404
          ? githubToken
            ? 'Repository was not found or your GitHub account does not have access.'
            : 'Repository was not found or is private (connect GitHub to inspect private repositories).'
          : `GitHub API returned HTTP ${repoRes.status}.`;
      return {
        connectionVerified: false,
        connectionMeta: { repo: slug, reachable: false, status: repoRes.status },
        checksRun: 1,
        summary: `Could not inspect ${slug}: ${reason}`,
        rawSnapshot: { repo: slug, status: repoRes.status, reason },
        findings: [],
        errorDetail: reason,
      };
    }

    repoJson = (await repoRes.json()) as typeof repoJson;
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : 'GitHub request failed.';
    return {
      connectionVerified: false,
      connectionMeta: { repo: slug, reachable: false },
      checksRun: 1,
      summary: `GitHub connection failed: ${msg}`,
      rawSnapshot: { repo: slug, error: msg },
      findings: [],
      errorDetail: msg,
    };
  }

  const fetchRepoTextFile = async (filePath: string): Promise<string | null> => {
    try {
      const res = await fetch(
        `https://api.github.com/repos/${slug}/contents/${filePath
          .split('/')
          .map(encodeURIComponent)
          .join('/')}?ref=${encodeURIComponent(repoJson.default_branch)}`,
        {
          headers: {
            ...ghHeaders,
            Accept: 'application/vnd.github.raw+json',
          },
        }
      );
      if (!res.ok) return null;
      return await res.text();
    } catch {
      return null;
    }
  };

  checksRun += 1;
  let treePaths: string[] = [];
  try {
    const treeRes = await fetch(
      `https://api.github.com/repos/${slug}/git/trees/${encodeURIComponent(repoJson.default_branch)}?recursive=1`,
      { headers: ghHeaders }
    );
    if (treeRes.ok) {
      const treeData = (await treeRes.json()) as {
        tree?: Array<{ path: string; type: string }>;
      };
      treePaths = (treeData.tree ?? [])
        .filter((item) => item.type === 'blob')
        .map((item) => item.path)
        .slice(0, 600);
    }
  } catch {
    // Non-fatal; continue with available checks
  }

  // Check tracked .env or private key files
  checksRun += 1;
  const sensitiveFiles = treePaths.filter((p) => {
    const base = p.split('/').pop()?.toLowerCase() ?? '';
    return (
      base === '.env' ||
      base === '.env.local' ||
      base === '.env.production' ||
      base.endsWith('.pem') ||
      base.endsWith('.key') ||
      base === 'id_rsa'
    );
  });

  if (sensitiveFiles.length > 0) {
    findings.push({
      ruleKey: 'repo_tracked_env_or_keys',
      title: 'Sensitive environment or key file committed to repository',
      severity: 'critical',
      category: 'secrets',
      priorityOrder: 4,
      evidence: `Found tracked sensitive file(s) on branch "${repoJson.default_branch}": ${sensitiveFiles.slice(0, 5).join(', ')}`,
      plainSummary:
        'Files meant to hold private passwords or cryptographic keys are committed directly into the repository.',
      whyItMatters:
        'Committed .env or key files can be read by anyone with repository access and scraped quickly.',
      nextAction: 'Remove these files from Git, add them to .gitignore, and rotate every contained secret.',
      remediationGuide:
        '1. Rotate all API keys and passwords inside the file.\n2. Run git rm --cached .env and add .env to .gitignore.\n3. Re-verify in HACKERA.',
      fixSnippet: `.env\n.env.*\n!.env.example\n*.pem\n*.key`,
    });
  }

  // Check missing .gitignore
  checksRun += 1;
  if (treePaths.length > 0 && !treePaths.some((p) => p === '.gitignore')) {
    findings.push({
      ruleKey: 'repo_missing_gitignore',
      title: 'Repository has no root .gitignore file',
      severity: 'medium',
      category: 'secrets',
      priorityOrder: 45,
      evidence: `Checked ${treePaths.length} tracked files in ${slug}; no root .gitignore found.`,
      plainSummary:
        'Without a .gitignore file, local .env files, build artifacts, or credential caches can easily be committed by mistake.',
      whyItMatters:
        'Accidental commits of local secrets are one of the most common ways small teams leak production keys.',
      nextAction: 'Add a root .gitignore excluding .env files, node_modules, and private keys.',
      remediationGuide: '1. Create a .gitignore in the repo root and commit it.',
      fixSnippet: `node_modules/\n.env\n.env.local\n.env.*.local\n*.pem\n*.key\ndist/`,
    });
  }

  // Inspect package.json if present for real OSV vulnerabilities + wildcard versions
  if (treePaths.includes('package.json')) {
    checksRun += 1;
    try {
      const pkgText = await fetchRepoTextFile('package.json');
      if (pkgText) {
        const pkgJson = JSON.parse(pkgText) as {
          dependencies?: Record<string, string>;
          devDependencies?: Record<string, string>;
        };
        const allDeps = { ...(pkgJson.dependencies ?? {}), ...(pkgJson.devDependencies ?? {}) };

        const wildcards = Object.entries(allDeps).filter(
          ([, v]) => v === '*' || v === 'latest' || v.startsWith('http://')
        );
        if (wildcards.length > 0) {
          findings.push({
            ruleKey: 'unpinned_or_insecure_deps',
            title: 'Unpinned or insecure package dependency version in package.json',
            severity: 'medium',
            category: 'dependencies',
            priorityOrder: 38,
            evidence: `Detected unpinned/http dependency specifiers: ${wildcards.map(([k, v]) => `${k}: ${v}`).join(', ')}`,
            plainSummary:
              'Some packages use "*" or "latest" or plain HTTP URLs instead of locked version ranges.',
            whyItMatters:
              'Unpinned dependencies can silently pull breaking or compromised releases during builds.',
            nextAction: 'Pin dependencies to explicit semver ranges over HTTPS and commit a lockfile.',
            remediationGuide: '1. Replace "*" or "latest" with exact version numbers in package.json.',
            fixSnippet: `"dependencies": {\n  "express": "^4.21.2"\n}`,
          });
        }

        const osvMatches = await queryOsvPackages(pkgJson.dependencies ?? {});
        checksRun += 1;
        for (const match of osvMatches.slice(0, 5)) {
          findings.push({
            ruleKey: `osv_${match.pkg}_${match.vulnId}`,
            title: `Known vulnerability ${match.vulnId} in ${match.pkg}@${match.version}`,
            severity: 'high',
            category: 'dependencies',
            priorityOrder: 16,
            evidence: `OSV.dev advisory ${match.vulnId} affects ${match.pkg} (${match.version}): ${match.summary}`,
            plainSummary: `The dependency "${match.pkg}" at version ${match.version} has a published security advisory (${match.vulnId}).`,
            whyItMatters:
              'Using packages with known advisories leaves your application open to publicly documented attacks.',
            nextAction: `Upgrade "${match.pkg}" to a patched release and verify with npm audit.`,
            remediationGuide: `1. Run npm install ${match.pkg}@latest\n2. Test your build and click Verify Fix in HACKERA.`,
            fixSnippet: `npm install ${match.pkg}@latest`,
          });
        }
      }
    } catch {
      // Ignore parse errors on package.json
    }
  }

  // Inspect key server, config, and source files
  const candidateFiles = treePaths
    .filter((p) =>
      /^(server\.(ts|js)|app\.(ts|js)|index\.(ts|js)|next\.config\.(ts|js|mjs)|src\/(lib|config|server|middleware)\/.*\.(ts|js)|\.env\.example|Dockerfile)$/i.test(
        p
      )
    )
    .slice(0, 8);

  for (const filePath of candidateFiles) {
    const text = await fetchRepoTextFile(filePath);
    if (text) {
      const scanned = scanTextContent(text.slice(0, 35000), filePath);
      checksRun += scanned.checksRun;
      findings.push(...scanned.findings);

      // Check Express server files missing x-powered-by disable
      if (/^(server|app|index)\.(ts|js)$/i.test(filePath) && /\bexpress\s*\(/i.test(text)) {
        checksRun += 1;
        if (!/disable\s*\(\s*['"]x-powered-by['"]\s*\)/i.test(text)) {
          findings.push({
            ruleKey: `express_x_powered_by_${filePath}`,
            title: `Express server exposes X-Powered-By header in ${filePath}`,
            severity: 'low',
            category: 'headers',
            priorityOrder: 52,
            evidence: `Detected express() initialization without app.disable('x-powered-by') in ${filePath}.`,
            plainSummary:
              'Your Express server advertises its framework name on every HTTP response.',
            whyItMatters:
              'Removing technology fingerprint headers reduces automated reconnaissance against known framework versions.',
            nextAction: `Call app.disable('x-powered-by') immediately after creating the Express app in ${filePath}.`,
            remediationGuide: `1. Add app.disable('x-powered-by'); right after const app = express(); in ${filePath}.`,
            fixSnippet: `app.disable('x-powered-by');`,
          });
        }
      }
    }
  }

  return {
    connectionVerified: true,
    connectionMeta: {
      repo: repoJson.full_name,
      defaultBranch: repoJson.default_branch,
      private: repoJson.private,
      stars: repoJson.stargazers_count,
      language: repoJson.language,
      htmlUrl: repoJson.html_url,
      filesIndexed: treePaths.length,
    },
    checksRun,
    summary:
      findings.length === 0
        ? `Inspected repository ${repoJson.full_name} (${checksRun} checks). No issues found in checked files and dependencies.`
        : `Inspected repository ${repoJson.full_name} (${checksRun} checks); identified ${findings.length} issue${findings.length === 1 ? '' : 's'}.`,
    rawSnapshot: {
      repo: repoJson.full_name,
      defaultBranch: repoJson.default_branch,
      private: repoJson.private,
      filesIndexed: treePaths.length,
      treePaths: treePaths.slice(0, 200),
    },
    findings,
  };
}

export async function runSnippetCheck(
  snippetText: string,
  label: string
): Promise<ScanOutcome> {
  const trimmed = snippetText.trim();
  if (!trimmed) {
    throw new Error('Please paste configuration, HTTP headers, package.json, or code to check.');
  }

  const scanned = scanTextContent(trimmed, label || 'submitted-snippet');
  const findings = [...scanned.findings];
  let checksRun = scanned.checksRun;

  // Check if snippet looks like package.json
  if (trimmed.startsWith('{') && trimmed.includes('"dependencies"')) {
    try {
      const parsed = JSON.parse(trimmed) as {
        dependencies?: Record<string, string>;
      };
      if (parsed.dependencies && typeof parsed.dependencies === 'object') {
        checksRun += 1;
        const osvMatches = await queryOsvPackages(parsed.dependencies);
        for (const match of osvMatches.slice(0, 5)) {
          findings.push({
            ruleKey: `osv_${match.pkg}_${match.vulnId}`,
            title: `Known vulnerability ${match.vulnId} in ${match.pkg}@${match.version}`,
            severity: 'high',
            category: 'dependencies',
            priorityOrder: 16,
            evidence: `OSV.dev advisory ${match.vulnId} affects ${match.pkg}@${match.version}: ${match.summary}`,
            plainSummary: `Dependency "${match.pkg}" (${match.version}) has a published security advisory.`,
            whyItMatters:
              'Known vulnerabilities in third-party packages are frequently targeted by automated scanners.',
            nextAction: `Upgrade "${match.pkg}" to the latest patched version.`,
            remediationGuide: `1. Run npm install ${match.pkg}@latest\n2. Re-paste your updated package.json to verify.`,
            fixSnippet: `npm install ${match.pkg}@latest`,
          });
        }
      }
    } catch {
      // Not valid JSON; deterministic text scan already ran
    }
  }

  return {
    connectionVerified: true,
    connectionMeta: {
      label: label || 'Code & Config Check',
      charactersAnalyzed: trimmed.length,
    },
    checksRun,
    summary:
      findings.length === 0
        ? `Analyzed submitted configuration (${checksRun} checks). No risky patterns detected.`
        : `Analyzed submitted configuration (${checksRun} checks); found ${findings.length} issue${findings.length === 1 ? '' : 's'}.`,
    rawSnapshot: {
      charactersAnalyzed: trimmed.length,
      label,
    },
    findings,
  };
}
