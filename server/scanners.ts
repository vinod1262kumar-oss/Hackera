export type FindingCategory = 'vulnerability' | 'secret' | 'permission' | 'dependency' | 'code_quality';
export type FindingSeverity = 'critical' | 'high' | 'medium' | 'low';

export interface ScannedFileInput {
  path: string;
  content: string;
}

export interface DetectedFinding {
  category: FindingCategory;
  severity: FindingSeverity;
  title: string;
  ruleId: string;
  cwe: string;
  filePath: string;
  lineNumber: number;
  snippet: string;
  description: string;
  remediation: string;
}

export interface DependencyPackageInfo {
  name: string;
  version: string;
  ecosystem: 'npm' | 'PyPI';
  filePath: string;
  lineNumber: number;
}

export interface ScanExecutionResult {
  filesAnalyzed: number;
  linesAnalyzed: number;
  durationMs: number;
  findings: DetectedFinding[];
  dependenciesChecked: number;
  dependencyAuditStatus: 'completed' | 'no_manifests' | 'upstream_unavailable';
  dependencyAuditNote?: string;
  counts: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    secret: number;
    dependency: number;
    permission: number;
  };
  deploymentGatePassed: boolean;
}

interface StaticRule {
  ruleId: string;
  category: FindingCategory;
  severity: FindingSeverity;
  title: string;
  cwe: string;
  regex: RegExp;
  description: string;
  remediation: string;
  fileFilter?: (filePath: string) => boolean;
  lineFilter?: (line: string) => boolean;
}

const CODE_FILE_EXTS = /\.(ts|tsx|js|jsx|mjs|cjs|py|go|java|rb|php|sql|rules|json|yml|yaml|env|tf|sh)$/i;
const DOC_OR_TEST_IGNORE = /(^|\/)(node_modules|dist|build|\.git|\.next|coverage)\//i;

const STATIC_RULES: StaticRule[] = [
  // --- Security Vulnerabilities ---
  {
    ruleId: 'SEC-SQLI-001',
    category: 'vulnerability',
    severity: 'critical',
    title: 'Potential SQL Injection via Dynamic Query Interpolation',
    cwe: 'CWE-89',
    regex: /(query|execute|prepare|raw)\s*\(\s*(`[^`]*\$\{[^}]+\}[^`]*`|['"][^'"]*\b(SELECT|INSERT|UPDATE|DELETE)\b[^'"]*['"]\s*\+)/i,
    description: 'Dynamic user-controlled variables appear interpolated or concatenated directly into a SQL statement.',
    remediation: 'Use parameterized queries or prepared statements with bound placeholders instead of string interpolation.',
  },
  {
    ruleId: 'SEC-CMDI-001',
    category: 'vulnerability',
    severity: 'critical',
    title: 'OS Command Injection Risk in Shell Execution',
    cwe: 'CWE-78',
    regex: /(child_process\.)?(exec|execSync)\s*\([^)]*(\$\{|\+)|spawn(Sync)?\s*\([^)]*shell\s*:\s*true/i,
    description: 'Executing shell commands with dynamic interpolation or shell: true allows arbitrary command execution if input is untrusted.',
    remediation: 'Use execFile or spawn with an argument array and shell: false, and validate inputs against a strict allowlist.',
  },
  {
    ruleId: 'SEC-XSS-001',
    category: 'vulnerability',
    severity: 'high',
    title: 'Unsafe DOM HTML Injection Sink',
    cwe: 'CWE-79',
    regex: /(dangerouslySetInnerHTML\s*:|innerHTML\s*=|outerHTML\s*=|document\.write\s*\()/i,
    description: 'Writing unescaped HTML directly to the DOM exposes users to Cross-Site Scripting (XSS).',
    remediation: 'Use safe framework text bindings or sanitize untrusted HTML with a strict allowlist sanitizer like DOMPurify.',
  },
  {
    ruleId: 'SEC-EVAL-001',
    category: 'vulnerability',
    severity: 'critical',
    title: 'Dynamic Code Execution via eval / new Function',
    cwe: 'CWE-94',
    regex: /\b(eval|new\s+Function)\s*\(/,
    description: 'Evaluating strings as executable JavaScript allows arbitrary code execution if any part of the string is user-influenced.',
    remediation: 'Replace dynamic code evaluation with structured data parsing (JSON.parse) or explicit dispatch tables.',
  },
  {
    ruleId: 'SEC-SSRF-001',
    category: 'vulnerability',
    severity: 'high',
    title: 'Potential Server-Side Request Forgery (SSRF)',
    cwe: 'CWE-918',
    regex: /(fetch|axios\.(get|post|request)|http\.get|https\.get)\s*\(\s*(req\.(query|body|params)\.[a-zA-Z0-9_]+|url|targetUrl|endpoint)/i,
    description: 'Server-side HTTP client receives a request-derived URL without visible host allowlist or private-IP blocking.',
    remediation: 'Parse the URL, enforce https:, validate against an explicit hostname allowlist, and block loopback/RFC1918/metadata IPs.',
  },
  {
    ruleId: 'SEC-PATH-001',
    category: 'vulnerability',
    severity: 'high',
    title: 'Unconfined Filesystem Path Access (Path Traversal)',
    cwe: 'CWE-22',
    regex: /(readFile|readFileSync|writeFile|writeFileSync|createReadStream|sendFile)\s*\([^)]*(req\.(query|params|body)|path\.join\([^)]*req\.)/i,
    description: 'Filesystem operations using request-supplied paths without canonical base-directory prefix verification can leak arbitrary server files.',
    remediation: 'Normalize with path.resolve(baseDir, userInput) and verify resolved.startsWith(baseDir + path.sep).',
  },
  {
    ruleId: 'SEC-TLS-001',
    category: 'vulnerability',
    severity: 'high',
    title: 'TLS Certificate Verification Disabled',
    cwe: 'CWE-295',
    regex: /(rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]0['"]|verify\s*=\s*False)/i,
    description: 'Disabling TLS certificate validation exposes encrypted connections to man-in-the-middle attacks.',
    remediation: 'Keep TLS verification enabled and configure trusted CA certificates properly.',
  },
  {
    ruleId: 'SEC-CRYPTO-001',
    category: 'vulnerability',
    severity: 'medium',
    title: 'Weak Hash or Non-Cryptographic PRNG in Security Context',
    cwe: 'CWE-327',
    regex: /(createHash\s*\(\s*['"](md5|sha1)['"]\s*\)|Math\.random\s*\(\)\s*.*(token|secret|session|key|nonce|password))/i,
    description: 'MD5, SHA-1, and Math.random() are cryptographically weak and unsuitable for tokens, passwords, or signatures.',
    remediation: 'Use crypto.randomBytes() for tokens/nonces and scrypt/argon2/bcrypt for password hashing.',
  },

  // --- Secret & Exposed Credential Detection ---
  {
    ruleId: 'SECRET-AWS-001',
    category: 'secret',
    severity: 'critical',
    title: 'Exposed AWS Access Key ID',
    cwe: 'CWE-798',
    regex: /\bAKIA[0-9A-Z]{16}\b/,
    description: 'Hardcoded AWS IAM Access Key ID detected in source code.',
    remediation: 'Revoke and rotate the AWS key immediately, and load credentials from environment secrets or IAM roles.',
  },
  {
    ruleId: 'SECRET-GH-001',
    category: 'secret',
    severity: 'critical',
    title: 'Exposed GitHub Personal Access or OAuth Token',
    cwe: 'CWE-798',
    regex: /\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b/,
    description: 'Hardcoded GitHub token detected in repository files.',
    remediation: 'Revoke the token in GitHub Developer Settings and store credentials in server-side environment variables.',
  },
  {
    ruleId: 'SECRET-GOOGLE-001',
    category: 'secret',
    severity: 'high',
    title: 'Hardcoded Google / Cloud API Key Pattern',
    cwe: 'CWE-798',
    regex: /\bAIza[0-9A-Za-z\-_]{35}\b/,
    description: 'Google API key literal detected in source code.',
    remediation: 'Restrict the API key by domain/API scope or move server-only keys into backend environment secrets.',
    fileFilter: (p) => !p.endsWith('firebase-applet-config.json'),
  },
  {
    ruleId: 'SECRET-STRIPE-001',
    category: 'secret',
    severity: 'critical',
    title: 'Exposed Stripe Secret Key',
    cwe: 'CWE-798',
    regex: /\b(sk_live|rk_live|sk_test)_[0-9a-zA-Z]{16,}\b/,
    description: 'Hardcoded Stripe secret key found in codebase.',
    remediation: 'Roll the secret key in the Stripe Dashboard and move it to server-side environment variables.',
  },
  {
    ruleId: 'SECRET-PRIVKEY-001',
    category: 'secret',
    severity: 'critical',
    title: 'Embedded Private Cryptographic Key',
    cwe: 'CWE-321',
    regex: /-----BEGIN (RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/,
    description: 'PEM-encoded private key committed directly inside source files.',
    remediation: 'Remove the private key from git history, rotate the keypair, and inject keys via a secrets manager.',
  },
  {
    ruleId: 'SECRET-DBURL-001',
    category: 'secret',
    severity: 'critical',
    title: 'Database Connection String with Embedded Credentials',
    cwe: 'CWE-798',
    regex: /\b(postgres|postgresql|mysql|mongodb(\+srv)?|redis):\/\/[^:\s'"`]+:[^@\s'"`]{4,}@[^\s'"`]+/i,
    description: 'Database URI contains hardcoded username and password credentials.',
    remediation: 'Store database connection strings exclusively in server-side environment variables.',
    lineFilter: (line) => !/localhost|127\.0\.0\.1|example\.com|MY_|<password>/i.test(line),
  },
  {
    ruleId: 'SECRET-GENERIC-001',
    category: 'secret',
    severity: 'high',
    title: 'Hardcoded Secret or Signing Key Literal',
    cwe: 'CWE-798',
    regex: /\b(JWT_SECRET|SESSION_SECRET|API_SECRET|CLIENT_SECRET|PRIVATE_KEY|DB_PASSWORD|ADMIN_PASSCODE)\s*[:=]\s*['"][A-Za-z0-9+/=_\-!@#$%^&*]{12,}['"]/i,
    description: 'Sensitive credential literal assigned directly in source code.',
    remediation: 'Read secrets from process.env on the server and keep .env.example placeholders empty.',
    lineFilter: (line) => !/process\.env|MY_|YOUR_|example|placeholder|changeme/i.test(line),
  },

  // --- Permission & Authorization Auditor ---
  {
    ruleId: 'PERM-CORS-001',
    category: 'permission',
    severity: 'high',
    title: 'Overly Permissive Wildcard CORS Policy',
    cwe: 'CWE-942',
    regex: /(Access-Control-Allow-Origin['"]?\s*[:,]\s*['"]\*['"]|cors\s*\(\s*\{\s*origin\s*:\s*['"]\*['"]\s*,\s*credentials\s*:\s*true)/i,
    description: 'Wildcard CORS origins permit untrusted third-party sites to read API responses.',
    remediation: 'Restrict CORS origins to an explicit allowlist of trusted application origins.',
  },
  {
    ruleId: 'PERM-RULES-001',
    category: 'permission',
    severity: 'critical',
    title: 'Unrestricted Database Security Rule (allow read, write: if true)',
    cwe: 'CWE-284',
    regex: /allow\s+(read|write|read,\s*write|list|get|create|update|delete)\s*:\s*if\s+true\s*;/i,
    description: 'Security rule grants unconditional public access without authentication or ownership checks.',
    remediation: 'Enforce authentication, email verification, schema validation, and ownerId equality checks.',
    fileFilter: (p) => /\.rules$/i.test(p),
  },
  {
    ruleId: 'PERM-COOKIE-001',
    category: 'permission',
    severity: 'medium',
    title: 'Session Cookie Missing HttpOnly or Secure Flag',
    cwe: 'CWE-1004',
    regex: /res\.cookie\s*\([^)]*httpOnly\s*:\s*false|res\.cookie\s*\([^)]*secure\s*:\s*false/i,
    description: 'Session or auth cookies without HttpOnly and Secure are vulnerable to theft via XSS or unencrypted transport.',
    remediation: 'Set httpOnly: true and secure: true on all authentication cookies.',
  },
  {
    ruleId: 'PERM-RBAC-001',
    category: 'permission',
    severity: 'high',
    title: 'Client-Supplied Role or Privilege Escalation Pattern',
    cwe: 'CWE-269',
    regex: /(role|isAdmin|permissions)\s*:\s*req\.body\.(role|isAdmin|permissions)|req\.body\.(isAdmin|role)\s*===?\s*['"]admin['"]/i,
    description: 'Authorization role or admin flag appears accepted directly from untrusted client request payloads.',
    remediation: 'Derive user roles strictly from server-side verified identity records, never client request bodies.',
  },

  // --- Code Quality & Reliability ---
  {
    ruleId: 'QUAL-ERR-001',
    category: 'code_quality',
    severity: 'low',
    title: 'Empty Catch Block Swallowing Errors',
    cwe: 'CWE-390',
    regex: /catch\s*(\([^)]*\))?\s*\{\s*\}/,
    description: 'Silently swallowing exceptions hides security failures and complicates incident response.',
    remediation: 'Log or propagate errors cleanly with safe user-facing error handling.',
  },
];

function redactSnippet(line: string, category: FindingCategory): string {
  const trimmed = line.trim().slice(0, 240);
  if (category !== 'secret') return trimmed;
  // Redact middle of potential secrets so we never persist raw sensitive credentials in findings!
  return trimmed.replace(/(['"`])([A-Za-z0-9+/=_\-!@#$%^&*:/.]{12,})(['"`])/g, (_m, q1, val, q2) => {
    const head = val.slice(0, 4);
    const tail = val.slice(-3);
    return `${q1}${head}***REDACTED***${tail}${q2}`;
  });
}

export function extractDependencies(files: ScannedFileInput[]): DependencyPackageInfo[] {
  const deps: DependencyPackageInfo[] = [];

  for (const file of files) {
    const lower = file.path.toLowerCase();
    if (lower.endsWith('package.json')) {
      try {
        const parsed = JSON.parse(file.content) as {
          dependencies?: Record<string, string>;
          devDependencies?: Record<string, string>;
        };
        const lines = file.content.split('\n');
        const allGroups = [parsed.dependencies, parsed.devDependencies];
        for (const group of allGroups) {
          if (!group || typeof group !== 'object') continue;
          for (const [pkg, rawVer] of Object.entries(group)) {
            if (typeof rawVer !== 'string') continue;
            const cleanVer = rawVer.replace(/^[\^~>=<\s]+/, '').split(' ')[0];
            if (!/^\d+\.\d+\.\d+/.test(cleanVer)) continue;
            const lineIdx = lines.findIndex((l) => l.includes(`"${pkg}"`));
            deps.push({
              name: pkg,
              version: cleanVer,
              ecosystem: 'npm',
              filePath: file.path,
              lineNumber: lineIdx >= 0 ? lineIdx + 1 : 1,
            });
          }
        }
      } catch {
        // Ignore malformed package.json
      }
    } else if (lower.endsWith('requirements.txt')) {
      const lines = file.content.split('\n');
      lines.forEach((line, idx) => {
        const match = line.trim().match(/^([a-zA-Z0-9._-]+)==([0-9]+\.[0-9]+(\.[0-9]+)?)/);
        if (match) {
          deps.push({
            name: match[1],
            version: match[2],
            ecosystem: 'PyPI',
            filePath: file.path,
            lineNumber: idx + 1,
          });
        }
      });
    }
  }

  return deps.slice(0, 80);
}

interface OsvQueryResult {
  vulns?: Array<{
    id: string;
    summary?: string;
    details?: string;
    severity?: Array<{ type: string; score: string }>;
    aliases?: string[];
  }>;
}

async function queryOsvBatch(deps: DependencyPackageInfo[]): Promise<{
  findings: DetectedFinding[];
  status: 'completed' | 'upstream_unavailable';
  note?: string;
}> {
  if (deps.length === 0) {
    return { findings: [], status: 'completed' };
  }

  try {
    const resp = await fetch('https://api.osv.dev/v1/querybatch', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        queries: deps.map((d) => ({
          package: { name: d.name, ecosystem: d.ecosystem },
          version: d.version,
        })),
      }),
      signal: AbortSignal.timeout(10000),
    });

    if (!resp.ok) {
      return {
        findings: [],
        status: 'upstream_unavailable',
        note: `OSV vulnerability database returned HTTP ${resp.status}.`,
      };
    }

    const data = (await resp.json()) as { results?: OsvQueryResult[] };
    const results = data.results || [];
    const findings: DetectedFinding[] = [];

    results.forEach((entry, idx) => {
      const pkg = deps[idx];
      if (!pkg || !entry.vulns || entry.vulns.length === 0) return;
      const topVulns = entry.vulns.slice(0, 3);
      for (const vuln of topVulns) {
        const alias = vuln.aliases?.find((a) => a.startsWith('CVE-')) || vuln.id;
        const severityText = vuln.severity?.[0]?.score || '';
        let severity: FindingSeverity = 'medium';
        if (/critical/i.test(vuln.summary || '') || /CVSS:3.*\/AV:N.*\/C:H\/I:H\/A:H/i.test(severityText)) {
          severity = 'critical';
        } else if (/high|remote code|injection|bypass|arbitrary/i.test(vuln.summary || '')) {
          severity = 'high';
        }

        findings.push({
          category: 'dependency',
          severity,
          title: `Vulnerable Dependency: ${pkg.name}@${pkg.version} (${alias})`,
          ruleId: `DEP-${vuln.id}`,
          cwe: alias,
          filePath: pkg.filePath,
          lineNumber: pkg.lineNumber,
          snippet: `"${pkg.name}": "${pkg.version}"`,
          description: vuln.summary || vuln.details?.slice(0, 300) || `Known advisory ${vuln.id} affects ${pkg.name}@${pkg.version}.`,
          remediation: `Upgrade ${pkg.name} to a patched release and verify compatibility with automated regression tests.`,
        });
      }
    });

    return { findings, status: 'completed' };
  } catch (err) {
    return {
      findings: [],
      status: 'upstream_unavailable',
      note: err instanceof Error ? err.message : 'Unable to reach OSV advisory database.',
    };
  }
}

export function scanFilesSynchronously(files: ScannedFileInput[]): {
  findings: DetectedFinding[];
  filesAnalyzed: number;
  linesAnalyzed: number;
} {
  const findings: DetectedFinding[] = [];
  let filesAnalyzed = 0;
  let linesAnalyzed = 0;

  for (const file of files) {
    if (DOC_OR_TEST_IGNORE.test(file.path)) continue;
    if (!CODE_FILE_EXTS.test(file.path) && !file.path.endsWith('Dockerfile')) continue;

    filesAnalyzed += 1;
    const lines = file.content.split('\n');
    linesAnalyzed += lines.length;

    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      if (!line || line.length > 2000) continue;

      for (const rule of STATIC_RULES) {
        if (rule.fileFilter && !rule.fileFilter(file.path)) continue;
        if (rule.lineFilter && !rule.lineFilter(line)) continue;
        if (rule.regex.test(line)) {
          findings.push({
            category: rule.category,
            severity: rule.severity,
            title: rule.title,
            ruleId: rule.ruleId,
            cwe: rule.cwe,
            filePath: file.path,
            lineNumber: i + 1,
            snippet: redactSnippet(line, rule.category),
            description: rule.description,
            remediation: rule.remediation,
          });
        }
      }
    }
  }

  return { findings, filesAnalyzed, linesAnalyzed };
}

export async function runFullSecurityScan(
  files: ScannedFileInput[],
  options: { checkDependencies?: boolean } = { checkDependencies: true },
): Promise<ScanExecutionResult> {
  const started = Date.now();
  const staticResult = scanFilesSynchronously(files);
  const allFindings = [...staticResult.findings];

  const deps = options.checkDependencies ? extractDependencies(files) : [];
  let dependencyAuditStatus: ScanExecutionResult['dependencyAuditStatus'] =
    deps.length > 0 ? 'completed' : 'no_manifests';
  let dependencyAuditNote: string | undefined;

  if (options.checkDependencies && deps.length > 0) {
    const depResult = await queryOsvBatch(deps);
    allFindings.push(...depResult.findings);
    dependencyAuditStatus = depResult.status;
    dependencyAuditNote = depResult.note;
  }

  const counts = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    secret: 0,
    dependency: 0,
    permission: 0,
  };

  for (const f of allFindings) {
    counts[f.severity] += 1;
    if (f.category === 'secret') counts.secret += 1;
    if (f.category === 'dependency') counts.dependency += 1;
    if (f.category === 'permission') counts.permission += 1;
  }

  const deploymentGatePassed =
    counts.critical === 0 &&
    counts.secret === 0 &&
    allFindings.filter((f) => f.category === 'permission' && (f.severity === 'critical' || f.severity === 'high')).length === 0;

  return {
    filesAnalyzed: staticResult.filesAnalyzed,
    linesAnalyzed: staticResult.linesAnalyzed,
    durationMs: Math.max(1, Date.now() - started),
    findings: allFindings.slice(0, 150),
    dependenciesChecked: deps.length,
    dependencyAuditStatus,
    dependencyAuditNote,
    counts,
    deploymentGatePassed,
  };
}

export interface PatchVerificationResult {
  passed: boolean;
  targetRuleCleared: boolean;
  newFindingsIntroduced: DetectedFinding[];
  syntaxSanityPassed: boolean;
  checks: Array<{ name: string; passed: boolean; detail: string }>;
}

export function verifyPatchDeterministic(params: {
  filePath: string;
  originalCode: string;
  patchedCode: string;
  targetRuleId: string;
}): PatchVerificationResult {
  const originalScan = scanFilesSynchronously([{ path: params.filePath, content: params.originalCode }]);
  const patchedScan = scanFilesSynchronously([{ path: params.filePath, content: params.patchedCode }]);

  const originalTargetCount = originalScan.findings.filter((f) => f.ruleId === params.targetRuleId).length;
  const patchedTargetCount = patchedScan.findings.filter((f) => f.ruleId === params.targetRuleId).length;
  const targetRuleCleared =
    originalTargetCount > 0 ? patchedTargetCount < originalTargetCount : patchedTargetCount === 0;

  const originalKeys = new Set(originalScan.findings.map((f) => `${f.ruleId}:${f.snippet}`));
  const newFindingsIntroduced = patchedScan.findings.filter(
    (f) => !originalKeys.has(`${f.ruleId}:${f.snippet}`),
  );

  // Structural bracket/JSON sanity check (no code execution!)
  let syntaxSanityPassed = params.patchedCode.trim().length > 0;
  if (params.filePath.toLowerCase().endsWith('.json')) {
    try {
      JSON.parse(params.patchedCode);
    } catch {
      syntaxSanityPassed = false;
    }
  } else {
    const balance = { paren: 0, brace: 0, bracket: 0 };
    let inSingle = false;
    let inDouble = false;
    let inTemplate = false;
    for (let i = 0; i < params.patchedCode.length; i += 1) {
      const ch = params.patchedCode[i];
      const prev = i > 0 ? params.patchedCode[i - 1] : '';
      if (prev === '\\') continue;
      if (ch === "'" && !inDouble && !inTemplate) inSingle = !inSingle;
      else if (ch === '"' && !inSingle && !inTemplate) inDouble = !inDouble;
      else if (ch === '`' && !inSingle && !inDouble) inTemplate = !inTemplate;
      else if (!inSingle && !inDouble && !inTemplate) {
        if (ch === '(') balance.paren += 1;
        else if (ch === ')') balance.paren -= 1;
        else if (ch === '{') balance.brace += 1;
        else if (ch === '}') balance.brace -= 1;
        else if (ch === '[') balance.bracket += 1;
        else if (ch === ']') balance.bracket -= 1;
      }
    }
    if (balance.paren !== 0 || balance.brace !== 0 || balance.bracket !== 0) {
      syntaxSanityPassed = false;
    }
  }

  const noRegressions = newFindingsIntroduced.length === 0;
  const passed = targetRuleCleared && noRegressions && syntaxSanityPassed;

  return {
    passed,
    targetRuleCleared,
    newFindingsIntroduced,
    syntaxSanityPassed,
    checks: [
      {
        name: 'Target Vulnerability Elimination',
        passed: targetRuleCleared,
        detail: targetRuleCleared
          ? `Rule ${params.targetRuleId} instances reduced from ${originalTargetCount} to ${patchedTargetCount}.`
          : `Rule ${params.targetRuleId} is still present (${patchedTargetCount} instance(s)).`,
      },
      {
        name: 'Zero Regression & Secret Check',
        passed: noRegressions,
        detail: noRegressions
          ? 'No new vulnerabilities, secrets, or permission issues introduced.'
          : `${newFindingsIntroduced.length} new issue(s) detected in patched output.`,
      },
      {
        name: 'Structural Syntax Balance',
        passed: syntaxSanityPassed,
        detail: syntaxSanityPassed
          ? 'Patched file passed delimiter and structural sanity verification.'
          : 'Unbalanced delimiters or invalid JSON detected in patched code.',
      },
    ],
  };
}
