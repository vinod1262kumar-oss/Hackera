import { describe, expect, it } from 'vitest';
import {
  consumeOAuthState,
  createOAuthState,
  isAllowedRequestOrigin,
} from '../server/oauthHelpers.ts';
import {
  extractDependencies,
  scanFilesSynchronously,
  verifyPatchDeterministic,
} from '../server/scanners.ts';
import {
  decryptSecret,
  encryptSecret,
  parseGitHubRepoInput,
  validateBranchName,
  validateRepoFilePath,
} from '../server/security.ts';

describe('HACKERA Security & Scanner Engine', () => {
  it('detects SQL injection, command injection, XSS, and permission flaws accurately', () => {
    const { findings, filesAnalyzed } = scanFilesSynchronously([
      {
        path: 'src/api/vulnerable.ts',
        content: [
          'const rows = await db.query(`SELECT * FROM users WHERE id = ${req.params.id}`);',
          'execSync(`ls ${req.query.dir}`);',
          'element.innerHTML = userInput;',
          'res.cookie("sid", token, { httpOnly: false });',
        ].join('\n'),
      },
    ]);

    expect(filesAnalyzed).toBe(1);
    const ruleIds = findings.map((f) => f.ruleId);
    expect(ruleIds).toContain('SEC-SQLI-001');
    expect(ruleIds).toContain('SEC-CMDI-001');
    expect(ruleIds).toContain('SEC-XSS-001');
    expect(ruleIds).toContain('PERM-COOKIE-001');
  });

  it('detects and redacts exposed secrets so raw tokens are never stored', () => {
    const fakeStripeKey = ['sk', 'live', '99887766554433221100aabb'].join('_');
    const { findings } = scanFilesSynchronously([
      {
        path: 'src/config.ts',
        content: `export const STRIPE_KEY = "${fakeStripeKey}";`,
      },
    ]);

    expect(findings.length).toBeGreaterThanOrEqual(1);
    const secretFinding = findings.find((f) => f.category === 'secret');
    expect(secretFinding).toBeDefined();
    expect(secretFinding?.snippet).toContain('REDACTED');
    expect(secretFinding?.snippet).not.toContain(fakeStripeKey);
  });

  it('verifies valid patches and catches regressions or syntax corruption', () => {
    const originalCode = 'const q = await db.query(`SELECT * FROM users WHERE id = ${req.params.id}`);';
    const fixedCode = 'const q = await db.query("SELECT * FROM users WHERE id = $1", [req.params.id]);';

    const passResult = verifyPatchDeterministic({
      filePath: 'src/users.ts',
      originalCode,
      patchedCode: fixedCode,
      targetRuleId: 'SEC-SQLI-001',
    });
    expect(passResult.passed).toBe(true);
    expect(passResult.targetRuleCleared).toBe(true);

    const regressionCode = 'const q = eval(req.body.expr);';
    const failResult = verifyPatchDeterministic({
      filePath: 'src/users.ts',
      originalCode,
      patchedCode: regressionCode,
      targetRuleId: 'SEC-SQLI-001',
    });
    expect(failResult.passed).toBe(false);
    expect(failResult.newFindingsIntroduced.length).toBeGreaterThan(0);

    const brokenSyntax = 'const q = await db.query("SELECT 1"';
    const syntaxFail = verifyPatchDeterministic({
      filePath: 'src/users.ts',
      originalCode,
      patchedCode: brokenSyntax,
      targetRuleId: 'SEC-SQLI-001',
    });
    expect(syntaxFail.passed).toBe(false);
    expect(syntaxFail.syntaxSanityPassed).toBe(false);
  });

  it('extracts npm and PyPI dependencies from manifests', () => {
    const deps = extractDependencies([
      {
        path: 'package.json',
        content: JSON.stringify({
          dependencies: { express: '^4.21.2', lodash: '~4.17.21' },
        }),
      },
      {
        path: 'requirements.txt',
        content: 'fastapi==0.110.0\nuvicorn==0.29.0\n',
      },
    ]);

    expect(deps).toHaveLength(4);
    expect(deps.map((d) => `${d.ecosystem}:${d.name}@${d.version}`)).toEqual([
      'npm:express@4.21.2',
      'npm:lodash@4.17.21',
      'PyPI:fastapi@0.110.0',
      'PyPI:uvicorn@0.29.0',
    ]);
  });

  it('enforces strict SSRF and path traversal protections on repository inputs', () => {
    expect(parseGitHubRepoInput('expressjs/express')).toEqual({ owner: 'expressjs', repo: 'express' });
    expect(parseGitHubRepoInput('https://github.com/vercel/next.js')).toEqual({ owner: 'vercel', repo: 'next.js' });

    expect(() => parseGitHubRepoInput('http://127.0.0.1:8080/a/b')).toThrow();
    expect(() => parseGitHubRepoInput('https://169.254.169.254/latest/meta-data')).toThrow();
    expect(() => parseGitHubRepoInput('../etc/passwd')).toThrow();
    expect(() => validateBranchName('main/../secret')).toThrow();
    expect(() => validateRepoFilePath('../../.env')).toThrow();
  });

  it('encrypts secrets with AES-256-GCM and binds single-use OAuth states to nonces', () => {
    const token = 'gho_example_secret_token_value';
    const encrypted = encryptSecret(token);
    expect(encrypted).not.toContain(token);
    expect(decryptSecret(encrypted)).toBe(token);

    const { state, nonce } = createOAuthState('read:user public_repo');
    expect(consumeOAuthState(state, 'wrong_nonce')).toEqual({ valid: false });
    // Single-use: already consumed above
    expect(consumeOAuthState(state, nonce)).toEqual({ valid: false });

    const second = createOAuthState('read:user public_repo');
    expect(consumeOAuthState(second.state, second.nonce)).toEqual({
      valid: true,
      scope: 'read:user public_repo',
    });
    // Replay must fail
    expect(consumeOAuthState(second.state, second.nonce)).toEqual({ valid: false });
  });

  it('validates exact Origin header against APP_URL', () => {
    process.env['APP_URL'] = 'https://hackera.example.run.app';
    expect(isAllowedRequestOrigin('https://hackera.example.run.app')).toBe(true);
    expect(isAllowedRequestOrigin('https://evil.run.app')).toBe(false);
    expect(isAllowedRequestOrigin(undefined)).toBe(false);
  });
});
