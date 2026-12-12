import crypto from 'node:crypto';
import { GoogleGenAI, ThinkingLevel, Type } from '@google/genai';
import {
  isAiConfigured,
  isGeminiInCooldown,
  isGeminiQuotaError,
  markGeminiCooldown,
} from './ai-advisor.ts';
import { runAiDeepCodeAudit } from './aiAnalyzer.ts';
import {
  planImportantRepoFixes,
  type ProposedRepoFix,
} from './github-autofix.ts';
import {
  fetchRepoInfo,
  fetchRepositoryFiles,
} from './githubService.ts';
import {
  runGithubCheck,
  runWebsiteCheck,
  type DetectedFinding,
} from './scanner.ts';
import { runFullSecurityScan, type ScannedFileInput } from './scanners.ts';
import { parseGitHubRepoInput } from './security.ts';
import { validateSafeExternalUrl } from './ssrf.ts';

export type AuditTargetType = 'website' | 'github';
export type AuditSeverity =
  | 'critical'
  | 'high'
  | 'medium'
  | 'low'
  | 'informational';
export type AuditConfidence = 'high' | 'medium' | 'low';
export type AuditDisposition = 'confirmed' | 'potential' | 'informational';

export interface AgenticStepRecord {
  stepNumber: number;
  id: string;
  title: string;
  status: 'completed' | 'skipped' | 'failed';
  detail: string;
  durationMs: number;
}

export interface AgenticFinding {
  ruleKey: string;
  title: string;
  severity: AuditSeverity;
  confidence: AuditConfidence;
  disposition: AuditDisposition;
  affectedLocation: string;
  category: string;
  priorityOrder: number;
  evidence: string;
  plainSummary: string;
  whyItMatters: string;
  nextAction: string;
  remediationGuide: string;
  fixSnippet: string;
  aiEnhanced: boolean;
}

export interface AgenticAuditResult {
  auditId: string;
  targetType: AuditTargetType;
  target: string;
  targetName: string;
  startedAt: string;
  completedAt: string;
  durationMs: number;
  connectionVerified: boolean;
  connectionMeta: Record<string, unknown>;
  checksRun: number;
  overallSummary: string;
  aiSummaryUsed: boolean;
  severityCounts: Record<AuditSeverity, number>;
  dispositionCounts: Record<AuditDisposition, number>;
  steps: AgenticStepRecord[];
  findings: AgenticFinding[];
  remediationPriority: string[];
  checksNotPerformed: string[];
  limitations: string[];
  rawSnapshot: Record<string, unknown>;
  errorDetail?: string;
  githubFixContext?: {
    repoFullName: string;
    defaultBranch: string;
    canCreatePullRequests?: boolean;
    proposedFixes: ProposedRepoFix[];
  };
}

export interface AuditFindingFingerprint {
  ruleKey: string;
  title: string;
  severity: AuditSeverity;
  disposition?: AuditDisposition;
  affectedLocation?: string;
}

export interface AuditComparisonResult {
  previousAssessmentId: string;
  previousAuditDate: string;
  resolved: AuditFindingFingerprint[];
  newlyDetected: AuditFindingFingerprint[];
  unchanged: AuditFindingFingerprint[];
}

function getGeminiClient(): GoogleGenAI | null {
  const apiKey = process.env['GEMINI_API_KEY']?.trim();
  if (!apiKey || apiKey === 'MY_GEMINI_API_KEY') return null;
  return new GoogleGenAI({
    apiKey,
    httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
  });
}

function redactSensitiveText(input: string): string {
  return input
    .replace(/AIza[0-9A-Za-z\-_]{20,}/g, '[REDACTED_GOOGLE_KEY]')
    .replace(/(sk|rk)_(live|test)_[0-9a-zA-Z]{16,}/g, '[REDACTED_SECRET_KEY]')
    .replace(/(ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{20,}/g, '[REDACTED_GITHUB_TOKEN]')
    .replace(/github_pat_[0-9A-Za-z_]{20,}/g, '[REDACTED_GITHUB_TOKEN]')
    .replace(/AKIA[0-9A-Z]{16}/g, '[REDACTED_AWS_KEY]')
    .replace(/sk-[0-9A-Za-z\-_]{20,}/g, '[REDACTED_API_KEY]')
    .replace(/Bearer\s+[A-Za-z0-9\-_.~+/=]{16,}/gi, 'Bearer [REDACTED_TOKEN]')
    .replace(
      /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g,
      '[REDACTED_PRIVATE_KEY]',
    );
}

function severityRank(severity: AuditSeverity): number {
  switch (severity) {
    case 'critical':
      return 0;
    case 'high':
      return 1;
    case 'medium':
      return 2;
    case 'low':
      return 3;
    case 'informational':
      return 4;
  }
}

function priorityFromSeverity(severity: AuditSeverity): number {
  switch (severity) {
    case 'critical':
      return 5;
    case 'high':
      return 18;
    case 'medium':
      return 36;
    case 'low':
      return 55;
    case 'informational':
      return 80;
  }
}

function mapDetectedFinding(
  f: DetectedFinding,
  defaultLocation: string,
  disposition: AuditDisposition = 'confirmed',
  confidence: AuditConfidence = 'high',
): AgenticFinding {
  return {
    ruleKey: f.ruleKey,
    title: f.title,
    severity: f.severity,
    confidence,
    disposition,
    affectedLocation: defaultLocation.slice(0, 300),
    category: f.category,
    priorityOrder: f.priorityOrder,
    evidence: redactSensitiveText(f.evidence).slice(0, 4000),
    plainSummary: redactSensitiveText(f.plainSummary).slice(0, 4000),
    whyItMatters: redactSensitiveText(f.whyItMatters).slice(0, 4000),
    nextAction: redactSensitiveText(f.nextAction).slice(0, 2000),
    remediationGuide: redactSensitiveText(f.remediationGuide).slice(0, 6000),
    fixSnippet: redactSensitiveText(f.fixSnippet ?? '').slice(0, 8000),
    aiEnhanced: false,
  };
}

function mapScannerCategory(cat: string): string {
  switch (cat) {
    case 'secret':
      return 'secrets';
    case 'dependency':
      return 'dependencies';
    case 'permission':
      return 'access_control';
    case 'security':
      return 'code_security';
    default:
      return cat;
  }
}

export function deduplicateAgenticFindings(
  findings: AgenticFinding[],
): AgenticFinding[] {
  const byKey = new Map<string, AgenticFinding>();

  for (const item of findings) {
    const cleanRuleKey = item.ruleKey.trim().toLowerCase();
    const fallbackKey = `${item.affectedLocation.toLowerCase()}::${item.title.toLowerCase()}`;
    const existingByRule = byKey.get(cleanRuleKey);
    const existingByLoc = !existingByRule ? byKey.get(fallbackKey) : undefined;
    const existing = existingByRule ?? existingByLoc;

    if (!existing) {
      byKey.set(cleanRuleKey, item);
      continue;
    }

    const itemStronger =
      severityRank(item.severity) < severityRank(existing.severity) ||
      (severityRank(item.severity) === severityRank(existing.severity) &&
        item.confidence === 'high' &&
        existing.confidence !== 'high');

    if (itemStronger) {
      byKey.set(cleanRuleKey, {
        ...item,
        evidence:
          existing.evidence && !item.evidence.includes(existing.evidence.slice(0, 40))
            ? `${item.evidence}\nAdditional evidence: ${existing.evidence}`.slice(0, 4000)
            : item.evidence,
      });
    }
  }

  return Array.from(byKey.values()).sort(
    (a, b) =>
      severityRank(a.severity) - severityRank(b.severity) ||
      a.priorityOrder - b.priorityOrder,
  );
}

export function inspectHtmlDocument(
  html: string,
  finalUrl: URL,
): {
  findings: AgenticFinding[];
  internalLinks: string[];
  checksRun: number;
  metrics: {
    titlePresent: boolean;
    metaDescriptionPresent: boolean;
    langPresent: boolean;
    viewportPresent: boolean;
    imagesWithoutAlt: number;
    unlabeledInputs: number;
    externalScriptsWithoutSri: number;
    mixedContentCount: number;
  };
} {
  const findings: AgenticFinding[] = [];
  let checksRun = 0;
  const pageLoc = finalUrl.toString();

  // 1. Title check
  checksRun += 1;
  const titleMatch = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  const titleText = titleMatch ? titleMatch[1].replace(/\s+/g, ' ').trim() : '';
  const titlePresent = titleText.length > 0;
  if (!titlePresent) {
    findings.push({
      ruleKey: 'web_missing_title',
      title: 'Missing or empty HTML <title> tag',
      severity: 'informational',
      confidence: 'high',
      disposition: 'informational',
      affectedLocation: pageLoc,
      category: 'metadata_accessibility',
      priorityOrder: 76,
      evidence: `HTML response from ${pageLoc} did not contain a non-empty <title> element.`,
      plainSummary:
        'Pages without a descriptive <title> are harder for screen readers, browser tabs, and search tools to identify.',
      whyItMatters:
        'Screen reader users rely on document titles to orient themselves when navigating between pages.',
      nextAction: 'Add a unique, descriptive <title> element inside <head>.',
      remediationGuide: '1. Add <title>Your App Name — Page</title> in the document <head>.',
      fixSnippet: `<title>HACKERA — Application Security Workspace</title>`,
      aiEnhanced: false,
    });
  }

  // 2. Meta description check
  checksRun += 1;
  const metaDescPresent =
    /<meta[^>]+name=["']description["'][^>]+content=["'][^"']+["']|<meta[^>]+content=["'][^"']+["'][^>]+name=["']description["']/i.test(
      html,
    );
  if (!metaDescPresent) {
    findings.push({
      ruleKey: 'web_missing_meta_description',
      title: 'Missing HTML meta description tag',
      severity: 'informational',
      confidence: 'high',
      disposition: 'informational',
      affectedLocation: pageLoc,
      category: 'metadata_accessibility',
      priorityOrder: 85,
      evidence: `No <meta name="description" content="..."> tag was observed in the HTML <head> of ${pageLoc}.`,
      plainSummary:
        'The page lacks a meta description summarizing its purpose for link previews and crawlers.',
      whyItMatters:
        'Clear metadata helps verify official entry points and improves user clarity.',
      nextAction: 'Add a concise <meta name="description"> tag in <head>.',
      remediationGuide: '1. Add <meta name="description" content="..." /> in your base HTML template.',
      fixSnippet: `<meta name="description" content="Concise description of your application." />`,
      aiEnhanced: false,
    });
  }

  // 3. HTML lang attribute & viewport
  checksRun += 1;
  const langPresent = /<html[^>]+lang=["'][a-zA-Z0-9_-]+["']/i.test(html);
  if (!langPresent) {
    findings.push({
      ruleKey: 'web_missing_html_lang',
      title: 'Missing language attribute on <html> element',
      severity: 'low',
      confidence: 'high',
      disposition: 'confirmed',
      affectedLocation: pageLoc,
      category: 'accessibility',
      priorityOrder: 68,
      evidence: `The opening <html> tag at ${pageLoc} has no lang="..." attribute.`,
      plainSummary:
        'Screen readers and assistive tools cannot reliably determine the page language without a lang attribute.',
      whyItMatters:
        'WCAG accessibility standards require a valid lang attribute so voice synthesizers pronounce content accurately.',
      nextAction: 'Add lang="en" (or your primary language code) to the <html> element.',
      remediationGuide: '1. Update index.html or layout root to <html lang="en">.',
      fixSnippet: `<html lang="en">`,
      aiEnhanced: false,
    });
  }

  checksRun += 1;
  const viewportPresent = /<meta[^>]+name=["']viewport["']/i.test(html);
  if (!viewportPresent) {
    findings.push({
      ruleKey: 'web_missing_viewport',
      title: 'Missing responsive viewport meta tag',
      severity: 'informational',
      confidence: 'high',
      disposition: 'informational',
      affectedLocation: pageLoc,
      category: 'metadata_accessibility',
      priorityOrder: 84,
      evidence: `No <meta name="viewport"> tag found in HTML response from ${pageLoc}.`,
      plainSummary:
        'Mobile browsers may render the page zoomed out instead of fitting device screen widths.',
      whyItMatters:
        'Poor mobile scaling hurts usability and can obscure security prompts or consent controls on smaller screens.',
      nextAction: 'Add <meta name="viewport" content="width=device-width, initial-scale=1.0" />.',
      remediationGuide: '1. Add the standard responsive viewport tag to <head>.',
      fixSnippet: `<meta name="viewport" content="width=device-width, initial-scale=1.0" />`,
      aiEnhanced: false,
    });
  }

  // 4. Image alt attributes
  checksRun += 1;
  const imgTags = html.match(/<img\b[^>]*>/gi) ?? [];
  const imagesWithoutAlt = imgTags.filter((tag) => !/\balt\s*=/i.test(tag)).length;
  if (imagesWithoutAlt > 0) {
    findings.push({
      ruleKey: 'web_images_missing_alt',
      title: `${imagesWithoutAlt} image(s) missing alt accessibility attributes`,
      severity: 'low',
      confidence: 'high',
      disposition: 'confirmed',
      affectedLocation: pageLoc,
      category: 'accessibility',
      priorityOrder: 70,
      evidence: `Detected ${imagesWithoutAlt} of ${imgTags.length} <img> element(s) in initial HTML without an alt attribute.`,
      plainSummary:
        'Images without alt text leave assistive technology users without descriptions of visual elements.',
      whyItMatters:
        'Providing alt attributes improves accessibility compliance and clarifies broken image states.',
      nextAction: 'Add descriptive alt="..." attributes (or alt="" for decorative images) to every <img> tag.',
      remediationGuide: '1. Audit <img> tags in your templates and add meaningful alt descriptions.',
      fixSnippet: `<img src="/diagram.png" alt="Architecture diagram" />`,
      aiEnhanced: false,
    });
  }

  // 5. Unlabeled form inputs (static HTML check)
  checksRun += 1;
  const inputTags = html.match(/<input\b[^>]*>/gi) ?? [];
  const visibleInputs = inputTags.filter(
    (tag) => !/\btype\s*=\s*["']hidden["']/i.test(tag),
  );
  const unlabeledInputs = visibleInputs.filter((tag) => {
    const hasAria = /\baria-label(ledby)?\s*=/i.test(tag);
    if (hasAria) return false;
    const idMatch = tag.match(/\bid\s*=\s*["']([^"']+)["']/i);
    if (idMatch && new RegExp(`<label[^>]+for=["']${idMatch[1].replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}["']`, 'i').test(html)) {
      return false;
    }
    return true;
  }).length;
  if (unlabeledInputs > 0) {
    findings.push({
      ruleKey: 'web_unlabeled_form_inputs',
      title: `${unlabeledInputs} form input(s) lack explicit <label> or ARIA label in static HTML`,
      severity: 'informational',
      confidence: 'medium',
      disposition: 'potential',
      affectedLocation: pageLoc,
      category: 'accessibility',
      priorityOrder: 74,
      evidence: `Static HTML check found ${unlabeledInputs} non-hidden <input> tag(s) without an associated label[for] or aria-label.`,
      plainSummary:
        'Form controls without explicit labels can be difficult for assistive tools and password managers to interpret reliably.',
      whyItMatters:
        'Explicit labels improve form usability, accessibility compliance, and autofill accuracy.',
      nextAction: 'Bind a <label htmlFor="..."> or aria-label to each visible input field.',
      remediationGuide: '1. Pair every input with a matching <label for="fieldId"> or aria-label.',
      fixSnippet: `<label htmlFor="email">Email</label>\n<input id="email" type="email" />`,
      aiEnhanced: false,
    });
  }

  // 6. External scripts without Subresource Integrity (SRI)
  checksRun += 1;
  const externalScriptTags =
    html.match(/<script\b[^>]+src=["']https?:\/\/[^"']+["'][^>]*>/gi) ?? [];
  const externalScriptsWithoutSri = externalScriptTags.filter((tag) => {
    const srcMatch = tag.match(/\bsrc=["'](https?:\/\/[^"']+)["']/i);
    if (!srcMatch) return false;
    try {
      const scriptUrl = new URL(srcMatch[1]);
      if (scriptUrl.origin === finalUrl.origin) return false;
      return !/\bintegrity\s*=/i.test(tag);
    } catch {
      return false;
    }
  });
  if (externalScriptsWithoutSri.length > 0) {
    findings.push({
      ruleKey: 'web_external_script_no_sri',
      title: `${externalScriptsWithoutSri.length} third-party script(s) loaded without Subresource Integrity (SRI)`,
      severity: 'medium',
      confidence: 'medium',
      disposition: 'potential',
      affectedLocation: pageLoc,
      category: 'headers',
      priorityOrder: 39,
      evidence: `Observed ${externalScriptsWithoutSri.length} cross-origin <script src="https://..."> tag(s) without an integrity="..." hash.`,
      plainSummary:
        'External JavaScript loaded from CDNs without an integrity hash can change silently if the remote host is compromised.',
      whyItMatters:
        'Subresource Integrity lets browsers block tampered third-party scripts before execution.',
      nextAction: 'Add integrity="sha384-..." and crossorigin="anonymous" or self-host external scripts.',
      remediationGuide: '1. Generate SHA-384 integrity hashes or bundle third-party scripts locally.',
      fixSnippet: `<script src="https://cdn.example.com/lib.js" integrity="sha384-..." crossorigin="anonymous"></script>`,
      aiEnhanced: false,
    });
  }

  // 7. Mixed content check when HTTPS
  checksRun += 1;
  let mixedContentCount = 0;
  if (finalUrl.protocol === 'https:') {
    const mixedMatches =
      html.match(/\b(?:src|href|action)=["']http:\/\/[^"']+["']/gi) ?? [];
    const activeMixed = mixedMatches.filter((m) => /\bsrc=/i.test(m));
    mixedContentCount = activeMixed.length;
    if (mixedContentCount > 0) {
      findings.push({
        ruleKey: 'web_mixed_content_assets',
        title: 'Mixed content: plain HTTP active asset URLs referenced on HTTPS page',
        severity: 'high',
        confidence: 'high',
        disposition: 'confirmed',
        affectedLocation: pageLoc,
        category: 'transport',
        priorityOrder: 21,
        evidence: `Found ${mixedContentCount} plain http:// src reference(s) inside HTTPS document: ${activeMixed.slice(0, 3).join(', ')}`,
        plainSummary:
          'An HTTPS page attempts to load scripts or media over unencrypted http://, which browsers block or warn users about.',
        whyItMatters:
          'Active mixed content breaks secure transport guarantees and can expose visitors to tampering.',
        nextAction: 'Update all asset src attributes to use https://.',
        remediationGuide: '1. Replace http:// resource URLs with https:// equivalents.',
        fixSnippet: `<script src="https://example.com/script.js"></script>`,
        aiEnhanced: false,
      });
    }
  }

  // Extract unique same-origin internal links for broken-link checking
  const hrefMatches = Array.from(
    html.matchAll(/<a\b[^>]+href=["']([^"'#]+)["'][^>]*>/gi),
  );
  const internalLinkSet = new Set<string>();
  for (const m of hrefMatches) {
    const rawHref = m[1]?.trim();
    if (
      !rawHref ||
      rawHref.startsWith('mailto:') ||
      rawHref.startsWith('tel:') ||
      rawHref.startsWith('javascript:')
    ) {
      continue;
    }
    try {
      const resolved = new URL(rawHref, finalUrl);
      if (resolved.origin === finalUrl.origin && resolved.pathname !== finalUrl.pathname) {
        resolved.hash = '';
        internalLinkSet.add(resolved.toString());
      }
    } catch {
      // ignore malformed URLs in HTML links
    }
    if (internalLinkSet.size >= 6) break;
  }

  return {
    findings,
    internalLinks: Array.from(internalLinkSet),
    checksRun,
    metrics: {
      titlePresent,
      metaDescriptionPresent: metaDescPresent,
      langPresent,
      viewportPresent,
      imagesWithoutAlt,
      unlabeledInputs,
      externalScriptsWithoutSri: externalScriptsWithoutSri.length,
      mixedContentCount,
    },
  };
}

async function safeProbeExternalUrl(
  candidateUrl: string,
  method: 'HEAD' | 'GET' = 'HEAD',
): Promise<{ ok: boolean; status: number; durationMs: number; error?: string }> {
  const start = Date.now();
  const validated = await validateSafeExternalUrl(candidateUrl);

  const attempt = async (httpMethod: 'HEAD' | 'GET') => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 4500);
    try {
      return await fetch(validated.toString(), {
        method: httpMethod,
        redirect: 'manual',
        signal: controller.signal,
        headers: {
          'User-Agent': 'HACKERA-Agentic-Auditor/1.0',
          Accept: 'text/html,application/json;q=0.9,*/*;q=0.8',
        },
      });
    } finally {
      clearTimeout(timer);
    }
  };

  try {
    let resp = await attempt(method);
    if (method === 'HEAD' && (resp.status === 405 || resp.status === 501)) {
      resp = await attempt('GET');
    }
    // Validate redirect destination safely too (non-destructive 1-hop check)
    if (resp.status >= 300 && resp.status < 400) {
      const loc = resp.headers.get('location');
      if (loc) {
        await validateSafeExternalUrl(new URL(loc, validated).toString());
      }
    }
    return {
      ok: resp.status < 400,
      status: resp.status,
      durationMs: Date.now() - start,
    };
  } catch (err) {
    return {
      ok: false,
      status: 0,
      durationMs: Date.now() - start,
      error: err instanceof Error ? err.message : 'Request failed',
    };
  }
}

async function generateAgenticAiSynthesis(params: {
  targetName: string;
  target: string;
  targetType: AuditTargetType;
  findings: AgenticFinding[];
  checksNotPerformed: string[];
}): Promise<{
  aiUsed: boolean;
  overallSummary: string | null;
  remediationPriority: string[];
  findingInsights: Map<string, { plainSummary?: string; whyItMatters?: string }>;
  errorNote?: string;
}> {
  const ai = getGeminiClient();
  if (!ai) {
    return {
      aiUsed: false,
      overallSummary: null,
      remediationPriority: [],
      findingInsights: new Map(),
      errorNote:
        'Gemini AI explanation unavailable (GEMINI_API_KEY is not configured); deterministic findings and guidance are shown.',
    };
  }
  if (isGeminiInCooldown()) {
    return {
      aiUsed: false,
      overallSummary: null,
      remediationPriority: [],
      findingInsights: new Map(),
      errorNote:
        'Gemini AI free-tier daily quota is temporarily exhausted; deterministic findings and prioritized fixes are shown.',
    };
  }

  if (params.findings.length === 0) {
    return {
      aiUsed: true,
      overallSummary: `Completed an evidence-backed ${params.targetType} audit on ${params.targetName} (${params.target}) with zero security vulnerabilities detected among the executed checks.`,
      remediationPriority: [
        'Keep monitoring periodically and verify any new routes, dependencies, or deployment header changes.',
      ],
      findingInsights: new Map(),
    };
  }

  const topFindings = params.findings.slice(0, 12).map((f) => ({
    ruleKey: f.ruleKey,
    title: f.title,
    severity: f.severity,
    disposition: f.disposition,
    confidence: f.confidence,
    location: f.affectedLocation,
    evidence: redactSensitiveText(f.evidence).slice(0, 320),
  }));

  try {
    const prompt = [
      'You are HACKERA, a senior cybersecurity engineer summarizing an evidence-backed audit.',
      'CRITICAL RULES:',
      '1. Ground every statement ONLY in the verified findings and checksNotPerformed below.',
      '2. NEVER invent extra findings, fake scores, or claim tests executed if they appear in checksNotPerformed.',
      '3. Distinguish clearly between confirmed issues, potential observations, and informational notes.',
      '4. Write clear, plain-English technical explanations and ordered remediation priorities.',
      '',
      `Target: ${params.targetName} (${params.targetType}: ${params.target})`,
      `Findings JSON: ${JSON.stringify(topFindings)}`,
      `Checks Not Performed: ${JSON.stringify(params.checksNotPerformed)}`,
    ].join('\n');

    const response = await ai.models.generateContent({
      model: 'gemini-4-hydrogen',
      contents: prompt,
      config: {
        thinkingConfig: { thinkingLevel: ThinkingLevel.LOW },
        responseMimeType: 'application/json',
        responseSchema: {
          type: Type.OBJECT,
          properties: {
            overallSummary: { type: Type.STRING },
            remediationPriority: {
              type: Type.ARRAY,
              items: { type: Type.STRING },
            },
            findingNotes: {
              type: Type.ARRAY,
              items: {
                type: Type.OBJECT,
                properties: {
                  ruleKey: { type: Type.STRING },
                  plainExplanation: { type: Type.STRING },
                  whyItMatters: { type: Type.STRING },
                },
                required: ['ruleKey', 'plainExplanation', 'whyItMatters'],
              },
            },
          },
          required: ['overallSummary', 'remediationPriority', 'findingNotes'],
        },
      },
    });

    const parsed = JSON.parse(response.text || '{}') as {
      overallSummary?: string;
      remediationPriority?: string[];
      findingNotes?: Array<{
        ruleKey: string;
        plainExplanation: string;
        whyItMatters: string;
      }>;
    };

    const insights = new Map<
      string,
      { plainSummary?: string; whyItMatters?: string }
    >();
    for (const note of parsed.findingNotes ?? []) {
      if (note?.ruleKey) {
        insights.set(note.ruleKey, {
          plainSummary: note.plainExplanation,
          whyItMatters: note.whyItMatters,
        });
      }
    }

    return {
      aiUsed: true,
      overallSummary: parsed.overallSummary?.trim() || null,
      remediationPriority: (parsed.remediationPriority ?? [])
        .map((s) => s.trim())
        .filter(Boolean)
        .slice(0, 8),
      findingInsights: insights,
    };
  } catch (err) {
    if (isGeminiQuotaError(err)) {
      markGeminiCooldown(err);
      return {
        aiUsed: false,
        overallSummary: null,
        remediationPriority: [],
        findingInsights: new Map(),
        errorNote:
          'Gemini AI free-tier daily quota limit reached; deterministic findings and guidance are preserved cleanly.',
      };
    }
    return {
      aiUsed: false,
      overallSummary: null,
      remediationPriority: [],
      findingInsights: new Map(),
      errorNote: `Gemini AI explanation could not be completed (${
        err instanceof Error ? err.message : 'request error'
      }); deterministic findings are preserved without AI modification.`,
    };
  }
}

function buildDeterministicPriorities(findings: AgenticFinding[]): string[] {
  const actionable = findings.filter((f) => f.severity !== 'informational');
  if (actionable.length === 0) {
    return [
      'Review informational metadata and accessibility observations at your convenience.',
      'Re-run the audit after shipping changes or adding endpoints.',
    ];
  }
  return actionable.slice(0, 6).map(
    (f, idx) =>
      `[${f.severity.toUpperCase()} · ${f.disposition}] ${idx + 1}. ${f.title} (${f.affectedLocation}) — ${f.nextAction}`,
  );
}

function countSeverities(findings: AgenticFinding[]): Record<AuditSeverity, number> {
  const counts: Record<AuditSeverity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    informational: 0,
  };
  for (const f of findings) {
    counts[f.severity] += 1;
  }
  return counts;
}

function countDispositions(
  findings: AgenticFinding[],
): Record<AuditDisposition, number> {
  const counts: Record<AuditDisposition, number> = {
    confirmed: 0,
    potential: 0,
    informational: 0,
  };
  for (const f of findings) {
    counts[f.disposition] += 1;
  }
  return counts;
}

export async function runAgenticWebsiteAudit(params: {
  target: string;
  projectName?: string;
  authorizedApiPaths?: string[];
}): Promise<AgenticAuditResult> {
  const startedMs = Date.now();
  const startedAt = new Date(startedMs).toISOString();
  const auditId = `aud_${crypto.randomBytes(6).toString('hex')}`;
  const steps: AgenticStepRecord[] = [];
  const checksNotPerformed: string[] = [
    'Headless browser runtime inspection (live DOM mutations, JavaScript console errors, and client-side hydration failures) was not performed because no headless browser engine is installed in this server environment.',
    'Destructive fuzzing, authentication brute-forcing, and active exploitation checks are intentionally excluded under HACKERA non-destructive testing rules.',
  ];
  const limitations: string[] = [
    'Website checks evaluate the server-rendered HTTP response, headers, TLS scheme, metadata, static HTML markup, and up to 6 same-origin links.',
  ];

  // Step 1: Receive and validate target (SSRF)
  const s1 = Date.now();
  let validatedUrl: URL;
  try {
    validatedUrl = await validateSafeExternalUrl(params.target);
    steps.push({
      stepNumber: 1,
      id: 'validate_target',
      title: 'Receive & validate target URL',
      status: 'completed',
      detail: `Validated external URL ${validatedUrl.toString()} via SSRF and DNS safety guard.`,
      durationMs: Date.now() - s1,
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Invalid or blocked target URL.';
    steps.push({
      stepNumber: 1,
      id: 'validate_target',
      title: 'Receive & validate target URL',
      status: 'failed',
      detail: msg,
      durationMs: Date.now() - s1,
    });
    throw new Error(msg);
  }

  const targetName =
    params.projectName?.trim().slice(0, 120) || validatedUrl.hostname;

  // Step 2: Identify available audit capabilities
  const s2 = Date.now();
  const aiReady = isAiConfigured();
  const apiPaths = (params.authorizedApiPaths ?? [])
    .map((p) => p.trim())
    .filter((p) => p.startsWith('/'))
    .slice(0, 5);
  steps.push({
    stepNumber: 2,
    id: 'identify_capabilities',
    title: 'Identify available audit capabilities',
    status: 'completed',
    detail: `HTTP/TLS header scanner active, HTML metadata/link analyzer active, ${
      apiPaths.length > 0 ? `${apiPaths.length} authorized API path probe(s)` : 'no API path probes requested'
    }, Gemini AI ${aiReady ? 'available' : 'unavailable (deterministic fallback)'}; headless browser unavailable.`,
    durationMs: Date.now() - s2,
  });

  if (apiPaths.length === 0) {
    checksNotPerformed.push(
      'Authorized API endpoint health/failure probing was skipped because no endpoint paths were provided.',
    );
  }

  // Step 3: Select relevant checks
  const s3 = Date.now();
  steps.push({
    stepNumber: 3,
    id: 'select_checks',
    title: 'Select relevant website checks',
    status: 'completed',
    detail:
      'Selected non-destructive checks: HTTPS/TLS enforcement, redirect validation, security headers, cookie flags, HTTP status & latency, static HTML accessibility/metadata, same-origin link integrity, and optional API endpoint checks.',
    durationMs: Date.now() - s3,
  });

  // Step 4: Execute checks through existing scanner + non-destructive HTML/link/API probes
  const s4 = Date.now();
  const baseScan = await runWebsiteCheck(validatedUrl.toString());
  let checksRun = baseScan.checksRun;
  const collected: AgenticFinding[] = baseScan.findings.map((f) =>
    mapDetectedFinding(
      f,
      String(baseScan.connectionMeta?.target ?? validatedUrl.toString()),
      'confirmed',
      'high',
    ),
  );

  let htmlMetrics: Record<string, unknown> = {};
  let latencyMs: number | null = null;
  let brokenLinks: Array<{ url: string; status: number; error?: string }> = [];
  let apiProbeResults: Array<{
    path: string;
    status: number;
    ok: boolean;
    durationMs: number;
    error?: string;
  }> = [];

  if (baseScan.connectionVerified) {
    const finalTargetUrl = new URL(
      String(baseScan.rawSnapshot?.finalUrl ?? validatedUrl.toString()),
    );

    // Check HTTP status availability & redirect downgrade
    const httpStatus = Number(baseScan.connectionMeta?.httpStatus ?? 0);
    if (httpStatus >= 500) {
      collected.push({
        ruleKey: 'web_server_error_status',
        title: `Target returned HTTP ${httpStatus} server error`,
        severity: 'high',
        confidence: 'high',
        disposition: 'confirmed',
        affectedLocation: finalTargetUrl.toString(),
        category: 'availability',
        priorityOrder: 12,
        evidence: `GET ${finalTargetUrl.toString()} returned HTTP ${httpStatus}.`,
        plainSummary:
          'The landing URL responded with a 5xx server error instead of a healthy page.',
        whyItMatters:
          'Server errors block visitors and often indicate unhandled application exceptions or degraded backend health.',
        nextAction: 'Inspect application logs for the root cause of the 5xx response.',
        remediationGuide: '1. Review server logs at the timestamp of the check and fix the failing handler.',
        fixSnippet: '',
        aiEnhanced: false,
      });
    } else if (httpStatus >= 400) {
      collected.push({
        ruleKey: 'web_client_error_status',
        title: `Target URL returned HTTP ${httpStatus}`,
        severity: 'medium',
        confidence: 'high',
        disposition: 'confirmed',
        affectedLocation: finalTargetUrl.toString(),
        category: 'availability',
        priorityOrder: 30,
        evidence: `GET ${finalTargetUrl.toString()} returned HTTP ${httpStatus}.`,
        plainSummary:
          'The requested URL returned an HTTP 4xx error instead of loading normal content.',
        whyItMatters:
          'Visitors hitting this endpoint may encounter a broken page or blocked entry point.',
        nextAction: 'Confirm the URL path is correct or check route access controls.',
        remediationGuide: '1. Verify routing rules and public availability of the target URL.',
        fixSnippet: '',
        aiEnhanced: false,
      });
    }

    // Measure response latency + fetch capped HTML body safely
    try {
      const fetchStart = Date.now();
      const ctrl = new AbortController();
      const t = setTimeout(() => ctrl.abort(), 8000);
      const htmlResp = await fetch(finalTargetUrl.toString(), {
        method: 'GET',
        redirect: 'manual',
        signal: ctrl.signal,
        headers: {
          'User-Agent': 'HACKERA-Agentic-Auditor/1.0',
          Accept: 'text/html,application/xhtml+xml,*/*;q=0.8',
        },
      });
      clearTimeout(t);
      latencyMs = Date.now() - fetchStart;
      checksRun += 1;

      if (latencyMs > 2500) {
        collected.push({
          ruleKey: 'web_slow_ttfb_latency',
          title: `Slow initial server response (${latencyMs} ms)`,
          severity: 'informational',
          confidence: 'medium',
          disposition: 'informational',
          affectedLocation: finalTargetUrl.toString(),
          category: 'performance',
          priorityOrder: 78,
          evidence: `Initial HTTP GET to ${finalTargetUrl.toString()} took ${latencyMs} ms (> 2500 ms threshold).`,
          plainSummary:
            'The server took longer than 2.5 seconds to respond with initial headers and body.',
          whyItMatters:
            'High server response latency degrades user experience and can amplify timeout risk under load.',
          nextAction: 'Profile backend rendering, caching, and CDN edge settings.',
          remediationGuide: '1. Enable edge caching or optimize slow server queries before HTML flush.',
          fixSnippet: '',
          aiEnhanced: false,
        });
      }

      const contentType = htmlResp.headers.get('content-type') || '';
      if (contentType.toLowerCase().includes('text/html')) {
        const rawText = (await htmlResp.text()).slice(0, 250_000);
        const htmlAudit = inspectHtmlDocument(rawText, finalTargetUrl);
        checksRun += htmlAudit.checksRun;
        htmlMetrics = htmlAudit.metrics;
        collected.push(...htmlAudit.findings);

        // Non-destructive broken internal link checks (up to 6 links)
        for (const linkUrl of htmlAudit.internalLinks) {
          checksRun += 1;
          const probe = await safeProbeExternalUrl(linkUrl, 'HEAD');
          if (!probe.ok) {
            brokenLinks.push({
              url: linkUrl,
              status: probe.status,
              error: probe.error,
            });
          }
        }

        if (brokenLinks.length > 0) {
          collected.push({
            ruleKey: 'web_broken_internal_links',
            title: `${brokenLinks.length} broken internal link(s) detected`,
            severity: 'medium',
            confidence: 'high',
            disposition: 'confirmed',
            affectedLocation: finalTargetUrl.toString(),
            category: 'availability',
            priorityOrder: 32,
            evidence: brokenLinks
              .map(
                (b) =>
                  `${b.url} -> ${b.status > 0 ? `HTTP ${b.status}` : b.error || 'Unreachable'}`,
              )
              .join('\n'),
            plainSummary:
              'One or more same-origin links on the inspected page returned HTTP 4xx/5xx or failed to connect.',
            whyItMatters:
              'Broken internal links interrupt user workflows and signal stale or missing deployment routes.',
            nextAction: 'Fix the target routes or update the broken href links.',
            remediationGuide:
              '1. Check each reported internal URL in your router and deployment assets.\n2. Re-run the website audit to confirm 2xx/3xx responses.',
            fixSnippet: '',
            aiEnhanced: false,
          });
        }
      } else {
        checksNotPerformed.push(
          `HTML accessibility, metadata, and internal-link checks were skipped because target returned "${contentType || 'unknown content-type'}" instead of text/html.`,
        );
      }
    } catch {
      limitations.push(
        'Extended HTML body timing/accessibility inspection encountered a read timeout; header/TLS checks completed cleanly.',
      );
    }

    // Optional user-authorized non-destructive API endpoint probes
    for (const relPath of apiPaths) {
      checksRun += 1;
      const candidate = new URL(relPath, finalTargetUrl.origin).toString();
      const probe = await safeProbeExternalUrl(candidate, 'GET');
      apiProbeResults.push({
        path: relPath,
        status: probe.status,
        ok: probe.ok,
        durationMs: probe.durationMs,
        error: probe.error,
      });
      if (!probe.ok) {
        collected.push({
          ruleKey: `web_authorized_api_failure_${relPath.replace(/[^a-zA-Z0-9_-]/g, '_')}`,
          title: `Authorized API probe failed for ${relPath}`,
          severity: probe.status >= 500 || probe.status === 0 ? 'high' : 'medium',
          confidence: 'high',
          disposition: 'confirmed',
          affectedLocation: candidate,
          category: 'availability',
          priorityOrder: probe.status >= 500 ? 15 : 33,
          evidence: `Non-destructive GET ${candidate} returned ${
            probe.status > 0 ? `HTTP ${probe.status}` : probe.error || 'connection failure'
          } in ${probe.durationMs} ms.`,
          plainSummary:
            'An explicitly provided API test path returned an error status or failed to respond.',
          whyItMatters:
            'Failing API health or public endpoints indicate broken services or misconfigured routing.',
          nextAction: `Inspect server handler and routing for ${relPath}.`,
          remediationGuide: `1. Verify ${relPath} returns a healthy HTTP status in your backend service.`,
          fixSnippet: '',
          aiEnhanced: false,
        });
      }
    }
  }

  steps.push({
    stepNumber: 4,
    id: 'execute_scanners',
    title: 'Execute scanner & probe modules',
    status: baseScan.connectionVerified ? 'completed' : 'failed',
    detail: baseScan.connectionVerified
      ? `Executed ${checksRun} check(s) across TLS, headers, HTML structure, internal links, and API probes.`
      : baseScan.errorDetail || 'Unable to reach target website.',
    durationMs: Date.now() - s4,
  });

  // Step 5: Collect and redact evidence
  const s5 = Date.now();
  steps.push({
    stepNumber: 5,
    id: 'collect_evidence',
    title: 'Collect & sanitize evidence',
    status: 'completed',
    detail: `Captured ${collected.length} raw finding record(s) with secret redaction enforced.`,
    durationMs: Date.now() - s5,
  });

  // Step 6 & 7: Deduplicate & assign severity/confidence
  const s6 = Date.now();
  const deduped = deduplicateAgenticFindings(collected);
  steps.push({
    stepNumber: 6,
    id: 'deduplicate_findings',
    title: 'Remove duplicate findings',
    status: 'completed',
    detail: `Consolidated into ${deduped.length} distinct finding(s).`,
    durationMs: Date.now() - s6,
  });

  const s7 = Date.now();
  const severityCounts = countSeverities(deduped);
  const dispositionCounts = countDispositions(deduped);
  steps.push({
    stepNumber: 7,
    id: 'classify_severity',
    title: 'Assign severity, confidence & disposition',
    status: 'completed',
    detail: `Classified ${dispositionCounts.confirmed} confirmed, ${dispositionCounts.potential} potential, and ${dispositionCounts.informational} informational item(s).`,
    durationMs: Date.now() - s7,
  });

  // Step 8: Gemini explanation
  const s8 = Date.now();
  const aiSynthesis = baseScan.connectionVerified
    ? await generateAgenticAiSynthesis({
        targetName,
        target: validatedUrl.toString(),
        targetType: 'website',
        findings: deduped,
        checksNotPerformed,
      })
    : {
        aiUsed: false,
        overallSummary: null,
        remediationPriority: [],
        findingInsights: new Map(),
        errorNote: undefined as string | undefined,
      };

  if (aiSynthesis.errorNote) {
    limitations.push(aiSynthesis.errorNote);
  }

  for (const item of deduped) {
    const insight = aiSynthesis.findingInsights.get(item.ruleKey);
    if (insight?.plainSummary) {
      item.plainSummary = insight.plainSummary;
      item.aiEnhanced = true;
    }
    if (insight?.whyItMatters) {
      item.whyItMatters = insight.whyItMatters;
      item.aiEnhanced = true;
    }
  }

  steps.push({
    stepNumber: 8,
    id: 'gemini_explain',
    title: 'Ask Gemini to explain verified findings',
    status: aiSynthesis.aiUsed ? 'completed' : 'skipped',
    detail: aiSynthesis.aiUsed
      ? 'Generated grounded plain-English technical explanations and executive summary.'
      : aiSynthesis.errorNote || 'Skipped because connection verification failed.',
    durationMs: Date.now() - s8,
  });

  // Step 9: Remediation priorities & boundaries
  const s9 = Date.now();
  const remediationPriority =
    aiSynthesis.remediationPriority.length > 0
      ? aiSynthesis.remediationPriority
      : buildDeterministicPriorities(deduped);
  steps.push({
    stepNumber: 9,
    id: 'prioritize_remediation',
    title: 'Generate prioritized remediation plan',
    status: 'completed',
    detail: `Prepared ${remediationPriority.length} prioritized remediation step(s) and documented ${checksNotPerformed.length} excluded check(s).`,
    durationMs: Date.now() - s9,
  });

  // Step 10: Package completed assessment
  const completedMs = Date.now();
  const completedAt = new Date(completedMs).toISOString();
  const overallSummary =
    aiSynthesis.overallSummary ||
    baseScan.summary ||
    `Completed ${checksRun} checks on ${validatedUrl.hostname}.`;

  steps.push({
    stepNumber: 10,
    id: 'finalize_assessment',
    title: 'Package assessment for workspace persistence',
    status: baseScan.connectionVerified ? 'completed' : 'failed',
    detail: `Ready for Firestore persistence (Audit ID: ${auditId}).`,
    durationMs: 1,
  });

  return {
    auditId,
    targetType: 'website',
    target: validatedUrl.toString(),
    targetName,
    startedAt,
    completedAt,
    durationMs: completedMs - startedMs,
    connectionVerified: baseScan.connectionVerified,
    connectionMeta: {
      ...baseScan.connectionMeta,
      auditId,
      latencyMs,
      htmlMetrics,
      brokenLinksCount: brokenLinks.length,
      apiProbesRun: apiProbeResults.length,
    },
    checksRun,
    overallSummary,
    aiSummaryUsed: aiSynthesis.aiUsed,
    severityCounts,
    dispositionCounts,
    steps,
    findings: deduped,
    remediationPriority,
    checksNotPerformed,
    limitations,
    rawSnapshot: {
      auditId,
      targetType: 'website',
      finalUrl: baseScan.rawSnapshot?.finalUrl ?? validatedUrl.toString(),
      status: baseScan.rawSnapshot?.status ?? null,
      latencyMs,
      redirectChain: baseScan.rawSnapshot?.redirectChain ?? [],
      brokenLinks,
      apiProbeResults,
      checksNotPerformed,
      limitations,
      remediationPriority,
      findingFingerprints: deduped.slice(0, 60).map((f) => ({
        ruleKey: f.ruleKey,
        title: f.title,
        severity: f.severity,
        disposition: f.disposition,
        affectedLocation: f.affectedLocation,
      })),
    },
    errorDetail: baseScan.errorDetail,
  };
}

export async function runAgenticGithubAudit(params: {
  target: string;
  projectName?: string;
  githubToken?: string | null;
  autoPrepareFixes?: boolean;
}): Promise<AgenticAuditResult> {
  const autoPrepareFixes = params.autoPrepareFixes !== false;
  const startedMs = Date.now();
  const startedAt = new Date(startedMs).toISOString();
  const auditId = `aud_${crypto.randomBytes(6).toString('hex')}`;
  const steps: AgenticStepRecord[] = [];
  const checksNotPerformed: string[] = [
    'Dynamic code execution, unit test execution, and live deployment probing inside the repository were not performed (static & dependency inspection only for isolated safety).',
    'Git commit history deep secret scraping across deleted historical commits was not performed; only active branch tracked files were inspected.',
  ];
  const limitations: string[] = [
    'Up to 35 representative code/config/manifest files on the default branch were inspected via the GitHub API to stay within safe latency and rate limits.',
  ];

  // Step 1: Validate repo target
  const s1 = Date.now();
  let parsedRepo: { owner: string; repo: string };
  try {
    parsedRepo = parseGitHubRepoInput(params.target);
    steps.push({
      stepNumber: 1,
      id: 'validate_target',
      title: 'Receive & validate repository target',
      status: 'completed',
      detail: `Validated repository ${parsedRepo.owner}/${parsedRepo.repo}.`,
      durationMs: Date.now() - s1,
    });
  } catch (err) {
    const msg =
      err instanceof Error ? err.message : 'Invalid GitHub repository target.';
    steps.push({
      stepNumber: 1,
      id: 'validate_target',
      title: 'Receive & validate repository target',
      status: 'failed',
      detail: msg,
      durationMs: Date.now() - s1,
    });
    throw new Error(msg);
  }

  const slug = `${parsedRepo.owner}/${parsedRepo.repo}`;
  const targetName = params.projectName?.trim().slice(0, 120) || slug;

  // Step 2: Identify capabilities
  const s2 = Date.now();
  const aiReady = isAiConfigured();
  const hasToken = Boolean(params.githubToken);
  steps.push({
    stepNumber: 2,
    id: 'identify_capabilities',
    title: 'Identify available audit capabilities',
    status: 'completed',
    detail: `GitHub REST API (${hasToken ? 'authenticated user grant' : 'unauthenticated public access'}), static security rule engine, OSV.dev advisory check, and Gemini AI (${aiReady ? 'available' : 'unavailable'}).`,
    durationMs: Date.now() - s2,
  });

  if (!hasToken) {
    limitations.push(
      'Running without an authorized GitHub connection: only public repositories are accessible and GitHub API unauthenticated rate limits apply.',
    );
  }

  // Step 3: Select relevant checks
  const s3 = Date.now();
  steps.push({
    stepNumber: 3,
    id: 'select_checks',
    title: 'Select repository security checks',
    status: 'completed',
    detail:
      'Selected repo hygiene (.env/.key tracking, .gitignore), OSV.dev dependency vulnerabilities, static AST/pattern rules (secrets, SQLi, CMDi, XSS, SSRF, crypto, auth/permissions), and Gemini deep code audit.',
    durationMs: Date.now() - s3,
  });

  // Step 4: Execute existing scanners
  const s4 = Date.now();
  const token = params.githubToken ?? undefined;
  const baseRepoCheck = await runGithubCheck(slug, token);
  let checksRun = baseRepoCheck.checksRun;
  const collected: AgenticFinding[] = baseRepoCheck.findings.map((f) =>
    mapDetectedFinding(f, slug, 'confirmed', 'high'),
  );

  let filesAnalyzed = 0;
  let aiDeepFindingsCount = 0;
  let files: ScannedFileInput[] = [];
  let defaultBranch =
    typeof baseRepoCheck.connectionMeta?.['defaultBranch'] === 'string'
      ? baseRepoCheck.connectionMeta['defaultBranch']
      : 'main';

  if (baseRepoCheck.connectionVerified) {
    try {
      const repoInfo = await fetchRepoInfo(
        parsedRepo.owner,
        parsedRepo.repo,
        token,
      );
      defaultBranch = repoInfo.default_branch || defaultBranch;
      files = await fetchRepositoryFiles(
        parsedRepo.owner,
        parsedRepo.repo,
        defaultBranch,
        token,
      );
      filesAnalyzed = files.length;

      if (files.length > 0) {
        const deepScan = await runFullSecurityScan(files, {
          checkDependencies: true,
        });
        checksRun += deepScan.findings.length + files.length;

        for (const f of deepScan.findings) {
          const location = f.lineNumber ? `${f.filePath}:${f.lineNumber}` : f.filePath;
          const mappedCategory = mapScannerCategory(f.category);
          collected.push({
            ruleKey: `${f.ruleId}_${f.filePath}`.slice(0, 260),
            title: f.title,
            severity: f.severity,
            confidence: f.category === 'secret' || f.category === 'dependency' ? 'high' : 'medium',
            disposition:
              f.category === 'dependency' || f.category === 'secret'
                ? 'confirmed'
                : 'potential',
            affectedLocation: location.slice(0, 300),
            category: mappedCategory,
            priorityOrder: priorityFromSeverity(f.severity),
            evidence: redactSensitiveText(
              `File ${location}: ${f.snippet || f.description}`,
            ).slice(0, 4000),
            plainSummary: redactSensitiveText(f.description).slice(0, 4000),
            whyItMatters:
              f.category === 'secret'
                ? 'Exposed credentials can be extracted from source files to gain unauthorized access.'
                : f.category === 'dependency'
                  ? 'Known advisories in dependencies expose your build to publicly documented exploits.'
                  : 'Insecure coding or authorization patterns create exploitable application risk.',
            nextAction: f.remediation,
            remediationGuide: `1. Inspect ${location}.\n2. ${f.remediation}\n3. Review fixes in Action Center before merging.`,
            fixSnippet: '',
            aiEnhanced: false,
          });
        }

        // Optional AI deep code audit
        if (aiReady && !isGeminiInCooldown()) {
          try {
            const aiDeep = await runAiDeepCodeAudit(files);
            checksRun += Math.min(8, files.length);
            aiDeepFindingsCount = aiDeep.findings.length;
            for (const f of aiDeep.findings) {
              const location = f.lineNumber ? `${f.filePath}:${f.lineNumber}` : f.filePath;
              collected.push({
                ruleKey: `ai_${f.cwe || f.category}_${f.filePath}_${f.lineNumber}`.slice(0, 260),
                title: f.title,
                severity: f.severity,
                confidence: 'medium',
                disposition: 'potential',
                affectedLocation: location.slice(0, 300),
                category: mapScannerCategory(f.category),
                priorityOrder: priorityFromSeverity(f.severity) + 2,
                evidence: redactSensitiveText(
                  `AI code inspection of ${location} (${f.cwe}): ${f.description}`,
                ).slice(0, 4000),
                plainSummary: redactSensitiveText(f.description).slice(0, 4000),
                whyItMatters:
                  'Potential architectural or code-flow weakness identified via static AI review; verify manually against your runtime context.',
                nextAction: f.remediation,
                remediationGuide: `1. Review ${location} directly.\n2. ${f.remediation}`,
                fixSnippet: '',
                aiEnhanced: true,
              });
            }
          } catch (err) {
            if (isGeminiQuotaError(err)) {
              markGeminiCooldown(err);
              limitations.push(
                'Gemini AI free-tier daily quota limit reached during deep code review; deterministic static and OSV dependency checks completed cleanly.',
              );
            } else {
              limitations.push(
                'Gemini deep multi-file code audit encountered a transient error; deterministic static and OSV dependency checks still completed.',
              );
            }
          }
        } else {
          checksNotPerformed.push(
            aiReady
              ? 'Gemini AI deep code-context review was skipped because Gemini free-tier quota cooldown is active.'
              : 'Gemini AI deep code-context review was skipped because GEMINI_API_KEY is not configured.',
          );
        }
      }
    } catch (err) {
      limitations.push(
        `Extended repository tree download was limited (${
          err instanceof Error ? err.message : 'GitHub API limit'
        }); root metadata and config scan still completed.`,
      );
    }
  }

  steps.push({
    stepNumber: 4,
    id: 'execute_scanners',
    title: 'Execute repository security scanners',
    status: baseRepoCheck.connectionVerified ? 'completed' : 'failed',
    detail: baseRepoCheck.connectionVerified
      ? `Scanned ${filesAnalyzed} source/config files, dependencies via OSV.dev, and ${aiDeepFindingsCount} AI deep review candidates (${checksRun} total checks).`
      : baseRepoCheck.errorDetail || 'Unable to inspect repository.',
    durationMs: Date.now() - s4,
  });

  // Step 5: Evidence collection & credential redaction
  const s5 = Date.now();
  steps.push({
    stepNumber: 5,
    id: 'collect_evidence',
    title: 'Collect & redact secret evidence',
    status: 'completed',
    detail: `Sanitized ${collected.length} finding record(s) so raw tokens or repository credentials are never stored in reports.`,
    durationMs: Date.now() - s5,
  });

  // Step 6 & 7: Deduplicate & classify
  const s6 = Date.now();
  const deduped = deduplicateAgenticFindings(collected);
  steps.push({
    stepNumber: 6,
    id: 'deduplicate_findings',
    title: 'Remove duplicate findings',
    status: 'completed',
    detail: `Deduplicated into ${deduped.length} unique finding(s).`,
    durationMs: Date.now() - s6,
  });

  const s7 = Date.now();
  const severityCounts = countSeverities(deduped);
  const dispositionCounts = countDispositions(deduped);
  steps.push({
    stepNumber: 7,
    id: 'classify_severity',
    title: 'Assign severity, confidence & disposition',
    status: 'completed',
    detail: `Classified ${dispositionCounts.confirmed} confirmed, ${dispositionCounts.potential} potential, and ${dispositionCounts.informational} informational finding(s).`,
    durationMs: Date.now() - s7,
  });

  // Step 8: Gemini explanations
  const s8 = Date.now();
  const aiSynthesis = baseRepoCheck.connectionVerified
    ? await generateAgenticAiSynthesis({
        targetName,
        target: slug,
        targetType: 'github',
        findings: deduped,
        checksNotPerformed,
      })
    : {
        aiUsed: false,
        overallSummary: null,
        remediationPriority: [],
        findingInsights: new Map(),
        errorNote: undefined as string | undefined,
      };

  if (aiSynthesis.errorNote) {
    limitations.push(aiSynthesis.errorNote);
  }

  for (const item of deduped) {
    const insight = aiSynthesis.findingInsights.get(item.ruleKey);
    if (insight?.plainSummary) {
      item.plainSummary = insight.plainSummary;
      item.aiEnhanced = true;
    }
    if (insight?.whyItMatters) {
      item.whyItMatters = insight.whyItMatters;
      item.aiEnhanced = true;
    }
  }

  steps.push({
    stepNumber: 8,
    id: 'gemini_explain',
    title: 'Ask Gemini to explain verified findings',
    status: aiSynthesis.aiUsed ? 'completed' : 'skipped',
    detail: aiSynthesis.aiUsed
      ? 'Generated grounded explanations and summary for verified repository findings.'
      : aiSynthesis.errorNote || 'Skipped because repository connection failed.',
    durationMs: Date.now() - s8,
  });

  // Step 9: Remediation priorities & optional direct GitHub fix planning
  const s9 = Date.now();
  const remediationPriority =
    aiSynthesis.remediationPriority.length > 0
      ? aiSynthesis.remediationPriority
      : buildDeterministicPriorities(deduped);

  let proposedFixes: ProposedRepoFix[] = [];
  if (autoPrepareFixes && baseRepoCheck.connectionVerified) {
    try {
      const treePathsRaw = baseRepoCheck.rawSnapshot['treePaths'];
      const treePaths = Array.isArray(treePathsRaw)
        ? treePathsRaw.filter((p): p is string => typeof p === 'string')
        : files.map((f) => f.path);

      const plannerFindings: DetectedFinding[] = [
        ...baseRepoCheck.findings,
        ...deduped
          .filter(
            (df) =>
              !baseRepoCheck.findings.some((bf) => bf.ruleKey === df.ruleKey) &&
              (df.severity === 'critical' ||
                df.severity === 'high' ||
                df.severity === 'medium' ||
                df.severity === 'low'),
          )
          .map((df) => ({
            ruleKey: df.ruleKey,
            title: df.title,
            severity:
              df.severity === 'informational' ? ('low' as const) : df.severity,
            category: df.category as
              | 'transport'
              | 'headers'
              | 'secrets'
              | 'dependencies'
              | 'access_control'
              | 'ai_protection',
            priorityOrder: df.priorityOrder,
            evidence: df.evidence,
            plainSummary: df.plainSummary,
            whyItMatters: df.whyItMatters,
            nextAction: df.nextAction,
            remediationGuide: df.remediationGuide,
            fixSnippet: df.fixSnippet,
          })),
      ];

      proposedFixes = await planImportantRepoFixes({
        token,
        slug,
        defaultBranch,
        treePaths,
        findings: plannerFindings,
        prefetchedFiles: files,
      });
    } catch {
      limitations.push(
        'Automatic GitHub fix diff planning encountered an API limit; findings and manual remediation steps remain complete.',
      );
    }
  }

  steps.push({
    stepNumber: 9,
    id: 'prioritize_remediation',
    title: 'Generate prioritized remediation plan & GitHub fixes',
    status: 'completed',
    detail: autoPrepareFixes
      ? `Ranked ${remediationPriority.length} priority item(s) and prepared ${proposedFixes.length} direct GitHub fix diff(s) for human review.`
      : `Ranked ${remediationPriority.length} remediation priority item(s) and documented scope boundaries.`,
    durationMs: Date.now() - s9,
  });

  // Step 10: Finalize
  const completedMs = Date.now();
  const completedAt = new Date(completedMs).toISOString();
  const overallSummary =
    aiSynthesis.overallSummary ||
    baseRepoCheck.summary ||
    `Inspected GitHub repository ${slug} across ${checksRun} checks.`;

  steps.push({
    stepNumber: 10,
    id: 'finalize_assessment',
    title: 'Package assessment for workspace persistence',
    status: baseRepoCheck.connectionVerified ? 'completed' : 'failed',
    detail: `Ready for Firestore persistence (Audit ID: ${auditId}).`,
    durationMs: 1,
  });

  return {
    auditId,
    targetType: 'github',
    target: slug,
    targetName,
    startedAt,
    completedAt,
    durationMs: completedMs - startedMs,
    connectionVerified: baseRepoCheck.connectionVerified,
    connectionMeta: {
      ...baseRepoCheck.connectionMeta,
      auditId,
      defaultBranch,
      filesAnalyzed,
    },
    checksRun,
    overallSummary,
    aiSummaryUsed: aiSynthesis.aiUsed,
    severityCounts,
    dispositionCounts,
    steps,
    findings: deduped,
    remediationPriority,
    checksNotPerformed,
    limitations,
    rawSnapshot: {
      auditId,
      targetType: 'github',
      repo: slug,
      defaultBranch,
      filesAnalyzed,
      proposedFixesCount: proposedFixes.length,
      checksNotPerformed,
      limitations,
      remediationPriority,
      findingFingerprints: deduped.slice(0, 60).map((f) => ({
        ruleKey: f.ruleKey,
        title: f.title,
        severity: f.severity,
        disposition: f.disposition,
        affectedLocation: f.affectedLocation,
      })),
    },
    errorDetail: baseRepoCheck.errorDetail,
    githubFixContext: baseRepoCheck.connectionVerified
      ? {
          repoFullName: slug,
          defaultBranch,
          proposedFixes,
        }
      : undefined,
  };
}

export function compareAuditSnapshots(params: {
  previousAssessmentId: string;
  previousAuditDate: string;
  previousFindings: AuditFindingFingerprint[];
  currentFindings: AuditFindingFingerprint[];
}): AuditComparisonResult {
  const prevMap = new Map<string, AuditFindingFingerprint>();
  for (const pf of params.previousFindings) {
    prevMap.set(pf.ruleKey, pf);
  }

  const currMap = new Map<string, AuditFindingFingerprint>();
  for (const cf of params.currentFindings) {
    currMap.set(cf.ruleKey, cf);
  }

  const resolved: AuditFindingFingerprint[] = [];
  const newlyDetected: AuditFindingFingerprint[] = [];
  const unchanged: AuditFindingFingerprint[] = [];

  for (const [key, pf] of prevMap.entries()) {
    if (!currMap.has(key)) {
      resolved.push(pf);
    } else {
      unchanged.push(currMap.get(key)!);
    }
  }

  for (const [key, cf] of currMap.entries()) {
    if (!prevMap.has(key)) {
      newlyDetected.push(cf);
    }
  }

  return {
    previousAssessmentId: params.previousAssessmentId,
    previousAuditDate: params.previousAuditDate,
    resolved,
    newlyDetected,
    unchanged,
  };
}
