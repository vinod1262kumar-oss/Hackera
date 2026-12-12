import crypto from 'node:crypto';
import { GoogleGenAI, Type } from '@google/genai';
import type { DetectedFinding } from './scanner.ts';

function getGeminiClient(): GoogleGenAI | null {
  const apiKey = process.env['GEMINI_API_KEY']?.trim();
  if (!apiKey || apiKey === 'MY_GEMINI_API_KEY') return null;
  return new GoogleGenAI({
    apiKey,
    httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
  });
}

let geminiCooldownUntil = 0;
let lastCooldownWarnAt = 0;

export function isGeminiQuotaError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err ?? '');
  return (
    msg.includes('"code":429') ||
    msg.includes('RESOURCE_EXHAUSTED') ||
    msg.includes('Quota exceeded') ||
    msg.includes('quota') ||
    msg.includes('429')
  );
}

export function isGeminiInCooldown(): boolean {
  return Date.now() < geminiCooldownUntil;
}

export function markGeminiCooldown(err?: unknown): void {
  const defaultMs = 30 * 60_000;
  let durationMs = defaultMs;
  const msg = err instanceof Error ? err.message : String(err ?? '');
  const retryMatch = msg.match(/"retryDelay"\s*:\s*"(\d+)s"/);
  if (retryMatch) {
    const parsedSec = Number(retryMatch[1]);
    if (Number.isFinite(parsedSec) && parsedSec > 0) {
      durationMs = Math.min(Math.max(parsedSec * 1000, 60_000), 60 * 60_000);
    }
  }
  geminiCooldownUntil = Math.max(geminiCooldownUntil, Date.now() + durationMs);
  if (Date.now() - lastCooldownWarnAt > 5 * 60_000) {
    lastCooldownWarnAt = Date.now();
    console.warn('Gemini rate/quota limit reached; using deterministic HACKERA advisor fallback during cooldown.');
  }
}

interface CachedGuideEntry {
  expiresAt: number;
  result: WorkspaceGuideResult;
}
const guideCache = new Map<string, CachedGuideEntry>();

export function isAiConfigured(): boolean {
  return getGeminiClient() !== null;
}

function sanitizeForAiPrompt(input: string): string {
  return input
    .replace(/AIza[0-9A-Za-z\-_]{20,}/g, '[REDACTED_GOOGLE_KEY]')
    .replace(/(sk|rk)_(live|test)_[0-9a-zA-Z]{16,}/g, '[REDACTED_SECRET_KEY]')
    .replace(/(ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{20,}/g, '[REDACTED_GITHUB_TOKEN]')
    .replace(/github_pat_[0-9A-Za-z_]{20,}/g, '[REDACTED_GITHUB_TOKEN]')
    .replace(/AKIA[0-9A-Z]{16}/g, '[REDACTED_AWS_KEY]')
    .replace(/sk-[0-9A-Za-z\-_]{20,}/g, '[REDACTED_API_KEY]')
    .replace(/Bearer\s+[A-Za-z0-9\-_.~+/=]{16,}/gi, 'Bearer [REDACTED_TOKEN]')
    .replace(/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, '[REDACTED_PRIVATE_KEY]')
    .replace(/\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi, '[REDACTED_EMAIL]')
    .slice(0, 3000);
}

export async function explainFindingInPlainEnglish(finding: {
  title: string;
  severity: string;
  category: string;
  evidence: string;
  plainSummary: string;
  whyItMatters: string;
  remediationGuide: string;
  fixSnippet: string | null;
  question?: string;
}): Promise<{
  aiAvailable: boolean;
  plainExplanation: string;
  businessImpact: string;
  stepByStepFix: string[];
  recommendedSnippet: string;
}> {
  const ai = getGeminiClient();
  if (!ai || isGeminiInCooldown()) {
    return {
      aiAvailable: false,
      plainExplanation: finding.plainSummary,
      businessImpact: finding.whyItMatters,
      stepByStepFix: finding.remediationGuide.split('\n').filter(Boolean),
      recommendedSnippet: finding.fixSnippet ?? '',
    };
  }

  try {
    const prompt = [
      'You are HACKERA, a calm cybersecurity advisor helping a builder understand and fix a verified security finding.',
      'Rules: Be strictly grounded ONLY in the observed evidence below. Never invent extra vulnerabilities or fake metrics. Use clear, jargon-free English.',
      `Finding title: ${sanitizeForAiPrompt(finding.title)}`,
      `Severity: ${finding.severity}`,
      `Category: ${finding.category}`,
      `Observed evidence: ${sanitizeForAiPrompt(finding.evidence)}`,
      finding.question ? `User question: ${sanitizeForAiPrompt(finding.question)}` : '',
    ]
      .filter(Boolean)
      .join('\n');

    const response = await ai.models.generateContent({
      model: 'gemini-4-hydrogen',
      contents: prompt,
      config: {
        systemInstruction:
          'Return concise, practical JSON helping a founder or developer fix a single real security issue.',
        responseMimeType: 'application/json',
        responseSchema: {
          type: Type.OBJECT,
          properties: {
            plainExplanation: { type: Type.STRING },
            businessImpact: { type: Type.STRING },
            stepByStepFix: {
              type: Type.ARRAY,
              items: { type: Type.STRING },
            },
            recommendedSnippet: { type: Type.STRING },
          },
        },
      },
    });

    const parsed = JSON.parse((response.text ?? '{}').trim()) as {
      plainExplanation?: string;
      businessImpact?: string;
      stepByStepFix?: string[];
      recommendedSnippet?: string;
    };

    return {
      aiAvailable: true,
      plainExplanation: parsed.plainExplanation || finding.plainSummary,
      businessImpact: parsed.businessImpact || finding.whyItMatters,
      stepByStepFix:
        parsed.stepByStepFix && parsed.stepByStepFix.length > 0
          ? parsed.stepByStepFix
          : finding.remediationGuide.split('\n').filter(Boolean),
      recommendedSnippet: parsed.recommendedSnippet || finding.fixSnippet || '',
    };
  } catch (error) {
    if (isGeminiQuotaError(error)) {
      markGeminiCooldown(error);
    } else {
      console.warn('Gemini plain-English explanation fallback activated.');
    }
    return {
      aiAvailable: false,
      plainExplanation: finding.plainSummary,
      businessImpact: finding.whyItMatters,
      stepByStepFix: finding.remediationGuide.split('\n').filter(Boolean),
      recommendedSnippet: finding.fixSnippet ?? '',
    };
  }
}

export async function summarizeAssessmentPlainly(
  projectName: string,
  findings: DetectedFinding[]
): Promise<{ summary: string | null }> {
  if (findings.length === 0) return { summary: null };
  const ai = getGeminiClient();
  if (!ai || isGeminiInCooldown()) return { summary: null };

  try {
    const brief = findings
      .slice(0, 8)
      .map(
        (f) =>
          `- [${f.severity}] ${sanitizeForAiPrompt(f.title)}: ${sanitizeForAiPrompt(f.evidence)}`
      )
      .join('\n');

    const safeName = sanitizeForAiPrompt(projectName);
    const response = await ai.models.generateContent({
      model: 'gemini-4-hydrogen',
      contents: `Summarize the top priority next steps in 2 calm, clear sentences for project "${safeName}" based ONLY on these verified findings:\n${brief}`,
      config: {
        systemInstruction:
          'Write 2 short plain-English sentences. Do not invent scores or percentages. Focus on what to fix first.',
      },
    });

    return { summary: response.text?.trim() || null };
  } catch (error) {
    if (isGeminiQuotaError(error)) {
      markGeminiCooldown(error);
    }
    return { summary: null };
  }
}

export type GuideTargetTab =
  | 'overview'
  | 'agentic_auditor'
  | 'projects'
  | 'findings'
  | 'integrations'
  | 'action_center'
  | 'protect'
  | 'activity'
  | 'profile';

export interface WorkspaceGuideStep {
  title: string;
  priority: 'now' | 'next' | 'optional';
  why: string;
  targetTab: GuideTargetTab;
  actionLabel: string;
  steps: string[];
}

export interface WorkspaceGuideResult {
  aiAvailable: boolean;
  headline: string;
  directAnswer: string | null;
  whatToDoNext: WorkspaceGuideStep[];
}

export interface WorkspaceGuideInput {
  projectsCount: number;
  githubConnected: boolean;
  githubAccountLogin?: string | null;
  canCreatePullRequests: boolean;
  openFindings: Array<{
    title: string;
    severity: string;
    category: string;
    nextAction: string;
    projectName?: string;
  }>;
  verifiedFixesCount: number;
  guardEventsCount: number;
  activeTab: string;
  question?: string;
}

function buildDeterministicGuide(input: WorkspaceGuideInput): WorkspaceGuideResult {
  const whatToDoNext: WorkspaceGuideStep[] = [];
  const criticalOrHigh = input.openFindings.filter(
    (f) => f.severity === 'critical' || f.severity === 'high'
  );

  if (input.projectsCount === 0) {
    whatToDoNext.push({
      title: '1. Connect your first website, GitHub repository, or code snippet',
      priority: 'now',
      why: 'HACKERA only shows real findings from targets you actually connect and check.',
      targetTab: 'projects',
      actionLabel: 'Go to Projects',
      steps: [
        'Click "Connect project" in the top bar or on Overview.',
        'Choose Website URL, GitHub Repository, or Code & Config Snippet.',
        'Submit to run your first real inspection and populate Priority Fixes.',
      ],
    });
  }

  if (!input.githubConnected) {
    whatToDoNext.push({
      title: '2. Connect GitHub for automated diff previews and Pull Requests',
      priority: input.projectsCount === 0 ? 'next' : 'now',
      why: 'Connecting GitHub lets HACKERA inspect private repositories and open human-approved fix Pull Requests.',
      targetTab: 'integrations',
      actionLabel: 'Open Integrations',
      steps: [
        'Open the Integrations tab from the left sidebar.',
        'Click "Connect GitHub" and authorize repository access in the popup window.',
        'Select which repositories HACKERA should monitor and click "Run Security Scan".',
      ],
    });
  }

  if (criticalOrHigh.length > 0) {
    const top = criticalOrHigh[0];
    whatToDoNext.push({
      title: `Fix top ${top.severity} priority: ${top.title}`,
      priority: 'now',
      why: `${criticalOrHigh.length} critical or high-priority issue(s) need attention first.`,
      targetTab: 'findings',
      actionLabel: 'Open Priority Fixes',
      steps: [
        'Open the Priority Fixes tab and select the top critical/high finding.',
        `Follow "What to do next": ${top.nextAction}`,
        'Use "Tailor guidance" for stack-specific help, apply the fix, then click "Verify fix" to confirm.',
      ],
    });
  } else if (input.openFindings.length > 0) {
    const top = input.openFindings[0];
    whatToDoNext.push({
      title: `Review open finding: ${top.title}`,
      priority: 'now',
      why: `You have ${input.openFindings.length} open item(s) ready for clean remediation.`,
      targetTab: 'findings',
      actionLabel: 'Open Priority Fixes',
      steps: [
        'Open Priority Fixes and click the finding to inspect observed evidence.',
        'Copy the recommended configuration or code snippet and apply it.',
        'Click "Verify fix" to confirm the issue no longer appears.',
      ],
    });
  }

  if (input.githubConnected) {
    whatToDoNext.push({
      title: 'Preview safe code diffs and open a Pull Request in Action Center',
      priority: criticalOrHigh.length > 0 ? 'next' : 'now',
      why: 'Action Center creates before-and-after code previews and never merges without your approval.',
      targetTab: 'action_center',
      actionLabel: 'Open Action Center',
      steps: [
        'Open Action Center and pick an authorized GitHub repository.',
        'Click "Inspect & Preview Fixes" to review every proposed diff side-by-side.',
        'Check the explicit human-approval box and click "Approve & Create Pull Request".',
      ],
    });
  }

  if (input.projectsCount > 0 && input.guardEventsCount === 0) {
    whatToDoNext.push({
      title: 'Enable API & AI Runtime Protection guardrails',
      priority: 'optional',
      why: 'Block prompt injection, secret leakage, and PII exposure before prompts reach your AI models.',
      targetTab: 'protect',
      actionLabel: 'Open API & AI Protection',
      steps: [
        'Go to API & AI Protection and choose your project.',
        'Save your rules (prompt injection, PII redaction, secret blocking, rate limits).',
        'Issue a live key and test a sample payload right in the sandbox evaluator.',
      ],
    });
  }

  if (whatToDoNext.length === 0) {
    whatToDoNext.push({
      title: 'Your connected projects look clean — keep monitoring',
      priority: 'next',
      why: `All ${input.verifiedFixesCount} verified fixes are confirmed resolved with zero open findings.`,
      targetTab: 'action_center',
      actionLabel: 'Export Security Report',
      steps: [
        'Open Action Center to download a grounded Security Report JSON snapshot.',
        'Re-run checks from Projects whenever you ship new code or headers.',
      ],
    });
  }

  const headline =
    input.projectsCount === 0
      ? 'Start by connecting a website, GitHub repository, or code snippet so HACKERA can run your first real check.'
      : criticalOrHigh.length > 0
        ? `Prioritize ${criticalOrHigh.length} high-risk finding(s) first, then verify fixes live or open a PR in Action Center.`
        : !input.githubConnected
          ? 'Your workspace is active — connect GitHub next to unlock repository scans and one-click fix PRs.'
          : 'You are on track — review Action Center PR previews or test your API & AI Guard rules.';

  return {
    aiAvailable: false,
    headline,
    directAnswer: input.question
      ? 'Showing deterministic step-by-step guidance based on your live workspace state (add GEMINI_API_KEY in Settings > Secrets for custom conversational AI answers).'
      : null,
    whatToDoNext: whatToDoNext.slice(0, 4),
  };
}

export async function generateWorkspaceActionGuide(
  input: WorkspaceGuideInput
): Promise<WorkspaceGuideResult> {
  const fallback = buildDeterministicGuide(input);
  const ai = getGeminiClient();
  if (!ai || isGeminiInCooldown()) {
    if (input.question && isGeminiInCooldown()) {
      return {
        ...fallback,
        directAnswer:
          'Gemini free-tier daily quota limit is currently reached — showing live deterministic step-by-step guidance based on your workspace state.',
      };
    }
    return fallback;
  }

  const cacheKey = [
    input.projectsCount,
    input.githubConnected ? '1' : '0',
    input.canCreatePullRequests ? '1' : '0',
    input.openFindings
      .slice(0, 6)
      .map((f) => `${f.severity}:${f.title}`)
      .join(','),
    input.verifiedFixesCount,
    input.guardEventsCount,
    (input.question ?? '').trim().toLowerCase(),
  ].join('|');

  const cached = guideCache.get(cacheKey);
  if (cached && Date.now() < cached.expiresAt) {
    return cached.result;
  }

  try {
    const contextSummary = [
      `Active tab: ${input.activeTab}`,
      `Connected projects: ${input.projectsCount}`,
      `GitHub connected: ${input.githubConnected ? `yes (@${input.githubAccountLogin ?? 'user'}, PR write=${input.canCreatePullRequests})` : 'no'}`,
      `Verified fixes completed: ${input.verifiedFixesCount}`,
      `Protection guard events logged: ${input.guardEventsCount}`,
      input.openFindings.length > 0
        ? `Top open findings:\n${input.openFindings
            .slice(0, 6)
            .map(
              (f) =>
                `- [${f.severity}] ${sanitizeForAiPrompt(f.title)} (${sanitizeForAiPrompt(f.projectName ?? 'Project')}): ${sanitizeForAiPrompt(f.nextAction)}`
            )
            .join('\n')}`
        : 'Open findings: 0',
      input.question ? `User question: ${sanitizeForAiPrompt(input.question)}` : '',
    ]
      .filter(Boolean)
      .join('\n');

    const response = await ai.models.generateContent({
      model: 'gemini-4-hydrogen',
      contents: `Guide this user clearly on WHAT to do next and HOW to do it step-by-step inside HACKERA based ONLY on their real workspace state:\n\n${contextSummary}`,
      config: {
        systemInstruction:
          'You are the HACKERA AI Guide. Tell the user clearly WHAT to do and HOW to do it step-by-step inside the HACKERA tabs (overview, agentic_auditor, projects, findings, integrations, action_center, protect, activity, profile). Never invent scores, fake vulnerabilities, or tabs that do not exist. Keep steps crisp, practical, and easy for beginners.',
        responseMimeType: 'application/json',
        responseSchema: {
          type: Type.OBJECT,
          properties: {
            headline: { type: Type.STRING },
            directAnswer: { type: Type.STRING },
            whatToDoNext: {
              type: Type.ARRAY,
              items: {
                type: Type.OBJECT,
                properties: {
                  title: { type: Type.STRING },
                  priority: { type: Type.STRING },
                  why: { type: Type.STRING },
                  targetTab: { type: Type.STRING },
                  actionLabel: { type: Type.STRING },
                  steps: {
                    type: Type.ARRAY,
                    items: { type: Type.STRING },
                  },
                },
              },
            },
          },
        },
      },
    });

    const parsed = JSON.parse((response.text ?? '{}').trim()) as {
      headline?: string;
      directAnswer?: string;
      whatToDoNext?: Array<{
        title?: string;
        priority?: string;
        why?: string;
        targetTab?: string;
        actionLabel?: string;
        steps?: string[];
      }>;
    };

    const validTabs = new Set<GuideTargetTab>([
      'overview',
      'agentic_auditor',
      'projects',
      'findings',
      'integrations',
      'action_center',
      'protect',
      'activity',
      'profile',
    ]);

    const normalizedSteps: WorkspaceGuideStep[] = (parsed.whatToDoNext ?? [])
      .filter((item) => item && item.title && Array.isArray(item.steps) && item.steps.length > 0)
      .slice(0, 4)
      .map((item) => ({
        title: String(item.title),
        priority:
          item.priority === 'now' || item.priority === 'optional' ? item.priority : 'next',
        why: String(item.why || ''),
        targetTab: validTabs.has(item.targetTab as GuideTargetTab)
          ? (item.targetTab as GuideTargetTab)
          : 'overview',
        actionLabel: String(item.actionLabel || 'Open section'),
        steps: (item.steps ?? []).slice(0, 5).map(String),
      }));

    const finalResult: WorkspaceGuideResult = {
      aiAvailable: true,
      headline: parsed.headline || fallback.headline,
      directAnswer: parsed.directAnswer || null,
      whatToDoNext: normalizedSteps.length > 0 ? normalizedSteps : fallback.whatToDoNext,
    };
    guideCache.set(cacheKey, {
      expiresAt: Date.now() + 10 * 60_000,
      result: finalResult,
    });
    return finalResult;
  } catch (err) {
    if (isGeminiQuotaError(err)) {
      markGeminiCooldown(err);
      return input.question
        ? {
            ...fallback,
            directAnswer:
              'Gemini free-tier daily quota limit was reached — showing live deterministic step-by-step guidance based on your workspace state.',
          }
        : fallback;
    }
    console.warn('Gemini workspace guide fallback activated.');
    return fallback;
  }
}

export function fingerprintSecret(value: string): string {
  return crypto.createHash('sha256').update(value).digest('hex').slice(0, 12);
}
