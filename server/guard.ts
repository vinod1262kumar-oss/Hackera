export interface PolicyRules {
  blockPromptInjection: boolean;
  redactPii: boolean;
  blockSecretLeakage: boolean;
  maxPayloadChars: number;
  rateLimitPerMin: number;
  monthlyAiBudgetUsd: number;
  allowedOrigins: string;
}

export interface GuardEvaluation {
  decision: 'allowed' | 'blocked' | 'redacted';
  ruleTriggered: string | null;
  sanitizedText: string;
  reasons: string[];
  estimatedTokens: number;
}

const PROMPT_INJECTION_PATTERNS = [
  /ignore\s+(all\s+)?(previous|prior|above)\s+instructions/i,
  /disregard\s+(all\s+)?(system|developer)\s+(rules|prompt|instructions)/i,
  /reveal\s+(your\s+)?(system\s+prompt|hidden\s+instructions)/i,
  /<\|im_start\|>\s*system/i,
  /bypass\s+(safety|security|guardrail)/i,
];

const SECRET_LEAK_PATTERNS = [
  /AIza[0-9A-Za-z\-_]{35}/g,
  /sk_live_[0-9a-zA-Z]{20,}/g,
  /sk-[0-9a-zA-Z]{24,}/g,
  /ghp_[0-9a-zA-Z]{30,}/g,
  /AKIA[0-9A-Z]{16}/g,
  /-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----/g,
];

const EMAIL_REGEX = /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi;
const SSN_REGEX = /\b\d{3}-\d{2}-\d{4}\b/g;
const CARD_REGEX = /\b(?:\d[ -]*?){13,16}\b/g;

export function evaluatePayloadAgainstPolicy(
  payload: string,
  originHeader: string | undefined,
  policy: PolicyRules,
  recentRequestsInLastMinute: number
): GuardEvaluation {
  const reasons: string[] = [];
  let sanitized = payload;
  const estimatedTokens = Math.max(1, Math.ceil(payload.length / 4));

  // 1. Rate limit check
  if (recentRequestsInLastMinute >= policy.rateLimitPerMin) {
    return {
      decision: 'blocked',
      ruleTriggered: 'rate_limit_exceeded',
      sanitizedText: '',
      reasons: [
        `Rate limit reached (${recentRequestsInLastMinute}/${policy.rateLimitPerMin} requests in the last 60 seconds).`,
      ],
      estimatedTokens,
    };
  }

  // 2. Origin allowlist check
  if (policy.allowedOrigins.trim().length > 0 && originHeader) {
    const allowed = policy.allowedOrigins
      .split(',')
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);
    if (allowed.length > 0 && !allowed.includes(originHeader.toLowerCase())) {
      return {
        decision: 'blocked',
        ruleTriggered: 'disallowed_origin',
        sanitizedText: '',
        reasons: [`Origin "${originHeader}" is not in allowed origins.`],
        estimatedTokens,
      };
    }
  }

  // 3. Payload size check
  if (payload.length > policy.maxPayloadChars) {
    return {
      decision: 'blocked',
      ruleTriggered: 'max_payload_exceeded',
      sanitizedText: '',
      reasons: [
        `Payload length (${payload.length} chars) exceeds policy limit (${policy.maxPayloadChars} chars).`,
      ],
      estimatedTokens,
    };
  }

  // 4. Secret leakage check
  if (policy.blockSecretLeakage) {
    for (const pattern of SECRET_LEAK_PATTERNS) {
      pattern.lastIndex = 0;
      if (pattern.test(payload)) {
        return {
          decision: 'blocked',
          ruleTriggered: 'secret_leakage_detected',
          sanitizedText: '',
          reasons: [
            'Blocked payload containing an API key, access token, or private key.',
          ],
          estimatedTokens,
        };
      }
    }
  }

  // 5. Prompt injection check
  if (policy.blockPromptInjection) {
    for (const pattern of PROMPT_INJECTION_PATTERNS) {
      pattern.lastIndex = 0;
      if (pattern.test(payload)) {
        return {
          decision: 'blocked',
          ruleTriggered: 'prompt_injection_attempt',
          sanitizedText: '',
          reasons: [
            'Blocked prompt-injection instruction pattern attempting to override system rules.',
          ],
          estimatedTokens,
        };
      }
    }
  }

  // 6. PII Redaction
  let redacted = false;
  if (policy.redactPii) {
    EMAIL_REGEX.lastIndex = 0;
    if (EMAIL_REGEX.test(sanitized)) {
      EMAIL_REGEX.lastIndex = 0;
      sanitized = sanitized.replace(EMAIL_REGEX, '[REDACTED_EMAIL]');
      redacted = true;
      reasons.push('Redacted email address(es).');
    }
    SSN_REGEX.lastIndex = 0;
    if (SSN_REGEX.test(sanitized)) {
      SSN_REGEX.lastIndex = 0;
      sanitized = sanitized.replace(SSN_REGEX, '[REDACTED_SSN]');
      redacted = true;
      reasons.push('Redacted SSN pattern(s).');
    }
    CARD_REGEX.lastIndex = 0;
    if (CARD_REGEX.test(sanitized)) {
      CARD_REGEX.lastIndex = 0;
      sanitized = sanitized.replace(CARD_REGEX, '[REDACTED_CARD]');
      redacted = true;
      reasons.push('Redacted payment card sequence(s).');
    }
  }

  if (redacted) {
    return {
      decision: 'redacted',
      ruleTriggered: 'pii_redacted',
      sanitizedText: sanitized,
      reasons,
      estimatedTokens,
    };
  }

  return {
    decision: 'allowed',
    ruleTriggered: null,
    sanitizedText: sanitized,
    reasons: ['Payload passed all active protection policy checks.'],
    estimatedTokens,
  };
}

export function createPreviewText(text: string): string {
  const safe = text
    .replace(/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, '[private-key]')
    .replace(/-----BEGIN [A-Z ]*PRIVATE KEY-----/g, '[private-key]')
    .replace(EMAIL_REGEX, '[email]')
    .replace(SSN_REGEX, '[ssn]')
    .replace(/AIza[0-9A-Za-z\-_]{20,}/g, '[api-key]')
    .replace(/(sk|rk)_(live|test)_[0-9a-zA-Z]{16,}/g, '[secret-key]')
    .replace(/(ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{20,}/g, '[github-token]')
    .replace(/github_pat_[0-9A-Za-z_]{20,}/g, '[github-token]')
    .replace(/AKIA[0-9A-Z]{16}/g, '[aws-key]')
    .replace(/sk-[0-9A-Za-z\-_]{20,}/g, '[api-key]')
    .replace(/Bearer\s+[A-Za-z0-9\-_.~+/=]{16,}/gi, 'Bearer [token]')
    .replace(/\beyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\b/g, '[jwt]');
  return safe.length > 140 ? `${safe.slice(0, 140)}…` : safe;
}
