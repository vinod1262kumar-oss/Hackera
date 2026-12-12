import type { User as FirebaseUser } from 'firebase/auth';
import {
  Timestamp,
  collection,
  deleteDoc,
  doc,
  getDoc,
  getDocs,
  query,
  serverTimestamp,
  setDoc,
  updateDoc,
  where,
  writeBatch,
} from 'firebase/firestore';
import { OperationType, db, handleFirestoreError } from '../firebase';
import type {
  ActivityItem,
  AgenticAuditResult,
  Assessment,
  AssetType,
  AuditComparisonResult,
  AuditFindingFingerprint,
  Finding,
  FindingConfidence,
  FindingDisposition,
  FindingSeverity,
  FindingStatus,
  GithubFixRun,
  Project,
  ProposedRepoFix,
  ProtectionEvent,
  ProtectionPolicy,
  SecurityReportPayload,
  UserProfile,
} from '../types';
import { apiFetch } from './api';

export interface ServerDetectedFinding {
  ruleKey: string;
  title: string;
  severity: FindingSeverity;
  confidence?: FindingConfidence;
  disposition?: FindingDisposition;
  affectedLocation?: string;
  category: string;
  priorityOrder: number;
  evidence: string;
  plainSummary: string;
  whyItMatters: string;
  nextAction: string;
  remediationGuide: string;
  fixSnippet: string;
  aiEnhanced?: boolean;
}

export interface ServerScanOutcome {
  connectionVerified: boolean;
  connectionMeta: Record<string, unknown>;
  checksRun: number;
  summary: string;
  rawSnapshot: Record<string, unknown>;
  findings: ServerDetectedFinding[];
  errorDetail?: string;
}

function makeId(prefix: string): string {
  const rand =
    typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
      ? crypto.randomUUID().replace(/-/g, '')
      : `${Date.now().toString(36)}${Math.random().toString(36).slice(2, 10)}`;
  return `${prefix}_${rand.slice(0, 24)}`;
}

function toIsoString(val: unknown): string {
  if (val instanceof Timestamp) {
    return val.toDate().toISOString();
  }
  if (typeof val === 'string') return val;
  return new Date().toISOString();
}

function toOptionalIsoString(val: unknown): string | null {
  if (!val) return null;
  if (val instanceof Timestamp) return val.toDate().toISOString();
  if (typeof val === 'string') return val;
  return null;
}

function safeParseJson<T>(raw: unknown, fallback: T): T {
  if (typeof raw !== 'string' || !raw.trim()) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

export async function ensureUserProfile(user: FirebaseUser): Promise<UserProfile> {
  const ref = doc(db, 'users', user.uid);
  try {
    const snap = await getDoc(ref);
    if (snap.exists()) {
      const d = snap.data();
      return {
        uid: user.uid,
        email: String(d.email ?? user.email ?? ''),
        displayName: String(d.displayName ?? user.displayName ?? ''),
        photoUrl: String(d.photoUrl ?? user.photoURL ?? ''),
        organization: String(d.organization ?? ''),
        roleTitle: String(d.roleTitle ?? ''),
        preferredStack: String(d.preferredStack ?? ''),
        emailDigestEnabled: d.emailDigestEnabled !== false,
        createdAt: toIsoString(d.createdAt),
        updatedAt: toIsoString(d.updatedAt),
      };
    }

    const email = (user.email || `${user.uid}@hackera.local`).slice(0, 160);
    const displayName = (user.displayName || '').slice(0, 80);
    const photoUrl = (user.photoURL || '').slice(0, 500);

    await setDoc(ref, {
      uid: user.uid,
      email,
      displayName,
      photoUrl,
      organization: '',
      roleTitle: '',
      preferredStack: '',
      emailDigestEnabled: true,
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    });

    const createdSnap = await getDoc(ref);
    const d = createdSnap.data() ?? {};
    return {
      uid: user.uid,
      email: String(d.email ?? email),
      displayName: String(d.displayName ?? displayName),
      photoUrl: String(d.photoUrl ?? photoUrl),
      organization: String(d.organization ?? ''),
      roleTitle: String(d.roleTitle ?? ''),
      preferredStack: String(d.preferredStack ?? ''),
      emailDigestEnabled: d.emailDigestEnabled !== false,
      createdAt: toIsoString(d.createdAt),
      updatedAt: toIsoString(d.updatedAt),
    };
  } catch (err) {
    handleFirestoreError(err, OperationType.WRITE, `users/${user.uid}`);
  }
}

export async function updateUserProfileInFirestore(
  uid: string,
  updates: {
    displayName: string;
    organization: string;
    roleTitle: string;
    preferredStack: string;
    emailDigestEnabled: boolean;
  },
): Promise<UserProfile> {
  const ref = doc(db, 'users', uid);
  try {
    await updateDoc(ref, {
      displayName: updates.displayName.trim().slice(0, 80),
      organization: updates.organization.trim().slice(0, 120),
      roleTitle: updates.roleTitle.trim().slice(0, 80),
      preferredStack: updates.preferredStack.trim().slice(0, 160),
      emailDigestEnabled: Boolean(updates.emailDigestEnabled),
      updatedAt: serverTimestamp(),
    });

    const snap = await getDoc(ref);
    const d = snap.data() ?? {};
    return {
      uid,
      email: String(d.email ?? ''),
      displayName: String(d.displayName ?? ''),
      photoUrl: String(d.photoUrl ?? ''),
      organization: String(d.organization ?? ''),
      roleTitle: String(d.roleTitle ?? ''),
      preferredStack: String(d.preferredStack ?? ''),
      emailDigestEnabled: d.emailDigestEnabled !== false,
      createdAt: toIsoString(d.createdAt),
      updatedAt: toIsoString(d.updatedAt),
    };
  } catch (err) {
    handleFirestoreError(err, OperationType.UPDATE, `users/${uid}`);
  }
}

export async function recordActivity(
  ownerId: string,
  action: string,
  detail: string,
  projectId?: string,
): Promise<void> {
  const id = makeId('act');
  try {
    await setDoc(doc(db, 'activityLogs', id), {
      ownerId,
      ...(projectId ? { projectId } : {}),
      action: action.slice(0, 100),
      detail: detail.slice(0, 1200),
      createdAt: serverTimestamp(),
    });
  } catch {
    // Non-fatal telemetry log
  }
}

export async function loadWorkspaceOverview(uid: string): Promise<{
  projects: Project[];
  findings: Finding[];
  assessments: Assessment[];
  protectionEvents: ProtectionEvent[];
  activity: ActivityItem[];
  githubFixRuns: GithubFixRun[];
}> {
  try {
    const [
      projSnap,
      findSnap,
      assessSnap,
      eventsSnap,
      actSnap,
      runsSnap,
    ] = await Promise.all([
      getDocs(query(collection(db, 'projects'), where('ownerId', '==', uid))),
      getDocs(query(collection(db, 'findings'), where('ownerId', '==', uid))),
      getDocs(query(collection(db, 'assessments'), where('ownerId', '==', uid))),
      getDocs(query(collection(db, 'protectionEvents'), where('ownerId', '==', uid))),
      getDocs(query(collection(db, 'activityLogs'), where('ownerId', '==', uid))),
      getDocs(query(collection(db, 'githubFixRuns'), where('ownerId', '==', uid))),
    ]);

    const projects: Project[] = projSnap.docs.map((docSnap) => {
      const d = docSnap.data();
      return {
        id: docSnap.id,
        ownerId: String(d.ownerId),
        name: String(d.name),
        assetType: d.assetType as AssetType,
        target: String(d.target),
        description: String(d.description ?? ''),
        connectionVerified: Boolean(d.connectionVerified),
        connectionMeta: safeParseJson<Record<string, unknown> | null>(
          d.connectionMetaJson,
          null,
        ),
        lastCheckedAt: toOptionalIsoString(d.lastCheckedAt),
        createdAt: toIsoString(d.createdAt),
        updatedAt: toIsoString(d.updatedAt),
      };
    });

    const findings: Finding[] = findSnap.docs.map((docSnap) => {
      const d = docSnap.data();
      return {
        id: docSnap.id,
        ownerId: String(d.ownerId),
        projectId: String(d.projectId),
        assessmentId: String(d.assessmentId),
        ruleKey: String(d.ruleKey),
        title: String(d.title),
        severity: d.severity as FindingSeverity,
        ...(d.confidence ? { confidence: d.confidence as FindingConfidence } : {}),
        ...(d.disposition ? { disposition: d.disposition as FindingDisposition } : {}),
        ...(typeof d.affectedLocation === 'string' && d.affectedLocation
          ? { affectedLocation: String(d.affectedLocation) }
          : {}),
        category: String(d.category),
        status: d.status as FindingStatus,
        priorityOrder: Number(d.priorityOrder ?? 0),
        evidence: String(d.evidence),
        plainSummary: String(d.plainSummary),
        whyItMatters: String(d.whyItMatters),
        nextAction: String(d.nextAction),
        remediationGuide: String(d.remediationGuide),
        fixSnippet: String(d.fixSnippet ?? ''),
        aiEnhanced: Boolean(d.aiEnhanced),
        verifiedAt: toOptionalIsoString(d.verifiedAt),
        verificationNote: String(d.verificationNote ?? ''),
        createdAt: toIsoString(d.createdAt),
        updatedAt: toIsoString(d.updatedAt),
      };
    });

    const assessments: Assessment[] = assessSnap.docs.map((docSnap) => {
      const d = docSnap.data();
      return {
        id: docSnap.id,
        ownerId: String(d.ownerId),
        projectId: String(d.projectId),
        triggerType: d.triggerType as Assessment['triggerType'],
        status: d.status as 'completed' | 'failed',
        summary: String(d.summary),
        checksRun: Number(d.checksRun ?? 0),
        findingsCount: Number(d.findingsCount ?? 0),
        errorDetail: d.errorDetail ? String(d.errorDetail) : null,
        rawSnapshot: safeParseJson<Record<string, unknown> | null>(
          d.rawSnapshotJson,
          null,
        ),
        createdAt: toIsoString(d.createdAt),
      };
    });

    const protectionEvents: ProtectionEvent[] = eventsSnap.docs.map((docSnap) => {
      const d = docSnap.data();
      return {
        id: docSnap.id,
        ownerId: String(d.ownerId),
        projectId: String(d.projectId),
        source: d.source as ProtectionEvent['source'],
        decision: d.decision as ProtectionEvent['decision'],
        ruleTriggered: String(d.ruleTriggered ?? ''),
        payloadPreview: String(d.payloadPreview ?? ''),
        estimatedTokens: Number(d.estimatedTokens ?? 0),
        createdAt: toIsoString(d.createdAt),
      };
    });

    const activity: ActivityItem[] = actSnap.docs.map((docSnap) => {
      const d = docSnap.data();
      return {
        id: docSnap.id,
        ownerId: String(d.ownerId),
        projectId: d.projectId ? String(d.projectId) : undefined,
        action: String(d.action),
        detail: String(d.detail),
        createdAt: toIsoString(d.createdAt),
      };
    });

    const githubFixRuns: GithubFixRun[] = runsSnap.docs.map((docSnap) => {
      const d = docSnap.data();
      return {
        id: docSnap.id,
        ownerId: String(d.ownerId),
        projectId: d.projectId ? String(d.projectId) : undefined,
        repoFullName: String(d.repoFullName),
        baseBranch: String(d.baseBranch),
        fixBranch: String(d.fixBranch),
        prNumber: typeof d.prNumber === 'number' ? d.prNumber : null,
        prUrl: d.prUrl ? String(d.prUrl) : null,
        status: d.status as 'completed' | 'failed',
        fixesAppliedCount: Number(d.fixesAppliedCount ?? 0),
        appliedFixes: safeParseJson(d.appliedFixesJson, []),
        summary: String(d.summary),
        createdAt: toIsoString(d.createdAt),
      };
    });

    projects.sort(
      (a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime(),
    );
    findings.sort((a, b) => a.priorityOrder - b.priorityOrder);
    assessments.sort(
      (a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime(),
    );
    protectionEvents.sort(
      (a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime(),
    );
    activity.sort(
      (a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime(),
    );
    githubFixRuns.sort(
      (a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime(),
    );

    return {
      projects,
      findings,
      assessments: assessments.slice(0, 40),
      protectionEvents: protectionEvents.slice(0, 60),
      activity: activity.slice(0, 60),
      githubFixRuns: githubFixRuns.slice(0, 25),
    };
  } catch (err) {
    handleFirestoreError(err, OperationType.LIST, 'workspace');
  }
}

async function runServerCheck(
  assetType: AssetType,
  target: string,
  projectName: string,
  snippetContent?: string,
): Promise<ServerScanOutcome> {
  if (assetType === 'website') {
    const res = await apiFetch<{ outcome: ServerScanOutcome }>('/api/scan/website', {
      method: 'POST',
      body: JSON.stringify({ target, projectName }),
    });
    return res.outcome;
  }
  if (assetType === 'github') {
    const res = await apiFetch<{ outcome: ServerScanOutcome }>('/api/scan/github', {
      method: 'POST',
      body: JSON.stringify({ target, projectName }),
    });
    return res.outcome;
  }
  const res = await apiFetch<{ outcome: ServerScanOutcome }>('/api/scan/snippet', {
    method: 'POST',
    body: JSON.stringify({ content: snippetContent ?? '', projectName }),
  });
  return res.outcome;
}

async function persistOutcomeToFirestore(opts: {
  uid: string;
  projectId: string;
  triggerType: Assessment['triggerType'];
  outcome: ServerScanOutcome;
}): Promise<{ assessmentId: string; summary: string }> {
  const { uid, projectId, triggerType, outcome } = opts;
  const assessmentId = makeId('asmt');

  const metaJson = JSON.stringify(outcome.connectionMeta ?? {}).slice(0, 4000);
  const snapshotJson = JSON.stringify(outcome.rawSnapshot ?? {}).slice(0, 16000);

  await setDoc(doc(db, 'assessments', assessmentId), {
    ownerId: uid,
    projectId,
    triggerType,
    status: outcome.connectionVerified ? 'completed' : 'failed',
    summary: outcome.summary.slice(0, 2000),
    checksRun: Math.max(0, Math.floor(outcome.checksRun)),
    findingsCount: Math.max(0, outcome.findings.length),
    ...(outcome.errorDetail
      ? { errorDetail: outcome.errorDetail.slice(0, 1000) }
      : {}),
    rawSnapshotJson: snapshotJson,
    createdAt: serverTimestamp(),
  });

  await updateDoc(doc(db, 'projects', projectId), {
    connectionVerified: outcome.connectionVerified,
    connectionMetaJson: metaJson,
    lastCheckedAt: serverTimestamp(),
    updatedAt: serverTimestamp(),
  });

  if (!outcome.connectionVerified) {
    return { assessmentId, summary: outcome.summary };
  }

  const existingSnap = await getDocs(
    query(collection(db, 'findings'), where('ownerId', '==', uid)),
  );
  const projectFindingDocs = existingSnap.docs.filter(
    (dSnap) => String(dSnap.data().projectId) === projectId,
  );

  const detectedByKey = new Map<string, ServerDetectedFinding>();
  for (const f of outcome.findings) {
    detectedByKey.set(f.ruleKey, f);
  }

  const existingByKey = new Map<
    string,
    { id: string; status: FindingStatus; verificationNote: string }
  >();

  for (const dSnap of projectFindingDocs) {
    const d = dSnap.data();
    const ruleKey = String(d.ruleKey);
    const status = d.status as FindingStatus;
    existingByKey.set(ruleKey, {
      id: dSnap.id,
      status,
      verificationNote: String(d.verificationNote ?? ''),
    });

    if (
      (status === 'open' || status === 'in_progress') &&
      !detectedByKey.has(ruleKey)
    ) {
      await updateDoc(doc(db, 'findings', dSnap.id), {
        status: 'verified_resolved',
        verifiedAt: serverTimestamp(),
        verificationNote: `Confirmed absent in ${triggerType.replace('_', ' ')} (${assessmentId}).`,
        updatedAt: serverTimestamp(),
      });
    }
  }

  for (const detected of outcome.findings) {
    const existing = existingByKey.get(detected.ruleKey);
    if (existing) {
      const nextStatus: FindingStatus =
        existing.status === 'verified_resolved' ? 'open' : existing.status;
      await updateDoc(doc(db, 'findings', existing.id), {
        assessmentId,
        severity: detected.severity,
        ...(detected.confidence ? { confidence: detected.confidence } : {}),
        ...(detected.disposition ? { disposition: detected.disposition } : {}),
        ...(detected.affectedLocation
          ? { affectedLocation: detected.affectedLocation.slice(0, 300) }
          : {}),
        priorityOrder: detected.priorityOrder,
        evidence: detected.evidence.slice(0, 4000),
        status: nextStatus,
        ...(nextStatus === 'open' && existing.status === 'verified_resolved'
          ? {
              verificationNote: 'Re-detected in latest security check.',
            }
          : {}),
        updatedAt: serverTimestamp(),
      });
    } else {
      const findingId = makeId('fnd');
      await setDoc(doc(db, 'findings', findingId), {
        ownerId: uid,
        projectId,
        assessmentId,
        ruleKey: detected.ruleKey.slice(0, 260),
        title: detected.title.slice(0, 260),
        severity: detected.severity,
        ...(detected.confidence ? { confidence: detected.confidence } : {}),
        ...(detected.disposition ? { disposition: detected.disposition } : {}),
        ...(detected.affectedLocation
          ? { affectedLocation: detected.affectedLocation.slice(0, 300) }
          : {}),
        category: detected.category.slice(0, 80),
        status: 'open',
        priorityOrder: Math.max(0, Math.floor(detected.priorityOrder)),
        evidence: detected.evidence.slice(0, 4000),
        plainSummary: detected.plainSummary.slice(0, 4000),
        whyItMatters: detected.whyItMatters.slice(0, 4000),
        nextAction: detected.nextAction.slice(0, 2000),
        remediationGuide: detected.remediationGuide.slice(0, 6000),
        fixSnippet: (detected.fixSnippet ?? '').slice(0, 8000),
        aiEnhanced: Boolean(detected.aiEnhanced),
        verificationNote: '',
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });
    }
  }

  return { assessmentId, summary: outcome.summary };
}

export function compareAuditFingerprints(params: {
  previousAssessmentId: string;
  previousAuditDate: string;
  previousFindings: AuditFindingFingerprint[];
  currentFindings: AuditFindingFingerprint[];
}): AuditComparisonResult {
  const prevMap = new Map<string, AuditFindingFingerprint>();
  for (const pf of params.previousFindings) prevMap.set(pf.ruleKey, pf);

  const currMap = new Map<string, AuditFindingFingerprint>();
  for (const cf of params.currentFindings) currMap.set(cf.ruleKey, cf);

  const resolved: AuditFindingFingerprint[] = [];
  const newlyDetected: AuditFindingFingerprint[] = [];
  const unchanged: AuditFindingFingerprint[] = [];

  for (const [key, pf] of prevMap.entries()) {
    if (!currMap.has(key)) resolved.push(pf);
    else unchanged.push(currMap.get(key)!);
  }
  for (const [key, cf] of currMap.entries()) {
    if (!prevMap.has(key)) newlyDetected.push(cf);
  }

  return {
    previousAssessmentId: params.previousAssessmentId,
    previousAuditDate: params.previousAuditDate,
    resolved,
    newlyDetected,
    unchanged,
  };
}

export async function saveAgenticAuditToFirestore(
  uid: string,
  audit: AgenticAuditResult,
): Promise<{
  projectId: string;
  assessmentId: string;
  comparison: AuditComparisonResult | null;
}> {
  try {
    const existingProjSnap = await getDocs(
      query(collection(db, 'projects'), where('ownerId', '==', uid)),
    );
    const normalizedTarget = audit.target.trim().toLowerCase();
    const matchedProj = existingProjSnap.docs.find((dSnap) => {
      const d = dSnap.data();
      return (
        d.assetType === audit.targetType &&
        String(d.target ?? '').trim().toLowerCase() === normalizedTarget
      );
    });

    let projectId: string;
    let previousAssessment: Assessment | null = null;

    if (matchedProj) {
      projectId = matchedProj.id;
      const assessSnap = await getDocs(
        query(collection(db, 'assessments'), where('ownerId', '==', uid)),
      );
      const completedForProject = assessSnap.docs
        .map((dSnap) => {
          const d = dSnap.data();
          return {
            id: dSnap.id,
            ownerId: String(d.ownerId),
            projectId: String(d.projectId),
            triggerType: d.triggerType as Assessment['triggerType'],
            status: d.status as 'completed' | 'failed',
            summary: String(d.summary),
            checksRun: Number(d.checksRun ?? 0),
            findingsCount: Number(d.findingsCount ?? 0),
            errorDetail: d.errorDetail ? String(d.errorDetail) : null,
            rawSnapshot: safeParseJson<Record<string, unknown> | null>(
              d.rawSnapshotJson,
              null,
            ),
            createdAt: toIsoString(d.createdAt),
          };
        })
        .filter(
          (a) => a.projectId === projectId && a.status === 'completed',
        )
        .sort(
          (a, b) =>
            new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime(),
        );

      previousAssessment =
        completedForProject.find((a) => a.triggerType === 'agentic_audit') ??
        completedForProject[0] ??
        null;
    } else {
      projectId = makeId('proj');
      await setDoc(doc(db, 'projects', projectId), {
        ownerId: uid,
        name: audit.targetName.slice(0, 100),
        assetType: audit.targetType,
        target: audit.target.slice(0, 400),
        description: 'Audited with HACKERA Agentic Auditor',
        connectionVerified: audit.connectionVerified,
        connectionMetaJson: JSON.stringify(audit.connectionMeta ?? {}).slice(0, 4000),
        lastCheckedAt: serverTimestamp(),
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });

      await setDoc(doc(db, 'protectionPolicies', projectId), {
        ownerId: uid,
        projectId,
        blockPromptInjection: true,
        redactPii: true,
        blockSecretLeakage: true,
        maxPayloadChars: 16000,
        rateLimitPerMin: 60,
        monthlyAiBudgetUsd: 100,
        allowedOrigins: '',
        guardKeyPrefix: '',
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });

      await apiFetch('/api/protect/sync', {
        method: 'POST',
        body: JSON.stringify({
          projectId,
          rules: {
            blockPromptInjection: true,
            redactPii: true,
            blockSecretLeakage: true,
            maxPayloadChars: 16000,
            rateLimitPerMin: 60,
            monthlyAiBudgetUsd: 100,
            allowedOrigins: '',
          },
        }),
      }).catch(() => undefined);
    }

    let previousFingerprints: AuditFindingFingerprint[] = [];
    if (previousAssessment) {
      const snapList = previousAssessment.rawSnapshot?.findingFingerprints;
      if (Array.isArray(snapList)) {
        previousFingerprints = snapList.filter(
          (item): item is AuditFindingFingerprint =>
            Boolean(item && typeof item === 'object' && 'ruleKey' in item),
        );
      } else {
        const prevFindingsSnap = await getDocs(
          query(collection(db, 'findings'), where('ownerId', '==', uid)),
        );
        previousFingerprints = prevFindingsSnap.docs
          .map((dSnap) => dSnap.data())
          .filter(
            (d) =>
              String(d.projectId) === projectId &&
              (d.status === 'open' || d.status === 'in_progress'),
          )
          .map((d) => ({
            ruleKey: String(d.ruleKey),
            title: String(d.title),
            severity: d.severity as FindingSeverity,
            disposition: d.disposition as FindingDisposition | undefined,
            affectedLocation:
              typeof d.affectedLocation === 'string'
                ? d.affectedLocation
                : undefined,
          }));
      }
    }

    const { assessmentId } = await persistOutcomeToFirestore({
      uid,
      projectId,
      triggerType: 'agentic_audit',
      outcome: {
        connectionVerified: audit.connectionVerified,
        connectionMeta: audit.connectionMeta,
        checksRun: audit.checksRun,
        summary: audit.overallSummary,
        rawSnapshot: audit.rawSnapshot,
        findings: audit.findings,
        errorDetail: audit.errorDetail,
      },
    });

    const currentFingerprints: AuditFindingFingerprint[] = audit.findings.map((f) => ({
      ruleKey: f.ruleKey,
      title: f.title,
      severity: f.severity,
      disposition: f.disposition,
      affectedLocation: f.affectedLocation,
    }));

    const comparison =
      previousAssessment && audit.connectionVerified
        ? compareAuditFingerprints({
            previousAssessmentId: previousAssessment.id,
            previousAuditDate: previousAssessment.createdAt,
            previousFindings: previousFingerprints,
            currentFindings: currentFingerprints,
          })
        : null;

    await recordActivity(
      uid,
      'agentic_audit_completed',
      `Agentic audit (${audit.auditId}) on "${audit.targetName}" (${audit.targetType}): ${audit.findings.length} finding(s) across ${audit.checksRun} checks`,
      projectId,
    );

    return { projectId, assessmentId, comparison };
  } catch (err) {
    if (
      err instanceof Error &&
      err.message.includes('Missing or insufficient permissions')
    ) {
      handleFirestoreError(err, OperationType.WRITE, 'assessments');
    }
    throw err;
  }
}

export async function connectAndScanProject(
  uid: string,
  input: {
    name: string;
    assetType: AssetType;
    target: string;
    description?: string;
    snippetContent?: string;
  },
): Promise<{ projectId: string; summary: string }> {
  try {
    const cleanName = input.name.trim().slice(0, 100);
    const cleanTarget = input.target.trim().slice(0, 400);
    const outcome = await runServerCheck(
      input.assetType,
      cleanTarget,
      cleanName,
      input.snippetContent,
    );

    const projectId = makeId('proj');
    await setDoc(doc(db, 'projects', projectId), {
      ownerId: uid,
      name: cleanName,
      assetType: input.assetType,
      target: cleanTarget,
      description: (input.description ?? '').trim().slice(0, 400),
      connectionVerified: outcome.connectionVerified,
      connectionMetaJson: JSON.stringify(outcome.connectionMeta ?? {}).slice(0, 4000),
      lastCheckedAt: serverTimestamp(),
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    });

    await setDoc(doc(db, 'protectionPolicies', projectId), {
      ownerId: uid,
      projectId,
      blockPromptInjection: true,
      redactPii: true,
      blockSecretLeakage: true,
      maxPayloadChars: 16000,
      rateLimitPerMin: 60,
      monthlyAiBudgetUsd: 100,
      allowedOrigins: '',
      guardKeyPrefix: '',
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    });

    await apiFetch('/api/protect/sync', {
      method: 'POST',
      body: JSON.stringify({
        projectId,
        rules: {
          blockPromptInjection: true,
          redactPii: true,
          blockSecretLeakage: true,
          maxPayloadChars: 16000,
          rateLimitPerMin: 60,
          monthlyAiBudgetUsd: 100,
          allowedOrigins: '',
        },
      }),
    }).catch(() => undefined);

    const { summary } = await persistOutcomeToFirestore({
      uid,
      projectId,
      triggerType: 'initial_check',
      outcome,
    });

    await recordActivity(
      uid,
      'project_connected',
      `Connected "${cleanName}" (${input.assetType}) — ${summary}`,
      projectId,
    );

    return { projectId, summary };
  } catch (err) {
    if (err instanceof Error && err.message.includes('Missing or insufficient permissions')) {
      handleFirestoreError(err, OperationType.WRITE, 'projects');
    }
    throw err;
  }
}

export async function upsertGithubProjectFromScan(
  uid: string,
  repoFullName: string,
  outcome: ServerScanOutcome,
  triggerType: Assessment['triggerType'] = 'action_center_inspect',
): Promise<{ project: Project; summary: string }> {
  try {
    const existingSnap = await getDocs(
      query(collection(db, 'projects'), where('ownerId', '==', uid)),
    );
    const matchedDoc = existingSnap.docs.find((dSnap) => {
      const data = dSnap.data();
      return data.assetType === 'github' && data.target === repoFullName;
    });

    let projectId: string;
    if (matchedDoc) {
      projectId = matchedDoc.id;
    } else {
      projectId = makeId('proj');
      await setDoc(doc(db, 'projects', projectId), {
        ownerId: uid,
        name: repoFullName.slice(0, 100),
        assetType: 'github',
        target: repoFullName.slice(0, 400),
        description: 'Monitored GitHub repository in HACKERA',
        connectionVerified: outcome.connectionVerified,
        connectionMetaJson: JSON.stringify(outcome.connectionMeta ?? {}).slice(0, 4000),
        lastCheckedAt: serverTimestamp(),
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });

      await setDoc(doc(db, 'protectionPolicies', projectId), {
        ownerId: uid,
        projectId,
        blockPromptInjection: true,
        redactPii: true,
        blockSecretLeakage: true,
        maxPayloadChars: 16000,
        rateLimitPerMin: 60,
        monthlyAiBudgetUsd: 100,
        allowedOrigins: '',
        guardKeyPrefix: '',
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });
    }

    const { summary } = await persistOutcomeToFirestore({
      uid,
      projectId,
      triggerType,
      outcome,
    });

    const projSnap = await getDoc(doc(db, 'projects', projectId));
    const d = projSnap.data() ?? {};
    const project: Project = {
      id: projectId,
      ownerId: uid,
      name: String(d.name ?? repoFullName),
      assetType: 'github',
      target: String(d.target ?? repoFullName),
      description: String(d.description ?? ''),
      connectionVerified: Boolean(d.connectionVerified),
      connectionMeta: safeParseJson(d.connectionMetaJson, null),
      lastCheckedAt: toOptionalIsoString(d.lastCheckedAt),
      createdAt: toIsoString(d.createdAt),
      updatedAt: toIsoString(d.updatedAt),
    };

    return { project, summary };
  } catch (err) {
    handleFirestoreError(err, OperationType.WRITE, 'projects');
  }
}

export async function runProjectRecheck(
  uid: string,
  project: Project,
  snippetContent?: string,
): Promise<{ summary: string }> {
  const outcome = await runServerCheck(
    project.assetType,
    project.target,
    project.name,
    snippetContent,
  );
  const { summary } = await persistOutcomeToFirestore({
    uid,
    projectId: project.id,
    triggerType: 'manual_recheck',
    outcome,
  });
  await recordActivity(
    uid,
    'project_rechecked',
    `Re-checked "${project.name}": ${summary}`,
    project.id,
  );
  return { summary };
}

export async function updateFindingStatusInFirestore(
  uid: string,
  finding: Finding,
  status: FindingStatus,
  note?: string,
): Promise<Finding> {
  if (finding.status === 'accepted_risk' && status === 'verified_resolved') {
    throw new Error('Reopen an accepted-risk finding and run a live verification check first.');
  }
  const ref = doc(db, 'findings', finding.id);
  try {
    await updateDoc(ref, {
      status,
      ...(note !== undefined ? { verificationNote: note.slice(0, 2000) } : {}),
      updatedAt: serverTimestamp(),
    });
    await recordActivity(
      uid,
      'finding_status_updated',
      `Updated "${finding.title}" to ${status.replace('_', ' ')}`,
      finding.projectId,
    );
    return {
      ...finding,
      status,
      verificationNote: note ?? finding.verificationNote,
      updatedAt: new Date().toISOString(),
    };
  } catch (err) {
    handleFirestoreError(err, OperationType.UPDATE, `findings/${finding.id}`);
  }
}

export async function verifyFindingFixLive(
  uid: string,
  finding: Finding,
  project: Project,
  updatedSnippet?: string,
): Promise<{
  verified: boolean;
  message: string;
  finding: Finding;
}> {
  if (project.assetType === 'snippet' && !updatedSnippet?.trim()) {
    throw new Error('Paste your updated code or configuration to verify the fix.');
  }

  const outcome = await runServerCheck(
    project.assetType,
    project.target,
    project.name,
    updatedSnippet,
  );

  const { summary } = await persistOutcomeToFirestore({
    uid,
    projectId: project.id,
    triggerType: 'fix_verification',
    outcome,
  });

  if (!outcome.connectionVerified) {
    return {
      verified: false,
      message: outcome.errorDetail ?? 'Could not reach target during verification.',
      finding,
    };
  }

  const stillPresent = outcome.findings.some((f) => f.ruleKey === finding.ruleKey);
  const verified = !stillPresent;
  const message = verified
    ? `Verified resolved: "${finding.title}" no longer appears in a fresh security check.`
    : `Still detected: "${finding.title}" was still observed (${summary}). Review the remediation steps and verify again.`;

  await recordActivity(
    uid,
    verified ? 'fix_verified_resolved' : 'fix_verification_open',
    verified
      ? `Verified fix for "${finding.title}" on ${project.name}.`
      : `Re-checked "${finding.title}" on ${project.name} — still present.`,
    project.id,
  );

  const updatedSnap = await getDoc(doc(db, 'findings', finding.id));
  const d = updatedSnap.data();
  const nextFinding: Finding = d
    ? {
        ...finding,
        status: d.status as FindingStatus,
        verifiedAt: toOptionalIsoString(d.verifiedAt),
        verificationNote: String(d.verificationNote ?? ''),
        evidence: String(d.evidence ?? finding.evidence),
        updatedAt: toIsoString(d.updatedAt),
      }
    : finding;

  return { verified, message, finding: nextFinding };
}

export async function deleteProjectAndData(uid: string, projectId: string): Promise<void> {
  try {
    const refsToDelete = [];
    const collectionsToClean = [
      'findings',
      'assessments',
      'protectionEvents',
      'protectionPolicies',
    ];
    for (const colName of collectionsToClean) {
      const snap = await getDocs(
        query(collection(db, colName), where('ownerId', '==', uid)),
      );
      for (const docSnap of snap.docs) {
        if (
          String(docSnap.data().projectId) === projectId ||
          (colName === 'protectionPolicies' && docSnap.id === projectId)
        ) {
          refsToDelete.push(docSnap.ref);
        }
      }
    }

    const projSnap = await getDocs(
      query(collection(db, 'projects'), where('ownerId', '==', uid)),
    );
    for (const docSnap of projSnap.docs) {
      if (docSnap.id === projectId) {
        refsToDelete.push(docSnap.ref);
      }
    }

    for (let i = 0; i < refsToDelete.length; i += 400) {
      const batch = writeBatch(db);
      for (const ref of refsToDelete.slice(i, i + 400)) {
        batch.delete(ref);
      }
      await batch.commit();
    }

    await apiFetch(`/api/protect/project/${encodeURIComponent(projectId)}`, {
      method: 'DELETE',
    }).catch(() => undefined);
    await recordActivity(uid, 'project_deleted', `Removed project ${projectId}.`);
  } catch (err) {
    handleFirestoreError(err, OperationType.DELETE, `projects/${projectId}`);
  }
}

export async function loadProtectionPolicyAndEvents(
  uid: string,
  projectId: string,
): Promise<{ policy: ProtectionPolicy; events: ProtectionEvent[] }> {
  try {
    const policyRef = doc(db, 'protectionPolicies', projectId);
    const policiesSnap = await getDocs(
      query(collection(db, 'protectionPolicies'), where('ownerId', '==', uid)),
    );
    let policyDoc = policiesSnap.docs.find((dSnap) => dSnap.id === projectId);
    if (!policyDoc) {
      await setDoc(policyRef, {
        ownerId: uid,
        projectId,
        blockPromptInjection: true,
        redactPii: true,
        blockSecretLeakage: true,
        maxPayloadChars: 16000,
        rateLimitPerMin: 60,
        monthlyAiBudgetUsd: 100,
        allowedOrigins: '',
        guardKeyPrefix: '',
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });
      const createdSnap = await getDoc(policyRef);
      policyDoc = createdSnap.exists() ? createdSnap : undefined;
    }

    const d = policyDoc?.data() ?? {};
    const eventsSnap = await getDocs(
      query(collection(db, 'protectionEvents'), where('ownerId', '==', uid)),
    );

    const liveRes = await apiFetch<{
      guardKeyPrefix: string | null;
      events: ProtectionEvent[];
    }>(`/api/protect/live-events/${encodeURIComponent(projectId)}`).catch(() => null);

    const policy: ProtectionPolicy = {
      id: policyDoc?.id ?? projectId,
      ownerId: uid,
      projectId,
      blockPromptInjection: d.blockPromptInjection !== false,
      redactPii: d.redactPii !== false,
      blockSecretLeakage: d.blockSecretLeakage !== false,
      maxPayloadChars: Number(d.maxPayloadChars ?? 16000),
      rateLimitPerMin: Number(d.rateLimitPerMin ?? 60),
      monthlyAiBudgetUsd: Number(d.monthlyAiBudgetUsd ?? 100),
      allowedOrigins: String(d.allowedOrigins ?? ''),
      guardKeyPrefix: String(liveRes?.guardKeyPrefix || d.guardKeyPrefix || ''),
      updatedAt: toIsoString(d.updatedAt),
    };

    const fsEvents: ProtectionEvent[] = eventsSnap.docs
      .filter((docSnap) => String(docSnap.data().projectId) === projectId)
      .map((docSnap) => {
        const ev = docSnap.data();
        return {
          id: docSnap.id,
          ownerId: uid,
          projectId: String(ev.projectId),
          source: ev.source as ProtectionEvent['source'],
          decision: ev.decision as ProtectionEvent['decision'],
          ruleTriggered: String(ev.ruleTriggered ?? ''),
          payloadPreview: String(ev.payloadPreview ?? ''),
          estimatedTokens: Number(ev.estimatedTokens ?? 0),
          createdAt: toIsoString(ev.createdAt),
        };
      });

    // Merge live server events and Firestore events without duplicates
    const seenIds = new Set(fsEvents.map((e) => e.id));
    const merged = [...fsEvents];
    if (liveRes?.events) {
      for (const lev of liveRes.events) {
        if (!seenIds.has(lev.id)) {
          merged.push(lev);
        }
      }
    }
    merged.sort(
      (a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime(),
    );

    return { policy, events: merged.slice(0, 40) };
  } catch (err) {
    handleFirestoreError(err, OperationType.GET, `protectionPolicies/${projectId}`);
  }
}

export async function saveProtectionPolicyInFirestore(
  uid: string,
  projectId: string,
  rules: {
    blockPromptInjection: boolean;
    redactPii: boolean;
    blockSecretLeakage: boolean;
    maxPayloadChars: number;
    rateLimitPerMin: number;
    monthlyAiBudgetUsd: number;
    allowedOrigins: string;
  },
  guardKeyPrefix?: string,
): Promise<ProtectionPolicy> {
  const ref = doc(db, 'protectionPolicies', projectId);
  try {
    await updateDoc(ref, {
      blockPromptInjection: rules.blockPromptInjection,
      redactPii: rules.redactPii,
      blockSecretLeakage: rules.blockSecretLeakage,
      maxPayloadChars: Math.max(256, Math.min(100000, Math.floor(rules.maxPayloadChars))),
      rateLimitPerMin: Math.max(1, Math.min(10000, Math.floor(rules.rateLimitPerMin))),
      monthlyAiBudgetUsd: Math.max(1, Math.min(100000, Math.floor(rules.monthlyAiBudgetUsd))),
      allowedOrigins: rules.allowedOrigins.slice(0, 500),
      ...(guardKeyPrefix !== undefined
        ? { guardKeyPrefix: guardKeyPrefix.slice(0, 40) }
        : {}),
      updatedAt: serverTimestamp(),
    });

    await apiFetch('/api/protect/sync', {
      method: 'POST',
      body: JSON.stringify({ projectId, rules }),
    }).catch(() => undefined);

    await recordActivity(
      uid,
      'policy_updated',
      `Updated runtime guard rules for project ${projectId}.`,
      projectId,
    );

    const snap = await getDoc(ref);
    const d = snap.data() ?? {};
    return {
      id: snap.id,
      ownerId: uid,
      projectId,
      blockPromptInjection: d.blockPromptInjection !== false,
      redactPii: d.redactPii !== false,
      blockSecretLeakage: d.blockSecretLeakage !== false,
      maxPayloadChars: Number(d.maxPayloadChars ?? 16000),
      rateLimitPerMin: Number(d.rateLimitPerMin ?? 60),
      monthlyAiBudgetUsd: Number(d.monthlyAiBudgetUsd ?? 100),
      allowedOrigins: String(d.allowedOrigins ?? ''),
      guardKeyPrefix: String(d.guardKeyPrefix ?? ''),
      updatedAt: toIsoString(d.updatedAt),
    };
  } catch (err) {
    handleFirestoreError(err, OperationType.UPDATE, `protectionPolicies/${projectId}`);
  }
}

export async function recordSandboxProtectionEvent(
  uid: string,
  projectId: string,
  event: {
    decision: 'allowed' | 'blocked' | 'redacted';
    ruleTriggered: string;
    payloadPreview: string;
    estimatedTokens: number;
  },
): Promise<ProtectionEvent> {
  const id = makeId('pevt');
  try {
    await setDoc(doc(db, 'protectionEvents', id), {
      ownerId: uid,
      projectId,
      source: 'policy_sandbox_test',
      decision: event.decision,
      ruleTriggered: event.ruleTriggered.slice(0, 120),
      payloadPreview: event.payloadPreview.slice(0, 300),
      estimatedTokens: Math.max(0, Math.floor(event.estimatedTokens)),
      createdAt: serverTimestamp(),
    });
    return {
      id,
      ownerId: uid,
      projectId,
      source: 'policy_sandbox_test',
      decision: event.decision,
      ruleTriggered: event.ruleTriggered,
      payloadPreview: event.payloadPreview,
      estimatedTokens: event.estimatedTokens,
      createdAt: new Date().toISOString(),
    };
  } catch (err) {
    handleFirestoreError(err, OperationType.CREATE, `protectionEvents/${id}`);
  }
}

export async function recordGithubFixRunInFirestore(
  uid: string,
  input: {
    projectId?: string;
    repoFullName: string;
    baseBranch: string;
    fixBranch: string;
    prNumber: number | null;
    prUrl: string | null;
    status: 'completed' | 'failed';
    appliedFixes: Array<{
      ruleKey: string;
      title: string;
      filePath: string;
      severity: string;
      summary: string;
    }>;
    summary: string;
  },
): Promise<GithubFixRun> {
  const id = makeId('prrun');
  try {
    await setDoc(doc(db, 'githubFixRuns', id), {
      ownerId: uid,
      ...(input.projectId ? { projectId: input.projectId } : {}),
      repoFullName: input.repoFullName.slice(0, 200),
      baseBranch: input.baseBranch.slice(0, 120),
      fixBranch: input.fixBranch.slice(0, 160),
      ...(input.prNumber !== null ? { prNumber: input.prNumber } : {}),
      ...(input.prUrl ? { prUrl: input.prUrl.slice(0, 500) } : {}),
      status: input.status,
      fixesAppliedCount: input.appliedFixes.length,
      appliedFixesJson: JSON.stringify(input.appliedFixes).slice(0, 12000),
      summary: input.summary.slice(0, 2000),
      createdAt: serverTimestamp(),
    });

    if (input.status === 'completed' && input.projectId && input.appliedFixes.length > 0) {
      const ruleKeys = new Set(input.appliedFixes.map((f) => f.ruleKey));
      const fSnap = await getDocs(
        query(collection(db, 'findings'), where('ownerId', '==', uid)),
      );
      for (const fDoc of fSnap.docs) {
        const fData = fDoc.data();
        if (
          String(fData.projectId) === input.projectId &&
          fData.status === 'open' &&
          ruleKeys.has(String(fData.ruleKey))
        ) {
          await updateDoc(fDoc.ref, {
            status: 'in_progress',
            verificationNote: `Approved Pull Request #${input.prNumber} opened (${input.prUrl}). Merge on GitHub, then click Verify fix.`,
            updatedAt: serverTimestamp(),
          });
        }
      }
    }

    await recordActivity(
      uid,
      input.status === 'completed' ? 'action_center_pr_opened' : 'action_center_pr_failed',
      input.prUrl ? `${input.summary} (${input.prUrl})` : input.summary,
      input.projectId,
    );

    return {
      id,
      ownerId: uid,
      projectId: input.projectId,
      repoFullName: input.repoFullName,
      baseBranch: input.baseBranch,
      fixBranch: input.fixBranch,
      prNumber: input.prNumber,
      prUrl: input.prUrl,
      status: input.status,
      fixesAppliedCount: input.appliedFixes.length,
      appliedFixes: input.appliedFixes,
      summary: input.summary,
      createdAt: new Date().toISOString(),
    };
  } catch (err) {
    handleFirestoreError(err, OperationType.CREATE, `githubFixRuns/${id}`);
  }
}

export async function buildSecurityReportPayload(
  uid: string,
  profile: UserProfile,
): Promise<SecurityReportPayload> {
  const overview = await loadWorkspaceOverview(uid);
  const projMap = new Map(overview.projects.map((p) => [p.id, p]));
  const openFindings = overview.findings.filter(
    (f) => f.status === 'open' || f.status === 'in_progress',
  );

  return {
    generatedAt: new Date().toISOString(),
    workspaceOwner: {
      email: profile.email,
      displayName: profile.displayName,
      organization: profile.organization,
    },
    totals: {
      projects: overview.projects.length,
      assessments: overview.assessments.length,
      openFindings: openFindings.length,
      verifiedResolved: overview.findings.filter(
        (f) => f.status === 'verified_resolved',
      ).length,
      criticalOpen: openFindings.filter((f) => f.severity === 'critical').length,
      highOpen: openFindings.filter((f) => f.severity === 'high').length,
      pullRequestsOpened: overview.githubFixRuns.filter(
        (r) => r.status === 'completed' && Boolean(r.prUrl),
      ).length,
    },
    projects: overview.projects.map((p) => ({
      id: p.id,
      name: p.name,
      assetType: p.assetType,
      target: p.target,
      connectionVerified: p.connectionVerified,
      lastCheckedAt: p.lastCheckedAt,
    })),
    findings: overview.findings.map((f) => ({
      id: f.id,
      projectId: f.projectId,
      projectName: projMap.get(f.projectId)?.name ?? 'Project',
      title: f.title,
      severity: f.severity,
      category: f.category,
      status: f.status,
      evidence: f.evidence,
      nextAction: f.nextAction,
      verifiedAt: f.verifiedAt,
    })),
    recentActions: overview.githubFixRuns,
  };
}
