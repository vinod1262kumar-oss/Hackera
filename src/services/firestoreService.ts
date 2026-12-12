import type { User } from 'firebase/auth';
import {
  collection,
  deleteDoc,
  doc,
  getDoc,
  getDocs,
  limit,
  query,
  serverTimestamp,
  setDoc,
  updateDoc,
  where,
  writeBatch,
} from 'firebase/firestore';
import { db, handleFirestoreError, OperationType } from '../firebase';
import type {
  AuditLogItem,
  FindingRecord,
  ProjectRecord,
  PullRequestItem,
  ScanRecord,
  UserProfile,
} from '../types';
import type { ExecuteScanResponse } from './api';

function generateId(prefix: string): string {
  const rand = crypto.randomUUID().replace(/-/g, '').slice(0, 16);
  return `${prefix}_${rand}`;
}

export async function ensureUserProfile(user: User): Promise<UserProfile> {
  const ref = doc(db, 'users', user.uid);
  try {
    const snap = await getDoc(ref);
    if (snap.exists()) {
      return snap.data() as UserProfile;
    }

    const profile: UserProfile = {
      uid: user.uid,
      displayName: (user.displayName || user.email?.split('@')[0] || 'Security Engineer').slice(0, 120),
      email: (user.email || '').slice(0, 160),
      ...(user.photoURL ? { photoUrl: user.photoURL.slice(0, 500) } : {}),
      githubConnected: false,
      autoScanOnConnect: true,
      requireHumanApprovalForPr: true,
      strictDeploymentGate: true,
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    };
    await setDoc(ref, profile);
    return profile;
  } catch (err) {
    handleFirestoreError(err, OperationType.WRITE, `users/${user.uid}`);
  }
}

export async function updateUserProfileSettings(
  uid: string,
  updates: Partial<
    Pick<
      UserProfile,
      | 'displayName'
      | 'githubConnected'
      | 'githubLogin'
      | 'autoScanOnConnect'
      | 'requireHumanApprovalForPr'
      | 'strictDeploymentGate'
    >
  >,
): Promise<void> {
  const ref = doc(db, 'users', uid);
  try {
    await updateDoc(ref, {
      ...updates,
      updatedAt: serverTimestamp(),
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.UPDATE, `users/${uid}`);
  }
}

function toMillis(val: unknown): number {
  if (!val) return 0;
  if (typeof val === 'object' && val !== null && 'toMillis' in val && typeof (val as { toMillis: () => number }).toMillis === 'function') {
    return (val as { toMillis: () => number }).toMillis();
  }
  if (val instanceof Date) return val.getTime();
  return 0;
}

export async function loadWorkspaceData(uid: string): Promise<{
  projects: ProjectRecord[];
  scans: ScanRecord[];
  findings: FindingRecord[];
  pullRequests: PullRequestItem[];
  auditLogs: AuditLogItem[];
}> {
  try {
    const [projSnap, scanSnap, findSnap, prSnap, logSnap] = await Promise.all([
      getDocs(query(collection(db, 'projects'), where('ownerId', '==', uid), limit(30))),
      getDocs(query(collection(db, 'scans'), where('ownerId', '==', uid), limit(40))),
      getDocs(query(collection(db, 'findings'), where('ownerId', '==', uid), limit(100))),
      getDocs(query(collection(db, 'pullRequests'), where('ownerId', '==', uid), limit(40))),
      getDocs(query(collection(db, 'auditLogs'), where('ownerId', '==', uid), limit(50))),
    ]);

    return {
      projects: projSnap.docs
        .map((d) => ({ id: d.id, ...(d.data() as Omit<ProjectRecord, 'id'>) }))
        .sort((a, b) => toMillis(b.updatedAt) - toMillis(a.updatedAt)),
      scans: scanSnap.docs
        .map((d) => ({ id: d.id, ...(d.data() as Omit<ScanRecord, 'id'>) }))
        .sort((a, b) => toMillis(b.createdAt) - toMillis(a.createdAt)),
      findings: findSnap.docs
        .map((d) => ({ id: d.id, ...(d.data() as Omit<FindingRecord, 'id'>) }))
        .sort((a, b) => toMillis(b.createdAt) - toMillis(a.createdAt)),
      pullRequests: prSnap.docs
        .map((d) => ({ id: d.id, ...(d.data() as Omit<PullRequestItem, 'id'>) }))
        .sort((a, b) => toMillis(b.createdAt) - toMillis(a.createdAt)),
      auditLogs: logSnap.docs
        .map((d) => ({ id: d.id, ...(d.data() as Omit<AuditLogItem, 'id'>) }))
        .sort((a, b) => toMillis(b.createdAt) - toMillis(a.createdAt)),
    };
  } catch (err) {
    handleFirestoreError(err, OperationType.LIST, 'workspace');
  }
}

export async function createProjectRecord(
  uid: string,
  input: {
    name: string;
    repoFullName: string;
    sourceType: 'github' | 'workspace';
    defaultBranch: string;
    language: string;
    visibility: 'public' | 'private' | 'local';
  },
): Promise<ProjectRecord> {
  const projectId = generateId('proj');
  const ref = doc(db, 'projects', projectId);
  const payload = {
    ownerId: uid,
    name: input.name.slice(0, 120),
    repoFullName: input.repoFullName.slice(0, 200),
    sourceType: input.sourceType,
    defaultBranch: input.defaultBranch.slice(0, 80),
    language: input.language.slice(0, 60) || 'TypeScript',
    visibility: input.visibility,
    openCriticalCount: 0,
    openHighCount: 0,
    openMediumCount: 0,
    openLowCount: 0,
    deploymentSafe: true,
    createdAt: serverTimestamp(),
    updatedAt: serverTimestamp(),
  };

  try {
    await setDoc(ref, payload);
    await writeAuditLog(uid, 'project.connect', 'project', projectId, `Connected ${input.repoFullName}`, 'success');
    return { id: projectId, ...payload };
  } catch (err) {
    handleFirestoreError(err, OperationType.CREATE, `projects/${projectId}`);
  }
}

export async function deleteProjectRecord(uid: string, projectId: string): Promise<void> {
  try {
    await deleteDoc(doc(db, 'projects', projectId));
    await writeAuditLog(uid, 'project.remove', 'project', projectId, 'Removed project from workspace', 'success');
  } catch (err) {
    handleFirestoreError(err, OperationType.DELETE, `projects/${projectId}`);
  }
}

export async function persistScanAndFindings(params: {
  uid: string;
  project: ProjectRecord;
  branch: string;
  scanResponse: ExecuteScanResponse;
}): Promise<{ scanId: string }> {
  const { uid, project, branch, scanResponse } = params;
  const scanId = generateId('scan');
  const scanRef = doc(db, 'scans', scanId);

  const summaryText = (
    scanResponse.aiSummary ||
    `Analyzed ${scanResponse.filesAnalyzed} files (${scanResponse.linesAnalyzed} lines): ${scanResponse.counts.critical} critical, ${scanResponse.counts.high} high, ${scanResponse.counts.medium} medium, ${scanResponse.counts.low} low.`
  ).slice(0, 2000);

  try {
    // 1. Write Scan first so Findings security rules can verify exists(/scans/$(scanId))
    await setDoc(scanRef, {
      ownerId: uid,
      projectId: project.id,
      projectName: project.name.slice(0, 120),
      branch: branch.slice(0, 80),
      status: 'completed',
      filesAnalyzed: scanResponse.filesAnalyzed,
      linesAnalyzed: scanResponse.linesAnalyzed,
      durationMs: scanResponse.durationMs,
      criticalCount: scanResponse.counts.critical,
      highCount: scanResponse.counts.high,
      mediumCount: scanResponse.counts.medium,
      lowCount: scanResponse.counts.low,
      secretCount: scanResponse.counts.secret,
      dependencyVulnCount: scanResponse.counts.dependency,
      deploymentGatePassed: scanResponse.deploymentGatePassed,
      summary: summaryText,
      aiAnalysisIncluded: scanResponse.aiAnalysisIncluded,
      createdAt: serverTimestamp(),
    });

    // 2. Batch Findings (capped at 60 per scan for quota efficiency) + Project update + Audit Log
    const batch = writeBatch(db);
    const cappedFindings = scanResponse.findings.slice(0, 60);

    for (const f of cappedFindings) {
      const findingId = generateId('fnd');
      const findingRef = doc(db, 'findings', findingId);
      batch.set(findingRef, {
        ownerId: uid,
        projectId: project.id,
        scanId,
        category: f.category,
        severity: f.severity,
        title: f.title.slice(0, 200),
        ruleId: f.ruleId.slice(0, 80),
        cwe: f.cwe.slice(0, 40),
        filePath: f.filePath.slice(0, 300),
        lineNumber: Math.max(0, f.lineNumber),
        snippet: (f.snippet || '').slice(0, 1000),
        description: f.description.slice(0, 2000),
        remediation: f.remediation.slice(0, 2000),
        status: 'open',
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });
    }

    batch.update(doc(db, 'projects', project.id), {
      lastScanId: scanId,
      openCriticalCount: scanResponse.counts.critical,
      openHighCount: scanResponse.counts.high,
      openMediumCount: scanResponse.counts.medium,
      openLowCount: scanResponse.counts.low,
      deploymentSafe: scanResponse.deploymentGatePassed,
      updatedAt: serverTimestamp(),
    });

    const logId = generateId('log');
    batch.set(doc(db, 'auditLogs', logId), {
      ownerId: uid,
      action: 'scan.completed',
      targetType: 'scan',
      targetId: scanId,
      details: `${project.repoFullName} (${scanResponse.filesAnalyzed} files, ${scanResponse.findings.length} findings)`.slice(0, 1000),
      outcome: 'success',
      createdAt: serverTimestamp(),
    });

    await batch.commit();
    return { scanId };
  } catch (err) {
    handleFirestoreError(err, OperationType.WRITE, `scans/${scanId}`);
  }
}

export async function saveAiPatchOnFinding(
  uid: string,
  findingId: string,
  patch: { aiExplanation: string; suggestedPatch: string; patchedCode: string },
): Promise<void> {
  try {
    await updateDoc(doc(db, 'findings', findingId), {
      aiExplanation: patch.aiExplanation.slice(0, 4000),
      suggestedPatch: patch.suggestedPatch.slice(0, 8000),
      patchedCode: patch.patchedCode.slice(0, 12000),
      status: 'patch_ready',
      updatedAt: serverTimestamp(),
    });
    await writeAuditLog(uid, 'patch.generated', 'patch', findingId, 'AI patch suggestion attached', 'success');
  } catch (err) {
    handleFirestoreError(err, OperationType.UPDATE, `findings/${findingId}`);
  }
}

export async function saveVerificationOnFinding(
  uid: string,
  findingId: string,
  verification: { passed: boolean; notes: string },
): Promise<void> {
  try {
    await updateDoc(doc(db, 'findings', findingId), {
      verificationStatus: verification.passed ? 'passed' : 'failed',
      verificationNotes: verification.notes.slice(0, 2000),
      status: 'patch_ready',
      updatedAt: serverTimestamp(),
    });
    await writeAuditLog(
      uid,
      'patch.verified',
      'patch',
      findingId,
      verification.passed ? 'Regression checks passed' : 'Regression checks failed',
      verification.passed ? 'success' : 'error',
    );
  } catch (err) {
    handleFirestoreError(err, OperationType.UPDATE, `findings/${findingId}`);
  }
}

export async function updateFindingStatus(
  uid: string,
  findingId: string,
  status: 'approved' | 'resolved' | 'dismissed',
  note: string,
): Promise<void> {
  try {
    await updateDoc(doc(db, 'findings', findingId), {
      status,
      updatedAt: serverTimestamp(),
    });
    await writeAuditLog(uid, `finding.${status}`, 'finding', findingId, note.slice(0, 1000), 'success');
  } catch (err) {
    handleFirestoreError(err, OperationType.UPDATE, `findings/${findingId}`);
  }
}

export async function recordPullRequestCreated(params: {
  uid: string;
  projectId: string;
  findingId: string;
  repoFullName: string;
  branchName: string;
  baseBranch: string;
  title: string;
  body: string;
  prNumber: number;
  prUrl: string;
  humanApprovedBy: string;
  verificationPassed: boolean;
}): Promise<string> {
  const prId = generateId('pr');
  try {
    const batch = writeBatch(db);
    batch.set(doc(db, 'pullRequests', prId), {
      ownerId: params.uid,
      projectId: params.projectId,
      findingId: params.findingId,
      repoFullName: params.repoFullName.slice(0, 200),
      branchName: params.branchName.slice(0, 120),
      baseBranch: params.baseBranch.slice(0, 80),
      title: params.title.slice(0, 200),
      body: params.body.slice(0, 4000),
      prNumber: params.prNumber,
      prUrl: params.prUrl.slice(0, 500),
      humanApprovedBy: params.humanApprovedBy.slice(0, 120),
      verificationPassed: params.verificationPassed,
      status: 'open',
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    });

    batch.update(doc(db, 'findings', params.findingId), {
      status: 'pr_opened',
      updatedAt: serverTimestamp(),
    });

    const logId = generateId('log');
    batch.set(doc(db, 'auditLogs', logId), {
      ownerId: params.uid,
      action: 'pr.opened',
      targetType: 'pr',
      targetId: prId,
      details: `Opened PR #${params.prNumber} on ${params.repoFullName}`.slice(0, 1000),
      outcome: 'success',
      createdAt: serverTimestamp(),
    });

    await batch.commit();
    return prId;
  } catch (err) {
    handleFirestoreError(err, OperationType.CREATE, `pullRequests/${prId}`);
  }
}

export async function writeAuditLog(
  uid: string,
  action: string,
  targetType: AuditLogItem['targetType'],
  targetId: string,
  details: string,
  outcome: AuditLogItem['outcome'],
): Promise<void> {
  const logId = generateId('log');
  try {
    await setDoc(doc(db, 'auditLogs', logId), {
      ownerId: uid,
      action: action.slice(0, 100),
      targetType,
      targetId: targetId.slice(0, 128),
      details: details.slice(0, 1000),
      outcome,
      createdAt: serverTimestamp(),
    });
  } catch {
    // Do not cascade errors from secondary audit log writes
  }
}
