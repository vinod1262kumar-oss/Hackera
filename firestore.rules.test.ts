import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';

const rulesPath = path.resolve(process.cwd(), 'firestore.rules');
const rulesContent = fs.readFileSync(rulesPath, 'utf8');

describe('Firestore Security Rules Dirty Dozen Structural Audit', () => {
  it('enforces default-deny global safety net and verified email writes', () => {
    expect(rulesContent).toContain("rules_version = '2';");
    expect(rulesContent).toContain('match /{document=**} {\n      allow read, write: if false;\n    }');
    expect(rulesContent).toContain('request.auth.token.email_verified == true');
  });

  it('guards every collection against shadow fields, ID poisoning, and timestamp forgery', () => {
    for (const helper of [
      'isValidUserProfile',
      'isValidProject',
      'isValidAssessment',
      'isValidFinding',
      'isValidProtectionPolicy',
      'isValidProtectionEvent',
      'isValidGithubFixRun',
      'isValidActivityItem',
    ]) {
      expect(rulesContent).toContain(`function ${helper}(data)`);
    }
    expect(rulesContent).toContain('data.keys().hasAll([');
    expect(rulesContent).toContain('data.keys().hasOnly([');
    expect(rulesContent).toContain('incoming().createdAt == request.time');
    expect(rulesContent).toContain('incoming().updatedAt == request.time');
    expect(rulesContent).toContain('isValidId(');
  });

  it('enforces owner-scoped list queries, append-only logs, and PII isolation', () => {
    expect(rulesContent).toMatch(/match \/users\/\{userId\}[\s\S]*allow list:\s*if false;/);
    expect(rulesContent).toContain('allow list: if isSignedIn() && resource.data.ownerId == request.auth.uid;');
    expect(rulesContent).toContain("!(existing().status == 'accepted_risk' && incoming().status == 'verified_resolved')");
    expect(rulesContent).toMatch(/match \/assessments\/\{assessmentId\}[\s\S]*allow update:\s*if false;/);
    expect(rulesContent).toMatch(/match \/activityLogs\/\{logId\}[\s\S]*allow update:\s*if false;/);
  });
});
