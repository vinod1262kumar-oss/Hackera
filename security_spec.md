# HACKERA Security Specification & Threat Model

## 1. Data Invariants
1. **Strict Ownership**: Every document in `users`, `projects`, `assessments`, `findings`, `protectionPolicies`, `protectionEvents`, `githubFixRuns`, and `activityLogs` is strictly scoped to `request.auth.uid == ownerId` (or `userId`). Cross-tenant reads and list queries are prohibited.
2. **Email Verification Gate**: All authenticated writes require `request.auth.token.email_verified == true`.
3. **Referential Integrity**: An `Assessment`, `ProtectionPolicy`, or `ProtectionEvent` cannot be created without an existing parent `Project` owned by the caller. A `Finding` requires both an existing `Project` and `Assessment` owned by the caller.
4. **Temporal & Identity Immutability**: `ownerId` and `createdAt` (`== request.time`) are immutable after creation; `updatedAt` must equal `request.time`.
5. **Secret Isolation**: GitHub OAuth / GitHub App access & refresh tokens and API Guard key SHA-256 hashes are stored strictly server-side using AES-256-GCM encryption and never written to client-readable Firestore collections.
6. **Append-Only Audit Records**: `Assessment`, `ProtectionEvent`, `GithubFixRun`, and `ActivityItem` records cannot be mutated (`allow update: if false`).
7. **PII Isolation**: User profile settings in `/users/{userId}` are readable and writable solely by the matching owner (`request.auth.uid == userId`), with `allow list: if false`.

## 2. The Dirty Dozen Adversarial Payloads (Must Return PERMISSION_DENIED)
1. **Unauthenticated Read/Write**: Reading `/projects` or writing `/assessments` with `request.auth == null`.
2. **Unverified Email Write**: Creating a `Project` when `request.auth.token.email_verified == false`.
3. **Cross-Tenant Ownership Spoof**: User A creating a `Project` with `ownerId: "user_b"`.
4. **Shadow Field Injection (Create)**: Creating a `Project` with extra ghost field `isAdminBypass: true`.
5. **Shadow Field Injection (Update)**: Updating a `Finding` with extra ghost field `verifiedByServer: true`.
6. **ID Poisoning**: Creating `/projects/<1500_char_string>` or `/projects/bad$id`.
7. **Orphaned Assessment Creation**: Creating an `Assessment` referencing a non-existent or unowned `projectId`.
8. **Orphaned Finding Creation**: Creating a `Finding` referencing a non-existent `assessmentId`.
9. **Client Timestamp Forgery**: Creating an `Assessment` with `createdAt` set to a forged past or future timestamp instead of server `request.time`.
10. **Immutable Field Mutation**: Updating a `Project` to change `ownerId` or `createdAt`.
11. **Disallowed State Transition**: Moving an `accepted_risk` finding directly to `verified_resolved` without reopening.
12. **Blanket List Scraping**: Executing a `list` query on `/findings` without filtering `where('ownerId', '==', auth.uid)`.
