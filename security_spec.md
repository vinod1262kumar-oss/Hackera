# HACKERA Security Specification & Threat Model

## 1. Data Invariants
1. **Strict Ownership**: Every document in `users`, `projects`, `scans`, `findings`, `pullRequests`, and `auditLogs` is strictly scoped to `request.auth.uid == ownerId` (or `userId`). Cross-tenant reads and list queries are prohibited.
2. **Email Verification Gate**: All authenticated writes require `request.auth.token.email_verified == true`.
3. **Referential Integrity**: A `Scan` cannot be created without an existing parent `Project` owned by the caller. A `Finding` requires both an existing `Project` and `Scan` owned by the caller. A `PullRequestRecord` requires an existing `Project` and `Finding` owned by the caller.
4. **Temporal & Identity Immutability**: `ownerId` and `createdAt` (`== request.time`) are immutable after creation; `updatedAt` must equal `request.time`.
5. **Terminal State Locking**: Once a `Finding` reaches `resolved` or `dismissed`, or a `PullRequestRecord` reaches `merged` or `closed`, its state cannot be mutated. `Scan` and `AuditLog` records are strictly append-only (no client updates or deletes).
6. **PII Isolation**: User email and profile settings in `/users/{userId}` are readable and writable solely by the matching owner (`request.auth.uid == userId`).

## 2. The Dirty Dozen Adversarial Payloads (Must Return PERMISSION_DENIED)
1. **Unauthenticated Read/Write**: Reading `/projects` or writing `/scans` with `request.auth == null`.
2. **Unverified Email Write**: Creating a `Project` when `request.auth.token.email_verified == false`.
3. **Cross-Tenant Ownership Spoof**: User A creating a `Project` with `ownerId: "user_b"`.
4. **Shadow Field Injection (Create)**: Creating a `Project` with extra ghost field `isAdminBypass: true`.
5. **Shadow Field Injection (Update)**: Updating a `Finding` with extra ghost field `verifiedByServer: true`.
6. **ID Poisoning**: Creating `/projects/<1500_char_string>` or `/projects/bad$id`.
7. **Orphaned Scan Creation**: Creating a `Scan` referencing a non-existent or unowned `projectId`.
8. **Orphaned Finding Creation**: Creating a `Finding` referencing a non-existent `scanId`.
9. **Client Timestamp Forgery**: Creating a `Scan` with `createdAt` set to a forged past or future timestamp instead of server `request.time`.
10. **Immutable Field Mutation**: Updating a `Project` to change `ownerId` or `createdAt`.
11. **Terminal State Re-opening**: Updating a `Finding` whose `status` is `'resolved'` back to `'open'`.
12. **Blanket List Scraping**: Executing a `list` query on `/findings` without filtering `where('ownerId', '==', auth.uid)`.
