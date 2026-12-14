# TaskBridge Security Specification (Phase 0: Payload-First Security TDD)

## 1. Data Invariants

1. **Identity Integrity**: Every document created by a user must bind its creator/owner UID (`userId`, `assignedBy`) to `request.auth.uid` (unless performed by a verified Admin).
2. **Role Isolation & No Self-Promotion**: Standard users cannot write to `/admins/{uid}` or set `role: "admin"` / `role: "manager"` on their own `/users/{userId}` or `/userDirectory/{userId}` documents during signup or profile updates.
3. **PII Isolation**: `/users/{userId}` contains private email addresses and notification preferences and is strictly readable only by the document owner (`request.auth.uid == userId`) or a verified Admin. Teammate display metadata lives in `/userDirectory/{userId}` with zero email/phone/address PII.
4. **Verification Gate Invariant**: An employee assigned to a task may only transition `status` from `Pending` -> `In Progress`, `In Progress` -> `Submitted`, or `Rejected` -> `In Progress` / `Submitted`. Employees are strictly forbidden from setting `status: "Completed"`.
5. **Terminal State Locking**: Once a task reaches `status == "Completed"`, non-admin users cannot modify or revert the task.
6. **Master Gate on Subcollections**: `/tasks/{taskId}/comments/{commentId}` verifies parent task existence and participant membership (`assignedBy`, `assignedToIds`, or verified Admin) via `get()`.
7. **Temporal Integrity**: `createdAt` must equal `request.time` on creation and is immutable on update; `updatedAt` must equal `request.time` on updates.
8. **Secure List Queries**: No `get()` or `exists()` inside `allow list` blocks. Every `allow list` validates `resource.data` directly (e.g., `resource.data.userId == request.auth.uid`, `request.auth.uid in resource.data.assignedToIds`, or `resource.data.assignedBy == request.auth.uid`).

## 2. The "Dirty Dozen" Adversarial Payloads (Must All Return PERMISSION_DENIED)

1. **Self-Admin Escalation**: Employee creates `/users/{uid}` with `role: "admin"`.
2. **Ghost Field Injection (Shadow Update)**: Employee updates task with extra field `isApprovedOverride: true`.
3. **Employee Direct Completion Bypass**: Employee attempts to update task `status` directly from `In Progress` to `Completed`.
4. **Terminal Task Tampering**: Manager or Employee attempts to modify a task already in `status: "Completed"`.
5. **Identity Spoofing on Task Creation**: Manager creates a task with `assignedBy` set to another manager's UID.
6. **PII Blanket Read Attack**: Authenticated employee performs `get` on `/users/{otherUserId}` to scrape another user's email.
7. **Unverified Admin Email Spoof**: Caller uses admin email token with `email_verified: false`.
8. **ID Poisoning / Resource Exhaustion**: Caller attempts to create `/tasks/{1500-char-id}` or sets `title` to 5000 characters.
9. **Immutable Timestamp Backdating**: Caller attempts to create a task with a client-supplied past `createdAt` or alters `createdAt` during an update.
10. **Unbounded Array Attack**: Caller submits 25 entries in `assignedToIds` or `completionProof`.
11. **Orphaned Comment Creation**: Caller creates a comment under `/tasks/nonexistent_task/comments/c1`.
12. **Cross-User Notification Read/Tamper**: User A attempts to list or mark read notifications belonging to User B (`resource.data.userId != request.auth.uid`).
