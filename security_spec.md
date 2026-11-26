# Security Specification — SentinelAI Fraud Shield

## 1. Data Invariants
1. **Identity & Ownership**:
   - Every `/users/{userId}` document must have `uid == userId` and `uid == request.auth.uid`.
   - Every `/cards/{cardId}` document must have `ownerId == request.auth.uid`.
   - Every `/transactions/{transactionId}` document must have `ownerId == request.auth.uid` and reference an existing `/cards/{cardId}` owned by `request.auth.uid`.
2. **Privilege Isolation**:
   - Users cannot self-assign `role: "admin"` during `/users/{userId}` creation; `role` must be `"analyst"` on creation and immutable on user update.
3. **Strict Schema & Size Enforcements**:
   - Every string field enforces strict `minLength`, `maxLength`, and regex patterns where applicable (e.g., `last4` matches `^[0-9]{4}$`, `expiry` matches `^(0[1-9]|1[0-2])\/[0-9]{2}$`).
   - Full PAN / CVV numbers are never stored in Firestore; only `last4` and `maskedNumber` are persisted.
4. **Temporal Integrity**:
   - `createdAt` must equal `request.time` on `create` and remain immutable on `update`.
   - `updatedAt` must equal `request.time` on both `create` and `update`.

## 2. The "Dirty Dozen" Payloads
1. **Identity Spoofing on Card Creation**: `{ ownerId: "victim-uid-123", cardholderName: "Attacker", ... }` -> `PERMISSION_DENIED`
2. **Self-Assigned Admin Role**: `{ uid: "attacker-uid", name: "Attacker", role: "admin", ... }` -> `PERMISSION_DENIED`
3. **Shadow Field Injection on Card Update**: `{ status: "frozen", isVerifiedAdmin: true }` -> `PERMISSION_DENIED`
4. **Resource Poisoning (1MB String on Cardholder Name)**: `{ cardholderName: "A".repeat(100000), ... }` -> `PERMISSION_DENIED`
5. **Unverified Email Write**: Authenticated user with `email_verified == false` attempting to create a card -> `PERMISSION_DENIED`
6. **Cross-Tenant Transaction Read/List**: User A attempting to read or list `/transactions` where `ownerId == "user-b"` -> `PERMISSION_DENIED`
7. **Orphaned Transaction Creation**: Creating a transaction referencing a non-existent `cardId` or a card owned by another user -> `PERMISSION_DENIED`
8. **Immutable Field Tampering (`ownerId` or `createdAt`)**: Updating a card to change `ownerId` or `createdAt` -> `PERMISSION_DENIED`
9. **Future/Past Forged Timestamp**: Creating a transaction with `createdAt` not matching `request.time` -> `PERMISSION_DENIED`
10. **Invalid Enum Value (`status: "hacked"`)**: Updating transaction status to `"hacked"` instead of allowed enum -> `PERMISSION_DENIED`
11. **Value Poisoning on Update**: Updating `dailyLimit` to `-500` or `"invalid"` -> `PERMISSION_DENIED`
12. **Path ID Poisoning**: Document ID containing invalid characters or length > 128 -> `PERMISSION_DENIED`
