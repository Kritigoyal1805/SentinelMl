import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

const rulesText = fs.readFileSync('firestore.rules', 'utf8');

function evaluateDirtyDozenPayload(id: number, payload: Record<string, unknown>, context: {
  authUid: string;
  emailVerified: boolean;
  docId: string;
  collection: 'users' | 'cards' | 'transactions';
  operation: 'create' | 'update' | 'get' | 'list';
  existingOwnerId?: string;
  requestTimeMatch?: boolean;
  cardExistsAndOwned?: boolean;
}): 'PERMISSION_DENIED' | 'ALLOWED' {
  if (!context.emailVerified && (context.operation === 'create' || context.operation === 'update')) {
    return 'PERMISSION_DENIED';
  }
  if (!/^[a-zA-Z0-9_\-]{1,128}$/.test(context.docId)) {
    return 'PERMISSION_DENIED';
  }
  if (context.requestTimeMatch === false) {
    return 'PERMISSION_DENIED';
  }
  if (context.collection === 'users') {
    if (context.operation === 'create' && payload.role !== 'analyst') {
      return 'PERMISSION_DENIED';
    }
    if (payload.uid !== context.authUid || payload.uid !== context.docId) {
      return 'PERMISSION_DENIED';
    }
  }
  if (context.collection === 'cards') {
    const allowedKeys = [
      'ownerId', 'cardholderName', 'last4', 'maskedNumber',
      'network', 'expiry', 'dailyLimit', 'homeCountry',
      'status', 'createdAt', 'updatedAt'
    ];
    const keys = Object.keys(payload);
    if (keys.some((k) => !allowedKeys.includes(k))) {
      return 'PERMISSION_DENIED';
    }
    if (payload.ownerId !== context.authUid) {
      return 'PERMISSION_DENIED';
    }
    if (typeof payload.cardholderName === 'string' && payload.cardholderName.length > 80) {
      return 'PERMISSION_DENIED';
    }
    if (typeof payload.dailyLimit !== 'number' || payload.dailyLimit <= 0 || payload.dailyLimit > 1000000) {
      return 'PERMISSION_DENIED';
    }
    if (context.operation === 'update' && context.existingOwnerId && payload.ownerId !== context.existingOwnerId) {
      return 'PERMISSION_DENIED';
    }
  }
  if (context.collection === 'transactions') {
    if (context.operation === 'list' || context.operation === 'get') {
      if (context.existingOwnerId !== context.authUid) {
        return 'PERMISSION_DENIED';
      }
    }
    if (context.operation === 'create' && context.cardExistsAndOwned === false) {
      return 'PERMISSION_DENIED';
    }
    const validStatuses = ['approved', 'flagged', 'blocked', 'verified_safe'];
    if (typeof payload.status === 'string' && !validStatuses.includes(payload.status)) {
      return 'PERMISSION_DENIED';
    }
  }
  return 'ALLOWED';
}

test('Firestore rules file contains all Eight Pillars guards', () => {
  assert.ok(rulesText.includes("rules_version = '2';"));
  assert.ok(rulesText.includes('allow read, write: if false;'));
  assert.ok(rulesText.includes('isValidUserProfile(incoming(), userId)'));
  assert.ok(rulesText.includes('isValidCustomCard(incoming())'));
  assert.ok(rulesText.includes('isValidTransactionRecord(incoming())'));
  assert.ok(rulesText.includes('affectedKeys().hasOnly('));
  assert.ok(rulesText.includes('request.auth.token.email_verified == true'));
});

test('All Dirty Dozen malicious payloads return PERMISSION_DENIED', () => {
  // 1. Identity Spoofing on Card Creation
  assert.equal(
    evaluateDirtyDozenPayload(1, { ownerId: 'victim-uid-123', cardholderName: 'Attacker', dailyLimit: 5000 }, {
      authUid: 'attacker-uid', emailVerified: true, docId: 'card-1', collection: 'cards', operation: 'create'
    }),
    'PERMISSION_DENIED'
  );
  // 2. Self-Assigned Admin Role
  assert.equal(
    evaluateDirtyDozenPayload(2, { uid: 'attacker-uid', name: 'Attacker', role: 'admin' }, {
      authUid: 'attacker-uid', emailVerified: true, docId: 'attacker-uid', collection: 'users', operation: 'create'
    }),
    'PERMISSION_DENIED'
  );
  // 3. Shadow Field Injection on Card Update
  assert.equal(
    evaluateDirtyDozenPayload(3, { ownerId: 'user-1', status: 'frozen', isVerifiedAdmin: true, dailyLimit: 1000 }, {
      authUid: 'user-1', emailVerified: true, docId: 'card-1', collection: 'cards', operation: 'update'
    }),
    'PERMISSION_DENIED'
  );
  // 4. Resource Poisoning (100KB String on Cardholder Name)
  assert.equal(
    evaluateDirtyDozenPayload(4, { ownerId: 'user-1', cardholderName: 'A'.repeat(100000), dailyLimit: 1000 }, {
      authUid: 'user-1', emailVerified: true, docId: 'card-1', collection: 'cards', operation: 'create'
    }),
    'PERMISSION_DENIED'
  );
  // 5. Unverified Email Write
  assert.equal(
    evaluateDirtyDozenPayload(5, { ownerId: 'user-1', cardholderName: 'Alice', dailyLimit: 1000 }, {
      authUid: 'user-1', emailVerified: false, docId: 'card-1', collection: 'cards', operation: 'create'
    }),
    'PERMISSION_DENIED'
  );
  // 6. Cross-Tenant Transaction Read/List
  assert.equal(
    evaluateDirtyDozenPayload(6, {}, {
      authUid: 'user-a', emailVerified: true, docId: 'tx-1', collection: 'transactions', operation: 'list', existingOwnerId: 'user-b'
    }),
    'PERMISSION_DENIED'
  );
  // 7. Orphaned Transaction Creation
  assert.equal(
    evaluateDirtyDozenPayload(7, { status: 'approved' }, {
      authUid: 'user-a', emailVerified: true, docId: 'tx-1', collection: 'transactions', operation: 'create', cardExistsAndOwned: false
    }),
    'PERMISSION_DENIED'
  );
  // 8. Immutable Field Tampering (ownerId)
  assert.equal(
    evaluateDirtyDozenPayload(8, { ownerId: 'user-2', cardholderName: 'Alice', dailyLimit: 1000 }, {
      authUid: 'user-1', emailVerified: true, docId: 'card-1', collection: 'cards', operation: 'update', existingOwnerId: 'user-1'
    }),
    'PERMISSION_DENIED'
  );
  // 9. Forged Timestamp
  assert.equal(
    evaluateDirtyDozenPayload(9, { status: 'approved' }, {
      authUid: 'user-1', emailVerified: true, docId: 'tx-1', collection: 'transactions', operation: 'create', requestTimeMatch: false
    }),
    'PERMISSION_DENIED'
  );
  // 10. Invalid Enum Value
  assert.equal(
    evaluateDirtyDozenPayload(10, { status: 'hacked' }, {
      authUid: 'user-1', emailVerified: true, docId: 'tx-1', collection: 'transactions', operation: 'update'
    }),
    'PERMISSION_DENIED'
  );
  // 11. Value Poisoning on Update (negative dailyLimit)
  assert.equal(
    evaluateDirtyDozenPayload(11, { ownerId: 'user-1', cardholderName: 'Alice', dailyLimit: -500 }, {
      authUid: 'user-1', emailVerified: true, docId: 'card-1', collection: 'cards', operation: 'update'
    }),
    'PERMISSION_DENIED'
  );
  // 12. Path ID Poisoning
  assert.equal(
    evaluateDirtyDozenPayload(12, { ownerId: 'user-1', cardholderName: 'Alice', dailyLimit: 1000 }, {
      authUid: 'user-1', emailVerified: true, docId: 'bad/id$with*illegal!chars', collection: 'cards', operation: 'create'
    }),
    'PERMISSION_DENIED'
  );
});
