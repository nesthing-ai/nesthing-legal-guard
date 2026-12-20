import test from 'node:test';
import assert from 'node:assert/strict';
import {
  createApprovalReceipt,
  redactLegalText,
  verifyAuditReceipt,
  verifyReleaseEligibility,
} from '../src/index.ts';

const TEST_SECRET = 'firm-local-kms-hmac-secret-2026';

test('Audit receipt verifies cleanly offline and detects any field or text tampering', () => {
  const input = 'Indemnity cap of £500,000 for client@lawfirm.co.uk.';
  const res = redactLegalText(input, {
    redactAmounts: true,
    signingSecret: TEST_SECRET,
    timestamp: '2026-12-02T15:00:00.000Z',
  });

  const ok = verifyAuditReceipt(res.audit_receipt, {
    inputText: input,
    redactedText: res.redacted_text,
    signingSecret: TEST_SECRET,
  });
  assert.equal(ok.valid, true);
  assert.deepEqual(ok.errors, []);

  // Tamper with total_redactions
  const tampered = { ...res.audit_receipt, total_redactions: 99 };
  const tamperedCheck = verifyAuditReceipt(tampered, { signingSecret: TEST_SECRET });
  assert.equal(tamperedCheck.valid, false);
  assert.ok(tamperedCheck.errors.some((e) => e.includes('receipt_sha256 mismatch')));
  assert.ok(tamperedCheck.errors.some((e) => e.includes('hmac_sha256 signature verification failed')));

  // Wrong signing secret
  const wrongSecret = verifyAuditReceipt(res.audit_receipt, { signingSecret: 'wrong-key' });
  assert.equal(wrongSecret.valid, false);
});

test('HITL Gate: Fail-closed release eligibility enforces approved decision, hash binding, and integrity', () => {
  const docA = redactLegalText('Clause 8.2: Unlimited indemnity by Acme Corp.', {
    customParties: ['Acme Corp'],
  });
  const docB = redactLegalText('Clause 8.2: Modified indemnity by Beta Corp.', {
    customParties: ['Beta Corp'],
  });

  // 1. Valid signed approval for Doc A -> canRelease === true
  const approvedA = createApprovalReceipt(
    {
      request_id: 'req-2026-001',
      redacted_sha256: docA.audit_receipt.redacted_sha256,
      reviewer_id: 'partner.smith@firm.co.uk',
      decision: 'approved',
      notes: 'Verified indemnity cap and PDPA addendum.',
      timestamp: '2026-12-02T15:05:00.000Z',
    },
    TEST_SECRET
  );

  const releaseA = verifyReleaseEligibility(
    approvedA,
    docA.audit_receipt.redacted_sha256,
    TEST_SECRET
  );
  assert.equal(releaseA.canRelease, true);
  assert.deepEqual(releaseA.reasons, []);

  // 2. Document-swap attack (approved Doc A, attempting to release Doc B) -> BLOCKED
  const swapAttack = verifyReleaseEligibility(
    approvedA,
    docB.audit_receipt.redacted_sha256,
    TEST_SECRET
  );
  assert.equal(swapAttack.canRelease, false);
  assert.ok(swapAttack.reasons.some((r) => r.includes('Document hash mismatch')));

  // 3. Non-approved decision ('needs_edit' or 'rejected') -> BLOCKED
  const rejectedA = createApprovalReceipt(
    {
      request_id: 'req-2026-001',
      redacted_sha256: docA.audit_receipt.redacted_sha256,
      reviewer_id: 'partner.smith@firm.co.uk',
      decision: 'rejected',
      notes: 'Uncapped indemnity unacceptable.',
    },
    TEST_SECRET
  );
  const releaseRejected = verifyReleaseEligibility(
    rejectedA,
    docA.audit_receipt.redacted_sha256,
    TEST_SECRET
  );
  assert.equal(releaseRejected.canRelease, false);

  // 4. Post-signing tampering (flipping rejected -> approved) -> BLOCKED
  const forged = { ...rejectedA, decision: 'approved' as const };
  const releaseForged = verifyReleaseEligibility(
    forged,
    docA.audit_receipt.redacted_sha256,
    TEST_SECRET
  );
  assert.equal(releaseForged.canRelease, false);
  assert.ok(releaseForged.reasons.some((r) => r.includes('lineage_sha256 mismatch')));

  // 5. Missing approval -> BLOCKED (fail-closed)
  const missing = verifyReleaseEligibility(null, docA.audit_receipt.redacted_sha256);
  assert.equal(missing.canRelease, false);

  // 6. Empty signingSecret passed by mistake (e.g. missing env var -> '') -> BLOCKED (fail-closed)
  const emptySecretCheck = verifyAuditReceipt(docA.audit_receipt, { signingSecret: '' });
  assert.equal(emptySecretCheck.valid, false);
  const emptyGateSecret = verifyReleaseEligibility(
    approvedA,
    docA.audit_receipt.redacted_sha256,
    ''
  );
  assert.equal(emptyGateSecret.canRelease, false);

  // 7. Replay-window (maxAgeMs) & cross-matter request_id binding -> BLOCKED
  const staleApproval = verifyReleaseEligibility(approvedA, docA.audit_receipt.redacted_sha256, {
    signingSecret: TEST_SECRET,
    maxAgeMs: 60_000,
    nowMs: Date.parse('2026-12-02T16:00:00.000Z'), // 55 mins later
  });
  assert.equal(staleApproval.canRelease, false);
  assert.ok(staleApproval.reasons.some((r) => r.includes('expired')));

  const wrongMatter = verifyReleaseEligibility(approvedA, docA.audit_receipt.redacted_sha256, {
    signingSecret: TEST_SECRET,
    expectedRequestId: 'req-2026-999',
  });
  assert.equal(wrongMatter.canRelease, false);
  assert.ok(wrongMatter.reasons.some((r) => r.includes('request_id mismatch')));
});
