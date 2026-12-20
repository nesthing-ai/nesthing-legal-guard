import {
  canonicalJson,
  constantTimeEqualHex,
  hmacSha256Hex,
  isSha256Hex,
  sha256Hex,
} from './receipt.ts';
import type {
  ApprovalDecision,
  ApprovalGateInput,
  ApprovalReceipt,
  ReleaseEligibilityResult,
} from './types.ts';

export const APPROVAL_SCHEMA_VERSION = '1.0.0';
const APPROVAL_RECEIPT_DOMAIN = 'NESTHING_APPROVAL_RECEIPT_V1::';
const ALLOWED_DECISIONS = new Set<ApprovalDecision>(['approved', 'needs_edit', 'rejected']);

function isValidIsoTimestamp(value: unknown): value is string {
  return typeof value === 'string' && value.trim().length > 0 && !Number.isNaN(Date.parse(value));
}

function approvalPayloadForDigest(
  receipt: Omit<ApprovalReceipt, 'lineage_sha256' | 'hmac_sha256'>
): string {
  return (
    APPROVAL_RECEIPT_DOMAIN +
    canonicalJson({
      schema_version: receipt.schema_version,
      request_id: receipt.request_id,
      redacted_sha256: receipt.redacted_sha256,
      reviewer_id: receipt.reviewer_id,
      decision: receipt.decision,
      notes: receipt.notes,
      timestamp: receipt.timestamp,
    })
  );
}

/**
 * Records a deterministic Human-in-the-Loop (HITL) counsel sign-off bound to the exact
 * SHA-256 digest of the redacted document that was reviewed.
 */
export function createApprovalReceipt(
  input: ApprovalGateInput,
  signingSecret?: string
): ApprovalReceipt {
  const requestId = String(input.request_id || '').trim();
  const reviewerId = String(input.reviewer_id || '').trim();
  const redactedSha256 = String(input.redacted_sha256 || '').trim().toLowerCase();
  const decision = input.decision;
  const notes = String(input.notes ?? '').trim().slice(0, 10_000);
  const timestamp = input.timestamp ?? new Date().toISOString();

  if (!requestId) throw new Error('APPROVAL_INVALID: request_id is required.');
  if (!reviewerId) throw new Error('APPROVAL_INVALID: reviewer_id is required.');
  if (!isSha256Hex(redactedSha256)) {
    throw new Error('APPROVAL_INVALID: redacted_sha256 must be a valid 64-character hex SHA-256 digest.');
  }
  if (!ALLOWED_DECISIONS.has(decision)) {
    throw new Error(`APPROVAL_INVALID: unsupported decision "${String(decision)}".`);
  }
  if (!isValidIsoTimestamp(timestamp)) {
    throw new Error('APPROVAL_INVALID: timestamp must be a valid ISO-8601 date string.');
  }
  if (signingSecret !== undefined && !signingSecret.trim()) {
    throw new Error('SIGNING_SECRET_INVALID: signingSecret cannot be an empty string.');
  }

  const base = {
    schema_version: APPROVAL_SCHEMA_VERSION,
    request_id: requestId,
    redacted_sha256: redactedSha256,
    reviewer_id: reviewerId,
    decision,
    notes,
    timestamp,
  };
  const canonicalPayload = approvalPayloadForDigest(base);
  const lineage_sha256 = sha256Hex(canonicalPayload);

  if (signingSecret) {
    return {
      ...base,
      lineage_sha256,
      hmac_sha256: hmacSha256Hex(canonicalPayload, signingSecret),
    };
  }

  return {
    ...base,
    lineage_sha256,
  };
}

export interface ReleaseEligibilityOptions {
  /** Optional HMAC-SHA256 secret to enforce cryptographic signature verification. */
  signingSecret?: string;
  /** Optional request_id binding to prevent cross-matter approval replay. */
  expectedRequestId?: string;
  /** Optional maximum approval age in milliseconds (prevents stale approval replay). */
  maxAgeMs?: number;
  /** Optional current epoch timestamp in ms (for deterministic testing). */
  nowMs?: number;
}

/**
 * Fail-closed release gate: downstream delivery MUST remain blocked unless every
 * identity, decision, document-hash binding, replay-window, and integrity check succeeds.
 */
export function verifyReleaseEligibility(
  approval: ApprovalReceipt | null | undefined,
  expectedRedactedSha256: string,
  signingSecretOrOptions?: string | ReleaseEligibilityOptions
): ReleaseEligibilityResult {
  const options: ReleaseEligibilityOptions =
    typeof signingSecretOrOptions === 'string'
      ? { signingSecret: signingSecretOrOptions }
      : (signingSecretOrOptions ?? {});
  const { signingSecret, expectedRequestId, maxAgeMs, nowMs } = options;
  const reasons: string[] = [];

  if (!approval || typeof approval !== 'object') {
    return { canRelease: false, reasons: ['Missing approval receipt (fail-closed).'] };
  }

  if (!approval.request_id || !String(approval.request_id).trim()) {
    reasons.push('Missing request_id.');
  } else if (expectedRequestId !== undefined && approval.request_id !== expectedRequestId) {
    reasons.push('request_id mismatch: approval belongs to a different matter/request.');
  }
  if (!approval.reviewer_id || !String(approval.reviewer_id).trim()) {
    reasons.push('Missing reviewer_id: anonymous approvals are forbidden.');
  }
  if (approval.decision !== 'approved') {
    reasons.push(`Decision is "${String(approval.decision)}", not "approved".`);
  }
  if (!isValidIsoTimestamp(approval.timestamp)) {
    reasons.push('Invalid or missing ISO-8601 timestamp.');
  } else if (maxAgeMs !== undefined) {
    const signedAt = Date.parse(approval.timestamp);
    const now = nowMs ?? Date.now();
    if (now - signedAt > maxAgeMs) {
      reasons.push('Approval receipt expired (exceeded maxAgeMs replay window).');
    } else if (signedAt - now > 60_000) {
      reasons.push('Approval timestamp is in the future beyond allowed clock skew.');
    }
  }
  if (!isSha256Hex(expectedRedactedSha256)) {
    reasons.push('Expected redacted_sha256 is invalid.');
  } else if (!constantTimeEqualHex(approval.redacted_sha256, expectedRedactedSha256)) {
    reasons.push('Document hash mismatch: approval was signed for a different document.');
  }

  const canonicalPayload = approvalPayloadForDigest({
    schema_version: approval.schema_version,
    request_id: approval.request_id,
    redacted_sha256: approval.redacted_sha256,
    reviewer_id: approval.reviewer_id,
    decision: approval.decision,
    notes: approval.notes,
    timestamp: approval.timestamp,
  });

  const expectedLineage = sha256Hex(canonicalPayload);
  if (!constantTimeEqualHex(approval.lineage_sha256, expectedLineage)) {
    reasons.push('lineage_sha256 mismatch: approval receipt was altered after signing.');
  }

  if (signingSecret !== undefined) {
    if (!signingSecret.trim()) {
      reasons.push('signingSecret cannot be empty when signature verification is enforced.');
    } else if (!approval.hmac_sha256) {
      reasons.push('Missing hmac_sha256 signature while signingSecret is enforced.');
    } else {
      const expectedHmac = hmacSha256Hex(canonicalPayload, signingSecret);
      if (!constantTimeEqualHex(approval.hmac_sha256, expectedHmac)) {
        reasons.push('hmac_sha256 signature verification failed.');
      }
    }
  }

  return {
    canRelease: reasons.length === 0,
    reasons,
  };
}
