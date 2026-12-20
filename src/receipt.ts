import crypto from 'node:crypto';
import type { AuditReceipt, JurisdictionId, ReceiptVerificationResult } from './types.ts';

export const RULESET_VERSION = '1.0.0';

export function sha256Hex(value: string): string {
  return crypto.createHash('sha256').update(value, 'utf8').digest('hex');
}

export function hmacSha256Hex(value: string, secret: string): string {
  return crypto.createHmac('sha256', secret).update(value, 'utf8').digest('hex');
}

export function isSha256Hex(value: unknown): value is string {
  return typeof value === 'string' && /^[0-9a-f]{64}$/i.test(value);
}

export function constantTimeEqualHex(a: string, b: string): boolean {
  if (!isSha256Hex(a) || !isSha256Hex(b)) return false;
  const bufA = Buffer.from(a.toLowerCase(), 'hex');
  const bufB = Buffer.from(b.toLowerCase(), 'hex');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(',')}]`;
  }
  const record = value as Record<string, unknown>;
  const sortedKeys = Object.keys(record).sort();
  const entries = sortedKeys
    .filter((k) => record[k] !== undefined)
    .map((k) => `${JSON.stringify(k)}:${canonicalJson(record[k])}`);
  return `{${entries.join(',')}}`;
}

export interface PolicyHashInput {
  jurisdictions: readonly JurisdictionId[];
  redactAmounts: boolean;
  strictMykadContext: boolean;
  customPartiesCount: number;
}

/**
 * Hashes redaction policy metadata WITHOUT embedding plaintext custom party names,
 * ensuring the audit receipt never leaks confidential client identifiers.
 */
export function computePolicyHash(policy: PolicyHashInput): string {
  return sha256Hex(
    canonicalJson({
      ruleset_version: RULESET_VERSION,
      jurisdictions: [...policy.jurisdictions].sort(),
      redact_amounts: policy.redactAmounts,
      strict_mykad_context: policy.strictMykadContext,
      custom_parties_count: policy.customPartiesCount,
    })
  );
}

const AUDIT_RECEIPT_DOMAIN = 'NESTHING_AUDIT_RECEIPT_V1::';

function isValidIsoTimestamp(value: unknown): value is string {
  return typeof value === 'string' && value.trim().length > 0 && !Number.isNaN(Date.parse(value));
}

function receiptPayloadForDigest(receipt: Omit<AuditReceipt, 'receipt_sha256' | 'hmac_sha256'>): string {
  return (
    AUDIT_RECEIPT_DOMAIN +
    canonicalJson({
      ruleset_version: receipt.ruleset_version,
      timestamp: receipt.timestamp,
      jurisdictions: [...receipt.jurisdictions].sort(),
      policy_hash: receipt.policy_hash,
      input_sha256: receipt.input_sha256,
      redacted_sha256: receipt.redacted_sha256,
      total_redactions: receipt.total_redactions,
    })
  );
}

export function createAuditReceipt(
  params: {
    timestamp: string;
    jurisdictions: readonly JurisdictionId[];
    policy_hash: string;
    input_sha256: string;
    redacted_sha256: string;
    total_redactions: number;
  },
  signingSecret?: string
): AuditReceipt {
  if (signingSecret !== undefined && !signingSecret.trim()) {
    throw new Error('SIGNING_SECRET_INVALID: signingSecret cannot be an empty string.');
  }
  if (!isValidIsoTimestamp(params.timestamp)) {
    throw new Error('RECEIPT_INVALID: timestamp must be a valid ISO-8601 date string.');
  }
  const base = {
    ruleset_version: RULESET_VERSION,
    timestamp: params.timestamp,
    jurisdictions: [...params.jurisdictions].sort() as JurisdictionId[],
    policy_hash: params.policy_hash,
    input_sha256: params.input_sha256,
    redacted_sha256: params.redacted_sha256,
    total_redactions: params.total_redactions,
  };
  const canonicalPayload = receiptPayloadForDigest(base);
  const receipt_sha256 = sha256Hex(canonicalPayload);

  if (signingSecret) {
    return {
      ...base,
      receipt_sha256,
      hmac_sha256: hmacSha256Hex(canonicalPayload, signingSecret),
    };
  }

  return {
    ...base,
    receipt_sha256,
  };
}

export function verifyAuditReceipt(
  receipt: AuditReceipt,
  options: {
    inputText?: string;
    redactedText?: string;
    signingSecret?: string;
  } = {}
): ReceiptVerificationResult {
  const errors: string[] = [];

  if (!receipt || typeof receipt !== 'object') {
    return { valid: false, errors: ['Receipt is missing or malformed.'] };
  }

  if (!isSha256Hex(receipt.input_sha256)) {
    errors.push('Invalid input_sha256 format.');
  }
  if (!isSha256Hex(receipt.redacted_sha256)) {
    errors.push('Invalid redacted_sha256 format.');
  }
  if (!isSha256Hex(receipt.policy_hash)) {
    errors.push('Invalid policy_hash format.');
  }
  if (!isSha256Hex(receipt.receipt_sha256)) {
    errors.push('Invalid receipt_sha256 format.');
  }
  if (!isValidIsoTimestamp(receipt.timestamp)) {
    errors.push('Invalid or missing ISO-8601 timestamp.');
  }

  const canonicalPayload = receiptPayloadForDigest({
    ruleset_version: receipt.ruleset_version,
    timestamp: receipt.timestamp,
    jurisdictions: receipt.jurisdictions || [],
    policy_hash: receipt.policy_hash,
    input_sha256: receipt.input_sha256,
    redacted_sha256: receipt.redacted_sha256,
    total_redactions: receipt.total_redactions,
  });

  const expectedReceiptHash = sha256Hex(canonicalPayload);
  if (!constantTimeEqualHex(receipt.receipt_sha256, expectedReceiptHash)) {
    errors.push('receipt_sha256 mismatch: receipt fields were tampered with.');
  }

  if (options.inputText !== undefined) {
    if (!constantTimeEqualHex(receipt.input_sha256, sha256Hex(String(options.inputText)))) {
      errors.push('input_sha256 mismatch against provided inputText.');
    }
  }

  if (options.redactedText !== undefined) {
    if (!constantTimeEqualHex(receipt.redacted_sha256, sha256Hex(options.redactedText))) {
      errors.push('redacted_sha256 mismatch against provided redactedText.');
    }
  }

  if (options.signingSecret !== undefined) {
    if (!options.signingSecret.trim()) {
      errors.push('signingSecret cannot be empty when verification is requested.');
    } else if (!receipt.hmac_sha256) {
      errors.push('Missing hmac_sha256 signature while signingSecret was required.');
    } else {
      const expectedHmac = hmacSha256Hex(canonicalPayload, options.signingSecret);
      if (!constantTimeEqualHex(receipt.hmac_sha256, expectedHmac)) {
        errors.push('hmac_sha256 signature verification failed.');
      }
    }
  }

  return { valid: errors.length === 0, errors };
}
