export type {
  Operator,
  OperatorContext,
  OperatorOutput,
  Recognizer,
  RecognizerResult,
  RecognizerSource,
} from './core/types.ts';

export type JurisdictionId = 'sg-my' | 'us-uk';

export interface RedactionRule {
  readonly id: string;
  readonly category: string;
  readonly pattern: RegExp;
  readonly validate?: (match: string, fullText: string, offset: number) => boolean;
  readonly baseScore?: number;
  readonly contextKeywords?: readonly string[];
}

export interface RiskClauseRule {
  readonly id: string;
  readonly pattern: RegExp;
}

export interface JurisdictionPack {
  readonly id: JurisdictionId;
  readonly name: string;
  readonly redactionRules: readonly RedactionRule[];
  readonly riskClauses: readonly RiskClauseRule[];
}

export interface RedactOptions {
  /** Party names or deal codenames to redact case-insensitively with word boundaries. */
  customParties?: string[];
  /** Jurisdiction packs to apply. Defaults to ['us-uk', 'sg-my']. */
  jurisdictions?: JurisdictionId[];
  /** Redact monetary figures (USD, GBP, EUR, SGD, MYR, AUD, CAD, including million/billion shorthand). */
  redactAmounts?: boolean;
  /**
   * When true (default), unhyphenated 12-digit numbers are only redacted as MY_MYKAD
   * if preceded by a nearby identity keyword (e.g. NRIC, MyKad, IC, K/P).
   * Hyphenated YYMMDD-PB-#### format is always redacted when valid.
   */
  strictMykadContext?: boolean;
  /** Optional HMAC-SHA256 signing secret for tamper-evident audit receipts. */
  signingSecret?: string;
  /** Optional deterministic ISO timestamp override (useful for reproducible tests). */
  timestamp?: string;
}

export interface AuditReceipt {
  readonly ruleset_version: string;
  readonly timestamp: string;
  readonly jurisdictions: readonly JurisdictionId[];
  readonly policy_hash: string;
  readonly input_sha256: string;
  readonly redacted_sha256: string;
  readonly total_redactions: number;
  readonly receipt_sha256: string;
  readonly hmac_sha256?: string;
}

export interface RedactionResult {
  readonly redacted_text: string;
  /** Sensitive plaintext-to-token mapping. Keep strictly in memory or encrypted local storage; never log. */
  readonly local_vault: Record<string, string>;
  readonly stats: Record<string, number>;
  readonly total_redactions: number;
  readonly detected_risk_clauses: string[];
  readonly audit_receipt: AuditReceipt;
}

export interface ReceiptVerificationResult {
  readonly valid: boolean;
  readonly errors: string[];
}

export type ApprovalDecision = 'approved' | 'needs_edit' | 'rejected';

export interface ApprovalGateInput {
  readonly request_id: string;
  readonly redacted_sha256: string;
  readonly reviewer_id: string;
  readonly decision: ApprovalDecision;
  readonly notes?: string;
  readonly timestamp?: string;
}

export interface ApprovalReceipt {
  readonly schema_version: string;
  readonly request_id: string;
  readonly redacted_sha256: string;
  readonly reviewer_id: string;
  readonly decision: ApprovalDecision;
  readonly notes: string;
  readonly timestamp: string;
  readonly lineage_sha256: string;
  readonly hmac_sha256?: string;
}

export interface ReleaseEligibilityResult {
  readonly canRelease: boolean;
  readonly reasons: string[];
}
