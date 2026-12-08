export { redactLegalText, rehydrateLegalText } from './redact.ts';
export {
  RULESET_VERSION,
  canonicalJson,
  computePolicyHash,
  createAuditReceipt,
  sha256Hex,
  verifyAuditReceipt,
} from './receipt.ts';
export {
  APPROVAL_SCHEMA_VERSION,
  createApprovalReceipt,
  verifyReleaseEligibility,
} from './hitl-gate.ts';
export type { ReleaseEligibilityOptions } from './hitl-gate.ts';
export {
  createSgMyPack,
  isValidMyMykad,
  isValidSgNric,
  isValidSgUen,
  sgMyPack,
} from './packs/sg-my.ts';
export {
  isValidIban,
  isValidUkNino,
  isValidUsEin,
  isValidUsSsn,
  usUkPack,
} from './packs/us-uk.ts';
export { DEFAULT_JURISDICTIONS, resolveJurisdictionPacks } from './packs/index.ts';
export {
  ContextEnhancer,
  DEFAULT_CONTEXT_BASE_SCORE,
  DEFAULT_CONTEXT_BOOSTED_SCORE,
  DEFAULT_CONTEXT_KEYWORDS,
  DEFAULT_CONTEXT_WINDOW_CHARS,
  enhanceWithContext,
  extractContextWindow,
  matchKeywordInWindow,
  normalizeContextText,
} from './core/context-enhancer.ts';
export type { ContextEnhancerOptions, ContextWindow } from './core/context-enhancer.ts';
export {
  createBankCardRecognizer,
  createCoreChecksumRecognizers,
  createMyMykadRecognizer,
  createSgNricRecognizer,
  createSgUenRecognizer,
  isValidBankCard,
  isValidLuhn,
} from './core/validators.ts';
export type { DeterministicRecognizerOptions } from './core/validators.ts';
export {
  MemoryVaultStore,
  RedisVaultStore,
} from './vault/store-adapter.ts';
export type {
  MemoryVaultStoreOptions,
  RedisClientStub,
  RedisVaultStoreOptions,
  VaultRecord,
  VaultStoreAdapter,
} from './vault/store-adapter.ts';
export {
  DEFAULT_MAX_BODY_BYTES,
  DEFAULT_REQUEST_TIMEOUT_MS,
  createLegalGuardServer,
} from './server/http-adapter.ts';
export type { HttpAdapterOptions } from './server/http-adapter.ts';
export type {
  ApprovalDecision,
  ApprovalGateInput,
  ApprovalReceipt,
  AuditReceipt,
  JurisdictionId,
  JurisdictionPack,
  Operator,
  OperatorContext,
  OperatorOutput,
  ReceiptVerificationResult,
  Recognizer,
  RecognizerResult,
  RecognizerSource,
  RedactOptions,
  RedactionResult,
  RedactionRule,
  ReleaseEligibilityResult,
  RiskClauseRule,
} from './types.ts';
