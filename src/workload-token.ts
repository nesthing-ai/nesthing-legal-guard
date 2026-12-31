import crypto from 'node:crypto';

/**
 * Nesthing Legal Guard — Zero-Dependency WAG-Aligned Workload Authorization Engine.
 *
 * Implements IETF Workload Authorization Grant (WAG) + OAuth 2.0 RFC 8693 Token Exchange
 * principles for high-compliance legal AI workflows:
 *
 * Format: `nlg_wag_<base64url(header)>.<base64url(payload)>.<base64url(hmac_sha256)>`
 *
 * Security invariants (Fail-Closed):
 * 1. Short-lived credentials (30s - 900s, default 300s / 5 min) — zero standing secrets.
 * 2. Cryptographic KYH + KYA + Tenant + Matter binding (`human_principal`, `tenant_id`, `request_id`).
 * 3. Strict least-privilege scopes & audience binding (`aud`) to block Confused Deputy attacks.
 * 4. Anti-escalation sub-agent delegation (`delegateWorkloadToken`): child scopes MUST be a subset
 *    of parent scopes, child expiry MUST NOT exceed parent expiry, max delegation depth = 3.
 * 5. Instant granular revocation by single `jti` OR full `agent_id` kill-switch.
 */

export const LEGAL_WAG_PREFIX = 'nlg_wag_';
export const LEGAL_WAG_ISSUER = 'nesthing-legal-guard';
export const LEGAL_WAG_DEFAULT_TTL_SECONDS = 300; // 5 minutes
export const LEGAL_WAG_MIN_TTL_SECONDS = 30;
export const LEGAL_WAG_MAX_TTL_SECONDS = 900; // 15 minutes hard cap
export const LEGAL_WAG_MAX_DELEGATION_DEPTH = 3;

export const LEGAL_WAG_SCOPES = [
  'redact:execute',
  'rehydrate:execute',
  'pdf:parse',
  'hitl:verify',
  'audit:read',
] as const;

export type LegalWorkloadScope = (typeof LEGAL_WAG_SCOPES)[number];

export const LEGAL_WAG_AUDIENCES = [
  'legal-guard:http-adapter',
  'legal-guard:pdf-parser',
  'legal-guard:hitl-release',
] as const;

export type LegalWorkloadAudience = (typeof LEGAL_WAG_AUDIENCES)[number];

export interface LegalWorkloadActor {
  /** Human lawyer / operator who authorized the workflow (KYH). */
  readonly human_principal: string;
  /** Law firm / tenant isolation identifier. */
  readonly tenant_id: string;
  /** Specific matter or request ID to prevent cross-matter token replay. */
  readonly request_id: string;
  /** Immediate parent agent ID if delegated by another agent. */
  readonly parent_agent_id?: string;
  /** Delegation hop count (0 = directly issued by gateway/human, max 3). */
  readonly delegation_depth: number;
}

export interface LegalWorkloadPayload {
  readonly iss: typeof LEGAL_WAG_ISSUER;
  /** Specific AI agent / workload identity (KYA — e.g. "n8n-rag-analyzer"). */
  readonly sub: string;
  /** Target service audience binding. */
  readonly aud: LegalWorkloadAudience;
  /** Space-delimited least-privilege scopes. */
  readonly scope: string;
  /** Unique token ID for single-token revocation & audit logs. */
  readonly jti: string;
  /** Issued-at Unix timestamp (seconds). */
  readonly iat: number;
  /** Expiration Unix timestamp (seconds). */
  readonly exp: number;
  /** Delegation & accountability context. */
  readonly act: LegalWorkloadActor;
}

export interface MintLegalWorkloadInput {
  readonly agentId: string;
  readonly humanPrincipal: string;
  readonly tenantId: string;
  readonly requestId: string;
  readonly audience: LegalWorkloadAudience;
  readonly scopes: readonly string[];
  readonly ttlSeconds?: number;
  readonly nowSeconds?: number;
}

export interface DelegateLegalWorkloadInput {
  readonly parentToken: string;
  readonly subAgentId: string;
  readonly audience: LegalWorkloadAudience;
  readonly scopes: readonly string[];
  readonly ttlSeconds?: number;
  readonly nowSeconds?: number;
}

export interface MintLegalWorkloadResult {
  readonly token: string;
  readonly payload: LegalWorkloadPayload;
  readonly scopes: readonly LegalWorkloadScope[];
  readonly expiresAtIso: string;
}

export interface VerifyLegalWorkloadOptions {
  readonly expectedAudience?: LegalWorkloadAudience;
  readonly requiredScope?: LegalWorkloadScope;
  readonly expectedTenantId?: string;
  readonly expectedRequestId?: string;
  readonly revocationList?: WorkloadRevocationList;
  readonly nowSeconds?: number;
}

export type VerifyLegalWorkloadResult =
  | { readonly valid: true; readonly payload: LegalWorkloadPayload; readonly scopes: readonly LegalWorkloadScope[] }
  | { readonly valid: false; readonly code: string; readonly error: string };

const SCOPE_SET = new Set<string>(LEGAL_WAG_SCOPES);
const AUDIENCE_SET = new Set<string>(LEGAL_WAG_AUDIENCES);
const SAFE_ID_RE = /^[a-zA-Z0-9][a-zA-Z0-9._:@/-]{1,95}$/;

/**
 * In-memory revocation registry supporting instant single-token (`jti`) revocation
 * and full agent kill-switch (`agent_id`). Automatically prunes expired `jti` entries.
 */
export class WorkloadRevocationList {
  private readonly revokedJtis = new Map<string, number>();
  private readonly revokedAgents = new Set<string>();

  revokeToken(jti: string, expiresAtSeconds?: number): void {
    const clean = String(jti || '').trim();
    if (!clean) return;
    const expiry = expiresAtSeconds ?? Math.floor(Date.now() / 1000) + LEGAL_WAG_MAX_TTL_SECONDS;
    this.revokedJtis.set(clean, expiry);
  }

  revokeAgent(agentId: string): void {
    const clean = String(agentId || '').trim();
    if (!clean) return;
    this.revokedAgents.add(clean);
  }

  restoreAgent(agentId: string): void {
    this.revokedAgents.delete(String(agentId || '').trim());
  }

  isRevoked(jti: string, agentId: string, nowSeconds = Math.floor(Date.now() / 1000)): boolean {
    if (this.revokedAgents.has(agentId)) return true;
    const exp = this.revokedJtis.get(jti);
    if (exp === undefined) return false;
    if (nowSeconds >= exp + 60) {
      this.revokedJtis.delete(jti);
      return false;
    }
    return true;
  }

  prune(nowSeconds = Math.floor(Date.now() / 1000)): number {
    let removed = 0;
    for (const [jti, exp] of this.revokedJtis.entries()) {
      if (nowSeconds >= exp + 60) {
        this.revokedJtis.delete(jti);
        removed += 1;
      }
    }
    return removed;
  }
}

function b64urlEncode(input: string | Buffer): string {
  return Buffer.from(input).toString('base64url');
}

function b64urlDecode(input: string): string {
  return Buffer.from(input, 'base64url').toString('utf8');
}

function assertSigningSecret(secret: string): string {
  const clean = String(secret || '').trim();
  if (clean.length < 16) {
    throw new Error('WAG_SECRET_WEAK: signingSecret must be at least 16 characters.');
  }
  return clean;
}

function assertSafeId(field: string, value: string): string {
  const clean = String(value || '').trim();
  if (!SAFE_ID_RE.test(clean)) {
    throw new Error(`WAG_INVALID_${field.toUpperCase()}: ${field} must be 2-96 safe identifier chars.`);
  }
  return clean;
}

function validateScopes(
  requested: readonly string[],
  parentCeiling?: readonly LegalWorkloadScope[]
): LegalWorkloadScope[] {
  const deduped = Array.from(new Set(requested.map((s) => String(s || '').trim()).filter(Boolean)));
  if (deduped.length === 0) {
    throw new Error('WAG_EMPTY_SCOPES: At least one scope is required.');
  }
  const invalid = deduped.filter((s) => !SCOPE_SET.has(s));
  if (invalid.length > 0) {
    throw new Error(`WAG_UNSUPPORTED_SCOPES: ${invalid.join(', ')}`);
  }
  if (parentCeiling) {
    const allowed = new Set<string>(parentCeiling);
    const escalated = deduped.filter((s) => !allowed.has(s));
    if (escalated.length > 0) {
      throw new Error(
        `WAG_SCOPE_ESCALATION_DENIED: Sub-agent cannot request [${escalated.join(', ')}] outside parent grant.`
      );
    }
  }
  return deduped as LegalWorkloadScope[];
}

function signPayload(payload: LegalWorkloadPayload, signingSecret: string): string {
  const header = { alg: 'HS256', typ: 'wag+jwt', ver: 1 };
  const signingInput = `${b64urlEncode(JSON.stringify(header))}.${b64urlEncode(
    JSON.stringify(payload)
  )}`;
  const sig = crypto
    .createHmac('sha256', signingSecret)
    .update(signingInput)
    .digest('base64url');
  return `${LEGAL_WAG_PREFIX}${signingInput}.${sig}`;
}

export function mintLegalWorkloadToken(
  input: MintLegalWorkloadInput,
  signingSecret: string
): MintLegalWorkloadResult {
  const secret = assertSigningSecret(signingSecret);
  const agentId = assertSafeId('agent_id', input.agentId);
  const humanPrincipal = assertSafeId('human_principal', input.humanPrincipal);
  const tenantId = assertSafeId('tenant_id', input.tenantId);
  const requestId = assertSafeId('request_id', input.requestId);

  if (!AUDIENCE_SET.has(input.audience)) {
    throw new Error(`WAG_INVALID_AUDIENCE: unsupported audience "${String(input.audience)}".`);
  }

  const scopes = validateScopes(input.scopes);
  const rawTtl = Number(input.ttlSeconds ?? LEGAL_WAG_DEFAULT_TTL_SECONDS);
  const ttlSeconds = Number.isFinite(rawTtl)
    ? Math.max(LEGAL_WAG_MIN_TTL_SECONDS, Math.min(Math.floor(rawTtl), LEGAL_WAG_MAX_TTL_SECONDS))
    : LEGAL_WAG_DEFAULT_TTL_SECONDS;

  const now = input.nowSeconds ?? Math.floor(Date.now() / 1000);
  const exp = now + ttlSeconds;

  const payload: LegalWorkloadPayload = {
    iss: LEGAL_WAG_ISSUER,
    sub: agentId,
    aud: input.audience,
    scope: scopes.join(' '),
    jti: `nlg_${crypto.randomUUID()}`,
    iat: now,
    exp,
    act: {
      human_principal: humanPrincipal,
      tenant_id: tenantId,
      request_id: requestId,
      delegation_depth: 0,
    },
  };

  return {
    token: signPayload(payload, secret),
    payload,
    scopes,
    expiresAtIso: new Date(exp * 1000).toISOString(),
  };
}

export function verifyLegalWorkloadToken(
  rawToken: string,
  signingSecret: string,
  options: VerifyLegalWorkloadOptions = {}
): VerifyLegalWorkloadResult {
  const secret = String(signingSecret || '').trim();
  if (secret.length < 16) {
    return { valid: false, code: 'WAG_SECRET_WEAK', error: 'Signing secret is not configured.' };
  }
  if (typeof rawToken !== 'string' || !rawToken.startsWith(LEGAL_WAG_PREFIX)) {
    return { valid: false, code: 'WAG_INVALID_PREFIX', error: 'Invalid workload token prefix.' };
  }

  const body = rawToken.slice(LEGAL_WAG_PREFIX.length);
  const parts = body.split('.');
  if (parts.length !== 3) {
    return { valid: false, code: 'WAG_MALFORMED', error: 'Malformed workload token structure.' };
  }

  const [headerB64, payloadB64, sigB64] = parts;
  const signingInput = `${headerB64}.${payloadB64}`;
  const expectedSig = crypto
    .createHmac('sha256', secret)
    .update(signingInput)
    .digest('base64url');

  const sigBuf = Buffer.from(sigB64, 'utf8');
  const expectedBuf = Buffer.from(expectedSig, 'utf8');
  if (sigBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(sigBuf, expectedBuf)) {
    return { valid: false, code: 'WAG_BAD_SIGNATURE', error: 'Workload token signature verification failed.' };
  }

  let header: { alg?: string; typ?: string };
  let payload: LegalWorkloadPayload;
  try {
    header = JSON.parse(b64urlDecode(headerB64)) as { alg?: string; typ?: string };
    payload = JSON.parse(b64urlDecode(payloadB64)) as LegalWorkloadPayload;
  } catch {
    return { valid: false, code: 'WAG_MALFORMED_JSON', error: 'Unable to parse token claims.' };
  }

  if (header.alg !== 'HS256' || header.typ !== 'wag+jwt') {
    return { valid: false, code: 'WAG_UNSUPPORTED_HEADER', error: 'Unsupported token header.' };
  }

  if (
    payload.iss !== LEGAL_WAG_ISSUER ||
    !payload.sub ||
    !payload.jti ||
    !payload.act?.human_principal ||
    !payload.act?.tenant_id ||
    !payload.act?.request_id
  ) {
    return { valid: false, code: 'WAG_MISSING_CLAIMS', error: 'Required WAG identity claims are missing.' };
  }

  if (
    typeof payload.act.delegation_depth !== 'number' ||
    payload.act.delegation_depth < 0 ||
    payload.act.delegation_depth > LEGAL_WAG_MAX_DELEGATION_DEPTH
  ) {
    return { valid: false, code: 'WAG_DELEGATION_DEPTH_EXCEEDED', error: 'Delegation depth limit exceeded.' };
  }

  const now = options.nowSeconds ?? Math.floor(Date.now() / 1000);
  if (typeof payload.exp !== 'number' || now >= payload.exp) {
    return { valid: false, code: 'WAG_EXPIRED', error: 'Workload token has expired.' };
  }
  if (typeof payload.iat !== 'number' || payload.iat > now + 60) {
    return { valid: false, code: 'WAG_INVALID_IAT', error: 'Token issued-at timestamp is invalid.' };
  }

  if (options.revocationList?.isRevoked(payload.jti, payload.sub, now)) {
    return {
      valid: false,
      code: 'WAG_REVOKED',
      error: `Workload token '${payload.jti}' or agent '${payload.sub}' has been revoked.`,
    };
  }

  if (options.expectedAudience && payload.aud !== options.expectedAudience) {
    return {
      valid: false,
      code: 'WAG_AUDIENCE_MISMATCH',
      error: `Token audience '${payload.aud}' does not match '${options.expectedAudience}'.`,
    };
  }

  if (options.expectedTenantId && payload.act.tenant_id !== options.expectedTenantId) {
    return {
      valid: false,
      code: 'WAG_TENANT_MISMATCH',
      error: 'Token tenant_id does not match target tenant.',
    };
  }

  if (options.expectedRequestId && payload.act.request_id !== options.expectedRequestId) {
    return {
      valid: false,
      code: 'WAG_REQUEST_MISMATCH',
      error: 'Token request_id does not match target matter/request.',
    };
  }

  const scopes = String(payload.scope || '')
    .split(/\s+/)
    .filter((s): s is LegalWorkloadScope => SCOPE_SET.has(s));

  if (scopes.length === 0) {
    return { valid: false, code: 'WAG_EMPTY_SCOPES', error: 'Token carries no valid scopes.' };
  }

  if (options.requiredScope && !scopes.includes(options.requiredScope)) {
    return {
      valid: false,
      code: 'WAG_INSUFFICIENT_SCOPE',
      error: `Workload token lacks required scope '${options.requiredScope}'.`,
    };
  }

  return { valid: true, payload, scopes };
}

/**
 * Delegates a strictly attenuated sub-agent token from a verified parent workload token:
 * - Preserves human_principal, tenant_id, and request_id accountability chain
 * - Enforces childScopes ⊆ parentScopes (zero privilege escalation)
 * - Enforces childExp <= parentExp (cannot extend lifetime)
 * - Enforces max delegation depth (<= 3)
 */
export function delegateLegalWorkloadToken(
  input: DelegateLegalWorkloadInput,
  signingSecret: string,
  revocationList?: WorkloadRevocationList
): MintLegalWorkloadResult {
  const secret = assertSigningSecret(signingSecret);
  const now = input.nowSeconds ?? Math.floor(Date.now() / 1000);
  const parent = verifyLegalWorkloadToken(input.parentToken, secret, {
    revocationList,
    nowSeconds: now,
  });
  if (!parent.valid) {
    throw new Error(`WAG_PARENT_INVALID: ${parent.error}`);
  }

  const nextDepth = parent.payload.act.delegation_depth + 1;
  if (nextDepth > LEGAL_WAG_MAX_DELEGATION_DEPTH) {
    throw new Error(
      `WAG_DELEGATION_DEPTH_EXCEEDED: Cannot delegate beyond depth ${LEGAL_WAG_MAX_DELEGATION_DEPTH}.`
    );
  }

  const subAgentId = assertSafeId('sub_agent_id', input.subAgentId);
  if (!AUDIENCE_SET.has(input.audience)) {
    throw new Error(`WAG_INVALID_AUDIENCE: unsupported audience "${String(input.audience)}".`);
  }

  const scopes = validateScopes(input.scopes, parent.scopes);
  const remainingParentSeconds = parent.payload.exp - now;
  const requestedTtl = Number(input.ttlSeconds ?? remainingParentSeconds);
  const boundedTtl = Math.min(
    remainingParentSeconds,
    Number.isFinite(requestedTtl) ? Math.max(1, Math.floor(requestedTtl)) : remainingParentSeconds
  );
  if (boundedTtl <= 0) {
    throw new Error('WAG_PARENT_EXPIRED: Parent token has no remaining lifetime.');
  }

  const exp = now + boundedTtl;
  const payload: LegalWorkloadPayload = {
    iss: LEGAL_WAG_ISSUER,
    sub: subAgentId,
    aud: input.audience,
    scope: scopes.join(' '),
    jti: `nlg_${crypto.randomUUID()}`,
    iat: now,
    exp,
    act: {
      human_principal: parent.payload.act.human_principal,
      tenant_id: parent.payload.act.tenant_id,
      request_id: parent.payload.act.request_id,
      parent_agent_id: parent.payload.sub,
      delegation_depth: nextDepth,
    },
  };

  return {
    token: signPayload(payload, secret),
    payload,
    scopes,
    expiresAtIso: new Date(exp * 1000).toISOString(),
  };
}
