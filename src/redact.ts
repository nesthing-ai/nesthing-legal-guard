import { ContextEnhancer } from './core/context-enhancer.ts';
import type {
  Operator,
  OperatorContext,
  OperatorOutput,
  Recognizer,
  RecognizerResult,
  RecognizerSource,
} from './core/types.ts';
import { createCoreChecksumRecognizers } from './core/validators.ts';
import { DEFAULT_JURISDICTIONS, resolveJurisdictionPacks } from './packs/index.ts';
import { computePolicyHash, createAuditReceipt, sha256Hex } from './receipt.ts';
import type {
  JurisdictionPack,
  RedactOptions,
  RedactionResult,
  RiskClauseRule,
} from './types.ts';

const CORE_RISK_CLAUSES: readonly RiskClauseRule[] = [
  { id: 'indemnity', pattern: /\bindemnif(?:y|ication|ies)\b|\bhold harmless\b/i },
  { id: 'limitation_of_liability', pattern: /\blimitation of liability\b|\bconsequential damages\b|\bcap on liability\b/i },
  { id: 'non_compete', pattern: /\bnon-?compete\b|\brestraint of trade\b|\bnon-?solicitation\b/i },
  { id: 'liquidated_damages', pattern: /\bliquidated damages\b|\bpenalty clause\b/i },
  { id: 'governing_law', pattern: /\bgoverning law\b|\bjurisdiction\b|\barbitration\b/i },
];

const EMAIL_PATTERN = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;

const AMOUNT_PATTERN =
  /(?:(?:\b(?:USD|GBP|EUR|SGD|MYR|AUD|CAD|RM)\b|(?<![A-Za-z])(?:US|S|A|C)?\$|£|€)\s?(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d{1,2})?(?:\s?(?:million|billion|thousand|mn|bn|[MBK]))?)\b/gi;

const MIN_REDACTION_SCORE = 0.5;
const defaultContextEnhancer = new ContextEnhancer();

const SOURCE_PRIORITY: Record<RecognizerSource, number> = {
  custom_party: 5,
  jurisdiction_pack: 4,
  context_enhancer: 3,
  builtin_email: 2,
  builtin_amount: 1,
  ner_plugin: 0,
};

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function buildPartyRegex(party: string): RegExp {
  // Collapse whitespace to \s+ so PDF line wraps ("Acme Holdings\nLtd") and NBSP (\u00A0) still match.
  const parts = party.split(/\s+/).filter(Boolean).map(escapeRegExp);
  const patternBody = parts.join('\\s+');
  const leading = /^[A-Za-z0-9_]/.test(party) ? '(?<![A-Za-z0-9_])' : '';
  const trailing = /[A-Za-z0-9_]$/.test(party) ? '(?![A-Za-z0-9_])' : '';
  return new RegExp(`${leading}${patternBody}${trailing}`, 'gi');
}

function collectRegexMatches(
  text: string,
  pattern: RegExp,
  entityType: string,
  source: RecognizerSource,
  score: number,
  options: {
    ruleId?: string;
    caseInsensitiveKey?: boolean;
    validate?: (match: string, fullText: string, offset: number) => boolean;
  } = {}
): RecognizerResult[] {
  const flags = pattern.flags.includes('g') ? pattern.flags : `${pattern.flags}g`;
  const regex = new RegExp(pattern.source, flags);
  const results: RecognizerResult[] = [];
  let m: RegExpExecArray | null;

  while ((m = regex.exec(text)) !== null) {
    const match = m[0];
    if (match.length === 0) {
      regex.lastIndex += 1;
      continue;
    }
    const start = m.index;
    const end = start + match.length;
    if (options.validate && !options.validate(match, text, start)) {
      continue;
    }
    results.push({
      entity_type: entityType,
      start,
      end,
      score,
      source,
      rule_id: options.ruleId,
      case_insensitive_key: options.caseInsensitiveKey,
    });
  }

  return results;
}

function createCustomPartyRecognizer(parties: readonly string[]): Recognizer {
  return {
    id: 'custom-party',
    source: 'custom_party',
    analyze(text: string): RecognizerResult[] {
      const results: RecognizerResult[] = [];
      for (const party of parties) {
        results.push(
          ...collectRegexMatches(text, buildPartyRegex(party), 'PARTY', 'custom_party', 1.0, {
            caseInsensitiveKey: true,
          })
        );
      }
      return results;
    },
  };
}

function createJurisdictionPackRecognizer(pack: JurisdictionPack): Recognizer {
  return {
    id: `pack-${pack.id}`,
    source: 'jurisdiction_pack',
    analyze(text: string): RecognizerResult[] {
      const results: RecognizerResult[] = [];
      for (const rule of pack.redactionRules) {
        results.push(
          ...collectRegexMatches(
            text,
            rule.pattern,
            rule.category,
            'jurisdiction_pack',
            rule.baseScore ?? 0.9,
            {
              ruleId: rule.id,
              validate: rule.validate,
            }
          )
        );
      }
      return results;
    },
  };
}

const emailRecognizer: Recognizer = {
  id: 'builtin-email',
  source: 'builtin_email',
  analyze(text: string): RecognizerResult[] {
    return collectRegexMatches(text, EMAIL_PATTERN, 'EMAIL', 'builtin_email', 0.95, {
      caseInsensitiveKey: true,
    });
  },
};

const amountRecognizer: Recognizer = {
  id: 'builtin-amount',
  source: 'builtin_amount',
  analyze(text: string): RecognizerResult[] {
    return collectRegexMatches(text, AMOUNT_PATTERN, 'AMOUNT', 'builtin_amount', 0.9);
  },
};

function resolveConflicts(results: readonly RecognizerResult[]): RecognizerResult[] {
  const ranked = [...results].sort((a, b) => {
    const prioDiff = SOURCE_PRIORITY[b.source] - SOURCE_PRIORITY[a.source];
    if (prioDiff !== 0) return prioDiff;
    const scoreDiff = b.score - a.score;
    if (scoreDiff !== 0) return scoreDiff;
    const lenDiff = (b.end - b.start) - (a.end - a.start);
    if (lenDiff !== 0) return lenDiff;
    return a.start - b.start;
  });

  const accepted: RecognizerResult[] = [];
  for (const candidate of ranked) {
    if (candidate.start < 0 || candidate.end <= candidate.start) continue;
    const overlaps = accepted.some(
      (existing) => candidate.start < existing.end && existing.start < candidate.end
    );
    if (!overlaps) {
      accepted.push(candidate);
    }
  }

  return accepted.sort((a, b) => a.start - b.start);
}

const tokenizeOperator: Operator = {
  name: 'tokenize',
  apply({ cleanText, results }: OperatorContext): OperatorOutput {
    const valueToToken = new Map<string, string>();
    const vault: Record<string, string> = Object.create(null);
    const counters: Record<string, number> = {};
    const stats: Record<string, number> = {};

    function tokenize(rawValue: string, category: string, caseInsensitiveKey = false): string {
      const normalizedKey = caseInsensitiveKey ? rawValue.toLowerCase() : rawValue;
      const mapKey = `${category}::${normalizedKey}`;
      const existing = valueToToken.get(mapKey);
      if (existing) return existing;

      counters[category] = (counters[category] || 0) + 1;
      let token = `[${category}_${counters[category]}]`;
      while (cleanText.includes(token)) {
        counters[category] += 1;
        token = `[${category}_${counters[category]}]`;
      }
      valueToToken.set(mapKey, token);
      vault[token] = rawValue;
      stats[category] = (stats[category] || 0) + 1;
      return token;
    }

    const parts: string[] = [];
    let cursor = 0;

    for (const span of results) {
      if (span.start < cursor) continue;
      parts.push(cleanText.slice(cursor, span.start));
      const rawValue = cleanText.slice(span.start, span.end);
      parts.push(tokenize(rawValue, span.entity_type, Boolean(span.case_insensitive_key)));
      cursor = span.end;
    }
    parts.push(cleanText.slice(cursor));

    const total_redactions = Object.values(stats).reduce((acc, n) => acc + n, 0);
    return {
      redacted_text: parts.join(''),
      local_vault: { ...vault },
      stats,
      total_redactions,
    };
  },
};

/**
 * Deterministically redacts PII, party names, and jurisdiction-specific identifiers
 * before text leaves a law firm's trust boundary for LLM processing.
 */
export function redactLegalText(inputText: string, options: RedactOptions = {}): RedactionResult {
  const raw = String(inputText ?? '');
  const clean = raw.replace(/\u0000/g, '');
  const jurisdictions = options.jurisdictions ?? DEFAULT_JURISDICTIONS;
  const redactAmounts = Boolean(options.redactAmounts);
  const strictMykadContext = options.strictMykadContext !== false;
  const packs = resolveJurisdictionPacks(jurisdictions, { strictMykadContext });

  const parties = Array.from(
    new Set(
      (options.customParties || [])
        .map((s) => String(s || '').trim())
        .filter(Boolean)
    )
  ).sort((a, b) => b.length - a.length);

  const recognizers: Recognizer[] = [];
  if (parties.length > 0) {
    recognizers.push(createCustomPartyRecognizer(parties));
  }
  for (const pack of packs) {
    recognizers.push(createJurisdictionPackRecognizer(pack));
  }
  recognizers.push(...createCoreChecksumRecognizers({ baseScore: 0.4 }));
  recognizers.push(emailRecognizer);
  if (redactAmounts) {
    recognizers.push(amountRecognizer);
  }

  const rawFindings: RecognizerResult[] = [];
  for (const recognizer of recognizers) {
    rawFindings.push(...recognizer.analyze(clean));
  }
  const enhancedFindings = defaultContextEnhancer
    .enhance(clean, rawFindings)
    .filter((finding) => finding.score >= MIN_REDACTION_SCORE);
  const resolvedFindings = resolveConflicts(enhancedFindings);
  const operated = tokenizeOperator.apply({
    cleanText: clean,
    results: resolvedFindings,
  });

  // Deterministic risk-clause flagging (core + active jurisdiction packs)
  const riskRules: RiskClauseRule[] = [...CORE_RISK_CLAUSES];
  for (const pack of packs) {
    riskRules.push(...pack.riskClauses);
  }
  const detectedRisks = Array.from(
    new Set(riskRules.filter((r) => r.pattern.test(clean)).map((r) => r.id))
  );

  const policyHash = computePolicyHash({
    jurisdictions,
    redactAmounts,
    strictMykadContext,
    customPartiesCount: parties.length,
  });

  const auditReceipt = createAuditReceipt(
    {
      timestamp: options.timestamp ?? new Date().toISOString(),
      jurisdictions,
      policy_hash: policyHash,
      input_sha256: sha256Hex(raw),
      redacted_sha256: sha256Hex(operated.redacted_text),
      total_redactions: operated.total_redactions,
    },
    options.signingSecret
  );

  return {
    redacted_text: operated.redacted_text,
    local_vault: operated.local_vault,
    stats: operated.stats,
    total_redactions: operated.total_redactions,
    detected_risk_clauses: detectedRisks,
    audit_receipt: auditReceipt,
  };
}

/**
 * Safely re-hydrates redacted tokens locally using the caller's vault.
 * Uses a callback replacer to prevent `$&` / `$1` replacement injection and
 * `Object.hasOwn` to prevent prototype-chain lookups.
 */
export function rehydrateLegalText(
  redactedText: string,
  localVault: Record<string, string>
): string {
  if (!redactedText || !localVault || typeof localVault !== 'object') {
    return String(redactedText ?? '');
  }
  return redactedText.replace(/\[[A-Z0-9_]+_\d+\]/g, (token) =>
    Object.prototype.hasOwnProperty.call(localVault, token) ? localVault[token] : token
  );
}
