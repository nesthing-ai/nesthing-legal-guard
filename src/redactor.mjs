/**
 * Local Reversible PII Redactor for Singapore & Malaysia Legal Workflows.
 *
 * Replaces sensitive entities with semantic placeholders (e.g., [SG_NRIC_1], [MY_MYKAD_1],
 * [SG_UEN_1], [EMAIL_1], [SG_MY_PHONE_1]) so cloud LLMs retain full contractual reasoning
 * without ever seeing raw client PII. Restores real values strictly on your local host.
 */

import crypto from 'node:crypto';
import { SG_NRIC_REGEX, isValidSgNric } from './validators/sg-nric.mjs';
import { MY_MYKAD_REGEX, isValidMyMykad } from './validators/my-mykad.mjs';
import { SG_UEN_REGEX, isValidSgUen } from './validators/sg-uen.mjs';

const EMAIL_REGEX = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
// Singapore (+65) and Malaysia (+60) phone numbers
const SG_MY_PHONE_REGEX = /(?:\+65[\s-]?\d{4}[\s-]?\d{4}|\+60[\s-]?\d{1,2}[\s-]?\d{3,4}[\s-]?\d{4})\b/g;
// Optional currency amounts (SGD / MYR / RM / USD) when redactAmounts = true
const AMOUNT_REGEX = /\b(?:SGD|S\$|MYR|RM|USD|US\$)\s?\d{1,3}(?:,\d{3})*(?:\.\d{2})?\b/g;

function sha256(text) {
  return crypto.createHash('sha256').update(text, 'utf8').digest('hex');
}

function escapeRegExp(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * Redact PII locally with reversible semantic placeholders.
 *
 * @param {string} inputText
 * @param {{
 *   customEntities?: Array<{ value: string, label?: string }>,
 *   redactAmounts?: boolean,
 *   strictChecksums?: boolean
 * }} [options]
 * @returns {{
 *   redactedText: string,
 *   vault: Record<string, string>,
 *   stats: Record<string, number>,
 *   totalRedactions: number,
 *   auditReceipt: {
 *     timestamp: string,
 *     inputSha256: string,
 *     redactedSha256: string,
 *     entityCounts: Record<string, number>
 *   }
 * }}
 */
export function redactText(inputText, options = {}) {
  const {
    customEntities = [],
    redactAmounts = false,
    strictChecksums = true,
  } = options;

  const cleanInput = String(inputText || '').replace(/\u0000/g, '');
  const valueToToken = new Map();
  const vault = {};
  const counters = {};
  const stats = {};

  function getOrCreateToken(rawValue, category) {
    const key = `${category}::${rawValue}`;
    if (valueToToken.has(key)) {
      return valueToToken.get(key);
    }
    counters[category] = (counters[category] || 0) + 1;
    const token = `[${category}_${counters[category]}]`;
    valueToToken.set(key, token);
    vault[token] = rawValue;
    stats[category] = (stats[category] || 0) + 1;
    return token;
  }

  let output = cleanInput;

  // 1. Caller-supplied custom entities (e.g., Party names, company names, addresses)
  // Sort longest-first to avoid partial replacement collisions.
  const sortedCustom = [...customEntities]
    .filter((item) => item && typeof item.value === 'string' && item.value.trim().length > 0)
    .sort((a, b) => b.value.length - a.value.length);

  for (const item of sortedCustom) {
    const label = (item.label || 'PARTY').toUpperCase().replace(/[^A-Z0-9_]/g, '_');
    const pattern = new RegExp(escapeRegExp(item.value), 'g');
    output = output.replace(pattern, (match) => getOrCreateToken(match, label));
  }

  // 2. Singapore NRIC / FIN
  output = output.replace(SG_NRIC_REGEX, (match) => {
    if (strictChecksums && !isValidSgNric(match)) return match;
    return getOrCreateToken(match, 'SG_NRIC');
  });

  // 3. Malaysia MyKad
  output = output.replace(MY_MYKAD_REGEX, (match) => {
    if (strictChecksums && !isValidMyMykad(match)) return match;
    return getOrCreateToken(match, 'MY_MYKAD');
  });

  // 4. Singapore ACRA UEN
  output = output.replace(SG_UEN_REGEX, (match) => {
    if (strictChecksums && !isValidSgUen(match)) return match;
    return getOrCreateToken(match, 'SG_UEN');
  });

  // 5. Email addresses
  output = output.replace(EMAIL_REGEX, (match) => getOrCreateToken(match, 'EMAIL'));

  // 6. Singapore & Malaysia phone numbers
  output = output.replace(SG_MY_PHONE_REGEX, (match) => getOrCreateToken(match, 'SG_MY_PHONE'));

  // 7. Optional monetary amounts
  if (redactAmounts) {
    output = output.replace(AMOUNT_REGEX, (match) => getOrCreateToken(match, 'AMOUNT'));
  }

  const totalRedactions = Object.values(stats).reduce((acc, n) => acc + n, 0);

  return {
    redactedText: output,
    vault,
    stats,
    totalRedactions,
    auditReceipt: {
      timestamp: new Date().toISOString(),
      inputSha256: sha256(cleanInput),
      redactedSha256: sha256(output),
      entityCounts: { ...stats },
    },
  };
}

/**
 * Restore semantic placeholders back to their original values using the local vault.
 * @param {string} llmOutputText
 * @param {Record<string, string>} vault
 * @returns {{ restoredText: string, restoredCount: number }}
 */
export function unmaskText(llmOutputText, vault) {
  let restored = String(llmOutputText || '');
  let restoredCount = 0;

  if (!vault || typeof vault !== 'object') {
    return { restoredText: restored, restoredCount: 0 };
  }

  // Sort tokens longest-first so [SG_NRIC_10] is restored before [SG_NRIC_1]
  const entries = Object.entries(vault).sort((a, b) => b[0].length - a[0].length);
  for (const [token, originalValue] of entries) {
    if (!token || typeof originalValue !== 'string') continue;
    const regex = new RegExp(escapeRegExp(token), 'g');
    restored = restored.replace(regex, () => {
      restoredCount += 1;
      return originalValue;
    });
  }

  return { restoredText: restored, restoredCount };
}
