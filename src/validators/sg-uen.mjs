/**
 * Singapore ACRA UEN (Unique Entity Number) Validator.
 * Supports:
 * - Format A (Businesses registered with ACRA): 8 digits + 1 letter (e.g., 53123456A)
 * - Format B (Local Companies): YYYY + 5 digits + 1 letter (e.g., 202312345K)
 * - Format C (Other entities: LLP, LP, VCC, Societies, etc.): [T|S|R] + YY + 2-letter entity type + 4 digits + 1 letter
 */

const VALID_ENTITY_TYPES = new Set([
  'LP', 'LL', 'FC', 'PF', 'RF', 'MQ', 'MM', 'NB', 'CC', 'CS', 'MB', 'FM',
  'GS', 'DP', 'CP', 'NR', 'CM', 'CD', 'MD', 'HS', 'VH', 'CH', 'MH', 'CL',
  'XL', 'CX', 'HC', 'RP', 'TU', 'TC', 'FB', 'FN', 'PA', 'PB', 'SS', 'MC',
  'SM', 'GA', 'GB', 'VC',
]);

export const SG_UEN_REGEX = /\b((?:19|20)\d{7}[A-Z]|[TSR]\d{2}[A-Z]{2}\d{4}[A-Z])\b/g;

/**
 * Validate a Singapore UEN (Formats B and C by default; Format A optionally via allowNineCharBusiness).
 * Format A (8 digits + letter) is opt-in during free-text scanning to avoid colliding with internal reference numbers.
 * @param {string} value
 * @param {{ allowNineCharBusiness?: boolean }} [options]
 * @returns {boolean}
 */
export function isValidSgUen(value, { allowNineCharBusiness = false } = {}) {
  if (typeof value !== 'string') return false;
  const norm = value.trim().toUpperCase();

  if (/^(19|20)\d{7}[A-Z]$/.test(norm)) {
    const year = Number(norm.slice(0, 4));
    return year >= 1900 && year <= 2099;
  }

  if (/^[TSR]\d{2}[A-Z]{2}\d{4}[A-Z]$/.test(norm)) {
    const entityType = norm.slice(3, 5);
    return VALID_ENTITY_TYPES.has(entityType);
  }

  if (allowNineCharBusiness && /^\d{8}[A-Z]$/.test(norm)) {
    return true;
  }

  return false;
}
