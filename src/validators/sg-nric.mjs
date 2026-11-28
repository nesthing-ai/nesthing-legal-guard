/**
 * Singapore NRIC / FIN Checksum Validator (S, T, F, G, M series).
 * Pure deterministic validation — zero external calls, zero telemetry.
 */

const WEIGHTS = [2, 7, 6, 5, 4, 3, 2];

const CHECKSUM_TABLES = {
  S: ['J', 'Z', 'I', 'H', 'G', 'F', 'E', 'D', 'C', 'B', 'A'],
  T: ['J', 'Z', 'I', 'H', 'G', 'F', 'E', 'D', 'C', 'B', 'A'],
  F: ['X', 'W', 'U', 'T', 'R', 'Q', 'P', 'N', 'M', 'L', 'K'],
  G: ['X', 'W', 'U', 'T', 'R', 'Q', 'P', 'N', 'M', 'L', 'K'],
  M: ['X', 'W', 'U', 'T', 'R', 'Q', 'P', 'N', 'J', 'L', 'K'],
};

const OFFSETS = { S: 0, T: 4, F: 0, G: 4, M: 3 };

export const SG_NRIC_REGEX = /\b([STFGM]\d{7}[A-Z])\b/gi;

/**
 * Validate a Singapore NRIC or FIN string using the official ICA modulus-11 checksum.
 * @param {string} value
 * @returns {boolean}
 */
export function isValidSgNric(value) {
  if (typeof value !== 'string') return false;
  const norm = value.trim().toUpperCase();
  if (!/^[STFGM]\d{7}[A-Z]$/.test(norm)) return false;

  const prefix = norm[0];
  const suffix = norm[8];
  let sum = OFFSETS[prefix];

  for (let i = 0; i < 7; i += 1) {
    sum += Number(norm[i + 1]) * WEIGHTS[i];
  }

  const expected = CHECKSUM_TABLES[prefix][sum % 11];
  return suffix === expected;
}
