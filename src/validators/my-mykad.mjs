/**
 * Malaysia MyKad (NRIC) Validator (YYMMDD-PB-###G).
 * Validates calendar date (YYMMDD) and official JPN Place-of-Birth (PB) state/country codes.
 */

const VALID_PB_CODES = new Set([
  // States & Federal Territories
  '01', '02', '03', '04', '05', '06', '07', '08', '09', '10', '11', '12', '13', '14', '15', '16',
  '21', '22', '23', '24', '25', '26', '27', '28', '29', '30', '31', '32', '33', '34', '35', '36',
  '37', '38', '39', '40', '41', '42', '43', '44', '45', '46', '47', '48', '49', '50', '51', '52',
  '53', '54', '55', '56', '57', '58', '59',
  // Foreign-born / special JPN codes
  '60', '61', '62', '63', '64', '65', '66', '67', '68',
  '71', '72', '74', '75', '76', '77', '78', '79',
  '82', '83', '84', '85', '86', '87', '88', '89', '90', '91', '92', '93',
  '98', '99',
]);

const DAYS_IN_MONTH = [0, 31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];

export const MY_MYKAD_REGEX = /\b(\d{6}-\d{2}-\d{4}|\d{12})\b/g;

/**
 * Validate a Malaysian MyKad / NRIC number (with or without hyphens).
 * @param {string} value
 * @returns {boolean}
 */
export function isValidMyMykad(value) {
  if (typeof value !== 'string') return false;
  const digits = value.replace(/-/g, '').trim();
  if (!/^\d{12}$/.test(digits)) return false;

  const month = Number(digits.slice(2, 4));
  const day = Number(digits.slice(4, 6));
  const pb = digits.slice(6, 8);

  if (month < 1 || month > 12) return false;
  if (day < 1 || day > DAYS_IN_MONTH[month]) return false;
  if (!VALID_PB_CODES.has(pb)) return false;

  return true;
}
