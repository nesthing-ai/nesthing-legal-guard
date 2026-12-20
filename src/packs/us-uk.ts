import type { JurisdictionPack } from '../types.ts';

const INVALID_EIN_PREFIXES = new Set([
  '00','07','08','09','17','18','19','28','29','49','69','70','78','79','89','96','97',
]);

const DISALLOWED_UK_NINO_PREFIXES = new Set(['BG', 'GB', 'NK', 'KN', 'TN', 'NT', 'ZZ']);

const UNICODE_DASH = '[-\u2010-\u2013\u2212]';

/** Validates US Social Security Number format and SSA area/group/serial exclusions. */
export function isValidUsSsn(value: string): boolean {
  const m = String(value || '')
    .trim()
    .match(new RegExp(`^(\\d{3})(?:${UNICODE_DASH}|\\s)(\\d{2})(?:${UNICODE_DASH}|\\s)(\\d{4})$`));
  if (!m) return false;
  const area = Number(m[1]);
  const group = Number(m[2]);
  const serial = Number(m[3]);
  if (area === 0 || area === 666 || area >= 900) return false;
  if (group === 0 || serial === 0) return false;
  return true;
}

/** Validates US Employer Identification Number (EIN) format and IRS prefix validity. */
export function isValidUsEin(value: string): boolean {
  const m = String(value || '')
    .trim()
    .match(new RegExp(`^(\\d{2})${UNICODE_DASH}(\\d{7})$`));
  if (!m) return false;
  return !INVALID_EIN_PREFIXES.has(m[1]);
}

/** Validates UK National Insurance Number (NINO) against official HMRC prefix and suffix rules. */
export function isValidUkNino(value: string): boolean {
  const compact = String(value || '').replace(/[\s-\u2010-\u2013\u2212]/g, '').toUpperCase();
  if (!/^[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z]\d{6}[A-D]$/.test(compact)) return false;
  return !DISALLOWED_UK_NINO_PREFIXES.has(compact.slice(0, 2));
}

/** Validates International Bank Account Number (IBAN) using ISO 13616 Mod-97-10 checksum. */
export function isValidIban(value: string): boolean {
  const compact = String(value || '').replace(/\s+/g, '').toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(compact)) return false;
  const rearranged = compact.slice(4) + compact.slice(0, 4);
  let remainder = 0;
  for (let i = 0; i < rearranged.length; i += 1) {
    const code = rearranged.charCodeAt(i);
    if (code >= 48 && code <= 57) {
      remainder = (remainder * 10 + (code - 48)) % 97;
    } else if (code >= 65 && code <= 90) {
      const num = code - 55; // A=10 .. Z=35
      remainder = (remainder * 100 + num) % 97;
    } else {
      return false;
    }
  }
  return remainder === 1;
}

export const usUkPack: JurisdictionPack = {
  id: 'us-uk',
  name: 'United States & United Kingdom (GDPR / CCPA / NY / England & Wales)',
  redactionRules: [
    {
      id: 'iban',
      category: 'IBAN',
      // Supports compact IBANs and 4-char space-grouped IBANs while refusing to swallow trailing ALL-CAPS prose words.
      pattern:
        /\b[A-Z]{2}\d{2}(?:[A-Z0-9]{11,30}|(?:\s[A-Z0-9]{4})(?:\s(?=[A-Z0-9]*\d)[A-Z0-9]{4}){1,6}(?:\s(?=[A-Z0-9]*\d)[A-Z0-9]{1,4})?)\b/g,
      validate: (match) => isValidIban(match),
    },
    {
      id: 'us_ssn',
      category: 'US_SSN',
      pattern: /\b\d{3}[-\u2010-\u2013\u2212\s]\d{2}[-\u2010-\u2013\u2212\s]\d{4}\b/g,
      validate: (match) => isValidUsSsn(match),
    },
    {
      id: 'uk_nino',
      category: 'UK_NINO',
      pattern: /\b[A-Z]{2}[\s-\u2010-\u2013\u2212]?\d{2}[\s-\u2010-\u2013\u2212]?\d{2}[\s-\u2010-\u2013\u2212]?\d{2}[\s-\u2010-\u2013\u2212]?[A-D]\b/gi,
      validate: (match) => isValidUkNino(match),
    },
    {
      id: 'us_ein',
      category: 'US_EIN',
      pattern: /\b\d{2}[-\u2010-\u2013\u2212]\d{7}\b/g,
      validate: (match, fullText, offset) => {
        if (!isValidUsEin(match)) return false;
        const lookbehind = fullText.slice(Math.max(0, offset - 32), offset);
        return /\b(?:ein|tax\s*id|fein|employer\s+identification)\b/i.test(lookbehind);
      },
    },
    {
      id: 'us_uk_phone',
      category: 'US_UK_PHONE',
      pattern: /(?:\+1[\s.-]?\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4}|\(\d{3}\)\s?\d{3}[\s.-]\d{4}|\+44[\s-]?(?:\(0\)[\s-]?)?\d{2,4}[\s-]?\d{3,4}[\s-]?\d{3,4})\b/g,
    },
  ],
  riskClauses: [
    {
      id: 'gdpr_ccpa_privacy',
      pattern: /\b(?:UK\s+)?GDPR\b|\bCCPA\b|\bCPRA\b|\bStandard Contractual Clauses\b|\bSCCs\b|\bData Processing Addendum\b/i,
    },
    {
      id: 'governing_law_us_uk',
      pattern: /\bEngland and Wales\b|\bLCIA\b|\bState of New York\b|\bState of Delaware\b|\bAAA\s+arbitration\b|\bJAMS\b/i,
    },
  ],
};
