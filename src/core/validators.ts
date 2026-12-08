import {
  isValidMyMykad,
  isValidSgNric,
  isValidSgUen,
} from '../packs/sg-my.ts';
import type { Recognizer, RecognizerResult } from './types.ts';

export { isValidMyMykad, isValidSgNric, isValidSgUen };

const SEPARATOR_RE = /[-\s\u2010-\u2013\u2212]/g;

const SG_NRIC_PATTERN = /\b[STFGM]\d{7}[A-Z]\b/gi;
const SG_UEN_PATTERN = /\b(?:(?:19|20)\d{7}[A-Z]|[TSR]\d{2}[A-Z]{2}\d{4}[A-Z])\b/g;
const MY_MYKAD_PATTERN = /\b(?:\d{6}[-\u2010-\u2013\u2212]\d{2}[-\u2010-\u2013\u2212]\d{4}|\d{12})\b/g;
const BANK_CARD_PATTERN =
  /\b(?:\d{4}(?:[-\s\u2010-\u2013\u2212]\d{4}){2,3}(?:[-\s\u2010-\u2013\u2212]\d{1,4})?|\d{4}[-\s\u2010-\u2013\u2212]\d{6}[-\s\u2010-\u2013\u2212]\d{5}|\d{13,19})\b/g;

/** Validates a numeric string using the standard Mod-10 Luhn checksum algorithm. */
export function isValidLuhn(value: string): boolean {
  const digits = String(value || '').replace(SEPARATOR_RE, '');
  if (!/^\d+$/.test(digits)) return false;

  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let digit = digits.charCodeAt(i) - 48;
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

/** Validates a payment card PAN (13-19 digits, non-uniform digits, and Luhn checksum). */
export function isValidBankCard(value: string): boolean {
  const digits = String(value || '').replace(SEPARATOR_RE, '');
  if (!/^\d{13,19}$/.test(digits)) return false;
  if (/^(\d)\1+$/.test(digits)) return false;
  return isValidLuhn(digits);
}

function collectValidatedMatches(
  text: string,
  pattern: RegExp,
  entityType: string,
  ruleId: string,
  validate: (match: string) => boolean,
  getScore: (match: string) => number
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
    if (!validate(match)) continue;
    results.push({
      entity_type: entityType,
      start: m.index,
      end: m.index + match.length,
      score: getScore(match),
      source: 'jurisdiction_pack',
      rule_id: ruleId,
    });
  }

  return results;
}

export interface DeterministicRecognizerOptions {
  /** Base confidence score before context enhancement (default: 0.65 for national IDs, 0.4 for bank cards). */
  readonly baseScore?: number;
}

/** Creates a deterministic Singapore NRIC/FIN recognizer backed by weighted Mod-11 validation. */
export function createSgNricRecognizer(
  options: DeterministicRecognizerOptions = {}
): Recognizer {
  const baseScore = options.baseScore ?? 0.65;
  return {
    id: 'sg-nric-checksum',
    source: 'jurisdiction_pack',
    analyze(text: string): RecognizerResult[] {
      return collectValidatedMatches(
        text,
        SG_NRIC_PATTERN,
        'SG_NRIC',
        'sg_nric',
        isValidSgNric,
        () => baseScore
      );
    },
  };
}

/** Creates a deterministic Singapore UEN recognizer. */
export function createSgUenRecognizer(
  options: DeterministicRecognizerOptions = {}
): Recognizer {
  const baseScore = options.baseScore ?? 0.65;
  return {
    id: 'sg-uen-checksum',
    source: 'jurisdiction_pack',
    analyze(text: string): RecognizerResult[] {
      return collectValidatedMatches(
        text,
        SG_UEN_PATTERN,
        'SG_UEN',
        'sg_uen',
        isValidSgUen,
        () => baseScore
      );
    },
  };
}

/** Creates a deterministic Malaysia MyKad recognizer backed by calendar date and JPN state validation. */
export function createMyMykadRecognizer(
  options: DeterministicRecognizerOptions & { readonly hyphenatedScore?: number } = {}
): Recognizer {
  const baseScore = options.baseScore ?? 0.65;
  const hyphenatedScore = options.hyphenatedScore ?? 0.9;
  return {
    id: 'my-mykad-checksum',
    source: 'jurisdiction_pack',
    analyze(text: string): RecognizerResult[] {
      return collectValidatedMatches(
        text,
        MY_MYKAD_PATTERN,
        'MY_MYKAD',
        'my_mykad',
        isValidMyMykad,
        (match) => (/[-\u2010-\u2013\u2212]/.test(match) ? hyphenatedScore : baseScore)
      );
    },
  };
}

/** Creates a deterministic bank card recognizer backed by Luhn Mod-10 validation. */
export function createBankCardRecognizer(
  options: DeterministicRecognizerOptions = {}
): Recognizer {
  const baseScore = options.baseScore ?? 0.4;
  return {
    id: 'bank-card-luhn',
    source: 'jurisdiction_pack',
    analyze(text: string): RecognizerResult[] {
      return collectValidatedMatches(
        text,
        BANK_CARD_PATTERN,
        'BANK_CARD',
        'bank_card',
        isValidBankCard,
        () => baseScore
      );
    },
  };
}

/** Convenience factory returning all Task 1.2 deterministic checksum recognizers. */
export function createCoreChecksumRecognizers(
  options: DeterministicRecognizerOptions = {}
): Recognizer[] {
  return [
    createSgNricRecognizer(options),
    createSgUenRecognizer(options),
    createMyMykadRecognizer(options),
    createBankCardRecognizer(options),
  ];
}
