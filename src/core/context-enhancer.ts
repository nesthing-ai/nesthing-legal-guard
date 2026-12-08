import type { RecognizerResult } from './types.ts';

export const DEFAULT_CONTEXT_BASE_SCORE = 0.4;
export const DEFAULT_CONTEXT_BOOSTED_SCORE = 0.85;
export const DEFAULT_CONTEXT_WINDOW_CHARS = 48;

export const DEFAULT_CONTEXT_KEYWORDS: Readonly<Record<string, readonly string[]>> = {
  SG_NRIC: [
    'nric',
    'fin',
    'ic',
    'ic no',
    'identity card',
    '身份证',
    '身份证号',
    '新加坡身份证',
    '准证',
    '工作准证',
  ],
  MY_MYKAD: [
    'mykad',
    'nric',
    'ic',
    'ic no',
    'k/p',
    'kad pengenalan',
    'identity card',
    '身份证',
    '身份证号',
    '大马卡',
    '马来西亚身份证',
    '国民登记',
  ],
  SG_UEN: [
    'uen',
    'acra',
    'roc',
    'rob',
    'company reg',
    'registration no',
    '统一机构代码',
    '商业注册号',
    '公司注册号',
    '注册号',
  ],
  BANK_CARD: [
    'card',
    'credit card',
    'debit card',
    'card no',
    'card number',
    'pan',
    'visa',
    'mastercard',
    'amex',
    'unionpay',
    '银行卡',
    '信用卡',
    '借记卡',
    '卡号',
    '银联',
  ],
  US_EIN: ['ein', 'tax id', 'fein', 'employer identification', '税号', '雇主识别号'],
  US_SSN: ['ssn', 'social security', '社会安全号', '社保号'],
  UK_NINO: ['nino', 'national insurance', 'ni number', '国民保险号'],
};

export interface ContextEnhancerOptions {
  /** Number of characters to inspect before and after each match (default: 48). */
  readonly windowChars?: number;
  /** Optional maximum number of whitespace-delimited words before and after each match. */
  readonly windowWords?: number;
  /** Score assigned when no context keyword is matched if result.score is below this (default: 0.4). */
  readonly baseScore?: number;
  /** Target confidence score when a context keyword matches (default: 0.85). */
  readonly boostedScore?: number;
  /** Custom or override context keywords keyed by entity_type. */
  readonly keywordsByEntity?: Readonly<Record<string, readonly string[]>>;
}

export interface ContextWindow {
  readonly before: string;
  readonly after: string;
  readonly combined: string;
}

const ASCII_KEYWORD_RE = /^[a-z0-9_./\s-]+$/;

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/** Normalizes text for case-insensitive, whitespace-collapsed context matching across CJK and Latin scripts. */
export function normalizeContextText(text: string): string {
  return String(text ?? '')
    .toLowerCase()
    .replace(/[\u00a0\s]+/g, ' ')
    .trim();
}

function trimWordsFromEnd(text: string, maxWords: number): string {
  const parts = text.trimEnd().split(/\s+/).filter(Boolean);
  if (parts.length <= maxWords) return text;
  return parts.slice(-maxWords).join(' ');
}

function trimWordsFromStart(text: string, maxWords: number): string {
  const parts = text.trimStart().split(/\s+/).filter(Boolean);
  if (parts.length <= maxWords) return text;
  return parts.slice(0, maxWords).join(' ');
}

/** Extracts normalized before/after context windows around a match span `[start, end)`. */
export function extractContextWindow(
  text: string,
  start: number,
  end: number,
  options: { readonly windowChars?: number; readonly windowWords?: number } = {}
): ContextWindow {
  const windowChars = options.windowChars ?? DEFAULT_CONTEXT_WINDOW_CHARS;
  const rawBefore = text.slice(Math.max(0, start - windowChars), Math.max(0, start));
  const rawAfter = text.slice(Math.max(0, end), Math.min(text.length, Math.max(0, end) + windowChars));

  let before = normalizeContextText(rawBefore);
  let after = normalizeContextText(rawAfter);

  if (options.windowWords !== undefined && options.windowWords > 0) {
    before = trimWordsFromEnd(before, options.windowWords);
    after = trimWordsFromStart(after, options.windowWords);
  }

  return {
    before,
    after,
    combined: `${before} ${after}`.trim(),
  };
}

/** Checks whether a normalized keyword appears in a normalized context window without partial-word false positives. */
export function matchKeywordInWindow(normalizedWindow: string, keyword: string): boolean {
  const normKw = normalizeContextText(keyword);
  if (!normKw) return false;

  if (ASCII_KEYWORD_RE.test(normKw)) {
    const pattern = new RegExp(`(?<![a-z0-9])${escapeRegExp(normKw)}(?![a-z0-9])`);
    return pattern.test(normalizedWindow);
  }

  return normalizedWindow.includes(normKw);
}

/**
 * Zero-dependency context enhancer that inspects before/after windows (supporting mixed CJK/English)
 * and dynamically boosts confidence (e.g. 0.4 -> 0.85) when entity context keywords are present.
 */
export class ContextEnhancer {
  private readonly windowChars: number;
  private readonly windowWords?: number;
  private readonly baseScore: number;
  private readonly boostedScore: number;
  private readonly keywordsByEntity: Record<string, readonly string[]>;

  constructor(options: ContextEnhancerOptions = {}) {
    this.windowChars = options.windowChars ?? DEFAULT_CONTEXT_WINDOW_CHARS;
    this.windowWords = options.windowWords;
    this.baseScore = options.baseScore ?? DEFAULT_CONTEXT_BASE_SCORE;
    this.boostedScore = options.boostedScore ?? DEFAULT_CONTEXT_BOOSTED_SCORE;
    this.keywordsByEntity = {
      ...DEFAULT_CONTEXT_KEYWORDS,
      ...(options.keywordsByEntity ?? {}),
    };
  }

  /** Returns true if any configured context keyword for `entityType` appears near `[start, end)`. */
  hasContextMatch(text: string, start: number, end: number, entityType: string): boolean {
    const keywords = this.keywordsByEntity[entityType];
    if (!keywords || keywords.length === 0) return false;

    const win = extractContextWindow(text, start, end, {
      windowChars: this.windowChars,
      windowWords: this.windowWords,
    });

    return keywords.some(
      (kw) => matchKeywordInWindow(win.before, kw) || matchKeywordInWindow(win.after, kw)
    );
  }

  /** Enhances recognizer results by boosting scores when surrounding context matches entity keywords. */
  enhance(text: string, results: readonly RecognizerResult[]): RecognizerResult[] {
    return results.map((result) => {
      if (this.hasContextMatch(text, result.start, result.end, result.entity_type)) {
        if (result.score >= this.boostedScore) {
          return result;
        }
        return {
          ...result,
          score: this.boostedScore,
          source: 'context_enhancer',
        };
      }

      if (result.score < this.baseScore) {
        return {
          ...result,
          score: this.baseScore,
        };
      }

      return result;
    });
  }
}

/** Convenience helper to run `ContextEnhancer.enhance` with optional configuration. */
export function enhanceWithContext(
  text: string,
  results: readonly RecognizerResult[],
  options: ContextEnhancerOptions = {}
): RecognizerResult[] {
  return new ContextEnhancer(options).enhance(text, results);
}
