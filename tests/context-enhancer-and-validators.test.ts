import test from 'node:test';
import assert from 'node:assert/strict';
import {
  ContextEnhancer,
  createBankCardRecognizer,
  createCoreChecksumRecognizers,
  createMyMykadRecognizer,
  createSgNricRecognizer,
  createSgUenRecognizer,
  enhanceWithContext,
  isValidBankCard,
  isValidLuhn,
  isValidMyMykad,
  isValidSgNric,
  isValidSgUen,
  redactLegalText,
} from '../src/index.ts';

test('SG NRIC/FIN weighted Mod-11 validator accepts valid prefixes (S/T/F/G/M) and rejects invalid checksums', () => {
  // Valid S, T, F, G, M
  assert.equal(isValidSgNric('S1234567D'), true);
  assert.equal(isValidSgNric('T0123456G'), true);
  assert.equal(isValidSgNric('F1234567N'), true);
  assert.equal(isValidSgNric('G1234567X'), true);
  assert.equal(isValidSgNric('M1234567K'), true);

  // Invalid check letters or unsupported prefix
  assert.equal(isValidSgNric('S1234567A'), false);
  assert.equal(isValidSgNric('F1234567X'), false);
  assert.equal(isValidSgNric('M1234567A'), false);
  assert.equal(isValidSgNric('X1234567D'), false);
});

test('SG UEN validator accepts valid ROC/entity UENs and rejects invalid formats/entity types', () => {
  assert.equal(isValidSgUen('201912345K'), true);
  assert.equal(isValidSgUen('199912345A'), true);
  assert.equal(isValidSgUen('T08LL1234A'), true);
  assert.equal(isValidSgUen('S99SS0001B'), true);

  assert.equal(isValidSgUen('T08ZZ1234A'), false);
  assert.equal(isValidSgUen('189912345K'), false);
  assert.equal(isValidSgUen('20191234K'), false);
});

test('MY MyKad validator checks calendar date (including leap years) and JPN state codes', () => {
  assert.equal(isValidMyMykad('900512-14-5231'), true);
  assert.equal(isValidMyMykad('960229-10-1234'), true); // 1996 leap year
  assert.equal(isValidMyMykad('000229011234'), true); // 2000 leap year, Johor (01)

  assert.equal(isValidMyMykad('950229-10-1234'), false); // 1995 non-leap year
  assert.equal(isValidMyMykad('901301-14-5231'), false); // month 13
  assert.equal(isValidMyMykad('900010-14-5231'), false); // month 00
  assert.equal(isValidMyMykad('900512-97-5231'), false); // invalid PB code
  assert.equal(isValidMyMykad('900512-00-5231'), false); // invalid PB code 00
});

test('Bank card Luhn validator accepts valid PANs and rejects invalid check digits or degenerate inputs', () => {
  assert.equal(isValidLuhn('4111111111111111'), true);
  assert.equal(isValidLuhn('4111111111111112'), false);

  assert.equal(isValidBankCard('4111-1111-1111-1111'), true);
  assert.equal(isValidBankCard('5500 0000 0000 0004'), true);
  assert.equal(isValidBankCard('3782 822463 10005'), true); // 15-digit Amex

  assert.equal(isValidBankCard('4111-1111-1111-1112'), false); // bad Luhn
  assert.equal(isValidBankCard('5500000000000005'), false); // bad Luhn
  assert.equal(isValidBankCard('0000000000000000'), false); // uniform digits
  assert.equal(isValidBankCard('411111111111'), false); // < 13 digits
});

test('ContextEnhancer boosts confidence from 0.4 to 0.85 on mixed CJK/English context windows', () => {
  const recognizers = createCoreChecksumRecognizers({ baseScore: 0.4 });
  const enhancer = new ContextEnhancer();

  const text = [
    '客户身份证号：900512145231，请核对。',
    'Applicant NRIC: S1234567D and company UEN 201912345K.',
    '请用Visa信用卡4111-1111-1111-1111支付。',
    '900512145231 (MyKad) / F1234567N 新加坡准证',
  ].join('\n');

  const raw = recognizers.flatMap((r) => r.analyze(text));
  assert.equal(raw.length, 6);
  for (const item of raw) {
    assert.equal(item.score, 0.4);
  }

  const enhanced = enhancer.enhance(text, raw);
  assert.equal(enhanced.length, 6);
  for (const item of enhanced) {
    assert.equal(item.score, 0.85);
    assert.equal(item.source, 'context_enhancer');
  }
});

test('Confusable numbers without context words remain at 0.4 and ignore partial-word "ic" false positives', () => {
  const mykadRecognizer = createMyMykadRecognizer({ baseScore: 0.4 });
  const bankCardRecognizer = createBankCardRecognizer({ baseScore: 0.4 });
  const nricRecognizer = createSgNricRecognizer({ baseScore: 0.4 });
  const uenRecognizer = createSgUenRecognizer({ baseScore: 0.4 });

  const confusableText = [
    'Invoice Ref: 900512145231',
    '订单编号 900512145231',
    'Medical office public record 900512145231', // contains "ic" inside words, must NOT match "ic"
    'Tracking No: 4111111111111111',
    '快递单号 5500 0000 0000 0004',
    'Ref S1234567D and ref 201912345K without keywords',
  ].join('\n');

  const raw = [
    ...mykadRecognizer.analyze(confusableText),
    ...bankCardRecognizer.analyze(confusableText),
    ...nricRecognizer.analyze(confusableText),
    ...uenRecognizer.analyze(confusableText),
  ];

  assert.equal(raw.length, 7);
  const enhanced = enhanceWithContext(confusableText, raw);
  for (const item of enhanced) {
    assert.equal(item.score, 0.4);
    assert.equal(item.source, 'jurisdiction_pack');
  }
});

test('redactLegalText integrates ContextEnhancer and Luhn bank card redaction end-to-end', () => {
  const sample = [
    '客户身份证号：900512145231，请核对。',
    '请用Visa信用卡4111-1111-1111-1111支付。',
    'Order ref and shipping details — Tracking No: 5500 0000 0000 0004 must NOT be redacted.',
    'Invoice Ref: 900512145231 must NOT be redacted.',
  ].join('\n');

  const res = redactLegalText(sample);
  assert.match(res.redacted_text, /客户身份证号：\[MY_MYKAD_1\]，请核对。/);
  assert.match(res.redacted_text, /请用Visa信用卡\[BANK_CARD_1\]支付。/);
  assert.match(res.redacted_text, /Tracking No: 5500 0000 0000 0004/);
  assert.match(res.redacted_text, /Invoice Ref: 900512145231/);
  assert.equal(res.stats.MY_MYKAD, 1);
  assert.equal(res.stats.BANK_CARD, 1);
});
