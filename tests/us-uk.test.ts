import test from 'node:test';
import assert from 'node:assert/strict';
import {
  isValidIban,
  isValidUkNino,
  isValidUsEin,
  isValidUsSsn,
  redactLegalText,
} from '../src/index.ts';

test('US SSN rejects SSA-excluded area/group/serial numbers', () => {
  assert.equal(isValidUsSsn('123-45-6789'), true);
  assert.equal(isValidUsSsn('666-45-6789'), false);
  assert.equal(isValidUsSsn('900-12-3456'), false);
  assert.equal(isValidUsSsn('000-12-3456'), false);
  assert.equal(isValidUsSsn('123-00-6789'), false);
});

test('US EIN validates IRS prefix list', () => {
  assert.equal(isValidUsEin('12-3456789'), true);
  assert.equal(isValidUsEin('07-1234567'), false);
});

test('UK NINO enforces HMRC prefix and suffix restrictions', () => {
  assert.equal(isValidUkNino('AB 12 34 56 C'), true);
  assert.equal(isValidUkNino('GB 12 34 56 A'), false);
  assert.equal(isValidUkNino('QQ 12 34 56 C'), false);
  assert.equal(isValidUkNino('AB 12 34 56 Z'), false);
});

test('IBAN validates ISO 13616 Mod-97-10 checksum', () => {
  assert.equal(isValidIban('GB82 WEST 1234 5698 7654 32'), true);
  assert.equal(isValidIban('GB83 WEST 1234 5698 7654 32'), false);
});

test('US/UK pack redacts SSN, EIN (with context), UK NINO, IBAN, phones, and multi-currency amounts', () => {
  const sample = [
    'Executive SSN 123-45-6789 (Tax ID EIN: 12-3456789) and UK NI AB 12 34 56 C.',
    'Wire £1,250,000.00 or $5 million (cap USD 10M / EUR 2.5 billion) to IBAN GB82 WEST 1234 5698 7654 32.',
    'Counsel phones: +44 20 7946 0958 and +1 (212) 555-0199.',
    'Subject to UK GDPR Standard Contractual Clauses and laws of England and Wales (LCIA).',
    'Invalid SSN 666-45-6789 and bare number 12-3456789 should stay untouched.',
  ].join('\n');

  const res = redactLegalText(sample, {
    jurisdictions: ['us-uk'],
    redactAmounts: true,
  });

  assert.match(res.redacted_text, /\[US_SSN_1\]/);
  assert.match(res.redacted_text, /\[US_EIN_1\]/);
  assert.match(res.redacted_text, /\[UK_NINO_1\]/);
  assert.match(res.redacted_text, /\[IBAN_1\]/);
  assert.equal(res.stats.US_UK_PHONE, 2);
  assert.equal(res.stats.AMOUNT, 4);
  assert.match(res.redacted_text, /Invalid SSN 666-45-6789/);
  assert.match(res.redacted_text, /bare number 12-3456789/);
  assert.ok(res.detected_risk_clauses.includes('gdpr_ccpa_privacy'));
  assert.ok(res.detected_risk_clauses.includes('governing_law_us_uk'));
});

test('Audit regression: unformatted amounts ($5000, GBP 1200000) and ALL-CAPS IBAN before prose words', () => {
  const sample =
    'WIRE GBP 1200000 OR $5000 TO GB82 WEST 1234 5698 7654 32 PAID IMMEDIATELY. DO NOT PASS$100.';
  const res = redactLegalText(sample, {
    jurisdictions: ['us-uk'],
    redactAmounts: true,
  });

  assert.match(res.redacted_text, /WIRE \[AMOUNT_1\] OR \[AMOUNT_2\] TO \[IBAN_1\] PAID IMMEDIATELY\./);
  assert.match(res.redacted_text, /PASS\$100/);
});
