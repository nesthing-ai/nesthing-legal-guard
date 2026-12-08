import test from 'node:test';
import assert from 'node:assert/strict';
import {
  isValidMyMykad,
  isValidSgNric,
  isValidSgUen,
  redactLegalText,
} from '../src/index.ts';

test('SG NRIC checksum validation accepts valid and rejects invalid check letters', () => {
  assert.equal(isValidSgNric('S1234567D'), true);
  assert.equal(isValidSgNric('T0123456G'), true);
  assert.equal(isValidSgNric('S1234567A'), false);
  assert.equal(isValidSgNric('X1234567D'), false);
});

test('MY MyKad validates leap years and rejects invalid dates or state codes', () => {
  assert.equal(isValidMyMykad('900512-14-5231'), true);
  assert.equal(isValidMyMykad('960229-10-1234'), true); // 1996 leap year
  assert.equal(isValidMyMykad('950229-10-1234'), false); // 1995 non-leap year
  assert.equal(isValidMyMykad('900512-97-5231'), false); // invalid PB code
});

test('SG UEN validates local company and entity formats', () => {
  assert.equal(isValidSgUen('201912345K'), true);
  assert.equal(isValidSgUen('T08LL1234A'), true);
  assert.equal(isValidSgUen('T08ZZ1234A'), false);
});

test('SG/MY pack redacts NRIC, hyphenated MyKad, UEN, phones, and avoids 12-digit invoice false positives', () => {
  const sample = [
    'Guarantor S1234567D of Acme (UEN 201912345K) reachable at +65 9123 4567.',
    'Malaysian Director NRIC 900512-14-5231 and MyKad 900512145231 (+60 12-345 6789).',
    'Invoice Ref: 202413995231 must NOT be redacted without identity context.',
    'Governed by laws of Singapore under SIAC arbitration and PDPA cross-border transfer rules.',
  ].join('\n');

  const res = redactLegalText(sample, { jurisdictions: ['sg-my'] });

  assert.match(res.redacted_text, /\[SG_NRIC_1\]/);
  assert.match(res.redacted_text, /\[SG_UEN_1\]/);
  assert.match(res.redacted_text, /\[MY_MYKAD_1\]/);
  assert.match(res.redacted_text, /\[MY_MYKAD_2\]/);
  assert.match(res.redacted_text, /Invoice Ref: 202413995231/);
  assert.equal(res.stats.SG_MY_PHONE, 2);
  assert.ok(res.detected_risk_clauses.includes('pdpa_data_transfer'));
  assert.ok(res.detected_risk_clauses.includes('governing_law_sg_my'));
});
