import test from 'node:test';
import assert from 'node:assert/strict';
import { redactLegalText, rehydrateLegalText, verifyAuditReceipt } from '../src/index.ts';

test('Red-Team: case-insensitive party matching prevents ALL-CAPS header/signature leaks', () => {
  const contract = [
    'MASTER SERVICES AGREEMENT BETWEEN ACME HOLDINGS LTD AND CLIENT',
    '1. Acme Holdings Ltd ("Vendor") agrees to indemnify Client.',
    '2. Notices to acme holdings ltd shall be sent to counsel@acme-holdings.co.uk.',
  ].join('\n');

  const res = redactLegalText(contract, {
    customParties: ['Acme Holdings Ltd'],
    jurisdictions: ['us-uk'],
  });

  assert.doesNotMatch(res.redacted_text, /acme holdings ltd/i);
  assert.equal(res.stats.PARTY, 1, 'All case variants should map to a single canonical [PARTY_1] token');
  assert.match(res.redacted_text, /BETWEEN \[PARTY_1\] AND CLIENT/);
  assert.match(res.redacted_text, /1\. \[PARTY_1\] \("Vendor"\)/);
  assert.match(res.redacted_text, /2\. Notices to \[PARTY_1\]/);
  assert.doesNotMatch(res.redacted_text, /counsel@acme-holdings\.co\.uk/i);
});

test('Red-Team: word boundaries prevent short party names from mangling unrelated words', () => {
  const text = 'Surface and Place clauses apply between Ace and Beta.';
  const res = redactLegalText(text, { customParties: ['Ace'] });

  assert.equal(res.redacted_text, 'Surface and Place clauses apply between [PARTY_1] and Beta.');
});

test('Red-Team: regex metacharacters in party names and null bytes do not break redaction', () => {
  const text = 'Signed by Smith & Jones (UK) LLP [HoldCo]\u0000 via partner@smithjones.co.uk.';
  const res = redactLegalText(text, {
    customParties: ['Smith & Jones (UK) LLP [HoldCo]'],
  });

  assert.equal(res.redacted_text, 'Signed by [PARTY_1] via [EMAIL_1].');
  const check = verifyAuditReceipt(res.audit_receipt, {
    inputText: text,
    redactedText: res.redacted_text,
  });
  assert.equal(check.valid, true);
});

test('Red-Team: audit_receipt NEVER leaks custom party names or raw PII', () => {
  const res = redactLegalText('Confidential deal with Project Falcon and SSN 123-45-6789.', {
    customParties: ['Project Falcon'],
  });

  const serializedReceipt = JSON.stringify(res.audit_receipt);
  assert.equal(serializedReceipt.includes('Project Falcon'), false);
  assert.equal(serializedReceipt.includes('123-45-6789'), false);
});

test('Red-Team: rehydrateLegalText is immune to $& replacement injection and prototype pollution', () => {
  const vault = {
    '[PARTY_1]': 'Alpha $& $1 Holdings',
  };
  const redacted = 'Agreement with [PARTY_1] and unknown [CONSTRUCTOR_1] / [TOSTRING_1].';
  const restored = rehydrateLegalText(redacted, vault);

  assert.equal(
    restored,
    'Agreement with Alpha $& $1 Holdings and unknown [CONSTRUCTOR_1] / [TOSTRING_1].'
  );
});

test('Red-Team: existing literal [PARTY_1] in source document does not collide with generated tokens', () => {
  const text = 'Template placeholder [PARTY_1] shall be signed by Acme Corp.';
  const res = redactLegalText(text, { customParties: ['Acme Corp'] });

  assert.equal(res.redacted_text, 'Template placeholder [PARTY_1] shall be signed by [PARTY_2].');
  assert.equal(rehydrateLegalText(res.redacted_text, res.local_vault), text);
});

test('Red-Team: unsupported jurisdiction fails closed instead of silently skipping rules', () => {
  assert.throws(
    () => redactLegalText('Test clause', { jurisdictions: ['eu-de' as never] }),
    /UNSUPPORTED_JURISDICTION/
  );
});

test('Red-Team: PDF line-wrapped party names, Word NBSP, and Unicode dashes (\\u2011/\\u2013) still redact', () => {
  const pdfExtracted = [
    'Agreement with Acme Holdings\nLtd and Acme\u00A0Holdings\u00A0Ltd.',
    'US SSN 123\u201145\u20116789 (non-breaking hyphen) and MY MyKad 900512\u201314\u20135231 (en-dash).',
  ].join('\n');

  const res = redactLegalText(pdfExtracted, {
    customParties: ['Acme Holdings Ltd'],
    jurisdictions: ['us-uk', 'sg-my'],
  });

  assert.doesNotMatch(res.redacted_text, /Acme/i);
  assert.match(res.redacted_text, /\[US_SSN_1\]/);
  assert.match(res.redacted_text, /\[MY_MYKAD_1\]/);
});
