import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  isValidSgNric,
  isValidMyMykad,
  isValidSgUen,
  redactText,
  unmaskText,
  sampleHighRiskClauses,
} from '../src/index.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

test('Singapore NRIC/FIN ICA mod-11 checksum validation', () => {
  assert.equal(isValidSgNric('S1234567D'), true);
  assert.equal(isValidSgNric('T0123456G'), true);
  assert.equal(isValidSgNric('F1234567N'), true);
  assert.equal(isValidSgNric('G1234567X'), true);
  assert.equal(isValidSgNric('M1234567K'), true);
  // Invalid checksum should be rejected
  assert.equal(isValidSgNric('S1234567A'), false);
  assert.equal(isValidSgNric('INVALID12'), false);
});

test('Malaysia MyKad date & JPN state code validation', () => {
  assert.equal(isValidMyMykad('900102-14-5678'), true); // Kuala Lumpur (14)
  assert.equal(isValidMyMykad('881231075123'), true);   // Penang (07)
  assert.equal(isValidMyMykad('901302-14-5678'), false); // Invalid month 13
  assert.equal(isValidMyMykad('900102-18-5678'), false); // Invalid JPN PB code 18
});

test('Singapore ACRA UEN validation', () => {
  assert.equal(isValidSgUen('202312345K'), true);
  assert.equal(isValidSgUen('T08LL1234A'), true);
  assert.equal(isValidSgUen('T08ZZ1234A'), false); // Invalid entity type ZZ
});

test('Reversible local PII redaction and exact round-trip unmasking', () => {
  const contract = [
    'This Agreement is made between Apex Holdings Pte Ltd (UEN: 202312345K)',
    'represented by Tan Wei Ming (NRIC: S1234567D, email: tan@apex.sg, tel: +65 9123 4567)',
    'and Ahmad Razak (MyKad: 900102-14-5678, tel: +60 12-345 6789) for SGD 150,000.00.',
    'Notice: Tan Wei Ming (S1234567D) remains the primary guarantor.',
  ].join(' ');

  const { redactedText, vault, stats, totalRedactions, auditReceipt } = redactText(contract, {
    customEntities: [
      { value: 'Tan Wei Ming', label: 'PARTY' },
      { value: 'Ahmad Razak', label: 'PARTY' },
    ],
    redactAmounts: true,
  });

  // Zero raw PII leakage into redacted output
  assert.equal(redactedText.includes('S1234567D'), false);
  assert.equal(redactedText.includes('900102-14-5678'), false);
  assert.equal(redactedText.includes('202312345K'), false);
  assert.equal(redactedText.includes('tan@apex.sg'), false);
  assert.equal(redactedText.includes('+65 9123 4567'), false);
  assert.equal(redactedText.includes('+60 12-345 6789'), false);
  assert.equal(redactedText.includes('Tan Wei Ming'), false);
  assert.equal(redactedText.includes('SGD 150,000.00'), false);

  // Repeated entity reuses identical placeholder for LLM coherence
  assert.equal((redactedText.match(/\[SG_NRIC_1\]/g) || []).length, 2);
  assert.equal((redactedText.match(/\[PARTY_1\]/g) || []).length, 2);
  assert.equal(stats.SG_NRIC, 1);
  assert.equal(stats.MY_MYKAD, 1);
  assert.equal(stats.SG_UEN, 1);
  assert.ok(totalRedactions >= 8);
  assert.equal(auditReceipt.inputSha256.length, 64);
  assert.notEqual(auditReceipt.inputSha256, auditReceipt.redactedSha256);

  // Round-trip unmasking restores original contract verbatim
  const { restoredText, restoredCount } = unmaskText(redactedText, vault);
  assert.equal(restoredText, contract);
  assert.ok(restoredCount >= 10);
});

test('Multi-zone high-risk legal clause sampler detects buried liability & SIAC clauses', () => {
  const filler = 'Clause 2. Standard operational definitions and recitals. '.repeat(200);
  const contract = `${filler} Clause 14. Limitation of Liability: Neither party shall be liable for consequential damages. Clause 15. Indemnity: Vendor shall indemnify Client. Clause 20. Governing Law: Disputes shall be referred to SIAC arbitration in Singapore under PDPA.`;

  const res = sampleHighRiskClauses(contract);
  assert.ok(res.detectedClauseIds.includes('limitation_of_liability'));
  assert.ok(res.detectedClauseIds.includes('indemnity'));
  assert.ok(res.detectedClauseIds.includes('governing_law'));
  assert.ok(res.detectedClauseIds.includes('pdpa_data_transfer'));
  assert.ok(res.multiZoneSample.includes('HIGH-RISK CLAUSE WINDOWS'));
});

test('MCP Server responds cleanly to initialize and tools/list over stdio', () => {
  const input = [
    JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }),
    JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }),
    JSON.stringify({
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/call',
      params: { name: 'validate_sea_legal_id', arguments: { value: 'S1234567D' } },
    }),
  ].join('\n') + '\n';

  const proc = spawnSync(process.execPath, [path.join(ROOT, 'bin', 'legal-guard-mcp.mjs')], {
    input,
    encoding: 'utf8',
  });

  assert.equal(proc.status, 0);
  const lines = proc.stdout.trim().split('\n').map((l) => JSON.parse(l));
  assert.equal(lines.length, 3);
  assert.equal(lines[0].result.serverInfo.name, 'nesthing-legal-guard');
  assert.equal(lines[1].result.tools.length, 4);
  const toolPayload = JSON.parse(lines[2].result.content[0].text);
  assert.equal(toolPayload.sg_nric_fin, true);
});
