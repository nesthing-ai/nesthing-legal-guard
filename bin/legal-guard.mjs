#!/usr/bin/env node
/**
 * nesthing-legal-guard CLI (Zero npm dependencies, zero telemetry)
 *
 * Usage:
 *   node bin/legal-guard.mjs redact --text "Client Tan Wei Ming (S1234567D)..." [--vault-out vault.json] [--amounts]
 *   node bin/legal-guard.mjs redact --file contract.txt [--vault-out vault.json]
 *   node bin/legal-guard.mjs unmask --file llm-reply.txt --vault vault.json
 *   node bin/legal-guard.mjs scan-risks --file contract.txt
 *   node bin/legal-guard.mjs validate-id <SG_NRIC|MY_MYKAD|SG_UEN>
 */

import fs from 'node:fs';
import process from 'node:process';
import {
  redactText,
  unmaskText,
  sampleHighRiskClauses,
  isValidSgNric,
  isValidMyMykad,
  isValidSgUen,
} from '../src/index.mjs';

function parseArgs(argv) {
  const args = { _: [] };
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token.startsWith('--')) {
      const key = token.slice(2);
      const next = argv[i + 1];
      if (!next || next.startsWith('--')) {
        args[key] = true;
      } else {
        args[key] = next;
        i += 1;
      }
    } else {
      args._.push(token);
    }
  }
  return args;
}

function readInputText(args) {
  if (typeof args.text === 'string') return args.text;
  if (typeof args.file === 'string') return fs.readFileSync(args.file, 'utf8');
  if (!process.stdin.isTTY) return fs.readFileSync(0, 'utf8');
  throw new Error('Provide --text "...", --file <path>, or pipe text via stdin.');
}

function printHelp() {
  console.log(`nesthing-legal-guard v0.1.0 — Zero-Trust Legal AI Privacy Guard (SG / MY)

Commands:
  redact       Locally redact SG NRIC/FIN, MY MyKad, SG UEN, emails & phones into reversible placeholders
  unmask       Restore placeholders in an LLM response using a local vault JSON file
  scan-risks   Extract high-risk legal clauses (indemnity, liability cap, non-compete, SIAC/AIAC, PDPA)
  validate-id  Deterministically validate a SG NRIC/FIN, MY MyKad, or SG ACRA UEN

Examples:
  node bin/legal-guard.mjs redact --text "NRIC S1234567D, MyKad 900102-14-5678, UEN 202312345K"
  node bin/legal-guard.mjs redact --file contract.txt --vault-out vault.json
  node bin/legal-guard.mjs unmask --file llm-reply.txt --vault vault.json
  node bin/legal-guard.mjs scan-risks --file contract.txt
  node bin/legal-guard.mjs validate-id S1234567D
`);
}

function main() {
  const [command, ...rest] = process.argv.slice(2);
  if (!command || command === '--help' || command === '-h') {
    printHelp();
    process.exit(0);
  }

  const args = parseArgs(rest);

  try {
    if (command === 'redact') {
      const input = readInputText(args);
      const customEntities = typeof args.party === 'string'
        ? args.party.split(',').map((v) => ({ value: v.trim(), label: 'PARTY' })).filter((x) => x.value)
        : [];
      const result = redactText(input, {
        customEntities,
        redactAmounts: Boolean(args.amounts),
        strictChecksums: args['no-strict'] ? false : true,
      });

      if (typeof args['vault-out'] === 'string') {
        fs.writeFileSync(args['vault-out'], JSON.stringify(result.vault, null, 2), { mode: 0o600 });
      }
      console.log(JSON.stringify(result, null, 2));
      return;
    }

    if (command === 'unmask') {
      const input = readInputText(args);
      if (typeof args.vault !== 'string') {
        throw new Error('Provide --vault <vault.json> containing the local placeholder mapping.');
      }
      const vault = JSON.parse(fs.readFileSync(args.vault, 'utf8'));
      const result = unmaskText(input, vault);
      console.log(JSON.stringify(result, null, 2));
      return;
    }

    if (command === 'scan-risks') {
      const input = readInputText(args);
      const result = sampleHighRiskClauses(input);
      console.log(JSON.stringify(result, null, 2));
      return;
    }

    if (command === 'validate-id') {
      const candidate = args._[0] || args.value;
      if (!candidate) throw new Error('Provide an ID string to validate.');
      const output = {
        value: candidate,
        sg_nric_fin: isValidSgNric(candidate),
        my_mykad: isValidMyMykad(candidate),
        sg_uen: isValidSgUen(candidate, { allowNineCharBusiness: true }),
      };
      console.log(JSON.stringify(output, null, 2));
      return;
    }

    console.error(`Unknown command: ${command}`);
    printHelp();
    process.exit(1);
  } catch (err) {
    console.error(JSON.stringify({ ok: false, error: err.message }));
    process.exit(1);
  }
}

main();
