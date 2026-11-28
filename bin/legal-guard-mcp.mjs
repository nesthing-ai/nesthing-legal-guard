#!/usr/bin/env node
/**
 * Zero-dependency MCP (Model Context Protocol) Server for nesthing-legal-guard.
 * Runs strictly over local stdio — zero outbound network calls, zero telemetry.
 *
 * Exposes 4 tools to Claude Desktop, Cursor, or any MCP-compatible AI agent:
 *   1. redact_legal_pii       — Reversible local PII redaction (SG NRIC/FIN, MY MyKad, SG UEN, email, phone)
 *   2. unmask_legal_pii       — Local restoration of placeholders using the caller's vault map
 *   3. scan_high_risk_clauses — Deterministic multi-zone high-risk legal clause sampler
 *   4. validate_sea_legal_id  — Official checksum/structure validation for SG NRIC/FIN, MY MyKad, SG UEN
 */

import readline from 'node:readline';
import process from 'node:process';
import {
  redactText,
  unmaskText,
  sampleHighRiskClauses,
  isValidSgNric,
  isValidMyMykad,
  isValidSgUen,
} from '../src/index.mjs';

const SERVER_INFO = {
  name: 'nesthing-legal-guard',
  version: '0.1.0',
};

const TOOLS = [
  {
    name: 'redact_legal_pii',
    description:
      'Locally redact Singapore NRIC/FIN, Malaysia MyKad, Singapore ACRA UEN, emails, SG/MY phone numbers, and optional party names into reversible semantic placeholders before sending contract text to an LLM.',
    inputSchema: {
      type: 'object',
      properties: {
        text: { type: 'string', description: 'Raw contract or legal document text.' },
        custom_parties: {
          type: 'array',
          items: { type: 'string' },
          description: 'Optional client/counterparty names to replace as [PARTY_1], [PARTY_2], etc.',
        },
        redact_amounts: {
          type: 'boolean',
          description: 'Whether to also redact SGD/MYR/USD monetary amounts.',
        },
      },
      required: ['text'],
    },
  },
  {
    name: 'unmask_legal_pii',
    description:
      'Restore semantic placeholders (e.g., [SG_NRIC_1], [MY_MYKAD_1], [PARTY_1]) in an LLM draft back to real values using the local vault object.',
    inputSchema: {
      type: 'object',
      properties: {
        text: { type: 'string', description: 'LLM output containing semantic placeholders.' },
        vault: {
          type: 'object',
          description: 'Key-value vault map returned by redact_legal_pii.',
        },
      },
      required: ['text', 'vault'],
    },
  },
  {
    name: 'scan_high_risk_clauses',
    description:
      'Deterministically detect high-risk legal clauses (indemnity, limitation of liability, non-compete, liquidated damages, SIAC/AIAC arbitration, PDPA cross-border transfers) and return a compact multi-zone sample.',
    inputSchema: {
      type: 'object',
      properties: {
        text: { type: 'string', description: 'Full contract text (ideally already redacted).' },
        max_sample_chars: { type: 'number', description: 'Maximum length of the returned multi-zone sample.' },
      },
      required: ['text'],
    },
  },
  {
    name: 'validate_sea_legal_id',
    description:
      'Validate whether an identifier is a structurally valid Singapore NRIC/FIN (ICA mod-11 checksum), Malaysia MyKad (date + JPN state code), or Singapore ACRA UEN.',
    inputSchema: {
      type: 'object',
      properties: {
        value: { type: 'string', description: 'Identifier string to validate.' },
      },
      required: ['value'],
    },
  },
];

function send(message) {
  process.stdout.write(`${JSON.stringify(message)}\n`);
}

function handleToolCall(name, args = {}) {
  if (name === 'redact_legal_pii') {
    const customEntities = Array.isArray(args.custom_parties)
      ? args.custom_parties.map((v) => ({ value: String(v), label: 'PARTY' }))
      : [];
    return redactText(args.text, {
      customEntities,
      redactAmounts: Boolean(args.redact_amounts),
    });
  }

  if (name === 'unmask_legal_pii') {
    return unmaskText(args.text, args.vault);
  }

  if (name === 'scan_high_risk_clauses') {
    return sampleHighRiskClauses(args.text, {
      maxSampleChars: typeof args.max_sample_chars === 'number' ? args.max_sample_chars : 12000,
    });
  }

  if (name === 'validate_sea_legal_id') {
    const value = String(args.value || '');
    return {
      value,
      sg_nric_fin: isValidSgNric(value),
      my_mykad: isValidMyMykad(value),
      sg_uen: isValidSgUen(value, { allowNineCharBusiness: true }),
    };
  }

  throw new Error(`Unknown tool: ${name}`);
}

function handleMessage(msg) {
  const { id, method, params } = msg;

  if (method === 'notifications/initialized') {
    return;
  }

  if (method === 'initialize') {
    send({
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: '2024-11-05',
        capabilities: { tools: {} },
        serverInfo: SERVER_INFO,
      },
    });
    return;
  }

  if (method === 'tools/list') {
    send({ jsonrpc: '2.0', id, result: { tools: TOOLS } });
    return;
  }

  if (method === 'tools/call') {
    try {
      const payload = handleToolCall(params?.name, params?.arguments);
      send({
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }],
        },
      });
    } catch (err) {
      send({
        jsonrpc: '2.0',
        id,
        result: {
          isError: true,
          content: [{ type: 'text', text: JSON.stringify({ error: err.message }) }],
        },
      });
    }
    return;
  }

  if (id !== undefined) {
    send({
      jsonrpc: '2.0',
      id,
      error: { code: -32601, message: `Method not found: ${method}` },
    });
  }
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on('line', (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  try {
    const parsed = JSON.parse(trimmed);
    handleMessage(parsed);
  } catch (err) {
    send({
      jsonrpc: '2.0',
      id: null,
      error: { code: -32700, message: `Parse error: ${err.message}` },
    });
  }
});
