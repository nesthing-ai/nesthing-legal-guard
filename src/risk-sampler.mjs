/**
 * Deterministic Multi-Zone Legal Risk Clause Sampler.
 *
 * Extracted from Nesthing Legal V2 (`Nesthing 02` RAG upgrade):
 * Instead of naively truncating a 40-page contract to the first 8,000 characters
 * (which only captures covers & definitions and misses buried liabilities),
 * this sampler extracts head + targeted high-risk clause windows + tail.
 */

export const DEFAULT_RISK_CLAUSES = [
  { id: 'indemnity', pattern: /\bindemnif(?:y|ication|ies)\b|\bhold harmless\b/i },
  { id: 'limitation_of_liability', pattern: /\blimitation of liability\b|\bconsequential damages\b|\bcap on liability\b/i },
  { id: 'non_compete', pattern: /\bnon-?compete\b|\brestraint of trade\b|\bnon-?solicitation\b/i },
  { id: 'termination', pattern: /\btermination for (?:cause|convenience)\b|\bautomatic renewal\b/i },
  { id: 'liquidated_damages', pattern: /\bliquidated damages\b|\bpenalty clause\b/i },
  { id: 'governing_law', pattern: /\bgoverning law\b|\bjurisdiction\b|\barbitration\b|\bSIAC\b|\bAIAC\b/i },
  { id: 'pdpa_data_transfer', pattern: /\bPDPA\b|\bpersonal data\b|\bcross-border transfer\b|\bdata breach\b/i },
  { id: 'ip_assignment', pattern: /\bintellectual property\b|\bwork made for hire\b|\bbackground IP\b/i },
];

/**
 * Scan a contract for high-risk clauses and build a compact multi-zone retrieval sample.
 *
 * @param {string} text
 * @param {{
 *   maxSampleChars?: number,
 *   windowRadius?: number,
 *   clauses?: Array<{ id: string, pattern: RegExp }>
 * }} [options]
 */
export function sampleHighRiskClauses(text, options = {}) {
  const {
    maxSampleChars = 12000,
    windowRadius = 350,
    clauses = DEFAULT_RISK_CLAUSES,
  } = options;

  const clean = String(text || '').replace(/\u0000/g, '').trim();
  const findings = [];

  for (const clause of clauses) {
    const match = clause.pattern.exec(clean);
    if (match) {
      const start = Math.max(0, match.index - windowRadius);
      const end = Math.min(clean.length, match.index + match[0].length + windowRadius);
      findings.push({
        clauseId: clause.id,
        matchedTerm: match[0],
        offset: match.index,
        excerpt: clean.slice(start, end).replace(/\s+/g, ' ').trim(),
      });
    }
  }

  const head = clean.slice(0, Math.min(2500, clean.length));
  const tail = clean.length > 4000 ? clean.slice(-1500) : '';
  const riskSnippets = findings
    .map((f) => `[RISK:${f.clauseId.toUpperCase()} @${f.offset}] ${f.excerpt}`)
    .join('\n\n');

  const combined = [
    '=== CONTRACT HEAD ===',
    head,
    findings.length ? '=== HIGH-RISK CLAUSE WINDOWS ===\n' + riskSnippets : '',
    tail ? '=== CONTRACT TAIL ===\n' + tail : '',
  ]
    .filter(Boolean)
    .join('\n\n')
    .slice(0, maxSampleChars);

  return {
    totalChars: clean.length,
    detectedRiskCount: findings.length,
    detectedClauseIds: findings.map((f) => f.clauseId),
    findings,
    multiZoneSample: combined,
  };
}
