import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';
import { redactLegalText } from '../src/redact.ts';

interface ExpectedEntity {
  type: 'SG_NRIC' | 'MY_MYKAD' | 'SG_UEN' | 'BANK_CARD';
  value: string;
}

interface BenchmarkSample {
  id: string;
  category: 'contextual' | 'context_free' | 'adversarial_fp';
  language: string;
  text: string;
  entities: ExpectedEntity[];
  notes?: string;
}

interface DetectedEntity {
  type: string;
  value: string;
}

interface PresidioHit {
  entity_type: string;
  start: number;
  end: number;
  score: number;
}

interface EngineMetrics {
  name: string;
  available: boolean;
  statusNote: string;
  tp: number;
  fp: number;
  fn: number;
  precision: number;
  recall: number;
  adversarialTriggered: number;
  adversarialTotal: number;
  fpr: number;
  p99Ms: number;
  rssMb: number | null;
  byCategory: Record<
    BenchmarkSample['category'],
    { samples: number; tp: number; fp: number; fn: number; recall: number }
  >;
}

const __dirname = dirname(fileURLToPath(import.meta.url));
const DATASET_PATH = join(__dirname, 'dataset-sg-my.jsonl');
const RESULTS_PATH = join(__dirname, 'RESULTS.md');
const PRESIDIO_URL = process.env.PRESIDIO_URL || 'http://localhost:5001/analyze';

const PRESIDIO_TYPE_MAP: Record<string, string> = {
  SG_NRIC_FIN: 'SG_NRIC',
  SG_NRIC: 'SG_NRIC',
  MY_MYKAD: 'MY_MYKAD',
  SG_UEN: 'SG_UEN',
  CREDIT_CARD: 'BANK_CARD',
  BANK_CARD: 'BANK_CARD',
};

function loadDataset(path: string): BenchmarkSample[] {
  const raw = readFileSync(path, 'utf8');
  return raw
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean)
    .map((line) => JSON.parse(line) as BenchmarkSample);
}

function normalizeValue(value: string): string {
  return value.replace(/[-\s\u2010-\u2013\u2212]/g, '').toUpperCase();
}

function percentile(values: number[], p: number): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1);
  return sorted[idx];
}

function scoreDetections(
  samples: BenchmarkSample[],
  detectionsBySample: DetectedEntity[][],
  latenciesMs: number[],
  name: string,
  rssMb: number | null,
  statusNote = 'OK'
): EngineMetrics {
  let tp = 0;
  let fp = 0;
  let fn = 0;
  let adversarialTriggered = 0;
  let adversarialTotal = 0;

  const byCategory: EngineMetrics['byCategory'] = {
    contextual: { samples: 0, tp: 0, fp: 0, fn: 0, recall: 1 },
    context_free: { samples: 0, tp: 0, fp: 0, fn: 0, recall: 1 },
    adversarial_fp: { samples: 0, tp: 0, fp: 0, fn: 0, recall: 1 },
  };

  for (let i = 0; i < samples.length; i += 1) {
    const sample = samples[i];
    const detected = detectionsBySample[i];
    const catStats = byCategory[sample.category];
    catStats.samples += 1;

    const unmatchedExpected = sample.entities.map((e) => ({
      type: e.type,
      norm: normalizeValue(e.value),
    }));

    let sampleFp = 0;
    for (const hit of detected) {
      const hitNorm = normalizeValue(hit.value);
      const matchIdx = unmatchedExpected.findIndex(
        (exp) => exp.norm === hitNorm || (exp.type === hit.type && exp.norm === hitNorm)
      );
      if (matchIdx !== -1) {
        unmatchedExpected.splice(matchIdx, 1);
        tp += 1;
        catStats.tp += 1;
      } else {
        fp += 1;
        catStats.fp += 1;
        sampleFp += 1;
      }
    }

    const sampleFn = unmatchedExpected.length;
    fn += sampleFn;
    catStats.fn += sampleFn;

    if (sample.category === 'adversarial_fp') {
      adversarialTotal += 1;
      if (sampleFp > 0) adversarialTriggered += 1;
    }
  }

  for (const cat of Object.keys(byCategory) as BenchmarkSample['category'][]) {
    const c = byCategory[cat];
    c.recall = c.tp + c.fn === 0 ? 1 : c.tp / (c.tp + c.fn);
  }

  return {
    name,
    available: true,
    statusNote,
    tp,
    fp,
    fn,
    precision: tp + fp === 0 ? 1 : tp / (tp + fp),
    recall: tp + fn === 0 ? 1 : tp / (tp + fn),
    adversarialTriggered,
    adversarialTotal,
    fpr: adversarialTotal === 0 ? 0 : adversarialTriggered / adversarialTotal,
    p99Ms: percentile(latenciesMs, 99),
    rssMb,
    byCategory,
  };
}

function runNesthingBenchmark(samples: BenchmarkSample[]): EngineMetrics {
  // Warmup pass for V8 JIT stabilization
  for (const sample of samples) {
    redactLegalText(sample.text, { jurisdictions: ['sg-my'] });
  }

  const detectionsBySample: DetectedEntity[][] = [];
  const latenciesMs: number[] = [];
  const rounds = 10;

  for (let r = 0; r < rounds; r += 1) {
    for (let i = 0; i < samples.length; i += 1) {
      const sample = samples[i];
      const t0 = performance.now();
      const res = redactLegalText(sample.text, { jurisdictions: ['sg-my'] });
      const t1 = performance.now();
      latenciesMs.push(t1 - t0);

      if (r === 0) {
        const hits: DetectedEntity[] = [];
        for (const [token, value] of Object.entries(res.local_vault)) {
          const match = /^\[([A-Z0-9_]+)_\d+\]$/.exec(token);
          const type = match ? match[1] : 'UNKNOWN';
          hits.push({ type, value });
        }
        detectionsBySample.push(hits);
      }
    }
  }

  const rssMb = process.memoryUsage().rss / (1024 * 1024);
  return scoreDetections(
    samples,
    detectionsBySample,
    latenciesMs,
    'nesthing-legal-guard (sg-my)',
    rssMb
  );
}

async function runPresidioBenchmark(samples: BenchmarkSample[]): Promise<EngineMetrics> {
  try {
    const probe = await fetch(PRESIDIO_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ text: 'S8512345I', language: 'en' }),
      signal: AbortSignal.timeout(2000),
    });
    if (!probe.ok) {
      throw new Error(`HTTP ${probe.status}`);
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    console.log(`[Presidio] Skipped (${PRESIDIO_URL} unreachable: ${msg})`);
    return {
      name: 'Microsoft Presidio (default)',
      available: false,
      statusNote: `Skipped (${PRESIDIO_URL} unreachable: ${msg})`,
      tp: 0,
      fp: 0,
      fn: 0,
      precision: 0,
      recall: 0,
      adversarialTriggered: 0,
      adversarialTotal: samples.filter((s) => s.category === 'adversarial_fp').length,
      fpr: 0,
      p99Ms: 0,
      rssMb: null,
      byCategory: {
        contextual: { samples: 20, tp: 0, fp: 0, fn: 0, recall: 0 },
        context_free: { samples: 20, tp: 0, fp: 0, fn: 0, recall: 0 },
        adversarial_fp: { samples: 20, tp: 0, fp: 0, fn: 0, recall: 0 },
      },
    };
  }

  const detectionsBySample: DetectedEntity[][] = [];
  const latenciesMs: number[] = [];

  for (const sample of samples) {
    const t0 = performance.now();
    const res = await fetch(PRESIDIO_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ text: sample.text, language: 'en' }),
      signal: AbortSignal.timeout(5000),
    });
    const t1 = performance.now();
    latenciesMs.push(t1 - t0);

    if (!res.ok) {
      throw new Error(`Presidio returned HTTP ${res.status} on sample ${sample.id}`);
    }
    const items = (await res.json()) as PresidioHit[];
    const hits: DetectedEntity[] = items.map((item) => ({
      type: PRESIDIO_TYPE_MAP[item.entity_type] ?? item.entity_type,
      value: sample.text.slice(item.start, item.end),
    }));
    detectionsBySample.push(hits);
  }

  return scoreDetections(
    samples,
    detectionsBySample,
    latenciesMs,
    'Microsoft Presidio (default)',
    null,
    `Live (${PRESIDIO_URL})`
  );
}

function pct(value: number): string {
  return `${(value * 100).toFixed(1)}%`;
}

function renderResultsMarkdown(samples: BenchmarkSample[], engines: EngineMetrics[]): string {
  const lines: string[] = [
    '# SG/MY Legal & Financial PII Benchmark Results',
    '',
    `- **Generated**: ${new Date().toISOString()}`,
    `- **Runtime**: Node.js ${process.version} (${process.platform}/${process.arch})`,
    `- **Dataset**: \`benchmarks/dataset-sg-my.jsonl\` (${samples.length} samples: 20 contextual, 20 context-free, 20 adversarial false-positive traps)`,
    '',
    '## Overall Comparison',
    '',
    '| Engine | Status | Precision | Recall | Adversarial FPR | P99 Latency (ms) | Process RSS (MB) |',
    '| --- | --- | ---: | ---: | ---: | ---: | ---: |',
  ];

  for (const e of engines) {
    if (!e.available) {
      lines.push(
        `| ${e.name} | ${e.statusNote} | N/A | N/A | N/A | N/A | N/A |`
      );
    } else {
      const rss = e.rssMb === null ? 'N/A (external)' : e.rssMb.toFixed(1);
      lines.push(
        `| ${e.name} | ${e.statusNote} | ${pct(e.precision)} | ${pct(e.recall)} | ${pct(e.fpr)} (${e.adversarialTriggered}/${e.adversarialTotal}) | ${e.p99Ms.toFixed(3)} | ${rss} |`
      );
    }
  }

  lines.push('', '## Breakdown by Dataset Slice', '');
  lines.push('| Engine | Slice | Samples | TP | FP | FN | Recall |');
  lines.push('| --- | --- | ---: | ---: | ---: | ---: | ---: |');

  for (const e of engines) {
    if (!e.available) continue;
    for (const slice of ['contextual', 'context_free', 'adversarial_fp'] as const) {
      const s = e.byCategory[slice];
      lines.push(
        `| ${e.name} | \`${slice}\` | ${s.samples} | ${s.tp} | ${s.fp} | ${s.fn} | ${pct(s.recall)} |`
      );
    }
  }

  lines.push(
    '',
    '## Notes',
    '',
    '- **Context-free slice**: Observes deterministic checksum recall when no context keywords are present (`SG_NRIC`, `SG_UEN`, and hyphenated `MY_MYKAD` trigger via high-confidence structural/checksum rules, whereas unhyphenated 12-digit `MY_MYKAD` and bare `BANK_CARD` intentionally remain at `0.4` below the `0.5` redaction threshold without context to avoid false positives on timestamps/GL codes).',
    '- **Adversarial FPR**: Fraction of the 20 adversarial trap samples (invalid checksums, case numbers, invoice numbers, monetary amounts, invalid calendar dates) that triggered at least one false positive.',
    '- Reproduce with: `node benchmarks/run-bench.ts` (see `benchmarks/README.md`).',
    ''
  );

  return lines.join('\n');
}

async function main(): Promise<void> {
  const samples = loadDataset(DATASET_PATH);
  const nesthingMetrics = runNesthingBenchmark(samples);
  const presidioMetrics = await runPresidioBenchmark(samples);
  const engines = [nesthingMetrics, presidioMetrics];

  const markdown = renderResultsMarkdown(samples, engines);
  writeFileSync(RESULTS_PATH, markdown, 'utf8');

  console.log(
    `[nesthing-legal-guard] Precision=${pct(nesthingMetrics.precision)} Recall=${pct(nesthingMetrics.recall)} FPR=${pct(nesthingMetrics.fpr)} P99=${nesthingMetrics.p99Ms.toFixed(3)}ms RSS=${nesthingMetrics.rssMb?.toFixed(1)}MB`
  );
  if (presidioMetrics.available) {
    console.log(
      `[Presidio] Precision=${pct(presidioMetrics.precision)} Recall=${pct(presidioMetrics.recall)} FPR=${pct(presidioMetrics.fpr)} P99=${presidioMetrics.p99Ms.toFixed(3)}ms`
    );
  }
  console.log(`Results written to ${RESULTS_PATH}`);
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
