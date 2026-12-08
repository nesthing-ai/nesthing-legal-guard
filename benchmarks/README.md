# SG/MY Legal & Financial PII Benchmark

Reproducible zero-dependency benchmark evaluating `nesthing-legal-guard` against Microsoft Presidio (default configuration) on 60 mixed Chinese-English Singapore & Malaysia legal/financial texts.

> **Baseline Disclosure**: 本次对比对象为微软 Presidio 默认英文镜像（Default English Analyzer，`mcr.microsoft.com/presidio-analyzer:latest`，未加载自定义新马正则规则），以还原企业开箱即用的真实基准。

## Dataset (`dataset-sg-my.jsonl`)

- **20 `contextual` samples**: `SG_NRIC` (S/T/F/G/M), `MY_MYKAD`, `SG_UEN`, and `BANK_CARD` with realistic bilingual context keywords (`身份证`, `NRIC`, `MyKad`, `K/P`, `UEN`, `ACRA`, `Visa`, `银联`, etc.).
- **20 `context_free` samples**: Pure IDs and comma/newline-separated entity lists with zero context keywords, measuring deterministic checksum recall vs context-gated thresholds.
- **20 `adversarial_fp` samples**: False-positive traps including invalid NRIC checksums, SG/MY court case numbers (`HC/S/2024/001234`, `SIAC-ARB-2025-881234`, `WA-22NCC-456-08/2024`), invoice/GL numbers, invalid MyKad JPN/date combinations, non-Luhn 16-digit serials, invalid UEN entity types, and contract monetary amounts.

## One-Click Reproduction

### 1. Run `nesthing-legal-guard` standalone (Node >= 22.18.0)

```bash
node benchmarks/run-bench.ts
```

If Microsoft Presidio is not running at `http://localhost:5001/analyze`, the script automatically skips Presidio and updates `benchmarks/RESULTS.md`.

### 2. Run side-by-side with Microsoft Presidio (Docker)

Start the official Presidio Analyzer container in a separate terminal:

```bash
docker run --rm -p 5001:3000 mcr.microsoft.com/presidio-analyzer:latest
```

Then run the benchmark:

```bash
node benchmarks/run-bench.ts
```

Or specify a custom Presidio endpoint:

```bash
PRESIDIO_URL=http://127.0.0.1:5001/analyze node benchmarks/run-bench.ts
```

## Outputs

- `benchmarks/RESULTS.md`: Auto-generated comparison table (Precision, Recall, Adversarial FPR, P99 latency in ms, process RSS memory in MB, and per-slice breakdown).
