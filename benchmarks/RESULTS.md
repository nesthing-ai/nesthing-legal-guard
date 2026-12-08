# SG/MY Legal & Financial PII Benchmark Results

- **Generated**: 2026-12-08T09:48:55.432Z
- **Runtime**: Node.js v24.14.0 (win32/x64)
- **Dataset**: `benchmarks/dataset-sg-my.jsonl` (60 samples: 20 contextual, 20 context-free, 20 adversarial false-positive traps)

## Overall Comparison

| Engine | Status | Precision | Recall | Adversarial FPR | P99 Latency (ms) | Process RSS (MB) |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| nesthing-legal-guard (sg-my) | OK | 100.0% | 93.5% | 0.0% (0/20) | 0.880 | 60.8 |
| Microsoft Presidio (default) | Live (http://localhost:5001/analyze) | 27.1% | 50.0% | 75.0% (15/20) | 604.573 | N/A (external) |

## Breakdown by Dataset Slice

| Engine | Slice | Samples | TP | FP | FN | Recall |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| nesthing-legal-guard (sg-my) | `contextual` | 20 | 21 | 0 | 0 | 100.0% |
| nesthing-legal-guard (sg-my) | `context_free` | 20 | 22 | 0 | 3 | 88.0% |
| nesthing-legal-guard (sg-my) | `adversarial_fp` | 20 | 0 | 0 | 0 | 100.0% |
| Microsoft Presidio (default) | `contextual` | 20 | 9 | 17 | 12 | 42.9% |
| Microsoft Presidio (default) | `context_free` | 20 | 14 | 15 | 11 | 56.0% |
| Microsoft Presidio (default) | `adversarial_fp` | 20 | 0 | 30 | 0 | 100.0% |

## Notes

- **Context-free slice**: Observes deterministic checksum recall when no context keywords are present (`SG_NRIC`, `SG_UEN`, and `MY_MYKAD` trigger via deterministic checksum/structural rules at `baseScore: 0.65`, whereas bare `BANK_CARD` intentionally remains at `0.4` below the `0.5` redaction threshold without context to avoid false positives on timestamps/GL codes).
- **Adversarial FPR**: Fraction of the 20 adversarial trap samples (invalid checksums, case numbers, invoice numbers, monetary amounts, invalid calendar dates) that triggered at least one false positive.
- Reproduce with: `node benchmarks/run-bench.ts` (see `benchmarks/README.md`).
