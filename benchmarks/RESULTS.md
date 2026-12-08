# SG/MY Legal & Financial PII Benchmark Results

- **Generated**: 2026-12-08T09:35:09.795Z
- **Runtime**: Node.js v24.14.0 (win32/x64)
- **Dataset**: `benchmarks/dataset-sg-my.jsonl` (60 samples: 20 contextual, 20 context-free, 20 adversarial false-positive traps)

## Overall Comparison

| Engine | Status | Precision | Recall | Adversarial FPR | P99 Latency (ms) | Process RSS (MB) |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| nesthing-legal-guard (sg-my) | OK | 100.0% | 89.1% | 0.0% (0/20) | 0.646 | 60.4 |
| Microsoft Presidio (default) | Skipped (http://localhost:5001/analyze unreachable: The operation was aborted due to timeout) | N/A | N/A | N/A | N/A | N/A |

## Breakdown by Dataset Slice

| Engine | Slice | Samples | TP | FP | FN | Recall |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| nesthing-legal-guard (sg-my) | `contextual` | 20 | 21 | 0 | 0 | 100.0% |
| nesthing-legal-guard (sg-my) | `context_free` | 20 | 20 | 0 | 5 | 80.0% |
| nesthing-legal-guard (sg-my) | `adversarial_fp` | 20 | 0 | 0 | 0 | 100.0% |

## Notes

- **Context-free slice**: Observes deterministic checksum recall when no context keywords are present (`SG_NRIC`, `SG_UEN`, and hyphenated `MY_MYKAD` trigger via high-confidence structural/checksum rules, whereas unhyphenated 12-digit `MY_MYKAD` and bare `BANK_CARD` intentionally remain at `0.4` below the `0.5` redaction threshold without context to avoid false positives on timestamps/GL codes).
- **Adversarial FPR**: Fraction of the 20 adversarial trap samples (invalid checksums, case numbers, invoice numbers, monetary amounts, invalid calendar dates) that triggered at least one false positive.
- Reproduce with: `node benchmarks/run-bench.ts` (see `benchmarks/README.md`).
