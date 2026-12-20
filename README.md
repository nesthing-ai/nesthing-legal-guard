# nesthing-legal-guard

**Zero-dependency deterministic PII redaction, tamper-evident audit receipts, and a fail-closed HTTP/HITL guardrail for Legal & Financial AI.**

Node.js `>=22.18.0` native TypeScript. Zero `npm` runtime dependencies. Built to run inside a firm's trust boundary before any payload hits an external LLM.

---

## Benchmark: `nesthing-legal-guard` vs. Microsoft Presidio

Evaluated on 60 mixed Chinese-English SG/MY legal & financial texts (`20` contextual, `20` context-free, `20` adversarial false-positive traps). See [benchmarks/RESULTS.md](./benchmarks/RESULTS.md) and [benchmarks/README.md](./benchmarks/README.md).

> **Baseline note:** Microsoft Presidio includes built-in `SG_NRIC_FIN` and `SG_UEN` recognizers, but its default English Docker image lacks native Malaysian `MyKad` support and was tested without custom SG/MY regex tuning.

| Engine | Precision | Recall | Adversarial FPR | P99 Latency | Runtime |
| :--- | ---: | ---: | ---: | ---: | :--- |
| **nesthing-legal-guard (`sg-my`)** | **100.0%** | **93.5%** | **0.0% (0/20)** | **0.880 ms** | Node.js `>=22.18` (0 deps, 60.8 MB RSS) |
| Microsoft Presidio (default) | 27.1% | 50.0% | 75.0% (15/20) | 604.573 ms | Docker Python / spaCy |

### Why Teams Use It Beyond Regex
- **Sub-Millisecond Inline Gateway (~687x faster P99):** Zero npm runtime dependencies and `0.880 ms` P99 latency (`60.8 MB` RSS), suitable for synchronous pre-LLM gating inside a firm's trust boundary without Python/spaCy containers.
- **End-to-End Compliance Loop:** Combines deterministic `local_vault` tokenization/rehydration, tamper-evident SHA-256/HMAC audit receipts, and a fail-closed HITL release gate—workflow controls that standalone PII detection libraries do not provide out of the box.
- **Complementary to Probabilistic NER:** Focuses on high-confidence structured/checksummed identifiers and explicit `customParties`, rather than replacing probabilistic NER for free-text names or addresses.

---

## Architecture

```text
Input Text / DIAL Payload
  │
  ▼
1. Recognizer Pipeline (src/redact.ts, src/core/validators.ts, src/packs/*)
  │  ├─ Custom Parties (case-insensitive word-bounded, line-wrap & NBSP safe)
  │  ├─ Deterministic Checksums: SG NRIC/FIN (Mod-11, baseScore 0.65), SG UEN (0.65),
  │  │  MY MyKad (date + JPN state, 0.65 / hyphenated 0.9), Bank Card (Luhn, 0.4)
  │  └─ Jurisdiction Packs (sg-my, us-uk) + Email + Multi-currency Amount
  │
  ▼
2. ContextEnhancer (src/core/context-enhancer.ts)
  │  └─ Bilingual (CJK/EN) context window boosts low-baseScore hits (e.g. Luhn 0.4 → 0.85)
  │     before MIN_REDACTION_SCORE (0.5) filtering & conflict resolution
  │
  ▼
3. Tokenize & Vault (src/vault/*)
  │  └─ Deterministic [CATEGORY_N] tokenization; plaintext stored only in local_vault
  │     (MemoryVaultStore with TTL or RedisVaultStore adapter)
  │
  ▼
4. Fail-Closed Gate & Audit Receipt (src/receipt.ts, src/hitl-gate.ts, src/server/http-adapter.ts)
     ├─ Canonical SHA-256 + optional HMAC-SHA256 receipt (never leaks plaintext parties)
     ├─ HITL release gate blocks unless reviewer approves exact redacted_sha256
     └─ HTTP adapter fails closed on invalid JSON, oversized payload, vault outage, or stream=true
```

---

## 5-Minute Quick Start (Docker & HTTP)

### 1. Run with Docker (or native Node.js)

```bash
docker build -t nesthing-legal-guard .
docker run --rm -p 8080:8080 nesthing-legal-guard
```

Or run directly without Docker (`Node >= 22.18.0`, no `npm install` needed):

```bash
node src/server/http-adapter.ts
```

Run the test suite:

```bash
npm test
```

### 2. `curl` Smoke Test

**Health check:**

```bash
curl -s http://localhost:8080/health
```

**Redact (`POST /v1/redact`):**

```bash
curl -s -X POST http://localhost:8080/v1/redact \
  -H "Content-Type: application/json" \
  -d '{
    "text": "Guarantor S1234567D of Acme (UEN 201912345K), Visa 4111-1111-1111-1111.",
    "options": { "jurisdictions": ["sg-my"], "customParties": ["Acme"] }
  }'
```

Returns `{ vault_id, redacted_text, stats, total_redactions, detected_risk_clauses, audit_receipt }` plus `X-Vault-Id` header.

**Rehydrate (`POST /v1/rehydrate`):**

```bash
curl -s -X POST http://localhost:8080/v1/rehydrate \
  -H "Content-Type: application/json" \
  -d '{
    "vault_id": "<VAULT_ID_FROM_REDACT>",
    "redacted_text": "Verified [PARTY_1] ([SG_NRIC_1])."
  }'
```

**EPAM AI DIAL Interceptor (`POST /v1/dial/intercept`):**

```bash
curl -s -X POST http://localhost:8080/v1/dial/intercept \
  -H "Content-Type: application/json" \
  -d '{
    "stream": false,
    "messages": [{ "role": "user", "content": "Check NRIC S1234567D" }]
  }'
```

> [!IMPORTANT]
> **Phase 1 Streaming Limitation**: Phase 1 **only supports non-streaming requests (`"stream": false`)**. Passing `"stream": true` to `/v1/dial/intercept` fails closed with `400 STREAMING_NOT_SUPPORTED`. Chunked SSE streaming redaction/rehydration will be delivered in **Phase 2**.

---

## Programmatic SDK Usage

```ts
import {
  redactLegalText,
  rehydrateLegalText,
  verifyAuditReceipt,
  createApprovalReceipt,
  verifyReleaseEligibility,
} from 'nesthing-legal-guard';

const signingSecret = process.env.FIRM_KMS_HMAC_SECRET!;
const rawClause = 'ACME HOLDINGS LTD (EIN: 12-3456789) liability cap £1,250,000.00. counsel@acme.co.uk';

const redacted = redactLegalText(rawClause, {
  customParties: ['Acme Holdings Ltd'],
  jurisdictions: ['us-uk', 'sg-my'],
  redactAmounts: true,
  signingSecret,
});

const receiptCheck = verifyAuditReceipt(redacted.audit_receipt, {
  inputText: rawClause,
  redactedText: redacted.redacted_text,
  signingSecret,
});
if (!receiptCheck.valid) throw new Error(receiptCheck.errors.join('; '));

const approval = createApprovalReceipt(
  {
    request_id: 'matter-2026-042',
    redacted_sha256: redacted.audit_receipt.redacted_sha256,
    reviewer_id: 'partner.smith@lawfirm.co.uk',
    decision: 'approved',
  },
  signingSecret
);

const gate = verifyReleaseEligibility(approval, redacted.audit_receipt.redacted_sha256, signingSecret);
if (!gate.canRelease) throw new Error(gate.reasons.join('; '));

const restored = rehydrateLegalText(redacted.redacted_text, redacted.local_vault);
```

---

## Security Boundaries

1. **Deterministic only, not probabilistic NER**: Detects structured identifiers, checksummed IDs, emails, amounts, and explicit `customParties`.
2. **Vault isolation**: `local_vault` holds plaintext mappings; never log or emit it in telemetry.
3. **Enterprise deployment**: Managed PDF batch parsing, resumable TUS uploads, multi-tenant RLS, and private VPC deployment are available via [Nesthing](https://nesthing.com).

## License

MIT — see [LICENSE](./LICENSE).
