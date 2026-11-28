# Nesthing Legal Guard (`nesthing-legal-guard`)

[![CI](https://github.com/nesthing-ai/nesthing-legal-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/nesthing-ai/nesthing-legal-guard/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Node.js >= 18](https://img.shields.io/badge/Node.js-%3E%3D18-brightgreen.svg)](https://nodejs.org/)
[![Zero Telemetry](https://img.shields.io/badge/Telemetry-Zero%20Outbound-success.svg)](#zero-trust-guarantees)
[![MCP Ready](https://img.shields.io/badge/MCP-Server%20Included-purple.svg)](#mcp-server-for-claude--cursor)

**Don't have \$250,000/yr for Harvey or want to upload client contracts to a closed cloud?**

**Nesthing Legal Guard** is a zero-trust, zero-telemetry open-source Legal AI privacy & preprocessing pipeline built for **Singapore & Malaysia law firms (PDPA / MinLaw GenAI Guide / PCR Rule 6)** and regulated teams:

1. **Local Reversible PII Redaction**: Strips **SG NRIC/FIN** (official ICA mod-11 checksum), **MY MyKad** (date + JPN state code validation), **SG ACRA UEN**, emails, SG/MY phone numbers, and party names into semantic placeholders (`[SG_NRIC_1]`, `[PARTY_1]`) before any text leaves your server — then restores real values strictly on your local host.
2. **Deterministic High-Risk Clause Sampler**: Captures buried `indemnity`, `limitation of liability`, `non-compete`, `liquidated damages`, `SIAC/AIAC arbitration`, and `PDPA` clauses instead of naively truncating long contracts to the first 8,000 characters.
3. **Hardened Legal PDF Parser (`pdf-parser/`)**: Standalone Dockerized FastAPI service with PyMuPDF two-column reading-order sorting, `pdfplumber` table-to-Markdown extraction, encrypted/page-cap `422` circuit breakers, NUL-byte (`\u0000`) sanitization, and optional Vision OCR.
4. **Native MCP Server + n8n Starter**: Drop straight into Claude Desktop, Cursor, Ollama, or n8n with **zero npm dependencies**.

---

## Why Nesthing Legal Guard vs. Enterprise Suites & Generic Libraries

| Capability | Enterprise Suites<br>*(Harvey / Legora)* | Generic OSS Libraries<br>*(Presidio / Unstructured)* | **Nesthing Legal Guard (OSS)** |
| :--- | :---: | :---: | :---: |
| **Source Code & Auditability** | ❌ 100% Closed Source | ✅ Open Source | ✅ **Apache 2.0, zero telemetry** |
| **Pricing & Seat Tax** | \$30k–\$300k+/yr | Free (DIY glue code) | ✅ **Free forever (BYOK / Ollama)** |
| **SG NRIC/FIN, MY MyKad & UEN** | Generic / US-EU focused | Weak or external regexes | ✅ **Built-in official checksums & JPN state codes** |
| **Reversible Semantic Unmasking** | Cloud-side black box | ❌ One-way `<PERSON>` | ✅ **Local `[PARTY_1]` / `[SG_NRIC_1]` vault round-trip** |
| **Two-Column Legal PDF + Tables** | Cloud-only | Heavy GPU/ML stack | ✅ **Lightweight 192MB–256MB Docker container** |
| **AI Agent & Workflow Ready** | Closed SaaS | Python SDK only | ✅ **Zero-dep CLI + MCP Server + n8n template** |

---

## Before & After (What Your Cloud LLM Actually Sees)

**Local Input (Never leaves your host):**
> `This Agreement between Apex Holdings Pte Ltd (UEN: 202312345K), represented by Tan Wei Ming (NRIC: S1234567D, tan@apex.sg, +65 9123 4567), and Ahmad Razak (MyKad: 900102-14-5678).`

**Sent to Cloud LLM (Gemini / Claude / OpenAI):**
> `This Agreement between Apex Holdings Pte Ltd (UEN: [SG_UEN_1]), represented by [PARTY_1] (NRIC: [SG_NRIC_1], [EMAIL_1], [SG_MY_PHONE_1]), and [PARTY_2] (MyKad: [MY_MYKAD_1]).`

When the LLM returns its redline or risk analysis referencing `[PARTY_1]` and `[SG_NRIC_1]`, `unmask` restores the real identities locally in milliseconds — with a SHA-256 `auditReceipt` proving what was scrubbed.

---

## 30-Second Quickstart (Zero npm Dependencies)

```bash
# 1. Clone and verify all tests pass
git clone https://github.com/nesthing-ai/nesthing-legal-guard.git
cd nesthing-legal-guard
npm test

# 2. Locally redact a contract snippet and save the reversible vault (mode 0600)
node bin/legal-guard.mjs redact \
  --text "Guarantor Tan Wei Ming (S1234567D, UEN 202312345K, MyKad 900102-14-5678, tan@apex.sg)" \
  --party "Tan Wei Ming" \
  --vault-out local-vault.json

# 3. Restore placeholders after LLM review
node bin/legal-guard.mjs unmask --file llm-review.txt --vault local-vault.json

# 4. Deterministically extract high-risk clauses from a long contract
node bin/legal-guard.mjs scan-risks --file contract.txt

# 5. Validate a SG NRIC/FIN, MY MyKad, or SG ACRA UEN
node bin/legal-guard.mjs validate-id S1234567D
```

---

## MCP Server for Claude Desktop / Cursor / AI Agents

Add to `claude_desktop_config.json` or `.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "nesthing-legal-guard": {
      "command": "node",
      "args": ["/absolute/path/to/nesthing-legal-guard/bin/legal-guard-mcp.mjs"]
    }
  }
}
```

Exposed local MCP tools:
1. `redact_legal_pii` — Reversible local PII redaction + SHA-256 audit receipt.
2. `unmask_legal_pii` — Local restoration from your vault object.
3. `scan_high_risk_clauses` — Multi-zone high-risk clause sampler (`indemnity`, `liability cap`, `non-compete`, `SIAC/AIAC`, `PDPA`).
4. `validate_sea_legal_id` — Deterministic validation for SG NRIC/FIN, MY MyKad, and SG UEN.

---

## Optional: Hardened Legal PDF Parser (Docker, Offline by Default)

```bash
cd pdf-parser
docker build -t nesthing-legal-pdf-parser .
docker run --rm -p 8091:8091 --memory="256m" nesthing-legal-pdf-parser

# Parse any two-column legal PDF into clean Markdown + tables
curl -X POST http://localhost:8091/v1/parse/upload -F "file=@agreement.pdf"
```

- **Encrypted PDFs** return structured `422 PDF_ENCRYPTED` (never silent 500 crashes).
- **Oversized contracts** return `422 PDF_TOO_MANY_PAGES` (default cap: 40 pages, configurable via `MAX_PDF_PAGES`).
- **100% offline by default**: Vision OCR only activates if you explicitly set `GEMINI_API_KEY`.

---

## n8n Starter Workflow

Import [`n8n/nesthing-legal-guard-starter.json`](n8n/nesthing-legal-guard-starter.json) to spin up a zero-credential webhook (`POST /webhook/legal-guard-redact`) that scrubs SG/MY PII locally before routing to your LLM node and lawyer approval gate.

---

## Open Source Core vs. Commercial Licensing (Transparent Pricing)

`nesthing-legal-guard` (Apache-2.0) gives developers, agencies, and legal IT teams a 100% auditable, zero-telemetry foundation. When you need **production lawyer sign-off gates (HITL), white-label delivery for clients, or turnkey private deployment**, upgrade to a commercial tier:

| Capability | **Tier 0: Open Source Core**<br>*\$0 · Apache-2.0* | **Tier 1: Partner / Agency White-Label**<br>*\$299/mo (or \$2,500/yr) + \$99/mo per firm* | **Tier 2: Private Firm Turnkey**<br>*From \$3,500 setup + \$250/mo SLA* |
| :--- | :---: | :---: | :---: |
| Local SG/MY Reversible PII Redactor (CLI + MCP) | ✅ Free | ✅ Included | ✅ Included |
| Hardened Two-Column Legal PDF Parser (Docker) | ✅ Free | ✅ Included | ✅ Included |
| High-Risk Clause Sampler + n8n Starter | ✅ Free | ✅ Included | ✅ Included |
| **Zero-Trust Lawyer HITL Approval Portal** *(192MB RAM Astro SSR, token-scrubbing, `HttpOnly/SameSite=Strict`)* | ❌ | ✅ White-Label Rights | ✅ Private Single-Tenant |
| **Trusted HMAC Signing Gateway & Approved Lineage** *(Outputs blocked until lawyer signs off)* | ❌ | ✅ Included | ✅ Included |
| **10 Hardened Production n8n Workflows + Multi-Tenant `SECURITY DEFINER` RPC** | ❌ | ✅ Included | ✅ Included |
| **Support & Compliance Scope** | Community Issues | L2 Architecture Support (Partner owns L1) | Direct Private Deployment + PDPA/MinLaw SLA |

> **Partner White-Label or Private Firm Inquiries (SG / MY / APAC)**: Visit [nesthing.com](https://nesthing.com) or email **[help@nesthing.com](mailto:help@nesthing.com)** (response within 1 business day, Singapore UTC+8).

---

## Zero-Trust Guarantees

- **Zero Telemetry**: The Node.js CLI and MCP Server make **zero outbound network requests** (not even DNS lookups).
- **Zero Plaintext Secrets**: No API keys or cloud storage credentials are required to run the core guard or offline PDF parser.

## Trademark & Contributions

- **Code License**: Source code in this repository is licensed under [Apache-2.0](LICENSE).
- **Trademark Notice**: The Apache-2.0 license covers source code only and grants **no rights** to use the **Nesthing** name, logos, or brand identity to endorse or market derivative or hosted services without written permission from Nesthing (`help@nesthing.com`).
- **Contributions (DCO)**: External pull requests are welcome under the Developer Certificate of Origin (`git commit -s`), confirming your contribution is licensed under Apache-2.0 and may be incorporated into both open-source and commercial Nesthing distributions.

## License

[Apache-2.0](LICENSE)
