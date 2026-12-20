# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `1.x` | Yes |

## Reporting a Vulnerability

If you discover a redaction bypass, cryptographic verification flaw, or fail-open edge case in `nesthing-legal-guard`:

1. **Do not open a public GitHub issue** with live client data or unpatched exploit details.
2. Report privately via GitHub Security Advisories (**Security → Report a vulnerability**) or email **security@nesthing.com** with:
   - Affected file/function and Node.js version
   - Minimal synthetic reproduction case (never include real PII or confidential client documents)
   - Expected fail-closed behavior vs. observed behavior

We aim to acknowledge reports within 48 hours and publish a regression test with every fix.

## Threat Model Scope

`nesthing-legal-guard` is a deterministic pre/post-flight guardrail:
- **In scope**: structured PII/entity redaction, checksummed government/bank IDs, case/whitespace-resilient custom party matching, tamper-evident audit receipts, and fail-closed HITL release gating.
- **Out of scope**: probabilistic NER over arbitrary unstructured prose, OCR/PDF binary parsing, and secret storage/KMS lifecycle management for `local_vault` and HMAC signing secrets.
