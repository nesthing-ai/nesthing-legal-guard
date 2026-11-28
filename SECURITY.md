# Security Policy & Zero-Telemetry Guarantee

## Zero-Telemetry Commitment

`nesthing-legal-guard` (CLI and MCP Server) makes **zero outbound network requests** — no analytics, no crash reporting, no DNS beacons, and no telemetry. Every Singapore NRIC/FIN, Malaysia MyKad, and Singapore ACRA UEN checksum validation and reversible placeholder redaction executes strictly in local memory.

The standalone Dockerized `pdf-parser/` runs **100% offline by default**; Vision OCR is only invoked if you explicitly configure `GEMINI_API_KEY` in your own environment.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities or PII bypass vectors.

Email **[help@nesthing.com](mailto:help@nesthing.com)** with:
1. A minimal synthetic reproduction (never send real NRIC/MyKad or confidential client contracts).
2. Expected vs. actual behavior.

We acknowledge vulnerability reports within **1 business day (Singapore, UTC+8)**.
