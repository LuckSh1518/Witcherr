# WITCHER — Threat model (MVP)

Scope: the MVP backend, its web command centre, and the device-token API. Native apps, AI
integration and router/DNS features are out of this document and get their own review when built.

## Assets
- **User-submitted content** (messages, URLs) — may contain OTPs, card numbers, identifiers.
- **Device tokens** — bearer credentials; grant access to a device's scan history.
- **Scan history** — sensitive by aggregation (reveals what a user worried about).
- **Audit trail** — integrity-sensitive.

## Trust boundaries
1. Client ↔ API (untrusted network; TLS at the hosting proxy).
2. API ↔ database.
3. Submitted content itself is **untrusted data**, never instructions — this matters once an AI
   layer exists (prompt injection).

## STRIDE summary & mitigations

| Threat | Vector | Mitigation (implemented) |
|---|---|---|
| **Spoofing** | Guessing/replaying device tokens | 256-bit random tokens, SHA-256 hashed at rest, constant lookup; `Bearer` only; 401 on any mismatch |
| **Tampering** | Malformed/oversized input | Bean Validation, 10 KB content cap, 2 KB URL cap, strict enum parsing, request-size limits |
| **Repudiation** | Denying an account action | Append-only `audit_events` (register, scan, history delete) — content never logged |
| **Information disclosure** | Secrets in storage/logs/responses | `Redactor` strips OTP/card/phone/Aadhaar/PAN/UPI/email/password *before* persistence; only redacted excerpts stored; URL query/fragment dropped; errors never echo content or stack traces; `Cache-Control: no-store` |
| **Information disclosure** | Cross-tenant access | Every scan query scoped by `deviceId`; direct-ID fetch returns 404 across devices (test-covered) |
| **DoS** | Flooding scans/registrations | Per-device (60/min) and per-IP registration (10/hr) sliding-window rate limits; no outbound network calls in the hot path |
| **DoS** | SSRF / fetch amplification | URLs are **parsed, never fetched** — no server-side request from user input |
| **Elevation of privilege** | XSS in command centre → token theft | Strict CSP (no inline/eval), all server data via `textContent`, links scheme-allowlisted (`https:`/`tel:`), `X-Frame-Options: DENY` |
| **Elevation (future)** | Prompt injection in scanned content | Engine is deterministic; AI (when added) is advisory and cannot alter verdicts/policy — guarded by a test today |

## Privacy
- Data minimisation: in-memory analysis; persistence is opt-outable per scan (`storeHistory:false`).
- User deletion: `DELETE /api/v1/scans` wipes a device's history; "Forget device" drops the local token.
- No third-party calls, no analytics, no model training on user content.

## Known limitations / residual risk
- In-memory rate limiter is per-instance — needs a shared store before horizontal scaling.
- No account recovery for a lost device token by design (no email/PII collected); token loss = new device.
- Redaction is best-effort and tuned to over-redact; novel secret formats may slip through — never treat the store as secret-free with certainty.
- `ddl-auto=update` is convenient for the MVP; use versioned migrations (Flyway/Liquibase) before production.
- Threat-indicator list ships only reserved example domains; real feeds need provenance + freshness tracking.
