# WITCHER — Architecture notes & decisions

## Module map (`backend/src/main/java/com/witcher`)
- `analysis/` — the deterministic core. `RiskEngine` orchestrates `TextAnalyzer`, `UrlAnalyzer`,
  `Redactor` and `ThreatIndicatorCache`, producing `Signal`s and a `Verdict`. **No I/O, no AI.**
- `device/` — device registration & token authentication (`Device`, `DeviceService`).
- `scan/` — persistence of redacted results (`ScanRecord`, `ScanService`).
- `audit/` — append-only account-action log.
- `security/` — `DeviceAuthFilter` (auth + headers) and `RateLimiter`.
- `api/` — REST controllers, OpenAPI annotations, RFC 7807 error handling.

## Key decisions
1. **Deterministic-first.** Verdicts come from transparent, weighted rules with provenance,
   timestamp and confidence per signal. The score is a *prioritisation aid, not proof of fraud*.
   This keeps routine checks fast (p95 < 1 ms locally), offline-capable, and auditable, and means
   a future AI layer can only ever *explain*, never *decide*.
2. **No "safe" state.** Outcomes are `High risk` / `Suspicious` / `Unclear` / `No known warning
   found`. Avoids the false reassurance the brief warns against.
3. **Links parsed, never fetched.** Eliminates SSRF and avoids alerting attackers. Redirect
   resolution is a deliberately deferred, sandboxed milestone.
4. **Redact-before-persist.** Redaction happens in the service layer before any store/log write;
   the DB is designed to never hold raw secrets.
5. **Brand look-alike detection** uses an allow-list of official registrable domains per brand plus
   leet-speak normalisation, so `onlinesbi.sbi` passes while `sbi-kyc.top` and `paypa1-secure.com`
   are flagged. Registrable-domain logic handles India's `co.in` / `.bank.in` style suffixes.
6. **No framework on the web client.** Static files under the strict CSP; smaller, auditable,
   and avoids an XSS sink by never using `innerHTML`.

## Data model (simplified)
- `devices(id, name, platform, token_hash UNIQUE, created_at, last_seen_at)`
- `scans(id, device_id, input_type, verdict, score, redacted_excerpt, hosts, signals_json, engine_version, created_at)`
- `audit_events(id, device_id, action, detail, created_at)`

## Build & test commands
- Run: `mvn -f backend/pom.xml spring-boot:run`
- Full verify (tests + benchmark): `mvn -f backend/pom.xml verify`
- Single suite: `mvn -f backend/pom.xml test -Dtest=RiskEngineTest`
- Container: `docker build -t witcher .`
