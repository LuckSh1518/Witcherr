# WITCHER — Universal Cybersecurity Platform (MVP)

> See the threat. Understand it. Stop what you can.

A privacy-first scam, phishing and malicious-link analysis platform. This repository is the **MVP vertical slice**: a Java 21 + Spring Boot backend with a deterministic risk engine, a device-token API, and a web command centre. It is deliberately narrow and honest about its limits rather than claiming universal protection.

**Working codename only** — "WITCHER" is not trademark-cleared and may conflict with existing marks. Do not ship publicly under this name without clearance.

---

## What it does today

- **Scam / message analysis** — paste an SMS, WhatsApp message, job offer or ad; get an evidence-backed verdict (`High risk` / `Suspicious` / `Unclear` / `No known warning found`). There is deliberately **no "Safe" verdict**.
- **URL structure checks** — offline inspection for look-alike brand domains, `@`-tricks, raw-IP hosts, punycode, risky TLDs, known-bad hosts. **Links are never fetched** (no SSRF, no tipping off the attacker).
- **Privacy by construction** — OTPs, card numbers, phone numbers, Aadhaar/PAN, UPI IDs, emails and passwords are **redacted before anything is stored, logged, or shown as evidence**. Only a redacted excerpt is ever persisted.
- **Command centre** — per-device history, verdict counts, module status (honest `Not supported` / `Not connected` labels) and an audit timeline.
- **Emergency guidance** — India-specific incident checklists (bank, **1930**, **cybercrime.gov.in**), available without a token and cacheable offline.

### What it deliberately does **not** do

- It does **not** "hack back", trace, or attack attackers. That is illegal (IT Act 2000 and equivalents), usually hits innocent hacked intermediaries, and is explicitly out of scope. WITCHER identifies threats and routes you to lawful authorities instead.
- No AI is in the critical path yet — the engine is fully **deterministic**. Any future AI layer is advisory only and can never override policy or execute actions.
- A clean result is **not** a guarantee of safety.

---

## Screenshots

**Scan result**: a fake bank-KYC SMS is flagged *High risk*, with each signal's evidence, the domain blocked on this device, and the steps to neutralise it.

![Scan result for a KYC/OTP scam message](docs/screenshots/02-scan-result.png)

**Command centre**: verdict counts, redacted scan history (note `[REDACTED-OTP]` / `[REDACTED-PHONE]`), module status and the audit timeline.

![Command centre dashboard](docs/screenshots/03-dashboard.png)

**First visit**: register a browser as a device. The emergency checklist is available without registering.

![Device registration and emergency checklist](docs/screenshots/01-register.png)

---

## Architecture

```
Browser / future Android app
   │  Bearer device-token (SHA-256 hashed at rest; shown once)
   ▼
DeviceAuthFilter ─ rate limits (per-device, per-IP) ─ security headers (strict CSP)
   ▼
REST API (/api/v1)  ──  OpenAPI at /swagger-ui.html
   ▼
RiskEngine (deterministic, in-memory)
   ├── Redactor          strip secrets before store/log
   ├── TextAnalyzer      scam-tactic rules (India-focused)
   ├── UrlAnalyzer       offline URL structure + brand look-alike
   └── ThreatIndicatorCache  local known-bad hosts
   ▼
PostgreSQL (prod) / H2 file (local)  — stores only redacted excerpts + signals
```

- **Backend:** Java 21, Spring Boot 3.5, Spring Data JPA, springdoc OpenAPI.
- **DB:** H2 file for local dev (zero install); PostgreSQL in production via the `postgres` profile.
- **Web command centre:** static HTML/CSS/JS served by the backend, no framework, no inline scripts (CSP-safe), all server data rendered via `textContent` (no XSS sink). Includes the animated **WITCHER sword** loading indicator.

See [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) and [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

---

## Run it locally

Prerequisites: **JDK 21+** and **Maven 3.9+**.

```bash
cd backend
mvn spring-boot:run
```

Then open **http://localhost:8080** (command centre) or **http://localhost:8080/swagger-ui.html** (API docs).
A local H2 database file is created under `backend/data/`.

### Tests & benchmark

```bash
cd backend
mvn verify
```

27 tests cover redaction, the risk engine, benign/false-positive guards, prompt-injection resistance, malformed input, API auth, tenant isolation, and privacy (stored data never contains OTPs/phone numbers). The benchmark harness writes `backend/target/benchmark-report.md`.

> **Benchmark honesty:** the dataset is small, synthetic, and authored alongside the rules, so its precision/recall are **optimistic** and are *not* a claim about real-world accuracy. Replace it with an independent, licence-checked labelled dataset before quoting any numbers.

---

## Deploy

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/LuckSh1518/Witcherr)

A multi-stage [`Dockerfile`](Dockerfile) (non-root, JRE-only) and a [`render.yaml`](render.yaml) blueprint are included: a free Render web service backed by a free, non-expiring external PostgreSQL such as [Neon](https://neon.tech). Render's own free Postgres expires after 30 days, so it is not used.

**Deploy in ~10 minutes**
1. Create a free Neon project and copy its connection details (host, database, user, password).
2. Click **Deploy to Render** above and paste those four values when asked.
3. Wait for the Docker build; Render gives you a `https://witcher-xxxx.onrender.com` URL.

Free web services sleep after ~15 minutes idle; the first request after that takes about a minute. CI ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) runs tests, the benchmark, and a Docker build on every push.

Production config is entirely environment-driven (`SPRING_PROFILES_ACTIVE=postgres`, `DB_HOST`, `DB_NAME`, `DB_USER`, `DB_PASSWORD`, …). **No secrets are committed.**

```bash
docker build -t witcher .
docker run -p 8080:8080 witcher          # runs on the local H2 profile
```

---

## Roadmap (next slices)

1. Redirect resolution + live domain reputation via an **isolated, sandboxed** fetcher.
2. QR / screenshot OCR on user-selected content (lazy-loaded, bounded file size).
3. Optional, consent-gated AI explanation (server-side keys, redaction, schema validation, prompt-injection tests).
4. Native **Android (Kotlin)** app with share-sheet intake.
5. Browser extension; DNS/router integrations.

Each platform must pass its own capability and security review before claiming coverage.

## License & disclaimer

Prototype / educational. Not affiliated with any bank or government body. Provides guidance, not guaranteed protection, and cannot recover lost money.
