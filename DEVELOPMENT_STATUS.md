# Raktrix Development Status

Last updated: 2026-12-28

## Implemented Phases (Phases 1–8)

| Phase | Scope | Status | Verification |
|---|---|---|---|
| Phase 1 — Foundation | Architecture, Docker Compose, `.env.example`, Auth (Argon2id + rotated refresh tokens), 5-role multi-tenant RBAC, PostgreSQL RLS hooks, Assets, Audit Logs, Frontend Shell | Completed | `alembic downgrade base && alembic upgrade head` on SQLite and live PostgreSQL 16, pytest suite, Vite build |
| Phase 2 — GitHub Security | GitHub App integration metadata (no PATs), HMAC-SHA256 webhook verification & deduplication, Gitleaks/Semgrep/Trivy runners, secret redaction, Vulnerabilities registry | Completed | Real Gitleaks/Semgrep/Trivy live scans, GitHub App RS256 JWT signing test, webhook HMAC + replay test, secret redaction test |
| Phase 3 — Database Security | Secret-ref-only PostgreSQL connections, read-only PG probe, deterministic SQLi/privilege/DDL/bulk-export/auth-failure audit rules | Completed | Raw password rejection test, probe & audit ingestion tests |
| Phase 4 — Backend & API Security | Reusable `RaktrixSecurityMiddleware` (`backend/raktrix_sdk`), behavioral burst/probing/injection/CORS rules, SSRF-protected header auditor | Completed | Middleware integration test, SSRF loopback/metadata block test |
| Phase 5 — AI Security & Threat Center | Pluggable LLM provider (`none`/Cloud OpenAI/local Ollama), prompt-injection & indirect RAG injection guards, RAG tenant ACL, deterministic tool policies, cross-signal incident correlation, structured investigations | Completed | Prompt/RAG/tool block tests, secret-leak + DB anomaly correlation test, live Ollama structured call in container |
| Phase 6 — Customer Security Agent | Standalone `agent/` package, single-use revocable enrollment, Ed25519 config signing & verification, local secret stripping, retry queue, revocation | Completed | Agent sanitizer, Ed25519 tamper rejection, enrollment, ingestion & revocation tests |
| Phase 7 — Productization | Deterministic `SecurityPolicy` evaluation engine, `Notification` inbox, JSON/Markdown posture reports, Overview 7-day Threat Activity stream, `.github/workflows/ci.yml` | Completed | Policy evaluation, notification read flow, JSON/Markdown report tests, `tsc -b && vite build` |
| Phase 8 — Security Hardening | Email OTP two-factor authentication (hashed, single-use, attempt-capped, supersede-on-resend), password strength evaluation endpoint + registration meter, MFA-verified session gate on all policy mutations, HMAC-SHA256 policy integrity sealing with tamper blocking, strict anti-formatting auth/policy validation, trusted-proxy IP anti-spoofing, CSP/CORP/HSTS headers, Docker build-context secret exclusion, source-map lock, dead code & artifact cleanup, visual README, production SMTP delivery (STARTTLS 587 / implicit TLS 465, verified certs, timeouts, deliverability headers, header-injection-safe config, test-email CLI), bundled Mailpit local relay in Docker Compose, pinned scanner binaries in backend image, MIT LICENSE | Completed | `test_security_hardening.py`, `test_smtp_delivery.py` (17 tests incl. real socket delivery + OTP verification), `test_email_otp_two_factor_login`, `test_policy_integrity_rejects_database_tampering`, **61/61** pytest suite on SQLite and live PostgreSQL 16 + Redis 7, 32-check Playwright browser QA (0 console/page/network errors), `tsc -b && vite build` (0 source maps) |

## Migration History (`alembic/versions`)

`0001_phase1_foundation` → `0002_phase2_github_security` → `0003_phase3_database_security` → `0004_phase4_api_security` → `0005_phase5_ai_and_incidents` → `0006_phase6_hybrid_agent` → `0007_phase7_policies_notifications` → `0008_mobile_push_audit_severity` → `0009_email_otp_2fa` → `0010_policy_integrity_mfa`

## Live Verification (2026-12-28)

| Area | Result |
|---|---|
| Docker Compose stack | PostgreSQL 16, Redis 7, Mailpit, backend, and frontend running; `/health` reports `database: connected`, `redis: connected` |
| Migrations (live PostgreSQL 16) | `alembic downgrade base && alembic upgrade head` succeeded on `raktrix_test`; head `0010_policy_integrity_mfa`, 16 RLS policies |
| Backend test suite | 61/61 passed on SQLite fallback and 61/61 passed against live PostgreSQL 16 + Redis 7 (`RAKTRIX_TEST_DATABASE_URL` / `RAKTRIX_TEST_REDIS_URL`); Redis-backed rate limiter active and `reset()` clears `raktrix:rl:*` |
| Scanners | Backend image installs gitleaks 8.30.1, trivy 0.77.0, semgrep 1.190.0 (verified in container); UI scan of fixture repo completed with all 3 scanners and 13 findings; host probes detect PEM private keys, CVEs, Dockerfile misconfigs, and shell-true/string-format issues |
| SMTP 2FA flow | Mailpit received "Your Raktrix login verification code" over SMTP; API and browser flows: enable 2FA → login requires OTP → verify OTP → session restored → OTP replay rejected (401) |
| AI provider | Container called local Ollama `qwen2.5-coder:1.5b` and parsed structured JSON; `openai` provider path also verified against Ollama's OpenAI-compatible `/v1` endpoint with a temporary settings override |
| GitHub App signing | RS256 JWT signing verified with an ephemeral 2048-bit RSA key (`iss`, 600s expiry, escaped-newline PEM env handling); regression test added |
| Browser QA | Headless Chrome Playwright: 32 checks passed — registration + workspace creation, all 14 routes clean, live Ollama provider display, asset registration, 3 scanners Ready, repository connection, live scan via UI, Settings DB+Redis connected, 2FA enable + OTP login, notifications drawer; 0 console errors, 0 page errors, 0 failed requests, 0 unexpected HTTP errors |

## Remaining External Steps (User Credentials / Network Only)

- **Real GitHub App**: needs your App ID, private key PEM, webhook secret, and a public HTTPS endpoint for GitHub webhook deliveries. JWT signing and HMAC webhook verification/deduplication are implemented and tested. Set `GITHUB_APP_ID`, `GITHUB_APP_PRIVATE_KEY`, and `GITHUB_WEBHOOK_SECRET` in the gitignored root `.env`, then restart the backend.
- **Cloud OpenAI / AI provider**: local `AI_PROVIDER=ollama` with `qwen2.5-coder:1.5b` is verified live. To use OpenAI cloud, set `AI_PROVIDER=openai`, `OPENAI_API_KEY`, and optionally `OPENAI_BASE_URL` / `OPENAI_MODEL` in root `.env` and restart. No OpenAI API key was available on this host; the OpenAI-compatible request path was verified against Ollama `/v1`.
- **External SMTP inbox delivery**: Mailpit relay delivery is verified end-to-end. For real inbox delivery, add your provider's `SMTP_*` credentials in root `.env` (presets in `.env.example`) and restart. No provider credentials are stored in the repo.
- **CI parity**: `.github/workflows/ci.yml` now sets `RAKTRIX_TEST_DATABASE_URL` and `RAKTRIX_TEST_REDIS_URL` so CI's pytest step runs against its PostgreSQL 16 + Redis 7 services instead of SQLite fallback.

## License

MIT — see [`LICENSE`](LICENSE). © 2026 Shivansh Singh.
