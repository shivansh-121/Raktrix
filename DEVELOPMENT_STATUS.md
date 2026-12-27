# Raktrix Development Status

Last updated: 2026-12-28

## Implemented Phases (Phases 1–8)

| Phase | Scope | Status | Verification |
|---|---|---|---|
| Phase 1 — Foundation | Architecture, Docker Compose, `.env.example`, Auth (Argon2id + rotated refresh tokens), 5-role multi-tenant RBAC, PostgreSQL RLS hooks, Assets, Audit Logs, Frontend Shell | Completed | `alembic downgrade base && alembic upgrade head`, pytest suite, Vite build |
| Phase 2 — GitHub Security | GitHub App integration metadata (no PATs), HMAC-SHA256 webhook verification & deduplication, Gitleaks/Semgrep/Trivy runners, secret redaction, Vulnerabilities registry | Completed | Real Semgrep CLI scan test, webhook HMAC + replay test, secret redaction test |
| Phase 3 — Database Security | Secret-ref-only PostgreSQL connections, read-only PG probe, deterministic SQLi/privilege/DDL/bulk-export/auth-failure audit rules | Completed | Raw password rejection test, probe & audit ingestion tests |
| Phase 4 — Backend & API Security | Reusable `RaktrixSecurityMiddleware` (`backend/raktrix_sdk`), behavioral burst/probing/injection/CORS rules, SSRF-protected header auditor | Completed | Middleware integration test, SSRF loopback/metadata block test |
| Phase 5 — AI Security & Threat Center | Pluggable LLM provider (`none`/Cloud OpenAI/local Ollama), prompt-injection & indirect RAG injection guards, RAG tenant ACL, deterministic tool policies, cross-signal incident correlation, structured investigations | Completed | Prompt/RAG/tool block tests, secret-leak + DB anomaly correlation test |
| Phase 6 — Customer Security Agent | Standalone `agent/` package, single-use revocable enrollment, Ed25519 config signing & verification, local secret stripping, retry queue, revocation | Completed | Agent sanitizer, Ed25519 tamper rejection, enrollment, ingestion & revocation tests |
| Phase 7 — Productization | Deterministic `SecurityPolicy` evaluation engine, `Notification` inbox, JSON/Markdown posture reports, Overview 7-day Threat Activity stream, `.github/workflows/ci.yml` | Completed | Policy evaluation, notification read flow, JSON/Markdown report tests, `tsc -b && vite build` |
| Phase 8 — Security Hardening | Email OTP two-factor authentication (hashed, single-use, attempt-capped, supersede-on-resend), password strength evaluation endpoint + registration meter, MFA-verified session gate on all policy mutations, HMAC-SHA256 policy integrity sealing with tamper blocking, strict anti-formatting auth/policy validation, trusted-proxy IP anti-spoofing, CSP/CORP/HSTS headers, Docker build-context secret exclusion, source-map lock, dead code & artifact cleanup, visual README | Completed | `test_security_hardening.py`, `test_email_otp_two_factor_login`, `test_policy_integrity_rejects_database_tampering`, 43/43 pytest suite, `tsc -b && vite build` (0 source maps) |

## Migration History (`alembic/versions`)

`0001_phase1_foundation` → `0002_phase2_github_security` → `0003_phase3_database_security` → `0004_phase4_api_security` → `0005_phase5_ai_and_incidents` → `0006_phase6_hybrid_agent` → `0007_phase7_policies_notifications` → `0008_mobile_push_audit_severity` → `0009_email_otp_2fa` → `0010_policy_integrity_mfa`

## Host Environment Constraints & Remaining External Steps

- **Docker Desktop / PostgreSQL / Redis**: Docker Desktop (`com.docker.service` / `docker-desktop` WSL2 distro) is stopped on this host and no local PostgreSQL server is installed. All migrations (`0001`–`0010`) and tests executed against SQLite; start Docker Desktop and run `docker compose up --build` to exercise live PostgreSQL 16 (with RLS policies) and Redis 7 containers.
- **SMTP for 2FA Delivery**: Set `SMTP_HOST` (and optional `SMTP_USERNAME`, `SMTP_PASSWORD`, `SMTP_FROM_EMAIL`, `SMTP_PORT`, `SMTP_USE_TLS`) in `.env` to deliver real one-time codes. Without SMTP, login for 2FA-enabled accounts honestly returns `503` ("Unable to send the verification code").
- **Scanner Binaries**: `semgrep` (`1.190.0`) is installed and tested live on this host; `gitleaks` and `trivy` are not installed on `PATH`, so their runners honestly report `binary_unavailable` without fabricating findings.
- **External Cloud Credentials**: GitHub App private key / webhook secret and OpenAI API key remain unconfigured by default (`awaiting_configuration`); `ollama` binary exists locally and can be enabled via `AI_PROVIDER=ollama`.
- **Automated Browser Inspection**: Chrome DevTools remote debugging (`DevToolsActivePort`) was unavailable on the host; frontend correctness is verified via strict TypeScript (`tsc -b`), Vite production build (`vite build`), and live HTTP/Vite proxy round-trips.
