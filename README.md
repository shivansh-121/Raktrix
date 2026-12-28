<div align="center">

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:07110C,45:0F5132,100:22E06A&height=230&section=header&text=Raktrix&fontSize=74&fontColor=FFFFFF&fontAlignY=38&desc=AI-Powered%20Cybersecurity%20Command%20Center&descAlignY=60&descSize=19&animation=fadeIn" alt="Raktrix banner" width="100%" />

### Hybrid, multi-tenant security for **GitHub repositories**, **PostgreSQL databases**, **backend APIs**, and **AI agents** — with email-2FA-gated, HMAC-sealed policy governance.

<br/>

[![Python](https://img.shields.io/badge/Python-3.13-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.168-009688?style=for-the-badge&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![React](https://img.shields.io/badge/React-19-20232A?style=for-the-badge&logo=react&logoColor=61DAFB)](https://react.dev/)
[![TypeScript](https://img.shields.io/badge/TypeScript-7-3178C6?style=for-the-badge&logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
<br/>
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16%20%2B%20RLS-4169E1?style=for-the-badge&logo=postgresql&logoColor=white)](https://www.postgresql.org/)
[![Redis](https://img.shields.io/badge/Redis-7-DC382D?style=for-the-badge&logo=redis&logoColor=white)](https://redis.io/)
[![Docker](https://img.shields.io/badge/Docker%20Compose-ready-2496ED?style=for-the-badge&logo=docker&logoColor=white)](https://docs.docker.com/compose/)
<br/>
[![Tests](https://img.shields.io/badge/pytest-60%20passed-22E06A?style=for-the-badge&logo=pytest&logoColor=white)](#-testing--verification)
[![2FA](https://img.shields.io/badge/Email%202FA-OTP%20%C2%B7%20hashed%20%C2%B7%20single--use-22E06A?style=for-the-badge&logo=minutemailer&logoColor=white)](#-authentication--two-factor-flow)
[![Policy Integrity](https://img.shields.io/badge/Policy%20Rules-HMAC--SHA256%20sealed-FF4D5A?style=for-the-badge&logo=shield&logoColor=white)](#-tamper-proof-policy-governance)
[![CI](https://img.shields.io/github/actions/workflow/status/shivansh-121/Raktrix/ci.yml?branch=main&style=for-the-badge&label=CI)](https://github.com/shivansh-121/Raktrix/actions)
[![License](https://img.shields.io/badge/License-MIT-22E06A?style=for-the-badge&logo=opensourceinitiative&logoColor=white)](LICENSE)

</div>

---

## 📊 Platform at a Glance

| Metric | Value | Metric | Value |
|:--|--:|:--|--:|
| ⚙️ API endpoints | **79** | 🧩 Alembic migrations (`0001`–`0010`) | **10** |
| 🖥️ Frontend pages | **16** | 🛡️ Product phases shipped | **8 / 8** |
| 🧪 Pytest cases passing | **60 / 60** | 🐍 Backend source lines | **~11.0k** |
| 🎨 Frontend TS/TSX lines | **~8.2k** | 🤖 Customer-agent lines | **~0.4k** |

```mermaid
pie showData
    title Source lines of code by layer (approx.)
    "Backend Python (API, services, models, alembic)" : 10978
    "Frontend React + TypeScript" : 8185
    "Backend test suite" : 2329
    "Customer-side agent" : 419
    "CI, Docker, docs & env templates" : 794
```

```mermaid
flowchart LR
    subgraph P1["Phase 1 · Foundation"]
        A1["Auth + RBAC + RLS"]
    end
    subgraph P2["Phases 2–4 · Security Domains"]
        A2["GitHub · DB · API"]
    end
    subgraph P3["Phases 5–6 · Intelligence"]
        A3["AI Guardrails + Agent"]
    end
    subgraph P4["Phases 7–8 · Governance & Hardening"]
        A4["Policies + 2FA + Integrity"]
    end
    P1 --> P2 --> P3 --> P4
    style P1 fill:#0F5132,stroke:#22E06A,color:#fff
    style P2 fill:#0E3A4F,stroke:#22D3EE,color:#fff
    style P3 fill:#3B2A5A,stroke:#A78BFA,color:#fff
    style P4 fill:#5A1F2A,stroke:#FF6B76,color:#fff
```

---

## 🧭 What Raktrix Does

Raktrix is a **hybrid cloud-and-agent security platform**. Centralized orchestration, multi-tenant visibility, deterministic rule enforcement, and optional advisory AI live in the control plane; raw source code, credentials, private keys, and logs stay **inside customer infrastructure**.

| Domain | What is protected | Core capabilities |
|:--|:--|:--|
| 🐙 **GitHub Security** | Repositories, pull requests, dependencies | GitHub App metadata (no PATs), HMAC-SHA256 webhook verification + replay dedup, Gitleaks / Semgrep / Trivy runners, secret redaction, vulnerability registry |
| 🗄️ **Database Security** | PostgreSQL | Secret-reference-only connections, read-only probes, deterministic rules for SQLi, privilege escalation, DDL, bulk export, and auth failures |
| 🔌 **Backend API Security** | FastAPI services | Reusable `RaktrixSecurityMiddleware` SDK, burst / probing / injection / CORS detection, SSRF-protected header auditor |
| 🤖 **AI Security** | LLM apps & RAG pipelines | Pluggable providers (`none` / OpenAI / Ollama), direct + indirect prompt-injection guards, RAG tenant ACL, deterministic tool policies, cross-signal incident correlation |
| 🛰️ **Customer Agent** | On-prem resources | Single-use revocable enrollment, Ed25519-signed config verification, local secret stripping, disk retry spool, **no source upload / no remote shell** |
| 📜 **Policy Governance** | Tenant security rules | Deterministic evaluation engine with 7 rule types, HMAC-SHA256 rule sealing, tamper blocking, MFA-verified session requirement, notification inbox, JSON / Markdown posture reports |
| 📱 **Product Experience** | Operators | React 19 command center, Threat Center, audit trail, PWA install + Web Push alerts, email-OTP 2FA, password strength evaluation |

---

## 🏗️ Architecture

```mermaid
flowchart TB
    subgraph CP["☁️ CENTRAL CLOUD CONTROL PLANE"]
        UI["🖥️ React 19 + Vite + Tailwind UI<br/>Command Center · 2FA · Policy Editor"]
        API["⚡ FastAPI Control Plane /api/v1<br/>JWT rotation · RBAC · MFA gate · Rate limits"]
        DB[("🐘 PostgreSQL 16<br/>RLS · Audit Trail · Integrity Hashes")]
        REDIS[("⚡ Redis 7<br/>Distributed Rate Limiting")]
        AI["🧠 AI Service (advisory only)<br/>none · OpenAI · Ollama"]
        UI --> API
        API --> DB
        API --> REDIS
        API -. optional .-> AI
    end

    subgraph CU["🏢 CUSTOMER INFRASTRUCTURE"]
        AG["🛰️ Raktrix Agent<br/>Ed25519 config verify · local redaction"]
        REPOS["📁 Repositories"]
        PGDB[("🐘 PostgreSQL")]
        SVC["🔌 Backend APIs"]
        AG --> REPOS
        AG --> PGDB
        AG --> SVC
    end

    AG == "Outbound TLS · sanitized findings only" ==> API

    subgraph EXT["🔗 INTEGRATIONS"]
        GH["GitHub App webhooks<br/>HMAC verified"]
        SMTP["SMTP relay · Mailpit<br/>2FA one-time codes<br/>STARTTLS · implicit TLS"]
    end
    GH --> API
    API --> SMTP
```

### Trust & Data Residency Boundaries

- **Customer boundary** — repository source trees, raw secret values, database credentials, private keys, and raw logs never leave customer infrastructure by default.
- **Control-plane boundary** — only normalized, redacted findings, asset metadata, sealed policy configurations, and audit telemetry cross the TLS boundary.
- **Self-host option** — the full stack is container-ready (PostgreSQL + Redis + API + UI); nothing requires external cloud calls.

---

## 🔐 Authentication & Two-Factor Flow

| Control | Implementation |
|:--|:--|
| Password storage | **Argon2id** via `pwdlib` (recommended parameters) |
| Password policy | Min 8 / max 128 chars, upper + lower + digit, control-char rejection, common-password blocklist |
| Password evaluation | `POST /api/v1/auth/evaluate-password` → 0–5 score, `weak`/`fair`/`good`/`strong` label, per-criterion checks, suggestions; live meter on registration |
| Access tokens | Short-lived HS256 JWT (`30 min`, configurable), `jti`, `mfa_verified` claim |
| Refresh tokens | `14 day` rotation, stored only as SHA-256 hashes, family-wide revocation on reuse detection |
| Two-factor auth | Opt-in **email OTP** (6 digits, SHA-256 hashed at rest, 10-min expiry, 5-attempt cap, single-use, earlier challenges invalidated on resend) |
| 2FA delivery | Real SMTP: STARTTLS (587) or implicit TLS (465) with verified certificates and timeout, plain+HTML multipart emails with `Date` and `Message-ID` headers; Docker Compose bundles a Mailpit inbox, and relay failures return `503` after rolling back the pending challenge |
| 2FA enrollment | `PATCH /api/v1/auth/2fa` requires current password re-authentication |
| Logout | Explicit refresh-token revocation + audit event |
| Input hardening | Emails validated via `EmailStr`; identity fields reject control chars and markup/template formatting (`< > { }`) |
| Brute-force defense | Per-IP sliding-window rate limits (auth endpoints stricter than API-wide), IP resolved via trusted-proxy logic |

```mermaid
sequenceDiagram
    autonumber
    participant U as User
    participant UI as Raktrix UI
    participant API as FastAPI API
    participant DB as PostgreSQL
    participant M as SMTP Relay

    U->>UI: Email + password
    UI->>API: POST /auth/login/json
    API->>DB: Load user, verify Argon2id hash
    alt 2FA disabled
        API-->>UI: Access + refresh tokens
    else 2FA enabled
        API->>DB: Invalidate previous pending challenges
        API->>DB: Store hashed 6-digit OTP (10 min TTL)
        API->>M: Send OTP email
        API-->>UI: { requires_2fa: true, challenge_id }
        U->>UI: Enter 6-digit code
        UI->>API: POST /auth/login/verify-otp
        API->>DB: Check hash, expiry, attempts < 5, not consumed
        API->>DB: Consume challenge, issue MFA-verified token pair
        API-->>UI: Access + refresh tokens (mfa_verified = true)
    end
```

---

## 🛡️ Security Hardening Matrix

| # | Threat | Defense-in-depth control | Where |
|:-:|:--|:--|:--|
| 1 | Hacker edits security **rules** in the database | Every policy stores an **HMAC-SHA256 integrity hash** over name, type, enabled flag, enforcement mode, and config. Evaluation marks mismatched rules `tampered` and **refuses to execute them**. | `backend/app/services/policy_integrity.py`, `policy_engine.py` |
| 2 | Hacker uses a stolen admin session to **change rules** | All policy mutations (create / update / toggle / seed / delete) require **2FA enabled + a fresh MFA-verified access token**; tampered policies also return `409` on update and raise a critical `policy.integrity_violation` audit event. | `backend/app/api/dependencies.py`, `routes/governance.py` |
| 3 | Hacker tampers with a rule then lets an admin “fix” it | Update handler verifies the existing sealed hash **before** recomputing; tampered rows cannot be silently re-signed. | `routes/governance.py` |
| 4 | Hacker **spoofs IP address** via `X-Forwarded-For` to bypass rate limits / audit | `resolve_client_ip` trusts forwarded headers **only** from configured `TRUSTED_PROXY_CIDRS` peers, walks the chain right-to-left to the nearest untrusted hop, skips malformed entries. Default trust list is **empty**. | `backend/app/core/client_ip.py` |
| 5 | Hacker sends **formatted / injection payloads** into auth | Control characters, markup/template characters, malformed emails, non-scalar or oversized policy configs are rejected with `422`; policy config kept flat and finite. | `backend/app/schemas/auth.py`, `schemas/governance.py` |
| 6 | Credential stuffing / OTP brute force | Sliding-window limiter on auth routes, 5-attempt OTP cap, challenge consumption, single-use enforcement, resend invalidation. | `backend/app/core/rate_limit.py`, `routes/auth.py` |
| 7 | Session theft / replay | Rotating refresh tokens with SHA-256 hashes, token-family revocation on reuse, token-type claim verification, logout revocation. | `backend/app/core/security.py`, `routes/auth.py` |
| 8 | **Code / secret exfiltration** | `.env` files excluded from git **and** Docker build context; production Vite builds emit **zero source maps**; unhandled errors never leak tracebacks; logger redacts password/secret/token/API-key fields; agent refuses source upload & remote shell and strips secrets locally. | `.gitignore`, `.dockerignore`, `vite.config.ts`, `core/logging.py`, `agent/` |
| 9 | XSS / clickjacking / MIME sniffing / caching leaks | API CSP `default-src 'none'; frame-ancestors 'none'`, `X-Frame-Options: DENY`, `nosniff`, strict referrer policy, CORP, `Cache-Control: no-store` on API, HSTS in production; frontend dev/preview CSP with strict `connect-src`. | `backend/app/core/rate_limit.py`, `frontend/vite.config.ts` |
| 10 | Cross-tenant data access | UUID public IDs, membership RBAC (5 roles), tenant context bound for PostgreSQL **Row-Level Security**, SSRF loopback/metadata blocks. | `backend/app/api/dependencies.py`, `database/session.py` |
| 11 | Malicious AI / prompt injection | Deterministic rules remain authoritative; prompt & RAG injection guards; RAG tenant ACL; tool allow-list; findings need human approval; AI provider defaults to `none`. | `backend/app/services/ai_security.py` |
| 12 | Webhook forgery | HMAC-SHA256 signature verification and delivery deduplication for GitHub webhooks. | `backend/app/api/routes/github.py` |
| 13 | **Mail header injection / SMTP relay abuse** | SMTP settings reject CR/LF/NUL, contradictory TLS modes, port 465 without SSL, and username without password at startup. TLS certificates are verified via `ssl.create_default_context()`. Credentials stay env-only (never logged), delivery uses a bounded timeout, and failures log only host/port/error type while returning `503` and rolling back the OTP challenge. | `backend/app/core/config.py`, `services/email_otp.py` |

---

## 🔏 Tamper-Proof Policy Governance

```mermaid
flowchart LR
    A["Admin creates / edits rule<br/>(2FA + MFA-verified token)"] --> B["HMAC-SHA256 seal<br/>name + type + enabled + mode + config"]
    B --> C[("security_policies.integrity_hash")]
    C --> D{"Evaluation / Update"}
    D -- "hash matches" --> E["Rule executes deterministically<br/>compliant ✅ / violated 🚨"]
    D -- "hash mismatch" --> F["status = tampered<br/>rule execution blocked ⛔"]
    D -- "PATCH on tampered" --> G["409 Conflict<br/>critical audit event 🔒"]
    style F fill:#5A1F2A,stroke:#FF4D5A,color:#fff
    style G fill:#5A1F2A,stroke:#FF4D5A,color:#fff
    style E fill:#0F5132,stroke:#22E06A,color:#fff
```

**Supported deterministic policy types:** `pr_secret_block`, `pr_require_checks`, `critical_vuln_alert`, `db_anomaly_alert`, `require_remediation_approval`, `restrict_findings_access`, `alert_threshold`.

---

## 🧪 Testing & Verification

```powershell
cd backend
.\.venv\Scripts\python.exe -m pytest -v
# 61 passed (SQLite fallback; set RAKTRIX_TEST_DATABASE_URL and
# RAKTRIX_TEST_REDIS_URL to run against live PostgreSQL 16 + Redis 7)
```

```powershell
cd frontend
npm run build
# tsc -b && vite build — passes, zero .map files emitted
```

| Verification area | Evidence |
|:--|:--|
| Auth, password policy, malformed input rejection | `tests/test_auth.py`, `tests/test_security_hardening.py` |
| Email OTP 2FA, lockout, invalidation, single-use | `test_email_otp_two_factor_login`, `test_email_otp_lockout_single_use_and_challenge_invalidation` |
| SMTP delivery: STARTTLS, implicit TLS, auth, headers, 503 rollback, real socket + OTP verify, CLI, config validation | `tests/test_smtp_delivery.py` (17 tests) |
| Policy integrity tamper detection & update refusal | `test_policy_integrity_rejects_database_tampering`, `test_policy_mutations_require_mfa_verified_session` |
| IP anti-spoofing (4 proxy-chain scenarios) | `test_client_ip_resolution_resists_forwarded_header_spoofing` |
| Password strength evaluation | `test_password_evaluation_endpoint_scores_without_storing` |
| Security headers (CSP, CORP, no-store) | `test_api_security_headers_include_csp_and_corp` |
| Multi-tenant RBAC, RLS hooks, full org cascade delete | `tests/test_organizations_and_rls.py`, `tests/test_full_cascade_and_edge_cases.py` |
| GitHub webhooks, GitHub App RS256 JWT signing, real Gitleaks/Semgrep/Trivy CLI scans, redaction | `tests/test_github_and_scanners.py` |
| AI guards, incident correlation, agent Ed25519 & sanitizer | `tests/test_ai_and_threats.py`, `tests/test_hybrid_agent.py` |

> **Honest environment notes:** migrations (`0001`–`0010`) and the 61-test suite are verified on both SQLite and live PostgreSQL 16 + Redis 7, and the Docker Compose stack (with Mailpit, Ollama, and all three scanners) passed a 32-check Playwright browser QA run with zero console/page/network errors. `semgrep` 1.190.0, `gitleaks` 8.30.1, and `trivy` 0.77.0 are installed live on the dev host and pinned in the backend image; runners still honestly report `binary_unavailable` when a binary is absent. SMTP delivery is tested against an in-process SMTP server over a real socket, and Docker Compose's zero-credential Mailpit relay is verified end-to-end for 2FA emails. **External inbox delivery, a real GitHub App registration, and an OpenAI cloud key still need your own credentials** in the gitignored root `.env` (none ship in the repo); local Ollama (`qwen2.5-coder:1.5b`) and the OpenAI-compatible request path are verified live instead. Without a reachable relay, 2FA-enabled login returns `503` and rolls back the pending challenge rather than faking delivery.

---

## 🚀 Quick Start

### 🐳 Docker Compose

```bash
cp .env.example .env    # replace SECRET_KEY, POSTGRES_PASSWORD, REDIS_PASSWORD
docker compose up --build
```

| Service | URL |
|:--|:--|
| 🖥️ Command Center | `http://localhost:5180` |
| ⚡ API docs (Swagger) | `http://localhost:8000/docs` |
| ❤️ Health check | `http://localhost:8000/health` |
| 📧 Mailpit inbox (2FA codes) | `http://localhost:8025` |

> Docker Compose routes 2FA emails to the bundled Mailpit relay automatically while `SMTP_HOST` is unset in `.env`. The backend image includes `gitleaks` 8.30.1, `trivy` 0.77.0, and `semgrep` 1.190.0, mounts `./repos` at `/app/repos`, and reaches host Ollama via `http://host.docker.internal:11434` by default.

### 🧑‍💻 Local Development

```powershell
# Backend (Python 3.13+)
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
alembic upgrade head
uvicorn app.main:app --reload

# Frontend (Node 20+)
cd frontend
npm install
npm run dev

# Optional: local 2FA mail inbox (Mailpit SMTP 127.0.0.1:1025, web UI http://localhost:8025)
# then set SMTP_HOST=localhost, SMTP_PORT=1025, SMTP_USE_TLS=false in backend/.env
docker compose up -d mailpit
```

### 📧 SMTP for Real 2FA Email Delivery

Two-factor login codes are delivered over real SMTP.

**Docker Compose (zero credentials):** Mailpit is bundled as the local relay. Leave `SMTP_HOST` unset in `.env` and every code is delivered over SMTP to `127.0.0.1:1025` and readable in the Mailpit inbox at **http://localhost:8025**.

**External inbox delivery:** copy `.env.example` → `.env` (root for Docker, `backend/.env` for local) and fill your provider's credentials:

```env
SMTP_HOST=smtp.gmail.com          # Resend: smtp.resend.com · SendGrid: smtp.sendgrid.net · SES: email-smtp.<region>.amazonaws.com
SMTP_PORT=587                     # 587 = STARTTLS · 465 = implicit TLS (requires SMTP_USE_SSL=true)
SMTP_USERNAME=you@gmail.com       # Resend: resend · SendGrid: apikey
SMTP_PASSWORD=your-app-password   # provider App Password / API key — never commit
SMTP_FROM_EMAIL=you@gmail.com     # verified sender address for your domain
SMTP_FROM_NAME=Raktrix Security
SMTP_USE_TLS=true                 # STARTTLS on 587
SMTP_USE_SSL=false                # implicit TLS on 465 (mutually exclusive with SMTP_USE_TLS)
SMTP_TIMEOUT_SECONDS=10
EMAIL_OTP_EXPIRE_MINUTES=10
EMAIL_OTP_MAX_ATTEMPTS=5
```

| Provider | Host | Port | Username | Password |
|:--|:--|:--|:--|:--|
| Gmail | `smtp.gmail.com` | `587` (STARTTLS) or `465` (SSL) | full Gmail address | 16-char App Password |
| Resend | `smtp.resend.com` | `587` | `resend` | API key |
| SendGrid | `smtp.sendgrid.net` | `587` | `apikey` | API key |
| Mailgun | `smtp.mailgun.org` | `587` | Mailgun SMTP user | Mailgun SMTP password |
| Amazon SES | `email-smtp.<region>.amazonaws.com` | `587` | SES SMTP user | SES SMTP password |
| Mailpit (local) | `mailpit` in Compose / `localhost` locally | `1025` | *(empty)* | *(empty)*; `SMTP_USE_TLS=false` |

Startup validation rejects contradictory TLS modes, port 465 without implicit TLS, credentials without a password, invalid ports/timeouts, and CR/LF/NUL characters in SMTP settings (mail header injection).

**Verify the relay before enabling 2FA:**

```powershell
cd backend
.\.venv\Scripts\python.exe -m app.services.email_otp you@example.com
# SMTP delivery succeeded via smtp.gmail.com:587 (STARTTLS) for you@example.com

# Docker Compose:
docker compose exec backend python -m app.services.email_otp you@example.com
```

The command sends a harmless `Raktrix SMTP delivery test` email and exits non-zero with a clear message if the relay is unreachable or rejects it.

Then open **Settings → Email Two-Factor Authentication**, confirm your password, and every future login requires the 6-digit emailed code. Delivery failures return `503`, roll back the pending challenge, and record an `auth.two_factor.delivery_failed` audit event.

---

## 📡 API Reference Highlights

| Method | Endpoint | Auth | Purpose |
|:--|:--|:--|:--|
| `POST` | `/api/v1/auth/register` | Public · rate-limited | Create account (strict input validation) |
| `POST` | `/api/v1/auth/login` / `/auth/login/json` | Public · rate-limited | Password login → tokens or `requires_2fa` + `challenge_id` |
| `POST` | `/api/v1/auth/login/verify-otp` | Public · rate-limited | Verify emailed OTP → MFA-verified tokens |
| `POST` | `/api/v1/auth/evaluate-password` | Public · rate-limited | Score password strength with feedback (never stored) |
| `PATCH` | `/api/v1/auth/2fa` | Bearer + password | Enable / disable email 2FA |
| `POST` | `/api/v1/auth/refresh` | Refresh token | Rotate token pair; reuse triggers family revocation |
| `POST` | `/api/v1/auth/logout` | Bearer | Revoke refresh token + audit |
| `GET` | `/api/v1/auth/me` | Bearer | Current profile |
| `GET/POST/PATCH/DELETE` | `/api/v1/organizations/{org_id}/policies…` | 2FA + **MFA-verified** (mutations) | Sealed deterministic policy CRUD |
| `POST` | `/api/v1/organizations/{org_id}/policies/evaluate` | Analyst+ | Evaluate rules; tampered rules blocked |
| `GET` | `/api/v1/organizations/{org_id}/reports/summary` | Member | JSON / Markdown posture report |
| `*` | `/api/v1/organizations/{org_id}/github…`, `/databases…`, `/api-services…`, `/ai-security…`, `/incidents…`, `/agents…` | Tenant RBAC | Security domain modules |

> Full interactive schema at `/docs`.

---

## 🗂️ Project Structure

```text
Raktrix/
├── 🐍 backend/
│   ├── alembic/versions/         # 0001…0010 migrations (RLS, OTP 2FA, integrity hash)
│   ├── app/
│   │   ├── api/routes/           # auth, organizations, assets, overview, github,
│   │   │                         # vulnerabilities, database/api/ai security, agents,
│   │   │                         # governance (policies/notifications/reports), push
│   │   ├── core/                 # config, security (Argon2 + JWT + password evaluation),
│   │   │                         # client_ip (anti-spoofing), rate_limit + headers, logging
│   │   ├── models/               # SQLAlchemy 2 multi-tenant ORM (+ email_otp, push)
│   │   ├── schemas/              # Pydantic v2 strict validation
│   │   ├── scanners/             # Gitleaks, Semgrep + OWASP rules, Trivy runners
│   │   └── services/             # audit, policy engine + integrity, email OTP, AI guards,
│   │                             # threat intel, agent signing, reporting, push delivery
│   ├── raktrix_sdk/              # Reusable FastAPI RaktrixSecurityMiddleware
│   ├── tests/                    # 61 pytest cases (incl. SMTP delivery, live scanners & security hardening)
│   └── Dockerfile / .dockerignore
├── 🛰️ agent/                      # Customer-side outbound TLS agent (Ed25519 + sanitizer)
├── 🎨 frontend/                   # React 19 · TS · Vite 8 · Tailwind v4 · Recharts · Framer Motion
│   ├── src/pages/                # 16 command-center pages (Overview, Policies, Threat Center…)
│   ├── src/lib/                  # API client, push, utils
│   └── vite.config.ts            # CSP headers, proxy, source maps disabled
├── 📚 docs/ARCHITECTURE.md       # Deep technical specification
├── ⚙️ .github/workflows/ci.yml    # PostgreSQL 16 + Redis 7 migrations + pytest + Vite build
├── docker-compose.yml            # PostgreSQL · Redis · Mailpit (2FA SMTP) · backend · frontend
├── .env.example                  # Full configuration template (SMTP provider presets, proxies, integrations)
├── LICENSE                       # MIT License
└── DEVELOPMENT_STATUS.md         # Phase-by-phase verification log
```

---

## 🧰 Tech Stack

| Layer | Stack |
|:--|:--|
| **Backend** | Python 3.13, FastAPI 0.168, Uvicorn 0.58, SQLAlchemy 2.1, Pydantic 2.14, Alembic 1.18 |
| **Security** | Argon2id (`pwdlib`), PyJWT 2.15, `cryptography` 51, HMAC-SHA256 policy seals, SMTP OTP (STARTTLS / implicit TLS) |
| **Data** | PostgreSQL 16 (RLS policies), Redis 7 (rate limiting), SQLite fallback for local/tests |
| **Frontend** | React 19, TypeScript 7, Vite 8, Tailwind CSS 4, Recharts 3, Framer Motion, Lucide |
| **Agent** | Python, Ed25519 config verification, local redaction, disk spooling |
| **DevOps** | Docker Compose (bundled Mailpit SMTP inbox + pinned Gitleaks/Trivy/Semgrep in backend image), GitHub Actions CI (PostgreSQL 16 + Redis 7 test services) |

---

## 🗺️ Roadmap

```mermaid
timeline
    title Raktrix delivery timeline
    Phase 1 : Foundation : Auth + RBAC + RLS + Assets + Audit
    Phase 2 : GitHub Security : Webhooks + Gitleaks / Semgrep / Trivy
    Phase 3 : Database Security : Read-only probes + anomaly rules
    Phase 4 : API Security : Middleware SDK + SSRF header auditor
    Phase 5 : AI & Threat Center : Injection guards + correlation
    Phase 6 : Customer Agent : Ed25519 + local sanitization
    Phase 7 : Productization : Policies + Notifications + Reports + CI
    Phase 8 : Hardening : Email 2FA + Policy HMAC + IP protection + Cleanup + README
```

**Next up:** webhook-driven auto-remediation approvals, signed release artifacts, SIEM export connectors, and a CI smoke test against a real external SMTP provider.

---

## 📄 License

Released under the [MIT License](LICENSE). © 2026 Shivansh Singh.

---

<div align="center">

### Built for defenders who don't trust a single layer.

<sub>Raktrix — hybrid multi-tenant cybersecurity command center · Authored by <a href="https://github.com/shivansh-121">shivansh-121</a></sub>

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:22E06A,50:0F5132,100:07110C&height=120&section=footer" width="100%" alt="footer" />

</div>
