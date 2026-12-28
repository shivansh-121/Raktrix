# Raktrix — Technical Architecture Specification

## 1. System Overview & Hybrid Architecture

Raktrix is designed as a **hybrid cloud-and-agent security platform** separating centralized orchestration and multi-tenant visibility from sensitive customer-side inspection.

```text
+-------------------------------------------------------------------+
|                   CENTRAL CLOUD CONTROL PLANE                     |
|                                                                   |
|  +------------------+   +--------------------------------------+  |
|  | React + Vite UI  |-->| FastAPI Control Plane API (/api/v1)  |  |
|  +------------------+   +------------------+-------------------+  |
|                                            |                      |
|         +------------------+---------------+----------------+     |
|         |                  |                                |     |
|  +------v------+   +-------v--------+              +--------v---+ |
|  | PostgreSQL  |   | Redis + Worker |              | AI Service | |
|  | (RLS, Audit)|   | (Queue, Limits)|              | (Advisory) | |
|  +-------------+   +----------------+              +------------+ |
+-------------------------------------------------------------------+
                                ^
                                | Outbound Authenticated TLS
                                | (Sanitized Telemetry & Findings)
+-------------------------------+-----------------------------------+
|                 CUSTOMER-SIDE SECURITY AGENT                      |
|                                                                   |
|  +------------+  +--------------+  +--------------+  +---------+  |
|  | Repo Scan  |  | PG Audit     |  | API Security |  | AI Guard|  |
|  | Gitleaks/  |  | Read-Only    |  | FastAPI      |  | Policy  |  |
|  | Semgrep/   |  | Telemetry    |  | Middleware   |  | Filter  |  |
|  | Trivy      |  |              |  |              |  |         |  |
|  +------------+  +--------------+  +--------------+  +---------+  |
|                                                                   |
|  * Source code, DB passwords, private keys & raw logs stay local *|
+-------------------------------------------------------------------+
```

### Trust & Data Residency Boundaries
- **Customer Boundary**: Repository source trees, raw detected secret strings, database credentials, private keys, and raw internal logs remain local inside customer infrastructure by default.
- **Control Plane Boundary**: Receives only normalized, redacted findings, asset metadata, policy configurations, and audit telemetry over authenticated outbound TLS channels.
- **Local-Only Option**: Because both control plane and agent run as container-ready Python/Postgres/Redis services, an organization can self-host the entire stack on-premises without external cloud calls.

---

## 2. Technology Stack & Runtime Versions

| Layer | Technology | Target / Pinned Baseline |
|---|---|---|
| Backend Runtime | Python | 3.13.x |
| API Framework | FastAPI + Uvicorn | `fastapi==0.168.5`, `uvicorn==0.58.0` |
| ORM & Validation | SQLAlchemy 2 + Pydantic v2 | `sqlalchemy==2.1.10`, `pydantic==2.14.4` |
| Migrations | Alembic | `alembic==1.18.x` |
| Primary Database | PostgreSQL | 16 (with Row-Level Security policies) |
| Cache / Broker | Redis | 7 (rate limiting, Celery/worker queue) |
| Auth & Crypto | PyJWT + `pwdlib[argon2]` + `cryptography` | HS256 short-lived JWT, SHA-256 hashed refresh rotation, HMAC-sealed policy rules, Ed25519 agent config signing, email OTP 2FA |
| Frontend | React + TypeScript + Vite | React 19, Vite 8, Tailwind CSS v4, Lucide, Recharts, Framer Motion |

---

## 3. Multi-Tenant Security Model

### Tenant Hierarchy & Roles
- Every externally exposed resource carries an immutable `uuid` (`UUIDv4`) identifier alongside internal surrogate integer keys for efficient foreign-key joins.
- All tenant operations resolve the organization by `org_id` (UUID) and validate an active `Membership` row for `current_user`. Client-supplied tenant IDs are never trusted without authorization checks.
- **Roles (`MembershipRole`)**:
  1. `owner`: Full organization lifecycle, billing/deletion, role promotion/demotion, member management, security policies, assets, and findings.
  2. `admin`: Member management (excluding owner grants/demotions), policy updates, assets, findings, and audit logs.
  3. `developer`: Asset registration/updates, viewing security findings and repository checks, proposing remediations.
  4. `security_analyst`: Investigating findings/incidents, viewing audit logs, triaging alerts, updating incident states.
  5. `viewer`: Read-only access to overview posture, asset inventory, and reports.

### PostgreSQL Row-Level Security (RLS)
- Tenant-scoped tables (`assets`, `audit_logs`, and Phase 2+ finding/incident tables) include `organization_id` foreign keys and Alembic-provisioned PostgreSQL RLS policies keyed off `current_setting('app.current_org_id', true)`.
- Application dependencies call `set_tenant_context(db, organization.uuid)` at the start of tenant-scoped database work so database isolation reinforces application-layer RBAC.

---

## 4. Database Schema Plan (Phases 1–8)

### Implemented in Phase 1 (`0001_phase1_foundation`)
- `users`: Account identity (`uuid`, normalized `email`, `full_name`, `hashed_password` via Argon2, `is_active`, `two_factor_enabled`, `last_login_at`, UTC timestamps).
- `refresh_tokens`: Stateful refresh token rotation (`uuid`, `user_id`, `jti`, `token_hash` SHA-256, `family_id`, `mfa_verified`, `replaced_by_jti`, `expires_at`, `revoked_at`, client metadata). Reuse of a revoked token triggers revocation of the user's active token family.
- `organizations`: Tenant boundary (`uuid`, `name`, `slug`, `description`, `plan_tier`, `is_active`, UTC timestamps).
- `memberships`: User-to-organization role binding (`uuid`, `user_id`, `organization_id`, `role`, unique `(user_id, organization_id)`).
- `assets`: Monitored infrastructure inventory (`uuid`, `organization_id`, `name`, `asset_type`, `environment`, `criticality`, `status`, `identifier`, `description`, `metadata_json`, `last_seen_at`, `created_by_user_id`, UTC timestamps).
- `audit_logs`: Append-only security & administrative audit trail (`uuid`, `organization_id`, `actor_user_id`, `actor_email`, `action`, `resource_type`, `resource_id`, `status`, `severity`, `ip_address`, `user_agent`, `details_json`, `created_at`).

### Implemented in Phases 2–8 (Alembic Incrementals `0002`–`0010`)
- **Phase 2**: `integrations`, `repositories`, `vulnerabilities`, `security_findings`
- **Phase 3**: `database_connections`, `security_events`
- **Phase 4**: `backend_services`, `security_events` extensions
- **Phase 5**: `incidents`, `notifications`, AI investigation records & correlation edges
- **Phase 6**: `agents`, `agent_enrollments`
- **Phase 7**: `security_policies` enforcement rules & retention policies
- **Phase 8 (`0008`–`0010`)**: mobile push subscriptions, audit severity, `email_otp_challenges`, `users.two_factor_enabled`, `refresh_tokens.mfa_verified`, `security_policies.integrity_hash`

---

## 5. Security Engineering Controls

1. **Authentication & Session Lifecycle**: Argon2id password hashing; 30-minute JWT access tokens; 14-day rotated refresh tokens stored strictly as SHA-256 hashes; explicit logout revocation. Password evaluation scores strength (`weak` → `strong`) with actionable feedback before registration.
2. **Email OTP Two-Factor Authentication**: Users opt in with password re-authentication (`PATCH /auth/2fa`). Login then returns a `challenge_id` instead of tokens; a 6-digit code is emailed via SMTP, stored only as a SHA-256 hash, expires in 10 minutes, allows 5 attempts, is single-use, and supersedes any earlier pending challenge. Only a verified OTP session mints an access token with `mfa_verified: true`. SMTP delivery supports STARTTLS (587) and implicit TLS (465) with verified certificates, a bounded timeout, plain+HTML bodies with `Date`/`Message-ID` headers, and startup validation that rejects contradictory TLS modes, port/TLS mismatches, missing credentials, and CR/LF header injection. Docker Compose bundles Mailpit as the local relay, and `python -m app.services.email_otp <recipient>` sends a test email to verify delivery. Relay failures return `503`, roll back the pending challenge, and record an `auth.two_factor.delivery_failed` audit event.
3. **MFA-Gated Policy Governance**: Creating, updating, toggling, seeding, or deleting security policies requires both an enabled 2FA account and a fresh MFA-verified access token (`require_policy_mfa`). Every policy carries an HMAC-SHA256 `integrity_hash` over its rule definition; evaluation marks tampered rules as `tampered` and refuses execution, while `PATCH` refuses to modify a tampered rule (`409 Conflict`) and records a critical `policy.integrity_violation` audit event.
4. **Strict Identity Input Validation**: Authentication and policy inputs reject control characters, markup/template formatting (`<`, `>`, `{`, `}`), malformed emails, and non-scalar or oversized policy configuration — preventing injection and formatted-data abuse at the edge.
5. **IP Spoofing Protection**: `resolve_client_ip` only honors `X-Forwarded-For` when the direct peer belongs to `TRUSTED_PROXY_CIDRS`, walks the chain right-to-left to the nearest untrusted hop, and skips malformed entries. Rate limits and audit records use this resolved IP, so spoofed headers cannot rotate identities or bypass throttling. Default trust list is empty.
6. **Transport & HTTP Hardening**: Security response headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `X-Permitted-Cross-Domain-Policies`, `Cross-Origin-Resource-Policy`, `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'` on API routes, `Cache-Control: no-store`, HSTS in production), strict CORS allowlist, and sliding-window rate limiting. Frontend dev/preview servers enforce CSP security headers and production builds disable source maps.
7. **Code & Secret Exfiltration Controls**: Structured logger redacts sensitive field names (`password`, `secret`, `token`, `authorization`, `api_key`) before serialization. `.env` files are excluded from git and from Docker build contexts (`.dockerignore`). Backend unhandled exceptions never leak tracebacks. The customer-side agent keeps raw source, credentials, and keys local, strips secrets before transmission, and rejects configs enabling source upload or remote shell.
8. **AI Safety Separation (Phase 5 Design Rule)**:
   - Deterministic rules, scanner outputs, and RBAC authorization policies remain strictly authoritative.
   - Untrusted inputs (repository code, PR bodies, database queries, RAG documents) are never executed or treated as policy instructions.
   - AI investigations emit structured hypotheses requiring evidence and explicit developer/analyst approval before any action.
