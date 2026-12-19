# SENTINEL-AI

**AI-powered incident intelligence and response platform built with FastAPI, React, Supabase, Groq, and Hindsight AI.**

*Every verified incident resolution makes SENTINEL smarter.*

---

## Project Overview

Engineering teams repeatedly investigate the same production incidents because root-cause diagnoses, failed remediation attempts, and post-mortem insights remain scattered across logs and tickets.

**SENTINEL-AI** provides an authenticated, organization-isolated incident response workflow that:

1. Accepts structured incident reports with optional server-side `Idempotency-Key` deduplication.
2. Recalls and synthesizes tenant-scoped historical context from **Hindsight Cloud** (`retain`, `recall`, `reflect`).
3. Generates structured root-cause hypotheses and remediation recommendations using **Groq** with a verified fallback model and honest degraded/failed states.
4. Stores incidents, analyses, feedback, memory references, retention jobs, and idempotency keys in **Supabase PostgreSQL** with Row-Level Security (RLS).
5. Retains verified engineer feedback into Hindsight through lease-fenced atomic completion RPCs and provides clear **Memory ON vs OFF** comparisons, memory intelligence, and operational analytics.

---

## Key Features

- **Authenticated Incident Management:** Supabase JWT verification, organization membership checks on every endpoint, forensic redaction for non-privileged roles, and idempotent `POST /api/v1/incidents` handling.
- **AI Root-Cause Analysis (Groq):** Structured schema-validated output with configurable timeout/retry budgets, verified fallback model support, and explicit failed/degraded states (no fabricated analysis when providers are unavailable).
- **Persistent Memory Intelligence (Hindsight AI):** Per-organization memory banks (`sentinel-org-<organization_id>`), feedback-driven retention tracking with PostgreSQL lease fencing, memory references, and failed-remediation visibility.
- **Feedback & Analytics:** Chronologically ordered feedback history, verified-resolution labeling, incident detail loading beyond the initial dashboard slice, and operational metrics.
- **Security Hardening:** Strict staging/production CORS URL validation, fail-fast startup guards for unsafe config, disabled OpenAPI docs in staging/production, baseline security headers on both FastAPI and Vercel, and a Git-aware secret scanner.
- **Controlled Offline Development:** Clean `.env.example` templates and explicit development-only mock fallbacks (unconditionally disabled in production builds).

---

## Architecture Overview

```text
┌─────────────────────────────┐
│   React + TypeScript + Vite │   Vercel (frontend/)
│   Supabase Auth (Anon Key)  │   Security Headers & SPA Rewrites
└──────────────┬──────────────┘
               │ HTTPS + Bearer JWT (+ optional Idempotency-Key)
               ▼
┌─────────────────────────────┐
│      FastAPI Backend        │   Render (backend/ + shared memory/)
│  JWT & Org Membership Guard │   CORS Validation, Security Headers
│  Request IDs & Error Schema │   Groq Analyzer + Hindsight Adapter
└───────┬──────────┬──────────┘
        │          │
        │          ├──────────────────────► Groq API (Primary + Fallback LLM)
        │          │
        │          └──────────────────────► Hindsight Cloud Memory API
        │                                   Bank: sentinel-org-<organization_id>
        ▼
┌─────────────────────────────┐
│   Supabase PostgreSQL + RLS │   Core Tables + Retention Jobs + Idempotency Keys
│   Atomic RPCs (service_role)│   Column-level grants restrict internal/forensic fields
└─────────────────────────────┘
```

---

## Technology Stack

| Layer | Technologies |
| --- | --- |
| **Backend** | Python 3.11+, FastAPI, Pydantic, Pydantic Settings, Uvicorn, HTTPX, Pytest |
| **Frontend** | React 18, TypeScript, Vite 5, React Router, Tailwind CSS, Zustand, TanStack Query, Axios, Recharts, Three.js / React Three Fiber, Vitest |
| **Database & Auth** | Supabase PostgreSQL, Supabase Auth, Row-Level Security (RLS), PL/pgSQL RPCs |
| **AI Analysis** | Groq API (`openai/gpt-oss-120b` primary, `qwen/qwen3.8-27b` fallback) |
| **Long-Term Memory** | Hindsight Cloud (`https://api.hindsight.vectorize.io`) via shared `memory/` package |
| **Deployment Config** | Render (`render.yaml`), Vercel (`frontend/vercel.json`), GitHub Actions (`.github/workflows/ci.yml`) |

---

## Repository Structure

```text
SENTINEL-AI/
├── backend/
│   ├── app/                   # FastAPI entrypoint, routers, core security/config, repos, schemas, services
│   ├── tests/                 # Offline backend unit & regression tests
│   ├── .env.example           # Backend environment template (placeholders only)
│   └── requirements.txt       # Python backend dependencies
├── frontend/
│   ├── public/                # Static assets & 3D workstation/story media
│   ├── src/                   # Pages, components, hooks, services, Supabase client, types
│   ├── tests/                 # Vitest unit, regression & behavioral tests
│   ├── .env.example           # Frontend environment template (placeholders only)
│   ├── package.json           # Frontend scripts & dependencies
│   ├── vercel.json            # Vercel security headers & SPA rewrite config
│   └── vite.config.ts         # Vite build & Vitest configuration
├── memory/                    # Shared Hindsight Cloud memory client package & offline tests
├── database/
│   ├── migrations/            # Sequential SQL migrations (0001–0005)
│   ├── policies/              # RLS policies & column-grant hardening (0001–0005)
│   ├── seed/                  # Idempotent demo organization & synthetic incident seed SQL
│   └── DEPLOYMENT.md          # Supabase, Hindsight, Render & Vercel operations guide
├── datasets/                  # Synthetic incident datasets for dry-run & testing
├── docs/                      # Architecture, API contract, memory design, setup & team docs
├── scripts/                   # Secret scanner, env checker, seed utility & Supabase verifier
├── tests/integration/         # Cross-module & opt-in live provider integration tests
├── .github/workflows/ci.yml   # Secret scan, backend, memory, integration & frontend CI checks
├── .env.example               # Root environment template (placeholders only)
├── pyproject.toml             # Editable package config for shared `memory/` module & pytest config
└── render.yaml                # Render Blueprint configuration for FastAPI backend
```

---

## Prerequisites

- **Python 3.11+** (CI targets Python `3.11`; `pyproject.toml` requires `>=3.10`)
- **Node.js 20 LTS** and `npm`
- **Supabase** project (non-production recommended for initial validation)
- **Groq** API account
- **Hindsight Cloud** account (`https://ui.hindsight.vectorize.io/`)

---

## Local Installation & Setup

### 1. Clone the Repository

```bash
git clone https://github.com/nikhilguptha07/SENTINEL-AI-1.git
cd SENTINEL-AI-1
```

### 2. Backend Setup

On **Windows PowerShell**:

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r backend/requirements.txt
.\.venv\Scripts\python.exe -m pip install -e .
```

On **macOS / Linux**:

```bash
python3.11 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r backend/requirements.txt
pip install -e .
```

*(Installing `-e .` registers the shared `memory/` package so `backend/` imports it cleanly.)*

### 3. Frontend Setup

```bash
cd frontend
npm ci
cd ..
```

### 4. Create Local `.env` Files

Copy the authoritative templates and replace **every** placeholder locally (never commit `.env` files):

```powershell
# Windows PowerShell
Copy-Item backend\.env.example backend\.env
Copy-Item frontend\.env.example frontend\.env
```

```bash
# macOS / Linux
cp backend/.env.example backend/.env
cp frontend/.env.example frontend/.env
```

---

## Environment Variables

Variable **names only** are documented below. Use placeholder examples locally and inject real secrets only via `.env` (gitignored) or platform secret managers.

### Backend (`backend/.env` — server-side only)

| Variable Name | Purpose |
| --- | --- |
| `APP_ENV` | `development`, `staging`, or `production` (`staging`/`production` enable strict startup validation) |
| `CORS_ORIGINS` | Comma-separated allowed frontend origins (HTTPS only, no wildcards/paths/localhost in `staging`/`production`) |
| `GROQ_API_KEY` | Groq API secret (**backend only**) |
| `GROQ_MODEL` | Primary Groq model (template: `openai/gpt-oss-120b`) |
| `GROQ_FALLBACK_MODEL` | Fallback Groq model (template: `qwen/qwen3.8-27b`) |
| `GROQ_TIMEOUT_SECONDS` | Per-request Groq timeout in seconds (template: `10.0`) |
| `GROQ_MAX_RETRIES` | Groq retry count (template: `0`) |
| `HINDSIGHT_API_KEY` | Hindsight Cloud Memory API secret (**backend only**) |
| `HINDSIGHT_BASE_URL` | Hindsight Cloud API base URL (`https://api.hindsight.vectorize.io`) |
| `HINDSIGHT_BANK_ID` | Legacy/unused fallback env var; active banks always use `sentinel-org-<organization_id>` |
| `HINDSIGHT_TIMEOUT` | Per-request Hindsight timeout in seconds (template: `8.0`) |
| `HINDSIGHT_MAX_ATTEMPTS` | Hindsight attempt count (template: `1`) |
| `MEMORY_ADAPTER_MODE` | `hindsight` (required in `staging`/`production`) or `mock` (dev only) |
| `SUPABASE_URL` | Supabase project URL (`https://<your-project-ref>.supabase.co`) |
| `SUPABASE_ANON_KEY` | Supabase public anon/publishable key |
| `SUPABASE_SERVICE_ROLE_KEY` | Supabase privileged service-role key (**strictly backend only**) |
| `STORAGE_BACKEND_MODE` | `auto` or `supabase` (`memory` is rejected in `staging`/`production`) |

*Timeout budget alignment:* `HINDSIGHT_TIMEOUT=8.0` (`1` attempt) for `recall` + `reflect` plus `GROQ_TIMEOUT_SECONDS=10.0` (`0` retries) for primary + fallback gives a `36s` worst-case normal budget, fitting inside `VITE_API_TIMEOUT_MS=45000`.

### Frontend (`frontend/.env` — browser-safe only)

| Variable Name | Purpose |
| --- | --- |
| `VITE_API_BASE_URL` | FastAPI backend origin (required in production builds; no localhost fallback in `PROD`) |
| `VITE_API_TIMEOUT_MS` | API client timeout in milliseconds (template: `45000`) |
| `VITE_ENABLE_MOCK_FALLBACK` | Dev-only mock fallback toggle (`false` recommended; ignored in production builds) |
| `VITE_SUPABASE_URL` | Supabase project URL matching `backend/.env` |
| `VITE_SUPABASE_ANON_KEY` | Browser-safe Supabase anon/publishable key **only** |

> **Never** place `SUPABASE_SERVICE_ROLE_KEY`, `GROQ_API_KEY`, `HINDSIGHT_API_KEY`, or JWT signing secrets in `frontend/.env` or Vercel environment variables.

---

## Provider Configuration

### Supabase Configuration

1. Confirm you are targeting an **isolated non-production Supabase project** before executing SQL.
2. Apply migrations and policies strictly in order (see [database/DEPLOYMENT.md](database/DEPLOYMENT.md)):
   1. `database/migrations/0001_initial_schema.sql`
   2. `database/migrations/0002_auth_triggers_constraints_and_indexes.sql`
   3. `database/migrations/0003_feedback_retention_jobs.sql`
   4. `database/migrations/0004_atomic_feedback_retention_rpc.sql`
   5. `database/migrations/0005_incident_idempotency_keys.sql`
   6. `database/policies/0002_rls_hardening.sql` *(supersedes `database/policies/0001_rls_policies.sql`)*
   7. `database/policies/0003_feedback_retention_jobs_rls.sql`
   8. `database/policies/0004_feedback_retention_jobs_column_grants.sql`
   9. `database/policies/0005_incidents_forensic_column_grants.sql`
3. Once `0004` and `0005` column grants are applied, authenticated PostgREST callers must **not** run `select=*` on `feedback_retention_jobs` or `incidents`; route incident reads through FastAPI.
4. Configure **Supabase Auth -> URL Configuration** with your local/frontend origin and redirect URLs.
5. Verify connectivity and policies safely without printing tokens:
   ```bash
   python scripts/verify_supabase.py --require-live
   ```
   Supply a short-lived non-production member JWT via `SUPABASE_TEST_MEMBER_JWT` in your process environment only to run the negative `authenticated`-role column-grant, idempotency-table, and RPC-denial checks.

### Groq Configuration

1. Set `GROQ_API_KEY` only in `backend/.env` (or Render dashboard secrets).
2. Use `GROQ_MODEL=openai/gpt-oss-120b` and `GROQ_FALLBACK_MODEL=qwen/qwen3.8-27b` (or models verified available on your Groq account).
3. Keep `GROQ_TIMEOUT_SECONDS=10.0` and `GROQ_MAX_RETRIES=0` aligned with `VITE_API_TIMEOUT_MS=45000`.

### Hindsight AI Configuration

1. Use the **Hindsight Cloud Memory API** base URL: `https://api.hindsight.vectorize.io` (not an Inference-only endpoint).
2. Set a valid Cloud Memory `HINDSIGHT_API_KEY` strictly in `backend/.env` (or Render dashboard secrets).
3. Tenant isolation is enforced automatically via per-organization bank IDs (`sentinel-org-<organization_id>`).

---

## Local Development Commands

Start backend and frontend in separate terminals:

**Terminal 1 — FastAPI Backend**

```powershell
# Windows PowerShell
.\.venv\Scripts\python.exe -m uvicorn backend.app.main:app --reload --host 127.0.0.1 --port 8000
```

```bash
# macOS / Linux
uvicorn backend.app.main:app --reload --host 127.0.0.1 --port 8000
```

**Terminal 2 — React / Vite Frontend**

```bash
cd frontend
npm run dev -- --host localhost --port 5173
```

Local URLs:
- Frontend UI: `http://localhost:5173`
- Health check: `http://127.0.0.1:8000/health`
- OpenAPI docs (development only; disabled when `APP_ENV` is `staging` or `production`): `http://127.0.0.1:8000/docs`

---

## Testing & Verification Commands

```bash
# Secret scan (fails on tracked/unignored .env files, secret patterns, or forbidden frontend keys)
python scripts/secret_scan.py

# Environment & import sanity check
python scripts/check_dev_env.py

# Offline Python suites (backend + memory + integration)
pytest -m "not live" -q

# Dry-run synthetic dataset validation
python scripts/seed_synthetic_data.py --dry-run

# Frontend quality checks & production build
cd frontend
npm run lint
npm run typecheck
npm test
npm run build
```

---

## Deployment Preparation (Render & Vercel)

This repository includes deployment blueprints configured for staging/production **without** hardcoded secrets.

### Backend — Render (`render.yaml`)

- **Root Directory:** repository root (`/`) so `backend/` can import `memory/`
- **Runtime:** Python `3.11.11`
- **Build Command:** `pip install -r backend/requirements.txt && pip install -e .`
- **Start Command:** `uvicorn backend.app.main:app --host 0.0.0.0 --port $PORT`
- **Health Check Path:** `/health`
- **Non-secret env vars defined in `render.yaml`:** `PYTHON_VERSION`, `APP_ENV=production`, `STORAGE_BACKEND_MODE=supabase`, `MEMORY_ADAPTER_MODE=hindsight`, `GROQ_MODEL`, `GROQ_FALLBACK_MODEL`, `GROQ_TIMEOUT_SECONDS`, `GROQ_MAX_RETRIES`, `HINDSIGHT_BASE_URL`, `HINDSIGHT_TIMEOUT`, `HINDSIGHT_MAX_ATTEMPTS`
- **Dashboard-supplied (`sync: false`) env vars:** `CORS_ORIGINS` (exact HTTPS Vercel origin, no trailing slash), `GROQ_API_KEY`, `HINDSIGHT_API_KEY`, `SUPABASE_URL`, `SUPABASE_ANON_KEY`, `SUPABASE_SERVICE_ROLE_KEY`

### Frontend — Vercel (`frontend/vercel.json`)

- **Framework Preset:** Vite
- **Root Directory:** `frontend`
- **Install Command:** `npm ci` (or `npm install`)
- **Build Command:** `npm run build`
- **Output Directory:** `dist`
- **Security Headers & Rewrites:** Configured in `frontend/vercel.json` (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Strict-Transport-Security`, `Permissions-Policy`, `Content-Security-Policy`, and SPA fallback rewrite to `/index.html`).
- **Required Vercel Environment Variables (public only):** `VITE_API_BASE_URL` (Render backend HTTPS URL), `VITE_SUPABASE_URL`, `VITE_SUPABASE_ANON_KEY` (and optional `VITE_API_TIMEOUT_MS=45000`).

---

## Security Considerations

- Never commit `.env` files, API keys, JWTs, passwords, or private certificates; run `python scripts/secret_scan.py` before pushing.
- Backend endpoints verify Supabase JWTs and enforce organization membership rather than trusting caller-supplied `organization_id` values.
- `staging` and `production` startup fails fast on wildcard/HTTP/loopback/malformed `CORS_ORIGINS`, `STORAGE_BACKEND_MODE=memory`, `MEMORY_ADAPTER_MODE=mock`, or non-HTTPS Supabase/Hindsight URLs.
- OpenAPI/Swagger endpoints (`/docs`, `/redoc`, `/openapi.json`) are disabled when `APP_ENV` is `staging` or `production`.
- Feedback retention completion and incident idempotency rely on `service_role`-only PostgreSQL RPCs using server-side `now()` and transaction-level guarantees.
- Proposed column-grant policies (`0004` and `0005`) restrict direct PostgREST `authenticated` reads on internal worker fencing columns and raw forensic incident fields.

---

## Project Status

- **Offline verification:** Offline backend, memory, integration, and frontend verification completed according to existing reports (re-run locally and in CI after configuration changes).
- **Groq:** Groq connectivity previously verified.
- **Hindsight Cloud:** Hindsight Cloud connectivity previously verified.
- **Supabase:** Supabase schema and basic access checks previously verified.
- **Remaining before production approval:** Remaining `authenticated`-role security checks (`scripts/verify_supabase.py --require-live` with a fresh non-production member JWT) and live write-path end-to-end verification (incident creation, analysis persistence, feedback submission, Hindsight `retain`/`recall`/`reflect`, and cross-tenant checks) must be completed before production approval.

---

## Additional Documentation

- [System Architecture](docs/ARCHITECTURE.md)
- [Shared API Contract](docs/API_CONTRACT.md)
- [Hindsight Memory Design](docs/MEMORY_DESIGN.md)
- [Database & Deployment Guide](database/DEPLOYMENT.md)
- [Local Setup Guide](docs/SETUP.md)
- [Contributing Guide](CONTRIBUTING.md)
- [Agent Collaboration Rules](AGENTS.md)
