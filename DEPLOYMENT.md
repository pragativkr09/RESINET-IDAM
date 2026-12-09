# ResiNet-IDAM Production Deployment Guide

## 1. Architecture Summary
- **Frontend (Vercel — Root Directory: `frontend/`)**: Next.js 15 (`https://resinet-idam.vercel.app`)
- **Backend (Render via [render.yaml](render.yaml) or Existing Railway Fallback via [railway.toml](railway.toml))**: Docker Web Service (`Dockerfile.backend`) running Python 3.13, FastAPI, Uvicorn, CPU-only PyTorch, Scikit-Learn, 42 ML/DL model artifacts, and 10 processed Parquet datasets
- **Database (MySQL `resinet_db`)**: MySQL 8.0/9.x with 12 tables and least-privilege `'resinet_app'@'%'`

---

## 2. Database Migration (Non-Destructive, Pure MySQL `resinet_db`)

1. Ensure `resinet_db` and least-privilege `'resinet_app'@'%'` exist using [create_app_user_prod.sql](backend/db/create_app_user_prod.sql) (replacing placeholder password securely at runtime).
2. Export local `resinet_db` without `DROP TABLE`, `GTID_PURGED`, `LOCK TABLES`, or overwrites:
   ```powershell
   & "C:\Program Files\MySQL\MySQL Server 9.7\bin\mysqldump.exe" `
     --single-transaction --no-create-db --skip-add-drop-table --skip-add-locks --skip-disable-keys --set-gtid-purged=OFF --insert-ignore `
     -h 127.0.0.1 -P 3306 -u root -p resinet_db > resinet_db_migration.sql
   ```
3. Apply [schema.sql](backend/db/schema.sql) and import `resinet_db_migration.sql` into the hosted MySQL `resinet_db`, verifying all 12 tables (`roles`, `permissions`, `role_permissions`, `users`, `user_sessions`, `zero_trust_policies`, `access_decisions`, `resinet_audit_logs`, `resinet_detection_alerts`, `monitoring_runs`, `adaptive_model_updates`, `resinet_model_benchmarks`). Delete temporary `.sql` dumps after verification.

---

## 3. Backend Deployment (Render Primary / Railway Fallback)

### Option A — Render ([render.yaml](render.yaml))
- Deploy Docker Web Service from `pragativkr09/RESINET-IDAM` (`main`, `plan: free`, `healthCheckPath: /health`).
- Set `CORS_ORIGINS=https://resinet-idam.vercel.app`, `MYSQL_HOST`, `MYSQL_PORT`, `MYSQL_DATABASE=resinet_db`, `MYSQL_USER=resinet_app`, `MYSQL_PASSWORD`, `MYSQL_SSL_REQUIRED=true` (when hosted MySQL enforces TLS), `JWT_SECRET_KEY`, `BOOTSTRAP_ADMIN_USERNAME=admin`, `BOOTSTRAP_ADMIN_EMAIL`, `BOOTSTRAP_ADMIN_PASSWORD`, `RUNTIME_CACHE_DIR=/app/artifacts/runtime_cache`.

### Option B — Existing Railway Project ([railway.toml](railway.toml))
- Reuse the existing `RESINET-IDAM` Railway project (`MySQL` service + Backend service `/` + Volume mounted at `/app/artifacts/runtime_cache`).
- Connect Backend to Railway MySQL via private networking (`MYSQL_HOST=${{MySQL.MYSQLHOST}}`, `MYSQL_PORT=${{MySQL.MYSQLPORT}}`, `MYSQL_DATABASE=resinet_db`, `MYSQL_USER=resinet_app`, `MYSQL_PASSWORD`) with `MYSQL_SSL_REQUIRED=false` and `CORS_ORIGINS=https://resinet-idam.vercel.app`.
- Disable temporary MySQL Public TCP access after verifying private MySQL connectivity via `/health`.

---

## 4. Connect Vercel Frontend (`frontend/`)

1. Open **Vercel Dashboard -> `resinet-idam` -> Settings -> Environment Variables**.
2. Set `NEXT_PUBLIC_API_BASE_URL` to your deployed backend HTTPS origin *(no trailing slash)* for **Production**.
3. Go to **Deployments -> Redeploy** (without build cache) so Next.js inlines the live backend URL.
