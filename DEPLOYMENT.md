# ResiNet-IDAM Production Deployment Guide

## 1. Production Architecture (Vercel + Render + Hosted MySQL)
- **Frontend (Vercel — Root Directory: `frontend/`)**: Next.js 15 (`https://resinet-idam.vercel.app`)
- **Backend (Render — Root Directory: `/`)**: Docker Web Service via [render.yaml](render.yaml) and [Dockerfile.backend](Dockerfile.backend) running Python 3.13, FastAPI, Uvicorn, CPU-only PyTorch, Scikit-Learn, 42 ML/DL model artifacts, and 10 processed Parquet datasets
- **Database (Hosted MySQL — e.g. Aiven Free Tier MySQL)**: Managed MySQL 8.0 (`resinet_db`, 12 tables) connected over TLS (`MYSQL_SSL_REQUIRED=true`) by least-privilege `'resinet_app'@'%'`

---

## 2. Hosted MySQL Provisioning & Safe Migration (12 Tables)

1. Provision a free **MySQL 8.0** service (e.g. **Aiven for MySQL Free Plan**).
2. Create `resinet_db` and least-privilege `'resinet_app'@'%'` using [create_app_user_prod.sql](backend/db/create_app_user_prod.sql) (replacing the placeholder password securely at execution time; never commit secrets).
3. Export local `resinet_db` without `DROP TABLE`, `GTID_PURGED`, or overwrites:
   ```powershell
   & "C:\Program Files\MySQL\MySQL Server 9.7\bin\mysqldump.exe" `
     --single-transaction --no-create-db --skip-add-drop-table --set-gtid-purged=OFF --insert-ignore `
     -h 127.0.0.1 -P 3306 -u root -p resinet_db > resinet_db_migration.sql
   ```
4. Apply [schema.sql](backend/db/schema.sql) and import `resinet_db_migration.sql` into the hosted `resinet_db`, then verify all 12 tables and row counts (`roles`, `permissions`, `role_permissions`, `users`, `user_sessions`, `zero_trust_policies`, `access_decisions`, `resinet_audit_logs`, `resinet_detection_alerts`, `monitoring_runs`, `adaptive_model_updates`, `resinet_model_benchmarks`). Delete temporary `.sql` dumps after verification.

---

## 3. Backend Deployment (Render)

1. Connect `https://github.com/pragativkr09/RESINET-IDAM` in **Render Dashboard -> New + -> Blueprint** (auto-reads [render.yaml](render.yaml)) or **Web Service -> Docker (`Dockerfile.backend`)**.
2. Healthcheck endpoint: `/health` (also serves `/api/system/health`, `/docs`, `/redoc`).
3. Configure Environment Variables on Render:
   - `APP_ENV=production`
   - `CORS_ORIGINS=https://resinet-idam.vercel.app` *(exact Vercel origin, no trailing slash)*
   - `MYSQL_HOST=<hosted-mysql-host>`
   - `MYSQL_PORT=<hosted-mysql-port>`
   - `MYSQL_DATABASE=resinet_db`
   - `MYSQL_USER=resinet_app`
   - `MYSQL_PASSWORD=<resinet_app-password>`
   - `MYSQL_SSL_REQUIRED=true`
   - `JWT_SECRET_KEY=<random 48+ byte secret>`
   - `JWT_ALGORITHM=HS256`
   - `ACCESS_TOKEN_EXPIRE_MINUTES=60`
   - `BOOTSTRAP_ADMIN_USERNAME=admin`
   - `BOOTSTRAP_ADMIN_EMAIL=<admin-email>`
   - `BOOTSTRAP_ADMIN_PASSWORD=<initial password >= 8 chars>`
   - `RUNTIME_CACHE_DIR=/app/artifacts/runtime_cache`
4. Wait for Render deploy to turn live and copy its public HTTPS URL (e.g. `https://resinet-idam-backend.onrender.com`).

> Note: Render Free tier uses a 512 MB RAM container with ephemeral local disk (persistent disks require a paid Starter plan). Avoid loading all benchmark datasets simultaneously or attach a Persistent Disk at `/app/artifacts/runtime_cache` if running on a paid plan.

---

## 4. Connect Vercel Frontend (`frontend/`)

1. Open **Vercel Dashboard -> `resinet-idam` -> Settings -> Environment Variables**.
2. Set `NEXT_PUBLIC_API_BASE_URL` = `https://<your-render-backend>.onrender.com` *(no trailing slash)* for **Production**.
3. Go to **Deployments -> Redeploy** (rebuild without cache) so Next.js inlines the live Render Backend URL.
