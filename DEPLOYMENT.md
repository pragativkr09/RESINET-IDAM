# ResiNet-IDAM Deployment & Operations Guide

## 1. Architecture Summary
- **Frontend (`frontend/`)**: Next.js 15 (App Router), React 19, TypeScript, Tailwind CSS
- **Backend (`backend/`)**: Python 3.13, FastAPI, Uvicorn, PyTorch (CPU), Scikit-Learn, PyJWT, bcrypt
- **Database (`backend/db/schema.sql`)**: MySQL (`resinet_db`) via dedicated least-privilege application user (`resinet_app`)

---

## 2. Railway Production Deployment (3 Separate Services)

Create one Railway project connected to the GitHub repository (`pragativkr09/RESINET-IDAM`), containing three services:

### Service 1: MySQL (`MySQL` Database Service)
1. Provision a Railway **MySQL** service in the same project.
2. Note both:
   - **Private network host/port** (`MYSQLHOST` / `mysql.railway.internal`, port `3306`) for Backend runtime traffic.
   - **Public TCP proxy host/port** (Railway MySQL -> **Settings -> Networking -> Public Networking**) strictly for initial local data migration and least-privilege user setup.

### Service 2: Backend (`RESINET-IDAM Backend`)
- **Source / Root Directory**: Repository root `/` (automatically uses `railway.toml` + `Dockerfile.backend`).
- **Build Command** (handled by `Dockerfile.backend`):
  - Installs CPU-only `torch>=2.5.0` from `https://download.pytorch.org/whl/cpu` and `backend/requirements.txt`.
  - Packages `backend/`, `src/`, `artifacts/models/`, `artifacts/benchmarks/`, `processed/`, `dictionaries/`, and `reports/`.
- **Start Command** (`Dockerfile.backend` `CMD`):
  ```sh
  uvicorn backend.main:app --host 0.0.0.0 --port ${PORT:-8000} --workers 1 --proxy-headers --forwarded-allow-ips='*'
  ```
- **Persistent Volume (Critical for `artifacts/runtime_cache/`)**:
  - Mount a Railway **Volume** directly at:
    ```text
    /app/artifacts/runtime_cache
    ```
  - **Do NOT mount at `/app/artifacts`**, because that would hide `/app/artifacts/models/` and `/app/artifacts/benchmarks/`.
  - Optionally set `RUNTIME_CACHE_DIR=/app/artifacts/runtime_cache` (this is the default when mounted at `/app/artifacts/runtime_cache`).
- **Healthcheck Path**: `/health` (also serves `/api/system/health`, `/docs`, `/redoc`).
- **Backend Environment Variables** (configure in Railway Variables; never commit secrets):
  - `APP_NAME=RESINET-IDAM`
  - `APP_ENV=production`
  - `LOG_LEVEL=INFO`
  - `CORS_ORIGINS=https://<your-frontend-service>.up.railway.app` (exact origin, no trailing slash)
  - `MYSQL_HOST=${{MySQL.MYSQLHOST}}` (private Railway hostname)
  - `MYSQL_PORT=${{MySQL.MYSQLPORT}}`
  - `MYSQL_DATABASE=resinet_db`
  - `MYSQL_USER=resinet_app`
  - `MYSQL_PASSWORD=<strong password matching create_app_user_prod.sql>`
  - `JWT_SECRET_KEY=<random 48+ byte secret>`
  - `JWT_ALGORITHM=HS256`
  - `ACCESS_TOKEN_EXPIRE_MINUTES=60`
  - `BOOTSTRAP_ADMIN_USERNAME=admin`
  - `BOOTSTRAP_ADMIN_EMAIL=<admin email>`
  - `BOOTSTRAP_ADMIN_PASSWORD=<strong initial admin password >= 8 chars, used only if users table is empty>`
  - `RUNTIME_CACHE_DIR=/app/artifacts/runtime_cache`

### Service 3: Frontend (`RESINET-IDAM Frontend`)
- **Source / Root Directory**: `frontend` (automatically uses `frontend/railway.toml` + `frontend/Dockerfile`).
- **Build Command**: `npm ci && npm run build` (receives `NEXT_PUBLIC_API_BASE_URL` as a Docker build arg).
- **Start Command**:
  ```sh
  npm run start -- -H 0.0.0.0 -p ${PORT:-3000}
  ```
- **Healthcheck Path**: `/`
- **Frontend Environment Variables**:
  - `NEXT_PUBLIC_API_BASE_URL=https://<your-backend-service>.up.railway.app` (must be set **before building** so Next.js inlines the production HTTPS URL)
  - `NODE_ENV=production`

---

## 3. Safe MySQL Schema & Data Migration Procedure (Non-Destructive)

1. **Create `resinet_db` and least-privilege `resinet_app` user on Railway MySQL** (connect as Railway `root` over the public TCP proxy; replace placeholder password in a secure shell prompt, never in git):
   - Apply [create_app_user_prod.sql](backend/db/create_app_user_prod.sql) after replacing `'CHANGE_ME_STRONG_APP_PASSWORD'`.
2. **Export existing local `resinet_db` without `DROP DATABASE` / destructive resets**:
   ```powershell
   & "C:\Program Files\MySQL\MySQL Server 9.7\bin\mysqldump.exe" `
     --single-transaction --no-create-db --skip-add-drop-table --insert-ignore `
     -h 127.0.0.1 -P 3306 -u root -p resinet_db > resinet_db_migration.sql
   ```
   *(If loading into a brand-new empty `resinet_db`, first apply `backend/db/schema.sql`, then import `resinet_db_migration.sql`; `--skip-add-drop-table --insert-ignore` prevents overwriting or wiping existing rows. Delete the local `.sql` dump securely once verified.)*
3. **Import into Railway `resinet_db`**:
   ```powershell
   & "C:\Program Files\MySQL\MySQL Server 9.7\bin\mysql.exe" `
     -h <RAILWAY_TCP_HOST> -P <RAILWAY_TCP_PORT> -u root -p resinet_db < resinet_db_migration.sql
   ```
4. **Verify tables and row counts** (`roles`, `permissions`, `role_permissions`, `users`, `zero_trust_policies`, `resinet_detection_alerts`, `monitoring_runs`, `resinet_model_benchmarks`) before starting the Backend service so Backend boots cleanly using the least-privilege `resinet_app` user over Railway private networking.

---

## 4. Local Windows Setup & Execution

1. Initialize MySQL (`resinet_db` & `resinet_app`):
   ```powershell
   & "C:\Program Files\MySQL\MySQL Server 9.7\bin\mysql.exe" -h 127.0.0.1 -P 3306 -u root -p < backend\db\create_app_user.sql
   ```
2. Copy `.env.example` to `.env` and fill local secrets.
3. Run schema/seed:
   ```powershell
   .\.venv\Scripts\python.exe -m backend.db.seed
   ```
4. Start Backend (`http://127.0.0.1:8000`) and Frontend (`http://localhost:3000`).
