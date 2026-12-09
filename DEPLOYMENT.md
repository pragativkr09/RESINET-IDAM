# ResiNet-IDAM Deployment & Operations Guide

## 1. Recommended Production Architecture
- **Frontend (Vercel — Root Directory: `frontend/`)**: Next.js 15 (App Router), React 19, TypeScript, Tailwind CSS
- **Backend (Railway — Root Directory: `/`)**: Python 3.13, FastAPI, Uvicorn, CPU-only PyTorch, Scikit-Learn, 42 trained ML/DL artifacts, processed Parquet partitions, and a persistent Volume at `/app/artifacts/runtime_cache`
- **Database (Railway Managed MySQL)**: MySQL (`resinet_db`) accessed via private internal networking by a least-privilege application user (`resinet_app`)

> Why split hosting? Vercel Serverless Functions cannot package CPU PyTorch, 42 ML/DL model artifacts (86.20 MB), 10 processed datasets (30.65 MB), persistent filesystem storage (`artifacts/runtime_cache/`), or long-lived MySQL pools cleanly. Hosting `frontend/` on **Vercel** and `backend/` + **MySQL** on **Railway** preserves 100% of existing features with zero code compromises.

---

## 2. Backend & MySQL Deployment (Railway)

### Step A: Provision Railway MySQL (`MySQL` Service)
1. Create a new Railway project connected to `https://github.com/pragativkr09/RESINET-IDAM`.
2. Add a **MySQL** database service inside the project.
3. Temporarily enable **Public Networking** on Railway MySQL strictly to initialize the user/schema and migrate existing local data, then use **Private Networking** (`${{MySQL.MYSQLHOST}}`) for Backend runtime traffic.

### Step B: Non-Destructive MySQL Migration & Least-Privilege User
1. Connect as Railway MySQL `root` and run [create_app_user_prod.sql](backend/db/create_app_user_prod.sql) (replacing `'CHANGE_ME_STRONG_APP_PASSWORD'` in your secure terminal session) to create `resinet_db` and least-privilege `'resinet_app'@'%'`.
2. Apply [schema.sql](backend/db/schema.sql) if `resinet_db` is empty, then export and import existing local `resinet_db` non-destructively:
   ```powershell
   & "C:\Program Files\MySQL\MySQL Server 9.7\bin\mysqldump.exe" `
     --single-transaction --no-create-db --skip-add-drop-table --insert-ignore `
     -h 127.0.0.1 -P 3306 -u root -p resinet_db > resinet_db_migration.sql

   & "C:\Program Files\MySQL\MySQL Server 9.7\bin\mysql.exe" `
     -h <RAILWAY_TCP_HOST> -P <RAILWAY_TCP_PORT> -u root -p resinet_db < resinet_db_migration.sql
   ```
   Delete `resinet_db_migration.sql` locally after confirming row counts.

### Step C: Deploy Backend Service on Railway (Root Directory: `/`)
- Uses [railway.toml](railway.toml) and [Dockerfile.backend](Dockerfile.backend) (CPU-only PyTorch + `backend/requirements.txt`).
- **Start Command:** `uvicorn backend.main:app --host 0.0.0.0 --port ${PORT:-8000} --workers 1 --proxy-headers --forwarded-allow-ips='*'`
- **Healthcheck Path:** `/health` (also exposes `/api/system/health`, `/docs`, `/redoc`).
- **Persistent Volume:** Mount directly at `/app/artifacts/runtime_cache` (**never** `/app/artifacts`, which would hide `artifacts/models/`).
- **Backend Environment Variables (Railway Variables — never commit secrets):**
  - `APP_NAME=RESINET-IDAM`
  - `APP_ENV=production`
  - `LOG_LEVEL=INFO`
  - `CORS_ORIGINS=https://<your-vercel-project>.vercel.app` *(exact deployed Vercel origin, no trailing slash)*
  - `MYSQL_HOST=${{MySQL.MYSQLHOST}}`
  - `MYSQL_PORT=${{MySQL.MYSQLPORT}}`
  - `MYSQL_DATABASE=resinet_db`
  - `MYSQL_USER=resinet_app`
  - `MYSQL_PASSWORD=<same strong password from create_app_user_prod.sql>`
  - `JWT_SECRET_KEY=<random 48+ byte secret>`
  - `JWT_ALGORITHM=HS256`
  - `ACCESS_TOKEN_EXPIRE_MINUTES=60`
  - `BOOTSTRAP_ADMIN_USERNAME=admin`
  - `BOOTSTRAP_ADMIN_EMAIL=<admin email>`
  - `BOOTSTRAP_ADMIN_PASSWORD=<initial admin password >= 8 chars, used only if users table is empty>`
  - `RUNTIME_CACHE_DIR=/app/artifacts/runtime_cache`

---

## 3. Frontend Deployment (Vercel — Root Directory: `frontend`)

1. Sign in to Vercel -> **Add New... -> Project** -> import `https://github.com/pragativkr09/RESINET-IDAM`.
2. Set **Root Directory** to **`frontend`**.
3. Confirm Framework Preset is **Next.js** (enforced by [vercel.json](frontend/vercel.json)):
   - Install Command: `npm install` (or `npm ci`)
   - Build Command: `npm run build`
4. Add **Environment Variable** in Vercel (Production + Preview as appropriate):
   - `NEXT_PUBLIC_API_BASE_URL=https://<your-railway-backend>.up.railway.app` *(no trailing slash)*
5. Click **Deploy**.
6. Copy the assigned Vercel HTTPS origin (e.g. `https://resinet-idam.vercel.app`) into the Backend service's `CORS_ORIGINS` variable and redeploy/restart the Backend so strict single-origin CORS matches.

---

## 4. Local Windows Setup & Verification
1. Initialize local MySQL via [create_app_user.sql](backend/db/create_app_user.sql) and run `.\.venv\Scripts\python.exe -m backend.db.seed`.
2. Configure `.env` from `.env.example` (never commit `.env`).
3. Start Backend (`uvicorn backend.main:app --host 127.0.0.1 --port 8000`) and Frontend (`cd frontend && npm run build && npm run start`).
