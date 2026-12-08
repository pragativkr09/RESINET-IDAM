# ResiNet-IDAM Deployment & Operations Guide

## 1. Architecture Summary
- **Frontend (`frontend/`)**: Next.js 15 (App Router), React 19, TypeScript, Tailwind CSS
- **Backend (`backend/`)**: Python 3.13, FastAPI, Uvicorn, PyTorch, Scikit-Learn, PyJWT, bcrypt
- **Database (`backend/db/schema.sql`)**: MySQL (`resinet_db`) via dedicated least-privilege application user (`resinet_app`)

---

## 2. Local Windows Setup & Execution

### Step 1: Initialize MySQL (`resinet_db` and `resinet_app`)
Run [create_app_user.sql](backend/db/create_app_user.sql) as your MySQL administrator (replace `CHANGE_ME_STRONG_APP_PASSWORD` with a strong password):
```powershell
& "C:\Program Files\MySQL\MySQL Server 9.7\bin\mysql.exe" -h 127.0.0.1 -P 3306 -u root -p < backend\db\create_app_user.sql
```

### Step 2: Configure Environment Variables (`.env`)
Copy `.env.example` to `.env` in the repository root and set:
- `MYSQL_USER=resinet_app`
- `MYSQL_PASSWORD=<same password you created above>`
- `JWT_SECRET_KEY=<random 48-byte URL-safe token>`
- `BOOTSTRAP_ADMIN_PASSWORD=<initial admin password >= 8 chars>`
- `CORS_ORIGINS=http://localhost:3000,http://127.0.0.1:3000` (add your production frontend URL when deployed)

### Step 3: Initialize Relational Schema & Seed Data
```powershell
.\.venv\Scripts\python.exe -m backend.db.seed
```

### Step 4: Start Backend API (Port 8000)
```powershell
.\.venv\Scripts\uvicorn.exe backend.main:app --host 127.0.0.1 --port 8000
```
- Interactive OpenAPI Docs: `http://127.0.0.1:8000/docs`
- Health Check: `http://127.0.0.1:8000/api/system/health`

### Step 5: Build & Start Frontend (Port 3000)
```powershell
cd frontend
npm run build
npm run start
```
Open `http://localhost:3000`.

---

## 3. Production Deployment Targets
1. **Frontend (Next.js)**: **Vercel** (or Render Web Service / Node.js container). Set `NEXT_PUBLIC_API_BASE_URL` to your deployed FastAPI HTTPS origin.
2. **Backend (FastAPI + PyTorch)**: **Render / Railway / AWS ECS or EC2** (recommended minimum 2 GB RAM for PyTorch + Parquet inference; ensure `artifacts/models/` and `processed/` are mounted or included). Start command:
   ```bash
   uvicorn backend.main:app --host 0.0.0.0 --port $PORT --workers 1
   ```
3. **Database (MySQL)**: **Railway MySQL / AWS RDS for MySQL / Aiven MySQL**. Apply `backend/db/schema.sql`, create a non-root user with least-privilege grants on `resinet_db.*`, and configure `MYSQL_HOST`, `MYSQL_PORT`, `MYSQL_USER`, `MYSQL_PASSWORD`, and `MYSQL_DATABASE` in backend environment variables.

---

## 4. Reproducibility & Retraining
To retrain PyTorch Deep Learning models (`ResNetTabularClassifier` and `TabularAutoencoder` on UNSW-NB15 and `ToN_IoT`):
```powershell
.\.venv\Scripts\python.exe -u src\pipelines\train_dl_models.py
```
