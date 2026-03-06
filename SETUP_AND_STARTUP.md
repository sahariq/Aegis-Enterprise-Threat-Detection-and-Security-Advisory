# Aegis IDS — Setup & Startup Instructions

## Prerequisites

| Tool              | Version | Check               |
| ----------------- | ------- | ------------------- |
| **WSL2** (Ubuntu) | 20.04+  | `wsl --version`     |
| **Node.js**       | v18+    | `node --version`    |
| **npm**           | v8+     | `npm --version`     |
| **Python**        | 3.10+   | `python3 --version` |
| **pip**           | 22+     | `pip3 --version`    |
| **Git**           | any     | `git --version`     |

---

## 1. First-Time Setup

### 1.1 Clone the Repository

```bash
git clone https://github.com/<your-org>/Aegis-Enterprise-Threat-Detection-and-Security-Advisory.git
cd Aegis-Enterprise-Threat-Detection-and-Security-Advisory
```

### 1.2 Extract Datasets

The ML models need test datasets to generate predictions. Extract them:

```bash
cd datasets
unzip processed.zip -d processed
cd ..
```

You should now have:

```
datasets/processed/Syn/test.parquet          (538K samples)
datasets/processed/mitm_arp/test.parquet     (10K samples)
datasets/processed/DoH/test.parquet          (DoH detection samples)
```

### 1.3 Python Virtual Environment & Dependencies

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

This installs: FastAPI, uvicorn, scikit-learn, xgboost, shap, pandas, numpy, joblib, etc.

### 1.4 Node.js Dependencies

Install for all three Node.js components:

```bash
# Unified backend proxy
cd backend/unified && npm install && cd ../..

# Auth backend
cd backend_auth && npm install && cd ..

# React frontend
cd frontend_react && npm install && cd ..
```

### 1.5 MongoDB Credentials (Optional)

If you have a MongoDB Atlas instance:

```bash
cp backend_auth/.env.example backend_auth/.env.local
```

Edit `backend_auth/.env.local` with your credentials:

```env
MONGO_URI=mongodb+srv://<user>:<pass>@<cluster>.mongodb.net/aegis
JWT_SECRET=your-secure-secret
```

If you skip this, the system falls back to a hardcoded admin account:

- **Email**: `admin@aegis.local`
- **Password**: `admin123`

---

## 2. Starting the Project

### Option A: Quick Start (Two Terminals)

**Terminal 1 — Backend** (starts all 3 backend services):

```bash
# From project root, inside WSL
source venv/bin/activate
cd backend/unified
node server.js
```

This automatically spawns:

- **Unified Proxy** on port 5000
- **Auth Backend** on port 5001
- **Python IDS/FastAPI** on port 8000

**Terminal 2 — Frontend**:

```bash
cd frontend_react
npx vite --host
```

Frontend runs on **http://localhost:5173**

### Option B: Using Helper Scripts

```bash
# Terminal 1 — Backend
bash _start_backend.sh

# Terminal 2 — Frontend
bash _start_frontend.sh
```

### Option C: From Windows (WSL Launcher)

Double-click `START_AEGIS_WSL.bat` or run:

```powershell
wsl bash /mnt/c/<path-to-project>/_start_backend.sh
# In another terminal:
wsl bash /mnt/c/<path-to-project>/_start_frontend.sh
```

---

## 3. Verifying Everything Works

### 3.1 Health Check

```bash
curl http://localhost:5000/health
```

Expected:

```json
{
  "status": "ok",
  "message": "Unified Aegis backend is running",
  "services": {
    "auth": "running (port 5001)",
    "ids": "running (port 8000)",
    "pentest": "running (port 8000)"
  }
}
```

### 3.2 Model & Dataset Status

```bash
curl http://localhost:8000/api/detection/info
```

Expected: `models_loaded: 3`, `datasets_loaded: 3`

### 3.3 Live Detections

```bash
curl http://localhost:8000/api/detection/live?n=5
```

Should return 5 ML predictions with attack types, confidence scores, and severity levels.

### 3.4 Login Test

```bash
curl -X POST http://localhost:5000/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email":"admin@aegis.local","password":"admin123"}'
```

Expected: `{"message":"Login successful (fallback account)","token":"eyJ...","user":{...}}`

### 3.5 Open the Dashboard

Navigate to **http://localhost:5173** in your browser.

- Log in with `admin@aegis.local` / `admin123`
- Dashboard should show: Active Alerts, Total Detections, Model Health, Threats Detected chart, Risk Score

---

## 4. Port Reference

| Service                 | Port | Description                                 |
| ----------------------- | ---- | ------------------------------------------- |
| React Frontend (Vite)   | 5173 | Dashboard UI                                |
| Unified Proxy (Express) | 5000 | Routes all `/api/*` requests                |
| Auth Backend (Node.js)  | 5001 | JWT authentication, user management         |
| IDS API (FastAPI)       | 8000 | ML predictions, pentest, alerts, evaluation |

---

## 5. Troubleshooting

### Backend won't start

- Ensure Python venv is activated: `source venv/bin/activate`
- Check if ports are in use: `lsof -i :5000 -i :5001 -i :8000`
- Kill stale processes: `killall node python3`

### Dashboard shows "Connect the IDS API"

- Datasets not extracted. Run: `cd datasets && unzip processed.zip -d processed`
- Restart the backend after extracting datasets

### Login stuck at "Signing in..."

- Backend not running. Check `curl http://localhost:5000/health`
- If restarted backend, wait 10-15 seconds for all services to initialize

### Model loading warnings

- XGBoost version warnings are non-critical — models still load and work
- Pydantic `schema_extra` warnings are cosmetic — no impact

### WSL-specific: slow pip install

- Installing on `/mnt/c/` (Windows filesystem) is slow. This is a known WSL limitation.
- Alternative: Clone the repo inside WSL native filesystem (`~/projects/`) for faster I/O

---

## 6. Running Evaluation

The project includes a 3-phase evaluation framework:

```bash
source venv/bin/activate

# Phase 1: Dataset-level ML metrics (accuracy, F1, confusion matrix, ROC-AUC)
python3 -m evaluation.phase1_dataset_evaluation --attack_type Syn

# Phase 2: Scenario-based testing (baseline, pure attack, mixed, stealth)
python3 -m evaluation.phase2_scenario_evaluation --attack_type Syn

# Phase 3: System-level batch processing
curl http://localhost:8000/api/evaluation/phase3/batch

# Run all phases
python3 -m evaluation.run_all_phases

# Evaluation summary
curl http://localhost:8000/api/evaluation/summary
```

---

## 7. Docker Deployment (Alternative)

See [DOCKER_DEPLOYMENT.md](DOCKER_DEPLOYMENT.md) for containerized deployment with `docker-compose`.

```bash
docker-compose up --build
```
