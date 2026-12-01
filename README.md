# CyberNeural IDS — AI-Powered Network Intrusion Detection & Threat Intelligence Platform

A full-stack Intrusion Detection System (IDS) built with **React + Tailwind CSS + Recharts**, **Python Flask REST API**, **SQLAlchemy (SQLite / PostgreSQL)**, and a **TensorFlow/Keras CNN-LSTM Autoencoder** for network anomaly detection and attack intelligence.

> **Operational Scope:** CyberNeural IDS analyzes uploaded network-flow datasets (`CSV`, `ARFF`, `Parquet`, `TXT`) and safe demonstration samples. Live packet capture is only available as an optional Scapy integration (`backend/app/services/capture_service.py`) and is explicitly reported as inactive when analyzing offline datasets.

---

## Architecture & Directory Map

```text
CyberNeural-IDS-main/
├── frontend/                     # React + Vite + Tailwind CSS + Recharts SPA
│   └── src/
│       ├── components/           # Layout, Navigation, Severity & Status badges
│       ├── context/              # AuthContext (session, RBAC, CSRF, alert counter)
│       ├── lib/                  # Fetch API client with CSRF token headers
│       └── pages/                # Dashboard, Monitoring, Threats, Alerts, Analytics, Reports, Admin, Settings
├── backend/
│   ├── app/
│   │   ├── routes/               # auth_routes, detection_routes, analytics_routes, report_routes
│   │   ├── models/               # SQLAlchemy schema (Users, Roles, Datasets, Scans, Detections, Alerts, Reports, Models, LoginActivity, AuditLog)
│   │   ├── services/             # Optional Scapy capture status wrapper
│   │   ├── authentication/       # Password hashing, CSRF validation, RBAC, reset tokens, audit logger
│   │   ├── detection/            # Dataset validator, CNN-LSTM inference orchestrator, alert generator
│   │   ├── analytics/            # Real DB-backed KPIs, trends, IP/protocol & model performance analytics
│   │   ├── reports/              # ReportLab PDF reports, CSV exports, historical scan comparison
│   │   └── admin/                # Admin-protected user/role/dataset/model/audit/health routes
│   ├── ml/
│   │   ├── preprocessing/        # Multi-format loader (CSV/ARFF/Parquet/NSL-KDD), cleaners, train-only scalers, sequence reshaper
│   │   ├── training/             # CNN-LSTM Autoencoder architecture, benign-only training, validation threshold calibration
│   │   ├── evaluation/           # Accuracy, Precision, Recall, F1, ROC-AUC, Confusion Matrix, MSE histogram & scoring
│   │   └── saved_models/         # Versioned saved models (v1.0.0 pre-trained on NSL-KDD)
│   ├── datasets/                 # Safe demonstration datasets (sample_traffic.csv, nsl_kdd_sample_200.csv)
│   ├── tests/                    # Pytest integration suite
│   ├── config.py
│   ├── requirements.txt
│   └── run.py
├── .env.example
└── README.md
```

---

## CNN-LSTM Autoencoder Pipeline & Measured Performance (`v1.0.0`)

1. **Ingestion & Cleanup:** Deduplicates rows, replaces `±inf`, strips capture identifiers, handles `CSV` (`UTF-8` / `latin-1`), `Weka ARFF`, `Parquet`, and headerless `NSL-KDD` files.
2. **Train-Only Preprocessing:** Stratified 70/15/15 split; median/mode imputation, `StandardScaler`, and `OneHotEncoder` fitted strictly on training data.
3. **Sequence Shaping & CNN-LSTM Autoencoder:** Reshapes encoded flow vectors into `(8, step_dim)` sequences and trains a `Conv1D → MaxPooling1D → Conv1D → LSTM(32) → RepeatVector → LSTM(32) → Conv1D → TimeDistributed(Dense)` Autoencoder exclusively on **Normal** traffic.
4. **Threshold Calibration & Classification:** Computes per-flow reconstruction MSE, calibrates the anomaly threshold on validation flows, and cleanly distinguishes **Anomaly Detection** (MSE threshold exceedance) from **Confirmed Attack Category** identification.

**Held-Out Test Results (`v1.0.0` on 14,954 test flows):**
- **Accuracy:** `92.76%` (`0.9276`)
- **Precision:** `93.51%` (`0.9351`)
- **Recall:** `91.38%` (`0.9138`)
- **F1-Score:** `92.43%` (`0.9243`)
- **ROC-AUC:** `0.9724`
- **Auxiliary Attack Category Accuracy:** `99.26%`

---

## Quick Setup & Running Locally

### 1. Environment Configuration
Copy `.env.example` to `backend/.env` and set strong unique values for `SECRET_KEY`, `ADMIN_PASSWORD`, and `ANALYST_PASSWORD` (and `DATABASE_URL` if using PostgreSQL). Keep `FLASK_ENV=production`, `FLASK_DEBUG=false`, and `ENABLE_DEV_RESET_PREVIEW=false` in production.

### 2. Install & Initialize Backend
```powershell
cd CyberNeural-IDS-main
.\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
.\.venv\Scripts\python.exe backend\run.py
```
`backend/run.py` automatically creates all SQLite/PostgreSQL tables, seeds `admin` & `user` roles, creates initial bootstrap accounts from `backend/.env` (or generates random one-time passwords if unset), and registers `v1.0.0` from `backend/ml/saved_models/`. Never hardcode credentials in frontend source code or commit `backend/.env` or `backend/.secret_key` to Git.

### 3. Build or Run React Frontend
```powershell
cd frontend
npm install
npm run build      # Built assets are served directly by Flask on http://127.0.0.1:5001
# OR run dev server with hot reload on http://127.0.0.1:5173:
npm run dev
```

---

## REST API Overview

- **Auth & Profile (`/api/auth/*`):** `GET /csrf-token`, `POST /register`, `POST /login`, `POST /logout`, `GET /me`, `PUT /profile`, `POST /change-password`, `POST /forgot-password`, `POST /reset-password`, `GET /login-history`
- **Monitoring, Threats & Alerts (`/api/*`):** `GET /monitoring/status`, `GET /monitoring/datasets`, `POST /monitoring/upload`, `POST /monitoring/analyze`, `GET /threats`, `GET /alerts`, `PATCH /alerts/<id>/resolve`, `POST /alerts/resolve-all`
- **Dashboard & Analytics (`/api/*`):** `GET /dashboard/overview`, `GET /analytics`
- **Reports (`/api/reports/*`):** `GET /`, `POST /generate`, `GET /<id>/download` (PDF), `GET /export/csv`, `GET /export/model-evaluation`, `GET /compare`
- **Admin (`/api/admin/*`, Admin RBAC):** `GET/PATCH /users`, `GET /login-history`, `GET /audit-logs`, `GET/DELETE /datasets`, `GET /models`, `POST /models/<id>/activate`, `POST /models/train`, `GET /health`

---

## Automated Testing

Run the backend integration suite (authentication, CSRF, RBAC, upload validation, CNN-LSTM inference, alerts, PDF/CSV exports, scan comparison):

```powershell
.\.venv\Scripts\python.exe -m pytest backend\tests -v
```
