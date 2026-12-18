# Aegis — Enterprise Threat Detection and Security Advisory

Aegis is a full-stack network security platform built for real-time intrusion detection, vulnerability assessment, and AI-powered security advisory. It combines trained machine learning models with an interactive dashboard, a conversational security assistant, and an integrated penetration testing module.

This project was developed as a final-year thesis at the National University of Computer and Emerging Sciences (NUCES), Islamabad.

---

## Table of Contents

- [Overview](#overview)
- [Architecture](#architecture)
- [Modules](#modules)
- [Getting Started](#getting-started)
- [Environment Configuration](#environment-configuration)
- [Running with Docker](#running-with-docker)
- [Running Locally (Development)](#running-locally-development)
- [Project Structure](#project-structure)
- [ML Models](#ml-models)
- [API Reference](#api-reference)
- [Contributing](#contributing)

---

## Overview

Aegis operates across three primary modules:

**Module 1 — IDS (Intrusion Detection System)**
Real-time network traffic classification using three trained ML models: XGBoost for SYN flood detection, a Stacked Random Forest for DNS-over-HTTPS tunnel detection, and a two-stage Kitsune model for ARP MitM, OS fingerprint scanning, and SSL renegotiation attacks. Alerts stream via WebSocket with SHAP-based explainability.

**Module 2 — Pentest Scanner**
On-demand vulnerability scanning using Nmap inside a Docker container. Discovered services are matched against the CISA Known Exploited Vulnerabilities (KEV) catalog and NVD data. A correlation engine cross-references scan results with live IDS alerts to escalate severity when an attack targets a known-vulnerable port.

**Module 3 — Security Advisory Chatbot**
A conversational assistant backed by Gemini AI (or Ollama for local inference). Accepts IDS alert logs, pentest results, and general security questions. Provides intent-aware responses: remediation steps, MITRE ATT&CK mappings, impact analysis, and next-step guidance.

---

## Architecture

```
Browser (React + Vite)
        |
    Nginx :80
        |
   FastAPI :8000  <--  SQLite (accounts)
        |
   +---------+-----------+
   |         |           |
  IDS     Pentest    Chatbot
 Engine   Scanner    (Gemini)
   |         |
 ML Models  Nmap
 (joblib)  (Docker)
```

All services run as Docker containers orchestrated by `docker-compose.yml`. The frontend is served by Nginx which proxies `/api/` and `/ws/` to the FastAPI backend. The backend also handles login.

---

## Modules

### IDS Engine

- Three trained models: Syn (XGBoost), DoH (Stacked RF), Kitsune (Binary + Multiclass)
- WebSocket stream at `/ws/detection/live`
- SHAP explainability via `/api/explainability/{detection_id}`
- Correlation engine escalates alerts when target host has known vulnerabilities
- Firewall integration (dry-run by default, enforce mode available)

### Pentest Scanner

- Nmap runs without root; scans are limited to 256 addresses and two at a time
- Scan modes: quick (top 100 ports), full (all ports + service detection), stealth (low-profile SYN)
- Vulnerability matching against local CVE database (CISA KEV + NVD)
- Phase 4: Dynamic firewall policy generation for vulnerable ports
- Phase 5: LLM-powered CVE explanation via `/api/pentest/advisor/explain`

### Security Chatbot

- Backed by Gemini 2.5 Flash (configurable — also supports Groq, OpenAI, Ollama)
- Parses IDS alert log lines directly from clipboard paste
- Intent detection handles: explain, remediate, impact, next steps, MITRE, pentest results, greetings
- Multi-session chat with localStorage persistence
- Floating chat bubble available on all pages

---

## Getting Started

### Prerequisites

| Requirement | Version  | Notes                                      |
|-------------|----------|--------------------------------------------|
| Docker      | 24+      | Required for all services                  |
| Docker Compose | v2+   | Included with Docker Desktop               |
| Node.js     | 20+      | Only needed for local frontend development |
| Python      | 3.12     | Only needed for local backend development  |

---

## Environment Configuration

Aegis runs without any configuration. To change the defaults, copy the template and edit it:

```bash
cp .env.example .env
```

| Variable | Default | Purpose |
|----------|---------|---------|
| `MODE` | `static` | Alert source: `static`, `demo` or `live` |
| `JWT_SECRET` | generated | Signs login sessions (32+ random characters) |
| `AEGIS_ALLOW_SIGNUP` | `false` | Allow sign-ups after the first account |
| `AEGIS_BIND` | `127.0.0.1` | Address Docker publishes the app on |
| `AEGIS_DATA_DIR` | `data/` | Where accounts and runtime state are stored |

The same file works with and without Docker.

### Accounts

The first person to sign up owns the installation; after that, sign-up closes unless
`AEGIS_ALLOW_SIGNUP=true`. Accounts are stored in `data/aegis.db` (the `aegis-data` volume in
Docker). Every API route and WebSocket needs a login except `/` and `/api/health`.

Aegis serves plain HTTP. Before opening it to a network with `AEGIS_BIND`, put it behind a proxy that
adds HTTPS.

To reset a forgotten password (this also logs out every session):

```bash
python -m backend.auth reset-password you@example.com
# In Docker: docker compose exec backend python -m backend.auth reset-password you@example.com
```

### AI answers

Set `LLM_PROVIDER` and the matching API key in `.env`. Gemini has a free tier:
https://aistudio.google.com/app/apikey

Without a provider, the chatbot uses built-in answers. The system falls back through providers in order: Gemini → Groq → OpenAI → Ollama.

The knowledge base starts with a few security notes. To add the MITRE ATT&CK techniques:

```bash
docker compose exec backend python -m backend.chatbot.ingest
```

---

## Running with Docker

This is the recommended way to run the full system.

```bash
# 1. Clone the repository
git clone https://github.com/sahariq/Aegis-Enterprise-Threat-Detection-and-Security-Advisory.git
cd Aegis-Enterprise-Threat-Detection-and-Security-Advisory

# 2. Optional: create and edit .env (see Environment Configuration above)
cp .env.example .env

# 3. Build and start all services
docker compose up --build -d

# 4. Wait for all containers to become healthy (~60 seconds)
docker ps

# 5. Open the application
# http://localhost  (create your account on first visit)
```

To stop:

```bash
docker compose down
```

To rebuild after code changes:

```bash
docker compose build --no-cache frontend
docker compose up -d frontend
```

### Default Access

| Service        | URL                          |
|----------------|------------------------------|
| Frontend       | http://localhost             |
| Backend API    | http://localhost:8000        |
| API Docs       | http://localhost:8000/docs   |

---

## Running Locally (Development)

For active development without Docker:

### Backend

```bash
# Use Python 3.12. `START_AEGIS.bat` (Windows) or `start-aegis.sh` does all of this for you.
# Create and activate virtual environment
python -m venv venv
venv\Scripts\activate        # Windows
source venv/bin/activate     # Linux/macOS

# Install dependencies
pip install -r requirements.txt

# Set environment
set MODE=static              # Windows
export MODE=static           # Linux/macOS

# Start backend
python -m uvicorn backend.ids.serve.app:app --host 127.0.0.1 --port 8000 --reload
```

### Frontend

```bash
cd frontend_react
npm install
npm run dev
# Runs at http://localhost:5173
```

The Vite dev server forwards `/api` and `/ws` to `http://localhost:8000`.

### Tests

```bash
pip install -r requirements-dev.txt
python -m pytest backend
```

---

## Project Structure

```
AegisIDS/
├── backend/
│   ├── container.py        # Creates and connects every service
│   ├── auth.py             # Accounts, sessions and access control
│   ├── core/               # Paths, logging, firewall modes
│   ├── llm/                # AI providers and the fallback chain
│   ├── chatbot/            # Module 3: Security advisory chatbot
│   │   ├── api.py          # Chatbot endpoints
│   │   ├── conversation.py # Sessions and follow-up questions
│   │   ├── advisor.py      # Builds the prompt and the advice
│   │   ├── intents.py      # What the user is asking for
│   │   ├── responses.py    # Built-in answer for each intent
│   │   ├── threat_catalog.py # Known threats and their mitigations
│   │   └── rag_engine.py   # RAG pipeline (requires sentence-transformers)
│   ├── ids/
│   │   ├── serve/          # FastAPI application, one router per topic
│   │   ├── detection/      # Attack profiles, classifiers, detection service
│   │   ├── alerts/         # Alert sources and the block list
│   │   ├── analytics/      # Alert history and reports
│   │   ├── engine/         # IDS + Pentest correlation
│   │   └── models/         # Model training and wrappers
│   ├── pentest/
│   │   ├── api.py          # Pentest endpoints (scan, firewall, advisor)
│   │   ├── scan_service.py # Runs a scan from start to finish
│   │   ├── scanner_engine.py # Nmap runner
│   │   ├── matcher.py      # CVE vulnerability matching
│   │   ├── parsers.py      # Nmap XML parser
│   │   └── vuln_data/      # CVE database and update pipeline
│   └── tests/              # Tests for every module
├── frontend_react/
│   ├── src/
│   │   ├── features/       # One folder per module
│   │   ├── ui/             # Shell and shared pieces
│   │   ├── styles/         # Design tokens and base styles
│   │   ├── context/        # Global state (chat, IDS stream, live detections)
│   │   ├── hooks/          # Custom React hooks
│   │   ├── api/            # API client functions
│   │   └── lib/            # Formatting, attack names, preferences
│   └── nginx.conf          # Production Nginx config
├── artifacts/              # Trained model files (.joblib)
│   ├── Syn/                # XGBoost SYN flood model
│   ├── DoH/                # Stacked RF DoH model
│   └── Kitsune/            # Two-stage Kitsune model
├── seed/                   # Demo data and SHAP example files
├── evaluation/             # Model evaluation scripts (3 phases)
├── datasets/               # Processed training datasets
├── docker-compose.yml      # Production Docker Compose
├── docs/                   # IDS metrics and pentest module notes
├── docker-compose.dev.yml  # Hot-reload overrides
├── Dockerfile.backend      # Backend container build
├── .env.example            # Root environment template
├── requirements.txt        # Python packages needed to run
└── requirements-dev.txt    # Plus tests, training and evaluation
```

---

## ML Models

Three models are loaded at startup from `artifacts/`:

| Model    | Type                      | Classes                                          | Dataset  |
|----------|---------------------------|--------------------------------------------------|----------|
| Syn      | XGBoost                   | BENIGN, DDoS_SYN                                 | CIC-IDS  |
| DoH      | Stacked Random Forest     | Benign-DoH, Malicious-DoH, NonDoH                | CIC-DoH  |
| Kitsune  | Binary + Multiclass (2-stage) | ARP_MitM, OS_Scan, SSL_Renegotiation         | Kitsune  |

Models are loaded from `.joblib` files. If a model file is missing, the service starts without it and logs a warning. The detection service generates predictions from pre-cached batches for performance.

---

## API Reference

Full interactive documentation is available at `http://localhost:8000/docs` when the backend is running.

Key endpoints:

| Method | Endpoint                          | Description                              |
|--------|-----------------------------------|------------------------------------------|
| GET    | /api/health                       | Health check                             |
| GET    | /api/detection/live               | Fetch recent ML detections               |
| GET    | /api/detection/metrics            | Model performance metrics                |
| GET    | /api/explainability/{id}          | SHAP feature contributions for alert     |
| POST   | /api/pentest/scan                 | Trigger a new Nmap scan                  |
| GET    | /api/pentest/results/{id}         | Get scan results with CVEs               |
| GET    | /api/pentest/history              | List all scans                           |
| POST   | /api/pentest/advisor/explain      | LLM explanation for a CVE               |
| POST   | /api/pentest/firewall/auto-block/{id} | Generate block rules for vulnerable ports |
| POST   | /api/chatbot/sessions             | Create a chat session                    |
| POST   | /api/chatbot/query                | Send a message to the advisor            |
| WS     | /ws/detection/live                | WebSocket stream for live detections     |

---

## Contributing

### Setting Up for Development

1. Fork the repository and clone your fork
2. Create environment files as described in [Environment Configuration](#environment-configuration)
3. Install dependencies for the service you are working on
4. Create a feature branch: `git checkout -b feature/your-feature-name`
5. Make your changes and test locally
6. Submit a pull request against `main`

### Code Style

- Python: follow PEP 8, use type hints where practical
- TypeScript/React: functional components, no class components
- Commit messages: use conventional commits (`feat:`, `fix:`, `chore:`, `docs:`)

### Environment Files

Never commit `.env` files. The `.gitignore` excludes them. If you need to add a new environment variable, add it to the relevant `.env.example` file with a placeholder value and document it in this README.

### Adding a New LLM Provider

The chatbot and the scan advisor share the providers in `backend/llm/providers.py`. To add a new provider:

1. Add a class with a `name` and an async `complete(prompt)` method
2. Add it to `configured_providers()`
3. Add the API key variable to `.env.example`
4. Document it in the Environment Configuration section above

---

## License

MIT License. See `LICENSE` for details.


