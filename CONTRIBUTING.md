# Contributing to Aegis

This document covers how to set up the project for development, the conventions used across the codebase, and how to submit changes.

---

## Development Setup

### Prerequisites

- Docker Desktop 24+ (required for running the full stack)
- Node.js 20+ (for frontend development)
- Python 3.10+ (for backend development)
- Git

### First-Time Setup

```bash
git clone https://github.com/Areej-zeb/Aegis-Enterprise-Threat-Detection-and-Security-Advisory.git
cd Aegis-Enterprise-Threat-Detection-and-Security-Advisory

# Create environment files
cp .env.example .env
cp backend/chatbot/.env.example backend/chatbot/.env

# Edit .env and backend/chatbot/.env with your values
# At minimum, set MONGO_URI (or use the default local MongoDB) and GEMINI_API_KEY
```

See `README.md` for full environment variable documentation.

---

## Running the Project

### Full Stack (Docker — recommended)

```bash
docker compose up --build -d
# Application available at http://localhost
```

### Backend Only (local development)

```bash
python -m venv venv
source venv/bin/activate   # or venv\Scripts\activate on Windows
pip install -r requirements.txt

export MODE=static
python -m uvicorn backend.ids.serve.app:app --host 0.0.0.0 --port 8000 --reload
```

### Frontend Only (local development)

```bash
cd frontend_react
npm install
npm run dev
# Available at http://localhost:5173
```

When running the frontend locally against a local backend, create `frontend_react/.env.local`:

```env
VITE_AEGIS_API_BASE_URL=http://localhost:8000
```

---

## Project Layout

The codebase is split into three main areas:

- `backend/ids/` — IDS engine, ML models, WebSocket streaming, SHAP explainability
- `backend/pentest/` — Nmap scanner, CVE matching, firewall policy generation, LLM advisor
- `backend/chatbot/` — Security advisory chatbot, intent detection, Gemini integration
- `frontend_react/src/` — React dashboard, all pages and components

---

## Code Conventions

### Python

- Follow PEP 8
- Use type hints on function signatures
- Log with the module-level logger (`logger = logging.getLogger(__name__)`)
- Never commit secrets or API keys — use environment variables loaded via `python-dotenv`
- Pinned versions in `requirements.txt` (`scikit-learn==1.4.2`) must not be changed without retraining models

### TypeScript / React

- Functional components only — no class components
- Use the existing context providers for shared state (`ChatContext`, `LiveDetectionContext`, `IDSStreamContext`)
- Time display: always use `formatPKT()` from `src/utils/time.ts` — all times are shown in Pakistan Standard Time
- API calls go through `src/api/aegisClient.ts` or `src/api/detectionClient.ts`

### Commit Messages

Use conventional commits:

```
feat: add new feature
fix: fix a bug
chore: maintenance, dependency updates
docs: documentation changes
refactor: code restructuring without behavior change
```

---

## Environment Files

The following `.env` files are required and are excluded from version control:

| File                        | Template                         | Purpose                          |
|-----------------------------|----------------------------------|----------------------------------|
| `.env`                      | `.env.example`                   | Root config for all Docker services |
| `backend/chatbot/.env`      | `backend/chatbot/.env.example`   | LLM provider keys for chatbot    |

If you add a new environment variable:

1. Add it to the relevant `.env.example` with a placeholder value
2. Document it in `README.md` under Environment Configuration
3. Never commit the actual `.env` file

---

## Adding a New ML Model

1. Train and serialize the model to `artifacts/<ModelName>/`
2. Add a loader in `backend/ids/serve/detection_service.py` following the pattern of existing models
3. Add the attack classes to the detection index
4. Update the frontend dropdown in `frontend_react/src/pages/MLDetectionPage.jsx`
5. Add SHAP example data to `seed/shap_<model>_example.json`

---

## Adding a New Chatbot Intent

The chatbot intent system is in `backend/chatbot/advisor.py`:

1. Add a regex pattern to `_intent()` for the new intent type
2. Add a response branch to `_fallback_response()` for when the LLM is unavailable
3. Update the LLM prompt in `_llm_response()` if the intent needs special handling

---

## Submitting Changes

1. Create a feature branch from `main`: `git checkout -b feature/your-feature`
2. Make your changes and test locally
3. Run a build check: `npm run build` in `frontend_react/`
4. Commit with a descriptive message
5. Push and open a pull request against `main`

---

## Known Issues

- `sentence-transformers` on Windows requires `tf-keras` due to a Keras 3 compatibility issue. The RAG engine falls back gracefully if it fails to import.
- The Nmap scanner requires Docker to be running and the `aegis-nmap-scanner` image to be built. This happens automatically via `docker-compose.yml`.
- Gemini free tier has rate limits (15 req/min for some models). The chatbot retries automatically with backoff.
