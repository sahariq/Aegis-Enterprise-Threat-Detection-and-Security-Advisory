# Contributing to Aegis

This document covers how to set up the project for development, the conventions used across the codebase, and how to submit changes.

---

## Development Setup

### Prerequisites

- Docker Desktop 24+ (required for running the full stack)
- Node.js 20+ (for frontend development)
- Python 3.12 (for backend development)
- Git

### First-Time Setup

```bash
git clone https://github.com/sahariq/Aegis-Enterprise-Threat-Detection-and-Security-Advisory.git
cd Aegis-Enterprise-Threat-Detection-and-Security-Advisory

# Optional: create .env and edit it
cp .env.example .env
# Set GEMINI_API_KEY for AI-written chatbot answers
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
pip install -r requirements-dev.txt

export MODE=static
python -m uvicorn backend.ids.serve.app:app --host 127.0.0.1 --port 8000 --reload
```

### Frontend Only (local development)

```bash
cd frontend_react
npm install
npm run dev
# Available at http://localhost:5173
```

The dev server forwards `/api` and `/ws` to `http://localhost:8000`.

---

## Project Layout

The main areas are:

- `backend/auth.py` — accounts and access control; new routes need a login unless listed in `PUBLIC_PATHS`
- `backend/container.py` — creates and connects every service; routes receive them with `Depends`
- `backend/core/`, `backend/llm/` — paths, logging, firewall modes and AI providers shared by all modules
- `backend/ids/` — IDS engine, ML models, WebSocket streaming, SHAP explainability
- `backend/pentest/` — Nmap scanner, CVE matching, firewall policy generation, LLM advisor
- `backend/chatbot/` — Security advisory chatbot, intent detection, built-in answers
- `frontend_react/src/` — React dashboard, all pages and components

---

## Code Conventions

### Python

- Follow PEP 8
- Use type hints on function signatures
- Log with the module-level logger (`logger = logging.getLogger(__name__)`)
- Never commit secrets or API keys — use environment variables loaded via `python-dotenv`
- Pinned versions in `requirements.txt` (`scikit-learn==1.7.2`) must not be changed without retraining models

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

Settings live in an optional `.env`, copied from `.env.example` and excluded from version control.

If you add a new environment variable:

1. Add it to `.env.example` with a placeholder value
2. Document it in `README.md` under Environment Configuration
3. Never commit the actual `.env` file

---

## Adding a New ML Model

1. Train and serialize the model to `artifacts/<ModelName>/`
2. Add an `AttackProfile` to `backend/ids/detection/profiles.py`
3. If the model has a new output format, add a classifier to `backend/ids/detection/classifiers.py`
4. Update the frontend dropdown in `frontend_react/src/pages/MLDetectionPage.jsx`
5. Add SHAP example data to `seed/shap_<model>_example.json` and list it in `backend/ids/detection/explanations.py`

---

## Adding a New Chatbot Intent

1. Add the intent and its pattern to `backend/chatbot/intents.py`
2. Add a responder to `backend/chatbot/responses.py` for when no AI provider is available
3. Add an instruction to `_INSTRUCTIONS` in `backend/chatbot/advisor.py` if the prompt needs special handling

---

## Submitting Changes

1. Create a feature branch from `main`: `git checkout -b feature/your-feature`
2. Make your changes and test locally
3. Run `python -m pytest backend`, and `npm run build` in `frontend_react/`
4. Commit with a descriptive message
5. Push and open a pull request against `main`

---

## Known Issues

- `sentence-transformers` on Windows requires `tf-keras` due to a Keras 3 compatibility issue. The RAG engine falls back gracefully if it fails to import.
- The Nmap scanner needs `nmap` on the PATH. The Docker image includes it. Inside Docker, `localhost` is the container: use `host.docker.internal` to scan this machine.
- Gemini free tier has rate limits (15 req/min for some models). The chatbot retries automatically with backoff.
