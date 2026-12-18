#!/usr/bin/env bash
# Start the Aegis backend and frontend for local use. Ctrl+C stops both.
set -euo pipefail
cd "$(dirname "$0")"

if [ ! -x venv/bin/python ]; then
    echo "Creating the Python environment. The first run downloads several GB..."
    python3 -m venv venv
fi
venv/bin/python -m pip install -q -r requirements.txt
npm --prefix frontend_react install --no-audit --no-fund

venv/bin/python -m uvicorn backend.ids.serve.app:app --host 127.0.0.1 --port 8000 &
backend=$!
trap 'kill "$backend" 2>/dev/null || true' EXIT

echo "Aegis is starting at http://localhost:5173 (the models take up to a minute to load)"
npm --prefix frontend_react run dev
