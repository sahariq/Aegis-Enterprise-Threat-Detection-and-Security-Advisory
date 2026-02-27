#!/bin/bash
# Start Aegis backend services
PROJECT_DIR="/mnt/c/Users/Mustafa/Desktop/Aegis-Enterprise-Threat-Detection-and-Security-Advisory"

# Activate Python venv
export VIRTUAL_ENV="$PROJECT_DIR/venv"
export PATH="$VIRTUAL_ENV/bin:$PATH"

# Start unified backend
cd "$PROJECT_DIR/backend/unified"
exec node server.js
