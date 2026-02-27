#!/bin/bash
# Start Aegis frontend
PROJECT_DIR="/mnt/c/Users/Mustafa/Desktop/Aegis-Enterprise-Threat-Detection-and-Security-Advisory"
cd "$PROJECT_DIR/frontend_react"
exec npx vite --host
