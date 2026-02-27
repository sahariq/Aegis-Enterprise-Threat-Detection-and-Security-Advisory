#!/bin/bash

# ============================================================================
# AEGIS IDS - WSL Startup Script
# ============================================================================
# This script starts the complete Aegis system on Windows Subsystem for Linux

set -e  # Exit on error

# Colors for output
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

echo -e "${BLUE}========================================"
echo "  AEGIS IDS - Complete System Startup"
echo "========================================${NC}"
echo ""

# Get script directory
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

# ============================================================================
# Dependency Checks
# ============================================================================
echo -e "${YELLOW}[Step 1/7] Checking dependencies...${NC}"

# Check Node.js
if ! command -v node &> /dev/null; then
    echo -e "${RED}ERROR: Node.js is not installed${NC}"
    echo "Install with: sudo apt update && sudo apt install nodejs npm"
    exit 1
fi
echo "✓ Node.js $(node --version) found"

# Check npm
if ! command -v npm &> /dev/null; then
    echo -e "${RED}ERROR: npm is not installed${NC}"
    exit 1
fi
echo "✓ npm $(npm --version) found"

# Check Python
if ! command -v python3 &> /dev/null; then
    echo -e "${RED}ERROR: Python 3 is not installed${NC}"
    echo "Install with: sudo apt update && sudo apt install python3 python3-pip python3-venv"
    exit 1
fi
echo "✓ Python $(python3 --version) found"

echo ""

# ============================================================================
# Environment Setup
# ============================================================================
echo -e "${YELLOW}[Step 2/7] Setting up environment...${NC}"

# Check if .env.local exists for backend_auth
if [ ! -f "backend_auth/.env.local" ]; then
    echo -e "${YELLOW}⚠️  No .env.local found for backend_auth${NC}"
    echo -e "   Creating from .env.example..."
    if [ -f "backend_auth/.env.example" ]; then
        cp backend_auth/.env.example backend_auth/.env.local
        echo -e "   ${BLUE}Note: Update backend_auth/.env.local with MongoDB credentials if needed${NC}"
        echo -e "   ${BLUE}Otherwise, fallback admin account will be used:${NC}"
        echo -e "   Email: admin@aegis.local"
        echo -e "   Password: admin123"
    fi
fi

echo ""

# ============================================================================
# Python Virtual Environment
# ============================================================================
echo -e "${YELLOW}[Step 3/7] Setting up Python environment...${NC}"

if [ ! -d "venv" ]; then
    echo "Creating virtual environment..."
    python3 -m venv venv
fi

echo "Activating virtual environment..."
source venv/bin/activate

# Install Python dependencies (show progress - ML packages are large)
if [ -f "requirements.txt" ]; then
    echo "Installing Python dependencies (this may take several minutes for ML packages)..."
    pip install --progress-bar on -r requirements.txt 2>&1 | tail -5
    echo "✓ Python dependencies installed"
fi

echo ""

# ============================================================================
# Node.js Dependencies
# ============================================================================
echo -e "${YELLOW}[Step 4/7] Installing Node.js dependencies...${NC}"

# Frontend dependencies
echo "Installing frontend dependencies..."
cd frontend_react
npm install 2>&1 | tail -3
cd ..
echo "✓ Frontend dependencies ready"

# Unified backend dependencies
echo "Installing unified backend dependencies..."
cd backend/unified
npm install 2>&1 | tail -3
cd ../..
echo "✓ Unified backend dependencies ready"

# Auth backend dependencies
echo "Installing auth backend dependencies..."
cd backend_auth
npm install 2>&1 | tail -3
cd ..
echo "✓ Auth backend dependencies ready"

echo ""

# ============================================================================
# Check Models
# ============================================================================
echo -e "${YELLOW}[Step 5/7] Checking ML models...${NC}"

if [ ! -d "artifacts" ] || [ -z "$(ls -A artifacts 2>/dev/null)" ]; then
    echo -e "${YELLOW}⚠️  Warning: ML models not found in artifacts/${NC}"
    echo "   The IDS may not function properly without trained models."
    echo "   Run training scripts if needed."
else
    echo "✓ ML models found"
fi

echo ""

# ============================================================================
# Start Services
# ============================================================================
echo -e "${YELLOW}[Step 6/7] Starting services...${NC}"

# Cleanup function
cleanup() {
    echo -e "\n${YELLOW}Shutting down services...${NC}"
    kill $(jobs -p) 2>/dev/null || true
    deactivate 2>/dev/null || true
    echo -e "${GREEN}All services stopped${NC}"
    exit 0
}

trap cleanup SIGINT SIGTERM EXIT

# Start Unified Backend (which starts auth and python backends)
echo "🚀 Starting Unified Backend (port 5000)..."
cd backend/unified
npm start &
UNIFIED_PID=$!
cd ../..
sleep 5

# Wait for backend to be ready
echo "Waiting for backend to be ready..."
for i in {1..30}; do
    if curl -s http://localhost:5000/health > /dev/null 2>&1; then
        echo "✓ Backend is ready"
        break
    fi
    if [ $i -eq 30 ]; then
        echo -e "${RED}ERROR: Backend failed to start${NC}"
        exit 1
    fi
    sleep 1
done

# Start Frontend
echo "🎨 Starting Frontend (port 5173)..."
cd frontend_react
npm run dev &
FRONTEND_PID=$!
cd ..
sleep 3

# Wait for frontend to be ready
echo "Waiting for frontend to be ready..."
for i in {1..30}; do
    if curl -s http://localhost:5173 > /dev/null 2>&1; then
        echo "✓ Frontend is ready"
        break
    fi
    if [ $i -eq 30 ]; then
        echo -e "${RED}WARNING: Frontend might not be ready${NC}"
    fi
    sleep 1
done

echo ""

# ============================================================================
# Success Message
# ============================================================================
echo -e "${GREEN}========================================"
echo "  ✅ AEGIS IDS Started Successfully!"
echo "========================================${NC}"
echo ""
echo -e "${BLUE}📍 Access Points:${NC}"
echo "   Frontend Dashboard:  http://localhost:5173"
echo "   Unified Backend:     http://localhost:5000"
echo "   Auth API:            http://localhost:5000/api/auth"
echo "   IDS API:             http://localhost:8000/api/detection"
echo "   Pentest API:         http://localhost:8000/api/pentest"
echo "   API Documentation:   http://localhost:8000/docs"
echo "   Health Check:        http://localhost:5000/health"
echo ""
echo -e "${BLUE}🔐 Default Login:${NC}"
echo "   Email:    admin@aegis.local"
echo "   Password: admin123"
echo ""
echo -e "${YELLOW}Press Ctrl+C to stop all services${NC}"
echo ""

# ============================================================================
# Monitor Services
# ============================================================================
echo -e "${YELLOW}[Step 7/7] Monitoring services...${NC}"
echo ""

# Monitor loop
while true; do
    sleep 5
    
    # Check if processes are still running
    if ! kill -0 $UNIFIED_PID 2>/dev/null; then
        echo -e "${RED}ERROR: Unified backend stopped unexpectedly${NC}"
        exit 1
    fi
    
    if ! kill -0 $FRONTEND_PID 2>/dev/null; then
        echo -e "${RED}ERROR: Frontend stopped unexpectedly${NC}"
        exit 1
    fi
done
