# AEGIS IDS - WSL Setup Guide

## Quick Start (WSL)

### Prerequisites

1. **Windows Subsystem for Linux (WSL 2)** installed
2. **Ubuntu** or another Linux distribution installed in WSL
3. **Node.js** and **npm** in WSL
4. **Python 3.8+** in WSL

### Installation Steps

#### 1. Install WSL (if not already installed)

```powershell
# Run in PowerShell as Administrator
wsl --install
```

Restart your computer after installation.

#### 2. Install Dependencies in WSL

```bash
# Open WSL terminal and run:
sudo apt update
sudo apt install nodejs npm python3 python3-pip python3-venv -y
```

#### 3. Configure MongoDB (Optional)

If you want to use MongoDB instead of the fallback admin account:

1. Copy the environment template:

   ```bash
   cp backend_auth/.env.example backend_auth/.env.local
   ```

2. Edit `backend_auth/.env.local` and add your MongoDB credentials:
   ```env
   MONGO_URI=mongodb+srv://username:password@cluster.mongodb.net/aegis?retryWrites=true&w=majority
   JWT_SECRET=your-secure-secret
   ```

If you **don't** configure MongoDB, the system will use the fallback admin account:

- **Email:** `admin@aegis.local`
- **Password:** `admin123`

#### 4. Start Aegis IDS

**Option A: From Windows (Recommended)**

```cmd
START_AEGIS_WSL.bat
```

**Option B: From WSL Terminal**

```bash
chmod +x start-aegis-wsl.sh
./start-aegis-wsl.sh
```

### Access Points

Once started, access the system at:

- **Frontend Dashboard:** http://localhost:5173
- **Backend API:** http://localhost:5000
- **API Documentation:** http://localhost:8000/docs

### Default Login

- **Email:** admin@aegis.local
- **Password:** admin123

### Stopping the System

Press `Ctrl+C` in the terminal where the script is running.

## Privacy & Security Notes

### MongoDB Credentials

- The `.env` file in `backend_auth/` **does NOT** contain real credentials (for privacy)
- Real credentials should be stored in `backend_auth/.env.local` (which is git-ignored)
- The system works without MongoDB using a hardcoded fallback admin account

### Fallback Mode

When MongoDB is unavailable or not configured:

- The system automatically enables fallback mode
- Only the hardcoded admin account (`admin@aegis.local / admin123`) can log in
- This allows testing and development without a database

## Troubleshooting

### "WSL is not installed"

Install WSL using PowerShell as Administrator:

```powershell
wsl --install
```

### "Node.js is not installed"

Install in WSL:

```bash
sudo apt update
sudo apt install nodejs npm -y
```

### "Python is not installed"

Install in WSL:

```bash
sudo apt update
sudo apt install python3 python3-pip python3-venv -y
```

### "ML models not found"

The system will still run but detection features may be limited. Train models if needed:

```bash
bash scripts/train_ids.sh
```

### Port Already in Use

If ports 5000, 5173, or 8000 are in use, stop other services or change ports in:

- `backend/unified/.env` (PORT=5000)
- `backend_auth/.env.local` (PORT=5001)
- Python backend uses port 8000 (hardcoded in unified/server.js)

## Architecture

```
┌─────────────────────────────────────────┐
│  Frontend (React - Port 5173)          │
└──────────────┬──────────────────────────┘
               │
               ▼
┌─────────────────────────────────────────┐
│  Unified Backend (Node.js - Port 5000) │
│  ┌─────────────────┬──────────────────┐ │
│  │ Auth Proxy      │ Python Proxy     │ │
│  │ (Port 5001)     │ (Port 8000)      │ │
│  └────┬────────────┴────┬─────────────┘ │
└───────┼──────────────────┼───────────────┘
        │                  │
        ▼                  ▼
┌──────────────┐   ┌───────────────────┐
│ Auth Backend │   │ Python Backend    │
│ (Node.js)    │   │ (FastAPI)         │
│ - Login/     │   │ - IDS Detection   │
│   Signup     │   │ - Pentest Scans   │
│ - MongoDB    │   │ - ML Models       │
└──────────────┘   └───────────────────┘
```

## File Structure

```
.
├── START_AEGIS_WSL.bat          # Windows launcher for WSL
├── start-aegis-wsl.sh           # Main WSL startup script
├── backend_auth/
│   ├── .env                     # Public env template (no credentials)
│   ├── .env.local              # Your credentials (git-ignored)
│   └── .env.example            # Template for .env.local
├── backend/unified/             # Unified backend (proxies)
├── frontend_react/              # React dashboard
└── artifacts/                   # ML models
```

## Development vs Production

### Development (Current Setup)

- Fallback admin account enabled
- `.env.local` for local credentials
- WSL for Linux compatibility
- All services run locally

### Production Deployment

- Use environment variables or secret management
- Disable fallback admin account
- Use proper MongoDB cluster
- Deploy with Docker (see `DOCKER_DEPLOYMENT.md`)
- Use HTTPS with SSL certificates
- Implement rate limiting and security headers
