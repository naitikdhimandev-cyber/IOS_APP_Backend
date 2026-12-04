#!/bin/bash
set -e

DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" >/dev/null 2>&1 && pwd )"
cd "$DIR"

echo "=========================================================="
echo "🚀 STARTING OUTING REAL-TIME SERVER + CLOUDFLARE TUNNEL..."
echo "=========================================================="

# Kill any existing server processes on port 8000
lsof -ti:8000 | xargs kill -9 2>/dev/null || true

# Start FastAPI server in background with auto-reload
python3 -m uvicorn main:app --host 0.0.0.0 --port 8000 --reload &
SERVER_PID=$!

echo "✅ Local server running at http://localhost:8000"
echo "🌐 Starting free Cloudflare Tunnel..."
echo "----------------------------------------------------------"

# Trap exit to cleanup background uvicorn
trap "kill $SERVER_PID 2>/dev/null || true; exit" SIGINT SIGTERM EXIT

# Start Cloudflare Tunnel
/opt/homebrew/bin/cloudflared tunnel --url http://localhost:8000
