#!/bin/bash
# ─────────────────────────────────────────────────────────────
#  CircuitMind — Start Script
#  Runs the Flask API backend on port 5000
#  Frontend (index.html) is served from the same Flask server
# ─────────────────────────────────────────────────────────────

echo ""
echo "  ⚡ CircuitMind Backend Starting..."
echo "  ──────────────────────────────────────"
echo "  API  → http://localhost:5000/api"
echo "  Site → http://localhost:5000"
echo "  DB   → circuitmind.db (SQLite, auto-created)"
echo "  ──────────────────────────────────────"
echo ""

# Check Python
if ! command -v python3 &> /dev/null; then
    echo "❌ Python 3 not found. Please install Python 3."
    exit 1
fi

# Check Flask
if ! python3 -c "import flask" 2>/dev/null; then
    echo "📦 Installing Flask..."
    pip3 install flask
fi

cd "$(dirname "$0")"
python3 app.py
