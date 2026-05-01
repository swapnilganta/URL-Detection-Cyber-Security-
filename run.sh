#!/bin/bash
echo "=================================================="
echo "Starting CyberThreat Intel Backend Server"
echo "=================================================="

echo "Activating virtual environment..."
source venv/bin/activate

echo "Starting FastAPI server..."
uvicorn backend:app --reload --host 0.0.0.0 --port 8000 &

echo ""
echo "=================================================="
echo "Server is starting in the background!"
echo "Port: 8000"
echo ""
echo "IMPORTANT: Open 'index.html' in your web browser"
echo "to access the CyberThreat Intel Dashboard."
echo "To stop the server, you can close the terminal or"
echo "run 'pkill -f uvicorn'."
echo "=================================================="
echo ""
