@echo off
echo ==================================================
echo Starting CyberThreat Intel Backend Server
echo ==================================================

echo Activating virtual environment...
call venv\Scripts\activate

echo Starting FastAPI server...
start cmd /k "venv\Scripts\activate && uvicorn backend:app --reload --host 0.0.0.0 --port 8000"

echo.
echo ==================================================
echo Server is starting in a new command window!
echo Port: 8000
echo.
echo IMPORTANT: Open 'index.html' in your web browser 
echo to access the CyberThreat Intel Dashboard.
echo ==================================================
echo.
pause
