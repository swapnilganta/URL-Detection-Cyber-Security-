@echo off
echo ==================================================
echo CyberThreat Intel: URL Analysis Engine Setup
echo ==================================================
echo.

echo [1/2] Creating Python virtual environment...
python -m venv venv

echo [2/2] Activating environment and installing dependencies...
call venv\Scripts\activate
pip install -r requirements.txt

echo.
echo ==================================================
echo Setup completed successfully!
echo You can now start the server by double-clicking 'run.bat'
echo ==================================================
pause
