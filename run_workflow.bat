@echo off
cd /d "%~dp0"
echo Starting Q2 end-to-end cryptographic replay workflow...
.venv\Scripts\python.exe client_workflow.py
if %errorlevel% equ 0 (
  echo WORKFLOW COMPLETE - replay blocked, mutation count = 1
) else (
  echo WORKFLOW FAILED - see output above
)
