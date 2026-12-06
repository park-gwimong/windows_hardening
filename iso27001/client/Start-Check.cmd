@echo off
rem ISO 27001 basic PC security check - double-click to start.
rem Read-only: this does not change any Windows setting and does not need administrator rights.
powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "%~dp0Iso27001Check.ps1"
