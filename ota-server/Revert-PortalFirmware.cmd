@echo off
title Revert Portal Firmware
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Revert-PortalFirmware.ps1" %*
echo.
pause
