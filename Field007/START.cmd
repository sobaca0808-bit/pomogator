@echo off
setlocal
cd /d "%~dp0"
powershell.exe -NoProfile -Command "$ErrorActionPreference='Stop'; if(Get-Process PomogatorVpn -ErrorAction SilentlyContinue){Write-Host 'STOP: close all existing PomogatorVpn windows first.'; exit 1}; $root=(Get-Location).Path; Start-Process -FilePath (Join-Path $root 'VPN\PomogatorVpn.exe') -WorkingDirectory (Join-Path $root 'VPN'); Start-Sleep -Seconds 3; Start-Process -FilePath (Join-Path $root 'Observer007.exe') -WorkingDirectory $root -Verb RunAs"
if errorlevel 1 pause
endlocal
