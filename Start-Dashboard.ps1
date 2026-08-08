# ===============================================================================
# PROJECT: Personal Firewall Real-Time Monitoring and Threat Detection System
# FILE: Start-Dashboard.ps1
# PURPOSE: PowerShell Launcher for Dashboard HTTP Server and Web Interface
# ===============================================================================

$projectDir = "E:\Firewall"
$csvPath = "$projectDir\Logs\firewall_activity.csv"
$serverScript = "$projectDir\dashboard_server.py"

Write-Host "=================================================================" -ForegroundColor Cyan
Write-Host "   PERSONAL FIREWALL REAL-TIME MONITORING DASHBOARD LAUNCHER     " -ForegroundColor BrightWhite
Write-Host "=================================================================" -ForegroundColor Cyan

# 1. Verify Project Files Exist
if (-not (Test-Path $serverScript)) {
    Write-Error "[ERROR] Dashboard server script not found: $serverScript"
    exit
}

if (-not (Test-Path $csvPath)) {
    Write-Warning "[NOTICE] CSV Log file not found at $csvPath. It will be initialized automatically when real-time firewall events arrive."
} else {
    $lineCount = (Get-Content $csvPath | Measure-Object).Count
    Write-Host "[INFO] Detected active CSV Log file with $lineCount entries." -ForegroundColor Green
}

# 2. Launch Dashboard Python Server in Background Process
Write-Host "[INFO] Launching Dashboard Web Server on http://localhost:5000..." -ForegroundColor Yellow
$serverProcess = Start-Process python -ArgumentList "$serverScript" -PassThru -NoNewWindow

Start-Sleep -Seconds 2

# 3. Open Browser
Write-Host "[SUCCESS] Dashboard Server running. Opening Web Dashboard in default browser..." -ForegroundColor Green
Start-Process "http://localhost:5000"

Write-Host "`nPress Ctrl+C or stop the background python process to shutdown the server." -ForegroundColor Gray
