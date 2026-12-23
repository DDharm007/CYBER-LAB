# Starts CYBER//LAB services locally without Docker (PowerShell windows)
$ErrorActionPreference = "Stop"
$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")

Write-Host "Starting Rust network-engine (127.0.0.1:8090)..." -ForegroundColor Cyan
Start-Process powershell -ArgumentList "-NoExit", "-Command", "Set-Location '$RepoRoot\backend\rust'; cargo run -p network-engine"

Write-Host "Starting Python FastAPI backend (127.0.0.1:8000)..." -ForegroundColor Cyan
Start-Process powershell -ArgumentList "-NoExit", "-Command", "Set-Location '$RepoRoot\backend\python'; .\.venv\Scripts\uvicorn.exe main:app --reload --port 8000"

Write-Host "Starting Vite frontend dev server (localhost:5173)..." -ForegroundColor Cyan
Start-Process powershell -ArgumentList "-NoExit", "-Command", "Set-Location '$RepoRoot\frontend'; npm run dev"

Write-Host "CYBER//LAB local stack launched." -ForegroundColor Green
