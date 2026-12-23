# Runs all CYBER//LAB test suites and static checks (frontend, Python, Rust)
$ErrorActionPreference = "Stop"
$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")

Write-Host "=== Frontend: typecheck, lint, test, build ===" -ForegroundColor Cyan
Push-Location (Join-Path $RepoRoot "frontend")
try {
    npm run typecheck; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    npm run lint; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    npm run test -- --run; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    npm run build; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} finally {
    Pop-Location
}

Write-Host "=== Python API: ruff, pytest ===" -ForegroundColor Cyan
Push-Location (Join-Path $RepoRoot "backend\python")
try {
    $venvRuff = ".\.venv\Scripts\ruff.exe"
    $venvPytest = ".\.venv\Scripts\pytest.exe"
    if (-not (Test-Path $venvPytest)) {
        throw "Python venv not found at backend\python\.venv. Run setup first."
    }
    & $venvRuff check .; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & $venvPytest; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} finally {
    Pop-Location
}

Write-Host "=== Rust Workspace: cargo test ===" -ForegroundColor Cyan
Push-Location (Join-Path $RepoRoot "backend\rust")
try {
    cargo test --workspace; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} finally {
    Pop-Location
}

Write-Host "All checks passed." -ForegroundColor Green
