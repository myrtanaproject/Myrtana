# Local CI (stage 2.3). Runs every check; stops at the first failure with its exit code.
# Usage (from the repository root): powershell -ExecutionPolicy Bypass -File scripts\ci.ps1
$ErrorActionPreference = 'Stop'
$env:Path = "$env:USERPROFILE\.cargo\bin;" + $env:Path
Set-Location (Join-Path $PSScriptRoot '..')

function Invoke-Step([string]$Name, [scriptblock]$Cmd) {
    Write-Host "== $Name"
    & $Cmd
    if ($LASTEXITCODE -ne 0) { Write-Host "FAILED: $Name (exit $LASTEXITCODE)"; exit $LASTEXITCODE }
}

Invoke-Step 'fmt --check' { cargo fmt --all -- --check }
Invoke-Step 'build' { cargo build --workspace }
Invoke-Step 'clippy -D warnings' { cargo clippy --workspace --all-targets -- -D warnings }
Invoke-Step 'test' { cargo test --workspace }
Invoke-Step 'deny check' { cargo deny check }
Invoke-Step 'audit' { cargo audit }
Invoke-Step 'vectors' { cargo run -q -p myrtana-cli -- vectors }
Write-Host 'CI OK'