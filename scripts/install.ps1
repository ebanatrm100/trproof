$ErrorActionPreference = "Stop"

$python = Get-Command python -ErrorAction SilentlyContinue
if (-not $python) {
    Write-Error "Python is required but was not found. Install Python 3.10+ from https://www.python.org/downloads/"
    exit 1
}

$version = & python -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')"
if ([version]$version -lt [version]"3.10") {
    Write-Error "Python >= 3.10 is required (found $version)."
    exit 1
}

$venvRoot = Join-Path $env:LOCALAPPDATA "trproof"
$venvDir = Join-Path $venvRoot "venv"
$scriptsDir = Join-Path $venvDir "Scripts"

if (-not (Test-Path $venvDir)) {
    New-Item -ItemType Directory -Force -Path $venvRoot | Out-Null
    python -m venv $venvDir
}

& (Join-Path $scriptsDir "python.exe") -m pip install --upgrade --no-cache-dir pip
& (Join-Path $scriptsDir "python.exe") -m pip install --upgrade --no-cache-dir git+https://github.com/ebanatrm100/trproof.git

# Add Scripts folder to User PATH if missing.
$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
if ($userPath -notlike "*$scriptsDir*") {
    [Environment]::SetEnvironmentVariable("Path", "$userPath;$scriptsDir", "User")
    Write-Host "Added $scriptsDir to your User PATH. Restart your shell to use it."
}

Write-Host ""
Write-Host "TrProof installed successfully."
Write-Host "Usage:"
Write-Host "  trproof scan --mock --yes"
Write-Host "  trproof scan --ad --ldap dc01.corp.local -u audit-reader"
Write-Host "  trproof scan --entra --tenant-id <tenant-id>"
Write-Host "  trproof-verify report.json"