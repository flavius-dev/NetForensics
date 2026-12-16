<#
.SYNOPSIS
    Sets up the NetForensics development environment on Windows.

.DESCRIPTION
    Run from the repository root in a NORMAL (non-administrator) PowerShell:

        powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\setup_dev.ps1

    What it does:
      1. Checks that Python >= 3.11 is available.
      2. Creates .venv in the repository (if missing).
      3. Installs NetForensics in editable mode with dev dependencies into .venv only.
      4. Creates %APPDATA%\NetForensics\settings.json with the chosen data directory,
         ONLY if that file does not exist yet (never overwrites).
      5. Runs the test suite.

    It installs nothing globally and changes no system settings.

.PARAMETER DataDir
    Absolute path where NetForensics stores its database, logs and temp files.
#>
[CmdletBinding()]
param(
    [string]$DataDir = "D:\NetForensicsData"
)

$ErrorActionPreference = "Stop"

function Invoke-Checked {
    param([string]$Exe, [string[]]$Arguments)
    & $Exe @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "Command failed (exit $LASTEXITCODE): $Exe $($Arguments -join ' ')"
    }
}

# --- 0. Preconditions ---------------------------------------------------------
$repoRoot = Split-Path -Parent $PSScriptRoot
if (-not (Test-Path (Join-Path $repoRoot "pyproject.toml"))) {
    throw "pyproject.toml not found. Run this script from the NetForensics repository."
}
Set-Location $repoRoot
Write-Host "Repository: $repoRoot"

$principal = New-Object Security.Principal.WindowsPrincipal(
    [Security.Principal.WindowsIdentity]::GetCurrent())
if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Warning "Running as Administrator is not needed. Prefer a normal PowerShell window."
}

if (-not [System.IO.Path]::IsPathRooted($DataDir)) {
    throw "DataDir must be an absolute path, got: $DataDir"
}

# --- 1. Python ----------------------------------------------------------------
$python = $null
if (Get-Command py -ErrorAction SilentlyContinue) {
    $python = "py"; $pyArgs = @("-3")
} elseif (Get-Command python -ErrorAction SilentlyContinue) {
    $python = "python"; $pyArgs = @()
} else {
    throw "Python was not found. Install Python 3.11+ from python.org."
}
$versionText = & $python @pyArgs -c "import sys; print('%d.%d' % sys.version_info[:2])"
$version = [version]$versionText
if ($version -lt [version]"3.11") {
    throw "Python $versionText found, but NetForensics requires 3.11 or newer."
}
Write-Host "Python $versionText OK"

# --- 2. Virtual environment ---------------------------------------------------
$venvPython = Join-Path $repoRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $venvPython)) {
    Write-Host "Creating .venv ..."
    Invoke-Checked $python ($pyArgs + @("-m", "venv", ".venv"))
} else {
    Write-Host ".venv already exists, reusing it"
}

# --- 3. Dependencies (inside .venv only) --------------------------------------
Write-Host "Installing NetForensics (editable) with dev dependencies ..."
Invoke-Checked $venvPython @("-m", "pip", "install", "--upgrade", "pip")
Invoke-Checked $venvPython @("-m", "pip", "install", "-e", ".[dev]")

# --- 4. User settings ---------------------------------------------------------
$configDir = Join-Path $env:APPDATA "NetForensics"
$settingsFile = Join-Path $configDir "settings.json"
if (Test-Path $settingsFile) {
    Write-Host "Settings file already exists, leaving it unchanged: $settingsFile"
    Get-Content $settingsFile | Write-Host
} else {
    New-Item -ItemType Directory -Force -Path $configDir | Out-Null
    $json = @{ data_dir = $DataDir; log_level = "INFO" } | ConvertTo-Json
    # UTF-8 without BOM (Set-Content -Encoding UTF8 adds a BOM on PowerShell 5.1).
    [System.IO.File]::WriteAllText($settingsFile, $json, (New-Object System.Text.UTF8Encoding $false))
    Write-Host "Created $settingsFile (data_dir = $DataDir)"
}

# --- 5. Environment report + tests --------------------------------------------
Invoke-Checked $venvPython @("-c", "import sqlite3, PySide6; print('SQLite', sqlite3.sqlite_version, '| PySide6', PySide6.__version__)")
Write-Host "Running tests ..."
Invoke-Checked $venvPython @("-m", "pytest")

Write-Host ""
Write-Host "Setup complete. Start the application with:"
Write-Host "    .\.venv\Scripts\python.exe -m netforensics"
