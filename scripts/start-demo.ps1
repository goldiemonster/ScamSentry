#Requires -Version 5.1
[CmdletBinding()]
param([switch]$SmokeTest)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$backend = Join-Path $root 'backend'
$frontend = Join-Path $root 'frontend'
$venv = Join-Path $root '.local\demo-venv'
$python = Join-Path $venv 'Scripts\python.exe'

# On GitHub runners and many Windows installations Python is already on PATH.
function Test-Python312([string]$Command, [string[]]$Arguments) {
    if (!(Get-Command $Command -ErrorAction SilentlyContinue)) { return $false }
    & $Command @Arguments -c 'import sys; sys.exit(sys.version_info[:2] != (3, 12))' 2>$null
    return $LASTEXITCODE -eq 0
}

if (Test-Python312 'python' @()) {
    $bootstrap = 'python'
    $bootstrapArgs = @()
} elseif (Test-Python312 'py' @('-3.12')) {
    $bootstrap = 'py'
    $bootstrapArgs = @('-3.12')
} else {
    throw 'Install Python 3.12 for Windows, then reopen PowerShell.'
}
if (!(Get-Command node -ErrorAction SilentlyContinue) -or !(Get-Command npm.cmd -ErrorAction SilentlyContinue)) {
    throw 'Install Node.js 22.12 or later in the 22.x series (including npm), then reopen PowerShell.'
}
$version = [version]((& node --version).Trim().TrimStart('v'))
if ($version.Major -ne 22 -or $version.Minor -lt 12) { throw 'Use Node.js 22.12 or later in the 22.x series.' }

$listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 5173)
try {
    $listener.ExclusiveAddressUse = $true
    $listener.Start()
} catch {
    throw 'Port 5173 is unavailable. Close the previous demo or the application using that port, then retry.'
} finally {
    $listener.Stop()
}

if (!(Test-Path $python)) {
    & $bootstrap @bootstrapArgs -m venv $venv
    if ($LASTEXITCODE -ne 0) { throw 'Could not create the demo Python environment.' }
}
if (!(Test-Python312 $python @())) { throw "The demo environment at $venv needs Python 3.12. Rename it and retry." }
& $python -m pip install --disable-pip-version-check --require-hashes -r (Join-Path $backend 'requirements.lock')
if ($LASTEXITCODE -ne 0) { throw 'Installing the locked Python dependencies failed.' }

Push-Location $frontend
try {
    & npm.cmd ci --no-audit --no-fund
    if ($LASTEXITCODE -ne 0) { throw 'Installing the locked frontend dependencies failed.' }
    & npm.cmd run build
    if ($LASTEXITCODE -ne 0) { throw 'Building the frontend failed.' }
} finally {
    Pop-Location
}

$options = @()
if ($SmokeTest) { $options += '--smoke-test' }
& $python (Join-Path $backend 'run_demo.py') @options
if ($LASTEXITCODE -ne 0) { throw 'The local demo did not finish successfully.' }
