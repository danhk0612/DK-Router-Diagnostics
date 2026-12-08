param([switch]$Portable)
$ErrorActionPreference = 'Stop'
Push-Location $PSScriptRoot
try {
    $options = if ($Portable) { @('--onedir', '--hide-console', 'hide-early', '--exclude-module', 'pytest') } else { @('--onefile') }
    & .\.venv\Scripts\python.exe -m PyInstaller --noconfirm --clean @options --name RouterDiagnostics --add-data 'inventory.ps1;.' router.py
    if ($LASTEXITCODE -ne 0) { throw 'PyInstaller failed.' }
    if ($Portable) {
        & .\.venv\Scripts\python.exe package_portable.py
        if ($LASTEXITCODE -ne 0) { throw 'Portable archive creation failed.' }
    }
} finally { Pop-Location }
