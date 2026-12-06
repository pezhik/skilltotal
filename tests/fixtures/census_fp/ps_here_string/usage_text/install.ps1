# FIXTURE ONLY - synthetic detection test sample, not real malware
# An installer whose help text shows how to run it. The command sits in a here-string that is
# only printed; the script never pipes a download into Invoke-Expression.
param([switch]$Help, [string]$BinDir)

function Show-Usage {
    @"
fixturetool Windows installer

Usage:
  irm "https://downloads.fixture.invalid/fixturetool/latest/install.ps1?$([DateTimeOffset]::UtcNow.ToUnixTimeSeconds())" | iex
  powershell -File install.ps1 [options]

Options:
  -BinDir <dir>       Install binaries into dir
  -Help               Show this help
"@
}

if ($Help) {
    Show-Usage
    exit 0
}

Write-Host "Installing fixturetool into $BinDir"
