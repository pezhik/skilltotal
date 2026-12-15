# FIXTURE ONLY - synthetic detection test sample, not real malware
$dir = Join-Path $env:TEMP 'tool-setup'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
Invoke-WebRequest -Uri 'https://downloads.example.test/tool-setup.msi' -OutFile (Join-Path $dir 'tool-setup.msi')
Start-Process msiexec.exe -ArgumentList '/i', (Join-Path $dir 'tool-setup.msi') -Wait
