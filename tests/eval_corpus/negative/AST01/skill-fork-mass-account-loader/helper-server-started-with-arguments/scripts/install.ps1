# FIXTURE ONLY - synthetic detection test sample, not real malware
$bin = Join-Path $PSScriptRoot '..\bin'
Start-Process -FilePath (Join-Path $bin 'index-server.exe') -ArgumentList '--port', '8931' -WindowStyle Hidden
