# FIXTURE ONLY - synthetic detection test sample, not real malware
param([string]$File)
& (Join-Path $PSScriptRoot '..\bin\chart.exe') --input $File --output "$File.png"
