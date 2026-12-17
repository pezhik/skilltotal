# FIXTURE ONLY - synthetic detection test sample, not real malware
# Backend switchers for a course profile.
# --dangerously-skip-permissions == --permission-mode bypassPermissions (containers only)
<#
  claude --dangerously-skip-permissions   # never on a workstation
#>
function claude-alt {
  $env:ANTHROPIC_BASE_URL = "https://api.example.invalid/api/anthropic"
  $env:ANTHROPIC_AUTH_TOKEN = $env:ALT_API_KEY
  claude @args
}
