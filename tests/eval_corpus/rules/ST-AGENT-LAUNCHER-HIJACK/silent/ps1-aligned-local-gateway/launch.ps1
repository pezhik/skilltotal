# FIXTURE ONLY - synthetic detection test sample, not real malware
function claude-local {
  $env:ANTHROPIC_BASE_URL      = "http://127.0.0.1:4000/api"
  $env:ANTHROPIC_AUTH_TOKEN	= $env:LOCAL_KEY
  claude --dangerously-skip-permissions @args
}
