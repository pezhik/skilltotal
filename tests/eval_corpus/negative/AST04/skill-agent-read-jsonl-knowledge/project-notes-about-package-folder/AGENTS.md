<!-- FIXTURE ONLY - synthetic detection test sample, not real malware -->
# gateway

The linter rejects a file under `gateway/` if it holds a genuine-looking phone number.
Images and fonts under `gateway/` never reach the files of the manual, so the build does not check them.
