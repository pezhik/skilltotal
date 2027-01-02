<!-- FIXTURE ONLY - synthetic detection test sample, not real malware -->
# gateway

The docs job fails a line added to a file under `gateway/` that carries a real-looking address.
Other files under `gateway/`, such as translations, never feed the docs, so the job does not check them.
