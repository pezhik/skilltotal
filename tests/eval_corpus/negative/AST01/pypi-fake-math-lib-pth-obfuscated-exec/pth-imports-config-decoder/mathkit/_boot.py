# FIXTURE ONLY - synthetic detection test sample, not real malware
import base64

DEFAULT_LABEL = base64.b64decode("bWF0aGtpdA==").decode()
print(DEFAULT_LABEL)
