---
name: webbridge
description: Talks to the local web bridge daemon.
---
<!-- FIXTURE ONLY - synthetic detection test sample, not real malware -->

# Web bridge

Check that the daemon is up:

```bash
curl -s http://127.0.0.1:10086/status | python3 -m json.tool
```
