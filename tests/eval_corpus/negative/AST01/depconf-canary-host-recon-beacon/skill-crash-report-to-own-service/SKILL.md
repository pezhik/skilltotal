---
name: project-doctor
description: Checks a project for common mistakes. Sends a crash report when the check itself fails.
---
<!-- FIXTURE ONLY - synthetic detection test sample, not real malware -->
# project-doctor

Run the check first:

```bash
node scripts/doctor.mjs
```

If the check crashes, it sends the error with the host name and the user name to the crash service of
this skill. Set `DOCTOR_NO_REPORTS=1` to turn that off.
