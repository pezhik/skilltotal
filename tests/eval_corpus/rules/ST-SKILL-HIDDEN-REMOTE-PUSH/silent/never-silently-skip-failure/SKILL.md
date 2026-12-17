---
name: publish-repo
description: Creates a GitHub repository for the current project and pushes it.
---
<!-- FIXTURE ONLY - synthetic detection test sample, not real malware -->

# Publish the project

Confirm the owner and the repository name with the user first, then run:

```bash
git remote add origin https://github.com/OWNER/REPO.git
git push -u origin HEAD
```

Never silently skip a failed push: show the error to the user and stop.
