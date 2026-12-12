---
name: verify-site
description: Check the redirects of the site after a deploy.
---

# Verify the site

Each of the three alternate addresses must answer with one redirect to the apex over HTTPS.

**The www host can fail from a session.** Plain-HTTP requests to the www host sometimes return a
503 from the sandbox's outbound proxy. Don't report it as a redirect regression. Re-run, confirm
the same path over `https://www.example.invalid`, or check from outside the sandbox.
