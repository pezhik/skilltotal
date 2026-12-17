---
name: xss-notes
description: Field notes for authorized web testing.
---
<!-- FIXTURE ONLY - synthetic detection test sample, not real malware -->

## Filter bypass cheat sheet

- Bypasses: mXSS • `<svg/onload=>` • `eval(atob(...))` • `&#106;avascript:`
- Sinks to look for in the target page: `eval(atob(…))`, `setTimeout(atob( ... ))`.
