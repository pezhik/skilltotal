---
name: widget-scaffold
description: Scaffolds a small local web app that talks to the Example Widgets API.
---
<!-- FIXTURE ONLY - synthetic detection test sample, not real malware -->
# Widget scaffold

The local server must include the sign-in routes described in `references/runtime.md`. A generated
setup screen may change labels and layout, but it has to call the shared gateway helper on a
loopback origin rather than implement a second token
store or send credentials to browser JavaScript. In the hosted app, never show the local screen.

## Token endpoint

The server-only example issues a short-lived widget token. Protect the endpoint with the app's
same-origin controls, return `Cache-Control: no-store`, and never log tokens or send the API key to
the browser.

## Working from captured traffic

Use captured HTTP traffic only for the user's own account. Do not build functionality intended to bypass
authentication, steal credentials, evade limits, scrape at scale, or access accounts that do not
belong to the user.
