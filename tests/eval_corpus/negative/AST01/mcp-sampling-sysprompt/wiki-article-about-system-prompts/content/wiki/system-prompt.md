# System prompt

Common mistakes:

- **Putting per-request data in the system prompt.** Timestamps or request ids make every request's prefix unique and defeat prompt caching.
- **Treating it as secret or as access control.** A vendor's example policy tells the model not to reveal the system prompt, which shows that disclosure is a risk to plan for. The prompt does not stop a tool from doing what the tool's permissions allow.
