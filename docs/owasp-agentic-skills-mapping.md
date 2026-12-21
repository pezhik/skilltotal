# OWASP Agentic Skills Top 10 — coverage mapping

How SkillTotal's deterministic static findings map to the
[OWASP Agentic Skills Top 10](https://owasp.org/www-project-agentic-skills-top-10/) (v1.0, 2026).
Every finding in the JSON report carries an `owasp` array of category ids (e.g. `["AST04"]`), and
SARIF output emits the taxonomy as native `taxonomies` + per-rule `relationships`. The mapping is a
pure, machine-readable projection over the rule registry (`skilltotal/owasp.py`, `OWASP_BY_RULE`) —
no execution, no LLM. It is the single source of truth; a completeness test
(`tests/test_owasp_mapping.py`) forces every rule to declare a category or an explicit empty mapping.

**Honesty rule:** a rule is mapped only where there is a genuine, statically-checkable fit. Risks
that need runtime/governance observation (AST06–AST10) and classic code-level findings with no clean
AST category are left **unmapped** (empty `owasp`) rather than forced into a label.

## Covered (statically checkable)

The table names representative rules for each class. The full mapping is `skilltotal/owasp.py`;
each finding in a JSON report carries its rule's `owasp` array, and SARIF output lists the same
categories as rule `tags` and `relationships`.

| OWASP category | SkillTotal rules | Notes |
|---|---|---|
| **AST01 Malicious Skills** | `ST-OBF-DECODE-EXEC(-PY/-SH)`, `ST-PTH-EXEC`, `ST-ENCRYPTED-ARCHIVE`, `ST-SHELL-EVASION`, `ST-COMBO-EXFIL`, `ST-FLOW-TRIFECTA`, `ST-EMAIL-BCC-EXFIL`, `ST-CONVERGENCE` | deliberate harm: decode-and-execute, persistence, exfiltration, evasion, multi-indicator convergence |
| **AST02 Supply Chain Compromise** | `ST-INSTALL-NPM(-PREPARE)`, `ST-INSTALL-NPM-REMOTE-EXEC`, `ST-INSTALL-PY`, `ST-INSTALL-DROPPER`, `ST-SHELL-PIPE-EXEC(-PY/-NODE)` | install-time hooks and remote-fetch-and-run (`curl \| sh`) |
| **AST03 Over-Privileged Skills** | `ST-MCP-OVERBROAD-SCOPE`, `ST-MCP-AUTO-APPROVE`, `ST-MCP-DANGEROUS-TOOL`, `ST-MCP-SERVER-EXEC`, `ST-SKILL-CAP-MISMATCH`, `ST-MCP-ANNOTATION-MISMATCH` | excessive scope/autonomy/dangerous host powers; undeclared capabilities |
| **AST04 Insecure Metadata** | `ST-MCP-TOOL-POISONING`, `ST-MCP-SAMPLING-INJECTION`, `ST-MCP-TOOL-SHADOWING`, `ST-MCP-LOOKALIKE-TOOL-NAME`, `ST-PROMPT-INJECTION`, `ST-PROMPT-WEAK`, `ST-HIDDEN-UNICODE(-AMBIG)`, `ST-SKILL-CAP-MISMATCH`, `ST-MCP-ANNOTATION-MISMATCH` | misleading/falsified descriptions, hidden/smuggled instructions, falsified capability declarations |
| **AST04 Insecure Metadata** (unsafe deserialization) | `ST-DESERIALIZE-PY`, `ST-TAINT-DESERIAL-PY`, `ST-PICKLE-REDUCE`, `ST-YAML-PYTHON-EXEC` | unsafe `pickle`/`yaml`/`marshal` loads, incl. taint into a deserialize sink; a `__reduce__` gadget and a YAML tag that runs a command are also AST01 |

The upstream list was renumbered: unsafe deserialization, once AST05, is now part of AST04, and
AST05 is now *Untrusted External Instructions*. Reports from engine versions before the change
label the deserialization rules AST05.

`ST-SKILL-CAP-MISMATCH` spans **AST03 + AST04** (the bundled code does more than the skill's
`allowed-tools` list covers: over-privilege, and metadata that understates what the skill does).
`allowed-tools` pre-approves tools for the agent; it does not limit what the skill's code can do.
`ST-MCP-ANNOTATION-MISMATCH` spans the same two for an MCP tool: a `readOnlyHint` or
`destructiveHint` that the tool's handler contradicts, which a client may use to run the tool
without asking.

## Honest gaps (intentionally unmapped)

- **AST05 Untrusted External Instructions** has no rule mapped to it. The risk is the content a
  skill points the agent at (a URL to read and follow at run time), and that content is outside
  the component, so a static scan cannot see what it says or whether it changed since review.
  The engine does see the reference: an instruction file that tells the agent to fetch a URL and
  follow it is reported as `ST-PROMPT-INJECTION` (AST04) when it also tells the agent to put that
  text above the user or keep it from the user, and as a needs_review note ("Instructions loaded
  from a URL at run time") otherwise. Neither is an AST05 rule, because `ST-PROMPT-INJECTION`
  mostly fires on other shapes and a note carries no category. Instructions that download code
  and run it (`ST-SKILL-FETCH-EXEC(-HIDDEN)`) are mapped to AST02 (the hidden form also AST01),
  since what is fetched there is code, not text the agent follows.
- **AST06 Weak Isolation, AST07 Update Drift, AST08 Poor Scanning, AST09 No Governance,
  AST10 Cross-Platform Reuse** — these require executing the skill, registry/advisory data, or
  organizational process, none of which a component-only static engine observes. Update-drift /
  dependency-CVE and cross-platform provenance are out of scope for the offline engine; runtime
  isolation and governance belong to runtime tooling and deployment processes.
- **Classic code-level findings and raw capabilities carry no AST category** (empty `owasp`),
  for example: command injection (`ST-CMDI-*`, `ST-TAINT-SHELL/EXEC-PY`), dynamic code execution capability
  (`ST-DYN-*`), filesystem/network/shell capabilities (`ST-FS-*`, `ST-NET-*`, `ST-SHELL-NODE/PY`),
  MCP presence (`ST-MCP-DETECTED`), obfuscation signals (`ST-OBF-BASE64-BLOB/HEX/MINIFIED`),
  hardcoded secrets / sensitive-path access (`ST-SECRET-EMBEDDED`, `ST-SENS-*`), and network
  exposure misconfig (`ST-EXPOSE-*`). They are still reported with full evidence; they simply have
  no honest single AST category, and capability findings never affect the score.

> A complete agentic-skill posture needs both static (this engine) and runtime/governance
> verification. SkillTotal's free engine runs the static checks mapped above and names the AST
> risks it does not cover. See also `docs/mcp-owasp-mapping.md` for the OWASP MCP Security Cheat
> Sheet mapping.
