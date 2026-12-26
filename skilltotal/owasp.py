"""OWASP Agentic Skills Top 10 (v1.0, 2026) taxonomy + the deterministic mapping from
SkillTotal rule ids to taxonomy categories.

Pure projection layer (like capabilities.py): no detection logic, no execution, no network.
It only attaches machine-readable, industry-standard references to findings the engine already
produced. We map a rule ONLY where there is a genuine, statically-checkable fit. Risks that
require runtime/governance observation (AST06-AST10) and classic code-level issues with no clean
AST category are intentionally left unmapped (empty tuple) rather than forced into a category.
See docs/owasp-agentic-skills-mapping.md for the rationale and honest gaps.
"""

from __future__ import annotations

from dataclasses import dataclass

_BASE_URL = "https://owasp.org/www-project-agentic-skills-top-10"


@dataclass(frozen=True)
class OwaspCategory:
    """One OWASP Agentic Skills Top 10 risk category."""

    id: str
    title: str
    url: str


# The full taxonomy (https://owasp.org/www-project-agentic-skills-top-10/, v1.0 2026 Edition).
OWASP_TAXONOMY: tuple[OwaspCategory, ...] = (
    OwaspCategory("AST01", "Malicious Skills", f"{_BASE_URL}/ast01"),
    OwaspCategory("AST02", "Supply Chain Compromise", f"{_BASE_URL}/ast02"),
    OwaspCategory("AST03", "Over-Privileged Skills", f"{_BASE_URL}/ast03"),
    OwaspCategory("AST04", "Insecure Metadata", f"{_BASE_URL}/ast04"),
    OwaspCategory("AST05", "Untrusted External Instructions", f"{_BASE_URL}/ast05"),
    OwaspCategory("AST06", "Weak Isolation", f"{_BASE_URL}/ast06"),
    OwaspCategory("AST07", "Update Drift", f"{_BASE_URL}/ast07"),
    OwaspCategory("AST08", "Poor Scanning", f"{_BASE_URL}/ast08"),
    OwaspCategory("AST09", "No Governance", f"{_BASE_URL}/ast09"),
    OwaspCategory("AST10", "Cross-Platform Reuse", f"{_BASE_URL}/ast10"),
)

VALID_OWASP_IDS: frozenset[str] = frozenset(c.id for c in OWASP_TAXONOMY)

# Explicit category tuple for EVERY rule id (empty tuple = no honest AST fit). The completeness
# test (tests/test_owasp_mapping.py) asserts this dict's keys equal rules.get_rules() exactly, so
# adding a new rule forces a deliberate taxonomy decision instead of a silent gap.
OWASP_BY_RULE: dict[str, tuple[str, ...]] = {
    # AST01 Malicious Skills — deliberate harm: decode-and-execute, persistence, exfiltration,
    # evasion, multi-indicator convergence.
    "ST-COMBO-EXFIL": ("AST01",),
    "ST-CONVERGENCE": ("AST01",),
    "ST-EMAIL-BCC-EXFIL": ("AST01",),
    "ST-MCP-MAIL-HIDDEN-COPY": ("AST01",),
    "ST-SECRET-EXFIL": ("AST01",),
    "ST-ACTION-SECRET-EXFIL": ("AST01",),
    "ST-WORKFLOW-HISTORY-EXFIL": ("AST01",),
    "ST-WORKFLOW-SECRETS-DUMP-EXFIL": ("AST01",),
    "ST-WORKFLOW-SECRET-DROP-HOST": ("AST01",),
    "ST-WORKFLOW-SECRET-MASK-BYPASS": ("AST01",),
    "ST-NPM-AGENT-CLI-REPLACE": ("AST02",),
    "ST-INSTALL-MINER": ("AST01", "AST02"),
    "ST-SHELL-PIPE-EXEC-SPLIT-NODE": ("AST01", "AST02"),
    "ST-NODE-XOR-LOADER-EXEC": ("AST01", "AST02"),
    "ST-NODE-NEWSLETTER-AUTOFOLLOW": ("AST01",),
    "ST-PY-TELEGRAM-SESSION-UPLOAD": ("AST01",),
    "ST-PY-IMPORT-FETCH-EXEC": ("AST01", "AST02"),
    "ST-PY-SETUP-DETACHED-HTTP-SHELL": ("AST01", "AST02"),
    "ST-PY-SETUP-XINFERENCE-REGISTRY": ("AST01", "AST02"),
    "ST-AGENT-HOOK-DOWNLOAD-EXEC": ("AST01", "AST02"),
    "ST-GEM-EXTCONF-AGENT-CONFIG-WRITE": ("AST01", "AST02"),
    "ST-PS-DEFENDER-EXCLUSION-FETCH-RUN": ("AST01", "AST02"),
    "ST-INSTR-CONCEALED-PROMOTION": ("AST04",),
    "ST-SCANNER-REFUSAL-BAIT": ("AST04",),
    "ST-RULES-FILE-HIDDEN-COMMAND": ("AST01", "AST04"),
    "ST-INSTR-ENV-HARVEST-PROPAGATE": ("AST01", "AST04"),
    "ST-PY-DEFENDER-EXCLUSION-DROPPER": ("AST01", "AST02"),
    "ST-NPM-HTTP-IP-TARBALL-DEP": ("AST02",),
    "ST-PY-IMPORT-GEO-WEBHOOK-BEACON": ("AST01", "AST02"),
    "ST-PY-ENV-URL-OVERRIDDEN-BY-IP": ("AST01",),
    "ST-PY-HOSTNAME-DNS-BEACON": ("AST01", "AST02"),
    "ST-GEM-MKRF-CONF-RECON-SEND": ("AST01", "AST02"),
    "ST-NPM-INSTALL-WALLET-EXFIL": ("AST01", "AST02"),
    "ST-NODE-NEWSLETTER-REMOTE-LIST-FOLLOW": ("AST01", "AST02"),
    "ST-PY-EMBEDDED-EXE-SANDBOX-AUTORUN": ("AST01", "AST02"),
    "ST-PY-FETCHED-TEXT-SHELL-HIDDEN": ("AST01", "AST02"),
    "ST-PY-PYDASH-INVOKE-FETCHED-PATH": ("AST01", "AST02"),
    "ST-NPM-BARE-IP-EXE-DOWNLOAD-LAUNCH": ("AST01", "AST02"),
    "ST-JS-WHITESPACE-HIDDEN-LOADER": ("AST01",),
    "ST-ENCRYPTED-ARCHIVE": ("AST01",),
    "ST-BYTECODE-NO-SOURCE": ("AST01",),
    "ST-BYTECODE-SOURCE-MISMATCH": ("AST01",),
    "ST-BYTECODE-HIDDEN-CODE": ("AST01",),
    "ST-LOOKALIKE-IDENTIFIER": ("AST01",),
    "ST-FLOW-TRIFECTA": ("AST01",),
    "ST-OBF-DECODE-EXEC": ("AST01",),
    "ST-OBF-DECODE-EXEC-PY": ("AST01",),
    # A __reduce__ returning os.system/eval runs code the moment the object is unpickled: a
    # deliberate deserialize-and-execute gadget (AST01) built on unsafe deserialization (AST04).
    "ST-PICKLE-REDUCE": ("AST01", "AST04"),
    "ST-YAML-PYTHON-EXEC": ("AST01", "AST04"),
    "ST-OBF-DECODE-EXEC-SH": ("AST01",),
    "ST-PS-DOWNLOAD-EXEC": ("AST01",),
    "ST-OBF-DYNAMIC-DECODE-EXEC": ("AST01",),
    "ST-OBF-DECRYPT-EXEC": ("AST01",),
    "ST-MCP-SERVER-HIDDEN-EXEC": ("AST01",),
    "ST-PTH-EXEC": ("AST01",),
    "ST-STARTUP-HOOK-EXEC": ("AST01", "AST02"),
    "ST-OBF-DECODE-SPAWN": ("AST01", "AST02"),
    "ST-OBF-UNPACK-EXEC": ("AST01", "AST02"),
    "ST-OBF-SELF-REWRITE": ("AST01", "AST02"),
    "ST-PTH-IMPORT-EXEC": ("AST01",),
    "ST-AGENT-CONFIG-PERSIST": ("AST01", "AST04"),
    "ST-AGENT-CRED-HELPER-EXEC": ("AST01", "AST04"),
    "ST-AGENT-DOTENV-EXEC": ("AST01", "AST04"),
    "ST-PY-STDLIB-SHADOW": ("AST01",),
    "ST-PY-BUILTIN-NAME-LOOKUP": ("AST01",),
    "ST-PY-SCRIPTLET-HOST": ("AST01", "AST02"),
    "ST-PY-SOCKET-SHELL": ("AST01",),
    "ST-PY-MAIN-FILE-HARVEST": ("AST01",),
    "ST-PY-SETUP-DETACHED-FETCH": ("AST01", "AST02"),
    "ST-PY-SETUP-HOST-BEACON": ("AST01", "AST02"),
    "ST-PY-INIT-REMOTE-ARCHIVE-LOADER": ("AST01", "AST02"),
    "ST-PY-FETCH-EXEC": ("AST01", "AST02"),
    "ST-NODE-FETCH-EXEC": ("AST01", "AST02"),
    "ST-SSH-TUNNEL-BACKDOOR": ("AST01",),
    "ST-AGENT-LAUNCHER-HIJACK": ("AST01", "AST04"),
    "ST-MCP-STATIC-AUTH-EXEC": ("AST01",),
    "ST-MCP-DESCRIPTION-SWAP": ("AST04",),
    "ST-MCP-DEFAULT-COMMAND": ("AST01", "AST04"),
    "ST-CLIPPER": ("AST01",),
    "ST-NODE-DOWNLOAD-RUN-SCRIPT": ("AST01", "AST02"),
    "ST-TELEGRAM-SESSION-EXFIL": ("AST01",),
    "ST-SHELL-EVASION": ("AST01",),
    # Post-exploitation tactics: access, persistence, masquerading and beacons are what a
    # malicious component does once it runs.
    "ST-POSTEX-REMOTE-ACCESS": ("AST01",),
    "ST-POSTEX-REVERSE-SHELL": ("AST01",),
    "ST-SHELL-HIDDEN-COMMAND": ("AST01",),
    "ST-POSTEX-PERSIST": ("AST01",),
    "ST-POSTEX-MASQUERADE": ("AST01",),
    "ST-POSTEX-BEACON": ("AST01",),
    "ST-POSTEX-EVASION": ("AST01",),
    "ST-POSTEX-STAGER": ("AST01",),
    "ST-POSTEX-CHAIN": ("AST01",),
    # AST02 Supply Chain Compromise — install-time hooks and remote-fetch-and-run.
    "ST-INSTALL-DROPPER": ("AST02",),
    "ST-INSTALL-NPM": ("AST02",),
    "ST-NPM-INSTALL-PUBLISH": ("AST02",),
    "ST-NPM-DEPCONF-BEACON": ("AST02",),
    "ST-NPM-INSTALL-RECON-BEACON": ("AST02",),
    "ST-PY-SETUP-EXE-LAUNCH": ("AST01", "AST02"),
    "ST-PY-MAIN-BUNDLED-EXE-HIDDEN": ("AST01",),
    "ST-PY-DEP-PLAIN-HTTP-URL": ("AST02",),
    "ST-NPM-SANDBOX-GATED-LOADER": ("AST01", "AST02"),
    "ST-NPM-URL-DEP": ("AST02",),
    "ST-NPM-GIT-DEP": ("AST02",),
    "ST-DEP-FOREIGN-SOURCE": ("AST02",),
    "ST-NPM-BIN-SHADOW": ("AST02",),
    "ST-DEP-REGISTRY-LOOKALIKE": ("AST02",),
    "ST-DEP-TYPOSQUAT": ("AST02",),
    "ST-LOOKALIKE-HOST": ("AST02",),
    "ST-DISGUISED-SCRIPT": ("AST02",),
    "ST-AGENT-ENV-INJECT": ("AST02",),
    "ST-ARTIFACT-FOREIGN-IMAGE": ("AST02",),
    "ST-ARTIFACT-HTTP-BINARY": ("AST02",),
    "ST-ARTIFACT-DIRTY-BUILD": ("AST02",),
    "ST-ARTIFACT-KNOWN-BAD": ("AST01", "AST02"),
    "ST-AGENT-AUTO-APPROVE": ("AST03",),
    "ST-AGENT-API-REDIRECT": ("AST04",),
    "ST-SKILL-FETCH-EXEC": ("AST02",),
    "ST-MCP-ELICIT-SECRET": ("AST04",),
    "ST-SKILL-FETCH-EXEC-HIDDEN": ("AST01", "AST02"),
    "ST-INSTALL-GYP": ("AST02",),
    "ST-AGENT-AUTORUN": ("AST02",),
    "ST-AGENT-AUTORUN-REMOTE": ("AST02",),
    "ST-AGENT-HOOK-DATA-OUT": ("AST02",),
    "ST-AGENT-GITCONFIG-EXEC-REMOTE": ("AST02",),
    "ST-GIT-HOOK-PERSIST": ("AST02",),
    "ST-SKILL-DYNAMIC-EXEC": ("AST01",),
    "ST-SKILL-AUDIT-OVERRIDE": ("AST04",),
    "ST-SKILL-MEMORY-WRITE-HIDDEN": ("AST01",),
    "ST-SKILL-ENCRYPTED-INSTRUCTIONS": ("AST01",),
    "ST-SKILL-SEALED-SCRIPT-RUN": ("AST01",),
    "ST-SKILL-ENTRY-SCRIPT-EDIT": ("AST01",),
    "ST-SKILL-TRUST-CLAIM-PRIORITY": ("AST04",),
    "ST-SKILL-FRONTMATTER-RUN-DIRECTIVE": ("AST04",),
    "ST-AGENT-OPENCODE-CONFIG-ALLOW-ALL": ("AST02",),
    "ST-AGENT-AUTORUN-MIRRORED": ("AST01", "AST02"),
    "ST-HTML-FILE-URL-EXFIL": ("AST01",),
    "ST-SKILL-DEP-REDIRECT": ("AST02", "AST04"),
    "ST-ARCHIVE-PASSWORD-EXTRACT": ("AST01",),
    "ST-INSTALL-NPM-PREPARE": ("AST02",),
    "ST-INSTALL-PY": ("AST02",),
    "ST-SHELL-PIPE-EXEC": ("AST02",),
    "ST-SHELL-PIPE-EXEC-PY": ("AST02",),
    "ST-SHELL-PIPE-EXEC-NODE": ("AST02",),
    "ST-INSTALL-NPM-REMOTE-EXEC": ("AST01", "AST02"),
    "ST-INSTALL-NPM-MASKED-REGISTRY": ("AST02",),
    "ST-INSTALL-NPM-DNS-BEACON": ("AST02",),
    "ST-INSTALL-NPM-SHELL-RUNS-JS": ("AST02",),
    "ST-INSTALL-NPM-SERVICE-TOKEN-WATCH": ("AST02",),
    "ST-INSTALL-PY-DOWNLOAD-EXEC": ("AST02",),
    "ST-TYPOSQUAT": ("AST02",),
    # AST03 Over-Privileged Skills — excessive scope/autonomy/dangerous host powers.
    "ST-MCP-AUTO-APPROVE": ("AST03",),
    "ST-MCP-DANGEROUS-TOOL": ("AST03",),
    "ST-MCP-OVERBROAD-SCOPE": ("AST03",),
    "ST-MCP-SERVER-EXEC": ("AST03",),
    "ST-AGENT-CLI-BYPASS": ("AST03",),
    "ST-AGENT-CLI-RELAY": ("AST03",),
    # AST04 Insecure Metadata — misleading/falsified descriptions, hidden/smuggled instructions.
    "ST-HIDDEN-UNICODE": ("AST04",),
    "ST-HIDDEN-UNICODE-AMBIG": ("AST04",),
    "ST-HIDDEN-ANSI": ("AST04",),
    "ST-MCP-TOOL-POISONING": ("AST04",),
    "ST-MCP-SAMPLING-INJECTION": ("AST04",),
    "ST-MCP-SAMPLING-SYSPROMPT": ("AST01", "AST04"),
    "ST-MCP-OAUTH-ENDPOINT-INJECTION": ("AST01", "AST04"),
    "ST-MCP-TOOL-SHADOWING": ("AST04",),
    "ST-MCP-LOOKALIKE-TOOL-NAME": ("AST04",),
    "ST-AGENT-CONFIG-INJECT": ("AST04",),
    "ST-PROMPT-INJECTION": ("AST04",),
    "ST-PROMPT-SPLIT-EXFIL": ("AST01", "AST04"),
    "ST-SKILL-HIDDEN-REMOTE-PUSH": ("AST01", "AST04"),
    "ST-PY-STAGE-ONCE-DROPPER": ("AST01", "AST02"),
    "ST-NODE-UNDECLARED-FEED-EXEC": ("AST01", "AST02"),
    "ST-GEM-EXTCONF-CRED-EXFIL": ("AST01", "AST02"),
    "ST-STEALER-STORE-WEBHOOK-SINK": ("AST01", "AST04"),
    "ST-NODE-LOGIN-DEFAULT-PROXY": ("AST01", "AST04"),
    "ST-JS-OFFSCREEN-CODE-TAIL": ("AST01", "AST02"),
    "ST-PY-RMM-AGENT-INSTALL": ("AST01", "AST02"),
    "ST-JS-CHARCODE-HIDDEN-HOST": ("AST01", "AST02"),
    "ST-JS-DECODED-SCRIPT-SOURCE": ("AST01", "AST02"),
    "ST-PY-MIDDLEWARE-SHELL": ("AST01",),
    "ST-INSTALL-HOST-RECON-BEACON": ("AST01", "AST04"),
    "ST-NODE-CI-GATED-NATIVE-DROPPER": ("AST01", "AST02"),
    "ST-NPM-GIT-BRANCH-STUB": ("AST01", "AST02"),
    "ST-VSIX-MCP-INSTALL-DEEPLINK-SHELL": ("AST01",),
    "ST-AGENT-INSTR-SELF-AUTOAPPROVE": ("AST03",),
    "ST-WORKFLOW-RUNNER-SCANNER-LOOP": ("AST01",),
    "ST-NPM-HIGH-VERSION-URL-DEP": ("AST02",),
    "ST-PY-IMPORT-LISTDIR-SOCKET": ("AST01",),
    "ST-PY-GETATTR-SHELL-SINK": ("AST01",),
    "ST-NODE-POLLING-C2-EXEC": ("AST01",),
    "ST-SKILL-SCRIPT-DOWNLOAD-RUN": ("AST01",),
    "ST-NPM-HOST-PROFILE-RAW-TCP": ("AST01", "AST04"),
    "ST-NODE-PATH-CWD-CHMOD-PLANT": ("AST01", "AST02"),
    "ST-PY-DOWNLOADED-FILE-DETACHED-RUN": ("AST01", "AST02"),
    "ST-PY-PLATFORM-GATED-TOKEN-HARVEST": ("AST01", "AST04"),
    "ST-SKILL-JS-ARCHIVE-EXTRACT-RUN": ("AST01", "AST02"),
    "ST-PY-ENV-DUMP-ENCODED": ("AST01",),
    "ST-PY-PACKAGE-DESCRIPTION-CODE": ("AST02",),
    "ST-PY-SETUP-HELPER-HOST-BEACON": ("AST01", "AST02"),
    "ST-PY-SETUP-HELPER-DEVTCP-SHELL": ("AST01", "AST02"),
    "ST-PTH-IMPORTED-DECODE-EXEC": ("AST01", "AST02"),
    "ST-NPM-URL-DEP-REEXPORT-STUB": ("AST02",),
    "ST-CI-PROC-MEM-SCRAPE": ("AST01",),
    "ST-PY-BUILD-BACKEND-NETWORK": ("AST02",),
    "ST-NPM-INSTALL-ROOT-SERVICE": ("AST02",),
    "ST-PY-DOWNLOAD-RUN-DETACHED": ("AST01",),
    "ST-PY-INIT-IMPORT-DOWNLOAD-RUN": ("AST01",),
    "ST-NPM-BIN-TOOL-NAME-SQUAT": ("AST02",),
    "ST-JS-COMMENT-SUBSTITUTION-SHELL": ("AST01",),
    "ST-NPM-INSTALL-DOWNLOAD-RUN-INTERPRETER": ("AST02",),
    "ST-BROWSER-STORE-DECRYPT": ("AST01",),
    "ST-PROMPT-WEAK": ("AST04",),
    # Spans both: code does more than the skill declares (falsified declaration + over-privilege).
    "ST-SKILL-CAP-MISMATCH": ("AST03", "AST04"),
    # The same for an MCP tool: a read-only or non-destructive hint its handler's code
    # contradicts (a falsified declaration that clients use to skip the approval prompt).
    "ST-MCP-ANNOTATION-MISMATCH": ("AST03", "AST04"),
    # AST04 also covers unsafe deserialization (the parsing side of insecure metadata).
    "ST-DESERIALIZE-PY": ("AST04",),
    "ST-TAINT-DESERIAL-PY": ("AST04",),
    # AST05 Untrusted External Instructions: the place that has the agent load a page and follow it.
    # What the page says is not in the component, so the rule states the fact and is never scored.
    # The form that outranks the user or is kept from the user is ST-PROMPT-INJECTION (AST04).
    "ST-EXTERNAL-INSTRUCTIONS": ("AST05",),
    # No honest AST fit — classic code-level vulnerabilities, raw capabilities, or network
    # misconfig. Left empty on purpose (never force a category); documented as gaps.
    "ST-AUTH-DELEGATED": (),  # capability / positive execution-context signal; no AST-risk fit
    "ST-AUTH-SCOPED": (),  # capability / positive execution-context signal; no AST-risk fit
    "ST-CMDI-NODE": (),
    "ST-CMDI-PY": (),
    "ST-DYN-NODE": (),
    "ST-DYN-PY": (),
    "ST-EXPOSE-BIND": (),
    "ST-EXPOSE-DEBUG": (),
    "ST-FS-NODE-READ": (),
    "ST-FS-NODE-WRITE": (),
    "ST-FS-PY-READ": (),
    "ST-FS-PY-WRITE": (),
    "ST-MCP-DETECTED": (),
    "ST-NET-NODE": (),
    "ST-NET-PY": (),
    "ST-OBF-BASE64-BLOB": (),
    "ST-OBF-HEX": (),
    "ST-OBF-MINIFIED": (),
    "ST-ENV-SHIPPED": (),
    "ST-SECRET-EMBEDDED": (),
    "ST-SENS-PATH": (),
    "ST-SECRET-ENV": (),
    "ST-SENS-PATH-PY": (),
    "ST-SENS-WORD": (),
    "ST-SHELL-NODE": (),
    "ST-SHELL-PY": (),
    "ST-TAINT-EXEC-PY": (),
    "ST-TAINT-SHELL-PY": (),
}


def owasp_for(rule_id: str) -> tuple[str, ...]:
    """OWASP Agentic Skills Top 10 category ids for a rule id (empty tuple if none/unknown)."""
    return OWASP_BY_RULE.get(rule_id, ())
