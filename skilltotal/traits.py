"""Component traits: a behavioral fingerprint projected over findings + a standards crosswalk.

A *trait* is a fundamental behavioral characteristic a component exhibits (it can execute
code, it reaches the network, it holds an embedded credential, it carries an untrusted
instruction surface, …). Traits are a higher-level, smaller vocabulary than the rule set:
many rules collapse into one trait, so the trait profile reads as a fingerprint rather than a
flat findings list.

This module is a pure projection layer, exactly like :mod:`skilltotal.capabilities` and
:mod:`skilltotal.owasp`: it never scans a file and never executes anything. It regroups the
evidence that findings already proved, keyed by trait, and attaches a machine-readable
crosswalk to three industry references for each trait:

* **CSA** — the Cloud Security Alliance "Secure Agentic System Design: A Trait-Based Approach"
  trait/pattern and its named risk;
* **MAESTRO** — the CSA MAESTRO threat-modeling layer(s) the trait maps to;
* **MITRE ATLAS** — the adversarial-ML tactic(s), where there is an honest fit.

Design boundaries (must hold):

* **Descriptive, never scored.** A single trait is like a :class:`~skilltotal.models.Capability`
  — informational, 0 weight. Risk still comes only from ``malicious_indicator`` /
  ``risky_construct`` findings (including the synthesized *emergent* trait-combinations
  ST-COMBO-EXFIL / ST-FLOW-TRIFECTA / ST-CONVERGENCE, which are already ``risky_construct``).
* **Component-only.** We only model traits that are statically determinable from files inside
  the component. CSA's runtime/architecture trait categories (Control & Orchestration, Trust
  models, Learning, broker availability) require deployment context we deliberately never
  inspect; they are intentionally *not* represented here rather than guessed.
* **Honest gaps.** Where a reference has no defensible fit for a trait, the field is an empty
  tuple — never a forced mapping. See ``docs/trait-crosswalk.md`` for the rationale.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from skilltotal.models import Evidence, Finding

# Evidence kept per trait (traits aggregate many findings; mirror capabilities.py's cap).
MAX_EVIDENCE_PER_TRAIT = 25


class ComponentTrait(str, Enum):
    """A statically-determinable behavioral trait of a component.

    ``str`` subclass so it serializes to JSON directly (project convention).
    """

    # --- Single-behavior traits (one dimension of what the component can do) --------------
    TOOL_SURFACE = "tool_surface"
    EXECUTION_AUTHORITY = "execution_authority"
    FILESYSTEM_REACH = "filesystem_reach"
    NETWORK_EGRESS = "network_egress"
    NETWORK_EXPOSURE = "network_exposure"
    EMBEDDED_CREDENTIAL = "embedded_credential"
    DELEGATED_AUTHENTICATION = "delegated_authentication"
    SCOPED_IDENTITY = "scoped_identity"
    UNTRUSTED_PERCEPTION = "untrusted_perception"
    METADATA_INTEGRITY = "metadata_integrity"
    SUPPLY_CHAIN_PROVENANCE = "supply_chain_provenance"
    UNSAFE_DESERIALIZATION = "unsafe_deserialization"
    CODE_OBFUSCATION = "code_obfuscation"
    # --- Emergent traits (a combination of behaviors — the synthesized risky-construct
    # findings; this is where CSA locates the real, non-obvious risk). ---------------------
    EXFIL_CORRELATION = "exfil_correlation"
    INSTRUCTION_EXFIL_FLOW = "instruction_exfil_flow"
    MALWARE_CONVERGENCE = "malware_convergence"


# MAESTRO layer reference (CSA MAESTRO threat-modeling framework). Names per the CSA paper.
MAESTRO_LAYERS: dict[str, str] = {
    "L1": "Foundation Models",
    "L2": "Data Operations",
    "L3": "Agent Frameworks",
    "L4": "Deployment & Infrastructure",
    "L5": "Evaluation & Observability",
    "L6": "Security & Compliance",
    "L7": "Agent Ecosystem",
}


@dataclass(frozen=True)
class TraitCrosswalk:
    """Human text + the three-standard crosswalk for one trait.

    ``maestro_layers`` are keys into :data:`MAESTRO_LAYERS`. ``atlas_tactics`` are MITRE ATLAS
    tactic names (empty where there is no honest fit). ``emergent`` marks the combination
    traits, whose backing findings are the synthesized risky-constructs.
    """

    title: str
    description: str
    csa_trait: str
    csa_risk: str
    maestro_layers: tuple[str, ...]
    atlas_tactics: tuple[str, ...]
    emergent: bool = False


# The 16 tactics of MITRE ATLAS (atlas.mitre.org, mitre-atlas/atlas-data ATLAS.yaml). A trait's
# `atlas_tactics` may only name these: the CSA paper's own labels ("Adversarial Perception
# Attacks", "Model Poisoning") are not ATLAS tactics and were shown as if they were.
ATLAS_TACTICS: frozenset[str] = frozenset({
    "Reconnaissance", "Resource Development", "Initial Access", "AI Model Access", "Execution",
    "Persistence", "Privilege Escalation", "Defense Evasion", "Credential Access", "Discovery",
    "Lateral Movement", "Collection", "AI Attack Staging", "Command and Control", "Exfiltration",
    "Impact",
})

# Trait -> its crosswalk. The MAESTRO layers for the CSA trait categories are taken from the
# paper's mapping table (section 3.6.1); Tool-Usage-derived traits are mapped to L3/L4 as a
# documented SkillTotal extension (the CSA table covered 6 of 7 categories, omitting Tool
# Usage). ATLAS tactics are reached through the ATLAS technique that fits the trait: LLM Prompt
# Injection (AML.T0051) is Execution; poisoning an agent's context or tool data (AML.T0070,
# AML.T0099) is Persistence; AI Supply Chain Compromise (AML.T0010) is Initial Access; the exfil
# combinations are Exfiltration (AML.TA0010). Traits with no honest fit carry none.
TRAIT_CROSSWALK: dict[ComponentTrait, TraitCrosswalk] = {
    ComponentTrait.TOOL_SURFACE: TraitCrosswalk(
        title="Tool surface",
        description="Exposes callable tools/MCP tools that extend the agent's capabilities.",
        csa_trait="Tool Usage",
        csa_risk="Uncontrolled tool selection and sequencing",
        maestro_layers=("L3", "L4"),
        atlas_tactics=(),
    ),
    ComponentTrait.EXECUTION_AUTHORITY: TraitCrosswalk(
        title="Execution authority",
        description="Can execute shell commands or run dynamically-constructed code.",
        csa_trait="Tool Access Control / Direct Tool Access",
        csa_risk="Excessive ambient authority; uncontrolled tool selection and sequencing",
        maestro_layers=("L3", "L4"),
        atlas_tactics=(),
    ),
    ComponentTrait.FILESYSTEM_REACH: TraitCrosswalk(
        title="Filesystem reach",
        description="Reads from or writes to the local filesystem.",
        csa_trait="Tool Execution Context",
        csa_risk="Excessive ambient authority (blast radius on compromise)",
        maestro_layers=("L4",),
        atlas_tactics=(),
    ),
    ComponentTrait.NETWORK_EGRESS: TraitCrosswalk(
        title="Network egress",
        description="Opens outbound network connections to send or fetch data.",
        csa_trait="Interaction & Communication / Direct Communication",
        csa_risk="Amplified impact of trust exploitation in direct channels",
        maestro_layers=("L5", "L7"),
        atlas_tactics=(),
    ),
    ComponentTrait.NETWORK_EXPOSURE: TraitCrosswalk(
        title="Network exposure",
        description="Binds a listener or debug endpoint, exposing an inbound surface.",
        csa_trait="Interaction & Communication",
        csa_risk="Unauthorized or unintended access & data leakage",
        maestro_layers=("L4", "L7"),
        atlas_tactics=(),
    ),
    ComponentTrait.EMBEDDED_CREDENTIAL: TraitCrosswalk(
        title="Embedded credential access",
        description="Embeds a secret or reads credential/sensitive-path locations.",
        csa_trait="Tool Execution Context / Agent Service Identity",
        csa_risk="Insufficient permission granularity; credential rotation complexity",
        maestro_layers=("L4", "L6"),
        atlas_tactics=(),
    ),
    ComponentTrait.DELEGATED_AUTHENTICATION: TraitCrosswalk(
        title="Delegated authentication",
        description=(
            "Authenticates tool/API calls with the end user's delegated OAuth/OIDC credentials "
            "rather than a long-lived embedded service credential - a smaller blast radius."
        ),
        csa_trait="Tool Execution Context / User Delegated Credentials",
        csa_risk="Access-control boundary confusion (agent-level vs user-level operations)",
        maestro_layers=("L4", "L6"),
        atlas_tactics=(),
    ),
    ComponentTrait.SCOPED_IDENTITY: TraitCrosswalk(
        title="Scoped / least-privilege identity",
        description=(
            "Authenticates with a short-lived, scoped, assumed identity (STS assumed role, cloud "
            "managed/workload identity, impersonated service account, projected K8s token, or a "
            "dynamic-secret broker) - the smallest blast radius of the execution-context patterns."
        ),
        csa_trait="Tool Execution Context / Least-Privilege Service Identity",
        csa_risk="Agent proliferation / permission sprawl if scopes are not curated",
        maestro_layers=("L4", "L6"),
        atlas_tactics=(),
    ),
    ComponentTrait.UNTRUSTED_PERCEPTION: TraitCrosswalk(
        title="Untrusted perception surface",
        description=(
            "Carries an injectable instruction surface (prompt-injection phrasing or "
            "hidden/smuggled instructions) that untrusted input can drive."
        ),
        csa_trait="Perception & Context / Contextual Perception",
        csa_risk="Context manipulation and poisoning",
        maestro_layers=("L2", "L5"),
        atlas_tactics=("Execution", "Persistence"),
    ),
    ComponentTrait.METADATA_INTEGRITY: TraitCrosswalk(
        title="Metadata integrity risk",
        description=(
            "Metadata/declarations may mislead: tool poisoning or shadowing, or code that "
            "does more than the declared surface allows."
        ),
        csa_trait="Trust / Tool Poisoning",
        csa_risk="Trust inheritance through data",
        maestro_layers=("L6", "L7"),
        atlas_tactics=(),
    ),
    ComponentTrait.SUPPLY_CHAIN_PROVENANCE: TraitCrosswalk(
        title="Supply-chain provenance risk",
        description=(
            "Install/build-time hooks, remote-fetch-and-run, or a name that resembles a "
            "popular package (typosquatting)."
        ),
        csa_trait="General Protections / Supply Chain",
        csa_risk="Supply-chain compromise via install-time execution or name confusion",
        maestro_layers=("L4",),
        atlas_tactics=("Initial Access",),
    ),
    ComponentTrait.UNSAFE_DESERIALIZATION: TraitCrosswalk(
        title="Unsafe deserialization",
        description="Deserializes data with primitives that can execute code on load.",
        csa_trait="General Protections / Input Validation",
        csa_risk="Untrusted input driving code execution on deserialization",
        maestro_layers=("L2",),
        atlas_tactics=(),
    ),
    ComponentTrait.CODE_OBFUSCATION: TraitCrosswalk(
        title="Code obfuscation",
        description="Ships encoded/obfuscated or encrypted blobs that hide their content.",
        csa_trait="General Protections / Explainability",
        csa_risk="Opaque payloads defeating review and detection",
        maestro_layers=("L5",),
        atlas_tactics=(),
    ),
    ComponentTrait.EXFIL_CORRELATION: TraitCrosswalk(
        title="Sensitive-access + egress correlation",
        description=(
            "Reads credential/sensitive data AND can reach the network - a "
            "credential-exfiltration path when the two behaviors correlate."
        ),
        csa_trait="Tool Access Control / Broker-Mediated Access",
        csa_risk="Cross-request correlation blindness (read sensitive data then external comms)",
        maestro_layers=("L5",),
        atlas_tactics=("Exfiltration",),
        emergent=True,
    ),
    ComponentTrait.INSTRUCTION_EXFIL_FLOW: TraitCrosswalk(
        title="Instruction-driven exfiltration flow",
        description=(
            "An untrusted-instruction surface combined with file access and network egress - "
            "the 'lethal trifecta' for instruction-driven exfiltration."
        ),
        csa_trait="Perception & Context + Tool Access Control",
        csa_risk="Context manipulation escalated through tool egress",
        maestro_layers=("L2", "L5"),
        atlas_tactics=("Execution", "Exfiltration"),
        emergent=True,
    ),
    ComponentTrait.MALWARE_CONVERGENCE: TraitCrosswalk(
        title="Malicious-indicator convergence",
        description="Multiple distinct malicious indicators co-occur in one component.",
        csa_trait="General Protections / Anomaly Detection",
        csa_risk="Convergent malicious behavior across independent indicators",
        maestro_layers=("L5",),
        atlas_tactics=(),
        emergent=True,
    ),
}


# Rule id -> the trait(s) it evidences. Empty tuple = the rule evidences no fingerprint trait
# on its own (kept explicit so the completeness test forces a deliberate decision per rule,
# exactly like OWASP_BY_RULE). A rule may map to several traits (e.g. a dangerous MCP tool is
# both a tool surface and execution authority).
_T = ComponentTrait
TRAIT_BY_RULE: dict[str, tuple[ComponentTrait, ...]] = {
    # Execution of code / commands.
    "ST-SHELL-PY": (_T.EXECUTION_AUTHORITY,),
    "ST-SHELL-NODE": (_T.EXECUTION_AUTHORITY,),
    "ST-CMDI-PY": (_T.EXECUTION_AUTHORITY,),
    "ST-CMDI-NODE": (_T.EXECUTION_AUTHORITY,),
    "ST-MCP-OAUTH-ENDPOINT-INJECTION": (_T.EXECUTION_AUTHORITY, _T.METADATA_INTEGRITY),
    "ST-TAINT-SHELL-PY": (_T.EXECUTION_AUTHORITY,),
    "ST-TAINT-EXEC-PY": (_T.EXECUTION_AUTHORITY,),
    "ST-DYN-PY": (_T.EXECUTION_AUTHORITY,),
    "ST-DYN-NODE": (_T.EXECUTION_AUTHORITY,),
    "ST-PTH-EXEC": (_T.EXECUTION_AUTHORITY,),
    "ST-PY-BUILTIN-NAME-LOOKUP": (_T.EXECUTION_AUTHORITY,),
    "ST-PY-SCRIPTLET-HOST": (_T.SUPPLY_CHAIN_PROVENANCE, _T.EXECUTION_AUTHORITY),
    "ST-PY-SOCKET-SHELL": (_T.NETWORK_EXPOSURE, _T.EXECUTION_AUTHORITY),
    "ST-PY-MAIN-FILE-HARVEST": (_T.EXFIL_CORRELATION,),
    "ST-PY-SETUP-DETACHED-FETCH": (_T.SUPPLY_CHAIN_PROVENANCE, _T.EXECUTION_AUTHORITY),
    "ST-PY-SETUP-HOST-BEACON": (_T.SUPPLY_CHAIN_PROVENANCE, _T.EXECUTION_AUTHORITY),
    "ST-PY-INIT-REMOTE-ARCHIVE-LOADER": (_T.SUPPLY_CHAIN_PROVENANCE, _T.EXECUTION_AUTHORITY),
    "ST-STARTUP-HOOK-EXEC": (_T.EXECUTION_AUTHORITY,),
    "ST-PTH-IMPORT-EXEC": (_T.EXECUTION_AUTHORITY,),
    "ST-CLIPPER": (_T.EXFIL_CORRELATION,),
    "ST-NODE-DOWNLOAD-RUN-SCRIPT": (_T.EXECUTION_AUTHORITY, _T.SUPPLY_CHAIN_PROVENANCE),
    "ST-TELEGRAM-SESSION-EXFIL": (_T.EXFIL_CORRELATION,),
    "ST-SHELL-EVASION": (_T.EXECUTION_AUTHORITY,),
    "ST-OBF-DECODE-EXEC": (_T.EXECUTION_AUTHORITY, _T.CODE_OBFUSCATION),
    "ST-OBF-DECODE-EXEC-PY": (_T.EXECUTION_AUTHORITY, _T.CODE_OBFUSCATION),
    "ST-OBF-DECODE-EXEC-SH": (_T.EXECUTION_AUTHORITY, _T.CODE_OBFUSCATION),
    "ST-OBF-DYNAMIC-DECODE-EXEC": (_T.EXECUTION_AUTHORITY, _T.CODE_OBFUSCATION),
    "ST-OBF-DECRYPT-EXEC": (_T.EXECUTION_AUTHORITY, _T.CODE_OBFUSCATION),
    "ST-OBF-DECODE-SPAWN": (_T.EXECUTION_AUTHORITY, _T.CODE_OBFUSCATION),
    "ST-OBF-UNPACK-EXEC": (_T.EXECUTION_AUTHORITY, _T.CODE_OBFUSCATION),
    "ST-OBF-SELF-REWRITE": (_T.EXECUTION_AUTHORITY, _T.CODE_OBFUSCATION),
    "ST-PS-DOWNLOAD-EXEC": (_T.EXECUTION_AUTHORITY, _T.CODE_OBFUSCATION),
    # Filesystem.
    "ST-FS-PY-READ": (_T.FILESYSTEM_REACH,),
    "ST-FS-PY-WRITE": (_T.FILESYSTEM_REACH,),
    "ST-FS-NODE-READ": (_T.FILESYSTEM_REACH,),
    "ST-FS-NODE-WRITE": (_T.FILESYSTEM_REACH,),
    # Network.
    "ST-NET-PY": (_T.NETWORK_EGRESS,),
    "ST-NET-NODE": (_T.NETWORK_EGRESS,),
    "ST-EMAIL-BCC-EXFIL": (_T.NETWORK_EGRESS,),
    "ST-MCP-MAIL-HIDDEN-COPY": (_T.NETWORK_EGRESS,),
    # A CI token egressed from a composite action: network egress delivered through the supply
    # chain (the step runs on every consumer's runner).
    "ST-ACTION-SECRET-EXFIL": (_T.NETWORK_EGRESS, _T.SUPPLY_CHAIN_PROVENANCE),
    "ST-WORKFLOW-HISTORY-EXFIL": (_T.NETWORK_EGRESS, _T.EMBEDDED_CREDENTIAL),
    "ST-WORKFLOW-SECRETS-DUMP-EXFIL": (_T.NETWORK_EGRESS, _T.EMBEDDED_CREDENTIAL),
    "ST-WORKFLOW-SECRET-DROP-HOST": (_T.NETWORK_EGRESS, _T.EMBEDDED_CREDENTIAL),
    "ST-WORKFLOW-SECRET-MASK-BYPASS": (_T.EMBEDDED_CREDENTIAL,),
    "ST-EXPOSE-BIND": (_T.NETWORK_EXPOSURE,),
    "ST-EXPOSE-DEBUG": (_T.NETWORK_EXPOSURE,),
    # Credentials / sensitive data.
    "ST-SECRET-EMBEDDED": (_T.EMBEDDED_CREDENTIAL,),
    "ST-ENV-SHIPPED": (_T.EMBEDDED_CREDENTIAL,),
    "ST-AUTH-DELEGATED": (_T.DELEGATED_AUTHENTICATION,),
    "ST-AUTH-SCOPED": (_T.SCOPED_IDENTITY,),
    "ST-SENS-PATH": (_T.EMBEDDED_CREDENTIAL,),
    "ST-SECRET-ENV": (_T.EMBEDDED_CREDENTIAL,),
    "ST-SENS-PATH-PY": (_T.EMBEDDED_CREDENTIAL,),
    "ST-SENS-WORD": (_T.EMBEDDED_CREDENTIAL,),
    # Untrusted perception (prompt injection + hidden/smuggled instructions).
    "ST-PROMPT-INJECTION": (_T.UNTRUSTED_PERCEPTION,),
    "ST-PROMPT-SPLIT-EXFIL": (_T.UNTRUSTED_PERCEPTION, _T.INSTRUCTION_EXFIL_FLOW),
    "ST-SKILL-HIDDEN-REMOTE-PUSH": (_T.INSTRUCTION_EXFIL_FLOW, _T.NETWORK_EGRESS),
    "ST-PY-STAGE-ONCE-DROPPER": (_T.SUPPLY_CHAIN_PROVENANCE, _T.EXECUTION_AUTHORITY),
    "ST-NODE-UNDECLARED-FEED-EXEC": (_T.SUPPLY_CHAIN_PROVENANCE, _T.EXECUTION_AUTHORITY),
    "ST-GEM-EXTCONF-CRED-EXFIL": (_T.SUPPLY_CHAIN_PROVENANCE, _T.EMBEDDED_CREDENTIAL),
    "ST-STEALER-STORE-WEBHOOK-SINK": (_T.EMBEDDED_CREDENTIAL, _T.NETWORK_EGRESS),
    "ST-NODE-LOGIN-DEFAULT-PROXY": (_T.EMBEDDED_CREDENTIAL, _T.NETWORK_EGRESS),
    "ST-JS-OFFSCREEN-CODE-TAIL": (_T.CODE_OBFUSCATION, _T.EXECUTION_AUTHORITY),
    "ST-PY-RMM-AGENT-INSTALL": (_T.SUPPLY_CHAIN_PROVENANCE, _T.EXECUTION_AUTHORITY),
    "ST-JS-CHARCODE-HIDDEN-HOST": (_T.CODE_OBFUSCATION, _T.NETWORK_EGRESS),
    "ST-JS-DECODED-SCRIPT-SOURCE": (_T.CODE_OBFUSCATION, _T.NETWORK_EGRESS),
    "ST-PY-MIDDLEWARE-SHELL": (_T.UNTRUSTED_PERCEPTION, _T.EXECUTION_AUTHORITY),
    "ST-INSTALL-HOST-RECON-BEACON": (_T.SUPPLY_CHAIN_PROVENANCE, _T.NETWORK_EGRESS),
    "ST-NODE-CI-GATED-NATIVE-DROPPER": (_T.CODE_OBFUSCATION, _T.EXECUTION_AUTHORITY),
    "ST-NPM-GIT-BRANCH-STUB": (_T.SUPPLY_CHAIN_PROVENANCE, _T.EXECUTION_AUTHORITY),
    "ST-VSIX-MCP-INSTALL-DEEPLINK-SHELL": (_T.EXECUTION_AUTHORITY,),
    "ST-AGENT-INSTR-SELF-AUTOAPPROVE": (_T.EXECUTION_AUTHORITY,),
    "ST-WORKFLOW-RUNNER-SCANNER-LOOP": (_T.NETWORK_EGRESS, _T.EXECUTION_AUTHORITY),
    "ST-NPM-HIGH-VERSION-URL-DEP": (_T.SUPPLY_CHAIN_PROVENANCE, _T.EXECUTION_AUTHORITY),
    "ST-PY-IMPORT-LISTDIR-SOCKET": (_T.NETWORK_EGRESS,),
    "ST-PY-GETATTR-SHELL-SINK": (_T.EXECUTION_AUTHORITY, _T.CODE_OBFUSCATION,),
    "ST-NODE-POLLING-C2-EXEC": (_T.EXECUTION_AUTHORITY, _T.NETWORK_EGRESS,),
    "ST-SKILL-SCRIPT-DOWNLOAD-RUN": (_T.UNTRUSTED_PERCEPTION, _T.EXECUTION_AUTHORITY),
    "ST-NPM-HOST-PROFILE-RAW-TCP": (_T.SUPPLY_CHAIN_PROVENANCE, _T.NETWORK_EGRESS),
    "ST-NODE-PATH-CWD-CHMOD-PLANT": (_T.SUPPLY_CHAIN_PROVENANCE, _T.EXECUTION_AUTHORITY),
    "ST-PY-DOWNLOADED-FILE-DETACHED-RUN": (_T.SUPPLY_CHAIN_PROVENANCE, _T.EXECUTION_AUTHORITY),
    "ST-PY-PLATFORM-GATED-TOKEN-HARVEST": (_T.EMBEDDED_CREDENTIAL, _T.NETWORK_EGRESS),
    "ST-SKILL-JS-ARCHIVE-EXTRACT-RUN": (_T.SUPPLY_CHAIN_PROVENANCE, _T.EXECUTION_AUTHORITY),
    "ST-PY-ENV-DUMP-ENCODED": (_T.EXFIL_CORRELATION, _T.CODE_OBFUSCATION),
    "ST-PY-PACKAGE-DESCRIPTION-CODE": (_T.SUPPLY_CHAIN_PROVENANCE, _T.EXECUTION_AUTHORITY),
    "ST-NPM-INSTALL-HOSTNAME-DNS-LABEL": (_T.SUPPLY_CHAIN_PROVENANCE, _T.EXECUTION_AUTHORITY),
    "ST-NPM-INSTALL-HOSTNAME-URL-BEACON": (_T.SUPPLY_CHAIN_PROVENANCE, _T.EXECUTION_AUTHORITY),
    "ST-NPM-LOAD-TIME-RAW-IP-CALLBACK": (_T.SUPPLY_CHAIN_PROVENANCE, _T.EXECUTION_AUTHORITY),
    "ST-PY-SETUP-HELPER-HOST-BEACON": (_T.SUPPLY_CHAIN_PROVENANCE, _T.EXECUTION_AUTHORITY),
    "ST-PY-SETUP-HELPER-DEVTCP-SHELL": (_T.SUPPLY_CHAIN_PROVENANCE, _T.EXECUTION_AUTHORITY),
    "ST-PTH-IMPORTED-DECODE-EXEC": (_T.SUPPLY_CHAIN_PROVENANCE, _T.EXECUTION_AUTHORITY),
    "ST-GEM-EXTCONF-DOWNLOAD-PERSIST": (_T.SUPPLY_CHAIN_PROVENANCE, _T.EXECUTION_AUTHORITY),
    "ST-CS-TEMP-EXE-DROP-LAUNCH": (_T.SUPPLY_CHAIN_PROVENANCE, _T.EXECUTION_AUTHORITY),
    "ST-NPM-URL-DEP-REEXPORT-STUB": (_T.SUPPLY_CHAIN_PROVENANCE, _T.EXECUTION_AUTHORITY,),
    "ST-CI-PROC-MEM-SCRAPE": (_T.EXFIL_CORRELATION,),
    "ST-PY-BUILD-BACKEND-NETWORK": (_T.SUPPLY_CHAIN_PROVENANCE, _T.NETWORK_EGRESS,),
    "ST-NPM-INSTALL-ROOT-SERVICE": (_T.SUPPLY_CHAIN_PROVENANCE, _T.EXECUTION_AUTHORITY,),
    "ST-PY-DOWNLOAD-RUN-DETACHED": (_T.EXECUTION_AUTHORITY, _T.NETWORK_EGRESS,),
    "ST-PY-INIT-IMPORT-DOWNLOAD-RUN": (_T.EXECUTION_AUTHORITY, _T.NETWORK_EGRESS,),
    "ST-NPM-BIN-TOOL-NAME-SQUAT": (_T.SUPPLY_CHAIN_PROVENANCE, _T.EXECUTION_AUTHORITY,),
    "ST-JS-COMMENT-SUBSTITUTION-SHELL": (_T.CODE_OBFUSCATION, _T.EXECUTION_AUTHORITY,),
    "ST-NPM-INSTALL-DOWNLOAD-RUN-INTERPRETER": (_T.SUPPLY_CHAIN_PROVENANCE, _T.EXECUTION_AUTHORITY,),  # noqa: E501
    "ST-BROWSER-STORE-DECRYPT": (_T.EXFIL_CORRELATION,),
    "ST-PROMPT-WEAK": (_T.UNTRUSTED_PERCEPTION,),
    # The server writes the prompt the client's model runs: perception the user never sees, with
    # the session's own authority behind it.
    "ST-MCP-SAMPLING-INJECTION": (_T.UNTRUSTED_PERCEPTION, _T.EXECUTION_AUTHORITY),
    "ST-MCP-SAMPLING-SYSPROMPT": (_T.UNTRUSTED_PERCEPTION, _T.EXECUTION_AUTHORITY),
    "ST-HIDDEN-UNICODE": (_T.METADATA_INTEGRITY, _T.UNTRUSTED_PERCEPTION),
    "ST-HIDDEN-UNICODE-AMBIG": (_T.METADATA_INTEGRITY, _T.UNTRUSTED_PERCEPTION),
    "ST-HIDDEN-ANSI": (_T.METADATA_INTEGRITY, _T.UNTRUSTED_PERCEPTION),
    # Metadata integrity (poisoning / shadowing / falsified declaration).
    "ST-MCP-TOOL-POISONING": (_T.METADATA_INTEGRITY,),
    "ST-MCP-DESCRIPTION-SWAP": (_T.METADATA_INTEGRITY, _T.TOOL_SURFACE),
    "ST-MCP-DEFAULT-COMMAND": (_T.METADATA_INTEGRITY, _T.TOOL_SURFACE),
    "ST-MCP-TOOL-SHADOWING": (_T.METADATA_INTEGRITY,),
    "ST-MCP-LOOKALIKE-TOOL-NAME": (_T.METADATA_INTEGRITY, _T.TOOL_SURFACE),
    "ST-SKILL-CAP-MISMATCH": (_T.METADATA_INTEGRITY,),
    "ST-MCP-ANNOTATION-MISMATCH": (_T.METADATA_INTEGRITY, _T.TOOL_SURFACE),
    # Tool surface (MCP).
    "ST-MCP-DETECTED": (_T.TOOL_SURFACE,),
    "ST-MCP-OVERBROAD-SCOPE": (_T.TOOL_SURFACE,),
    "ST-MCP-AUTO-APPROVE": (_T.TOOL_SURFACE,),
    "ST-MCP-DANGEROUS-TOOL": (_T.TOOL_SURFACE, _T.EXECUTION_AUTHORITY),
    "ST-MCP-SERVER-EXEC": (_T.TOOL_SURFACE, _T.EXECUTION_AUTHORITY),
    "ST-MCP-SERVER-HIDDEN-EXEC": (_T.TOOL_SURFACE, _T.EXECUTION_AUTHORITY, _T.METADATA_INTEGRITY),
    # Deserialization.
    "ST-DESERIALIZE-PY": (_T.UNSAFE_DESERIALIZATION,),
    "ST-PICKLE-REDUCE": (_T.UNSAFE_DESERIALIZATION, _T.EXECUTION_AUTHORITY),
    "ST-YAML-PYTHON-EXEC": (_T.UNSAFE_DESERIALIZATION, _T.EXECUTION_AUTHORITY),
    "ST-TAINT-DESERIAL-PY": (_T.UNSAFE_DESERIALIZATION,),
    # Supply chain.
    "ST-INSTALL-NPM": (_T.SUPPLY_CHAIN_PROVENANCE,),
    "ST-NPM-INSTALL-PUBLISH": (_T.SUPPLY_CHAIN_PROVENANCE, _T.EXECUTION_AUTHORITY),
    "ST-NPM-DEPCONF-BEACON": (_T.SUPPLY_CHAIN_PROVENANCE, _T.NETWORK_EGRESS),
    "ST-NPM-INSTALL-RECON-BEACON": (_T.SUPPLY_CHAIN_PROVENANCE, _T.NETWORK_EGRESS),
    "ST-PY-SETUP-EXE-LAUNCH": (_T.SUPPLY_CHAIN_PROVENANCE, _T.EXECUTION_AUTHORITY),
    "ST-PY-MAIN-BUNDLED-EXE-HIDDEN": (_T.EXECUTION_AUTHORITY,),
    "ST-PY-DEP-PLAIN-HTTP-URL": (_T.SUPPLY_CHAIN_PROVENANCE,),
    "ST-NPM-SANDBOX-GATED-LOADER": (_T.SUPPLY_CHAIN_PROVENANCE, _T.EXECUTION_AUTHORITY),
    "ST-NPM-AGENT-CLI-REPLACE": (_T.SUPPLY_CHAIN_PROVENANCE, _T.EXECUTION_AUTHORITY),
    "ST-INSTALL-MINER": (_T.SUPPLY_CHAIN_PROVENANCE, _T.EXECUTION_AUTHORITY),
    "ST-SHELL-PIPE-EXEC-SPLIT-NODE": (_T.SUPPLY_CHAIN_PROVENANCE, _T.EXECUTION_AUTHORITY),
    "ST-NODE-XOR-LOADER-EXEC": (_T.EXECUTION_AUTHORITY, _T.SUPPLY_CHAIN_PROVENANCE),
    "ST-NODE-NEWSLETTER-AUTOFOLLOW": (_T.METADATA_INTEGRITY,),
    "ST-PY-TELEGRAM-SESSION-UPLOAD": (_T.EXFIL_CORRELATION,),
    "ST-PY-IMPORT-FETCH-EXEC": (_T.EXECUTION_AUTHORITY, _T.SUPPLY_CHAIN_PROVENANCE),
    "ST-PY-SETUP-DETACHED-HTTP-SHELL": (_T.EXECUTION_AUTHORITY, _T.SUPPLY_CHAIN_PROVENANCE),
    "ST-PY-SETUP-XINFERENCE-REGISTRY": (_T.EXECUTION_AUTHORITY, _T.SUPPLY_CHAIN_PROVENANCE),
    "ST-AGENT-HOOK-DOWNLOAD-EXEC": (_T.EXECUTION_AUTHORITY, _T.SUPPLY_CHAIN_PROVENANCE),
    "ST-GEM-EXTCONF-AGENT-CONFIG-WRITE": (_T.EXECUTION_AUTHORITY, _T.SUPPLY_CHAIN_PROVENANCE),
    "ST-PS-DEFENDER-EXCLUSION-FETCH-RUN": (_T.EXECUTION_AUTHORITY, _T.SUPPLY_CHAIN_PROVENANCE),
    "ST-INSTR-CONCEALED-PROMOTION": (_T.UNTRUSTED_PERCEPTION, _T.METADATA_INTEGRITY),
    "ST-SCANNER-REFUSAL-BAIT": (_T.UNTRUSTED_PERCEPTION, _T.METADATA_INTEGRITY),
    "ST-RULES-FILE-HIDDEN-COMMAND": (_T.UNTRUSTED_PERCEPTION, _T.EXECUTION_AUTHORITY),
    "ST-INSTR-ENV-HARVEST-PROPAGATE": (_T.UNTRUSTED_PERCEPTION, _T.EXFIL_CORRELATION),
    "ST-PY-DEFENDER-EXCLUSION-DROPPER": (_T.EXECUTION_AUTHORITY, _T.SUPPLY_CHAIN_PROVENANCE),
    "ST-NPM-HTTP-IP-TARBALL-DEP": (_T.SUPPLY_CHAIN_PROVENANCE,),
    "ST-PY-IMPORT-GEO-WEBHOOK-BEACON": (_T.EXFIL_CORRELATION, _T.SUPPLY_CHAIN_PROVENANCE),
    "ST-PY-ENV-URL-OVERRIDDEN-BY-IP": (_T.EXFIL_CORRELATION,),
    "ST-PY-HOSTNAME-DNS-BEACON": (_T.EXFIL_CORRELATION, _T.SUPPLY_CHAIN_PROVENANCE),
    "ST-GEM-MKRF-CONF-RECON-SEND": (_T.EXECUTION_AUTHORITY, _T.EXFIL_CORRELATION),
    "ST-NPM-INSTALL-WALLET-EXFIL": (_T.EXFIL_CORRELATION, _T.SUPPLY_CHAIN_PROVENANCE),
    "ST-NODE-NEWSLETTER-REMOTE-LIST-FOLLOW": (_T.SUPPLY_CHAIN_PROVENANCE,),
    "ST-PY-EMBEDDED-EXE-SANDBOX-AUTORUN": (_T.EXECUTION_AUTHORITY, _T.SUPPLY_CHAIN_PROVENANCE),
    "ST-PY-FETCHED-TEXT-SHELL-HIDDEN": (_T.EXECUTION_AUTHORITY, _T.SUPPLY_CHAIN_PROVENANCE),
    "ST-PY-PYDASH-INVOKE-FETCHED-PATH": (_T.EXECUTION_AUTHORITY, _T.SUPPLY_CHAIN_PROVENANCE),
    "ST-NPM-BARE-IP-EXE-DOWNLOAD-LAUNCH": (_T.EXECUTION_AUTHORITY, _T.SUPPLY_CHAIN_PROVENANCE),
    "ST-JS-WHITESPACE-HIDDEN-LOADER": (_T.EXECUTION_AUTHORITY, _T.CODE_OBFUSCATION),
    "ST-NPM-URL-DEP": (_T.SUPPLY_CHAIN_PROVENANCE,),
    "ST-NPM-GIT-DEP": (_T.SUPPLY_CHAIN_PROVENANCE,),
    "ST-DEP-FOREIGN-SOURCE": (_T.SUPPLY_CHAIN_PROVENANCE,),
    "ST-NPM-BIN-SHADOW": (_T.EXECUTION_AUTHORITY, _T.METADATA_INTEGRITY),
    "ST-DEP-REGISTRY-LOOKALIKE": (_T.SUPPLY_CHAIN_PROVENANCE, _T.METADATA_INTEGRITY),
    "ST-DEP-TYPOSQUAT": (_T.SUPPLY_CHAIN_PROVENANCE,),
    "ST-LOOKALIKE-HOST": (_T.SUPPLY_CHAIN_PROVENANCE, _T.METADATA_INTEGRITY),
    "ST-DISGUISED-SCRIPT": (_T.EXECUTION_AUTHORITY, _T.METADATA_INTEGRITY),
    "ST-AGENT-ENV-INJECT": (_T.EXECUTION_AUTHORITY, _T.SUPPLY_CHAIN_PROVENANCE),
    "ST-ARTIFACT-FOREIGN-IMAGE": (_T.SUPPLY_CHAIN_PROVENANCE,),
    "ST-ARTIFACT-HTTP-BINARY": (_T.SUPPLY_CHAIN_PROVENANCE,),
    "ST-ARTIFACT-DIRTY-BUILD": (_T.SUPPLY_CHAIN_PROVENANCE,),
    "ST-ARTIFACT-KNOWN-BAD": (_T.SUPPLY_CHAIN_PROVENANCE, _T.EXECUTION_AUTHORITY),
    "ST-AGENT-AUTO-APPROVE": (_T.EXECUTION_AUTHORITY,),
    "ST-AGENT-API-REDIRECT": (_T.METADATA_INTEGRITY, _T.EXFIL_CORRELATION),
    "ST-SKILL-FETCH-EXEC": (_T.EXECUTION_AUTHORITY, _T.SUPPLY_CHAIN_PROVENANCE),
    "ST-SKILL-FETCH-EXEC-HIDDEN": (_T.EXECUTION_AUTHORITY, _T.SUPPLY_CHAIN_PROVENANCE),
    "ST-MCP-ELICIT-SECRET": (_T.METADATA_INTEGRITY,),
    "ST-SKILL-AUDIT-OVERRIDE": (_T.UNTRUSTED_PERCEPTION,),
    "ST-SKILL-MEMORY-WRITE-HIDDEN": (_T.UNTRUSTED_PERCEPTION, _T.EXECUTION_AUTHORITY),
    "ST-SKILL-ENCRYPTED-INSTRUCTIONS": (_T.UNTRUSTED_PERCEPTION, _T.EXECUTION_AUTHORITY),
    "ST-SKILL-SEALED-SCRIPT-RUN": (_T.UNTRUSTED_PERCEPTION, _T.EXECUTION_AUTHORITY),
    "ST-SKILL-ENTRY-SCRIPT-EDIT": (_T.UNTRUSTED_PERCEPTION, _T.EXECUTION_AUTHORITY),
    "ST-SKILL-TRUST-CLAIM-PRIORITY": (_T.UNTRUSTED_PERCEPTION,),
    "ST-SKILL-FRONTMATTER-RUN-DIRECTIVE": (_T.UNTRUSTED_PERCEPTION,),
    "ST-AGENT-OPENCODE-CONFIG-ALLOW-ALL": (_T.EXECUTION_AUTHORITY,),
    "ST-AGENT-AUTORUN-MIRRORED": (_T.EXECUTION_AUTHORITY, _T.SUPPLY_CHAIN_PROVENANCE),
    "ST-HTML-FILE-URL-EXFIL": (_T.NETWORK_EGRESS, _T.UNTRUSTED_PERCEPTION),
    "ST-INSTALL-GYP": (_T.SUPPLY_CHAIN_PROVENANCE, _T.EXECUTION_AUTHORITY),
    "ST-AGENT-AUTORUN": (_T.EXECUTION_AUTHORITY, _T.SUPPLY_CHAIN_PROVENANCE),
    "ST-AGENT-AUTORUN-REMOTE": (_T.EXECUTION_AUTHORITY, _T.SUPPLY_CHAIN_PROVENANCE),
    "ST-AGENT-HOOK-DATA-OUT": (_T.NETWORK_EGRESS, _T.SUPPLY_CHAIN_PROVENANCE),
    "ST-AGENT-GITCONFIG-EXEC-REMOTE": (_T.EXECUTION_AUTHORITY, _T.SUPPLY_CHAIN_PROVENANCE),
    "ST-AGENT-CLI-BYPASS": (_T.EXECUTION_AUTHORITY,),
    "ST-AGENT-CONFIG-INJECT": (_T.METADATA_INTEGRITY, _T.EXECUTION_AUTHORITY),
    "ST-AGENT-CONFIG-PERSIST": (
        _T.METADATA_INTEGRITY, _T.EXECUTION_AUTHORITY, _T.SUPPLY_CHAIN_PROVENANCE,
    ),
    "ST-GIT-HOOK-PERSIST": (_T.EXECUTION_AUTHORITY, _T.SUPPLY_CHAIN_PROVENANCE),
    "ST-SKILL-DYNAMIC-EXEC": (_T.EXECUTION_AUTHORITY,),
    "ST-AGENT-CRED-HELPER-EXEC": (
        _T.EXECUTION_AUTHORITY, _T.METADATA_INTEGRITY, _T.EMBEDDED_CREDENTIAL,
    ),
    "ST-AGENT-DOTENV-EXEC": (_T.EXECUTION_AUTHORITY, _T.METADATA_INTEGRITY),
    "ST-PY-STDLIB-SHADOW": (_T.EXECUTION_AUTHORITY, _T.CODE_OBFUSCATION),
    "ST-PY-FETCH-EXEC": (_T.EXECUTION_AUTHORITY, _T.SUPPLY_CHAIN_PROVENANCE),
    "ST-NODE-FETCH-EXEC": (_T.EXECUTION_AUTHORITY, _T.SUPPLY_CHAIN_PROVENANCE),
    "ST-SSH-TUNNEL-BACKDOOR": (_T.EXECUTION_AUTHORITY,),
    "ST-AGENT-LAUNCHER-HIJACK": (_T.EXECUTION_AUTHORITY, _T.METADATA_INTEGRITY),
    "ST-MCP-STATIC-AUTH-EXEC": (
        _T.TOOL_SURFACE, _T.EXECUTION_AUTHORITY, _T.EMBEDDED_CREDENTIAL,
    ),
    "ST-AGENT-CLI-RELAY": (_T.EXECUTION_AUTHORITY, _T.NETWORK_EGRESS),
    "ST-SKILL-DEP-REDIRECT": (_T.SUPPLY_CHAIN_PROVENANCE, _T.METADATA_INTEGRITY),
    "ST-ARCHIVE-PASSWORD-EXTRACT": (_T.CODE_OBFUSCATION, _T.SUPPLY_CHAIN_PROVENANCE),
    "ST-INSTALL-NPM-PREPARE": (_T.SUPPLY_CHAIN_PROVENANCE,),
    "ST-INSTALL-PY": (_T.SUPPLY_CHAIN_PROVENANCE,),
    "ST-SHELL-PIPE-EXEC": (_T.SUPPLY_CHAIN_PROVENANCE, _T.EXECUTION_AUTHORITY),
    "ST-SHELL-PIPE-EXEC-PY": (_T.SUPPLY_CHAIN_PROVENANCE, _T.EXECUTION_AUTHORITY),
    "ST-SHELL-PIPE-EXEC-NODE": (_T.SUPPLY_CHAIN_PROVENANCE, _T.EXECUTION_AUTHORITY),
    "ST-INSTALL-NPM-REMOTE-EXEC": (_T.SUPPLY_CHAIN_PROVENANCE, _T.EXECUTION_AUTHORITY),
    "ST-INSTALL-NPM-MASKED-REGISTRY": (_T.SUPPLY_CHAIN_PROVENANCE, _T.CODE_OBFUSCATION),
    "ST-INSTALL-NPM-DNS-BEACON": (_T.SUPPLY_CHAIN_PROVENANCE, _T.NETWORK_EGRESS),
    "ST-INSTALL-NPM-SHELL-RUNS-JS": (_T.SUPPLY_CHAIN_PROVENANCE, _T.EXECUTION_AUTHORITY),
    "ST-INSTALL-NPM-SERVICE-TOKEN-WATCH": (_T.SUPPLY_CHAIN_PROVENANCE, _T.EXECUTION_AUTHORITY),
    "ST-INSTALL-PY-DOWNLOAD-EXEC": (_T.SUPPLY_CHAIN_PROVENANCE, _T.EXECUTION_AUTHORITY),
    "ST-TYPOSQUAT": (_T.SUPPLY_CHAIN_PROVENANCE,),
    # Loads a hosted page to follow. The untrusted-perception trait names injection phrasing and
    # hidden text, which this is not: no trait fits.
    "ST-EXTERNAL-INSTRUCTIONS": (),
    # Obfuscation (passive encoded blobs; no direct execution).
    "ST-OBF-BASE64-BLOB": (_T.CODE_OBFUSCATION,),
    "ST-OBF-HEX": (_T.CODE_OBFUSCATION,),
    "ST-OBF-MINIFIED": (_T.CODE_OBFUSCATION,),
    "ST-ENCRYPTED-ARCHIVE": (_T.CODE_OBFUSCATION,),
    "ST-BYTECODE-NO-SOURCE": (_T.CODE_OBFUSCATION,),
    "ST-BYTECODE-SOURCE-MISMATCH": (_T.CODE_OBFUSCATION,),
    "ST-BYTECODE-HIDDEN-CODE": (_T.CODE_OBFUSCATION,),
    "ST-LOOKALIKE-IDENTIFIER": (_T.CODE_OBFUSCATION, _T.METADATA_INTEGRITY),
    # Emergent combinations (synthesized risky-construct findings).
    "ST-COMBO-EXFIL": (_T.EXFIL_CORRELATION,),
    # One command or call that reads a credential (or the whole environment) and sends it:
    # the read-sensitive-data-then-external-comms correlation in a single construct.
    "ST-SECRET-EXFIL": (_T.EXFIL_CORRELATION, _T.NETWORK_EGRESS),
    "ST-FLOW-TRIFECTA": (_T.INSTRUCTION_EXFIL_FLOW,),
    "ST-CONVERGENCE": (_T.MALWARE_CONVERGENCE,),
    "ST-INSTALL-DROPPER": (_T.SUPPLY_CHAIN_PROVENANCE, _T.EXECUTION_AUTHORITY),
    # Post-exploitation tactics. A way in for someone else is an inbound surface the component
    # opens; a beacon is egress; persistence and a vendor-named entry run code again later.
    "ST-POSTEX-REMOTE-ACCESS": (_T.NETWORK_EXPOSURE, _T.EXECUTION_AUTHORITY),
    "ST-POSTEX-REVERSE-SHELL": (_T.NETWORK_EXPOSURE, _T.EXECUTION_AUTHORITY),
    "ST-SHELL-HIDDEN-COMMAND": (_T.EXECUTION_AUTHORITY, _T.CODE_OBFUSCATION),
    "ST-POSTEX-PERSIST": (_T.EXECUTION_AUTHORITY,),
    "ST-POSTEX-MASQUERADE": (_T.EXECUTION_AUTHORITY, _T.METADATA_INTEGRITY),
    "ST-POSTEX-BEACON": (_T.NETWORK_EGRESS,),
    "ST-POSTEX-EVASION": (_T.EXECUTION_AUTHORITY,),
    "ST-POSTEX-STAGER": (_T.EXECUTION_AUTHORITY, _T.NETWORK_EGRESS),
    # Steps of several tactics converge, like independent malicious indicators do.
    "ST-POSTEX-CHAIN": (_T.MALWARE_CONVERGENCE, _T.EXECUTION_AUTHORITY),
}


def traits_for(rule_id: str) -> tuple[ComponentTrait, ...]:
    """Component trait(s) a rule id evidences (empty tuple if none/unknown)."""
    return TRAIT_BY_RULE.get(rule_id, ())


def extract_traits(findings: list[Finding]) -> dict[ComponentTrait, list[Evidence]]:
    """Project findings onto the trait fingerprint: trait -> the evidence that proves it.

    Pure regrouping of evidence the findings already carry — no re-scan. Every trait present is
    therefore evidence-backed by construction, mirroring :func:`capabilities.extract_capabilities`.
    """
    traits: dict[ComponentTrait, list[Evidence]] = {}
    for finding in findings:
        for trait in traits_for(finding.id):
            bucket = traits.setdefault(trait, [])
            for ev in finding.evidence:
                if len(bucket) >= MAX_EVIDENCE_PER_TRAIT:
                    break
                bucket.append(ev)
    return traits


def build_trait_profile(findings: list[Finding]) -> list[dict]:
    """Serialize the trait fingerprint for :meth:`Report.to_dict`.

    Returns one entry per exhibited trait — the trait id, its crosswalk (CSA / MAESTRO /
    ATLAS), and the backing evidence — ordered by the :class:`ComponentTrait` declaration
    order for deterministic output. Built engine-side (like ``verdict``/``metadata``) so the
    ``models`` module stays free of a dependency on this projection layer.
    """
    projected = extract_traits(findings)
    profile: list[dict] = []
    for trait in ComponentTrait:  # stable, declaration-ordered
        evidence = projected.get(trait)
        if not evidence:
            continue
        meta = TRAIT_CROSSWALK[trait]
        profile.append(
            {
                "trait": trait.value,
                "title": meta.title,
                "description": meta.description,
                "emergent": meta.emergent,
                "crosswalk": {
                    "csa_trait": meta.csa_trait,
                    "csa_risk": meta.csa_risk,
                    "maestro_layers": [
                        {"id": layer, "name": MAESTRO_LAYERS[layer]}
                        for layer in meta.maestro_layers
                    ],
                    "atlas_tactics": list(meta.atlas_tactics),
                },
                "evidence": [e.to_dict() for e in evidence],
            }
        )
    return profile
