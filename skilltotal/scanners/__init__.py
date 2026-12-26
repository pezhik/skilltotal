"""Scanner registry.

``SCANNERS`` is the ordered list of scanner instances the engine runs. ``all_rules()``
aggregates every declared :class:`RuleSpec` so the ``rules list`` command and the
capability engine share a single source of truth.
"""

from __future__ import annotations

from skilltotal.scanners.agent_approval import AgentApprovalScanner
from skilltotal.scanners.agent_config import AgentConfigScanner
from skilltotal.scanners.artifact_provenance import ArtifactProvenanceScanner
from skilltotal.scanners.base import RuleSpec, Scanner
from skilltotal.scanners.browser_store_decrypt import BrowserStoreDecryptScanner
from skilltotal.scanners.clipper import ClipperScanner
from skilltotal.scanners.compiled_run import CompiledRunScanner
from skilltotal.scanners.config_exec import ConfigExecScanner
from skilltotal.scanners.dependency_redirect import DependencyRedirectScanner
from skilltotal.scanners.dependency_source import DependencySourceScanner
from skilltotal.scanners.dependency_typosquat import DependencyTyposquatScanner
from skilltotal.scanners.disguised_script import DisguisedScriptScanner
from skilltotal.scanners.dynamic_code import DynamicCodeScanner
from skilltotal.scanners.email_exfil import EmailExfilScanner
from skilltotal.scanners.encrypted_archive import EncryptedArchiveScanner
from skilltotal.scanners.env_inject import EnvInjectScanner
from skilltotal.scanners.exposure import ExposureScanner
from skilltotal.scanners.fetch_tunnel_launcher import FetchTunnelLauncherScanner
from skilltotal.scanners.filesystem import FilesystemScanner
from skilltotal.scanners.html_file_exfil import HtmlFileExfilScanner
from skilltotal.scanners.injected_code_paths import InjectedCodePathsScanner
from skilltotal.scanners.install_payload import InstallPayloadScanner
from skilltotal.scanners.install_recon import InstallReconScanner
from skilltotal.scanners.install_scripts import InstallScriptsScanner
from skilltotal.scanners.invisible_unicode import InvisibleUnicodeScanner
from skilltotal.scanners.lookalike_host import LookalikeHostScanner
from skilltotal.scanners.lookalike_identifier import LookalikeIdentifierScanner
from skilltotal.scanners.mcp import McpScanner
from skilltotal.scanners.mcp_annotations import McpAnnotationScanner
from skilltotal.scanners.mcp_elicitation import McpElicitationScanner
from skilltotal.scanners.mcp_pinning import McpPinningScanner
from skilltotal.scanners.network import NetworkScanner
from skilltotal.scanners.npm_install_threats import NpmInstallThreatsScanner
from skilltotal.scanners.npm_supply import NpmSupplyScanner
from skilltotal.scanners.oauth_auth import OAuthAuthScanner
from skilltotal.scanners.oauth_discovery import OAuthDiscoveryInjectionScanner
from skilltotal.scanners.obfuscation import ObfuscationScanner
from skilltotal.scanners.opencode_config import OpencodeConfigScanner
from skilltotal.scanners.postex import PostExploitationScanner
from skilltotal.scanners.prompt_surface import PromptSurfaceScanner
from skilltotal.scanners.pth_exec import PthExecScanner
from skilltotal.scanners.pypi_malware import PyPiMalwareScanner
from skilltotal.scanners.python_ast import PythonAstScanner
from skilltotal.scanners.research_20261128 import Research20261128Scanner
from skilltotal.scanners.research_20261202 import Research20261202Scanner
from skilltotal.scanners.research_20261204 import Research20261204Scanner
from skilltotal.scanners.research_20261205 import Research20261205Scanner
from skilltotal.scanners.research_20261206 import Research20261206Scanner
from skilltotal.scanners.research_20261207 import Research20261207Scanner
from skilltotal.scanners.research_20261210 import Research20261210Scanner
from skilltotal.scanners.research_20261211 import Research20261211Scanner
from skilltotal.scanners.research_20261212 import Research20261212Scanner
from skilltotal.scanners.research_20261213 import Research20261213Scanner
from skilltotal.scanners.research_20261214 import Research20261214Scanner
from skilltotal.scanners.research_20261215 import Research20261215Scanner
from skilltotal.scanners.research_20261216 import Research20261216Scanner
from skilltotal.scanners.research_20261218 import Research20261218Scanner
from skilltotal.scanners.research_20261221 import Research20261221Scanner
from skilltotal.scanners.research_20261223 import Research20261223Scanner
from skilltotal.scanners.research_20261224 import Research20261224Scanner
from skilltotal.scanners.research_20261225 import Research20261225Scanner
from skilltotal.scanners.research_20261225b import Research20261225bScanner
from skilltotal.scanners.scoped_identity import ScopedIdentityScanner
from skilltotal.scanners.secret_exfil import SecretExfilScanner
from skilltotal.scanners.secrets import SecretsScanner
from skilltotal.scanners.sensitive_paths import SensitivePathScanner
from skilltotal.scanners.shell_evasion import ShellEvasionScanner
from skilltotal.scanners.shell_exec import ShellExecScanner
from skilltotal.scanners.shell_script import ShellScriptScanner
from skilltotal.scanners.skill_directives import SkillDirectivesScanner
from skilltotal.scanners.skill_fetch_exec import SkillFetchExecScanner
from skilltotal.scanners.stdlib_shadow import StdlibShadowScanner
from skilltotal.scanners.trojan_runtime import TrojanRuntimeScanner
from skilltotal.scanners.unpacked_code import UnpackedCodeScanner
from skilltotal.scanners.workflow_exfil import WorkflowExfilScanner
from skilltotal.scanners.yaml_exec import YamlExecScanner

SCANNERS: list[Scanner] = [
    PythonAstScanner(),
    ShellExecScanner(),
    ShellScriptScanner(),
    ShellEvasionScanner(),
    PostExploitationScanner(),
    FilesystemScanner(),
    SensitivePathScanner(),
    NetworkScanner(),
    OAuthAuthScanner(),
    OAuthDiscoveryInjectionScanner(),
    ScopedIdentityScanner(),
    InstallScriptsScanner(),
    InstallPayloadScanner(),
    DynamicCodeScanner(),
    ObfuscationScanner(),
    UnpackedCodeScanner(),
    PthExecScanner(),
    McpScanner(),
    PromptSurfaceScanner(),
    InvisibleUnicodeScanner(),
    SecretsScanner(),
    ExposureScanner(),
    EncryptedArchiveScanner(),
    EmailExfilScanner(),
    SecretExfilScanner(),
    AgentConfigScanner(),
    ConfigExecScanner(),
    StdlibShadowScanner(),
    PyPiMalwareScanner(),
    ClipperScanner(),
    NpmSupplyScanner(),
    NpmInstallThreatsScanner(),
    InstallReconScanner(),
    ArtifactProvenanceScanner(),
    AgentApprovalScanner(),
    SkillFetchExecScanner(),
    SkillDirectivesScanner(),
    OpencodeConfigScanner(),
    McpPinningScanner(),
    McpElicitationScanner(),
    McpAnnotationScanner(),
    DependencyRedirectScanner(),
    WorkflowExfilScanner(),
    HtmlFileExfilScanner(),
    FetchTunnelLauncherScanner(),
    EnvInjectScanner(),
    DependencySourceScanner(),
    DependencyTyposquatScanner(),
    DisguisedScriptScanner(),
    LookalikeHostScanner(),
    LookalikeIdentifierScanner(),
    CompiledRunScanner(),
    TrojanRuntimeScanner(),
    Research20261128Scanner(),
    Research20261202Scanner(),
    Research20261204Scanner(),
    Research20261205Scanner(),
    Research20261206Scanner(),
    Research20261207Scanner(),
    Research20261210Scanner(),
    Research20261211Scanner(),
    Research20261212Scanner(),
    Research20261213Scanner(),
    Research20261214Scanner(),
    Research20261215Scanner(),
    Research20261216Scanner(),
    Research20261218Scanner(),
    Research20261221Scanner(),
    Research20261223Scanner(),
    Research20261224Scanner(),
    Research20261225Scanner(),
    Research20261225bScanner(),
    BrowserStoreDecryptScanner(),
    YamlExecScanner(),
    InjectedCodePathsScanner(),
]


def all_rules() -> list[RuleSpec]:
    rules: list[RuleSpec] = []
    for scanner in SCANNERS:
        rules.extend(scanner.rules)
    return rules


def rule_by_id() -> dict[str, RuleSpec]:
    return {r.id: r for r in all_rules()}


__all__ = ["SCANNERS", "all_rules", "rule_by_id", "Scanner", "RuleSpec"]
