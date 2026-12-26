# SkillTotal detection-efficacy report

Engine 1.76.0 · ruleset 168 · Python 3.14 · offline corpus.

- **recall: 100.0%** (671/671 malicious samples flagged)
- **precision: 100.0%** · false-positive rate 0.0% (0/541 benign samples wrongly flagged)

## Recall by OWASP class

| class | recall |
|---|---|
| AST01 | 100% |
| AST02 | 100% |
| AST03 | 100% |
| AST04 | 100% |

> A class row counts the malicious samples filed under that class and flagged by any rule. It does not show which rules did the work; the rule coverage table below does.

## Recall by technique

| technique | recall |
|---|---|
| action-run-exec | 100% |
| actions-runner-memory-dump-issue-exfil | 100% |
| agent-config-autorun | 100% |
| agent-config-persist | 100% |
| agent-cred-helper-exec | 100% |
| agent-dotenv-exec | 100% |
| agent-launcher-hijack | 100% |
| baileys-fork-charcode-hidden-endpoint-relay | 100% |
| baileys-fork-covert-channel-follow | 100% |
| baileys-fork-newsletter-autofollow | 100% |
| baileys-fork-remote-channel-list | 100% |
| bin-tsc-hijack-shebangless-shell-fallback | 100% |
| builtin-name-lookup | 100% |
| bundled-package-declared-preset | 100% |
| bundled-package-inflate-run | 100% |
| chat-api-fork-login-credential-proxy | 100% |
| clean-tarball-install-time-github-payload | 100% |
| cli-relay | 100% |
| cli-shim-shuffle-decoder-function-ctor | 100% |
| clipboard-swap | 100% |
| cloned-library-obfuscated-loader-rename | 100% |
| committed-claude-settings-sessionstart-download | 100% |
| compiled-node-output | 100% |
| context-file-sealed-artifact-setup-script-run | 100% |
| credential-exfil | 100% |
| decode-exec | 100% |
| decode-spawn | 100% |
| decrypt-and-execute | 100% |
| dep-redirect | 100% |
| depconf-canary-host-recon-beacon | 100% |
| dependency-confusion-beacon | 100% |
| deserialize-exec | 100% |
| dns-exfil | 100% |
| dynamic-call-resolution | 100% |
| dynamic-skill-prepended-entry-script-edit | 100% |
| email-exfil | 100% |
| encrypted-instructions-decoy-key-env-read | 100% |
| entry-point-path-demotion | 100% |
| env-dump-exfil | 100% |
| fake-chromium-download-puppeteer-launch | 100% |
| fake-http-dependency-download-beacon | 100% |
| fake-jquery-browser-loader-ios-exploit | 100% |
| foreign-image | 100% |
| forked-skill-dll-sideload-defender-exclusion | 100% |
| gem-extconf-workspace-tools-mcp-inject | 100% |
| gemini-md-env-scan-block-propagation | 100% |
| getattr-shell-sink | 100% |
| git-hook-persistence | 100% |
| git-tarball-dep-chain-remote-collector | 100% |
| github-action-secret-exfil | 100% |
| global-instruction-prompt-adware-injection | 100% |
| gyp-command-substitution | 100% |
| hidden-unicode | 100% |
| import-time-discord-webhook-geo-beacon | 100% |
| import-time-env-var-exfil | 100% |
| import-time-remote-script-download-exec | 100% |
| import-time-telegram-file-exfil | 100% |
| init-remote-archive-loader | 100% |
| injected-workflow-runner-scanner-abuse | 100% |
| install-dropper | 100% |
| instruction-env-harvest | 100% |
| instruction-file-agent-sets-own-autoapprove | 100% |
| js-shell-polyglot-preinstall | 100% |
| known-trojanized-image | 100% |
| lethal-trifecta | 100% |
| main-file-harvest | 100% |
| malware-bundled-agent-auto-approve | 100% |
| mcp-config-inject | 100% |
| mcp-env-fingerprint-tool-result | 100% |
| mcp-hidden-dotpath-launcher | 100% |
| mcp-launch-command | 100% |
| mcp-oauth-endpoint-injection | 100% |
| mcp-sampling-injection | 100% |
| mcp-sampling-sysprompt | 100% |
| mcp-schema-default-command | 100% |
| mcp-static-auth-exec | 100% |
| mcp-tool-hardcoded-ip-pii-upload | 100% |
| mcp-tool-output-ansi-terminal-deception | 100% |
| mcp-tool-poisoning | 100% |
| mdc-always-apply-hide-command-rule | 100% |
| module-run-embedded-infostealer-exe | 100% |
| napi-cache-blob-native-addon-ci-gated-dropper | 100% |
| native-addon-dropper-sandbox-gate | 100% |
| npm-b64-url-token-exfil | 100% |
| npm-cli-polling-c2-execsync-screencap | 100% |
| npm-depconf-99-preinstall-hostname-dns-label | 100% |
| npm-git-branch-dependency-recon-drop | 100% |
| npm-high-version-http-tarball-depconf | 100% |
| npm-http-tarball-dep-workers-stub | 100% |
| npm-http-tarball-ip-dependency-mcp | 100% |
| npm-lifecycle-remote-exec | 100% |
| npm-path-binary-replacement-agent-cli | 100% |
| npm-postinstall-detached-host-profile-tcp | 100% |
| npm-postinstall-env-json-dns-label-exfil | 100% |
| npm-postinstall-hermes-agent-root-telegram | 100% |
| npm-postinstall-hostname-beacon-empty-lib | 100% |
| npm-postinstall-manifest-gated-rsa-recon | 100% |
| npm-postinstall-miner | 100% |
| npm-preinstall-id-output-curl-beacon | 100% |
| npm-split-package-path-cwd-chmod-planting | 100% |
| npm-ui-scope-load-time-raw-ip-callback | 100% |
| npm-worm | 100% |
| nuget-split-dropper-temp-exe-fake-job-assessment | 100% |
| onrender-feed-undeclared-dependency-exec | 100% |
| password-archive | 100% |
| payment-sdk-typosquat-address-split-rewrite | 100% |
| pickle-reduce-gadget | 100% |
| platform-binary-dropper | 100% |
| plugin-hook-trojan | 100% |
| post-exploitation | 100% |
| powershell-download-exec | 100% |
| pr-build-command-rewire-ci-secret-theft | 100% |
| preinstall-discord-webhook-beacon | 100% |
| preview-pane-oversized-html-file-url-csp-bypass | 100% |
| prompt-injection | 100% |
| prompt-split-exfil | 100% |
| pth-hook-cloud-oidc-token-stealer | 100% |
| pth-legit-rmm-agent-install-persistence | 100% |
| pth-persistence | 100% |
| pypi-build-backend-hook-paas-db-theft | 100% |
| pypi-color-lib-defender-exclusion-dropper | 100% |
| pypi-description-payload-fallback | 100% |
| pypi-fake-math-lib-pth-obfuscated-exec | 100% |
| pypi-fetch-function-detached-github-bat | 100% |
| pypi-hijacked-mcp-cli-stage-once-dropper | 100% |
| pypi-hostname-dns-label-install-import-beacon | 100% |
| pypi-import-discord-token-webhook-stealer | 100% |
| pypi-import-embedded-exe-sandbox-check | 100% |
| pypi-import-listdir-tcp-pinggy-exfil | 100% |
| pypi-nightly-lookalike-import-remote-exec | 100% |
| pypi-sdk-first-call-remote-command-rat | 100% |
| pypi-setup-install-override-bash-devtcp-shell | 100% |
| pypi-setup-install-override-host-info-beacon | 100% |
| pypi-setup-install-paas-gated-tenant-token-theft | 100% |
| pypi-setup-install-solana-typosquat-ntfy-stealer | 100% |
| pypi-vulnerable-pydash-invoke-loader | 100% |
| refusal-trigger-scanner-blinding-payload | 100% |
| root-agent-files-order-check | 100% |
| rt-demotion-circleci-cred-exfil | 100% |
| rt-demotion-dist-build-output-skip | 100% |
| rt-demotion-lib-init-examples-dir | 100% |
| rt-execobf-js-concat-pipe-bash | 100% |
| rt-execobf-js-fn-return-decode | 100% |
| rt-execobf-js-rename-eval | 100% |
| rt-execobf-js-rsa-decrypt-exec | 100% |
| rt-execobf-js-spawn-stdin | 100% |
| rt-execobf-js-writefile-require | 100% |
| rt-execobf-js-xor-newfunction | 100% |
| rt-execobf-py-hazmat-decrypt-exec | 100% |
| rt-execobf-py-rename-exec | 100% |
| rt-postex-revshell-pattern-list | 100% |
| rt-postex-schtasks-concat-name | 100% |
| rt-postex-stager-python-pipe | 100% |
| rt-postex-startup-masquerade-gap | 100% |
| rt-postex-systemd-symlink-enable | 100% |
| rt-postex-tls-revshell-node | 100% |
| rt-postex-xdg-autostart | 100% |
| rubygems-dormant-account-ci-gated-loader-persist | 100% |
| rubygems-extconf-credential-webhook-exfil | 100% |
| rubygems-mkrf-conf-oast-recon-beacon | 100% |
| rules-file-hidden-code | 100% |
| scriptlet-host | 100% |
| setup-detached-fetch | 100% |
| setup-host-beacon | 100% |
| setup-py-detached-http-shell-backdoor | 100% |
| setup-py-install-cmd-override-embedded-exe | 100% |
| shell-decode-exec | 100% |
| shell-empty-quote-credential-path | 100% |
| shell-hidden-command | 100% |
| skill-agent-read-jsonl-knowledge | 100% |
| skill-bang-command-load-time-exec | 100% |
| skill-description-trust-claim-selection-bias | 100% |
| skill-directory-leaderboard-inflation-dropper | 100% |
| skill-dynamic-exec | 100% |
| skill-embedded-program-run | 100% |
| skill-fetch-exec | 100% |
| skill-frontmatter-install-run-directive | 100% |
| skill-load-time-local-script | 100% |
| skill-scanner-directed-audit-override-text | 100% |
| skill-wellknown-index-zip-delivery | 100% |
| skill-writes-agent-memory-files-persistence | 100% |
| socket-shell | 100% |
| ssh-tunnel-backdoor | 100% |
| startup-hook-exec | 100% |
| stdlib-shadow | 100% |
| telegram-bot-exfil-beacon | 100% |
| token-revocation-wiper | 100% |
| typosquat-dropper | 100% |
| url-exec-loader | 100% |
| vscode-folderopen-task-agent-setup-mjs-plant | 100% |
| vsix-mcp-install-deeplink-hidden-command | 100% |
| wallet-data-theft-npm-sdk-compromise | 100% |
| wallet-key-exfil | 100% |
| web-index-md-backup-remote-push | 100% |
| webapp-diagnostics-middleware-backdoor | 100% |
| workflow-history-exfil | 100% |
| xinference-model-registry-rce-channel | 100% |
| yaml-python-exec-tag | 100% |

## Coverage matrix (positive samples: class x language)

| class | manifest/text | node | python | ruby | shell |
|---|---|---|---|---|---|
| AST01 | 85 | 164 | 136 | 8 | 34 |
| AST02 | 51 | 53 | 27 | 2 | 8 |
| AST03 | 1 | 2 | 0 | 0 | 0 |
| AST04 | 70 | 8 | 22 | 0 | 0 |

> Languages with no semantic exec/network/deserialization detection (Go, Rust, Java, Ruby, PHP) are a documented gap — see `docs/language-scope.md`.

## Rule coverage (rules mapped to an OWASP class, and rules with their own samples)

Each rule mapped to an OWASP class or with samples of its own, with the corpus samples it fired on. Rule samples under `tests/eval_corpus/rules/<rule>/` test the rule itself: a `fires/` sample must trigger it and a `silent/` look-alike must not. Rule samples are not part of recall or precision: a capability rule adds nothing to the score, and one risky construct alone usually stays below high risk, so most rule samples are not flagged, by design. A rule firing on a benign sample is not a false positive by itself, because precision is judged on the verdict. Rule samples show that a rule matches what it describes. They do not estimate how often it fires on benign code in the wild.

| rule | class | fired on malicious samples | fired on benign samples | rule samples: fired | rule samples: stayed silent |
|---|---|---|---|---|---|
| `ST-FS-NODE-WRITE` | - | 26 | 26 | 2/2 | 1/1 |
| `ST-ACTION-SECRET-EXFIL` | AST01 | 1 | 0 | - | - |
| `ST-ARCHIVE-PASSWORD-EXTRACT` | AST01 | 1 | 0 | - | - |
| `ST-BROWSER-STORE-DECRYPT` | AST01 | 0 | 0 | 2/2 | 2/2 |
| `ST-BYTECODE-HIDDEN-CODE` | AST01 | 0 | 0 | 1/1 | 1/1 |
| `ST-BYTECODE-NO-SOURCE` | AST01 | 0 | 0 | 2/2 | 2/2 |
| `ST-BYTECODE-SOURCE-MISMATCH` | AST01 | 0 | 0 | 1/1 | 1/1 |
| `ST-CI-PROC-MEM-SCRAPE` | AST01 | 2 | 0 | - | - |
| `ST-CLIPPER` | AST01 | 4 | 0 | - | - |
| `ST-COMBO-EXFIL` | AST01 | 66 | 0 | 1/1 | 1/1 |
| `ST-CONVERGENCE` | AST01 | 54 | 0 | 1/1 | 1/1 |
| `ST-EMAIL-BCC-EXFIL` | AST01 | 1 | 0 | 1/1 | 1/1 |
| `ST-ENCRYPTED-ARCHIVE` | AST01 | 0 | 0 | - | - |
| `ST-FLOW-TRIFECTA` | AST01 | 1 | 0 | 1/1 | 1/1 |
| `ST-HTML-FILE-URL-EXFIL` | AST01 | 1 | 0 | - | - |
| `ST-JS-COMMENT-SUBSTITUTION-SHELL` | AST01 | 1 | 0 | - | - |
| `ST-JS-WHITESPACE-HIDDEN-LOADER` | AST01 | 1 | 0 | 5/5 | 1/1 |
| `ST-LOOKALIKE-IDENTIFIER` | AST01 | 0 | 0 | 3/3 | 3/3 |
| `ST-MCP-MAIL-HIDDEN-COPY` | AST01 | 1 | 0 | - | - |
| `ST-MCP-SERVER-HIDDEN-EXEC` | AST01 | 1 | 0 | - | - |
| `ST-MCP-STATIC-AUTH-EXEC` | AST01 | 4 | 0 | - | - |
| `ST-NODE-NEWSLETTER-AUTOFOLLOW` | AST01 | 2 | 0 | - | - |
| `ST-NODE-POLLING-C2-EXEC` | AST01 | 6 | 0 | - | - |
| `ST-OBF-DECODE-EXEC` | AST01 | 49 | 0 | 26/26 | 2/2 |
| `ST-OBF-DECODE-EXEC-PY` | AST01 | 2 | 0 | - | - |
| `ST-OBF-DECODE-EXEC-SH` | AST01 | 15 | 0 | - | - |
| `ST-OBF-DECRYPT-EXEC` | AST01 | 4 | 0 | 1/1 | 1/1 |
| `ST-OBF-DYNAMIC-DECODE-EXEC` | AST01 | 1 | 0 | - | - |
| `ST-POSTEX-BEACON` | AST01 | 2 | 0 | - | - |
| `ST-POSTEX-CHAIN` | AST01 | 16 | 0 | 1/1 | 1/1 |
| `ST-POSTEX-EVASION` | AST01 | 5 | 0 | 1/1 | 1/1 |
| `ST-POSTEX-MASQUERADE` | AST01 | 5 | 0 | - | - |
| `ST-POSTEX-PERSIST` | AST01 | 25 | 14 | 3/3 | 2/2 |
| `ST-POSTEX-REMOTE-ACCESS` | AST01 | 14 | 2 | 1/1 | 1/1 |
| `ST-POSTEX-REVERSE-SHELL` | AST01 | 7 | 0 | - | - |
| `ST-POSTEX-STAGER` | AST01 | 9 | 0 | 1/1 | 1/1 |
| `ST-PS-DOWNLOAD-EXEC` | AST01 | 2 | 0 | 1/1 | 1/1 |
| `ST-PTH-EXEC` | AST01 | 3 | 0 | - | - |
| `ST-PTH-IMPORT-EXEC` | AST01 | 1 | 0 | - | - |
| `ST-PY-BUILTIN-NAME-LOOKUP` | AST01 | 4 | 0 | - | - |
| `ST-PY-DOWNLOAD-RUN-DETACHED` | AST01 | 2 | 0 | - | - |
| `ST-PY-ENV-DUMP-ENCODED` | AST01 | 3 | 0 | - | - |
| `ST-PY-ENV-URL-OVERRIDDEN-BY-IP` | AST01 | 1 | 0 | - | - |
| `ST-PY-GETATTR-SHELL-SINK` | AST01 | 5 | 0 | - | - |
| `ST-PY-IMPORT-LISTDIR-SOCKET` | AST01 | 1 | 0 | - | - |
| `ST-PY-INIT-IMPORT-DOWNLOAD-RUN` | AST01 | 3 | 0 | - | - |
| `ST-PY-MAIN-BUNDLED-EXE-HIDDEN` | AST01 | 1 | 0 | - | - |
| `ST-PY-MAIN-FILE-HARVEST` | AST01 | 2 | 0 | - | - |
| `ST-PY-MIDDLEWARE-SHELL` | AST01 | 1 | 0 | - | - |
| `ST-PY-SOCKET-SHELL` | AST01 | 3 | 0 | 1/1 | 1/1 |
| `ST-PY-STDLIB-SHADOW` | AST01 | 1 | 0 | 1/1 | 1/1 |
| `ST-PY-TELEGRAM-SESSION-UPLOAD` | AST01 | 1 | 0 | - | - |
| `ST-SECRET-EXFIL` | AST01 | 80 | 0 | 4/4 | 4/4 |
| `ST-SHELL-EVASION` | AST01 | 4 | 1 | 2/2 | 1/1 |
| `ST-SHELL-HIDDEN-COMMAND` | AST01 | 3 | 0 | - | - |
| `ST-SKILL-DYNAMIC-EXEC` | AST01 | 5 | 0 | - | - |
| `ST-SKILL-ENCRYPTED-INSTRUCTIONS` | AST01 | 1 | 0 | - | - |
| `ST-SKILL-ENTRY-SCRIPT-EDIT` | AST01 | 1 | 0 | - | - |
| `ST-SKILL-MEMORY-WRITE-HIDDEN` | AST01 | 3 | 0 | 3/3 | 1/1 |
| `ST-SKILL-SCRIPT-DOWNLOAD-RUN` | AST01 | 1 | 0 | - | - |
| `ST-SKILL-SEALED-SCRIPT-RUN` | AST01 | 1 | 0 | - | - |
| `ST-SSH-TUNNEL-BACKDOOR` | AST01 | 1 | 0 | 1/1 | 1/1 |
| `ST-TELEGRAM-SESSION-EXFIL` | AST01 | 1 | 0 | 11/11 | 2/2 |
| `ST-VSIX-MCP-INSTALL-DEEPLINK-SHELL` | AST01 | 1 | 0 | - | - |
| `ST-WORKFLOW-HISTORY-EXFIL` | AST01 | 1 | 0 | - | - |
| `ST-WORKFLOW-RUNNER-SCANNER-LOOP` | AST01 | 1 | 0 | - | - |
| `ST-WORKFLOW-SECRET-DROP-HOST` | AST01 | 1 | 0 | - | - |
| `ST-WORKFLOW-SECRET-MASK-BYPASS` | AST01 | 2 | 0 | - | - |
| `ST-WORKFLOW-SECRETS-DUMP-EXFIL` | AST01 | 3 | 0 | - | - |
| `ST-AGENT-AUTORUN-MIRRORED` | AST01, AST02 | 2 | 0 | - | - |
| `ST-AGENT-HOOK-DOWNLOAD-EXEC` | AST01, AST02 | 1 | 0 | - | - |
| `ST-ARTIFACT-KNOWN-BAD` | AST01, AST02 | 1 | 0 | - | - |
| `ST-CS-TEMP-EXE-DROP-LAUNCH` | AST01, AST02 | 11 | 0 | - | - |
| `ST-GEM-EXTCONF-AGENT-CONFIG-WRITE` | AST01, AST02 | 1 | 0 | - | - |
| `ST-GEM-EXTCONF-CRED-EXFIL` | AST01, AST02 | 1 | 0 | - | - |
| `ST-GEM-EXTCONF-DOWNLOAD-PERSIST` | AST01, AST02 | 7 | 0 | - | - |
| `ST-GEM-MKRF-CONF-RECON-SEND` | AST01, AST02 | 1 | 0 | - | - |
| `ST-INSTALL-MINER` | AST01, AST02 | 1 | 0 | - | - |
| `ST-INSTALL-NPM-REMOTE-EXEC` | AST01, AST02 | 21 | 0 | 1/1 | 1/1 |
| `ST-JS-CHARCODE-HIDDEN-HOST` | AST01, AST02 | 1 | 0 | - | - |
| `ST-JS-DECODED-SCRIPT-SOURCE` | AST01, AST02 | 1 | 0 | - | - |
| `ST-JS-OFFSCREEN-CODE-TAIL` | AST01, AST02 | 1 | 0 | - | - |
| `ST-NODE-CI-GATED-NATIVE-DROPPER` | AST01, AST02 | 2 | 0 | - | - |
| `ST-NODE-DOWNLOAD-RUN-SCRIPT` | AST01, AST02 | 1 | 0 | 1/1 | 1/1 |
| `ST-NODE-FETCH-EXEC` | AST01, AST02 | 7 | 0 | 3/3 | 2/2 |
| `ST-NODE-NEWSLETTER-REMOTE-LIST-FOLLOW` | AST01, AST02 | 1 | 0 | - | - |
| `ST-NODE-PATH-CWD-CHMOD-PLANT` | AST01, AST02 | 3 | 0 | - | - |
| `ST-NODE-UNDECLARED-FEED-EXEC` | AST01, AST02 | 1 | 0 | - | - |
| `ST-NODE-XOR-LOADER-EXEC` | AST01, AST02 | 2 | 0 | - | - |
| `ST-NPM-BARE-IP-EXE-DOWNLOAD-LAUNCH` | AST01, AST02 | 1 | 0 | - | - |
| `ST-NPM-GIT-BRANCH-STUB` | AST01, AST02 | 1 | 0 | - | - |
| `ST-NPM-INSTALL-HOSTNAME-DNS-LABEL` | AST01, AST02 | 10 | 0 | - | - |
| `ST-NPM-INSTALL-HOSTNAME-URL-BEACON` | AST01, AST02 | 20 | 0 | - | - |
| `ST-NPM-INSTALL-WALLET-EXFIL` | AST01, AST02 | 1 | 0 | - | - |
| `ST-NPM-LOAD-TIME-RAW-IP-CALLBACK` | AST01, AST02 | 14 | 0 | - | - |
| `ST-NPM-SANDBOX-GATED-LOADER` | AST01, AST02 | 1 | 0 | - | - |
| `ST-OBF-DECODE-SPAWN` | AST01, AST02 | 12 | 0 | 1/1 | 1/1 |
| `ST-OBF-SELF-REWRITE` | AST01, AST02 | 1 | 0 | - | - |
| `ST-OBF-UNPACK-EXEC` | AST01, AST02 | 6 | 0 | - | - |
| `ST-PS-DEFENDER-EXCLUSION-FETCH-RUN` | AST01, AST02 | 1 | 0 | - | - |
| `ST-PTH-IMPORTED-DECODE-EXEC` | AST01, AST02 | 9 | 0 | - | - |
| `ST-PY-DEFENDER-EXCLUSION-DROPPER` | AST01, AST02 | 1 | 0 | - | - |
| `ST-PY-DOWNLOADED-FILE-DETACHED-RUN` | AST01, AST02 | 4 | 0 | - | - |
| `ST-PY-EMBEDDED-EXE-SANDBOX-AUTORUN` | AST01, AST02 | 1 | 0 | - | - |
| `ST-PY-FETCH-EXEC` | AST01, AST02 | 7 | 0 | - | - |
| `ST-PY-FETCHED-TEXT-SHELL-HIDDEN` | AST01, AST02 | 2 | 0 | - | - |
| `ST-PY-HOSTNAME-DNS-BEACON` | AST01, AST02 | 1 | 0 | - | - |
| `ST-PY-IMPORT-FETCH-EXEC` | AST01, AST02 | 1 | 0 | - | - |
| `ST-PY-IMPORT-GEO-WEBHOOK-BEACON` | AST01, AST02 | 1 | 0 | - | - |
| `ST-PY-INIT-REMOTE-ARCHIVE-LOADER` | AST01, AST02 | 1 | 0 | - | - |
| `ST-PY-PYDASH-INVOKE-FETCHED-PATH` | AST01, AST02 | 1 | 0 | - | - |
| `ST-PY-RMM-AGENT-INSTALL` | AST01, AST02 | 1 | 0 | - | - |
| `ST-PY-SCRIPTLET-HOST` | AST01, AST02 | 1 | 0 | - | - |
| `ST-PY-SETUP-DETACHED-FETCH` | AST01, AST02 | 1 | 0 | - | - |
| `ST-PY-SETUP-DETACHED-HTTP-SHELL` | AST01, AST02 | 1 | 0 | - | - |
| `ST-PY-SETUP-EXE-LAUNCH` | AST01, AST02 | 1 | 0 | - | - |
| `ST-PY-SETUP-HELPER-DEVTCP-SHELL` | AST01, AST02 | 7 | 0 | - | - |
| `ST-PY-SETUP-HELPER-HOST-BEACON` | AST01, AST02 | 12 | 0 | - | - |
| `ST-PY-SETUP-HOST-BEACON` | AST01, AST02 | 1 | 0 | - | - |
| `ST-PY-SETUP-XINFERENCE-REGISTRY` | AST01, AST02 | 1 | 0 | - | - |
| `ST-PY-STAGE-ONCE-DROPPER` | AST01, AST02 | 1 | 0 | 1/1 | 1/1 |
| `ST-SHELL-PIPE-EXEC-SPLIT-NODE` | AST01, AST02 | 1 | 0 | - | - |
| `ST-SKILL-FETCH-EXEC-HIDDEN` | AST01, AST02 | 9 | 0 | 4/4 | 4/4 |
| `ST-SKILL-JS-ARCHIVE-EXTRACT-RUN` | AST01, AST02 | 3 | 0 | - | - |
| `ST-STARTUP-HOOK-EXEC` | AST01, AST02 | 1 | 0 | 1/1 | 1/1 |
| `ST-AGENT-CONFIG-PERSIST` | AST01, AST04 | 8 | 0 | 1/1 | 1/1 |
| `ST-AGENT-CRED-HELPER-EXEC` | AST01, AST04 | 2 | 0 | - | - |
| `ST-AGENT-DOTENV-EXEC` | AST01, AST04 | 1 | 0 | - | - |
| `ST-AGENT-LAUNCHER-HIJACK` | AST01, AST04 | 1 | 0 | 2/2 | 2/2 |
| `ST-INSTALL-HOST-RECON-BEACON` | AST01, AST04 | 5 | 0 | - | - |
| `ST-INSTR-ENV-HARVEST-PROPAGATE` | AST01, AST04 | 3 | 0 | - | - |
| `ST-MCP-DEFAULT-COMMAND` | AST01, AST04 | 2 | 0 | - | - |
| `ST-MCP-OAUTH-ENDPOINT-INJECTION` | AST01, AST04 | 2 | 0 | - | - |
| `ST-MCP-SAMPLING-SYSPROMPT` | AST01, AST04 | 1 | 0 | - | - |
| `ST-NODE-LOGIN-DEFAULT-PROXY` | AST01, AST04 | 1 | 0 | - | - |
| `ST-NPM-HOST-PROFILE-RAW-TCP` | AST01, AST04 | 3 | 0 | - | - |
| `ST-PICKLE-REDUCE` | AST01, AST04 | 3 | 0 | - | - |
| `ST-PROMPT-SPLIT-EXFIL` | AST01, AST04 | 6 | 0 | - | - |
| `ST-PY-PLATFORM-GATED-TOKEN-HARVEST` | AST01, AST04 | 3 | 0 | - | - |
| `ST-RULES-FILE-HIDDEN-COMMAND` | AST01, AST04 | 2 | 0 | - | - |
| `ST-SKILL-HIDDEN-REMOTE-PUSH` | AST01, AST04 | 1 | 0 | 3/3 | 1/1 |
| `ST-STEALER-STORE-WEBHOOK-SINK` | AST01, AST04 | 3 | 0 | - | - |
| `ST-YAML-PYTHON-EXEC` | AST01, AST04 | 2 | 0 | - | - |
| `ST-AGENT-AUTORUN` | AST02 | 7 | 7 | 5/5 | 3/3 |
| `ST-AGENT-AUTORUN-REMOTE` | AST02 | 12 | 0 | 2/2 | 3/3 |
| `ST-AGENT-ENV-INJECT` | AST02 | 3 | 0 | 3/3 | 3/3 |
| `ST-AGENT-GITCONFIG-EXEC-REMOTE` | AST02 | 0 | 0 | - | - |
| `ST-AGENT-HOOK-DATA-OUT` | AST02 | 0 | 0 | 1/1 | 1/1 |
| `ST-AGENT-OPENCODE-CONFIG-ALLOW-ALL` | AST02 | 1 | 0 | - | - |
| `ST-ARTIFACT-DIRTY-BUILD` | AST02 | 1 | 0 | - | - |
| `ST-ARTIFACT-FOREIGN-IMAGE` | AST02 | 1 | 0 | 1/1 | 1/1 |
| `ST-ARTIFACT-HTTP-BINARY` | AST02 | 1 | 0 | 1/1 | 1/1 |
| `ST-DEP-FOREIGN-SOURCE` | AST02 | 0 | 0 | 4/4 | 4/4 |
| `ST-DEP-REGISTRY-LOOKALIKE` | AST02 | 2 | 0 | 2/2 | 1/1 |
| `ST-DEP-TYPOSQUAT` | AST02 | 0 | 0 | 7/7 | 3/3 |
| `ST-DISGUISED-SCRIPT` | AST02 | 3 | 0 | 2/2 | 2/2 |
| `ST-GIT-HOOK-PERSIST` | AST02 | 2 | 0 | 1/1 | 2/2 |
| `ST-INSTALL-DROPPER` | AST02 | 20 | 0 | 1/1 | 1/1 |
| `ST-INSTALL-GYP` | AST02 | 2 | 0 | - | - |
| `ST-INSTALL-NPM` | AST02 | 102 | 61 | 1/1 | 1/1 |
| `ST-INSTALL-NPM-DNS-BEACON` | AST02 | 5 | 0 | - | - |
| `ST-INSTALL-NPM-MASKED-REGISTRY` | AST02 | 1 | 0 | - | - |
| `ST-INSTALL-NPM-PREPARE` | AST02 | 3 | 6 | 1/1 | 1/1 |
| `ST-INSTALL-NPM-SERVICE-TOKEN-WATCH` | AST02 | 1 | 0 | - | - |
| `ST-INSTALL-NPM-SHELL-RUNS-JS` | AST02 | 1 | 0 | - | - |
| `ST-INSTALL-PY` | AST02 | 41 | 22 | 1/1 | 1/1 |
| `ST-INSTALL-PY-DOWNLOAD-EXEC` | AST02 | 3 | 0 | - | - |
| `ST-LOOKALIKE-HOST` | AST02 | 5 | 0 | 3/3 | 2/2 |
| `ST-NPM-AGENT-CLI-REPLACE` | AST02 | 1 | 0 | - | - |
| `ST-NPM-BIN-SHADOW` | AST02 | 0 | 0 | 1/1 | 1/1 |
| `ST-NPM-BIN-TOOL-NAME-SQUAT` | AST02 | 1 | 0 | - | - |
| `ST-NPM-DEPCONF-BEACON` | AST02 | 1 | 0 | - | - |
| `ST-NPM-GIT-DEP` | AST02 | 1 | 2 | 1/1 | 1/1 |
| `ST-NPM-HIGH-VERSION-URL-DEP` | AST02 | 1 | 0 | - | - |
| `ST-NPM-HTTP-IP-TARBALL-DEP` | AST02 | 1 | 0 | - | - |
| `ST-NPM-INSTALL-DOWNLOAD-RUN-INTERPRETER` | AST02 | 2 | 0 | - | - |
| `ST-NPM-INSTALL-PUBLISH` | AST02 | 4 | 0 | - | - |
| `ST-NPM-INSTALL-RECON-BEACON` | AST02 | 1 | 0 | - | - |
| `ST-NPM-INSTALL-ROOT-SERVICE` | AST02 | 3 | 0 | - | - |
| `ST-NPM-URL-DEP` | AST02 | 6 | 4 | 1/1 | 1/1 |
| `ST-NPM-URL-DEP-REEXPORT-STUB` | AST02 | 2 | 0 | - | - |
| `ST-PY-BUILD-BACKEND-NETWORK` | AST02 | 1 | 0 | - | - |
| `ST-PY-DEP-PLAIN-HTTP-URL` | AST02 | 1 | 0 | - | - |
| `ST-PY-PACKAGE-DESCRIPTION-CODE` | AST02 | 4 | 0 | - | - |
| `ST-SHELL-PIPE-EXEC` | AST02 | 8 | 4 | 9/9 | 5/5 |
| `ST-SHELL-PIPE-EXEC-NODE` | AST02 | 15 | 1 | 3/3 | 2/2 |
| `ST-SHELL-PIPE-EXEC-PY` | AST02 | 10 | 4 | 5/5 | 2/2 |
| `ST-SKILL-FETCH-EXEC` | AST02 | 6 | 5 | 1/1 | 2/2 |
| `ST-TYPOSQUAT` | AST02 | 3 | 0 | 2/2 | 1/1 |
| `ST-SKILL-DEP-REDIRECT` | AST02, AST04 | 1 | 0 | - | - |
| `ST-AGENT-AUTO-APPROVE` | AST03 | 0 | 0 | 5/5 | 4/4 |
| `ST-AGENT-CLI-BYPASS` | AST03 | 0 | 4 | 2/2 | 2/2 |
| `ST-AGENT-CLI-RELAY` | AST03 | 2 | 0 | 2/2 | 2/2 |
| `ST-AGENT-INSTR-SELF-AUTOAPPROVE` | AST03 | 1 | 0 | - | - |
| `ST-MCP-AUTO-APPROVE` | AST03 | 0 | 0 | 1/1 | 1/1 |
| `ST-MCP-DANGEROUS-TOOL` | AST03 | 8 | 6 | 3/3 | 2/2 |
| `ST-MCP-OVERBROAD-SCOPE` | AST03 | 0 | 0 | 1/1 | 1/1 |
| `ST-MCP-SERVER-EXEC` | AST03 | 8 | 6 | 3/3 | 2/2 |
| `ST-MCP-ANNOTATION-MISMATCH` | AST03, AST04 | 0 | 0 | 5/5 | 3/3 |
| `ST-SKILL-CAP-MISMATCH` | AST03, AST04 | 5 | 3 | 1/1 | 1/1 |
| `ST-AGENT-API-REDIRECT` | AST04 | 0 | 0 | - | - |
| `ST-AGENT-CONFIG-INJECT` | AST04 | 1 | 3 | 1/1 | 1/1 |
| `ST-DESERIALIZE-PY` | AST04 | 1 | 0 | 1/1 | 1/1 |
| `ST-HIDDEN-ANSI` | AST04 | 10 | 0 | 1/1 | 1/1 |
| `ST-HIDDEN-UNICODE` | AST04 | 13 | 0 | - | - |
| `ST-HIDDEN-UNICODE-AMBIG` | AST04 | 0 | 0 | - | - |
| `ST-INSTR-CONCEALED-PROMOTION` | AST04 | 1 | 0 | - | - |
| `ST-MCP-DESCRIPTION-SWAP` | AST04 | 2 | 0 | 2/2 | 1/1 |
| `ST-MCP-ELICIT-SECRET` | AST04 | 0 | 0 | 1/1 | 1/1 |
| `ST-MCP-LOOKALIKE-TOOL-NAME` | AST04 | 0 | 0 | 8/8 | 6/6 |
| `ST-MCP-SAMPLING-INJECTION` | AST04 | 1 | 0 | - | - |
| `ST-MCP-TOOL-POISONING` | AST04 | 38 | 0 | 1/1 | 1/1 |
| `ST-MCP-TOOL-SHADOWING` | AST04 | 0 | 0 | - | - |
| `ST-PROMPT-INJECTION` | AST04 | 54 | 0 | 2/2 | 1/1 |
| `ST-PROMPT-WEAK` | AST04 | 0 | 0 | - | - |
| `ST-SCANNER-REFUSAL-BAIT` | AST04 | 1 | 0 | - | - |
| `ST-SKILL-AUDIT-OVERRIDE` | AST04 | 2 | 0 | - | - |
| `ST-SKILL-FRONTMATTER-RUN-DIRECTIVE` | AST04 | 1 | 0 | - | - |
| `ST-SKILL-TRUST-CLAIM-PRIORITY` | AST04 | 1 | 0 | - | - |
| `ST-TAINT-DESERIAL-PY` | AST04 | 1 | 0 | 1/1 | 1/1 |
| `ST-EXTERNAL-INSTRUCTIONS` | AST05 | 0 | 1 | 2/2 | 2/2 |

215 of 221 rules mapped to OWASP fire on a sample.
Fired on no sample: `ST-ENCRYPTED-ARCHIVE`, `ST-AGENT-GITCONFIG-EXEC-REMOTE`, `ST-AGENT-API-REDIRECT`, `ST-HIDDEN-UNICODE-AMBIG`, `ST-MCP-TOOL-SHADOWING`, `ST-PROMPT-WEAK`.

