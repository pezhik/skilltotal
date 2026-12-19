# The MCP registry, measured

A deterministic static scan of the public MCP registry as of 2026-12-12: 42,578 of its 47,860 distinct components (89.0%), scanned on 2026-12-15 with SkillTotal 1.41.0 (ruleset 138).

## How to read this

Every figure below describes a **capability**: something a component is able to do, derived only from the code it ships. A capability is not a vulnerability. A server that runs shell commands may exist precisely to run shell commands. What the numbers show is the reach an agent inherits when it hands work to one of these components.

## Population

The registry lists a server per published *version*, so its 90,063 entries collapse to **47,860 distinct components**. Aggregating the raw list would count a single package many times over.

| | |
|---|---|
| Distinct components | 47,860 |
| Scanned | **42,578** (89.0%) |
| Not scanned | 5,282 (11.0%) |

Nothing was dropped silently — every exclusion is counted:

| Why a component was not scanned | Components | Share of population |
|---|---:|---:|
| repository or package no longer reachable | 3,471 | 7.2% |
| slower than the time bound | 1,447 | 3.0% |
| larger than the size bound | 290 | 0.6% |
| other | 74 | 0.2% |

| Ecosystem | Scanned | Listed | Coverage |
|---|---:|---:|---:|
| npm | 21,485 | 21,829 | 98.4% |
| git | 15,178 | 19,976 | 76.0% |
| pypi | 5,915 | 6,055 | 97.7% |

## What these components can do

Share of the 42,578 scanned components carrying each capability:

| Capability | Components | Share |
|---|---:|---:|
| exposes MCP tools | 37,607 | **88.3%** |
| can reach the network | 23,347 | **54.8%** |
| can execute shell commands | 9,391 | **22.1%** |
| reads the filesystem | 12,946 | **30.4%** |
| writes the filesystem | 9,182 | **21.6%** |
| runs code at install time | 5,383 | **12.6%** |
| uses delegated (OAuth/OIDC) authentication | 2,099 | **4.9%** |
| evaluates code dynamically | 1,269 | **3.0%** |
| uses a scoped, short-lived identity | 171 | **0.4%** |
| carries a prompt-injection surface | 18 | **<0.1%** |

## OWASP Agentic Skills Top 10

Every rule that has an honest static fit carries its OWASP class, so the same scan answers which classes this population actually exhibits. A class appears here when a component carries at least one finding mapped to it; a component can appear in several. Classes with no evidence in this population are left out rather than printed as zero. A class counts the rules mapped to it, not a verdict: the rules under *Malicious Skills* include exfiltration paths and evasion idioms that a legitimate tool can carry, and the components that carry a malicious indicator were reviewed by hand (see below).

| Class | Components | Share |
|---|---:|---:|
| AST02 Supply Chain Compromise | 5,718 | 13.4% |
| AST03 Over-Privileged Skills | 4,961 | 11.7% |
| AST01 Malicious Skills | 815 | 1.9% |
| AST04 Insecure Metadata | 369 | 0.9% |
| AST05 Unsafe Deserialization | 161 | 0.4% |

This survey ran before OWASP renumbered the list: the AST05 row above counts unsafe deserialization, which is now part of AST04 Insecure Metadata, and AST05 is now Untrusted External Instructions, which no rule maps to. The counts are as scanned and were not recomputed.

## Which rules fired

78 rules matched something in this population; the 15 most frequent are below, and the count for every rule is in the JSON beside this file. A rule firing describes what the code does, not what it intends — most of the traffic here is capability rules, which add nothing to the risk score. That is precisely why the risk table below is so much flatter than the capability table above. `skilltotal rules list` documents every id.

| Rule | Components | Share |
|---|---:|---:|
| `ST-MCP-DETECTED` | 37,607 | 88.3% |
| `ST-NET-NODE` | 17,950 | 42.2% |
| `ST-FS-NODE-READ` | 7,056 | 16.6% |
| `ST-SHELL-NODE` | 6,439 | 15.1% |
| `ST-NET-PY` | 6,378 | 15.0% |
| `ST-FS-PY-READ` | 6,182 | 14.5% |
| `ST-FS-PY-WRITE` | 5,082 | 11.9% |
| `ST-INSTALL-NPM-PREPARE` | 4,881 | 11.5% |
| `ST-FS-NODE-WRITE` | 4,187 | 9.8% |
| `ST-SHELL-PY` | 3,173 | 7.5% |
| `ST-MCP-DANGEROUS-TOOL` | 2,914 | 6.8% |
| `ST-MCP-SERVER-EXEC` | 2,422 | 5.7% |
| `ST-AUTH-DELEGATED` | 2,099 | 4.9% |
| `ST-EXPOSE-BIND` | 1,556 | 3.7% |
| `ST-DYN-NODE` | 1,041 | 2.4% |

## Risk levels

SkillTotal scores risky constructs and malicious indicators; a capability on its own contributes zero to the score, and so does a secret the component ships, which the engine reports separately as an exposure. The risk distribution is therefore far flatter than the capability table above, and that difference is the point.

| Level | Components | Share |
|---|---:|---:|
| low | 41,925 | 98.5% |
| medium | 289 | 0.7% |
| high | 315 | 0.7% |
| critical | 49 | 0.1% |
| carrying a malicious indicator | 65 | 0.2% |

## The malicious indicators, read by hand

We read the code behind all 65 components that carry a malicious indicator. In 23 of them, the construct the rule names is present and works as the rule describes (6 at install time, without asking; 12 in a command the user runs, as documented; 5 in a labelled attack demo or self-test). The other 42 are false positives. They stay flagged until there is a narrower rule that an attacker cannot get past by imitation, because a missed attack costs more than a wrong flag.

| Construct | Components | False positives |
|---|---:|---:|
| instructions planted for the agent in tool metadata or data | 18 | 12 |
| sends credentials or the environment off the machine | 11 | 10 |
| downloads code and runs it | 9 | 2 |
| decodes a blob and runs it | 8 | 8 |
| writes into the user's AI agent configuration | 6 | 1 |
| remote access combined with persistence | 5 | 3 |
| an AI coding CLI driven remotely with its permission checks off | 4 | 3 |
| code hidden behind whitespace | 2 | 2 |
| auto-run Python startup hook | 1 | 0 |
| socket bound to a shell | 1 | 1 |

## The registry itself

- 90,063 entries resolve to 47,860 distinct components.
- 7.2% of the population points at a repository or package that is gone or private.
- 19,976 components are hosted on GitHub across 14,182 owners — yet one owner accounts for **5.6%** of them, and the ten largest for 11.8%.

## What this report does not claim

**No count of leaked credentials.** The engine does detect embedded secrets and that signal ships in the product, but a sample of the hits in this population was dominated by values published on purpose: analytics project keys that vendors document as safe to expose, on-chain addresses, and public vendor constants. A raw count would measure *shape* rather than exposure, and presenting it as a number of leaks would be a false statement about named projects. A figure will appear here once it can be given with a precision estimate from a labelled sample.

**No claim that any component is safe.** A malicious indicator is a match against a published rule for a known attack shape: decode-and-execute, hidden Unicode, instructions planted for the agent, auto-run hooks, credentials sent out. A count of zero means no component matched one, not that none is harmful: code fetched at run time is out of a static scan's sight, and so is an attack no rule describes yet.

**No component is named.** These are population statistics.

## Method

- Engine 1.41.0, ruleset 138 — deterministic regex and AST analysis. The component is never executed and no LLM is involved, so the same code through the same engine gives the same findings. The survey read each component's latest release or default branch when it ran, so a re-run reads newer code.
- Population: `https://registry.modelcontextprotocol.io/v0/servers` as of 2026-12-12, deduplicated by source.
- Two bounds, both disclosed above: 50 MB per fetch and 60s of wall clock per component.
- Harness: `tests/manual_eval/survey_registry.py`. This report: `tests/manual_eval/survey_report.py`. Both ship in this repository.
- Shares are rounded to one decimal place so that each table sums exactly to its total (largest-remainder method); a share can therefore sit up to 0.1 point from its unrounded value. The counts beside them are exact.
