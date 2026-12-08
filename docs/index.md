# 🛡️ Drogonsec — Security Scanner

[![CI/CD](https://github.com/filipi86/drogonsec/actions/workflows/ci.yml/badge.svg)](https://github.com/filipi86/drogonsec/actions)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![OWASP Top 10 2025](https://img.shields.io/badge/OWASP-Top%2010%3A2025-orange.svg)](https://owasp.org/Top10/2025/)
[![Go 1.26.11+](https://img.shields.io/badge/Go-1.26.11+-00ADD8.svg)](https://golang.org)
[![GitHub Release](https://img.shields.io/github/v/release/filipi86/drogonsec)](https://github.com/filipi86/drogonsec/releases)
[![GitHub Issues](https://img.shields.io/github/issues/filipi86/drogonsec)](https://github.com/filipi86/drogonsec/issues)

> An open-source, comprehensive security scanner combining **SAST**, **SCA**, and **secret detection** — aligned with OWASP Top 10:2025 and built for intelligent remediation.

<img alt="The DrogonSec banner: the ASCII logo, the engines it runs — SAST, SCA, leaks, git-history and IaC — and the version of the build" src="assets/banner.gif" />

## Featured Presentations

DrogonSec has been presented at:

- **Black Hat Europe 2026** — [Arsenal](https://blackhat.com/europe/arsenal/schedule/presenters.html#filipi-pires-46329)
- **Black Hat SecTor 2026** — [Arsenal](https://blackhat.com/sector/arsenal/schedule/presenters.html#filipi-pires-46329)
- **Black Hat MEA 2026** — [Speaker page](https://blackhatmea.com/speaker/filipi-pires-1)
- **OWASP Day Portugal** — [Talk recording](https://www.youtube.com/watch?v=TL7kwMFvWL0)

---

## What is Drogonsec?

**Drogonsec** is an open-source modular security framework written in Go, created by **Filipi Pires** and maintained by **[CROSS-INTEL](https://cross-intel.com)**.

It was built to give security professionals a single, unified tool to detect vulnerabilities across code, dependencies, secrets, and infrastructure — with AI-powered remediation built in.

Inspired by Horusec, Drogonsec is its modern, actively maintained successor with enhanced capabilities and alignment to the latest OWASP standards.

---

## Why Drogonsec?

| Problem | Drogonsec Solution |
|---|---|
| Multiple tools for different scan types | Single binary — SAST + SCA + Leaks + IaC |
| OWASP Top 10:2021 is outdated | Full alignment with OWASP Top 10:2025 |
| No context-aware fix suggestions | AI remediation — Ollama (free/local) + Cloud providers |
| Complex CI/CD integration | Native SARIF output for GitHub/Azure DevOps |
| Hard to extend with custom rules | Community YAML rules in `rules/` directory |

---

## Scanning Engines

| Engine | Description | Status |
|--------|-------------|--------|
| **SAST** | Static Application Security Testing for 20+ languages | ✅ Stable |
| **SCA** | Software Composition Analysis — the full transitive tree for 8 ecosystems, with dependency paths | ✅ Stable |
| **Leaks** | Secret detection — 50+ patterns (AWS, GCP, GitHub, JWT, SSH...) | ✅ Stable |
| **IaC** | Infrastructure as Code misconfigurations (Terraform, Kubernetes) | ✅ Stable |
| **AI** | AI-powered remediation — Ollama (local/free) or cloud providers | ✅ Available |

---

## What's New in v0.4.0

**Full-depth SCA.** The dependency engine now reads the tree that actually
ships — every transitive package, at the version installed — for all eight
supported ecosystems, instead of the handful a manifest declares.

- **Every ecosystem in full:** lockfiles and installed trees for npm, Yarn,
  Python, PHP, Rust (new) and Ruby; the package manager's own cache for Go and
  Dart; and **Maven resolved offline** by Maven's own rules, matching
  `mvn dependency:tree` artifact for artifact. `gradle.lockfile` is read too.
- **Dependency paths:** every SCA finding says how the package got there —
  `Required : via com.example:core` — so the fix lands on the dependency a
  developer can actually change.
- **SBOM dependency graph:** the CycloneDX export carries every edge, for Grype,
  Trivy and Dependency-Track.
- **Stable fingerprints:** every finding keeps its identity across scans and
  code moves, in JSON and as SARIF `partialFingerprints`.
- **Fixed:** Maven dependencies were never matched against an advisory, and
  manifest version ranges no longer produce false positives.

The [v0.4.0 release page](releases/v0.4.0.md) has the full announcement. Full details in the [SCA engine documentation](modules.md#sca-engine--software-composition-analysis) and in the [CHANGELOG](https://github.com/filipi86/drogonsec/blob/main/CHANGELOG.md#040---2026-09-28).

---

## Security Frameworks

- **OWASP Top 10:2025** — All 10 categories covered, including the 2 new ones: Supply Chain Failures and Mishandling of Exceptional Conditions
- **CWE** — Common Weakness Enumeration mapping on every finding
- **CVSS 3.1** — Severity scoring for accurate risk prioritization
- **SARIF 2.1** — Native integration with GitHub Security and Azure DevOps
- **CycloneDX 1.5** — SBOM export for Grype, Trivy, and Dependency-Track

---

## Supported Languages

`Python` `Java` `JavaScript` `TypeScript` `Go` `Kotlin` `C#` `PHP` `Ruby` `Swift` `Dart` `Elixir` `Erlang` `Shell` `C/C++` `HTML` `Terraform` `Kubernetes` `Nginx`

---

## OWASP Top 10:2025 Coverage

| # | Category | Status |
|---|----------|--------|
| A01 | Broken Access Control | ✅ 23 rules |
| A02 | Security Misconfiguration | ✅ 31 rules |
| A03 | Software Supply Chain Failures 🆕 | ✅ SCA Engine |
| A04 | Cryptographic Failures | ✅ 18 rules |
| A05 | Injection | ✅ 45 rules |
| A06 | Insecure Design | ✅ 15 rules |
| A07 | Authentication Failures | ✅ 20 rules |
| A08 | Software or Data Integrity Failures | ✅ 9 rules |
| A09 | Security Logging & Alerting Failures | ✅ 11 rules |
| A10 | Mishandling of Exceptional Conditions 🆕 | ✅ 8 rules |

---

## Project Architecture

```
drogonsec/
├── cmd/drogonsec/          # CLI entrypoint
├── internal/
│   ├── analyzer/           # Main orchestrator
│   ├── engine/             # SAST rules engine (20+ languages)
│   ├── leaks/              # Secret detection engine
│   ├── sca/                # Dependency analysis engine
│   ├── reporter/           # Text / JSON / SARIF / HTML / CycloneDX reporters
│   ├── ai/                 # AI remediation (Ollama OSS + Cloud)
│   └── config/             # Types and configuration
└── rules/                  # YAML rule definitions (community-extensible)
```

---

## Documentation

| Page | Description |
|------|-------------|
| [Installation](installation.md) | All installation methods — source, go install, Docker, manual build |
| [Usage](usage.md) | CLI commands, flags, output formats, CI/CD integration |
| [Modules](modules.md) | Engines, rules, language support |
| [AI Remediation](ai-remediation.md) | AI-powered fix suggestions — Ollama (local/free) + Anthropic, OpenAI, Azure |
| [CI/CD Pipelines](ci-cd.md) | Pipelines, security gates, Dependabot, multi-environment branding |
| [Security](security.md) | XSS prevention, HTTPS enforcement, ReDoS protection, supply chain |
| [FAQ](faq.md) | Troubleshooting and common questions |
| [What's New in v0.4.0](releases/v0.4.0.md) | Release highlights — full-depth SCA for every ecosystem |

---

## Credits & Acknowledgements

- **Created by:** [Filipi Pires](https://github.com/filipi86) — Head of Tecnical Advocacy, Global Threat Researcher, Cybersecurity Advocate, Instructor, Speaker and Writer about Malware Hunting

- **Maintained by:** [CROSS-INTEL](https://cross-intel.com)

- **Built with:** Go, Cobra, Viper, go-git
- **License:** [Apache License 2.0](https://github.com/filipi86/drogonsec/blob/main/LICENSE) — contributions require signing the [CLA](https://github.com/filipi86/drogonsec/blob/main/CLA.md)

---

## Links

📖 **Documentation:** [cross-intel.com/opensource/drogonsec](https://cross-intel.com/opensource/drogonsec)
