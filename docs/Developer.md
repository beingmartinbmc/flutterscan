# Flutterscan — Developer Documentation

A technical reference for developers working on Flutterscan: a security analysis CLI tool and GitHub Action for Flutter/Dart projects.

---

## Table of Contents

1. [Project Overview](#1-project-overview)
2. [Repository Structure](#2-repository-structure)
3. [Local Development Setup](#3-local-development-setup)
4. [Core Go Application](#4-core-go-application)
5. [Security Rules](#5-security-rules)
6. [Rule Suppressions](#6-rule-suppressions)
7. [GitHub Action](#7-github-action)
8. [CI/CD Workflows](#8-cicd-workflows)
9. [Adding New Features](#9-adding-new-features)
10. [Environment Variables Reference](#10-environment-variables-reference)
11. [Dependencies](#11-dependencies)

---

## 1. Project Overview

Flutterscan is a CLI tool that scans Flutter/Dart projects for security vulnerabilities using [Opengrep](https://github.com/opengrep/opengrep) as its static analysis engine, plus its own XML/YAML analysers. It produces terminal output, JSON, SARIF, HTML, YAML, and GitHub PR comment formats.

The tool implements [OWASP Mobile Top 10](https://owasp.org/www-project-mobile-top-10/) coverage for Flutter.

---

## 2. Repository Structure

```
flutterscan/
├── main.go                          # Application entry point; go:embed for rules FS
├── go.mod
├── go.sum
├── action.yml                       # GitHub Action composite definition
│
├── cmd/
│   └── root.go                      # Cobra CLI: all flags, runAnalysis(), help templates
│
├── internal/
│   ├── config/
│   │   ├── loader.go                # SecurityConfigLoader: loads YAML rules config
│   │   └── rules/
│   │       └── security-rules.yaml  # Rules metadata and per-repo suppressions
│   │
│   ├── rules/
│   │   └── fetcher.go               # Embedded rules extraction
│   │
│   ├── formatters/
│   │   ├── formatter.go             # Formatter interface + factory
│   │   ├── github_comment.go        # GitHub PR comment (Markdown) formatter
│   │   ├── html.go                  # HTML report generator
│   │   ├── json.go                  # JSON output formatter
│   │   ├── sarif.go                 # SARIF 2.1.0 formatter
│   │   ├── shared.go                # Shared utilities
│   │   ├── terminal.go              # Coloured terminal output
│   │   ├── utils.go                 # Misc helpers
│   │   ├── yaml.go                  # YAML output formatter
│   │   └── templates/
│   │       └── report.html          # HTML report template
│   │
│   ├── runner/
│   │   └── analysis.go              # AnalysisRunner: orchestrates the full scan
│   │
│   ├── types/
│   │   └── types.go                 # All data structures (Finding, AnalysisResult, SARIF, etc.)
│   │
│   └── ui/
│       └── progress.go              # Bubble Tea progress spinner UI
│
├── flutter-rules/                   # Opengrep YAML rules
│   ├── m2-inadequate-supply-chain-security.yml
│   ├── m4-insufficient-input-output-validation.yml
│   ├── m5-insecure-communication.yml
│   ├── m8-security-misconfiguration.yml
│   └── m10-insufficient-cryptography.yml  # AES-ECB, MD5/SHA-1, static IV, hardcoded keys
│
├── docs/
├── install.sh                       # Install script (downloads from GitHub Releases)
└── .github/
    └── workflows/
        ├── flutterscan.yml          # Reusable scan workflow
        └── release.yml              # Tag → multi-platform build → GitHub Release
```

---

## 3. Local Development Setup

### Prerequisites

- Go 1.26+
- [Opengrep](https://github.com/opengrep/opengrep) in your PATH

### Build

```bash
git clone https://github.com/scapia-oss/flutterscan.git
cd flutterscan
go build -o flutterscan .
```

### Run against a Flutter project

```bash
./flutterscan -i /path/to/flutter/project
```

### Run with a custom rules directory

```bash
./flutterscan -i /path/to/project -r ./flutter-rules
```

---

## 4. Core Go Application

### 4.1 Entry Point — `main.go`

Embeds the `flutter-rules/` directory at compile time with `//go:embed flutter-rules`, passes the `embed.FS` to the CLI layer, and calls `cmd.Execute()`.

### 4.2 CLI Layer — `cmd/root.go`

Defines all Cobra flags and the `runAnalysis()` function:

1. Starts the progress spinner (if stdout is a terminal).
2. Extracts embedded rules to a temp directory (or uses `--rules` flag).
3. Creates an `AnalysisRunner` and calls `Execute()`.
4. Runs output formatters in parallel (each writes to its own file).
5. Exits non-zero if blocking rules are found and `--output-github-comment` was requested.

**Key flags**:

| Flag | Default | Description |
|------|---------|-------------|
| `-i, --input` | `.` | Path to scan |
| `-r, --rules` | | Custom rules dir (skips embedded) |
| `--output-json` | | JSON output file |
| `--output-sarif` | | SARIF output file |
| `--output-html` | | HTML report file |
| `--output-yaml` | | YAML output file |
| `--output-github-comment` | | GitHub PR comment file |
| `--ignore-comments` | `false` | Honour `// flutterscan_ignore` |
| `--scan-yaml` | `true` | Scan YAML config files |
| `--scan-xml` | `true` | Scan AndroidManifest.xml |
| `-q, --quiet` | `false` | Suppress terminal output |
| `--show-errors` | `false` | Show analysis engine errors |

### 4.3 Analysis Runner — `internal/runner/analysis.go`

`AnalysisRunner.Execute()` orchestrates:

1. **Validate environment** — checks `opengrep` is in PATH, rules dir and input path exist.
2. **Run Opengrep** — streams JSON output directly into the decoder (avoids full buffer copy).
3. **Filter ignored findings** — removes findings with `flutterscan_ignore` if `--ignore-comments` is set.
4. **YAML analysis** — walks the input tree for Firebase and build config files.
5. **XML analysis** — finds `AndroidManifest.xml` files and analyses them.

### 4.4 Type System — `internal/types/types.go`

Core types: `AnalysisResult`, `Finding`, `Extra`, `Meta`, `Position`, `SecurityRulesConfig`, and SARIF output types.

### 4.5 Configuration Loader — `internal/config/loader.go`

`SecurityConfigLoader` parses `security-rules.yaml` (embedded by default). Provides:

- `GetSecurityRule(id)` — O(1) rule lookup for enriching findings.
- `GetBlockingRules()` — set of rule IDs that should block PRs.
- `GetSuppressedRules(repo)` — per-repo suppressions with expiry support.
- `GetDangerousPermissions()` — list of Android permissions flagged as dangerous.

### 4.6 Rules Fetcher — `internal/rules/fetcher.go`

`FetchRules()` extracts embedded rules to a temp directory. When `--rules` is specified, the extraction step is skipped entirely.

The caller receives a `cleanup` function to delete the temp dir after the scan completes.

### 4.7 Output Formatters — `internal/formatters/`

| File | Format |
|------|--------|
| `terminal.go` | Coloured table output for humans |
| `github_comment.go` | Markdown for GitHub PR comments |
| `json.go` | Raw JSON array of findings |
| `sarif.go` | SARIF 2.1.0 for IDE/toolchain integration |
| `yaml.go` | YAML output |
| `html.go` | Self-contained HTML report |

All formatters implement `Formatter.Format(*types.AnalysisResult) error`.

### 4.8 Terminal UI — `internal/ui/progress.go`

A Bubble Tea spinner that shows scan status in real time. Only activated when stdout is a TTY.

---

## 5. Security Rules

### Opengrep rules (`flutter-rules/`)

Five files covering OWASP Mobile Top 10 categories. Rules are standard Opengrep YAML (compatible with Semgrep syntax). Files are embedded in the binary at build time and extracted to a temp dir at runtime.

| File | OWASP | What it detects |
|------|-------|-----------------|
| `m2-inadequate-supply-chain-security.yml` | M2 | External git dependencies in pubspec.yaml |
| `m4-insufficient-input-output-validation.yml` | M4 | SQL injection via string interpolation |
| `m5-insecure-communication.yml` | M5 | Plaintext HTTP/WebSocket, disabled cert validation, insecure gRPC, production request logging |
| `m8-security-misconfiguration.yml` | M8 | Flutter debug overlay in production |
| `m10-insufficient-cryptography.yml` | M10 | AES-ECB mode, MD5/SHA-1, static IVs, hardcoded encryption keys |

To add a new rule, create a `.yml` file in `flutter-rules/` following the existing pattern:

```yaml
rules:
  - id: my-new-rule
    pattern: |
      $VAR = "hardcoded-secret"
    languages: [dart]
    message: Description of the finding.
    severity: HIGH
    metadata:
      category: security
      technology: flutter
      owasp: "M5:2024-Insecure-Communication"
      confidence: HIGH
      impact: HIGH
      likelihood: MEDIUM
```

### Configuration rules (`security-rules.yaml`)

`internal/config/rules/security-rules.yaml` defines:

- Metadata for findings produced by the internal XML/YAML analysers (severity, CVSS, CWE, remediation).
- `blocking_rules` — which rule IDs should cause a non-zero exit when `--output-github-comment` is used.
- `suppressions` — per-repo rule suppressions (see below).

---

## 6. Rule Suppressions

### Inline suppression (per-line)

```dart
String key = "secret"; // flutterscan_ignore
```

Enable with `--ignore-comments`.

### Repo-level suppression (via `security-rules.yaml`)

```yaml
suppressions:
  owner/my-repo:
    - rule_id: "flutter-hardcoded-api-key"
      reason: "Test fixture — not production code"
      added_by: "security-team"
      added_at: "2025-01-01"
      expires: "2025-06-01"  # omit for no expiry
```

Suppressions are applied based on the `GITHUB_REPOSITORY` environment variable (set automatically by GitHub Actions).

---

## 7. GitHub Action

`action.yml` is a composite action that:

1. Checks out the repository.
2. Downloads the `flutterscan` binary from GitHub Releases.
3. Installs Opengrep.
4. Runs `flutterscan --output-github-comment` in quiet mode.
5. Posts or updates a PR comment using `peter-evans/create-or-update-comment`.

The binary install step uses `github.action_repository` to find the correct release, so forks automatically install from their own releases.

---

## 8. CI/CD Workflows

### `release.yml`

Triggers on `v*` tags. Builds five platform binaries (linux/amd64, linux/arm64, darwin/amd64, darwin/arm64, windows/amd64), creates a GitHub Release with checksums.

To release:
```bash
git tag v1.2.3
git push origin v1.2.3
```

### `flutterscan.yml`

A reusable `workflow_call` workflow for scanning PRs. Call it from other repos or use it as a required workflow in GitHub org rulesets.

---

## 9. Adding New Features

### New output formatter

1. Create `internal/formatters/myformat.go` implementing `Formatter`.
2. Register it in `NewFormatterWithOptions` in `formatter.go`.
3. Add a `--output-myformat` flag in `cmd/root.go`.

### New YAML or XML check

Add a new check function in `internal/runner/analysis.go` following the pattern of `analyzeFirebaseConfig` or `analyzeAndroidManifestXML`.

For XML checks that need line numbers, use the `XMLLineFinder` helpers.

### New Opengrep rule

Add a `.yml` file to `flutter-rules/` and rebuild. The new rule is automatically embedded and used on the next run.

---

## 10. Environment Variables Reference

| Variable | Used by | Description |
|----------|---------|-------------|
| `GITHUB_REPOSITORY` | runner, formatters | `owner/repo` — used for per-repo suppressions and PR comment links |
| `GITHUB_WORKSPACE` | formatters | Repo root in GitHub Actions — used to strip absolute paths from finding paths |

---

## 11. Dependencies

| Package | Purpose |
|---------|---------|
| `github.com/spf13/cobra` | CLI framework |
| `github.com/charmbracelet/bubbletea` | Terminal UI (progress spinner) |
| `github.com/charmbracelet/lipgloss` | Terminal styling |
| `github.com/charmbracelet/log` | Structured logging |
| `gopkg.in/yaml.v3` | YAML parsing |
| `golang.org/x/term` | Terminal detection |
| `golang.org/x/text` | Unicode text utilities |
