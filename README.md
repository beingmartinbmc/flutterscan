# Flutterscan

<div align="center">
  <img src="images/logo.png" alt="Flutterscan" width="700">
</div>

<div align="center">

[![License](https://img.shields.io/github/license/scapia-oss/flutterscan?style=flat-square&color=1e45fc&labelColor=cdf12b&label=license)](LICENSE)
[![Release](https://img.shields.io/github/v/release/scapia-oss/flutterscan?style=flat-square&color=1e45fc&labelColor=cdf12b)](https://github.com/scapia-oss/flutterscan/releases)
[![Build](https://img.shields.io/github/actions/workflow/status/scapia-oss/flutterscan/release.yml?branch=master&style=flat-square&color=1e45fc&labelColor=cdf12b&label=build)](https://github.com/scapia-oss/flutterscan/actions/workflows/release.yml)
[![Go Version](https://img.shields.io/github/go-mod/go-version/scapia-oss/flutterscan?style=flat-square&color=1e45fc&labelColor=cdf12b)](go.mod)


</div>

A powerful CLI tool and GitHub Action for comprehensive security analysis of Flutter and Dart projects. Identify vulnerabilities early in your development cycle with a beautiful terminal UI and multiple output formats.

```bash
curl -fsSL https://raw.githubusercontent.com/scapia-oss/flutterscan/master/install.sh | bash
```

## Features

- **Beautiful Terminal UI**: Interactive command-line interface with real-time progress
- **Multiple Output Formats**: JSON, SARIF, HTML, YAML, and GitHub PR comments
- **OWASP Mobile Top 10**: Comprehensive security rules for Flutter/Dart
- **Configuration Analysis**: Scans AndroidManifest.xml, pubspec.yaml, and YAML configs
- **Smart Ignore Comments**: Skip findings with `flutterscan_ignore` comments
- **Custom Rules**: Bring your own Opengrep-compatible rules via `--rules`
- **CI/CD Ready**: GitHub Action for automated PR scanning and blocking

<table>
  <tr>
    <td align="center" width="33%">
      <img src="images/termUI.png" width="100%" alt="Terminal UI"><br>
      <sub><b>Terminal UI</b></sub>
    </td>
    <td align="center" width="33%">
      <img src="images/github-comment.jpeg" width="100%" alt="GitHub PR Comment"><br>
      <sub><b>GitHub PR Comment</b></sub>
    </td>
    <td align="center" width="33%">
      <a href="https://htmlpreview.github.io/?https://github.com/scapia-oss/flutterscan/blob/master/docs/sample-report.html">
        <img src="images/report-preview.png" width="100%" alt="HTML Security Report">
      </a><br>
      <sub><b>HTML Report</b> · <a href="https://htmlpreview.github.io/?https://github.com/scapia-oss/flutterscan/blob/master/docs/sample-report.html">Live Preview ↗</a></sub>
    </td>
  </tr>
</table>

<img src="images/divider.png" width="100%" alt="">

## Architecture

```mermaid
graph TB
    subgraph "User Interface"
        CLI[CLI Tool]
        GHA[GitHub Action]
    end

    subgraph "Core Analysis"
        RUNNER[Analysis Runner]
        OPENGREP[Opengrep Engine]
        RULES[Security Rules]
    end

    subgraph "Configuration Analysis"
        YAML[YAML Analyzer]
        XML[Android Manifest Analyzer]
    end

    subgraph "Output Formatters"
        TERM[Terminal]
        JSON[JSON]
        SARIF[SARIF]
        HTML[HTML]
        GITHUB[GitHub Comments]
    end

    subgraph "Input Files"
        DART[Dart Files]
        CONFIG[Config Files]
    end

    CLI --> RUNNER
    GHA --> RUNNER
    RUNNER --> OPENGREP
    RUNNER --> RULES
    RUNNER --> YAML
    RUNNER --> XML

    OPENGREP --> JSON
    YAML --> JSON
    XML --> JSON

    JSON --> TERM
    JSON --> SARIF
    JSON --> HTML
    JSON --> GITHUB

    DART --> OPENGREP
    CONFIG --> YAML
    CONFIG --> XML

    classDef interface fill:#1e45fc,stroke:#cdf12b,color:#cdf12b,stroke-width:2px
    classDef analysis fill:#0d2a99,stroke:#1e45fc,color:#f0f4ff,stroke-width:2px
    classDef config fill:#5a7abf,stroke:#cdf12b,color:#f0f4ff,stroke-width:2px
    classDef output fill:#1e45fc,stroke:#cdf12b,color:#f0f4ff,stroke-width:2px
    classDef input fill:#0a1a66,stroke:#5a7abf,color:#cdf12b,stroke-width:2px

    class CLI,GHA interface
    class RUNNER,OPENGREP,RULES analysis
    class YAML,XML config
    class TERM,JSON,SARIF,HTML,GITHUB output
    class DART,CONFIG input
```

[📖 Detailed Architecture Documentation](docs/Architecture.md)

<img src="images/divider.png" width="100%" alt="">

## Installation

**Install script (recommended)** — installs `flutterscan` and [Opengrep](https://github.com/opengrep/opengrep):
```bash
curl -fsSL https://raw.githubusercontent.com/scapia-oss/flutterscan/master/install.sh | bash
```

**Go install:**
```bash
go install github.com/scapia-oss/flutterscan@latest
```

**Download binary** from [Releases](https://github.com/scapia-oss/flutterscan/releases).

Supported platforms: `linux/amd64`, `linux/arm64`, `darwin/amd64`, `darwin/arm64`, `windows/amd64`

<img src="images/divider.png" width="100%" alt="">

## Usage

![Demo](images/demo.gif)

```
Flutterscan CLI Tool - Security Analysis for Flutter & Dart

A CLI tool for comprehensive Flutter & Dart security analysis with custom rules
and multiple output formats, featuring a terminal UI and professional reports.

Examples:
  # Scan current directory with terminal output
  flutterscan

  # Scan specific directory with custom rules
  flutterscan -i ./src -r ./my-rules

  # Generate professional HTML report
  flutterscan --output-html security-report.html

  # Output SARIF for CI/CD integration
  flutterscan --output-sarif results.sarif -i ./src

  # Enable ignore comments and scan configurations
  flutterscan --ignore-comments --scan-yaml --scan-xml

  # Quiet mode for scripts
  flutterscan -q --output-json results.json

Usage:
  flutterscan [flags]

Flags:
  -h, --help                           help for flutterscan
      --ignore-comments                Enable ignoring lines with 'flutterscan_ignore' comments
  -i, --input string                   Input path to scan (file or directory) (default ".")
      --no-progress                    Suppress progress output and run in quiet mode
      --output-github-comment string   Output GitHub Comment to specified file
      --output-html string             Output HTML to specified file
      --output-json string             Output JSON to specified file
      --output-sarif string            Output SARIF to specified file
      --output-yaml string             Output YAML to specified file
  -q, --quiet                          Suppress terminal output
  -r, --rules string                   Directory containing Flutter security analysis rules (uses embedded rules when omitted)
      --scan-xml                       Scan XML files (AndroidManifest.xml) for security issues (enabled by default) (default true)
      --scan-yaml                      Scan YAML files (pubspec.yaml, config files) for security issues (enabled by default) (default true)
      --show-errors                    Show parsing errors and warnings from security analysis
      --version                        Show version information
```

<img src="images/divider.png" width="100%" alt="">

## GitHub Action

Add Flutterscan to your CI pipeline:

```yaml
- name: Flutter Security Scan
  uses: scapia-oss/flutterscan@v1.0.0
  with:
    input_path: "."
```

Or use the reusable workflow:

```yaml
jobs:
  security:
    uses: scapia-oss/flutterscan/.github/workflows/flutterscan.yml@v1.0.0
```

[📖 GitHub Action Setup Guide](docs/Adding-to-Your-Repo.md)

<img src="images/divider.png" width="100%" alt="">

## Security Rules

Rules are embedded in the binary and cover the following OWASP Mobile Top 10 categories:

**Opengrep static analysis rules (`flutter-rules/`):**
- **M2**: Inadequate supply chain security — external git dependencies in pubspec.yaml
- **M4**: Insufficient input/output validation — SQL injection via string interpolation
- **M5**: Insecure communication — plaintext HTTP/WebSocket, disabled cert validation, insecure gRPC, production request logging
- **M8**: Security misconfiguration — Flutter debug overlay enabled in production
- **M10**: Insufficient cryptography — AES-ECB, MD5/SHA-1, static IVs, hardcoded encryption keys

**Built-in configuration analysis:**
- **AndroidManifest.xml**: dangerous permissions, cleartext traffic (`usesCleartextTraffic`)
- **Firebase config**: insecure read/write rules
- **Build config**: `debuggable: true` in release builds

You can also supply your own Opengrep-compatible rules via `--rules <dir>`.

<img src="images/divider.png" width="100%" alt="">

## Ignore Comments

Suppress a specific finding with an inline comment:

```dart
String apiKey = "hardcoded-key"; // flutterscan_ignore
print("Debug: $sensitiveData"); // flutterscan_ignore
```

Use sparingly — suppressions are visible in PR comments.

<img src="images/divider.png" width="100%" alt="">

## Configuration Analysis

Automatically scans configuration files:

- **YAML files**: Firebase configs, build configs
- **Android Manifest**: Permissions, debug settings, component exposure

<img src="images/divider.png" width="100%" alt="">

## Development

- **[Developer Guide](docs/Developer.md)**: Project structure, rules, and build instructions
- **[Architecture](docs/Architecture.md)**: Technical architecture and system design
- **[Adding to Your Repo](docs/Adding-to-Your-Repo.md)**: GitHub Action setup

<img src="images/divider.png" width="100%" alt="">

## Contributors

| | |
|:---:|:---|
| <a href="https://github.com/RohitNarayananM"><img src="https://github.com/RohitNarayananM.png" width="48" height="48" style="border-radius:50%" alt="Rohit Narayanan M"></a> | **[Rohit Narayanan M](https://github.com/RohitNarayananM)** |

<img src="images/divider.png" width="100%" alt="">

## Presented At

| | |
|:---:|:---|
| <a href="https://blackhat.com/asia-26/arsenal/schedule/"><img src="images/blackhat-asia-2026.png" height="48" alt="Black Hat Asia 2026"></a> | **[Black Hat Asia 2026](https://blackhat.com/asia-26/arsenal/schedule/)** — Arsenal · April 24, 2026 · Marina Bay Sands, Singapore<br><sub>Flutterscan: Mobile App Security SAST Framework for Flutter</sub> |
| <a href="https://vulncon.in/events/vulncon2026/arsenal/flutterscan"><img src="images/vulncon-2026.png" height="36" alt="VulnCon 2026"></a> | **[VulnCon Bangalore 2026](https://vulncon.in/events/vulncon2026/arsenal/flutterscan)** — Arsenal #A-004 · June 12–13, 2026 · NIMHANS Convention Centre, Bengaluru<br><sub>Flutterscan: Mobile App Security SAST Framework for Flutter</sub> |

<img src="images/divider.png" width="100%" alt="">

## Acknowledgments

| | |
|:---:|:---|
| <a href="https://github.com/opengrep/opengrep"><img src="https://github.com/opengrep.png" height="40" width="40" alt="Opengrep"></a> | **[Opengrep](https://github.com/opengrep/opengrep)** — static analysis engine powering all Dart/YAML rule scanning |
| <a href="https://charm.sh"><img src="https://github.com/charmbracelet.png" height="40" width="40" alt="Charm"></a> | **[Charm](https://charm.sh)** — terminal UI libraries (Bubble Tea, Lip Gloss, Log) |
| <a href="https://cobra.dev"><img src="https://cobra.dev/images/logos/cobra-logo.png" height="40" alt="Cobra"></a> | **[Cobra](https://cobra.dev)** — CLI framework |
| <a href="https://flutter.dev"><img src="https://github.com/flutter.png" height="40" width="40" alt="Flutter"></a> | **[Flutter](https://flutter.dev)** — the framework being protected |

<img src="images/divider.png" width="100%" alt="">

<div align="center">
  <sub>Built at <a href="https://scapia.cards">Scapia</a> · Powered by <a href="https://github.com/opengrep/opengrep">Opengrep</a> · UI by <a href="https://charm.sh">Charm</a></sub>
</div>
