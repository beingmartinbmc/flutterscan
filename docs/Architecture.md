# Flutterscan — Architecture

## Overview

Flutterscan is a security analysis tool for Flutter/Dart applications. It consists of a Go CLI binary and a GitHub Action composite wrapper.

---

## System Architecture

```
┌──────────────────────────────────────────────────────────────┐
│                      Flutterscan                             │
├──────────────────────────────────────────────────────────────┤
│                                                              │
│   Flutter Repo (PR opened)                                   │
│         │                                                    │
│         ▼                                                    │
│   GitHub Action (action.yml)                                 │
│         │                                                    │
│         ▼                                                    │
│   flutterscan binary                                         │
│         │                                                    │
│         ├── Opengrep (Dart/YAML/generic rules)               │
│         ├── YAML analyser (Firebase, build configs)          │
│         └── XML analyser (AndroidManifest.xml)               │
│               │                                              │
│               ▼                                              │
│         PR comment posted                                    │
│                                                              │
│   Rules (embedded in binary)                                 │
│   ┌────────────────────────────────────────────────────┐     │
│   │  flutter-rules/*.yml  — Opengrep YAML rules        │     │
│   │  security-rules.yaml  — metadata, blocking config  │     │
│   │  Override with: --rules <dir>                      │     │
│   └────────────────────────────────────────────────────┘     │
│                                                              │
└──────────────────────────────────────────────────────────────┘
```

---

## Core Components

### 1. CLI Tool (Go)

**Entry point**: `main.go` → `cmd/root.go`

**Responsibilities**:
- Extract embedded rules (or use `--rules` override)
- Run Opengrep with the rules against the target codebase
- Run internal YAML and XML analysers
- Apply per-repo rule suppressions (from `security-rules.yaml`)
- Write output in any combination of: terminal, JSON, SARIF, YAML, HTML, GitHub PR comment

**Rules resolution order**:
```
1. --rules flag (explicit local path, skips embedded)
2. Embedded flutter-rules (go:embed, always present in binary)
```

**Suppression system**: After scanning, findings for the current `GITHUB_REPOSITORY` are filtered against the `suppressions:` block in `security-rules.yaml`. Suppressions support optional expiry dates.

---

### 2. GitHub Action (`action.yml`)

A composite action that wraps the CLI for CI/CD use:

1. Checks out the calling repository
2. Downloads the flutterscan binary from GitHub Releases
3. Installs Opengrep
4. Runs the `flutterscan` binary (quiet mode, writes PR comment)
5. Posts or updates the PR comment via `peter-evans/create-or-update-comment`

**Inputs**:

| Input | Default | Description |
|-------|---------|-------------|
| `input_path` | `.` | Path to scan relative to repo root |
| `output_file` | `flutterscan_results.md` | PR comment output file |
| `version` | latest | Flutterscan release version to install |

---

### 3. Reusable Workflow (`flutterscan.yml`)

A `workflow_call` workflow designed to be called from other repos or org rulesets.

**Permissions required**:
- `contents: read`
- `pull-requests: write`

---

## Data Flows

### Local CLI scan

```
flutterscan
  ├── extract embedded rules to temp dir
  ├── opengrep scan -f flutter-rules/ --json
  ├── YAML analysis (Firebase, pubspec, build configs)
  ├── XML analysis (AndroidManifest.xml)
  ├── filter suppressed rules (security-rules.yaml)
  └── formatters → terminal / JSON / SARIF / HTML / YAML / PR comment
```

### GitHub Action / CI

```
PR opened
  └── action.yml
        ├── download flutterscan binary from GitHub Releases
        ├── install Opengrep
        ├── run flutterscan binary
        └── post PR comment
```

---

## Security Considerations

### Rule suppression
Managed in `security-rules.yaml`. Suppressions can be scoped per repository and support expiry dates.

### Rules integrity
Rules are embedded in the binary at build time via `go:embed`. When using `--rules`, ensure the source directory is trusted.

---

## Dependencies

| Component | Technology |
|-----------|-----------|
| CLI | Go 1.26+, Cobra, Bubble Tea, Lip Gloss, gopkg.in/yaml.v3 |
| Static analysis engine | Opengrep (installed at runtime) |
| CI integration | GitHub Actions composite action + reusable workflow |
