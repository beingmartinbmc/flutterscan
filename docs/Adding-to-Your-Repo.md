# Adding Flutterscan to Your Repository

---

## Option A: Reusable Workflow

Add a workflow file to your repository:

```yaml
# .github/workflows/security-scan.yml
name: Security Scan

on:
  pull_request:

permissions:
  contents: read
  pull-requests: write

jobs:
  flutterscan:
    uses: scapia-oss/flutterscan/.github/workflows/flutterscan.yml@v1.0.0
```

---

## Option B: Composite Action

For custom scan paths or more control:

```yaml
jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      pull-requests: write
    steps:
      - uses: scapia-oss/flutterscan@v1.0.0
        with:
          input_path: "./lib"   # scan only lib/ (default: repo root)
```

**Action inputs**:

| Input | Default | Description |
|-------|---------|-------------|
| `input_path` | `.` | Directory to scan (relative to repo root) |
| `output_file` | `flutterscan_results.md` | PR comment output file |
| `version` | latest | Flutterscan release version to pin |

---

## Understanding the Output

The action posts a PR comment with:

- A severity-grouped summary (CRITICAL → HIGH → MEDIUM → LOW)
- Per-finding detail: rule ID, file + line, code snippet, remediation, CVSS score, CWE, OWASP category
- A ✅ "No Security Issues Found" message when the scan is clean

Findings are linked directly to the file and line on GitHub for easy navigation.

---

## Suppressing a Finding

Suppress a specific line with an inline comment:

```dart
String apiKey = "hardcoded-key"; // flutterscan_ignore
```

Pass `--ignore-comments` (or set it in your workflow) to enable suppression processing.

For repo-level suppressions, add entries under the `suppressions:` key in a custom `security-rules.yaml` and point to it with `--rules`.
