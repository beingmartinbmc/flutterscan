package formatters

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/scapia-oss/flutterscan/internal/types"
)

type GitHubCommentFormatter struct {
	outputFile string
}

func NewGitHubCommentFormatter(outputFile string) *GitHubCommentFormatter {
	return &GitHubCommentFormatter{outputFile: outputFile}
}

func (f *GitHubCommentFormatter) Format(result *types.AnalysisResult) error {
	content := f.render(result)
	return writeOutput(content, f.outputFile)
}

func (f *GitHubCommentFormatter) render(result *types.AnalysisResult) string {
	projectRoot, err := GetProjectRoot()
	if err != nil {
		// fallback to current behavior
		projectRoot = ""
	}

	repo := os.Getenv("GITHUB_REPOSITORY")
	branch := os.Getenv("GITHUB_HEAD_REF")

	var b strings.Builder

	b.WriteString("<!-- flutterscan-comment -->\n\n")

	// Header
	b.WriteString("## Scan Results\n\n")

	// Summary
	b.WriteString("### Summary\n\n")

	severityCounts := make(map[string]int)
	for _, finding := range result.Results {
		sev := normalizeSeverity(finding.Extra.Severity)
		severityCounts[sev]++
	}

	summaryParts := []string{}
	if count, ok := severityCounts["critical"]; ok && count > 0 {
		summaryParts = append(summaryParts, fmt.Sprintf("%d Critical", count))
	}
	if count, ok := severityCounts["high"]; ok && count > 0 {
		summaryParts = append(summaryParts, fmt.Sprintf("%d High", count))
	}
	if count, ok := severityCounts["medium"]; ok && count > 0 {
		summaryParts = append(summaryParts, fmt.Sprintf("%d Medium", count))
	}
	if count, ok := severityCounts["low"]; ok && count > 0 {
		summaryParts = append(summaryParts, fmt.Sprintf("%d Low", count))
	}
	if count, ok := severityCounts["info"]; ok && count > 0 {
		summaryParts = append(summaryParts, fmt.Sprintf("%d Info", count))
	}

	b.WriteString(fmt.Sprintf("**Total Findings: %d** - ", len(result.Results)))
	if len(summaryParts) > 0 {
		b.WriteString(strings.Join(summaryParts, " | ") + "\n\n")
	}
	b.WriteString(fmt.Sprintf("*Total Files Scanned: %d*\n\n", len(result.Paths.Scanned)))
	b.WriteString("---\n\n")

	// Only show findings table and details if there are findings
	if len(result.Results) > 0 {
		// Findings table
		b.WriteString("### Findings\n\n")
		b.WriteString("| Severity | Rule | Message | Files |\n")
		b.WriteString("| -------- | ---- | ------- | ----- |\n")

		groupedFindings := make(map[string][]types.Finding)
		for _, finding := range result.Results {
			groupedFindings[finding.CheckID] = append(groupedFindings[finding.CheckID], finding)
		}

		// Create a slice of the grouped findings to sort them
		type ruleGroup struct {
			RuleID   string
			Findings []types.Finding
		}

		var sortedGroups []ruleGroup
		for ruleID, findings := range groupedFindings {
			sortedGroups = append(sortedGroups, ruleGroup{ruleID, findings})
		}

		sort.Slice(sortedGroups, func(i, j int) bool {
			si := normalizeSeverity(sortedGroups[i].Findings[0].Extra.Severity)
			sj := normalizeSeverity(sortedGroups[j].Findings[0].Extra.Severity)
			order := map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
			if order[si] != order[sj] {
				return order[si] < order[sj]
			}
			return sortedGroups[i].RuleID < sortedGroups[j].RuleID
		})

		for _, group := range sortedGroups {
			sev := normalizeSeverity(group.Findings[0].Extra.Severity)
			sevLabel := severityLabel(sev)
			message := escapePipes(group.Findings[0].Extra.Message)

			var locations []string
			for _, finding := range group.Findings {
				relativePath, err := GetRelativePath(finding.Path, projectRoot)
				if err != nil {
					// fallback to absolute path
					relativePath = finding.Path
				}
				locations = append(locations, fmt.Sprintf("[%s:%d](https://github.com/%s/blob/%s/%s#L%d)", GetFileName(finding.Path), finding.Start.Line, repo, branch, relativePath, finding.Start.Line))
			}
			locationsStr := strings.Join(locations, "<br>")

			b.WriteString(fmt.Sprintf("| %s | `%s` | %s | %s |\n", sevLabel, group.RuleID, message, locationsStr))
		}

		// Details collapsible
		b.WriteString("\n<details>\n<summary>Show All Findings (Click to Expand)</summary>\n\n")

		for _, group := range sortedGroups {
			for _, finding := range group.Findings {
				sev := normalizeSeverity(finding.Extra.Severity)
				sevLabel := severityLabel(sev)
				relativePath, err := GetRelativePath(finding.Path, projectRoot)
				if err != nil {
					// fallback to absolute path
					relativePath = finding.Path
				}
				loc := fmt.Sprintf("[`%s:%d`](https://github.com/%s/blob/%s/%s#L%d)", GetFileName(finding.Path), finding.Start.Line, repo, branch, relativePath, finding.Start.Line)

				b.WriteString("<details>\n")
				b.WriteString(fmt.Sprintf("<summary>%s — %s</summary>\n\n", sevLabel, loc))

				b.WriteString(fmt.Sprintf("* **Rule:** `%s`\n", finding.CheckID))
				b.WriteString(fmt.Sprintf("* **Severity:** %s\n", sevLabel))
				if finding.Extra.Message != "" {
					b.WriteString(fmt.Sprintf("* **Message:** %s\n", finding.Extra.Message))
				}
				if finding.Extra.Metadata.Category != "" || finding.Extra.Metadata.Subcat != "" {
					cat := strings.TrimSpace(strings.Join([]string{finding.Extra.Metadata.Category, finding.Extra.Metadata.Subcat}, " → "))
					if cat != "" && cat != "→" {
						b.WriteString(fmt.Sprintf("* **Category:** %s\n", cat))
					}
				}
				if finding.Extra.EngineKind != "" {
					b.WriteString(fmt.Sprintf("* **Engine:** %s\n", finding.Extra.EngineKind))
				}
				if finding.Extra.Metadata.Confidence != "" {
					b.WriteString(fmt.Sprintf("* **Confidence:** %s\n", finding.Extra.Metadata.Confidence))
				}
				if finding.Extra.Metadata.Remediation != "" {
					b.WriteString(fmt.Sprintf("* **Remediation:** %s\n", finding.Extra.Metadata.Remediation))
				}
				if finding.Extra.Metadata.Impact != "" {
					b.WriteString(fmt.Sprintf("* **Impact:** %s\n", finding.Extra.Metadata.Impact))
				}
				if finding.Extra.Metadata.Likely != "" {
					b.WriteString(fmt.Sprintf("* **Likelihood:** %s\n", finding.Extra.Metadata.Likely))
				}
				if finding.Extra.Metadata.Source != "" {
					b.WriteString(fmt.Sprintf("* **Source:** %s\n", finding.Extra.Metadata.Source))
				}
				if finding.Extra.Metadata.CVSSScore != "" {
					b.WriteString(fmt.Sprintf("* **CVSS Score:** %s\n", finding.Extra.Metadata.CVSSScore))
				}
				if finding.Extra.Metadata.CWEID != "" {
					b.WriteString(fmt.Sprintf("* **CWE ID:** %s\n", finding.Extra.Metadata.CWEID))
				}
				if finding.Extra.Metadata.OWASP != "" {
					b.WriteString(fmt.Sprintf("* **OWASP:** %s\n", finding.Extra.Metadata.OWASP))
				}

				// Code snippet
				lang := codeLangFromPath(finding.Path)
				code := finding.Extra.Lines
				if strings.TrimSpace(code) == "" {
					code = snippetFallback(finding)
				}
				b.WriteString("\n**Code Snippet:**\n\n")
				b.WriteString(fmt.Sprintf("```%s\n%s\n```\n\n", lang, code))

				// References
				if len(finding.Extra.Metadata.Refs) > 0 {
					b.WriteString("**References:**\n\n")
					for _, ref := range finding.Extra.Metadata.Refs {
						b.WriteString(fmt.Sprintf("* %s\n", ref))
					}
					b.WriteString("\n")
				}

				b.WriteString("</details>\n\n---\n\n")
			}
		}

		b.WriteString("</details>\n\n---\n\n")
	} else {
		// No findings message
		b.WriteString("### ✅ No Security Issues Found\n\n")
		b.WriteString("Great news! The security scan completed successfully and no issues were detected.\n\n")
	}

	return b.String()
}

func normalizeSeverity(sev string) string {
	sev = strings.ToLower(sev)
	switch sev {
	case "critical":
		return "critical"
	case "error", "high":
		return "high"
	case "warning", "medium":
		return "medium"
	case "info", "low":
		return "low"
	default:
		return "info"
	}
}

func severityLabel(sev string) string {
	switch strings.ToLower(sev) {
	case "critical":
		return "Critical"
	case "high":
		return "High"
	case "medium":
		return "Medium"
	case "low":
		return "Low"
	default:
		return "Info"
	}
}

func codeLangFromPath(path string) string {
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".go":
		return "go"
	case ".java":
		return "java"
	case ".kt":
		return "kotlin"
	case ".dart":
		return "dart"
	case ".yml", ".yaml":
		return "yaml"
	case ".xml":
		return "xml"
	case ".js":
		return "javascript"
	case ".ts":
		return "typescript"
	default:
		return ""
	}
}

func snippetFallback(f types.Finding) string {
	if strings.TrimSpace(f.Extra.Lines) != "" {
		return f.Extra.Lines
	}
	return fmt.Sprintf("L%d:%d", f.Start.Line, f.Start.Col)
}

func escapePipes(s string) string {
	return strings.ReplaceAll(s, "|", "\\|")
}
