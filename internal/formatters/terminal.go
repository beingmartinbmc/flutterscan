package formatters

import (
	"fmt"
	"os"
	"reflect"
	"slices"
	"sort"
	"strings"

	"github.com/scapia-oss/flutterscan/internal/config"
	"github.com/scapia-oss/flutterscan/internal/types"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/lipgloss/table"
	"golang.org/x/text/cases"
	"golang.org/x/text/language"
)

type TerminalFormatter struct {
	outputFile   string
	showErrors   bool
	configLoader *config.SecurityConfigLoader
	// fileCache memoizes file reads across all findings in a single Format() call.
	// A pubspec/manifest with N findings becomes 1 read instead of N.
	fileCache map[string][]string
}

func NewTerminalFormatter(outputFile string) *TerminalFormatter {
	return &TerminalFormatter{
		outputFile:   outputFile,
		configLoader: config.Default(),
		showErrors:   false,
	}
}

func (f *TerminalFormatter) Format(result *types.AnalysisResult) error {
	f.fileCache = make(map[string][]string)
	output := f.formatTerminalOutput(result)
	f.fileCache = nil // release memory after render
	return writeOutput(output, f.outputFile)
}

// readFileLines returns the cached lines for path, reading from disk on first access.
// Errors are cached as empty slices so a missing file isn't retried per finding.
func (f *TerminalFormatter) readFileLines(path string) []string {
	if f.fileCache == nil {
		f.fileCache = make(map[string][]string)
	}
	if lines, ok := f.fileCache[path]; ok {
		return lines
	}
	data, err := os.ReadFile(path)
	if err != nil {
		f.fileCache[path] = nil
		return nil
	}
	lines := strings.Split(string(data), "\n")
	f.fileCache[path] = lines
	return lines
}

func (f *TerminalFormatter) SetShowErrors(showErrors bool) {
	f.showErrors = showErrors
}

func (f *TerminalFormatter) formatTerminalOutput(result *types.AnalysisResult) string {
	var b strings.Builder

	palette := GetColorPalette()

	headerStyle := lipgloss.NewStyle().
		Foreground(lipgloss.Color("#cdf12b")).
		Background(lipgloss.Color("#1e45fc")).
		Bold(true).
		Padding(1, 2).
		Margin(1, 0).
		Width(GetTerminalWidth()).
		Align(lipgloss.Center)

	b.WriteString(headerStyle.Render("SECURITY ANALYSIS RESULTS"))
	b.WriteString("\n\n")

	if len(result.Results) > 0 {
		summaryBoxes := f.createSummaryBoxes(result, palette)
		b.WriteString(summaryBoxes)
		b.WriteString("\n")
	}

	if len(result.Results) == 0 {
		noIssuesStyle := lipgloss.NewStyle().
			Foreground(lipgloss.Color("#1e45fc")).
			Background(lipgloss.Color("#cdf12b")).
			Bold(true).
			Padding(2, 4).
			Border(lipgloss.RoundedBorder()).
			BorderForeground(lipgloss.Color("#cdf12b")).
			Margin(1, 0).
			Width(60).
			Align(lipgloss.Center)
		b.WriteString(noIssuesStyle.Render("No security issues found!"))
		b.WriteString("\n")
	} else if len(result.Results) > 0 {
		findingsTable := f.createFindingsTable(result.Results, palette)
		b.WriteString(findingsTable)
	}

	if f.showErrors && len(result.Errors) > 0 {
		errorTable := f.createErrorTable(result.Errors, palette)
		b.WriteString(errorTable)
		b.WriteString("\n")
	}

	footerStyle := lipgloss.NewStyle().
		Foreground(lipgloss.Color("#5a7abf")).
		Italic(true).
		Padding(1, 0).
		Border(lipgloss.NormalBorder()).
		BorderTop(true).
		BorderForeground(lipgloss.Color("#1e45fc")).
		Width(80).
		Align(lipgloss.Center)

	footerText := fmt.Sprintf("Analysis completed - %d findings reviewed", len(result.Results))
	b.WriteString("\n")
	b.WriteString(footerStyle.Render(footerText))
	b.WriteString("\n")

	return b.String()
}

func (f *TerminalFormatter) createSummaryBoxes(result *types.AnalysisResult, palette ColorPalette) string {
	if len(result.Results) == 0 {
		return ""
	}

	severityCounts := make(map[string]int)
	for _, finding := range result.Results {
		severity := f.normalizeSeverity(finding.Extra.Severity)
		severityCounts[severity]++
	}

	severities := []struct {
		name  string
		count int
		color lipgloss.Color
		icon  string
	}{
		{"Critical", severityCounts["critical"], palette.Critical, ""},
		{"High", severityCounts["high"], palette.High, ""},
		{"Medium", severityCounts["medium"], palette.Medium, ""},
		{"Low", severityCounts["low"], palette.Low, ""},
	}

	filesCount := len(result.Paths.Scanned)
	filesBox := f.createBox("Files Scanned", fmt.Sprintf("%d", filesCount), palette.Files, "", palette)

	t := table.New().
		Border(lipgloss.HiddenBorder()).
		StyleFunc(func(row, col int) lipgloss.Style {
			return lipgloss.NewStyle().
				Padding(0).
				Margin(0)
		})

	var boxes []string
	for _, sev := range severities {
		box := f.createBox(sev.name, fmt.Sprintf("%d", sev.count), sev.color, sev.icon, palette)
		boxes = append(boxes, box)
	}
	boxes = append(boxes, filesBox)

	t.Row(boxes...)

	s := t.Render() + "\n"

	return lipgloss.NewStyle().
		Width(GetTerminalWidth()).
		AlignHorizontal(lipgloss.Center).
		Render(s)
}

func (f *TerminalFormatter) createBox(title, count string, color lipgloss.Color, icon string, palette ColorPalette) string {
	var foregroundColor lipgloss.Color
	switch color {
	case palette.Critical, palette.High:
		foregroundColor = lipgloss.Color("#f0f4ff")
	case palette.Medium:
		foregroundColor = lipgloss.Color("#0d0d0d")
	case palette.Low:
		foregroundColor = lipgloss.Color("#0d0d0d")
	case palette.Files:
		foregroundColor = lipgloss.Color("#cdf12b")
	default:
		foregroundColor = palette.Text
	}

	boxStyle := lipgloss.NewStyle().
		Background(color).
		Border(lipgloss.ThickBorder(), false, false, true, false).
		BorderForeground(lipgloss.Color("#1e45fc")).
		BorderBackground(color).
		Foreground(foregroundColor).
		Bold(true).
		Margin(0, 2, 0, 2).
		Width(15).
		Height(5).
		AlignHorizontal(lipgloss.Center).
		AlignVertical(lipgloss.Center)

	content := fmt.Sprintf("%s\n%s", count, strings.ToUpper(title))
	return boxStyle.Render(content)
}

func (f *TerminalFormatter) createErrorTable(errors []types.Error, palette ColorPalette) string {
	if len(errors) == 0 {
		return ""
	}

	errorStyle := lipgloss.NewStyle().
		Foreground(palette.Error).
		Bold(true).
		Margin(0, 0, 1, 0)

	widths := getTableWidths()

	errorTypeWidth := 20
	if errorTypeWidth > widths.TerminalWidth/5 {
		errorTypeWidth = widths.TerminalWidth / 5
	}

	errorFileWidth := 25
	if errorFileWidth > widths.TerminalWidth/4 {
		errorFileWidth = widths.TerminalWidth / 4
	}

	errorMessageWidth := widths.TerminalWidth - errorTypeWidth - errorFileWidth - 15
	if errorMessageWidth > 60 {
		errorMessageWidth = 60
	}
	if errorMessageWidth < 30 {
		errorMessageWidth = 30
	}

	t := table.New().
		Border(lipgloss.RoundedBorder()).
		BorderStyle(lipgloss.NewStyle().Foreground(palette.Error)).
		StyleFunc(func(row, col int) lipgloss.Style {

			return lipgloss.NewStyle().
				Foreground(lipgloss.Color(palette.Text)).
				Padding(0, 1).
				Width([]int{errorTypeWidth, errorFileWidth, errorMessageWidth}[col])
		}).
		Headers("ERROR TYPE", "FILE", "MESSAGE")

	for _, err := range errors {
		path := err.Path
		if path == "" {
			path = "N/A"
		}

		fileName := f.shortenFilePath(path, errorFileWidth)

		message := f.cleanErrorMessage(err.Message, path)

		wrappedMessage := wrapText(message, errorMessageWidth-4)

		t.Row(
			wrapText(err.Type.String(), errorTypeWidth-2),
			wrapText(fileName, errorFileWidth-2),
			wrappedMessage,
		)
	}

	var output strings.Builder
	output.WriteString(errorStyle.Render("ERRORS"))
	output.WriteString("\n")
	output.WriteString(t.Render())

	return output.String()
}

func (f *TerminalFormatter) createFindingsTable(results []types.Finding, palette ColorPalette) string {
	ruleGroups := make(map[string][]types.Finding)
	for _, finding := range results {
		ruleGroups[finding.CheckID] = append(ruleGroups[finding.CheckID], finding)
	}

	var output strings.Builder

	findingsStyle := lipgloss.NewStyle().
		Foreground(lipgloss.Color(palette.Text)).
		Bold(true).
		Margin(1, 0, 1, 0)

	output.WriteString(findingsStyle.Render("SECURITY FINDINGS"))
	output.WriteString("\n")

	type ruleInfo struct {
		rule     string
		findings []types.Finding
		severity string
		count    int
	}

	var ruleInfos []ruleInfo
	for rule, findings := range ruleGroups {
		severity := f.normalizeSeverity(findings[0].Extra.Severity)
		ruleInfos = append(ruleInfos, ruleInfo{
			rule:     rule,
			findings: findings,
			severity: severity,
			count:    len(findings),
		})
	}

	sort.Slice(ruleInfos, func(i, j int) bool {
		severityOrder := map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
		if severityOrder[ruleInfos[i].severity] != severityOrder[ruleInfos[j].severity] {
			return severityOrder[ruleInfos[i].severity] < severityOrder[ruleInfos[j].severity]
		}
		return ruleInfos[i].count > ruleInfos[j].count
	})

	for _, info := range ruleInfos {
		ruleTable := f.createRuleTable(info.rule, info.findings, palette)
		output.WriteString(ruleTable)
		output.WriteString("\n")
	}

	return output.String()
}

func (f *TerminalFormatter) createRuleTable(ruleID string, findings []types.Finding, palette ColorPalette) string {
	firstFinding := findings[0]
	severity := f.normalizeSeverity(firstFinding.Extra.Severity)
	severityColor := f.getSeverityColor(severity)

	commonMessage := f.extractCommonMessage(findings, ruleID)

	ruleHeaderTextColor := lipgloss.Color("#f0f4ff")
	switch severity {
	case "medium", "low":
		ruleHeaderTextColor = lipgloss.Color("#0d0d0d")
	}
	ruleHeaderStyle := lipgloss.NewStyle().
		Foreground(ruleHeaderTextColor).
		Background(severityColor).
		Bold(true).
		Padding(0, 1).
		Margin(0, 0, 1, 0)

	ruleHeader := fmt.Sprintf("%s %s (%d occurrences)", strings.ToUpper(severity), ruleID, len(findings))

	widths := getTableWidths()

	t := table.New().
		Border(lipgloss.RoundedBorder()).
		BorderStyle(lipgloss.NewStyle().Foreground(palette.Border)).
		StyleFunc(func(row, col int) lipgloss.Style {
			colWidths := []int{widths.FileName, widths.Location, widths.Message, widths.Fix}
			return lipgloss.NewStyle().
				Foreground(lipgloss.Color(palette.Text)).
				Padding(0, 1).
				Width(colWidths[col])
		}).
		Headers("FILE", "LOCATION", "DETAILS & CODE", "FIX")

	enhancedMetadata := f.enhanceMetadataWithConfig(firstFinding)

	if firstFinding.Extra.Metadata.Category != "" || len(firstFinding.Extra.Metadata.Refs) > 0 || commonMessage != "" || len(enhancedMetadata) > 0 {
		metadataTable := f.createMetadataTableWithMessage(firstFinding, palette, commonMessage)
		var output strings.Builder
		output.WriteString(ruleHeaderStyle.Render(ruleHeader))
		output.WriteString("\n")
		output.WriteString(metadataTable)
		output.WriteString("\n")

		for _, finding := range findings {
			location := fmt.Sprintf("L%d:%d", finding.Start.Line, finding.Start.Col)
			fileName := f.getFileName(finding.Path)

			var messageContent string

			if finding.Extra.Lines != "" && ruleID != "android-dangerous-permission" {
				messageContent = f.formatCodeSnippetForTable(finding)
			} else {
				messageContent = wrapText(finding.Extra.Message, widths.Message-4)
			}

			fix := f.getSuggestedFixFromConfig(ruleID, finding)

			wrappedFix := wrapText(fix, widths.Fix-4)
			t.Row(
				wrapText(fileName, widths.FileName-4),
				location,
				messageContent,
				wrappedFix,
			)
		}

		output.WriteString(t.Render())

		return output.String()
	}

	var output strings.Builder
	output.WriteString(ruleHeaderStyle.Render(ruleHeader))
	output.WriteString("\n")

	if commonMessage != "" && len(findings) > 1 {
		commonMessageStyle := lipgloss.NewStyle().
			Foreground(lipgloss.Color(palette.Text)).
			Italic(true).
			Margin(0, 0, 1, 0)
		output.WriteString(commonMessageStyle.Render(fmt.Sprintf("%s", commonMessage)))
		output.WriteString("\n")
	}

	for _, finding := range findings {
		location := fmt.Sprintf("L%d:%d", finding.Start.Line, finding.Start.Col)
		fileName := f.getFileName(finding.Path)

		var messageContent string
		codeSnippet := ""
		if finding.Extra.Lines != "" && ruleID != "android-dangerous-permission" {
			codeSnippet = f.formatCodeSnippetForTable(finding)
		}
		if codeSnippet != "" {
			messageContent = codeSnippet
		} else {
			messageContent = wrapText(finding.Extra.Message, widths.Message-4)
		}

		fix := f.getSuggestedFixFromConfig(ruleID, finding)
		wrappedFix := wrapText(fix, widths.Fix-4)
		t.Row(
			wrapText(fileName, widths.FileName-4),
			location,
			messageContent,
			wrappedFix,
		)
	}

	output.WriteString(t.Render())

	return output.String()
}

func (f *TerminalFormatter) createMetadataTableWithMessage(finding types.Finding, palette ColorPalette, commonMessage string) string {
	widths := getTableWidths()

	t := table.New().
		Border(lipgloss.NormalBorder()).
		BorderStyle(lipgloss.NewStyle().Foreground(lipgloss.Color(palette.Subtle))).
		StyleFunc(func(row, col int) lipgloss.Style {
			if col == 0 {
				return lipgloss.NewStyle().
					Foreground(lipgloss.Color(palette.HeaderText)).
					Background(lipgloss.Color(palette.HeaderBg)).
					Bold(true).
					Padding(0, 1).
					Width(widths.MetadataKey)
			}
			return lipgloss.NewStyle().
				Foreground(lipgloss.Color(palette.Text)).
				Padding(0, 1).
				Width(widths.MetadataValue)
		})

	if commonMessage != "" {
		t.Row("Description", commonMessage)
	}

	v := reflect.ValueOf(finding.Extra.Metadata)
	typeOfS := v.Type()
	c := cases.Title(language.English)
	for i := 0; i < v.NumField(); i++ {
		if v.Field(i).Type().Name() == "string" && v.Field(i).String() != "" {
			t.Row(c.String(typeOfS.Field(i).Name), v.Field(i).String())
		} else if v.Field(i).Type().Name() == "" && len(v.Field(i).Interface().([]string)) != 0 {
			t.Row(c.String(typeOfS.Field(i).Name), joinStrings(v.Field(i).Interface().([]string), ","))
		}
	}

	if len(finding.Extra.Metadata.Refs) > 0 {
		t.Row("References", strings.Join(finding.Extra.Metadata.Refs, "\n"))
	}

	enhancedMetadata := f.enhanceMetadataWithConfig(finding)
	for k, v := range enhancedMetadata {
		if v != "" {
			t.Row(cases.Title(language.English).String(k), v)
		}
	}

	return t.Render()
}

func (f *TerminalFormatter) formatCodeSnippetForTable(finding types.Finding) string {
	widths := getTableWidths()
	codeColWidth := widths.Message

	codeBlockStyle := lipgloss.NewStyle().
		Background(lipgloss.Color("0")).
		Foreground(lipgloss.Color("15")).
		Padding(0, 1).
		Border(lipgloss.RoundedBorder()).
		BorderForeground(lipgloss.Color("8")).
		Margin(0, 0, 0, 0).
		Width(codeColWidth - 4)

	isXML := strings.HasSuffix(finding.Path, ".xml") || strings.Contains(finding.Extra.Lines, "<")
	var code string

	wrapLines := func(lines []string, width int) []string {
		var wrapped []string
		for _, line := range lines {
			for len(line) > width {
				wrapped = append(wrapped, line[:width])
				line = line[width:]
			}
			wrapped = append(wrapped, line)
		}
		return wrapped
	}

	if isXML {
		completeXML := f.getCompleteXMLTag(finding)
		if completeXML != "" {
			lines := strings.Split(completeXML, "\n")
			if len(lines) > 3 {
				lines = lines[:3]
				lines = append(lines, "...")
			}
			lines = wrapLines(lines, codeColWidth-4)
			code = strings.Join(lines, "\n")
		} else {
			line := fmt.Sprintf("L%d | %s", finding.Start.Line, finding.Extra.Lines)
			lines := wrapLines([]string{line}, codeColWidth-4)
			code = strings.Join(lines, "\n")
		}
	} else {
		fileLines := f.readFileLines(finding.Path)
		if len(fileLines) == 0 {
			line := fmt.Sprintf("L%d | %s", finding.Start.Line, finding.Extra.Lines)
			lines := wrapLines([]string{line}, codeColWidth-4)
			code = strings.Join(lines, "\n")
		} else {
			const maxLines = 4
			var codeLines []string
			startIdx := finding.Start.Line - 1
			endIdx := finding.End.Line - 1
			if startIdx < 0 {
				startIdx = 0
			}
			for i := startIdx; i <= endIdx && i < len(fileLines) && len(codeLines) < maxLines; i++ {
				codeLines = append(codeLines, fmt.Sprintf("L%d | %s", i+1, fileLines[i]))
			}
			if len(codeLines) == 0 {
				codeLines = []string{fmt.Sprintf("L%d | %s", finding.Start.Line, finding.Extra.Lines)}
			} else if len(codeLines) == maxLines && finding.End.Line > finding.Start.Line+maxLines-1 {
				codeLines = append(codeLines, "...")
			}
			codeLines = wrapLines(codeLines, codeColWidth-4)
			code = strings.Join(codeLines, "\n")
		}
	}
	return codeBlockStyle.Render(code)
}

func (f *TerminalFormatter) getCompleteXMLTag(finding types.Finding) string {
	lines := f.readFileLines(finding.Path)
	if len(lines) == 0 {
		return ""
	}

	if finding.Start.Line > len(lines) {
		return ""
	}

	startLine := finding.Start.Line - 1

	if startLine < len(lines) {
		line := strings.TrimSpace(lines[startLine])

		if strings.HasSuffix(line, "/>") {
			return fmt.Sprintf("L%d | %s", finding.Start.Line, lines[startLine])
		}

		if strings.Contains(line, "<") && strings.Contains(line, ">") && strings.Contains(line, "</") {
			return fmt.Sprintf("L%d | %s", finding.Start.Line, lines[startLine])
		}

		if strings.Contains(line, "<") || (strings.TrimSpace(line) != "" && finding.Path != "") {
			var xmlLines []string
			tagName := ""

			if strings.Contains(line, "<") {
				if tagStart := strings.Index(line, "<"); tagStart != -1 {
					tagContent := line[tagStart+1:]
					if spaceIndex := strings.IndexAny(tagContent, " >"); spaceIndex != -1 {
						tagName = tagContent[:spaceIndex]
					}
				}
			} else {
				for i := startLine; i >= 0 && i >= startLine-5; i-- {
					if strings.Contains(lines[i], "<") {
						testLine := strings.TrimSpace(lines[i])
						if tagStart := strings.Index(testLine, "<"); tagStart != -1 {
							tagContent := testLine[tagStart+1:]
							if spaceIndex := strings.IndexAny(tagContent, " >"); spaceIndex != -1 {
								tagName = tagContent[:spaceIndex]
								startLine = i
								break
							}
						}
					}
				}
			}

			xmlLines = append(xmlLines, fmt.Sprintf("L%d | %s", startLine+1, lines[startLine]))

			openingTagComplete := strings.Contains(line, ">") && !strings.HasSuffix(line, "/>")

			if !openingTagComplete {
				for i := startLine + 1; i < len(lines) && i < startLine+8; i++ {
					xmlLines = append(xmlLines, fmt.Sprintf("L%d | %s", i+1, lines[i]))
					if strings.Contains(lines[i], ">") {
						openingTagComplete = true
						if strings.HasSuffix(strings.TrimSpace(lines[i]), "/>") {
							return strings.Join(xmlLines, "\n")
						}
						break
					}
				}
			}

			if openingTagComplete && tagName != "" {
				for i := startLine + 1; i < len(lines) && i < startLine+8; i++ {
					lineToAdd := fmt.Sprintf("L%d | %s", i+1, lines[i])
					if !slices.Contains(xmlLines, lineToAdd) {
						xmlLines = append(xmlLines, lineToAdd)
					}
					if strings.Contains(lines[i], "</"+tagName+">") {
						return strings.Join(xmlLines, "\n")
					}
				}
			}
			return strings.Join(xmlLines, "\n")
		}
	}

	return ""
}

func wrapText(text string, width int) string {
	return WrapText(text, width)
}

func (f *TerminalFormatter) getSeverityColor(severity string) lipgloss.Color {
	switch strings.ToLower(severity) {
	case "critical":
		return lipgloss.Color("196")
	case "high":
		return lipgloss.Color("9")
	case "medium":
		return lipgloss.Color("11")
	case "low":
		return lipgloss.Color("10")
	default:
		return lipgloss.Color("12")
	}
}

func (f *TerminalFormatter) getSeverityIcon(severity string) string {
	switch strings.ToLower(severity) {
	case "critical":
		return ""
	case "high":
		return ""
	case "medium":
		return ""
	case "low":
		return ""
	default:
		return ""
	}
}

func (f *TerminalFormatter) truncateString(s string, maxLen int) string {
	if maxLen <= 0 {
		return s
	}
	if len(s) <= maxLen {
		return s
	}
	if maxLen <= 3 {
		return s[:maxLen]
	}
	return s[:maxLen-3] + "..."
}

func (f *TerminalFormatter) shortenFilePath(path string, maxLen int) string {
	if path == "" || path == "N/A" {
		return path
	}

	if len(path) <= maxLen {
		return path
	}

	parts := strings.Split(path, "/")
	if len(parts) >= 2 {
		shortened := "..." + parts[len(parts)-2] + "/" + parts[len(parts)-1]
		if len(shortened) <= maxLen {
			return shortened
		}
	}

	if len(parts) >= 1 {
		filename := parts[len(parts)-1]
		if len(filename) <= maxLen {
			return filename
		}
	}

	return f.truncateString(path, maxLen)
}

func (f *TerminalFormatter) cleanErrorMessage(message, path string) string {
	if message == "" {
		return "No error details available"
	}

	cleanedMessage := message
	if path != "" && path != "N/A" {
		cleanedMessage = strings.ReplaceAll(cleanedMessage, path, "")

		cleanedMessage = strings.ReplaceAll(cleanedMessage, "/Users/", "")
		cleanedMessage = strings.ReplaceAll(cleanedMessage, "/home/", "")

		cleanedMessage = strings.TrimSpace(cleanedMessage)
		cleanedMessage = strings.Join(strings.Fields(cleanedMessage), " ")
	}

	if strings.Contains(cleanedMessage, "Syntax error at line") {
		parts := strings.Split(cleanedMessage, ":")
		if len(parts) >= 2 {
			return fmt.Sprintf("Syntax error: %s", strings.TrimSpace(parts[len(parts)-1]))
		}
		return "Syntax error in file"
	}

	if strings.Contains(cleanedMessage, "Other syntax error") {
		return "Parsing error - file may contain unsupported syntax"
	}

	if len(cleanedMessage) < 10 || cleanedMessage == "Syntax error at line" {
		return fmt.Sprintf("Parse error in file (type: %s)", strings.ToLower(strings.ReplaceAll(message, " ", "_")))
	}

	return cleanedMessage
}

func (f *TerminalFormatter) getSuggestedFixFromConfig(ruleID string, finding types.Finding) string {
	if f.configLoader != nil {
		if rule, err := f.configLoader.GetSecurityRule(ruleID); err == nil && rule.Remediation != "" {
			return rule.Remediation
		}
	}
	if finding.Extra.Metadata.Remediation != "" {
		return finding.Extra.Metadata.Remediation
	}
	return "Review & fix"
}

func (f *TerminalFormatter) extractCommonMessage(findings []types.Finding, ruleID string) string {
	if len(findings) <= 1 {
		if len(findings) == 1 {
			return ""
		}
		return ""
	}

	messages := make([]string, len(findings))
	for i, finding := range findings {
		messages[i] = finding.Extra.Message
	}

	if f.configLoader != nil {
		if configMessage := f.configLoader.GetCommonMessage(ruleID); configMessage != "" {
			return configMessage
		}
	}

	return f.findCommonPattern(messages)
}

func (f *TerminalFormatter) findCommonPattern(messages []string) string {
	if len(messages) == 0 {
		return ""
	}

	commonPrefix := messages[0]
	for _, msg := range messages[1:] {
		commonPrefix = f.longestCommonPrefix(commonPrefix, msg)
		if len(commonPrefix) < 10 {
			return ""
		}
	}

	if len(commonPrefix) > 10 {
		uniqueParts := make([]string, len(messages))
		for i, msg := range messages {
			if len(msg) > len(commonPrefix) {
				uniqueParts[i] = strings.TrimSpace(msg[len(commonPrefix):])
			} else {
				uniqueParts[i] = "N/A"
			}
		}
		return strings.TrimSpace(commonPrefix)
	}

	return ""
}

func (f *TerminalFormatter) longestCommonPrefix(str1, str2 string) string {
	minLen := len(str1)
	if len(str2) < minLen {
		minLen = len(str2)
	}

	for i := 0; i < minLen; i++ {
		if str1[i] != str2[i] {
			return str1[:i]
		}
	}
	return str1[:minLen]
}

func (f *TerminalFormatter) enhanceMetadataWithConfig(finding types.Finding) map[string]string {
	metadata := make(map[string]string)

	if f.configLoader == nil {
		return metadata
	}

	f.configLoader.PopulateRuleMetadata(finding.CheckID, finding.Extra.Metadata)

	return metadata
}

func (f *TerminalFormatter) getFileName(path string) string {
	parts := strings.Split(path, "/")
	if len(parts) > 0 {
		return parts[len(parts)-1]
	}
	return path
}

func (f *TerminalFormatter) normalizeSeverity(severity string) string {
	return NormalizeSeverity(severity)
}

func getTableWidths() TableWidths {
	return GetTableWidths()
}
