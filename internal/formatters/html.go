package formatters

import (
	_ "embed"
	"html/template"
	"path/filepath"
	"strings"
	"time"

	"github.com/scapia-oss/flutterscan/internal/config"
	"github.com/scapia-oss/flutterscan/internal/types"

	"golang.org/x/text/cases"
	"golang.org/x/text/language"
)

func joinStrings(elems []string, sep string) string {
	return strings.Join(elems, sep)
}

//go:embed templates/report.html
var htmlTemplate string

type HTMLFormatter struct {
	outputFile   string
	configLoader *config.SecurityConfigLoader
}

func NewHTMLFormatter(outputFile string) *HTMLFormatter {
	return &HTMLFormatter{
		outputFile:   outputFile,
		configLoader: config.Default(),
	}
}

func GetTemplateHelpers() template.FuncMap {
	return template.FuncMap{
		"lower":               strings.ToLower,
		"title":               Title,
		"countBySeverity":     countBySeverity,
		"groupByCategory":     groupByCategory,
		"formatTimestamp":     formatTimestamp,
		"getSeverityColor":    getSeverityColor,
		"getSeverityIcon":     getSeverityIcon,
		"trimPath":            trimPath,
		"getFileExtension":    getFileExtension,
		"getLanguageFromPath": getLanguageFromPath,
	}
}

type TemplateData struct {
	*types.AnalysisResult
	Timestamp string
}

func Title(s string) string {
	return cases.Title(language.English).String(s)
}

func trimPath(fullPath string) string {
	parts := strings.Split(fullPath, string(filepath.Separator))
	if len(parts) <= 3 {
		return fullPath
	}

	return strings.Join(parts[len(parts)-3:], "/")
}

func getFileExtension(path string) string {
	ext := filepath.Ext(path)
	if ext == "" {
		return "text"
	}
	return ext[1:]
}

func getLanguageFromPath(path string) string {
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".dart":
		return "dart"
	case ".yaml", ".yml":
		return "yaml"
	case ".xml":
		return "xml"
	case ".json":
		return "json"
	case ".js":
		return "javascript"
	case ".kt":
		return "kotlin"
	case ".java":
		return "java"
	case ".swift":
		return "swift"
	case ".gradle":
		return "gradle"
	case ".py":
		return "python"
	case ".rb":
		return "ruby"
	case ".go":
		return "go"
	case ".cs":
		return "csharp"
	case ".cpp", ".cc", ".cxx":
		return "cpp"
	case ".c":
		return "c"
	case ".h", ".hpp":
		return "c"
	case ".sh":
		return "bash"
	case ".sql":
		return "sql"
	case ".html", ".htm":
		return "html"
	case ".css":
		return "css"
	case ".scss", ".sass":
		return "scss"
	case ".php":
		return "php"
	default:
		return "text"
	}
}

func countBySeverity(findings []types.Finding, severity string) int {
	count := 0
	for _, finding := range findings {
		if strings.EqualFold(finding.Extra.Severity, severity) {
			count++
		}
	}
	return count
}

func groupByCategory(findings []types.Finding) map[string][]types.Finding {
	categories := make(map[string][]types.Finding)
	for _, finding := range findings {
		category := finding.Extra.Metadata.Category
		if category == "" {
			category = "Uncategorized"
		}
		categories[category] = append(categories[category], finding)
	}
	return categories
}

func formatTimestamp() string {
	return time.Now().Format("January 2, 2006 at 3:04 PM MST")
}

func getSeverityColor(severity string) string {
	switch strings.ToLower(severity) {
	case "critical":
		return "text-red-400 bg-red-900/50 border-red-800"
	case "high":
		return "text-orange-400 bg-orange-900/50 border-orange-800"
	case "medium":
		return "text-yellow-400 bg-yellow-900/50 border-yellow-800"
	case "low":
		return "text-green-400 bg-green-900/50 border-green-800"
	case "info":
		return "text-blue-400 bg-blue-900/50 border-blue-800"
	default:
		return "text-gray-400 bg-gray-900/50 border-gray-800"
	}
}

// getSeverityIcon returns the appropriate SVG icon for a severity
func getSeverityIcon(severity string) template.HTML {
	switch strings.ToLower(severity) {
	case "critical":
		return template.HTML(`<svg class="w-4 h-4" fill="currentColor" viewBox="0 0 20 20">
			<path fill-rule="evenodd" d="M18 10a8 8 0 11-16 0 8 8 0 0116 0zm-7 4a1 1 0 11-2 0 1 1 0 012 0zm-1-9a1 1 0 00-1 1v4a1 1 0 102 0V6a1 1 0 00-1-1z" clip-rule="evenodd"/>
		</svg>`)
	case "high":
		return template.HTML(`<svg class="w-4 h-4" fill="currentColor" viewBox="0 0 20 20">
			<path fill-rule="evenodd" d="M8.257 3.099c.765-1.36 2.722-1.36 3.486 0l5.58 9.92c.75 1.334-.213 2.98-1.742 2.98H4.42c-1.53 0-2.493-1.646-1.743-2.98l5.58-9.92zM11 13a1 1 0 11-2 0 1 1 0 012 0zm-1-8a1 1 0 00-1 1v3a1 1 0 002 0V6a1 1 0 00-1-1z" clip-rule="evenodd"/>
		</svg>`)
	case "medium":
		return template.HTML(`<svg class="w-4 h-4" fill="currentColor" viewBox="0 0 20 20">
			<path fill-rule="evenodd" d="M18 10a8 8 0 11-16 0 8 8 0 0116 0zm-7-4a1 1 0 11-2 0 1 1 0 012 0zM9 9a1 1 0 000 2v3a1 1 0 001 1h1a1 1 0 100-2v-3a1 1 0 00-1-1H9z" clip-rule="evenodd"/>
		</svg>`)
	case "low":
		return template.HTML(`<svg class="w-4 h-4" fill="currentColor" viewBox="0 0 20 20">
			<path fill-rule="evenodd" d="M10 18a8 8 0 100-16 8 8 0 000 16zm3.707-9.293a1 1 0 00-1.414-1.414L9 10.586 7.707 9.293a1 1 0 00-1.414 1.414l2 2a1 1 0 001.414 0l4-4z" clip-rule="evenodd"/>
		</svg>`)
	default:
		return template.HTML(`<svg class="w-4 h-4" fill="currentColor" viewBox="0 0 20 20">
			<path fill-rule="evenodd" d="M18 10a8 8 0 11-16 0 8 8 0 0116 0zm-7-4a1 1 0 11-2 0 1 1 0 012 0zM9 9a1 1 0 000 2v3a1 1 0 001 1h1a1 1 0 100-2v-3a1 1 0 00-1-1H9z" clip-rule="evenodd"/>
		</svg>`)
	}
}

func GenerateReport(analysisResult *types.AnalysisResult) (string, error) {
	templateData := &TemplateData{
		AnalysisResult: analysisResult,
		Timestamp:      formatTimestamp(),
	}

	tmpl, err := template.New("report").Funcs(GetTemplateHelpers()).ParseFiles("report_template.html")
	if err != nil {
		return "", err
	}

	var result strings.Builder
	err = tmpl.Execute(&result, templateData)
	if err != nil {
		return "", err
	}

	return result.String(), nil
}

func (f *HTMLFormatter) Format(result *types.AnalysisResult) error {

	templateData := &TemplateData{
		AnalysisResult: f.enhanceResultWithConfig(result),
		Timestamp:      formatTimestamp(),
	}

	tmpl, err := template.New("html").Funcs(GetTemplateHelpers()).Parse(htmlTemplate)
	if err != nil {
		return err
	}

	var res strings.Builder
	err = tmpl.Execute(&res, templateData)
	if err != nil {
		return err
	}

	return writeOutput(res.String(), f.outputFile)
}

func (f *HTMLFormatter) enhanceResultWithConfig(result *types.AnalysisResult) *types.AnalysisResult {
	if f.configLoader == nil {
		return result
	}

	enhancedResult := *result
	enhancedResult.Results = make([]types.Finding, len(result.Results))

	// Group once, then compute the common message for each rule a single time.
	// Previously this ran ExtractCommonMessage N times per rule (once per finding).
	ruleGroups := make(map[string][]types.Finding)
	for _, finding := range result.Results {
		ruleGroups[finding.CheckID] = append(ruleGroups[finding.CheckID], finding)
	}
	commonMsgs := make(map[string]string, len(ruleGroups))
	for ruleID, group := range ruleGroups {
		if len(group) > 1 {
			commonMsgs[ruleID] = ExtractCommonMessage(group, ruleID)
		}
	}

	for i, finding := range result.Results {
		enhancedFinding := f.enhanceFindingWithConfig(finding, commonMsgs[finding.CheckID])
		enhancedResult.Results[i] = enhancedFinding
	}

	return &enhancedResult
}

func (f *HTMLFormatter) enhanceFindingWithConfig(finding types.Finding, commonMsg string) types.Finding {
	enhanced := finding

	f.configLoader.PopulateRuleMetadata(finding.CheckID, enhanced.Extra.Metadata)

	if commonMsg != "" {
		enhanced.Extra.Metadata.CommonMsg = commonMsg
	}

	if rule, err := f.configLoader.GetSecurityRule(finding.CheckID); err == nil {
		if enhanced.Extra.Metadata.Category == "" && rule.Category != "" {
			enhanced.Extra.Metadata.Category = rule.Category
		}
		if enhanced.Extra.Metadata.Subcat == "" && rule.Subcategory != "" {
			enhanced.Extra.Metadata.Subcat = rule.Subcategory
		}
		if enhanced.Extra.Metadata.Tech != "" && rule.Technology != "" {
			enhanced.Extra.Metadata.Tech = rule.Technology
		}
		if enhanced.Extra.Metadata.Confidence == "" && rule.Confidence != "" {
			enhanced.Extra.Metadata.Confidence = rule.Confidence
		}
		if enhanced.Extra.Metadata.Impact == "" && rule.Impact != "" {
			enhanced.Extra.Metadata.Impact = rule.Impact
		}
		if len(enhanced.Extra.Metadata.Refs) == 0 && len(rule.References) > 0 {
			enhanced.Extra.Metadata.Refs = rule.References
		}
	}

	return enhanced
}
