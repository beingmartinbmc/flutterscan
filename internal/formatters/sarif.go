package formatters

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/scapia-oss/flutterscan/internal/config"
	"github.com/scapia-oss/flutterscan/internal/types"
)

type SARIFFormatter struct {
	outputFile   string
	configLoader *config.SecurityConfigLoader
}

func NewSARIFFormatter(outputFile string) *SARIFFormatter {
	return &SARIFFormatter{
		outputFile:   outputFile,
		configLoader: config.Default(),
	}
}

func (f *SARIFFormatter) Format(result *types.AnalysisResult) error {
	enhancedResult := f.enhanceResultWithConfig(result)
	sarifReport := f.convertToSARIF(enhancedResult)

	output, err := json.MarshalIndent(sarifReport, "", "  ")
	if err != nil {
		return err
	}

	return writeOutput(string(output), f.outputFile)
}

func (f *SARIFFormatter) enhanceResultWithConfig(result *types.AnalysisResult) *types.AnalysisResult {
	if f.configLoader == nil {
		return result
	}

	enhancedResult := *result
	enhancedResult.Results = make([]types.Finding, len(result.Results))

	for i, finding := range result.Results {
		enhancedFinding := f.enhanceFindingWithConfig(finding)
		enhancedResult.Results[i] = enhancedFinding
	}

	return &enhancedResult
}

func (f *SARIFFormatter) enhanceFindingWithConfig(finding types.Finding) types.Finding {
	enhanced := finding

	f.configLoader.PopulateRuleMetadata(finding.CheckID, enhanced.Extra.Metadata)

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

func (f *SARIFFormatter) convertToSARIF(result *types.AnalysisResult) *types.SARIFReport {
	var results []types.Result

	ruleMetadata := make(map[string]types.Finding)
	for _, finding := range result.Results {
		if _, exists := ruleMetadata[finding.CheckID]; !exists {
			ruleMetadata[finding.CheckID] = finding
		}
	}

	// Process regular security findings
	for _, finding := range result.Results {
		level := "note"
		switch strings.ToLower(finding.Extra.Severity) {
		case "critical":
			level = "error"
		case "error", "high":
			level = "error"
		case "warning", "medium":
			level = "warning"
		case "low":
			level = "note"
		}

		messageBuilder := strings.Builder{}
		messageBuilder.WriteString(finding.Extra.Message)

		if finding.Extra.Metadata.Category != "" {
			messageBuilder.WriteString(fmt.Sprintf(" [Category: %s", finding.Extra.Metadata.Category))
			if finding.Extra.Metadata.Subcat != "" {
				messageBuilder.WriteString(fmt.Sprintf(" > %s", finding.Extra.Metadata.Subcat))
			}
			messageBuilder.WriteString("]")
		}

		if finding.Extra.Metadata.Confidence != "" || finding.Extra.Metadata.Impact != "" {
			var metaParts []string
			if finding.Extra.Metadata.Confidence != "" {
				metaParts = append(metaParts, fmt.Sprintf("Confidence: %s", finding.Extra.Metadata.Confidence))
			}
			if finding.Extra.Metadata.Impact != "" {
				metaParts = append(metaParts, fmt.Sprintf("Impact: %s", finding.Extra.Metadata.Impact))
			}
			messageBuilder.WriteString(fmt.Sprintf(" [%s]", strings.Join(metaParts, ", ")))
		}

		if len(finding.Extra.Metadata.Tech) > 0 {
			messageBuilder.WriteString(fmt.Sprintf(" [Technology: %s]", finding.Extra.Metadata.Tech))
		}

		if len(finding.Extra.Metadata.Refs) > 0 {
			messageBuilder.WriteString(fmt.Sprintf(" [References: %s]", strings.Join(finding.Extra.Metadata.Refs, ", ")))
		}

		sarifResult := types.Result{
			RuleID: finding.CheckID,
			Message: types.Message{
				Text: messageBuilder.String(),
			},
			Level: level,
			Locations: []types.Location{
				{
					PhysicalLocation: types.PhysicalLocation{
						ArtifactLocation: types.ArtifactLocation{
							URI: finding.Path,
						},
						Region: types.Region{
							StartLine:   finding.Start.Line,
							StartColumn: finding.Start.Col,
							EndLine:     finding.End.Line,
							EndColumn:   finding.End.Col,
						},
					},
				},
			},
		}
		results = append(results, sarifResult)
	}

	return &types.SARIFReport{
		Schema:  "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
		Version: "2.1.0",
		Runs: []types.Run{
			{
				Tool: types.Tool{
					Driver: types.Driver{
						Name:    "flutterscan",
						Version: "1.0.0",
					},
				},
				Results: results,
			},
		},
	}
}
