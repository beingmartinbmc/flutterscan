package formatters

import (
	"github.com/scapia-oss/flutterscan/internal/config"
	"github.com/scapia-oss/flutterscan/internal/types"

	"gopkg.in/yaml.v3"
)

type YAMLFormatter struct {
	outputFile   string
	configLoader *config.SecurityConfigLoader
}

func NewYAMLFormatter(outputFile string) *YAMLFormatter {
	return &YAMLFormatter{
		outputFile:   outputFile,
		configLoader: config.Default(),
	}
}

func (f *YAMLFormatter) Format(result *types.AnalysisResult) error {
	enhancedResult := f.enhanceResultWithConfig(result)

	output, err := yaml.Marshal(enhancedResult)
	if err != nil {
		return err
	}

	return writeOutput(string(output), f.outputFile)
}

func (f *YAMLFormatter) enhanceResultWithConfig(result *types.AnalysisResult) *types.AnalysisResult {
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

func (f *YAMLFormatter) enhanceFindingWithConfig(finding types.Finding) types.Finding {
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
