package formatters

import (
	"fmt"

	"github.com/scapia-oss/flutterscan/internal/types"
)

type Formatter interface {
	Format(result *types.AnalysisResult) error
}

func NewFormatterWithOptions(format, outputFile string, showErrors bool) Formatter {
	switch format {
	case "json":
		return NewJSONFormatter(outputFile)
	case "sarif":
		return NewSARIFFormatter(outputFile)
	case "yaml":
		return NewYAMLFormatter(outputFile)
	case "html":
		return NewHTMLFormatter(outputFile)
	case "github", "github-comment":
		return NewGitHubCommentFormatter(outputFile)
	case "terminal":
		formatter := NewTerminalFormatter(outputFile)
		formatter.SetShowErrors(showErrors)
		return formatter
	default:
		return nil
	}
}

func writeOutput(content string, outputFile string) error {
	if outputFile != "" {
		return writeToFile(content, outputFile)
	}
	fmt.Println(content)
	return nil
}
