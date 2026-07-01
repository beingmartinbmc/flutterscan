package cmd

import (
	"embed"
	"fmt"
	"os"
	"strings"
	"sync"

	"github.com/scapia-oss/flutterscan/internal/formatters"
	"github.com/scapia-oss/flutterscan/internal/rules"
	"github.com/scapia-oss/flutterscan/internal/runner"
	"github.com/scapia-oss/flutterscan/internal/types"
	"github.com/scapia-oss/flutterscan/internal/ui"

	"github.com/spf13/cobra"
	"golang.org/x/term"
)

var embeddedRulesFS embed.FS

// AppVersion is set at build time via -ldflags "-X github.com/scapia-oss/flutterscan/cmd.AppVersion=v1.x.y".
var AppVersion = "dev"

// SetEmbeddedRules receives the go:embed FS from main.go.
func SetEmbeddedRules(fs embed.FS) {
	embeddedRulesFS = fs
}

var (
	outputJson          string
	outputSarif         string
	outputYaml          string
	outputHtml          string
	outputGithubComment string
	inputPath           string
	rulesDir            string
	quiet               bool
	noProgress          bool
	showVersion         bool
	ignoreComments      bool
	scanYaml            bool
	scanXml             bool
	showErrors          bool
)

var rootCmd = &cobra.Command{
	Use:   "flutterscan",
	Short: "Flutter Security Analysis Tool",
	Long: `Flutterscan CLI Tool - Security Analysis for Flutter & Dart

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

  # Scan only Dart code (disable configuration scanning)
  flutterscan --scan-yaml=false --scan-xml=false

  # Quiet mode for scripts
  flutterscan -q --output-json results.json `,
	Version: AppVersion,
	Run:     runAnalysis,
}

func init() {
	rootCmd.Flags().StringVar(&outputJson, "output-json", "", "Output JSON to specified file")
	rootCmd.Flags().StringVar(&outputSarif, "output-sarif", "", "Output SARIF to specified file")
	rootCmd.Flags().StringVar(&outputYaml, "output-yaml", "", "Output YAML to specified file")
	rootCmd.Flags().StringVar(&outputHtml, "output-html", "", "Output HTML to specified file")
	rootCmd.Flags().StringVar(&outputGithubComment, "output-github-comment", "", "Output GitHub Comment to specified file")

	rootCmd.Flags().StringVarP(&inputPath, "input", "i", ".",
		"Input path to scan (file or directory)")

	rootCmd.Flags().StringVarP(&rulesDir, "rules", "r", "",
		"Directory containing Flutter security analysis rules (uses embedded rules when omitted)")

	rootCmd.Flags().BoolVarP(&quiet, "quiet", "q", false,
		"Suppress terminal output")

	rootCmd.Flags().BoolVar(&noProgress, "no-progress", false,
		"Suppress progress output and run in quiet mode")

	rootCmd.Flags().BoolVar(&ignoreComments, "ignore-comments", false,
		"Enable ignoring lines with 'flutterscan_ignore' comments")

	rootCmd.Flags().BoolVar(&showErrors, "show-errors", false,
		"Show parsing errors and warnings from security analysis")

	rootCmd.Flags().BoolVar(&scanYaml, "scan-yaml", true,
		"Scan YAML files (pubspec.yaml, config files) for security issues (enabled by default)")

	rootCmd.Flags().BoolVar(&scanXml, "scan-xml", true,
		"Scan XML files (AndroidManifest.xml) for security issues (enabled by default)")

	rootCmd.Flags().BoolVar(&showVersion, "version", false,
		"Show version information")

	rootCmd.SetUsageTemplate(getUsageTemplate())

	rootCmd.SetHelpFunc(func(cmd *cobra.Command, args []string) {
		out := cmd.OutOrStdout()
		printBanner()
		fmt.Fprintln(out, colorHelp(cmd.Long))
		fmt.Fprintln(out, "")
		fmt.Fprint(out, colorUsage(cmd.UsageString()))
	})

	rootCmd.CompletionOptions.DisableDefaultCmd = true
}

func Execute() error {
	return rootCmd.Execute()
}

func runAnalysis(cmd *cobra.Command, args []string) {
	if !quiet {
		printBanner()
	}

	var progress *ui.Progress
	if !noProgress && term.IsTerminal(int(os.Stdout.Fd())) {
		progress = ui.NewProgress()
		go progress.Start()
	}

	if progress != nil {
		progress.UpdateStatus("Initializing Flutter security analysis...")
	}

	// Resolve rules directory: explicit flag > embedded fallback
	effectiveRulesDir := rulesDir
	effectiveConfigPath := ""
	var cleanupRules func()

	if effectiveRulesDir == "" {
		fetchedDir, fetchedCfg, _, cleanup, err := rules.FetchRules(
			rules.Config{},
			embeddedRulesFS,
		)
		if err != nil {
			if progress != nil {
				progress.Stop()
			}
			fmt.Fprintf(os.Stderr, "Error: failed to load security rules: %v\n", err)
			os.Exit(1)
		}
		effectiveRulesDir = fetchedDir
		effectiveConfigPath = fetchedCfg
		cleanupRules = cleanup
	}
	if cleanupRules != nil {
		defer cleanupRules()
	}

	analysisRunner := runner.NewAnalysisRunner(effectiveRulesDir, inputPath, effectiveConfigPath, ignoreComments, scanYaml, scanXml)

	if progress != nil {
		progress.UpdateStatus("Running Flutter security analysis...")
	}

	result, err := analysisRunner.Execute()
	if err != nil {
		if progress != nil {
			progress.Stop()
		}

		if strings.Contains(err.Error(), "static analysis engine is not installed") {
			fmt.Fprintf(os.Stderr, "\nError: %v\n\n", err)
			fmt.Fprintf(os.Stderr, "To install the analysis engine:\n")
			fmt.Fprintf(os.Stderr, "  curl -fsSL https://raw.githubusercontent.com/opengrep/opengrep/main/install.sh | bash\n\n")
		} else {
			fmt.Fprintf(os.Stderr, "\nError: %v\n", err)
		}
		os.Exit(1)
	}

	if progress != nil {
		progress.UpdateStatus("Formatting results...")
	}

	outputFiles := map[string]string{
		"json":           outputJson,
		"sarif":          outputSarif,
		"yaml":           outputYaml,
		"html":           outputHtml,
		"github-comment": outputGithubComment,
	}

	// Track if GitHub comment format is requested for blocking check
	githubCommentRequested := outputGithubComment != ""

	// Run formatters in parallel — each writes to its own file and reads result
	// without mutation, so concurrency is safe.
	type formatTask struct{ format, outputFile string }
	var tasks []formatTask
	for format, outputFile := range outputFiles {
		if outputFile != "" {
			tasks = append(tasks, formatTask{format, outputFile})
		}
	}
	if len(tasks) > 0 {
		var wg sync.WaitGroup
		errCh := make(chan error, len(tasks))
		for _, task := range tasks {
			wg.Add(1)
			go func(task formatTask) {
				defer wg.Done()
				formatter := formatters.NewFormatterWithOptions(task.format, task.outputFile, showErrors)
				if formatter == nil {
					errCh <- fmt.Errorf("failed to create formatter for format '%s'", task.format)
					return
				}
				if err := formatter.Format(result); err != nil {
					errCh <- fmt.Errorf("formatting %s: %w", task.format, err)
				}
			}(task)
		}
		wg.Wait()
		close(errCh)
		if err, ok := <-errCh; ok {
			if progress != nil {
				progress.Stop()
			}
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
	}

	if githubCommentRequested {
		blockingRuleSet := analysisRunner.GetBlockingRules()
		if len(blockingRuleSet) > 0 && hasBlockingRules(result, blockingRuleSet) {
			if progress != nil {
				progress.Stop()
			}
			fmt.Fprintf(os.Stderr, "\nError: Blocking rules detected. PR should be blocked.\n")
			os.Exit(1)
		}
	}

	// Stop progress before rendering terminal output to prevent overlap
	if progress != nil {
		progress.Stop()
	}

	if !quiet {
		terminalFormatter := formatters.NewFormatterWithOptions("terminal", "", showErrors)
		if terminalFormatter != nil {
			if err := terminalFormatter.Format(result); err != nil {
				fmt.Fprintf(os.Stderr, "Error generating terminal output: %v\n", err)
			}
		}
	}
}

func getUsageTemplate() string {
	return `Usage:{{if .Runnable}}
  {{.UseLine}}{{end}}{{if .HasAvailableSubCommands}}
  {{.CommandPath}} [command]{{end}}{{if gt (len .Aliases) 0}}

Aliases:
  {{.NameAndAliases}}{{end}}{{if .HasExample}}

Examples:
{{.Example}}{{end}}{{if .HasAvailableSubCommands}}

Available Commands:{{range .Commands}}{{if (or .IsAvailableCommand (eq .Name "help"))}}
  {{rpad .Name .NamePadding }} {{.Short}}{{end}}{{end}}{{end}}{{if .HasAvailableLocalFlags}}

Flags:
{{.LocalFlags.FlagUsages}}{{end}}{{if .HasAvailableInheritedFlags}}

Global Flags:
{{.InheritedFlags.FlagUsages}}{{end}}{{if .HasHelpSubCommands}}

Additional help topics:{{range .Commands}}{{if .IsAdditionalHelpTopicCommand}}
  {{rpad .CommandPath .CommandPathPadding}} {{.Short}}{{end}}{{end}}{{end}}{{if .HasAvailableSubCommands}}

Use "{{.CommandPath}} [command] --help" for more information about a command.{{end}}
`
}

func hasBlockingRules(result *types.AnalysisResult, blockingRuleSet map[string]bool) bool {
	if len(blockingRuleSet) == 0 {
		return false
	}

	for _, finding := range result.Results {
		if blockingRuleSet[finding.CheckID] {
			return true
		}
	}
	return false
}
