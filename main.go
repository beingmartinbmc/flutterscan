package main

import (
	"embed"
	"os"

	"github.com/scapia-oss/flutterscan/cmd"

	"github.com/charmbracelet/lipgloss"
	"github.com/muesli/termenv"
)

//go:embed flutter-rules
var embeddedRulesFS embed.FS

func main() {
	// Set TrueColor profile and dark background early to avoid OSC terminal
	// color queries (which can block for 5s each in non-interactive environments).
	lipgloss.SetColorProfile(termenv.TrueColor)
	lipgloss.SetHasDarkBackground(true)

	cmd.SetEmbeddedRules(embeddedRulesFS)
	if err := cmd.Execute(); err != nil {
		os.Exit(1)
	}
}
