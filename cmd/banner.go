package cmd

import (
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"golang.org/x/term"
)

var flagNameRe = regexp.MustCompile(`((?:-\w,\s+)?)(--[\w-]+)((?:\s+\w+)?)`)

// ASCII art generated with figlet -f slant
var bannerLine1 = " ___ _   _   _ _____ _____ ___ ___  ___  ___   _   _  _ "
var bannerLine2 = "| __| | | | | |_   _|_   _| __| _ \\/ __|/ __| /_\\ | \\| |"
var bannerLine3 = "| _|| |_| |_| | | |   | | | _||   /\\__ \\ (__ / _ \\| ." + "`" + " |"
var bannerLine4 = "|_| |____\\___/  |_|   |_| |___|_|_\\|___/\\___/_/ \\_\\_|\\_|"

func getBanner() string {
	isTerminal := term.IsTerminal(int(os.Stdout.Fd())) || term.IsTerminal(int(os.Stderr.Fd()))
	if !isTerminal {
		return ""
	}

	lemon := lipgloss.Color("#cdf12b")
	subtle := lipgloss.Color("#5a7abf")
	ocean := lipgloss.Color("#1e45fc")

	artStyle := lipgloss.NewStyle().Foreground(lemon).Bold(true)
	subtitleStyle := lipgloss.NewStyle().Foreground(subtle).Italic(true)
	versionStyle := lipgloss.NewStyle().Foreground(ocean).Bold(true)

	art := artStyle.Render(bannerLine1) + "\n" +
		artStyle.Render(bannerLine2) + "\n" +
		artStyle.Render(bannerLine3) + "\n" +
		artStyle.Render(bannerLine4)

	subtitle := subtitleStyle.Render("  Flutter & Dart Security Analysis Tool") +
		"  " + versionStyle.Render(displayVersion())

	return "\n" + art + "\n" + subtitle + "\n\n"
}

func displayVersion() string {
	version := strings.TrimSpace(AppVersion)
	if version == "" {
		return "dev"
	}
	if version == "dev" || strings.HasPrefix(version, "v") {
		return version
	}
	return "v" + version
}

func printBanner() {
	fmt.Print(getBanner())
}

// colorEnabled returns true when color output is appropriate.
// Respects NO_COLOR (https://no-color.org) and non-TTY environments.
// lipgloss further degrades RGB → 256 → 16 → plain automatically based on TERM/COLORTERM.
func colorEnabled() bool {
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	return term.IsTerminal(int(os.Stdout.Fd()))
}

// colorHelp applies ocean/lemon colors to the Long description block.
func colorHelp(text string) string {
	if !colorEnabled() {
		return text
	}

	lemon := lipgloss.Color("#cdf12b")
	subtle := lipgloss.Color("#5a7abf")

	exampleStyle := lipgloss.NewStyle().Foreground(lemon)
	commentStyle := lipgloss.NewStyle().Foreground(subtle).Italic(true)

	lines := make([]string, 0)
	for _, line := range splitLines(text) {
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmed, "#"):
			lines = append(lines, commentStyle.Render(line))
		case strings.HasPrefix(trimmed, "flutterscan"):
			lines = append(lines, exampleStyle.Render(line))
		default:
			lines = append(lines, line)
		}
	}
	return strings.Join(lines, "\n")
}

// colorUsage colors the usage/flags block produced by cobra's UsageString().
func colorUsage(text string) string {
	if !colorEnabled() {
		return text
	}

	lemon := lipgloss.Color("#cdf12b")
	ocean := lipgloss.Color("#1e45fc")
	subtle := lipgloss.Color("#5a7abf")
	muted := lipgloss.Color("#8a9bc4")

	headerStyle := lipgloss.NewStyle().Foreground(lemon).Bold(true)
	flagNameStyle := lipgloss.NewStyle().Foreground(ocean).Bold(true)
	flagTypeStyle := lipgloss.NewStyle().Foreground(muted)
	exampleStyle := lipgloss.NewStyle().Foreground(lemon)
	commentStyle := lipgloss.NewStyle().Foreground(subtle).Italic(true)
	usageLineStyle := lipgloss.NewStyle().Foreground(lemon)

	lines := make([]string, 0)
	for _, line := range splitLines(text) {
		trimmed := strings.TrimSpace(line)
		switch {
		// Section headers: "Usage:", "Flags:", "Examples:", etc.
		case len(trimmed) > 0 && strings.HasSuffix(trimmed, ":") && !strings.HasPrefix(trimmed, "-"):
			lines = append(lines, headerStyle.Render(line))

		// Usage line: "  flutterscan [flags]"
		case strings.HasPrefix(trimmed, "flutterscan"):
			lines = append(lines, usageLineStyle.Render(line))

		// Comments in examples
		case strings.HasPrefix(trimmed, "#"):
			lines = append(lines, commentStyle.Render(line))

		// Example commands
		case strings.HasPrefix(trimmed, "flutterscan ") || trimmed == "flutterscan":
			lines = append(lines, exampleStyle.Render(line))

		// Flag lines: "  --flag-name" or "  -f, --flag-name"
		case strings.HasPrefix(trimmed, "--") || strings.HasPrefix(trimmed, "-"):
			lines = append(lines, colorFlagLine(line, flagNameStyle, flagTypeStyle))

		default:
			lines = append(lines, line)
		}
	}
	return strings.Join(lines, "\n")
}

// colorFlagLine colors flag names and type annotations within cobra flag lines.
// Handles both "-s, --long type   description" and "    --long   description" formats.
func colorFlagLine(line string, nameStyle, typeStyle lipgloss.Style) string {
	// flagNameRe matches: optional short (-x, ), long (--flag-name), optional type ( string)
	return flagNameRe.ReplaceAllStringFunc(line, func(match string) string {
		sub := flagNameRe.FindStringSubmatch(match)
		if sub == nil {
			return match
		}
		short, long, typ := sub[1], sub[2], sub[3]
		result := short + nameStyle.Render(long)
		if strings.TrimSpace(typ) != "" {
			result += typeStyle.Render(typ)
		}
		return result
	})
}

func splitLines(s string) []string {
	var lines []string
	start := 0
	for i, c := range s {
		if c == '\n' {
			lines = append(lines, s[start:i])
			start = i + 1
		}
	}
	lines = append(lines, s[start:])
	return lines
}

func printBannerStderr() {
	isTerminal := term.IsTerminal(int(os.Stderr.Fd()))
	if !isTerminal {
		return
	}

	lemon := lipgloss.Color("#cdf12b")
	subtle := lipgloss.Color("#5a7abf")
	ocean := lipgloss.Color("#1e45fc")

	artStyle := lipgloss.NewStyle().Foreground(lemon).Bold(true)
	subtitleStyle := lipgloss.NewStyle().Foreground(subtle).Italic(true)
	versionStyle := lipgloss.NewStyle().Foreground(ocean).Bold(true)

	art := artStyle.Render(bannerLine1) + "\n" +
		artStyle.Render(bannerLine2) + "\n" +
		artStyle.Render(bannerLine3) + "\n" +
		artStyle.Render(bannerLine4)

	subtitle := subtitleStyle.Render("  Flutter & Dart Security Analysis Tool") +
		"  " + versionStyle.Render(displayVersion())

	fmt.Fprintln(os.Stderr, "\n"+art+"\n"+subtitle+"\n")
}
