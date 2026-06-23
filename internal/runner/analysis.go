package runner

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/scapia-oss/flutterscan/internal/config"
	"github.com/scapia-oss/flutterscan/internal/types"

	"gopkg.in/yaml.v3"
)

type AnalysisRunner struct {
	rulesDir       string
	inputPath      string
	configPath     string
	ignoreComments bool
	scanYaml       bool
	scanXml        bool
	configLoader   *config.SecurityConfigLoader
}

func NewAnalysisRunner(rulesDir, inputPath, configPath string, ignoreComments, scanYaml, scanXml bool) *AnalysisRunner {
	// Seed the package-wide loader with the runner's config path before any formatter touches it.
	config.InitDefault(configPath)
	return &AnalysisRunner{
		rulesDir:       rulesDir,
		inputPath:      inputPath,
		configPath:     configPath,
		ignoreComments: ignoreComments,
		scanYaml:       scanYaml,
		scanXml:        scanXml,
		configLoader:   config.Default(),
	}
}

func (sr *AnalysisRunner) Execute() (*types.AnalysisResult, error) {
	if err := sr.validateEnvironment(); err != nil {
		return nil, err
	}

	result, err := sr.runAnalysis()
	if err != nil {
		return nil, err
	}

	if sr.ignoreComments {
		result.Results = sr.filterIgnoredFindings(result.Results)
	}

	if sr.scanYaml {
		yamlFindings, err := sr.scanYamlFiles()
		if err != nil {
			fmt.Fprintf(os.Stderr, "Warning: YAML scanning failed: %v\n", err)
		} else {
			result.Results = append(result.Results, yamlFindings...)
		}
	}

	if sr.scanXml {
		manifestFindings, err := sr.scanAndroidManifests()
		if err != nil {
			fmt.Fprintf(os.Stderr, "Warning: Android manifest scanning failed: %v\n", err)
		} else {
			result.Results = append(result.Results, manifestFindings...)
		}
	}

	return result, nil
}

func (sr *AnalysisRunner) GetBlockingRules() map[string]bool {
	return sr.configLoader.GetBlockingRules()
}

func (sr *AnalysisRunner) GetSuppressedRules(repoName string) map[string]bool {
	return sr.configLoader.GetSuppressedRules(repoName)
}

func (sr *AnalysisRunner) validateEnvironment() error {
	if _, err := exec.LookPath("opengrep"); err != nil {
		return fmt.Errorf("static analysis engine is not installed or not in PATH")
	}

	if _, err := os.Stat(sr.rulesDir); os.IsNotExist(err) {
		return fmt.Errorf("rules directory '%s' does not exist", sr.rulesDir)
	}

	if _, err := os.Stat(sr.inputPath); os.IsNotExist(err) {
		return fmt.Errorf("input path '%s' does not exist", sr.inputPath)
	}

	return nil
}

// runAnalysis streams opengrep stdout straight into the JSON decoder, avoiding a
// full-buffer copy of multi-megabyte scan output before parsing.
func (sr *AnalysisRunner) runAnalysis() (*types.AnalysisResult, error) {
	args := []string{
		"scan",
		"-f", sr.rulesDir,
		"--json",
		"--quiet",
		sr.inputPath,
	}

	cmd := exec.Command("opengrep", args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("static analysis execution failed: %v", err)
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("static analysis execution failed: %v", err)
	}

	var result types.AnalysisResult
	decErr := json.NewDecoder(stdout).Decode(&result)

	if waitErr := cmd.Wait(); waitErr != nil && decErr != nil {
		// opengrep exits non-zero when it finds findings — only treat as failure
		// if we also couldn't decode anything.
		return nil, fmt.Errorf("static analysis execution failed: %v", waitErr)
	}
	if decErr != nil {
		return nil, fmt.Errorf("failed to parse analysis output: %v", decErr)
	}

	return &result, nil
}

func (sr *AnalysisRunner) filterIgnoredFindings(findings []types.Finding) []types.Finding {
	var filtered []types.Finding

	for _, finding := range findings {
		if !sr.shouldIgnoreFinding(finding) {
			filtered = append(filtered, finding)
		}
	}

	return filtered
}

func (sr *AnalysisRunner) shouldIgnoreFinding(finding types.Finding) bool {
	lines := finding.Extra.Lines

	return strings.Contains(lines, "flutterscan_ignore")
}

// shouldSkipDirectory checks if a directory should be skipped during scanning
func (sr *AnalysisRunner) shouldSkipDirectory(path string) bool {
	// Skip common non-production directories.
	// Append "/" so the terminal component "/test" matches "/test/" in the list
	// (filepath.Walk passes paths without trailing slashes).
	normalizedPath := path + "/"
	skipDirs := []string{
		"/example/",
		"/examples/",
		"/test/",
		"/tests/",
		"/.dart_tool/",
		"/build/",
		"/.idea/",
		"/.vscode/",
		"/node_modules/",
	}

	for _, skipDir := range skipDirs {
		if strings.Contains(normalizedPath, skipDir) {
			return true
		}
	}
	return false
}

func (sr *AnalysisRunner) scanYamlFiles() ([]types.Finding, error) {
	var findings []types.Finding

	err := filepath.Walk(sr.inputPath, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}

		if info.IsDir() {
			// Skip non-production directories
			if sr.shouldSkipDirectory(path) {
				return filepath.SkipDir
			}
			return nil
		}

		ext := strings.ToLower(filepath.Ext(path))
		if ext == ".yml" || ext == ".yaml" {
			yamlFindings, err := sr.analyzeYamlFile(path)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Warning: Failed to analyze %s: %v\n", path, err)
				return nil
			}
			findings = append(findings, yamlFindings...)
		}

		return nil
	})

	return findings, err
}

func (sr *AnalysisRunner) scanAndroidManifests() ([]types.Finding, error) {
	var findings []types.Finding

	err := filepath.Walk(sr.inputPath, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}

		if info.IsDir() {
			// Skip non-production directories
			if sr.shouldSkipDirectory(path) {
				return filepath.SkipDir
			}
			return nil
		}

		fileName := strings.ToLower(info.Name())
		if fileName == "androidmanifest.xml" || (strings.Contains(fileName, "manifest") && strings.HasSuffix(fileName, ".xml")) {
			manifestFindings, err := sr.analyzeAndroidManifestXML(path)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Warning: Failed to analyze %s: %v\n", path, err)
				return nil
			}
			findings = append(findings, manifestFindings...)
		}

		return nil
	})

	return findings, err
}

// analyzeYamlFile only parses files whose names match a known config family.
// All others (pubspec, CI configs, etc.) are skipped without spending YAML parse cost.
func (sr *AnalysisRunner) analyzeYamlFile(filePath string) ([]types.Finding, error) {
	fileName := strings.ToLower(filepath.Base(filePath))

	isBuild := strings.Contains(fileName, "build") || strings.Contains(fileName, "gradle")
	isFirebase := strings.Contains(fileName, "firebase")
	if !isBuild && !isFirebase {
		return nil, nil
	}

	content, err := os.ReadFile(filePath)
	if err != nil {
		return nil, err
	}

	var yamlContent interface{}
	if err := yaml.Unmarshal(content, &yamlContent); err != nil {
		return nil, fmt.Errorf("failed to parse YAML: %v", err)
	}

	var findings []types.Finding
	switch {
	case isBuild:
		findings = append(findings, sr.analyzeBuildConfig(filePath, yamlContent)...)
	case isFirebase:
		findings = append(findings, sr.analyzeFirebaseConfig(filePath, yamlContent)...)
	}

	return findings, nil
}

type AndroidManifest struct {
	XMLName         xml.Name         `xml:"manifest"`
	Package         string           `xml:"package,attr"`
	Application     Application      `xml:"application"`
	UsesPermissions []UsesPermission `xml:"uses-permission"`
}

type Application struct {
	Name                  string     `xml:"name,attr"`
	Label                 string     `xml:"label,attr"`
	Icon                  string     `xml:"icon,attr"`
	Theme                 string     `xml:"theme,attr"`
	Debuggable            string     `xml:"debuggable,attr"`
	AllowBackup           string     `xml:"allowBackup,attr"`
	UsesCleartextTraffic  string     `xml:"usesCleartextTraffic,attr"`
	NetworkSecurityConfig string     `xml:"networkSecurityConfig,attr"`
	Activities            []Activity `xml:"activity"`
	Services              []Service  `xml:"service"`
	Receivers             []Receiver `xml:"receiver"`
	Providers             []Provider `xml:"provider"`
}

type UsesPermission struct {
	Name string `xml:"name,attr"`
}

type Activity struct {
	Name          string         `xml:"name,attr"`
	Exported      string         `xml:"exported,attr"`
	IntentFilters []IntentFilter `xml:"intent-filter"`
}

type Service struct {
	Name     string `xml:"name,attr"`
	Exported string `xml:"exported,attr"`
}

type Receiver struct {
	Name     string `xml:"name,attr"`
	Exported string `xml:"exported,attr"`
}

type Provider struct {
	Name        string `xml:"name,attr"`
	Exported    string `xml:"exported,attr"`
	Authorities string `xml:"authorities,attr"`
}

type IntentFilter struct {
	Actions    []Action   `xml:"action"`
	Categories []Category `xml:"category"`
	Data       []Data     `xml:"data"`
}

type Action struct {
	Name string `xml:"name,attr"`
}

type Category struct {
	Name string `xml:"name,attr"`
}

type Data struct {
	Scheme string `xml:"scheme,attr"`
	Host   string `xml:"host,attr"`
}

func (sr *AnalysisRunner) analyzeAndroidManifestXML(filePath string) ([]types.Finding, error) {
	var findings []types.Finding

	content, err := os.ReadFile(filePath)
	if err != nil {
		return nil, err
	}

	var manifest AndroidManifest
	if err := xml.Unmarshal(content, &manifest); err != nil {
		return nil, fmt.Errorf("failed to parse Android manifest XML: %v", err)
	}

	lineFinder := sr.createXMLLineFinder(string(content))

	for _, permission := range manifest.UsesPermissions {
		if sr.isDangerousPermission(permission.Name) {
			line := lineFinder.findPermissionLine(permission.Name)
			lineContent := lineFinder.getLineContent(line)
			findings = append(findings, sr.createFinding(
				"android-dangerous-permission",
				filePath,
				fmt.Sprintf("Dangerous Android permission: %s", permission.Name),
				lineContent,
				line,
			))
		}
	}

	app := manifest.Application

	if app.UsesCleartextTraffic == "true" {
		line := lineFinder.findAttributeLine("usesCleartextTraffic")
		lineContent := lineFinder.getLineContent(line)
		findings = append(findings, sr.createFinding(
			"android-cleartext-traffic",
			filePath,
			"",
			lineContent,
			line,
		))
	}

	return findings, nil
}

func (sr *AnalysisRunner) analyzeBuildConfig(filePath string, content interface{}) []types.Finding {
	var findings []types.Finding

	if cfg, ok := content.(map[string]interface{}); ok {
		if buildType, exists := cfg["buildTypes"]; exists {
			if buildTypes, ok := buildType.(map[string]interface{}); ok {
				if release, exists := buildTypes["release"]; exists {
					if releaseConfig, ok := release.(map[string]interface{}); ok {
						if debuggable, exists := releaseConfig["debuggable"]; exists {
							if debug, ok := debuggable.(bool); ok && debug {
								findings = append(findings, sr.createFinding(
									"android-debug-in-release",
									filePath,
									"",
									"release:\n  debuggable: true",
									1,
								))
							}
						}
					}
				}
			}
		}
	}

	return findings
}

func (sr *AnalysisRunner) analyzeFirebaseConfig(filePath string, content interface{}) []types.Finding {
	var findings []types.Finding

	if cfg, ok := content.(map[string]interface{}); ok {
		if rules, exists := cfg["rules"]; exists {
			if rulesMap, ok := rules.(map[string]interface{}); ok {
				if read, exists := rulesMap["read"]; exists {
					if readVal, ok := read.(bool); ok && readVal {
						findings = append(findings, sr.createFinding(
							"firebase-insecure-read-rules",
							filePath,
							"",
							"rules:\n  read: true",
							1,
						))
					}
				}
				if write, exists := rulesMap["write"]; exists {
					if writeVal, ok := write.(bool); ok && writeVal {
						findings = append(findings, sr.createFinding(
							"firebase-insecure-write-rules",
							filePath,
							"",
							"rules:\n  write: true",
							1,
						))
					}
				}
			}
		}

	// firebase-hardcoded-project-id removed: project_id is a public identifier
	// (visible in App Store/Play Store metadata and client-side JS bundles).
	// It carries no secret material and flagging it produces only noise.
	}

	return findings
}

func (sr *AnalysisRunner) isDangerousPermission(permissionName string) bool {
	dangerousPerms := sr.configLoader.GetDangerousPermissions()
	if len(dangerousPerms) == 0 {
		return false
	}
	for _, p := range dangerousPerms {
		if p == permissionName {
			return true
		}
	}
	return false
}

// XMLLineFinder indexes component definitions on first creation so per-component
// line lookups are O(1) instead of O(N_lines × N_components).
type XMLLineFinder struct {
	lines          []string
	componentIndex map[string]int // key: "<tag>:<name>"
}

func (sr *AnalysisRunner) createXMLLineFinder(content string) *XMLLineFinder {
	lines := strings.Split(content, "\n")
	return &XMLLineFinder{
		lines:          lines,
		componentIndex: buildComponentIndex(lines),
	}
}

// buildComponentIndex scans the XML once and records the opening-line of every
// <activity|service|receiver|provider> by name. Handles single-line tags and the
// common case where android:name appears on a later line within the same tag.
func buildComponentIndex(lines []string) map[string]int {
	idx := make(map[string]int, 16)
	tags := []string{"activity", "service", "receiver", "provider"}

	for i, line := range lines {
		var matchedTag string
		for _, t := range tags {
			if strings.Contains(line, "<"+t) {
				matchedTag = t
				break
			}
		}
		if matchedTag == "" {
			continue
		}

		// Look for android:name on this line or up to 5 lines forward (until '>'),
		// whichever comes first.
		for j := i; j < len(lines) && j < i+6; j++ {
			if name, ok := extractAndroidName(lines[j]); ok {
				key := matchedTag + ":" + name
				if _, exists := idx[key]; !exists {
					idx[key] = i + 1
				}
				break
			}
			if strings.Contains(lines[j], ">") {
				break
			}
		}
	}
	return idx
}

// extractAndroidName parses `android:name="..."` out of a line.
func extractAndroidName(line string) (string, bool) {
	const needle = `android:name="`
	start := strings.Index(line, needle)
	if start < 0 {
		return "", false
	}
	rest := line[start+len(needle):]
	end := strings.Index(rest, `"`)
	if end < 0 {
		return "", false
	}
	return rest[:end], true
}

func (xlf *XMLLineFinder) findPermissionLine(permissionName string) int {
	searchPattern := fmt.Sprintf("android:name=\"%s\"", permissionName)
	for i, line := range xlf.lines {
		if strings.Contains(line, "uses-permission") && strings.Contains(line, searchPattern) {
			return i + 1
		}
	}
	return 1
}

func (xlf *XMLLineFinder) findAttributeLine(attributeName string) int {
	searchPattern := fmt.Sprintf("android:%s=", attributeName)
	for i, line := range xlf.lines {
		if strings.Contains(line, searchPattern) {
			return i + 1
		}
	}
	return 1
}

func (xlf *XMLLineFinder) getLineContent(lineNum int) string {
	if lineNum <= 0 || lineNum > len(xlf.lines) {
		return ""
	}
	return strings.TrimSpace(xlf.lines[lineNum-1])
}

// findComponentLine returns the opening-tag line for a named Android component.
// tag is one of "activity", "service", "receiver", "provider".
func (xlf *XMLLineFinder) findComponentLine(tag, name string) int {
	if line, ok := xlf.componentIndex[tag+":"+name]; ok {
		return line
	}
	return 1
}

func (sr *AnalysisRunner) createFinding(checkID, path, message, lines string, line int) types.Finding {
	rule, err := sr.configLoader.GetSecurityRule(checkID)

	severity := "MEDIUM"
	metadata := types.Meta{
		Category: "security",
		Source:   "flutterscan-internal",
	}

	if err == nil && rule != nil {
		severity = strings.ToUpper(rule.Severity)
		metadata.Category = rule.Category
		metadata.Subcat = rule.Subcategory
		metadata.Tech = rule.Technology
		metadata.Confidence = rule.Confidence
		metadata.Impact = rule.Impact
		metadata.CVSSScore = fmt.Sprintf("%.1f", rule.CVSSScore)
		metadata.CWEID = rule.CWEID
		metadata.OWASP = rule.OWASP
		metadata.Refs = rule.References
		metadata.Remediation = rule.Remediation

		if message == "" {
			message = rule.Description
		}
	}

	return types.Finding{
		CheckID: checkID,
		Path:    path,
		Start:   types.Position{Line: line, Col: 1, Offset: 0},
		End:     types.Position{Line: line, Col: 1, Offset: 0},
		Extra: types.Extra{
			Message:  message,
			Severity: severity,
			Lines:    lines,
			Metadata: metadata,
		},
	}
}
