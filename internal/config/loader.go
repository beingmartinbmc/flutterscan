package config

import (
	_ "embed"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/scapia-oss/flutterscan/internal/types"

	"gopkg.in/yaml.v3"
)

//go:embed rules/security-rules.yaml
var defaultConfig string

type SecurityConfigLoader struct {
	config    *types.SecurityRulesConfig
	ruleIndex map[string]*types.SecurityRule
}

var (
	defaultLoader     *SecurityConfigLoader
	defaultLoaderOnce sync.Once
	defaultConfigPath string
)

// InitDefault sets a config path used the first time Default() is accessed.
// Subsequent calls are no-ops — the runner sets the path before any formatter runs.
func InitDefault(configPath string) {
	defaultConfigPath = configPath
}

// Default returns a process-wide loader, parsing the embedded (or runner-supplied)
// YAML exactly once. Safe to call from multiple goroutines.
func Default() *SecurityConfigLoader {
	defaultLoaderOnce.Do(func() {
		defaultLoader = NewSecurityConfigLoader()
		if err := defaultLoader.LoadConfig(defaultConfigPath); err != nil {
			fmt.Fprintf(os.Stderr, "Warning: failed to load security rules config: %v\n", err)
		}
	})
	return defaultLoader
}

func NewSecurityConfigLoader() *SecurityConfigLoader {
	return &SecurityConfigLoader{}
}

func (loader *SecurityConfigLoader) LoadConfig(configPath string) error {
	var data []byte
	var err error

	if configPath != "" && fileExists(configPath) {
		data, err = os.ReadFile(configPath)
		if err != nil {
			return fmt.Errorf("failed to read config file %s: %w", configPath, err)
		}
	} else {
		data = []byte(defaultConfig)
	}

	var cfg types.SecurityRulesConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return fmt.Errorf("failed to parse config YAML: %w", err)
	}

	loader.config = &cfg
	loader.ruleIndex = buildRuleIndex(&cfg)
	return nil
}

// buildRuleIndex walks every SecurityRule field on the config and indexes by ID.
// Built once on load so per-finding lookups are O(1).
func buildRuleIndex(cfg *types.SecurityRulesConfig) map[string]*types.SecurityRule {
	idx := make(map[string]*types.SecurityRule, 32)
	add := func(r *types.SecurityRule) {
		if r != nil && r.ID != "" {
			idx[r.ID] = r
		}
	}
	add(&cfg.Android.Components.ExportedActivity)
	add(&cfg.Android.Components.ExportedService)
	add(&cfg.Android.Components.ExportedReceiver)
	add(&cfg.Android.Components.ExportedProvider)
	add(&cfg.Android.Configuration.DebugEnabled)
	add(&cfg.Android.Configuration.DebugInRelease)
	add(&cfg.Android.Configuration.AllowBackup)
	add(&cfg.Android.Configuration.CleartextTraffic)
	add(&cfg.Flutter.HardcodedSecrets.APIKey)
	add(&cfg.Flutter.HardcodedSecrets.Password)
	add(&cfg.Flutter.HardcodedSecrets.PrivateKey)
	add(&cfg.Flutter.Crypto.WeakEncryption)
	add(&cfg.Flutter.Crypto.HardcodedCryptoKey)
	add(&cfg.Config.YAMLSecrets.APIKey)
	add(&cfg.Config.YAMLSecrets.Password)
	add(&cfg.Config.YAMLSecrets.DatabaseURL)
	add(&cfg.Config.Firebase.InsecureRead)
	add(&cfg.Config.Firebase.InsecureWrite)
	add(&cfg.Config.Firebase.HardcodedProjectID)
	add(&cfg.Config.Docker.PrivilegedContainer)
	add(&cfg.Config.Docker.RootUser)
	add(&cfg.Network.InsecureProtocols.HTTPURL)
	return idx
}

func (loader *SecurityConfigLoader) GetSecurityRule(ruleID string) (*types.SecurityRule, error) {
	if loader.config == nil {
		return nil, fmt.Errorf("configuration not loaded")
	}

	if mappedID, exists := loader.config.RuleMappings[ruleID]; exists {
		ruleID = mappedID
	}

	rule, ok := loader.ruleIndex[ruleID]
	if !ok {
		return nil, fmt.Errorf("rule not found: %s", ruleID)
	}
	return rule, nil
}

func (loader *SecurityConfigLoader) PopulateRuleMetadata(ruleID string, metadata types.Meta) {
	rule, err := loader.GetSecurityRule(ruleID)
	if err != nil {
		return
	}

	if rule.CVSSScore > 0 {
		metadata.CVSSScore = fmt.Sprintf("%.1f", rule.CVSSScore)
	}
	if rule.CWEID != "" {
		metadata.CWEID = rule.CWEID
	}
	if rule.OWASP != "" {
		metadata.OWASP = rule.OWASP
	}
	if rule.Remediation != "" {
		metadata.Remediation = rule.Remediation
	}
}

func (loader *SecurityConfigLoader) GetCommonMessage(ruleID string) string {
	rule, err := loader.GetSecurityRule(ruleID)
	if err != nil {
		return ""
	}
	return rule.Description
}

// GetDangerousPermissions returns the list of Android permission names flagged as dangerous.
func (loader *SecurityConfigLoader) GetDangerousPermissions() []string {
	if loader.config == nil {
		return nil
	}
	names := make([]string, 0, len(loader.config.Android.Permissions.DangerousPermissions))
	for _, p := range loader.config.Android.Permissions.DangerousPermissions {
		names = append(names, p.Name)
	}
	return names
}

// GetSuppressedRules returns the set of rule IDs suppressed for the given repo.
// repoName should be the full "owner/repo" value from GITHUB_REPOSITORY.
func (loader *SecurityConfigLoader) GetSuppressedRules(repoName string) map[string]bool {
	suppressed := make(map[string]bool)
	if loader.config == nil || repoName == "" {
		return suppressed
	}
	today := time.Now().UTC().Truncate(24 * time.Hour)
	for _, entry := range loader.config.Suppressions.Repos[repoName] {
		if entry.Expires != "" {
			expiry, err := time.Parse("2006-01-02", entry.Expires)
			if err != nil || !today.Before(expiry) {
				continue // expired or malformed — don't suppress
			}
		}
		suppressed[entry.RuleID] = true
	}
	return suppressed
}

func (loader *SecurityConfigLoader) GetBlockingRules() map[string]bool {
	blockingRules := make(map[string]bool)
	if loader.config == nil {
		return blockingRules
	}

	if !loader.config.BlockingRules.Enabled {
		return blockingRules
	}

	for _, ruleID := range loader.config.BlockingRules.Rules {
		blockingRules[ruleID] = true
	}

	// Rules can also self-declare as blocking via `block: true`
	for _, rule := range loader.ruleIndex {
		if rule.Block {
			blockingRules[rule.ID] = true
		}
	}

	return blockingRules
}

func fileExists(filename string) bool {
	info, err := os.Stat(filename)
	if os.IsNotExist(err) {
		return false
	}
	return !info.IsDir()
}
