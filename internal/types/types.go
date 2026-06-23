package types

import (
	"encoding/json"
	"fmt"
)

type AnalysisResult struct {
	Results []Finding `json:"results"`
	Errors  []Error   `json:"errors"`
	Paths   struct {
		Scanned []string `json:"scanned"`
	} `json:"paths"`
}

type Position struct {
	Line   int `json:"line"`
	Col    int `json:"col"`
	Offset int `json:"offset"`
}

type Extra struct {
	Message         string `json:"message"`
	Severity        string `json:"severity"`
	Fingerprint     string `json:"fingerprint"`
	Lines           string `json:"lines"`
	ValidationState string `json:"validation_state"`
	EngineKind      string `json:"engine_kind"`
	Metadata        Meta   `json:"metadata"`
}

type Meta struct {
	Refs        []string `json:"references,omitempty"`
	Category    string   `json:"category,omitempty"`
	Subcat      string   `json:"subcategory,omitempty"`
	Tech        string   `json:"technology,omitempty"`
	Confidence  string   `json:"confidence,omitempty"`
	Impact      string   `json:"impact,omitempty"`
	Likely      string   `json:"likelihood,omitempty"`
	Source      string   `json:"rule_source,omitempty"`
	Pattern     string   `json:"pattern,omitempty"`
	CommonMsg   string   `json:"common_message,omitempty"`
	Remediation string   `json:"remediation,omitempty"`
	CVSSScore   string   `json:"cvss_score,omitempty"`
	CWEID       string   `json:"cwe_id,omitempty"`
	OWASP       string   `json:"owasp,omitempty"`
}

type Finding struct {
	CheckID string   `json:"check_id"`
	Path    string   `json:"path"`
	Start   Position `json:"start"`
	End     Position `json:"end"`
	Extra   Extra    `json:"extra"`
}

type ErrorType string

func (et *ErrorType) UnmarshalJSON(data []byte) error {
	var str string
	if err := json.Unmarshal(data, &str); err == nil {
		*et = ErrorType(str)
		return nil
	}

	var arr []interface{}
	if err := json.Unmarshal(data, &arr); err == nil && len(arr) > 0 {
		if firstElement, ok := arr[0].(string); ok {
			*et = ErrorType(firstElement)
			return nil
		}
	}

	return fmt.Errorf("cannot unmarshal %s into ErrorType", string(data))
}

func (et ErrorType) String() string {
	return string(et)
}

type Error struct {
	Message string    `json:"message"`
	Path    string    `json:"path"`
	Type    ErrorType `json:"type"`
}

type SARIFReport struct {
	Schema  string `json:"$schema"`
	Version string `json:"version"`
	Runs    []Run  `json:"runs"`
}

type Run struct {
	Tool    Tool     `json:"tool"`
	Results []Result `json:"results"`
}

type Tool struct {
	Driver Driver `json:"driver"`
}

type Driver struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type Result struct {
	RuleID    string     `json:"ruleId"`
	Message   Message    `json:"message"`
	Locations []Location `json:"locations"`
	Level     string     `json:"level"`
}

type Message struct {
	Text string `json:"text"`
}

type Location struct {
	PhysicalLocation PhysicalLocation `json:"physicalLocation"`
}

type PhysicalLocation struct {
	ArtifactLocation ArtifactLocation `json:"artifactLocation"`
	Region           Region           `json:"region"`
}

type ArtifactLocation struct {
	URI string `json:"uri"`
}

type Region struct {
	StartLine   int `json:"startLine"`
	StartColumn int `json:"startColumn"`
	EndLine     int `json:"endLine"`
	EndColumn   int `json:"endColumn"`
}

type PubspecYaml struct {
	Name            string                 `yaml:"name"`
	Description     string                 `yaml:"description"`
	Version         string                 `yaml:"version"`
	Homepage        string                 `yaml:"homepage"`
	Repository      string                 `yaml:"repository"`
	IssueTracker    string                 `yaml:"issue_tracker"`
	Documentation   string                 `yaml:"documentation"`
	Dependencies    map[string]interface{} `yaml:"dependencies"`
	DevDependencies map[string]interface{} `yaml:"dev_dependencies"`
	Environment     map[string]interface{} `yaml:"environment"`
}

type SecurityRulesConfig struct {
	Version          string                     `yaml:"version"`
	LastUpdated      string                     `yaml:"last_updated"`
	Android          AndroidRules               `yaml:"android"`
	Flutter          FlutterRules               `yaml:"flutter"`
	Config           ConfigurationRules         `yaml:"configuration"`
	Network          NetworkRules               `yaml:"network"`
	RuleMappings     map[string]string          `yaml:"rule_mappings"`
	SeverityLevels   map[string]SeverityLevel   `yaml:"severity_levels"`
	ImpactLevels     map[string]ImpactLevel     `yaml:"impact_levels"`
	ConfidenceLevels map[string]ConfidenceLevel `yaml:"confidence_levels"`
	BlockingRules    BlockingRulesConfig        `yaml:"blocking_rules"`
	Suppressions     SuppressionsConfig         `yaml:"suppressions"`
}

type AndroidRules struct {
	Permissions   PermissionRules    `yaml:"permissions"`
	Components    ComponentRules     `yaml:"components"`
	Configuration AndroidConfigRules `yaml:"configuration"`
}

type PermissionRules struct {
	DangerousPermissions []DangerousPermission `yaml:"dangerous_permissions"`
}

type DangerousPermission struct {
	Name        string   `yaml:"name"`
	Description string   `yaml:"description"`
	RiskLevel   string   `yaml:"risk_level"`
	CVSSScore   float64  `yaml:"cvss_score"`
	CWEID       string   `yaml:"cwe_id"`
	References  []string `yaml:"references"`
	Remediation string   `yaml:"remediation"`
}

type ComponentRules struct {
	ExportedActivity SecurityRule `yaml:"exported_activity"`
	ExportedService  SecurityRule `yaml:"exported_service"`
	ExportedReceiver SecurityRule `yaml:"exported_receiver"`
	ExportedProvider SecurityRule `yaml:"exported_provider"`
}

type AndroidConfigRules struct {
	DebugEnabled     SecurityRule `yaml:"debug_enabled"`
	DebugInRelease   SecurityRule `yaml:"debug_in_release"`
	AllowBackup      SecurityRule `yaml:"allow_backup"`
	CleartextTraffic SecurityRule `yaml:"cleartext_traffic"`
}

type FlutterRules struct {
	HardcodedSecrets HardcodedSecretRules `yaml:"hardcoded_secrets"`
	Crypto           CryptoRules          `yaml:"crypto"`
}

type HardcodedSecretRules struct {
	APIKey     SecurityRule `yaml:"api_key"`
	Password   SecurityRule `yaml:"password"`
	PrivateKey SecurityRule `yaml:"private_key"`
}

type CryptoRules struct {
	WeakEncryption     SecurityRule `yaml:"weak_encryption"`
	HardcodedCryptoKey SecurityRule `yaml:"hardcoded_crypto_key"`
}

type ConfigurationRules struct {
	YAMLSecrets YAMLSecretRules `yaml:"yaml_secrets"`
	Firebase    FirebaseRules   `yaml:"firebase"`
	Docker      DockerRules     `yaml:"docker"`
}

type FirebaseRules struct {
	InsecureRead       SecurityRule `yaml:"insecure_read"`
	InsecureWrite      SecurityRule `yaml:"insecure_write"`
	HardcodedProjectID SecurityRule `yaml:"hardcoded_project_id"`
}

type DockerRules struct {
	PrivilegedContainer SecurityRule `yaml:"privileged_container"`
	RootUser            SecurityRule `yaml:"root_user"`
}

type YAMLSecretRules struct {
	APIKey      SecurityRule `yaml:"api_key"`
	Password    SecurityRule `yaml:"password"`
	DatabaseURL SecurityRule `yaml:"database_url"`
}

type NetworkRules struct {
	InsecureProtocols InsecureProtocolRules `yaml:"insecure_protocols"`
}

type InsecureProtocolRules struct {
	HTTPURL SecurityRule `yaml:"http_url"`
}

type SecurityRule struct {
	ID          string   `yaml:"id"`
	Title       string   `yaml:"title"`
	Description string   `yaml:"description"`
	Severity    string   `yaml:"severity"`
	Confidence  string   `yaml:"confidence"`
	Impact      string   `yaml:"impact"`
	Category    string   `yaml:"category"`
	Subcategory string   `yaml:"subcategory"`
	Technology  string   `yaml:"technology"`
	CVSSScore   float64  `yaml:"cvss_score"`
	CWEID       string   `yaml:"cwe_id"`
	OWASP       string   `yaml:"owasp"`
	References  []string `yaml:"references"`
	Remediation string   `yaml:"remediation"`
	Block       bool     `yaml:"block"`
}

type SeverityLevel struct {
	DisplayName string `yaml:"display_name"`
	Color       string `yaml:"color"`
	Priority    int    `yaml:"priority"`
	Icon        string `yaml:"icon"`
}

type ImpactLevel struct {
	Score       int    `yaml:"score"`
	Description string `yaml:"description"`
}

type ConfidenceLevel struct {
	Score       int    `yaml:"score"`
	Description string `yaml:"description"`
}

type BlockingRulesConfig struct {
	Enabled bool     `yaml:"enabled"`
	Rules   []string `yaml:"rules"`
}

type RepoSuppression struct {
	RuleID  string `yaml:"rule_id"`
	Reason  string `yaml:"reason"`
	AddedBy string `yaml:"added_by"`
	AddedAt string `yaml:"added_at"`
	Expires string `yaml:"expires"` // YYYY-MM-DD; empty means no expiry
}

type SuppressionsConfig struct {
	// Key is the full repo name e.g. "owner/repo"
	Repos map[string][]RepoSuppression `yaml:",inline"`
}
