package rules

import (
	"archive/zip"
	"encoding/json"
	"embed"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Config holds the remote rules fetcher configuration.
type Config struct {
	APIURL   string // e.g. https://<api-gw>/assets?project=flutterscan
	APIKey   string // Bearer token (optional)
	CacheDir string // defaults to ~/.flutterscan/cache
}

// AssetsResponse is the JSON payload returned by the assets Lambda.
type AssetsResponse struct {
	Version       string `json:"version"`
	UpdatedAt     string `json:"updated_at"`
	URL           string `json:"url"`
	ExpiresIn     int    `json:"expires_in"`
	BinaryVersion string `json:"binary_version"` // latest flutterscan binary version, e.g. "v1.3.0"
}

type versionCache struct {
	Version   string    `json:"version"`
	FetchedAt time.Time `json:"fetched_at"`
}

// FetchRules returns:
//   - rulesDir:       path to the flutter-rules/ directory (passed to opengrep -f)
//   - configPath:     path to security-rules.yaml if present in cache (else "")
//   - binaryVersion:  latest binary version from the server (empty if unknown)
//   - cleanup:        call when the scan is done — removes temp dir if embedded fallback was used
//   - err:            non-nil only when even the embedded fallback fails
//
// Priority: remote (download if version changed) → cached → embedded fallback.
func FetchRules(cfg Config, embeddedFS embed.FS) (rulesDir, configPath, binaryVersion string, cleanup func(), err error) {
	cacheDir := cfg.CacheDir
	if cacheDir == "" {
		home, herr := os.UserHomeDir()
		if herr != nil {
			rulesDir, configPath, cleanup, err = extractEmbedded(embeddedFS)
			return
		}
		cacheDir = filepath.Join(home, ".flutterscan", "cache")
	}

	if cfg.APIURL == "" {
		rulesDir, configPath, cleanup, err = extractEmbedded(embeddedFS)
		return
	}

	// Try remote version check
	resp, rerr := callAPI(cfg)
	if rerr != nil {
		// Network unavailable — use cache if present, otherwise embedded
		if isCachePresent(cacheDir) {
			return filepath.Join(cacheDir, "flutter-rules"), securityRulesPath(cacheDir), "", func() {}, nil
		}
		rulesDir, configPath, cleanup, err = extractEmbedded(embeddedFS)
		return
	}

	binaryVersion = resp.BinaryVersion

	// Cache is already at the latest version — skip download
	if isCacheValid(cacheDir, resp.Version) {
		return filepath.Join(cacheDir, "flutter-rules"), securityRulesPath(cacheDir), binaryVersion, func() {}, nil
	}

	// Acquire a file lock before downloading to prevent concurrent cache corruption.
	unlock, lerr := acquireLock(cacheDir)
	if lerr != nil {
		// Lock failed — fall back rather than block the scan
		if isCachePresent(cacheDir) {
			return filepath.Join(cacheDir, "flutter-rules"), securityRulesPath(cacheDir), binaryVersion, func() {}, nil
		}
		rulesDir, configPath, cleanup, err = extractEmbedded(embeddedFS)
		return
	}
	defer unlock()

	// Re-check validity after acquiring the lock — another process may have downloaded already
	if isCacheValid(cacheDir, resp.Version) {
		return filepath.Join(cacheDir, "flutter-rules"), securityRulesPath(cacheDir), binaryVersion, func() {}, nil
	}

	// Download and extract the new rules ZIP
	if derr := downloadAndExtract(resp.URL, cacheDir); derr != nil {
		if isCachePresent(cacheDir) {
			return filepath.Join(cacheDir, "flutter-rules"), securityRulesPath(cacheDir), binaryVersion, func() {}, nil
		}
		rulesDir, configPath, cleanup, err = extractEmbedded(embeddedFS)
		return
	}

	saveVersion(cacheDir, resp.Version)

	// Verify the expected directory was actually created by the ZIP extraction.
	// A malformed ZIP (e.g. built with -j / junk-paths) won't create flutter-rules/.
	if !isCachePresent(cacheDir) {
		rulesDir, configPath, cleanup, err = extractEmbedded(embeddedFS)
		return
	}

	return filepath.Join(cacheDir, "flutter-rules"), securityRulesPath(cacheDir), binaryVersion, func() {}, nil
}

// FetchLatestBinaryVersion calls the assets API and returns only the latest binary version string.
// Used by the update command without triggering a rules download.
func FetchLatestBinaryVersion(cfg Config) (string, error) {
	resp, err := callAPI(cfg)
	if err != nil {
		return "", err
	}
	return resp.BinaryVersion, nil
}

// callAPI calls the assets API Gateway and returns the response.
func callAPI(cfg Config) (*AssetsResponse, error) {
	req, err := http.NewRequest("GET", cfg.APIURL, nil)
	if err != nil {
		return nil, err
	}
	if cfg.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.APIKey)
	}
	req.Header.Set("User-Agent", "github.com/scapia-oss/flutterscan/1.0")

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("assets API returned status %d", resp.StatusCode)
	}

	var assets AssetsResponse
	if err := json.NewDecoder(resp.Body).Decode(&assets); err != nil {
		return nil, fmt.Errorf("failed to parse assets API response: %w", err)
	}
	return &assets, nil
}

// isCacheValid returns true when the cached version matches and flutter-rules dir exists.
func isCacheValid(cacheDir, remoteVersion string) bool {
	data, err := os.ReadFile(filepath.Join(cacheDir, "version.json"))
	if err != nil {
		return false
	}
	var vc versionCache
	if err := json.Unmarshal(data, &vc); err != nil {
		return false
	}
	if vc.Version != remoteVersion {
		return false
	}
	_, err = os.Stat(filepath.Join(cacheDir, "flutter-rules"))
	return err == nil
}

// isCachePresent returns true when a flutter-rules dir exists in cache (any version).
func isCachePresent(cacheDir string) bool {
	_, err := os.Stat(filepath.Join(cacheDir, "flutter-rules"))
	return err == nil
}

// downloadAndExtract downloads the ZIP from url and extracts it into destDir.
func downloadAndExtract(url, destDir string) error {
	client := &http.Client{Timeout: 60 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return fmt.Errorf("download failed: %w", err)
	}
	defer resp.Body.Close()

	tmp, err := os.CreateTemp("", "flutterscan-rules-*.zip")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())

	if _, err := io.Copy(tmp, resp.Body); err != nil {
		tmp.Close()
		return fmt.Errorf("failed to write ZIP: %w", err)
	}
	tmp.Close()

	r, err := zip.OpenReader(tmp.Name())
	if err != nil {
		return fmt.Errorf("failed to open ZIP: %w", err)
	}
	defer r.Close()

	// Resolve destDir to an absolute path for the zip-slip check.
	absDest, err := filepath.Abs(destDir)
	if err != nil {
		return fmt.Errorf("failed to resolve dest dir: %w", err)
	}

	for _, f := range r.File {
		// Primary zip-slip guard: reject any path with ".." or absolute components.
		if !filepath.IsLocal(f.Name) {
			continue
		}

		target := filepath.Join(absDest, f.Name)

		// Secondary guard: verify the resolved path stays within destDir.
		if !strings.HasPrefix(target, absDest+string(os.PathSeparator)) {
			continue
		}

		if f.FileInfo().IsDir() {
			os.MkdirAll(target, 0700)
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
			return err
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
		if err != nil {
			rc.Close()
			return err
		}
		_, err = io.Copy(out, rc)
		rc.Close()
		out.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

// saveVersion writes version metadata to the cache directory.
func saveVersion(cacheDir, version string) {
	vc := versionCache{Version: version, FetchedAt: time.Now()}
	data, _ := json.MarshalIndent(vc, "", "  ")
	os.MkdirAll(cacheDir, 0700)
	os.WriteFile(filepath.Join(cacheDir, "version.json"), data, 0600) //nolint:errcheck
}

// securityRulesPath returns the path to security-rules.yaml in the cache if it exists.
func securityRulesPath(cacheDir string) string {
	p := filepath.Join(cacheDir, "security-rules.yaml")
	if _, err := os.Stat(p); err == nil {
		return p
	}
	return ""
}

// acquireLock creates an exclusive lock file in cacheDir, retrying for up to 30s.
// Returns a release function. If the lock cannot be acquired within the deadline,
// it returns a no-op release so the caller can fall back gracefully.
func acquireLock(cacheDir string) (func(), error) {
	if err := os.MkdirAll(cacheDir, 0700); err != nil {
		return nil, err
	}
	lockPath := filepath.Join(cacheDir, ".lock")
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err == nil {
			f.Close()
			return func() { os.Remove(lockPath) }, nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	// Timed out — return a no-op so caller can decide what to do
	return func() {}, fmt.Errorf("could not acquire cache lock after 30s")
}

// extractEmbedded copies embedded flutter-rules to a temp dir and returns its path.
// The caller must call cleanup() when done.
func extractEmbedded(embeddedFS embed.FS) (rulesDir, configPath string, cleanup func(), err error) {
	tmpDir, err := os.MkdirTemp("", "flutterscan-rules-*")
	if err != nil {
		return "", "", nil, fmt.Errorf("failed to create temp dir for embedded rules: %w", err)
	}
	cleanup = func() { os.RemoveAll(tmpDir) }

	rulesDestDir := filepath.Join(tmpDir, "flutter-rules")
	if err := os.MkdirAll(rulesDestDir, 0700); err != nil {
		cleanup()
		return "", "", nil, err
	}

	entries, err := embeddedFS.ReadDir("flutter-rules")
	if err != nil {
		cleanup()
		return "", "", nil, fmt.Errorf("failed to read embedded rules: %w", err)
	}

	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		data, err := embeddedFS.ReadFile("flutter-rules/" + entry.Name())
		if err != nil {
			cleanup()
			return "", "", nil, err
		}
		if err := os.WriteFile(filepath.Join(rulesDestDir, entry.Name()), data, 0600); err != nil {
			cleanup()
			return "", "", nil, err
		}
	}

	// configPath is "" — loader.go handles security-rules.yaml via its own //go:embed
	return rulesDestDir, "", cleanup, nil
}
