package cmd

import "testing"

func TestDisplayVersion(t *testing.T) {
	originalVersion := AppVersion
	t.Cleanup(func() {
		AppVersion = originalVersion
	})

	tests := []struct {
		name    string
		version string
		want    string
	}{
		{name: "empty falls back to dev", version: "", want: "dev"},
		{name: "dev remains unprefixed", version: "dev", want: "dev"},
		{name: "release tag remains unchanged", version: "v1.2.3", want: "v1.2.3"},
		{name: "plain semver is prefixed", version: "1.2.3", want: "v1.2.3"},
		{name: "surrounding whitespace is trimmed", version: " v1.2.3 ", want: "v1.2.3"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			AppVersion = tt.version
			if got := displayVersion(); got != tt.want {
				t.Fatalf("displayVersion() = %q, want %q", got, tt.want)
			}
		})
	}
}
