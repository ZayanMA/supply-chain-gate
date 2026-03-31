package config

import (
	"os"
	"strings"
)

// Config holds all gate service configuration.
type Config struct {
	// HTTP server
	ListenAddr string

	// Registry
	RegistryUsername string
	RegistryPassword string

	// Cosign / Sigstore
	AllowedIdentities []string // e.g. "https://github.com/owner/repo/.github/workflows/build.yml@refs/heads/main"
	AllowedIssuers    []string // e.g. "https://token.actions.githubusercontent.com"

	// OPA
	PolicyDir string

	// SQLite
	DatabasePath string

	// Gate behavior
	FailClosed bool // if true, verification errors result in DENY not 503
}

// FromEnv reads configuration from environment variables.
func FromEnv() *Config {
	return &Config{
		ListenAddr:        getEnv("GATE_LISTEN_ADDR", ":8080"),
		RegistryUsername:  getEnv("REGISTRY_USERNAME", ""),
		RegistryPassword:  getEnv("REGISTRY_PASSWORD", ""),
		AllowedIdentities: splitEnv("GATE_ALLOWED_IDENTITIES", ""),
		AllowedIssuers:    splitEnv("GATE_ALLOWED_ISSUERS", "https://token.actions.githubusercontent.com"),
		PolicyDir:         getEnv("GATE_POLICY_DIR", "./policies"),
		DatabasePath:      getEnv("GATE_DATABASE_PATH", "./gate.db"),
		FailClosed:        getEnv("GATE_FAIL_CLOSED", "true") == "true",
	}
}

func getEnv(key, defaultVal string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return defaultVal
}

func splitEnv(key, defaultVal string) []string {
	v := getEnv(key, defaultVal)
	if v == "" {
		return nil
	}
	parts := strings.Split(v, ",")
	result := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			result = append(result, trimmed)
		}
	}
	return result
}
