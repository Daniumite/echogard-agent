// Package state stores the agent's config and token on disk.
package state

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

// Config is the non-secret agent configuration.
type Config struct {
	URL      string `json:"url"`
	ServerID string `json:"server_id"`
}

const (
	configFile = "config.json"
	tokenFile  = "token"
)

// Save writes config.json (0644) and token (0600) into dir.
func Save(dir string, cfg Config, token string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	if err := writeAtomic(filepath.Join(dir, configFile), b, 0o644); err != nil {
		return err
	}
	return writeAtomic(filepath.Join(dir, tokenFile), []byte(token+"\n"), 0o600)
}

// Load reads config and token from dir.
func Load(dir string) (Config, string, error) {
	var cfg Config
	b, err := os.ReadFile(filepath.Join(dir, configFile))
	if err != nil {
		return cfg, "", err
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		return cfg, "", err
	}
	t, err := os.ReadFile(filepath.Join(dir, tokenFile))
	if err != nil {
		return cfg, "", err
	}
	return cfg, strings.TrimSpace(string(t)), nil
}

func writeAtomic(path string, b []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, mode); err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil { // WriteFile honors umask
		return err
	}
	return os.Rename(tmp, path)
}

// LoadConfig reads only config.json (the root runner needs the server id,
// never the token).
func LoadConfig(dir string) (Config, error) {
	var cfg Config
	b, err := os.ReadFile(filepath.Join(dir, configFile))
	if err != nil {
		return cfg, err
	}
	return cfg, json.Unmarshal(b, &cfg)
}
