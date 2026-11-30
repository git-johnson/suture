package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLoadYAMLAndEnvOverrides(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	yamlContent := `cache_dir: /tmp/suture-cache
cache_ttl: 12h
default_severity: medium
mirrors:
  debian: https://mirror.internal/debian.json
  ubuntu: https://mirror.internal/ubuntu.zip
trusted_origins:
  - mirror.internal
`
	if err := os.WriteFile(cfgPath, []byte(yamlContent), 0o644); err != nil {
		t.Fatal(err)
	}

	t.Setenv("SUTURE_CACHE_TTL", "6h")
	t.Setenv("SUTURE_MIRRORS_DEBIAN", "https://override.internal/debian.json")

	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}

	if cfg.CacheDir != "/tmp/suture-cache" {
		t.Errorf("CacheDir=%q, want /tmp/suture-cache", cfg.CacheDir)
	}
	if cfg.CacheTTL != 6*time.Hour {
		t.Errorf("CacheTTL=%v, want 6h (from env override)", cfg.CacheTTL)
	}
	if cfg.DefaultSeverity != "medium" {
		t.Errorf("DefaultSeverity=%q, want medium", cfg.DefaultSeverity)
	}
	if cfg.Mirrors.Debian != "https://override.internal/debian.json" {
		t.Errorf("Mirrors.Debian=%q, want env override", cfg.Mirrors.Debian)
	}
	if cfg.Mirrors.Ubuntu != "https://mirror.internal/ubuntu.zip" {
		t.Errorf("Mirrors.Ubuntu=%q, want yaml value", cfg.Mirrors.Ubuntu)
	}
	if len(cfg.TrustedOrigins) != 1 || cfg.TrustedOrigins[0] != "mirror.internal" {
		t.Errorf("TrustedOrigins=%v, want [mirror.internal]", cfg.TrustedOrigins)
	}
}

func TestLoadInvalidSeverity(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("default_severity: extreme\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(cfgPath); err == nil {
		t.Fatalf("expected error for invalid default_severity, got nil")
	}
}
