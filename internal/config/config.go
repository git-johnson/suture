package config

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/spf13/viper"
	"github.com/git-johnson/suture/internal/model"
)

const (
	DefaultConfigPath = "/etc/suture/config.yaml"
	DefaultCacheDir   = "/var/cache/suture"
	DefaultCacheTTL   = 24 * time.Hour
	DefaultSeverity   = "low"
)

type MirrorsConfig struct {
	Debian    string `mapstructure:"debian"`
	DebianDSA string `mapstructure:"debian_dsa"`
	DebianDLA string `mapstructure:"debian_dla"`
	Ubuntu    string `mapstructure:"ubuntu"`
}

type Config struct {
	CacheDir        string        `mapstructure:"cache_dir"`
	CacheTTL        time.Duration `mapstructure:"cache_ttl"`
	DefaultSeverity string        `mapstructure:"default_severity"`
	Mirrors         MirrorsConfig `mapstructure:"mirrors"`
	TrustedOrigins  []string      `mapstructure:"trusted_origins"`
}

// Default returns a Config populated with default values.
func Default() Config {
	return Config{
		CacheDir:        DefaultCacheDir,
		CacheTTL:        DefaultCacheTTL,
		DefaultSeverity: DefaultSeverity,
		TrustedOrigins:  []string{},
	}
}

// Load loads configuration from configPath (or DefaultConfigPath if empty),
// overlaid with SUTURE_* environment variables.
func Load(configPath string) (Config, error) {
	v := viper.New()
	v.SetDefault("cache_dir", DefaultCacheDir)
	v.SetDefault("cache_ttl", DefaultCacheTTL)
	v.SetDefault("default_severity", DefaultSeverity)
	v.SetDefault("mirrors.debian", "")
	v.SetDefault("mirrors.debian_dsa", "")
	v.SetDefault("mirrors.debian_dla", "")
	v.SetDefault("mirrors.ubuntu", "")
	v.SetDefault("trusted_origins", []string{})

	v.SetEnvPrefix("SUTURE")
	v.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))
	v.AutomaticEnv()

	// Explicitly bind nested keys so env vars work even when absent from config file.
	_ = v.BindEnv("cache_dir")
	_ = v.BindEnv("cache_ttl")
	_ = v.BindEnv("default_severity")
	_ = v.BindEnv("mirrors.debian")
	_ = v.BindEnv("mirrors.debian_dsa")
	_ = v.BindEnv("mirrors.debian_dla")
	_ = v.BindEnv("mirrors.ubuntu")
	_ = v.BindEnv("trusted_origins")

	if configPath != "" {
		v.SetConfigFile(configPath)
		if err := v.ReadInConfig(); err != nil {
			return Config{}, fmt.Errorf("read config %q: %w", configPath, err)
		}
	} else {
		v.SetConfigFile(DefaultConfigPath)
		if err := v.ReadInConfig(); err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				var notFound viper.ConfigFileNotFoundError
				if !errors.As(err, &notFound) {
					return Config{}, fmt.Errorf("read default config %q: %w", DefaultConfigPath, err)
				}
			}
		}
	}

	var cfg Config
	if err := v.Unmarshal(&cfg); err != nil {
		return Config{}, fmt.Errorf("unmarshal config: %w", err)
	}

	if cfg.CacheTTL <= 0 {
		cfg.CacheTTL = DefaultCacheTTL
	}
	if cfg.CacheDir == "" {
		cfg.CacheDir = DefaultCacheDir
	}
	if cfg.DefaultSeverity == "" {
		cfg.DefaultSeverity = DefaultSeverity
	}
	if _, err := model.ParseSeverity(cfg.DefaultSeverity); err != nil {
		return Config{}, fmt.Errorf("invalid default_severity in config: %w", err)
	}

	return cfg, nil
}
