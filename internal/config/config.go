package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	DefaultProfileName = "default"
	DefaultAPIURL      = "https://api.useaether.co"
	DefaultAuthURL     = "https://auth.useaether.co"
	SandboxAPIURL      = "https://api-sandbox.useaether.co"
	SandboxAuthURL     = "https://auth-sandbox.useaether.co"
)

// Config persists named CLI profiles on disk with 0600 permissions.
type Config struct {
	ActiveProfile string              `json:"active_profile"`
	Profiles      map[string]*Profile `json:"profiles"`
}

// Profile stores endpoints, credentials, and optional per-platform URL overrides.
type Profile struct {
	APIURL            string            `json:"api_url,omitempty"`
	AuthURL           string            `json:"auth_url,omitempty"`
	Token             string            `json:"token,omitempty"`
	ClientID          string            `json:"client_id,omitempty"`
	ClientSecret      string            `json:"client_secret,omitempty"`
	DefaultRegion     string            `json:"default_region,omitempty"`
	AllowInsecureHTTP bool              `json:"allow_insecure_http,omitempty"`
	PlatformURLs      map[string]string `json:"platform_urls,omitempty"`
}

// Path resolves the config file path respecting AETHER_CONFIG_PATH and XDG_CONFIG_HOME.
func Path(getenv func(string) string) (string, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	if custom := strings.TrimSpace(getenv("AETHER_CONFIG_PATH")); custom != "" {
		return custom, nil
	}
	if xdg := strings.TrimSpace(getenv("XDG_CONFIG_HOME")); xdg != "" {
		return filepath.Join(xdg, "aether", "config.json"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return filepath.Join(home, ".config", "aether", "config.json"), nil
}

// DefaultConfig returns an empty initialized config with a default profile.
func DefaultConfig() *Config {
	return &Config{
		ActiveProfile: DefaultProfileName,
		Profiles: map[string]*Profile{
			DefaultProfileName: {
				APIURL:       DefaultAPIURL,
				AuthURL:      DefaultAuthURL,
				PlatformURLs: map[string]string{},
			},
		},
	}
}

// Load reads config from disk; missing files return DefaultConfig cleanly.
func Load(getenv func(string) string) (*Config, error) {
	p, err := Path(getenv)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return DefaultConfig(), nil
		}
		return nil, fmt.Errorf("read config %s: %w", p, err)
	}
	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", p, err)
	}
	if cfg.Profiles == nil {
		cfg.Profiles = map[string]*Profile{}
	}
	if strings.TrimSpace(cfg.ActiveProfile) == "" {
		cfg.ActiveProfile = DefaultProfileName
	}
	for _, prof := range cfg.Profiles {
		if prof != nil && prof.PlatformURLs == nil {
			prof.PlatformURLs = map[string]string{}
		}
	}
	return &cfg, nil
}

// Save writes config atomically with 0700 directory and 0600 file permissions.
func Save(cfg *Config, getenv func(string) string) error {
	if cfg == nil {
		return errors.New("config is nil")
	}
	p, err := Path(getenv)
	if err != nil {
		return err
	}
	dir := filepath.Dir(p)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create config directory %s: %w", dir, err)
	}
	_ = os.Chmod(dir, 0o700)

	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("encode config: %w", err)
	}
	data = append(data, '\n')

	tmp, err := os.CreateTemp(dir, ".config-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp config file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if err := tmp.Chmod(0o600); err != nil {
		cleanup()
		return fmt.Errorf("chmod temp config file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("write temp config file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("sync temp config file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("close temp config file: %w", err)
	}
	if err := os.Rename(tmpName, p); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("replace config %s: %w", p, err)
	}
	return nil
}

// GetOrCreateProfile returns the named profile (or active/default if empty), creating it if missing.
func (c *Config) GetOrCreateProfile(name string) (string, *Profile) {
	if c.Profiles == nil {
		c.Profiles = map[string]*Profile{}
	}
	key := strings.TrimSpace(name)
	if key == "" {
		key = strings.TrimSpace(c.ActiveProfile)
	}
	if key == "" {
		key = DefaultProfileName
	}
	prof, ok := c.Profiles[key]
	if !ok || prof == nil {
		prof = &Profile{
			APIURL:       DefaultAPIURL,
			AuthURL:      DefaultAuthURL,
			PlatformURLs: map[string]string{},
		}
		c.Profiles[key] = prof
	}
	if prof.PlatformURLs == nil {
		prof.PlatformURLs = map[string]string{}
	}
	return key, prof
}

// Active returns the requested profile name and value without creating it.
func (c *Config) Active(overrideName string) (string, *Profile) {
	key := strings.TrimSpace(overrideName)
	if key == "" {
		key = strings.TrimSpace(c.ActiveProfile)
	}
	if key == "" {
		key = DefaultProfileName
	}
	if c.Profiles != nil {
		if prof, ok := c.Profiles[key]; ok && prof != nil {
			if prof.PlatformURLs == nil {
				prof.PlatformURLs = map[string]string{}
			}
			return key, prof
		}
	}
	return key, &Profile{
		APIURL:       DefaultAPIURL,
		AuthURL:      DefaultAuthURL,
		PlatformURLs: map[string]string{},
	}
}

// ResolveAuthURL resolves Identity auth URL in precedence order:
// flag > AETHER_AUTH_URL > profile.AuthURL > DefaultAuthURL.
func ResolveAuthURL(profile *Profile, flagAuthURL string, getenv func(string) string) string {
	if v := strings.TrimSpace(flagAuthURL); v != "" {
		return strings.TrimRight(v, "/")
	}
	if getenv != nil {
		if v := strings.TrimSpace(getenv("AETHER_AUTH_URL")); v != "" {
			return strings.TrimRight(v, "/")
		}
	}
	if profile != nil && strings.TrimSpace(profile.AuthURL) != "" {
		return strings.TrimRight(strings.TrimSpace(profile.AuthURL), "/")
	}
	return DefaultAuthURL
}

// ResolvePlatformURL resolves the base URL for a platform in precedence order:
// flagAPIURL > AETHER_<PLATFORM>_URL > profile.PlatformURLs[platform] > AETHER_API_URL > profile.APIURL > DefaultAPIURL.
func ResolvePlatformURL(profile *Profile, platform, flagAPIURL string, getenv func(string) string) string {
	if v := strings.TrimSpace(flagAPIURL); v != "" {
		return strings.TrimRight(v, "/")
	}
	plat := strings.ToLower(strings.TrimSpace(platform))
	if plat != "" && getenv != nil {
		envKey := "AETHER_" + strings.ToUpper(strings.ReplaceAll(plat, "-", "_")) + "_URL"
		if v := strings.TrimSpace(getenv(envKey)); v != "" {
			return strings.TrimRight(v, "/")
		}
	}
	if profile != nil && plat != "" {
		if v := strings.TrimSpace(profile.PlatformURLs[plat]); v != "" {
			return strings.TrimRight(v, "/")
		}
	}
	if getenv != nil {
		if v := strings.TrimSpace(getenv("AETHER_API_URL")); v != "" {
			return strings.TrimRight(v, "/")
		}
	}
	if profile != nil && strings.TrimSpace(profile.APIURL) != "" {
		return strings.TrimRight(strings.TrimSpace(profile.APIURL), "/")
	}
	return DefaultAPIURL
}

// SetProfileField updates a known profile field via `aether config set`.
func SetProfileField(prof *Profile, key, value string) error {
	k := strings.ToLower(strings.TrimSpace(key))
	v := strings.TrimSpace(value)
	if prof.PlatformURLs == nil {
		prof.PlatformURLs = map[string]string{}
	}
	switch k {
	case "api_url", "api-url":
		prof.APIURL = strings.TrimRight(v, "/")
	case "auth_url", "auth-url":
		prof.AuthURL = strings.TrimRight(v, "/")
	case "default_region", "region":
		prof.DefaultRegion = v
	case "allow_insecure_http", "allow-insecure-http":
		switch strings.ToLower(v) {
		case "true", "1", "yes":
			prof.AllowInsecureHTTP = true
		case "false", "0", "no":
			prof.AllowInsecureHTTP = false
		default:
			return fmt.Errorf("invalid boolean %q for %s (expected true or false)", value, key)
		}
	case "compute_url", "db_url", "kv_url", "storage_url", "events_url", "webhooks_url", "notifications_url", "lb_url", "cdn_url", "gateway_url", "ai_gateway_url", "ai-gateway-url", "domains_url", "secrets_url", "observability_url", "queues_url", "workflows_url", "sandboxes_url", "realtime_url":
		plat := strings.ReplaceAll(strings.TrimSuffix(strings.TrimSuffix(k, "_url"), "-url"), "-", "_")
		if v == "" {
			delete(prof.PlatformURLs, plat)
		} else {
			prof.PlatformURLs[plat] = strings.TrimRight(v, "/")
		}
	default:
		if strings.HasPrefix(k, "platform_urls.") {
			plat := strings.TrimPrefix(k, "platform_urls.")
			if plat == "" {
				return fmt.Errorf("invalid key %q", key)
			}
			if v == "" {
				delete(prof.PlatformURLs, plat)
			} else {
				prof.PlatformURLs[plat] = strings.TrimRight(v, "/")
			}
			return nil
		}
		return fmt.Errorf("unknown config key %q (expected api_url, auth_url, default_region, allow_insecure_http, <platform>_url)", key)
	}
	return nil
}

// MaskSecret obscures sensitive tokens/secrets for safe display.
func MaskSecret(s string) string {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return ""
	}
	if len(trimmed) <= 8 {
		return "****"
	}
	return trimmed[:4] + "..." + trimmed[len(trimmed)-4:]
}
