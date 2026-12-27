package config

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestConfigSaveLoadPermissionsAndPrecedence(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "nested", "config.json")
	getenv := func(k string) string {
		if k == "AETHER_CONFIG_PATH" {
			return cfgPath
		}
		if k == "AETHER_DB_URL" {
			return "http://127.0.0.1:4102"
		}
		return ""
	}

	cfg, err := Load(getenv)
	if err != nil {
		t.Fatalf("Load missing file: %v", err)
	}
	if cfg.ActiveProfile != DefaultProfileName {
		t.Fatalf("expected default profile, got %q", cfg.ActiveProfile)
	}

	_, prof := cfg.GetOrCreateProfile("local")
	prof.APIURL = "http://127.0.0.1:4000"
	prof.AuthURL = "http://127.0.0.1:4001"
	prof.Token = "secret-token-123456"
	if err := SetProfileField(prof, "compute_url", "http://127.0.0.1:4100/"); err != nil {
		t.Fatalf("SetProfileField: %v", err)
	}
	cfg.ActiveProfile = "local"

	if err := Save(cfg, getenv); err != nil {
		t.Fatalf("Save: %v", err)
	}

	if runtime.GOOS != "windows" {
		fi, err := os.Stat(cfgPath)
		if err != nil {
			t.Fatalf("Stat: %v", err)
		}
		if perm := fi.Mode().Perm(); perm != 0o600 {
			t.Fatalf("expected 0600 file perms, got %o", perm)
		}
	}

	loaded, err := Load(getenv)
	if err != nil {
		t.Fatalf("Load saved: %v", err)
	}
	name, lp := loaded.Active("")
	if name != "local" || lp.PlatformURLs["compute"] != "http://127.0.0.1:4100" {
		t.Fatalf("unexpected loaded profile: name=%s prof=%+v", name, lp)
	}

	// Env override > profile override > profile api_url
	if got := ResolvePlatformURL(lp, "db", "", getenv); got != "http://127.0.0.1:4102" {
		t.Fatalf("expected env override for db, got %q", got)
	}
	if got := ResolvePlatformURL(lp, "compute", "", getenv); got != "http://127.0.0.1:4100" {
		t.Fatalf("expected profile platform override for compute, got %q", got)
	}
	if got := ResolvePlatformURL(lp, "kv", "http://127.0.0.1:4103/", getenv); got != "http://127.0.0.1:4103" {
		t.Fatalf("expected flag override for kv, got %q", got)
	}
	if MaskSecret("abcdefgh12345678") != "abcd...5678" {
		t.Fatalf("unexpected MaskSecret output: %q", MaskSecret("abcdefgh12345678"))
	}
}
