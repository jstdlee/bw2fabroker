package main

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/jstdlee/bw2fabroker/internal/auth"
	"github.com/jstdlee/bw2fabroker/internal/config"
)

func TestEnsureConfigFromEnv(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.toml")
	t.Setenv("BROKER_CONFIG", p)
	t.Setenv("BROKER_APPROVAL_PASSWORD", "correct horse battery")
	t.Setenv("BROKER_ADMIN_TOKEN", "bwb_test_admin_token_value")
	t.Setenv("BW_SERVER", "https://vault.bitwarden.com")

	got, cfg, err := ensureConfig()
	if err != nil {
		t.Fatal(err)
	}
	if got != p {
		t.Fatalf("path %s", got)
	}
	if !auth.VerifyPassword(cfg.ApprovalPassword, "correct horse battery") {
		t.Fatal("approval password was not stored")
	}
	if cfg.Vault.Server != "https://vault.bitwarden.com" {
		t.Fatalf("server %q", cfg.Vault.Server)
	}
	if cfg.Admin.TokenSHA256 != auth.HashToken("bwb_test_admin_token_value") {
		t.Fatal("admin token hash")
	}
	if cfg.Admin.Server != "127.0.0.1:8788" {
		t.Fatalf("admin %q", cfg.Admin.Server)
	}

	_, again, err := ensureConfig()
	if err != nil {
		t.Fatal(err)
	}
	if again.HMACKey != cfg.HMACKey {
		t.Fatal("second start rewrote the config key")
	}
}

func TestEnsureConfigRequiresPassword(t *testing.T) {
	t.Setenv("BROKER_CONFIG", filepath.Join(t.TempDir(), "config.toml"))
	t.Setenv("BROKER_APPROVAL_PASSWORD", "")
	_, _, err := ensureConfig()
	if err == nil || !strings.Contains(err.Error(), "BROKER_APPROVAL_PASSWORD") {
		t.Fatalf("err %v", err)
	}
	if config.Exists(config.Path()) {
		t.Fatal("wrote a config without a password")
	}
}
