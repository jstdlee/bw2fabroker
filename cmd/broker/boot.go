package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/jstdlee/bw2fabroker/internal/auth"
	"github.com/jstdlee/bw2fabroker/internal/config"
)

// ensureConfig loads the config, creating it from the environment when the file
// is missing. The approval password, admin token, email relay settings, and vault
// server come from the working directory .env. Nothing is read from the terminal.
func ensureConfig() (string, *config.Config, error) {
	p := config.Path()
	if !config.Exists(p) {
		c, err := newConfigFromEnv()
		if err != nil {
			return "", nil, err
		}
		if _, err := config.ApplyEnv(c); err != nil {
			return "", nil, fmt.Errorf("environment: %w", err)
		}
		if err := c.Validate(); err != nil {
			return "", nil, err
		}
		if err := config.Save(p, c); err != nil {
			return "", nil, err
		}
		fmt.Fprintf(os.Stderr, "Wrote %s from the working directory .env.\n", p)
		return p, c, nil
	}
	cfg, err := config.Load(p)
	if err != nil {
		return "", nil, err
	}
	if _, err := config.ApplyEnv(cfg); err != nil {
		return "", nil, fmt.Errorf("environment: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return "", nil, fmt.Errorf("config after environment: %w", err)
	}
	return p, cfg, nil
}

func newConfigFromEnv() (*config.Config, error) {
	hash, err := approvalHashFromEnv()
	if err != nil {
		return nil, err
	}
	key, err := auth.NewKey(32)
	if err != nil {
		return nil, err
	}
	c := &config.Config{HMACKey: key, ApprovalPassword: hash}
	c.Defaults()
	c.Admin.Server = "127.0.0.1:8788"
	if tok := strings.TrimSpace(os.Getenv("BROKER_ADMIN_TOKEN")); tok != "" {
		c.Admin.TokenSHA256 = auth.HashToken(tok)
	} else {
		token, adminHash, err := auth.NewAgentToken()
		if err != nil {
			return nil, err
		}
		c.Admin.TokenSHA256 = adminHash
		fmt.Fprintf(os.Stderr, "Admin token (shown once):\n%s\nAdmin panel: http://%s/admin\n", token, c.Admin.Server)
	}
	return c, nil
}

// approvalHashFromEnvOrPrompt hashes BROKER_APPROVAL_PASSWORD when it is set,
// and otherwise asks on the terminal. broker init uses it. broker start does not prompt.
func approvalHashFromEnvOrPrompt() (string, error) {
	if os.Getenv("BROKER_APPROVAL_PASSWORD") != "" {
		return approvalHashFromEnv()
	}
	return newApprovalPassword()
}

// approvalHashFromEnv hashes BROKER_APPROVAL_PASSWORD. It does not prompt.
func approvalHashFromEnv() (string, error) {
	pw := os.Getenv("BROKER_APPROVAL_PASSWORD")
	if len([]rune(pw)) < auth.MinPasswordLen {
		return "", fmt.Errorf("set BROKER_APPROVAL_PASSWORD (at least %d characters) in the working directory .env", auth.MinPasswordLen)
	}
	return auth.HashPassword(pw)
}
