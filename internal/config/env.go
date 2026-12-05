package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/jstdlee/bw2fabroker/internal/auth"
)

// ApplyEnv copies credentials and bind settings from the environment when they are set.
// A password is re-hashed only when it does not match the stored hash. Tokens are stored
// only as hashes, except the email relay password, which has to be sent to the relay.
func ApplyEnv(c *Config) (bool, error) {
	changed := false
	set := func() { changed = true }
	if pw := os.Getenv("BROKER_APPROVAL_PASSWORD"); pw != "" {
		if !auth.VerifyPassword(c.ApprovalPassword, pw) {
			h, err := auth.HashPassword(pw)
			if err != nil {
				return false, err
			}
			c.ApprovalPassword = h
			set()
		}
	}
	if tok := strings.TrimSpace(os.Getenv("BROKER_ADMIN_TOKEN")); tok != "" {
		h := auth.HashToken(tok)
		if c.AgentHasHash(h) {
			return false, errors.New("BROKER_ADMIN_TOKEN must not match an agent access token")
		}
		if c.Admin.TokenSHA256 != h {
			c.Admin.TokenSHA256 = h
			set()
		}
	}
	if h := os.Getenv("BROKER_EMAIL_HOST"); h != "" && c.Email.Host != h {
		c.Email.Host = h
		set()
	}
	if p := os.Getenv("BROKER_EMAIL_PORT"); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil {
			return false, fmt.Errorf("BROKER_EMAIL_PORT %q is not a port number: %w", p, err)
		}
		if c.Email.Port != n {
			c.Email.Port = n
			set()
		}
	}
	if u := os.Getenv("BROKER_EMAIL_USERNAME"); u != "" && c.Email.Username != u {
		c.Email.Username = u
		set()
	}
	pw := os.Getenv("BROKER_EMAIL_PASSWORD")
	if pw == "" {
		if p := os.Getenv("BROKER_EMAIL_PASSWORD_FILE"); p != "" {
			b, err := os.ReadFile(p)
			if err != nil {
				return false, err
			}
			pw = strings.TrimSpace(string(b))
		}
	}
	if pw != "" && c.Email.Password != pw {
		c.Email.Password = pw
		set()
	}
	if f := os.Getenv("BROKER_EMAIL_FROM"); f != "" && c.Email.From != f {
		c.Email.From = f
		set()
	}
	if t := os.Getenv("BROKER_EMAIL_TO"); t != "" && c.Email.To != t {
		c.Email.To = t
		set()
	}
	if m := os.Getenv("BROKER_EMAIL_TLS_MODE"); m != "" {
		switch m {
		case "tls", "starttls", "none":
		default:
			return false, errors.New("BROKER_EMAIL_TLS_MODE must be tls, starttls, or none")
		}
		if c.Email.TLSMode != m {
			c.Email.TLSMode = m
			set()
		}
	}
	if m := os.Getenv("BROKER_EMAIL_MODE"); m != "" {
		switch m {
		case "smtp", "resend":
		default:
			return false, errors.New("BROKER_EMAIL_MODE must be smtp or resend")
		}
		if c.Email.Mode != m {
			c.Email.Mode = m
			set()
		}
	}
	if h := os.Getenv("BROKER_EMAIL_API_URL"); h != "" {
		u, err := url.Parse(h)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil || u.Host == "" || u.Opaque != "" || u.RawQuery != "" || u.RawFragment != "" {
			return false, errors.New("BROKER_EMAIL_API_URL must be an http(s) endpoint without credentials, query, or fragment")
		}
		if c.Email.APIURL != h {
			c.Email.APIURL = h
			set()
		}
	}
	if h := os.Getenv("BROKER_BIND_HOST"); h != "" && c.Approver.BindHost != h {
		c.Approver.BindHost = h
		set()
	}
	if h := os.Getenv("BROKER_PUBLIC_HOST"); h != "" && c.Approver.PublicHost != h {
		c.Approver.PublicHost = h
		set()
	}
	if p := os.Getenv("BROKER_BIND_PORT"); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil {
			return false, err
		}
		if c.Approver.Port != n {
			c.Approver.Port = n
			set()
		}
	}
	if s := os.Getenv("BW_SERVER"); s != "" && c.Vault.Server != s {
		c.Vault.Server = s
		set()
	}
	if d := os.Getenv("BROKER_VAULT_APPDATA"); d != "" && c.Vault.AppData != d {
		c.Vault.AppData = d
		set()
	}
	if p := os.Getenv("BROKER_VAULT_BW_PATH"); p != "" && c.Vault.BWPath != p {
		c.Vault.BWPath = p
		set()
	}
	if a := os.Getenv("BROKER_ADMIN_LISTEN"); a != "" && c.Admin.Server != a {
		c.Admin.Server = a
		set()
	}
	return changed, nil
}
