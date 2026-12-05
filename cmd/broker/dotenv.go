package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/jstdlee/bw2fabroker/internal/config"
)

// dotEnvTemplate is the credential file the broker reads at startup. It is written by
// `broker init` and never holds a value the broker cannot get another way.
const dotEnvTemplate = `# bw2fabroker credentials.
# Keep this file mode 0600. Do not commit it.
# The broker reads this file when it starts. A variable that is already set in the
# environment wins over the value here.

# The password you type on the phone to approve a request. Not the Bitwarden master password.
BROKER_APPROVAL_PASSWORD=

# The key for the loopback admin panel.
BROKER_ADMIN_TOKEN=

# Your SMTP relay for approval email. Host, port, from, and to are required
# together; all of them empty = no notifications, and approval links then go to
# the log and the admin panel. Username and password are an optional pair: fill
# both when the relay asks for auth, clear both when it does not.
BROKER_EMAIL_HOST=smtp.example.com
BROKER_EMAIL_PORT=465
BROKER_EMAIL_USERNAME=you@example.com
BROKER_EMAIL_PASSWORD=relay-password
BROKER_EMAIL_FROM=broker@example.com
BROKER_EMAIL_TO=you@example.com
# Optional relay encryption: tls (implicit, port 465), starttls, or none.
# Empty means automatic: implicit TLS on 465, STARTTLS everywhere else.
# BROKER_EMAIL_TLS_MODE=
# Or send through the Resend HTTPS API instead of SMTP: mode=resend turns
# PASSWORD into the API key and ignores host, port, username, and tls_mode.
# The API silently drops some SMTP submissions, so prefer resend with Resend.
# BROKER_EMAIL_MODE=resend
# Optional endpoint override for resend mode (tests or compatible relays).
# BROKER_EMAIL_API_URL=https://api.resend.com/emails

# Bitwarden server: Bitwarden cloud, Vaultwarden, or your own self-hosted server.
BW_SERVER=https://vault.bitwarden.com

# Agents-account API key. "broker start" logs in with these. No separate bw login.
BW_CLIENTID=
BW_CLIENTSECRET=

# Master password of the agents account. "broker start" unlocks with it.
# It is not the approval password. Leave it empty only when you will type it
# into "broker unlock" on a running broker.
BW_MASTER_PASSWORD=

# Where the phone and the agents connect. Uncomment and set what you need.
# BROKER_BIND_HOST=100.x.y.z
# BROKER_BIND_PORT=8787
# BROKER_PUBLIC_HOST=bw2fabroker.example.ts.net
# BROKER_AGENT_LISTEN=100.x.y.z:8786
# BROKER_ADMIN_LISTEN=127.0.0.1:8788
`

// writeDotEnv writes the credential template into dir when the file is not there yet.
// It returns the path and whether it created the file.
func writeDotEnv(dir string) (string, bool, error) {
	if dir == "" {
		dir = "."
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", false, err
	}
	path := filepath.Join(dir, ".env")
	if _, err := os.Stat(path); err == nil {
		return path, false, nil
	}
	if err := os.WriteFile(path, []byte(dotEnvTemplate), 0o600); err != nil {
		return "", false, fmt.Errorf("write %s: %w", path, err)
	}
	return path, true, nil
}

func loadAppEnv() error {
	if _, _, err := config.LoadDotEnvFrom(config.AppDirs()...); err != nil {
		return fmt.Errorf("credential file: %w", err)
	}
	return nil
}
