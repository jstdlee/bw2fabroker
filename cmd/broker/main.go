// Command broker is the bw2fabroker server. Administration is the loopback panel.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/jstdlee/bw2fabroker/internal/auth"
	"github.com/jstdlee/bw2fabroker/internal/config"
	"github.com/jstdlee/bw2fabroker/internal/notify"
	"github.com/jstdlee/bw2fabroker/internal/vault"
)

var version = "dev"

const usage = `broker: Bitwarden access broker with phone approval

The working directory .env is the setup. "broker start" reads it, creates a missing
config, logs the agents account in, unlocks the vault, and serves. No separate
bw unlock step.

Run:
  broker start                read .env, log in, unlock, and serve
  broker login [--apikey]     log in with BW_CLIENTID and BW_CLIENTSECRET from .env
  broker login --email a@b    log in with an email; bw prompts for the rest
  broker unlock               unlock a running broker (BW_MASTER_PASSWORD from .env, or a prompt)
  broker lock                 lock the vault in a running broker
  broker restart              stop the running broker; the service manager starts it again
  broker sync                 sync the unlocked vault
  broker status               show the running broker's state
  broker doctor               check Tailscale, ntfy, files, and the vault login
  broker unlock-approvals     clear the wrong-password lockout
  broker init                 create a config from a terminal; start does this from .env
  broker demo                 localhost fake vault; approval page in the browser
  broker version

Agents call the agent HTTP API with a bearer token. GET /health on that API needs
no token and describes setup, the CLI, and how to ask for a field. Administration
(agents, ntfy, bind address, approval password, authenticator marks) is the
loopback admin panel only.

Config: $BROKER_CONFIG or /etc/bw2fabroker/config.toml
.env: repository root, loaded by Compose. Not a file under deploy/.
`

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "broker:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		fmt.Print(usage)
		return nil
	}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "init":
		if err := loadAppEnv(); err != nil {
			return err
		}
		return cmdInit(rest)
	case "passwd", "ntfy", "net", "agent", "auto", "admin-token", "2fa":
		return errors.New("that command was removed; use the loopback admin panel")
	case "start":
		return cmdStart(rest)
	case "demo":
		return cmdDemo(rest)
	case "unlock":
		if err := loadAppEnv(); err != nil {
			return err
		}
		return cmdUnlock()
	case "lock":
		if err := loadAppEnv(); err != nil {
			return err
		}
		return adminSimple(adminRequest{Cmd: "lock"})
	case "restart":
		if err := loadAppEnv(); err != nil {
			return err
		}
		return adminSimple(adminRequest{Cmd: "restart"})
	case "sync":
		if err := loadAppEnv(); err != nil {
			return err
		}
		return adminSimple(adminRequest{Cmd: "sync"})
	case "login":
		if err := loadAppEnv(); err != nil {
			return err
		}
		return cmdLogin(rest)
	case "unlock-approvals":
		if err := loadAppEnv(); err != nil {
			return err
		}
		return adminSimple(adminRequest{Cmd: "unlock-approvals"})
	case "status":
		if err := loadAppEnv(); err != nil {
			return err
		}
		return adminSimple(adminRequest{Cmd: "status"})
	case "doctor":
		if err := loadAppEnv(); err != nil {
			return err
		}
		return cmdDoctor()
	case "version", "--version":
		fmt.Println("broker", version)
		return nil
	case "help", "-h", "--help":
		fmt.Print(usage)
		return nil
	}
	return fmt.Errorf("unknown command %q (run `broker help`)", cmd)
}

// readSecret reads a secret from the terminal without echo.
func readSecret(prompt string) (string, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return "", errors.New("a terminal is needed to type this (use `docker exec -it` or a real terminal)")
	}
	defer tty.Close()
	fmt.Fprint(tty, prompt)
	b, err := term.ReadPassword(int(tty.Fd()))
	fmt.Fprintln(tty)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func newApprovalPassword() (string, error) {
	pw, err := readSecret("New approval password (not your Bitwarden master password): ")
	if err != nil {
		return "", err
	}
	if len([]rune(pw)) < auth.MinPasswordLen {
		return "", fmt.Errorf("approval password must have at least %d characters", auth.MinPasswordLen)
	}
	again, err := readSecret("Repeat: ")
	if err != nil {
		return "", err
	}
	if again != pw {
		return "", errors.New("the passwords do not match")
	}
	return auth.HashPassword(pw)
}

func loadConfig() (*config.Config, string, error) {
	p := config.Path()
	c, err := config.Load(p)
	if err != nil {
		return nil, p, fmt.Errorf("%w (run `broker init` first?)", err)
	}
	return c, p, nil
}

func cmdInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	domain := fs.String("ntfy-domain", "", "your self-hosted ntfy domain, e.g. ntfy.example.com")
	force := fs.Bool("force", false, "overwrite an existing config")
	if err := fs.Parse(args); err != nil {
		return err
	}
	p := config.Path()
	if config.Exists(p) && !*force {
		return fmt.Errorf("%s already exists (use --force to replace it)", p)
	}
	if *domain != "" {
		if err := notify.CheckOwnDomain(*domain); err != nil {
			return err
		}
	}
	key, err := auth.NewKey(32)
	if err != nil {
		return err
	}
	hash, err := approvalHashFromEnvOrPrompt()
	if err != nil {
		return err
	}
	c := &config.Config{HMACKey: key, ApprovalPassword: hash}
	if *domain != "" {
		c.Ntfy = config.Ntfy{OwnDomain: *domain}
	}
	c.Defaults()
	token := strings.TrimSpace(os.Getenv("BROKER_ADMIN_TOKEN"))
	var adminHash string
	if token != "" {
		adminHash = auth.HashToken(token)
	} else {
		token, adminHash, err = auth.NewAgentToken()
		if err != nil {
			return err
		}
	}
	c.Admin.Server = "127.0.0.1:8788"
	c.Admin.TokenSHA256 = adminHash
	if err := config.Save(p, c); err != nil {
		return err
	}
	fmt.Printf("Wrote %s (mode 0600).\nAdmin panel: http://127.0.0.1:8788/admin\n", p)
	if os.Getenv("BROKER_ADMIN_TOKEN") == "" {
		fmt.Printf("Admin token (shown once):\n%s\n", token)
	} else {
		fmt.Println("Using BROKER_ADMIN_TOKEN from the environment.")
	}
	if *domain == "" {
		fmt.Println("No ntfy domain given: the broker runs without notifications, and approval links go to the log and the admin panel. Set ntfy in that panel when you have a server.")
	} else {
		fmt.Println("Set ntfy url, topic, and bearer token in that panel, and add agents there.")
	}
	envPath, created, err := writeDotEnv(filepath.Dir(p))
	if err != nil {
		return fmt.Errorf("credential file: %w", err)
	}
	if created {
		fmt.Printf("Wrote %s (mode 0600). Put the credentials there; the broker reads it at startup.\n", envPath)
	} else {
		fmt.Printf("Credential file %s already exists. The broker reads it at startup.\n", envPath)
	}
	return nil
}

// cmdLogin logs the agents account into the broker's own bw profile. The profile is what carries
// the login, so this must run as the broker (in Docker: docker exec). A session from another
// machine or profile cannot stand in for it. An API key in the environment needs no terminal.
func cmdLogin(args []string) error {
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	email := fs.String("email", "", "log in with an email and the master password instead of an API key")
	_ = fs.Bool("apikey", false, "log in with BW_CLIENTID and BW_CLIENTSECRET (the default)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(config.Path())
	if err != nil {
		return err
	}
	bw := vault.NewBW(cfg.Vault.BWPath, cfg.Vault.AppData)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	if cfg.Vault.Server != "" {
		if err := bw.SetServer(ctx, cfg.Vault.Server); err != nil {
			return err
		}
	}
	if *email == "" {
		id, secret := os.Getenv("BW_CLIENTID"), os.Getenv("BW_CLIENTSECRET")
		if id == "" || secret == "" {
			if id, err = readSecret("client_id (user.<uuid>): "); err != nil {
				return err
			}
			if secret, err = readSecret("client_secret: "); err != nil {
				return err
			}
		}
		if err := bw.LoginAPIKey(ctx, id, secret); err != nil {
			return err
		}
	} else if err := bw.Login(ctx, false, "", "", *email); err != nil {
		return err
	}
	fmt.Println("Logged in.")
	if pw := os.Getenv("BW_MASTER_PASSWORD"); pw != "" {
		if err := adminSimple(adminRequest{Cmd: "unlock", Password: pw}); err != nil {
			if strings.Contains(err.Error(), "cannot reach") {
				fmt.Println("The broker is not running. `broker start` unlocks from BW_MASTER_PASSWORD.")
				return nil
			}
			return err
		}
		return nil
	}
	fmt.Println("Set BW_MASTER_PASSWORD in the working directory .env, or run `broker unlock`.")
	return nil
}

func cmdUnlock() error {
	pw := os.Getenv("BW_MASTER_PASSWORD")
	if pw == "" {
		var err error
		pw, err = readSecret("Bitwarden master password of the agents account: ")
		if err != nil {
			return err
		}
	}
	return adminSimple(adminRequest{Cmd: "unlock", Password: pw})
}
