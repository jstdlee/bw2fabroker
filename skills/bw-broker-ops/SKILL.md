---
name: bw-broker-ops
description: Deploy and operate bw2fabroker from a working-directory .env. Use for start, login, unlock, lock, restart, sync, status, and doctor. For asking a secret, use bw-broker, bw-broker-http, or bw-broker-mcp instead.
---

# bw-broker operations

The only credential file is `.env` at the repository root. `broker start` reads those variables, writes a config if one is missing, logs the agents account in, unlocks the vault, and serves. Do not run `bw unlock`, and do not run `broker login` or `broker init` as extra steps when the file is filled in.

`GET /health` on the agent API needs no token and returns this guide plus the API rules. Read that when you only have `BROKER_URL`.

## .env

Mode `0600`. Do not commit it. Do not add a second `.env` under `deploy/`. The image does not contain the file. Compose injects this one file into the container. A variable already in the environment wins over the file.

```sh
BROKER_APPROVAL_PASSWORD=…     # phone password, at least 10 characters; not the master password
BROKER_ADMIN_TOKEN=…           # loopback admin panel; generated once if empty
BW_SERVER=https://vault.bitwarden.com
BW_CLIENTID=user.…             # agents account API key
BW_CLIENTSECRET=…
BW_MASTER_PASSWORD=…           # agents account master password
# optional notifications; leave all six empty to run without them
BROKER_EMAIL_HOST=smtp.example.com
BROKER_EMAIL_PORT=465
BROKER_EMAIL_USERNAME=you@example.com
BROKER_EMAIL_PASSWORD=…           # or BROKER_EMAIL_PASSWORD_FILE
BROKER_EMAIL_FROM=broker@example.com
BROKER_EMAIL_TO=you@example.com   # comma-separated recipients
```

`docker compose -f deploy/gpd/compose.yml up -d` is the deploy on this host. `deploy/docker/compose.yml` loads the same file.

## Commands

| Command | What it does |
|---|---|
| `broker start` | Read `.env`, log in, unlock, serve. |
| `broker login` | Log in with `BW_CLIENTID` and `BW_CLIENTSECRET`. Add `--apikey` if you want the flag named. `--email` is the interactive alternative. |
| `broker unlock` | Unlock a running broker. Uses `BW_MASTER_PASSWORD` when it is set. |
| `broker lock` | Forget the in-memory session. |
| `broker restart` | Stop the process. systemd (`Restart=always`) or Compose (`restart: unless-stopped`) starts it again, and start unlocks from `.env`. |
| `broker sync` | Sync an unlocked vault. |
| `broker status` | Vault, approver, pending requests. |
| `broker doctor` | Tailscale, the email relay, file modes, and whether bw is logged in. |
| `broker unlock-approvals` | Clear the wrong-password lockout. |

Inside the container the same commands are `docker exec bw2fabroker broker …`. The container already has the Compose environment, so login and unlock do not prompt when the keys are set.

## Access, for the agent

Unmarked items are returned at once (`code` `auto`). An item tagged for 2FA — its id or exact name on the authenticator list — waits for the phone. `totp` always waits.

The agent uses `BROKER_URL` and its own `BROKER_TOKEN`. The admin token is not an agent token.

| Skill | Use it to |
|---|---|
| [bw-broker](../bw-broker/SKILL.md) | Ask with `broker-get` |
| [bw-broker-http](../bw-broker-http/SKILL.md) | Call `POST /v1/requests` |
| [bw-broker-mcp](../bw-broker-mcp/SKILL.md) | Call the MCP tools |

`GET /health` describes those calls. It is not a secret response. Secret responses are still the four-key object: `request_id`, `status`, `code`, `value`.
