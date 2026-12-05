# Docker mode

The `tailscale` container is the broker's own node on your tailnet. The broker container shares its
network, so the approval page listens on that node's tailnet IP only.

Anyone who can run Docker commands on this host is root and can read the broker. The agent's user
must not be in the `docker` group.

## First run

Fill the repository-root `.env` (mode `0600`). `deploy/docker/compose.yml` loads that same file. There is no `deploy/docker/.env`. `broker start` writes the config on an empty volume, logs the agents account in, and unlocks. You do not run `broker init`, `bw login`, or `broker unlock` first.

```sh
TS_AUTHKEY=tskey-auth-...
BROKER_APPROVAL_PASSWORD=...
BROKER_ADMIN_TOKEN=...
BW_SERVER=https://vault.bitwarden.com
BW_CLIENTID=user....
BW_CLIENTSECRET=...
BW_MASTER_PASSWORD=...
# optional; leave all six empty to run without notifications
BROKER_EMAIL_HOST=smtp.example.com
BROKER_EMAIL_PORT=465
BROKER_EMAIL_USERNAME=you@example.com
BROKER_EMAIL_PASSWORD=...
BROKER_EMAIL_FROM=broker@example.com
BROKER_EMAIL_TO=you@example.com
```

```sh
cd deploy/docker
mkdir -p agent
docker compose up -d
docker compose exec broker broker doctor
```

The admin panel is `http://127.0.0.1:8788/admin` with `BROKER_ADMIN_TOKEN`. Add agents there. `GET /health` on the agent API needs no token and describes setup, the CLI, and how to ask for a field.

`broker login`, `broker unlock`, `broker lock`, `broker restart`, `broker status`, and `broker doctor` are the operator commands (`docker compose exec broker broker …`). Restart exits the process; Compose starts it again and start unlocks from `.env`.

Email settings come from `.env` as `BROKER_EMAIL_HOST`, `BROKER_EMAIL_PORT`, `BROKER_EMAIL_USERNAME`,
`BROKER_EMAIL_PASSWORD` (or `BROKER_EMAIL_PASSWORD_FILE`), `BROKER_EMAIL_FROM`, and `BROKER_EMAIL_TO`.
Leave all six empty to run without notifications. The relay is probed at startup: a relay that does
not answer is a loud warning, not a failed start, and `broker doctor` reports the same check.

## Agents

Set the agent listen address in the admin panel to this node's tailnet IP, for example
`100.x.y.z:8786`, then `docker compose restart broker`. Start unlocks from `.env`. Agents use
`BROKER_URL=http://100.x.y.z:8786` and the bearer token the panel showed once. There is no Unix
socket for agents. The broker CLI cannot add an agent or print a token.
