# bw2fabroker

[![CI](https://github.com/jstdlee/bw2fabroker/actions/workflows/ci.yml/badge.svg)](https://github.com/jstdlee/bw2fabroker/actions/workflows/ci.yml)
[![Go](https://img.shields.io/static/v1?label=go&message=1.24%2B&color=00ADD8&logo=go&logoColor=white)](https://go.dev)

A Go broker in front of the Bitwarden CLI. An agent asks for **one field of one item**. You approve it on your phone. The broker returns that one value once, in a fixed JSON shape, and nothing else.

```json
{"request_id":"r_7b","status":"approved","code":null,"value":"…"}
```

The broker holds the Bitwarden session. The agent never runs `bw`. The agents account is a separate Bitwarden user that can see one collection. Pending requests live in memory. A restart cancels them. There is no database.

![How a request moves](docs/gallery/story.svg)

Design notes: [docs/DEV_PLAN.md](docs/DEV_PLAN.md).

## Why

Coding agents work by running shell commands, and a shell command that needs the database password will read it from anywhere. Password managers solve this for humans — a click, a prompt, a fingerprint. For an agent there was no click: either you copied secrets into its environment, said agent could read the whole vault, or a whoever it is connected to.

`bw2fabroker` inserts the part that was missing: you. The agent can only ask. The push lands on your phone with the item, the field and the reason. You read it, and you decide. The value crosses the wire once and dies.

## The pages

The three app screens below are the real pages, served by the broker. The story, the push and the boundary above are illustrations of the same flow.

<p align="center">
  <img src="docs/gallery/landing.png" width="47%" alt="The overview page">
&nbsp;
  <img src="docs/gallery/admin.png" width="47%" alt="The admin panel">
</p>

**The overview** (`/`): what the broker is doing now, where every address is, and how a request moves.

**The admin panel** (`/admin`, loopback only): it opens with the state of every dependency — the vault, the notifications, Tailscale, the approval page, the agent API. Each row has a lamp and a word, so the state never depends on colour alone, and the rows that can be checked have a **Test** button that runs the check and says what happened.

<p align="center">
  <img src="docs/gallery/approval.png" width="340" alt="The approval page on a phone">
</p>

**The approval page** is phone-first: the request facts, a countdown, and one big **Approve**. You type the approval password — not the Bitwarden master password.

## How a request moves

1. The agent calls `POST /v1/requests` with an item, a field, and a reason. The body has no other keys.
2. The broker resolves the item in the agents collection and checks the field exists. An item that is not on the authenticator list is returned at once, with `code: "auto"`. An item on that list, and any `totp` field, waits for you. The rate limit and the suspension list still apply.
3. For a marked item, the broker sends an approval email to your inbox through the configured SMTP relay. The email carries the item name, the field, the agent name, and the reason. It does not carry the value. With no relay configured, the same link goes to the broker log and to the admin panel instead.

   The approval link arrives by email; the page it opens still needs the approval password. Anyone who reads the mailbox alone cannot release a secret.

4. You open the link. The page is on this node's tailnet address, or on one private LAN address. It is never on a public address. You type the **approval password**. That password is not the Bitwarden master password.
5. The broker reads the field and returns it on `GET /v1/requests/{id}/wait`. The value is delivered once. The request then expires.

`broker-get` prints one JSON line and exits 0 (approved), 1 (denied), or 2 (rejected). With `--env`, the line goes to stderr with the value replaced by `[in env VAR]`, and the exit status is the command's own.

## Try it (demo)

No Tailscale, no SMTP relay, no Bitwarden. A fake vault on localhost, with the same approval page, the same admin panel, and the same guides:

```sh
make build
./bin/broker demo
```

It prints an approval password, an agent token, an admin token, and the URLs:

| Address | What |
|---|---|
| `http://127.0.0.1:8786` | The agent API. `broker-get`, `broker-mcp`, and MCP over HTTP |
| `http://127.0.0.1:8787` | The approval page your phone opens |
| `http://127.0.0.1:8788/` | The overview and the guides |
| `http://127.0.0.1:8788/admin` | The admin panel, with the printed admin token |

Then:

```sh
export BROKER_TOKEN=…            # printed once at startup
export BROKER_URL=http://127.0.0.1:8786
./bin/broker-get staging-db password --reason "try the demo approval page"
```

`staging-db` is marked, so that command waits for the approval page and the authenticator code printed at startup. `weather` / `custom:api_key` and other unmarked items return at once. `login` / `totp` always asks. The demo listens on loopback only and never reads a real vault.

## Run it

### Install (app mode, Linux + systemd)

```sh
make install                    # binaries to /usr/local/bin, systemd unit, user "broker", group "broker-clients"
npm install -g @bitwarden/cli   # bw must be on PATH for the broker user
```

On this host the broker runs from Docker Compose. The only credential file is `.env` at the repository root (mode `0600`). `deploy/gpd/compose.yml` and `deploy/docker/compose.yml` both load that file. Do not create `deploy/gpd/.env` or `deploy/docker/.env`. The image does not contain a `.env`.

```sh
docker compose -f deploy/gpd/compose.yml up -d
docker exec bw2fabroker broker doctor
```

`broker start` uses the variables Compose injected. When `BW_CLIENTID`, `BW_CLIENTSECRET`, and `BW_MASTER_PASSWORD` are set, it logs in and unlocks. With no credentials, it starts anyway and keeps the vault locked: approvals are refused with `locked` until you run `docker exec -it bw2fabroker broker unlock` and type the master password once (hidden input, nothing is stored — a restart locks it again). The admin panel's Unlock form does the same.

`broker login`, `broker unlock`, `broker lock`, `broker restart`, `broker status`, and `broker doctor` are the operator commands. Restart exits the process; Compose starts it again.

Agents call `http://<tailnet-ip>:<agent-port>` with their own bearer token. `GET /health` on that URL needs no token and describes setup and the API.

A host install without Docker uses the same variable names in `/etc/bw2fabroker/.env` and `sudo systemctl enable --now bw2fabroker`. Do not keep that file and the repository `.env` both filled in.

Docker with its own Tailscale sidecar: [deploy/docker/README.md](deploy/docker/README.md).

### What you need

- Tailscale on the broker host and on your phone. The broker checks that Tailscale is installed and connected when the approval page binds a tailnet address.
- Optional: a channel for the approval mail — an SMTP relay or, with `BROKER_EMAIL_MODE=resend`, the
  Resend HTTPS API (the password then is the API key). Without it the broker still runs; approval
  links then go to the broker log and the admin panel. In SMTP mode the relay must be named by host
  (no URL, no IP literal), and an empty TLS mode means implicit TLS on port 465 and mandatory
  STARTTLS everywhere else; plaintext is only used when you set `BROKER_EMAIL_TLS_MODE=none`
  explicitly, as the LAN-relay escape hatch. With Resend prefer the resend mode: its SMTP
  ingestion can accept a submission and then silently drop it.
- A Bitwarden server: Bitwarden cloud, Vaultwarden, or Bitwarden's own self-hosted server. See [Self-hosted Bitwarden](#self-hosted-bitwarden).
- A separate Bitwarden account for agents, with agent-safe items in one organization collection.

### The credential file
The only credential file is `.env` at the repository root. Compose injects it into the container, so the process does not look for a second file. `broker init` is optional. The agent-side tools (`broker-get`, `broker-mcp`) read `BROKER_URL` and `BROKER_TOKEN` from the environment, or from a `.env` in the directory where you run them.

```sh
BROKER_APPROVAL_PASSWORD=…        # the password you type on the phone
BROKER_ADMIN_TOKEN=…              # the key for the loopback panel
BROKER_EMAIL_MODE=smtp             # or resend: PASSWORD becomes the API key
BROKER_EMAIL_HOST=smtp.example.com
BROKER_EMAIL_PORT=465
BROKER_EMAIL_USERNAME=you@example.com
BROKER_EMAIL_PASSWORD=…           # the relay password, or the API key in resend mode; or BROKER_EMAIL_PASSWORD_FILE
BROKER_EMAIL_FROM=broker@example.com
BROKER_EMAIL_TO=you@example.com   # comma-separated recipients
# BROKER_EMAIL_API_URL=…           # resend mode endpoint override (tests, compatible relays)
BW_SERVER=https://vault.bitwarden.com
BW_CLIENTID=user.…                # agents account API key; start logs in with it
BW_CLIENTSECRET=…
BW_MASTER_PASSWORD=…              # start unlocks with it
```

Keep the file mode `0600`. It holds credentials, not configuration. Operator commands are in [skills/bw-broker-ops/SKILL.md](skills/bw-broker-ops/SKILL.md).

## Use from an agent

Three clients, one API.

**CLI.** [skills/bw-broker/SKILL.md](skills/bw-broker/SKILL.md)

```sh
export BROKER_TOKEN=bwb_…                  # or BROKER_TOKEN_FILE
export BROKER_URL=http://100.x.y.z:8786

broker-get --env PGPASSWORD staging-db password --reason "run migrations on staging" -- psql -h db -c 'select 1'
broker-get staging-db password --reason "set OPENAI_API_KEY for a local test"
broker-get list
broker-get search staging
```

**HTTP.** [skills/bw-broker-http/SKILL.md](skills/bw-broker-http/SKILL.md)

| Method and path | Body | Result |
|---|---|---|
| `POST /v1/requests` | `{"item","field","reason"}` | `request_id`, `status`, `code`, `value` |
| `GET /v1/requests/{id}/wait` | none | the same object, until it is final |
| `GET /v1/items` | none | names and field names |
| `GET /v1/search?q=` | none | the same, matched by name |

Send `Authorization: Bearer`. A body with an extra key is `rejected` / `bad_request`. A response with anything other than the four keys is ignored by `broker-get` and `broker-mcp`.

Fields: `username`, `password`, `totp`, `uri`, `notes`, `custom:<name>`, `card:<part>`, `identity:<part>`, `attachment:<file>`.

**MCP.** [skills/bw-broker-mcp/SKILL.md](skills/bw-broker-mcp/SKILL.md)

`broker-mcp` speaks MCP on stdin and stdout (protocol `2024-11-05`, `2025-03-26`, and `2025-06-18`). Tools: `list_items`, `search_items`, `request_field`, `broker_status`. Resources: `broker://contract`, `broker://setup`, `broker://fields`, `broker://policy`. Prompts: `request-field`, `setup-mcp`. It uses the same `BROKER_URL` and `BROKER_TOKEN`. `request_field` waits, and `isError` is set unless the status is `approved`.

```json
{
  "mcpServers": {
    "bw2fabroker": {
      "command": "broker-mcp",
      "env": {
        "BROKER_URL": "http://100.x.y.z:8786",
        "BROKER_TOKEN": "bwb_…"
      }
    }
  }
}
```

The broker also speaks MCP over HTTP, on the same agent address, at `/mcp`, with the same bearer token. A client that speaks HTTP MCP does not need `broker-mcp` at all:

```sh
curl -s -X POST "$BROKER_URL/mcp" \
  -H "Authorization: Bearer $BROKER_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

## Admin

| Command | Does |
|---|---|
| `broker init` | Config, HMAC key, approval password (argon2id), loopback admin panel, admin token (printed once) |
| `broker login` | Log the vault in as the agents account, in the broker's own profile, against its own server setting |
| `broker start` / `broker unlock` | Serve, or unlock `bw`. `BW_MASTER_PASSWORD` unlocks at start |
| `broker unlock-approvals` | Clear the lockout after 10 wrong passwords in an hour |
| `broker status`, `broker doctor` | State of the running broker, setup checks |

`passwd`, `ntfy`, `net`, `agent`, `auto`, `admin-token`, and `2fa` are not CLI commands (`ntfy` now points at the email settings). The panel at `http://127.0.0.1:8788/admin` does that work, and it also sets the Bitwarden server URL. The panel does not run arbitrary `bw` commands. It answers only on loopback.

### The pages on `127.0.0.1:8788`

| Page | For |
|---|---|
| `/` | The overview: what the broker is doing now, where every address is, and how a request moves |
| `/agent` | The agent guide: tokens, the REST API, the CLI, the field names, and the rules |
| `/mcp` | The MCP guide: the client configuration, the tools, the resources, the prompts |
| `/api` | The REST reference: every endpoint, every status value, every code, the limits |

## Self-hosted Bitwarden

The broker does not ship a vault. It points `bw` at a server:

- Bitwarden cloud: `https://vault.bitwarden.com` or `https://vault.bitwarden.eu`
- Vaultwarden, including [deploy/vaultwarden](deploy/vaultwarden/README.md), which listens on `127.0.0.1:8080`
- Bitwarden's own self-hosted server. Install that separately and use its URL, usually `https://vault.example.com`

Set the URL in the admin panel (Bitwarden server) or with `BW_SERVER`. Saving it runs `bw config server`. Startup runs it again from `vault.server`. HTTPS is the normal case. Plain HTTP is accepted only for localhost, a loopback address, a private address, or a tailnet address. For a private CA, set `NODE_EXTRA_CA_CERTS` for the broker user; that variable is passed through to `bw`.

Log in once as the agents account: `broker login` (Docker: `docker exec -it <container> broker login`; `--email you@example.com` uses the email form, otherwise the API key from `BW_CLIENTID`/`BW_CLIENTSECRET` or a prompt). The login state lives in the broker's own profile, so a session from another machine cannot stand in for it. Unlock later with that account's master password (`broker unlock` or `BW_MASTER_PASSWORD`). That master password is not the approval password.

## Security model

![Who holds what](docs/gallery/security.svg)

The picture is the boundary. This is what each part can and cannot do.

| Who | Can | Cannot |
|---|---|---|
| Agent, with its bearer token | Ask for one field. List names and field names. | Read a marked item, or `totp`, without approval. Open the admin panel. Use the admin token. |
| Broker process | Unlock `bw`, hold `BW_SESSION` in memory, read the one approved field. | Show the value on the approval page, in the audit log, or in the approval email. |
| Phone on the tailnet | Open the approval page and approve or deny. | Approve without the approval password. Approve a different request than the one in the link. |
| SMTP relay | See the item name, the field, the agent, and the reason. | See the value or the approval password. |
| Mailbox of the recipient | Hold the approval link until you open it. | Release a secret; the page still needs the approval password. |
| Broker log and admin panel | Show a pending approval link, and only when no relay is configured. Panel access needs the admin token and loopback. | Show the value or the approval password. |
| Anyone who can read the broker host | Read the config, the `bw` data directory, and the process memory. | — |

Consequences, stated plainly:

- The broker host is the trust root. A person who is root there, or in the `docker` group when the broker runs in Docker, can take the vault session. Do not put the agent's OS user in that group.
- An agent token is a bearer token on the tailnet (or on a Unix socket). There is no mTLS. Treat the token like a password. The admin token is a different secret: the config refuses a file where the two hashes match, the agent API rejects the admin token, and the panel rejects an agent token.
- The approval password stops someone who can open the page. It does not stop someone who already owns the broker host.
- Three wrong passwords deny that request. Ten wrong passwords in an hour lock every approval until `broker unlock-approvals`.
- Three denials in ten minutes suspend that agent until the admin panel resumes it.
- Only items on the authenticator list wait for the phone. Every other item is returned at once. `totp` still waits, even on an unmarked item.
- LAN mode keeps the approval password, and it also means every device on that network can open the page. The broker warns at start. Tailnet mode closes the page if Tailscale goes down, and pending requests expire.
- The audit log (`audit.jsonl` next to the config, seven days, plus one JSON line on stderr) records the decision. It does not record the value or either password.
- A secret value is data. If a value contains text that looks like an instruction, the agent is told to ignore it. The HTTP client refuses a response that is not the four contract keys.

What this does not protect against: an item you forgot to mark; you approving a request you did not read; a malicious agent that you then approve; malware on the broker host.

## Where this is the wrong tool

- You need the secret to stay out of the agent process. The agent receives the value. Prefer `broker-get --env` so it is not also printed.
- Many people must approve, or each person has their own vault. There is one approval password and one approval inbox.
- The agent must keep working while you are offline. A request dies at 120 seconds, and a restart cancels it.
- You want a password-manager UI, or the agent must create or edit vault items. The agent API is read-only, one field at a time.
- The value is binary, longer than 4 KB, or not UTF-8 text. Those are refused (`value_too_large`).
- You want the approval link on a public page, or approvals without an email step. The page is refused on public addresses, and the link is the only way in.
- The Bitwarden account logs in with `broker login` (an API key, or email + master password + two-step code). The broker does not do SSO sign-in.
- High-frequency secrets (a session cookie that changes every minute, a one-time code you did not mean to hand to an agent). TOTP is allowed only as an explicit ask, and it is never automatic.
- Replacing Bitwarden's own access control for humans. Humans keep using Bitwarden. This is the gate in front of agents.
- Everything on one machine, and secrets are only needed while you are at the keyboard. Use `bw` (CLI or `bw serve`) directly. The broker earns its keep with the approval gate, and in the remote setup where agents in other places query `http://broker-host:8786` through `broker-get`, `broker-mcp`, or plain HTTP.


## Limits

- One approval, one secret, delivered once. Requests expire after 120 seconds, a restart cancels them all, and every 4 hours the broker force cleans the request store as a backstop: anything still in it is denied as expired and erased.
- Every 4 hours the broker re-checks the email relay and the vault. A check that passes stays silent (the relay probe sends no message); when a check starts failing, one message goes out, and a check that keeps failing stays quiet. Each result shows on the admin panel's notify card.
- 3 wrong passwords deny the request. 10 in an hour lock all approvals.
- 3 denials in 10 minutes suspend the agent until the panel resumes it.
- At most 5 pending requests, and 20 new requests, per agent per 10 minutes.
- If the approver is on a tailnet address and Tailscale goes down, the page closes and pending requests expire.

## Develop

```sh
make vet test     # go vet, gofmt, tests with the race detector
make fuzz         # fuzz the request parser
make docker       # build the image (broker, broker-get, broker-mcp, bw)
```

Go 1.24+ and npm for the Bitwarden CLI. `go test -tags e2e ./e2e` starts a disposable Vaultwarden, approves a password once, and reads notes, a custom field, a URI, an attachment, a card number, and an identity email. It needs Docker. CI runs it.
