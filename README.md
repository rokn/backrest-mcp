# backrest-mcp

An [MCP](https://modelcontextprotocol.io) server for [Backrest](https://github.com/garethgeorge/backrest), the web UI and scheduler for [restic](https://restic.net) backups.

It lets an AI assistant answer questions like *"did last night's backups succeed?"*, *"why did the NAS plan fail?"*, *"what's in yesterday's snapshot of ~/Documents?"*, and, if you allow it, *"run the photos backup now"* or *"restore /etc/nginx from Tuesday's snapshot"*. Your repository passwords and cloud credentials stay out of the model's context.

```sh
docker run -i --rm \
  -e BACKREST_URL=http://host.docker.internal:9898 \
  -e BACKREST_USERNAME=mcp \
  -e BACKREST_PASSWORD_FILE=/run/secrets/backrest_password \
  -v ~/.config/backrest-mcp/password:/run/secrets/backrest_password:ro \
  ghcr.io/rokn/backrest-mcp:latest
```

## Tools

| Tool | Mode | What it does |
|---|---|---|
| `get_summary` | readonly | 30-day health per repo/plan: successes, warnings, failures, bytes added, next run, recent runs |
| `get_config` | readonly | Repos, plans, schedules, retention, hooks, users, **with every secret redacted** |
| `list_snapshots` | readonly | Snapshots in a repo, newest first, optionally per plan |
| `list_snapshot_files` | readonly | Browse a directory inside a snapshot |
| `list_operations` | readonly | Operation history with status, timing, errors and progress; filter by repo, plan, snapshot, flow, status |
| `get_operation_logs` | readonly | Tail of the restic/hook output of an operation |
| `get_runtime_state` | readonly | Server clock/timezone and paused plans |
| `start_backup` | operate | Run a plan now (optionally as a dry run) |
| `run_repo_task` | operate | `index_snapshots`, `check`, `stats`, `unlock` (plus `forget`, `prune` in full mode) |
| `cancel_operation` | operate | Cancel a pending or running operation |
| `pause_plan` | operate | Pause a plan's schedule for N minutes, or resume it |
| `forget_snapshot` | full | Forget one snapshot |
| `restore_snapshot` | full | Restore a snapshot path into a **new** directory on the backrest host |

The server only registers the tools that `BACKREST_MCP_MODE` allows, so tools outside your mode never reach the model. The default mode is `readonly`.

## Security model

Backrest has a single permission level: any backrest login is a full admin. It can read repo passwords in plaintext, rewrite the config, and run arbitrary restic commands. This server is the security boundary between that login and the model, and it is built around these rules:

**1. The model never handles credentials.**
- The backrest login comes from environment variables or files. It is never a tool argument and is never logged.
- Every secret can be read from a file (`*_FILE`), which works with Docker/Compose/Kubernetes secrets. The server removes secret variables from its environment as soon as it has read them.
- The HTTP client never follows redirects, so the Basic-auth header can't be forwarded to another host.
- The server warns when credentials would go over plain `http` to a host that doesn't look local or private.

**2. Config output is allow-listed, not deny-listed.**
Backrest's `GetConfig` returns repo passwords, restic `env` entries (`AWS_SECRET_ACCESS_KEY`, `B2_ACCOUNT_KEY`, ...), notification tokens, user bcrypt hashes and the instance's ed25519 private key. `get_config` does not strip known-secret fields. It copies only fields known to be safe into its own structs, so a secret field added in a future backrest version stays hidden by default. What the model sees instead:
- `hasPassword: true` instead of the password
- env var **names** only, never values
- flag names with their values redacted (`--option=[REDACTED]`)
- repo URIs with the password removed from embedded credentials (`rest:https://user:[REDACTED]@host/`)
- webhook/Discord/Slack/healthchecks URLs reduced to their origin, and Gotify/Telegram tokens hidden
- hook **commands** hidden by default, because they often contain tokens. Set `BACKREST_MCP_SHOW_HOOK_COMMANDS=true` to show them
- `${VAR}` references stay visible, since the reference itself is not a secret

**3. Free-form output is scrubbed.**
Restic logs, error messages and operation messages can echo a secret, for example `Fatal: unable to open rest:https://user:pw@...`. All tool output therefore passes through a scrubber that:
- replaces every literal secret value found in the live backrest config (refreshed every minute), plus the MCP server's own credentials
- redacts URL userinfo passwords, `*PASSWORD*=`/`*SECRET*=`/`*TOKEN*=`/`*KEY*=` assignments, `Authorization:` headers and bcrypt hashes

**4. Some backrest APIs are never exposed in any mode:**
- `SetConfig`, `AddRepo`, `RemoveRepo`: they would need repo passwords to pass through the model, and they can redirect backups anywhere
- `RunCommand`: arbitrary restic commands; `restic cat masterkey` or `key add` would hand over the repository
- `GeneratePairingToken`, `SetupSftp`, `GetDownloadURL`, `ClearHistory`: they mint credentials, write SSH keys, create bearer links to your files, or erase the audit trail

**5. Destructive actions need an explicit opt-in.**
`operate` adds actions that can't lose data. `full` adds forget, prune and restore. Backrest itself refuses to restore into a directory that already exists.

**Recommendations**
- Create a dedicated backrest user (e.g. `mcp`) so you can rotate or remove its password on its own. Backrest has no RBAC, so this does not limit its power. It does let you revoke it.
- Store the password in a `chmod 600` file and mount it read-only. Don't put it inline in a client config that might get synced or shared.
- Prefer HTTPS to backrest (`BACKREST_CA_CERT_FILE` for a private CA), or keep the traffic on localhost or a private Docker network.
- Use stdio transport when you can: nothing listens on the network. If you use HTTP, bind to localhost or put a TLS reverse proxy in front. The server refuses to start in HTTP mode without a ≥32-char bearer token.
- Redaction is defence in depth, not a guarantee. A secret that lives only in backrest's own environment (`${VAR}` expansion) cannot be scrubbed by value. Pattern rules still catch the common `KEY=value` and URL forms.

## Configuration

| Variable | Default | Description |
|---|---|---|
| `BACKREST_URL` | (required) | e.g. `http://localhost:9898` |
| `BACKREST_USERNAME` | | Backrest user. Leave unset if backrest auth is disabled |
| `BACKREST_PASSWORD` / `BACKREST_PASSWORD_FILE` | | Its password, or a file containing it (preferred) |
| `BACKREST_MCP_MODE` | `readonly` | `readonly`, `operate` or `full` |
| `BACKREST_MCP_SHOW_HOOK_COMMANDS` | `false` | Include hook command text in `get_config` |
| `BACKREST_MCP_MAX_LOG_BYTES` | `32768` | Max bytes `get_operation_logs` returns (the tail) |
| `BACKREST_TIMEOUT` | `30s` | Per-request timeout to backrest |
| `BACKREST_CA_CERT_FILE` | | PEM CA bundle for a backrest behind a private CA |
| `BACKREST_INSECURE_SKIP_VERIFY` | `false` | Disable TLS verification (not recommended) |
| `MCP_TRANSPORT` | `stdio` | `stdio` or `http` (streamable HTTP at `/mcp`, health at `/healthz`) |
| `MCP_HTTP_ADDR` | `127.0.0.1:8080` (`0.0.0.0:8080` in the image) | Listen address for HTTP |
| `MCP_AUTH_TOKEN` / `MCP_AUTH_TOKEN_FILE` | | Bearer token clients must send in HTTP mode (≥32 chars) |
| `MCP_HTTP_ALLOW_UNAUTHENTICATED` | `false` | Allow HTTP without a token (only behind an authenticating proxy) |

## Setup

### 1. Store the backrest password

```sh
mkdir -p ~/.config/backrest-mcp && chmod 700 ~/.config/backrest-mcp
printf '%s' 'the-backrest-password' > ~/.config/backrest-mcp/password
chmod 600 ~/.config/backrest-mcp/password
```

> **Linux:** the image runs as uid 65532 and can't read a `600` file you own. Add `--user "$(id -u):$(id -g)"` to `docker run`. Docker Desktop on macOS/Windows doesn't need it.

### 2. Add it to your MCP client

**Claude Code**

```sh
claude mcp add backrest -- docker run -i --rm \
  -e BACKREST_URL=http://host.docker.internal:9898 \
  -e BACKREST_USERNAME=mcp \
  -e BACKREST_PASSWORD_FILE=/run/secrets/backrest_password \
  -v $HOME/.config/backrest-mcp/password:/run/secrets/backrest_password:ro \
  ghcr.io/rokn/backrest-mcp:latest
```

**Claude Desktop / Cursor / other JSON configs**

```json
{
  "mcpServers": {
    "backrest": {
      "command": "docker",
      "args": [
        "run", "-i", "--rm",
        "-e", "BACKREST_URL=http://host.docker.internal:9898",
        "-e", "BACKREST_USERNAME=mcp",
        "-e", "BACKREST_PASSWORD_FILE=/run/secrets/backrest_password",
        "-e", "BACKREST_MCP_MODE=readonly",
        "-v", "/Users/you/.config/backrest-mcp/password:/run/secrets/backrest_password:ro",
        "ghcr.io/rokn/backrest-mcp:latest"
      ]
    }
  }
}
```

If backrest runs on another machine, use its URL instead of `host.docker.internal`. On Linux, `host.docker.internal` also needs `--add-host=host.docker.internal:host-gateway`.

### Running next to backrest (HTTP)

[`examples/docker-compose.yml`](examples/docker-compose.yml) runs backrest and backrest-mcp on one network, with the MCP server on authenticated streamable HTTP, a read-only root filesystem and all capabilities dropped. Clients connect to `http://<host>:8080/mcp` with `Authorization: Bearer <token>`.

### Without Docker

```sh
go install github.com/rokn/backrest-mcp@latest
BACKREST_URL=http://localhost:9898 BACKREST_USERNAME=mcp \
BACKREST_PASSWORD_FILE=~/.config/backrest-mcp/password backrest-mcp
```

## Compatibility

Built against backrest **v1.15.1**'s API. It talks to backrest the same way the web UI does (Connect RPC with HTTP Basic auth).

## Development

```sh
go test -race ./...   # includes an end-to-end test that seeds a fake backrest with secrets
                      # and fails if any of them shows up in any tool output
docker build -t backrest-mcp .
```

## License

GPL-3.0, the same as backrest, whose generated API client this project imports.
