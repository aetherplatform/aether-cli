# `aether` — Unified Aether Cloud CLI

Standalone, zero-dependency Go CLI covering authentication profiles, raw API
requests, and all **8 built Aether platforms**:

- `compute` — Services, deployments (`--image` | `--source` | `--static`), rollbacks, env vars (secret-preserving), domains, bindings, Git/SSH keys, builds, static releases, PR previews, OCI registry login/push, logs, and job runs
- `db` — PostgreSQL instances, connections, branches, backups, replicas, promote, databases, roles, extensions, logs, metrics
- `kv` — Redis-compatible Valkey instances, connections, ACL users, metrics
- `storage` — Namespaces, usage, 3-step presigned upload, 2-step presigned download, object search/restore/delete
- `events` — Event catalog and JSON Schemas
- `webhooks` — Outbound subscriptions, delivery replay, inbound endpoints
- `notifications` — Templates, email domains, `send-email`, reputation, analytics, broadcasts
- `identity` — OIDC discovery, JWKS, userinfo


## Install

### macOS & Linux (shell installer)

```bash
curl -fsSL https://useaether.co/install.sh | sh
```

### Windows (PowerShell)

```powershell
irm https://useaether.co/install.ps1 | iex
```

### npm / npx (prebuilt native binary, zero postinstall)

```bash
npx @aetherplatform/cli doctor
npm install -g @aetherplatform/cli
```

### Homebrew (macOS & Linux)

```bash
brew install aetherplatform/tap/aether
```

### Go

```bash
go install github.com/aetherplatform/aether-cli@latest
```

## Build & Run

```bash
go run . --help
go build -o aether .
```

### Local Release Packaging

Cross-compile archives, `checksums.txt`, staged npm packages, and the Homebrew formula:

```bash
node scripts/build-release.mjs --version 0.1.0
```

## Quick Start (Profiles & Local OrbStack)

```bash
# Configure Sandbox profile with OAuth2 client_credentials
aether auth login --profile sandbox --sandbox \
  --client-id ac_sbx_... \
  --client-secret-stdin

# Configure local OrbStack / localhost profile with per-platform endpoints
aether auth login --profile local \
  --api-url http://127.0.0.1:4000 \
  --auth-url http://127.0.0.1:4001 \
  --compute-url http://127.0.0.1:4100 \
  --db-url http://127.0.0.1:4102 \
  --kv-url http://127.0.0.1:4103 \
  --token-stdin

# Switch profiles & verify connectivity
aether config use local
aether auth status --verify

# Exchange a single-audience JWT on demand
aether auth token --audience aether-compute --scope "compute:services/*:read"

# Common workflows
aether compute services list
aether compute deploy svc_1 --static ./dist --wait
aether compute env set svc_1 API_KEY=secret --secret --previews
aether compute previews list svc_1
aether db instances list
aether kv instances list
aether storage upload ./file.pdf --namespace ns_1 --key docs/file.pdf --content-type application/pdf
aether api GET /v1/compute/services --platform compute
```

## Diagnostics, Exit Codes & Agent Integration (MCP)

### Health Check (`aether doctor`)

Verify config file permissions, endpoint URLs, masked credential status, and live Identity OIDC discovery:

```bash
aether doctor
aether doctor --json
aether doctor --offline --json
```

### Deterministic Exit Codes & JSON Errors

When `--json` is supplied and a command fails, structured errors are written to `stderr` as:

```json
{
  "error": {
    "code": "not_found",
    "message": "api error (404 not_found): ...",
    "exit_code": 4,
    "status": 404
  }
}
```

| Exit code | Meaning |
|-----------|---------|
| `0` | Success |
| `1` | General error |
| `2` | Usage, flag, validation, or HTTP `400` error |
| `3` | Authentication / authorization failure (HTTP `401`/`403`) |
| `4` | Resource not found (HTTP `404`) |
| `5` | Conflict, precondition, validation, or rate limit (`409`/`412`/`422`/`429`) |
| `6` | Server (`5xx`) or network/transport failure |

### Remote MCP Integration (`aether mcp`)

Aether MCP is hosted remotely as a stateless Streamable HTTPS server at `https://mcp.useaether.co/mcp` (OAuth 2.0 + RFC 7591 Dynamic Client Registration). No local stdio server or API key pasting is required:

```bash
# Print remote MCP client config (json | toml | http)
aether mcp init --org org_123 --format json
aether mcp init --org org_123 --format toml
aether mcp init --org org_123 --format http

# Verify remote MCP health and OAuth 2.0 + DCR discovery metadata
aether mcp doctor --org org_123

# Print canonical remote MCP and discovery URLs
aether mcp url --json
```

Server source lives in `platforms/mcp/`.

## Security Guarantees

- Refuses plaintext remote `http://` endpoints unless `--allow-insecure-http` is explicitly set (loopback `127.0.0.1`, `localhost`, `::1` allowed).
- Disables HTTP redirects across API and presigned object transfer calls.
- Persists config profiles atomically with `0700` directory and `0600` file permissions (`~/.config/aether/config.json`, or `AETHER_CONFIG_PATH`).
- Automatically sends `Idempotency-Key` on mutating requests (overrideable via `--idempotency-key`).
