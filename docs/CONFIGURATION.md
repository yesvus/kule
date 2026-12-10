# Configuration

Start with the [first-run guide](ONBOARDING.md), or use the reference example for manual configuration.

Kule reads non-secret settings from TOML and credentials from environment variables or an external secret manager.

Start from [`examples/config.example.toml`](../examples/config.example.toml), then configure:

- `server.public_url`: publicly reachable HTTPS origin for the MCP server
- `auth.oidc_config_url`: HTTPS OIDC discovery URL
- `auth.client_id`: OAuth client ID registered with the identity provider
- `auth.required_group`: group authorized to discover and call ordinary tools
- `auth.exec_group`: additional group required for host execution
- `audit.path`: writable JSONL audit file
- `server.state_dir`: private persistent OAuth and service state directory
- `tools.exec_enabled`: host execution enable switch; defaults to `false`

Required secret variables:

- `KULE_OIDC_CLIENT_SECRET`: OIDC client secret
- `KULE_JWT_SIGNING_KEY`: random signing key of at least 32 characters

```sh
kule check-config --config config.toml
kule serve --config config.toml
```

## Host execution

Host execution is disabled by default. Without a `[[hosts]]` inventory, enabling `host_exec` requires `tools.exec_enabled = true`, `KULE_HOST_EXEC_ENABLED=1`, and a fixed `KULE_HOST_EXEC_TARGET=user@host` (DNS hostname or IPv4 address). Set `tools.timeout_seconds` to at least 15 and keep `tools.developer_enabled = false`. Use a restricted SSH account, a dedicated identity and pinned known-hosts file under `/var/run/kule-host-ssh/`, and require callers to belong to both `auth.required_group` and `auth.exec_group`.

## Multi-host inventory (`[[hosts]]`)

Kule validates the explicit SSH inventory at config load and checks it offline in `kule doctor`. At runtime, `host_list` shows authorized hosts and `host_status` checks one authorized `host_id` over SSH.

### Host structure and fields

Each host entry supports the following tables and keys:

- `[[hosts]]`:
  - `host_id`: Unique lowercase identifier slug (`^[a-z0-9][a-z0-9._-]{0,63}$`, no `..`).
  - `transport`: Transport type, currently `"ssh"` (default: `"ssh"`).
  - `platform`: Target operating system, `"macos"` or `"linux"`.
  - `description`: Optional non-secret description (max 256 chars).
- `[hosts.ssh]`:
  - `host`: Hostname or IP address (no wildcards or embedded credentials).
  - `user`: SSH username (`^[A-Za-z_][A-Za-z0-9._-]{0,63}$`).
  - `port`: Port number between 1 and 65535 (default: 22).
  - `key_path`: Path to the dedicated SSH private key (owner-readable with no group or world permission bits, for example mode `0600`).
  - `known_hosts_path`: Path to the pinned `known_hosts` file (owner-readable with no group or world permission bits, for example mode `0600`).
- `[hosts.policy]`:
  - `read_groups`: Array of identity-provider groups allowed to discover the host and check its status.
  - `exec_groups`: Array of identity-provider groups allowed to execute scripts on this host. Required when `exec_enabled = true`.
  - `exec_enabled`: Boolean flag for this host entry. **Defaults to `false`**.

### Multi-host execution

With an inventory, `host_exec` takes `host_id` and `script` and uses that host's SSH identity, known-hosts file and execution policy. Set `tools.exec_enabled = true` and `KULE_HOST_EXEC_ENABLED=1`, keep `tools.developer_enabled = false`, and opt at least one host in with `policy.exec_enabled = true` and non-empty `policy.exec_groups`. Callers must belong to `auth.required_group` for tool access. Per-host execution additionally requires membership in `auth.exec_group` and at least one group in the target host’s `policy.exec_groups`.

With an inventory, `tools.timeout_seconds` must be greater than 2 seconds. Both `host_status` and `host_exec` reserve 2 seconds of that deadline for SSH teardown.

`kule doctor` still runs the single-target execution checks when execution is enabled, including the environment gate and fixed-target check.

### Multi-host example configuration

```toml
# macOS workstation example (workstation-1)
[[hosts]]
host_id = "workstation-1"
transport = "ssh"
platform = "macos"
description = "macOS developer workstation"

[hosts.ssh]
host = "workstation-1.example"
user = "operator"
port = 22
key_path = "/var/run/kule-host-ssh/workstation-1_id_ed25519"
known_hosts_path = "/var/run/kule-host-ssh/known_hosts"

[hosts.policy]
read_groups = ["kule-users"]
exec_groups = ["kule-exec"]
exec_enabled = false  # exec disabled by default; per-host opt-in required

# Linux server example (server-1)
[[hosts]]
host_id = "server-1"
transport = "ssh"
platform = "linux"
description = "Linux production host"

[hosts.ssh]
host = "server-1.example"
user = "kule"
port = 22
key_path = "/var/run/kule-host-ssh/server-1_id_ed25519"
known_hosts_path = "/var/run/kule-host-ssh/known_hosts"

[hosts.policy]
read_groups = ["kule-users", "linux-operators"]
exec_groups = ["kule-exec"]
exec_enabled = false  # exec disabled by default; per-host opt-in required
```

### Diagnostics (`kule doctor`)

Run `kule doctor` to perform an offline preflight check of your configuration:
- For each configured SSH host, verifies that both `key_path` and `known_hosts_path` exist, are regular files (not symlinks), are owner-readable, and have no group or world permission bits (any group or world read, write, or execute bit — `0o077` — is rejected, not only readable bits; for example, mode `0600` or `0400` passes).
- Whenever host execution is enabled (in both single-host and multi-host configurations), also runs the host-exec prerequisite checks (`tools.timeout_seconds >= 15`, `/usr/bin/ssh`, `KULE_HOST_EXEC_ENABLED=1`, valid `KULE_HOST_EXEC_TARGET`, and `/var/run/kule-host-ssh/` files).
- Outputs redacted non-secret pass/fail results identified by `host_id`.
- Never displays or echoes SSH keys or secret values.


## Upgrading an existing installation

The default state directory, audit path and scratch directory retain their previous on-disk locations until an explicit migration is performed. This preserves persisted OAuth sessions, audit continuity and any existing `DISABLED` emergency-stop marker. Do not move these paths just to rename the package; set new paths explicitly only after migrating their contents and confirming the kill switch remains effective.

Existing `OPERATOR_MCP_OIDC_CLIENT_SECRET` and `OPERATOR_MCP_JWT_SIGNING_KEY` environment variables remain supported during the transition. The corresponding `KULE_*` variables are read on every installation. Non-empty `KULE_*` values take precedence; if both current and legacy values are non-empty but different, startup fails. An empty new variable falls back to its non-empty legacy counterpart. Existing deployments also require explicit updates to the executable name, container image, and config mount paths before adopting the new image.

Kule's public HTTP endpoint should normally bind to localhost behind a trusted TLS reverse proxy.
