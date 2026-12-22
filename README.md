# wg-basic

Linux-first WireGuard management appliance. The unprivileged `serve` process
owns the SQLite desired state and management UI. The privileged `netd` process
applies network changes through typed local IPC and never opens the database.

## Try the local demo

This quickstart runs the management UI on loopback. It does not start `netd`,
create a VPN, or configure host networking. It requires Rust 1.89.0, selected
by `rust-toolchain.toml`.

```bash
set -eu
RUNTIME="$(mktemp -d)"
chmod 700 "$RUNTIME"
printf 'Demo state: %s\n' "$RUNTIME"
read -r -s -p "Administrator password: " ADMIN_PASSWORD
printf '\n'
printf '%s\n' "$ADMIN_PASSWORD" | cargo run --locked -- \
  admin set-password --password-stdin --state "$RUNTIME/state.db"
unset ADMIN_PASSWORD
cargo run --locked -- serve \
  --state "$RUNTIME/state.db" \
  --socket "$RUNTIME/netd.sock"
```

Open [http://127.0.0.1:8000](http://127.0.0.1:8000) and sign in as `admin`
with the password you entered. The service stays in the foreground. Stop it
with Ctrl-C. Health will report degraded because this demo does not run `netd`.
The demo state is in the printed directory. Remove it after stopping the
service if you no longer need it.

## Current status

Linux network control, durable state, management, client enrollment, and
operational diagnostics are implemented and qualified. **Native systemd
installation** (`wg-basic system install`) is supported on x86_64 and aarch64
GNU Linux with qualified evidence; see [installation](docs/installation.md).
Transactional self-update is **not** implemented: `update check` / `update run`
fail closed. Releases are checksums-only (no production signing key). Upgrade
by verifying a newer release and re-running `system install`. No macOS server
release is supported.

## Documentation

| Document | Purpose |
|---|---|
| [Linux installation](docs/installation.md) | Release install, quickstart, and manual upgrade |
| [Production deployment](docs/production-deployment.md) | Ports, reverse proxy, HTTPS origin, metrics |
| [Operations runbook](docs/operations-runbook.md) | Check state, disable networking, and prepare a purge |
| [State backup and restore](docs/state-backup-restore.md) | Protect, verify, restore, and purge the database |
| [Client configuration and enrollment](docs/client-enrollment.md) | Export profiles, configure routes, and share one-time links |
| [Raspberry Pi and phone setup](docs/raspberry-pi-phone-setup.md) | Pi install, home router, and remote phone access |
| [Development](docs/development.md) | Local services, build gates, and test fixtures |
| [Architecture overview](architecture/overview.md) | System design and component index |
