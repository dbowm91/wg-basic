# Linux installation, update, and quickstart

wg-basic ships a **native Linux appliance** for **x86_64** and **aarch64** GNU
systems with **systemd**, **kernel WireGuard**, and **nftables** (IPv4 gateway).
Qualification evidence is in `plans/closure/distribution/005-status.md` and
`architecture/service-hardening.md`.

Eggpack-staged release assets are **checksums-only**: published SHA-256 digests
and manifest bindings detect corruption; they do not cryptographically
authenticate a publisher (same limitation as eggsact). See
[release signing](release-signing.md).

**Not supported as a server:** macOS and Windows builds exist in the tree but
no release is authorized. Client devices on any OS that runs a normal WireGuard
app can use profiles exported from wg-basic.

## Requirements

- Linux x86_64 or aarch64 with glibc 2.17 or newer (Ubuntu 22.04+, Debian 12+,
  Raspberry Pi OS 64-bit, and similar).
- systemd as PID 1.
- Kernel WireGuard (`wireguard` module or built-in).
- `nftables` and `iproute2` on the host (used by `netd`).
- UDP **51820** (or your chosen listen port) reachable from clients.
- IPv4 forwarding and masquerade when clients should reach the Internet through
  the tunnel (default road-warrior profile).

## Install from a release

1. Download from [GitHub releases](https://github.com/dbowm91/wg-basic/releases):
   - `wg-basic-x86_64-unknown-linux-gnu` or
     `wg-basic-aarch64-unknown-linux-gnu`, and the matching `.sha256` file.
2. Verify:

   ```sh
   sha256sum -c wg-basic-$(uname -m)-unknown-linux-gnu.sha256
   ```

3. Install as root (stops at the first error):

   ```sh
   install -m 755 wg-basic-$(uname -m)-unknown-linux-gnu /usr/local/bin/wg-basic
   wg-basic system install --candidate /usr/local/bin/wg-basic
   ```

   `system install` registers `wg-basic-netd.service` and `wg-basic.service`,
   creates the `wg-basic` / `wg-basic-netd` users, initializes
   `/var/lib/wg-basic/state.db`, and restarts the management service after a
   read-only `doctor` preflight.

4. Set the administrator password (stdin only; nothing is echoed):

   ```sh
   sudo -u wg-basic wg-basic admin set-password --password-stdin \
     --state /var/lib/wg-basic/state.db
   ```

5. Enable and start both services if they are not already active:

   ```sh
   systemctl enable --now wg-basic-netd wg-basic
   systemctl status wg-basic-netd wg-basic
   ```

6. Open the management UI at [http://127.0.0.1:8000](http://127.0.0.1:8000),
   sign in as `admin`, and complete one-time server setup. For production,
   put a TLS reverse proxy in front of the loopback listener; see
   [Production deployment](production-deployment.md).

Check health:

```sh
wg-basic doctor --state /var/lib/wg-basic/state.db \
  --socket /run/wg-basic/netd.sock --json --allow-warnings
curl -fsS http://127.0.0.1:8000/healthz
```

### Pinned `install.sh` wrapper

Inspect the installer before you run it. Pin an exact version instead of
following a moving `latest` URL when you care about reproducibility.

```bash
VERSION=0.1.0
curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL \
  "https://github.com/dbowm91/wg-basic/releases/download/v${VERSION}/install.sh" \
  -o /tmp/wg-basic-install.sh
# review /tmp/wg-basic-install.sh, then:
sudo bash /tmp/wg-basic-install.sh --version "$VERSION"
```

The staged wrapper downloads the release binary over HTTPS, verifies the
`.sha256` sidecar, checks `--version`, and delegates commit to
`wg-basic system install`.

### High-assurance candidate install

When you already downloaded the binary and have manifest-bound size and digest
from the published `release-manifest.json`, pass them together:

```bash
sudo bash install.sh --version X.Y.Z \
  --candidate ./wg-basic-x86_64-unknown-linux-gnu \
  --sha256 <64-hex-from-manifest> \
  --size <exact-bytes-from-manifest>
```

## Convenience installer (lower assurance)

The release asset `install.sh` downloads over HTTPS and executes with network
fetched bytes **before** you can verify checksums locally. It is suitable for
throwaway VMs only. Prefer the verify-then-`system install` path above for
anything you rely on.

## Transactional update

On an installed system, use the built-in updater (Eggup transaction +
wg-basic journal, SQLite backup, health gates, and rollback):

```bash
sudo wg-basic update check
sudo wg-basic update run
```

`update check` is read-only but requires effective root because it validates
the root-only installed receipt. `update run` and `update recover` require
effective root and never invoke sudo. The updater:

1. discovers the latest stable GitHub release over HTTPS;
2. fetches `release-manifest.json` within bounded size;
3. projects exact artifact size and SHA-256 via `eggup-eggpack`;
4. downloads the binary, validates integrity, stops services, replaces the
   binary, migrates state when required, runs health checks, and journals the
   transaction.

If recovery is required after an interrupted update, see `wg-basic update
recover` and [state backup and restore](state-backup-restore.md).

Assurance limit: compromise of the GitHub release account or TLS path can ship
malicious bytes that match published digests. Minisign production signing is not
used; see [release signing](release-signing.md) for the retained ceremony
reference.

## Manual upgrade

When the updater cannot run, upgrade by replacing the installed binary with a
**strictly newer** release you verified locally:

1. Back up state:

   ```sh
   wg-basic state backup /var/lib/wg-basic/backups/pre-upgrade.db \
     --state /var/lib/wg-basic/state.db
   wg-basic state verify /var/lib/wg-basic/backups/pre-upgrade.db
   ```

2. Download and `sha256sum -c` the new release binary for your architecture.

3. Stop services:

   ```sh
   systemctl stop wg-basic wg-basic-netd
   ```

4. Replace and reinstall:

   ```sh
   install -m 755 wg-basic-$(uname -m)-unknown-linux-gnu /usr/local/bin/wg-basic
   wg-basic system install --candidate /usr/local/bin/wg-basic
   ```

   When a receipt already exists, `system install` accepts a **newer**
   SemVer, or the **same** SemVer only when the candidate binary is
   byte-identical to the installed one (a repair/refresh of the owned files).
   A downgrade, or a different binary under the same version, is refused.
   Existing owned files are verified against the receipt before replacement.

5. Start services and confirm:

   ```sh
   systemctl start wg-basic-netd wg-basic
   wg-basic doctor --state /var/lib/wg-basic/state.db \
     --socket /run/wg-basic/netd.sock --json --allow-warnings
   ```

Prefer `wg-basic update run` when available because it owns backup, migration,
and rollback.

## Uninstall

`wg-basic system uninstall` removes owned units and `/usr/local/bin/wg-basic`
but **preserves** `/var/lib/wg-basic/state.db` and service identities so a
later install can reuse VPN configuration. Destructive removal of state requires
the guarded `state purge` workflow in [operations-runbook.md](operations-runbook.md).

## Local demo (no VPN)

The [README](../README.md) loopback demo runs only `serve` from a source build.
It does not install systemd services or start `netd`. Use it for UI exploration,
not as a substitute for this installation path.

For maintainer release policy, see [release signing](release-signing.md) and the
[planning registry](../plans/registry.md).