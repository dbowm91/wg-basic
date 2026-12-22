# Installation and update

wg-basic ships as a Linux GNU appliance binary (`x86_64` and `aarch64`) with
Eggpack-staged release assets. Releases are **checksums-only**: published
SHA-256 digests and manifest bindings detect corruption; they do not
cryptographically authenticate a publisher (same limitation as eggsact).

No macOS release is supported.

## First install (recommended)

Inspect the installer before you run it. Pin an exact version instead of
following a moving `latest` URL when you care about reproducibility.

```bash
VERSION=0.1.0
curl --proto '=https' --tlsv1.2 -fsSL \
  "https://github.com/dbowm91/wg-basic/releases/download/v${VERSION}/install.sh" \
  -o /tmp/wg-basic-install.sh
# review /tmp/wg-basic-install.sh, then:
sudo bash /tmp/wg-basic-install.sh --version "$VERSION"
```

The staged `install.sh` wrapper downloads the release binary over HTTPS, verifies
the `.sha256` sidecar, checks `--version`, and delegates commit to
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

## After install

Set the administrator password, enable services, and confirm health. See the
[operations runbook](operations-runbook.md) for day-two commands and HTTPS
placement in front of the management UI.

## Transactional update

On an installed system, use the built-in updater (Eggup transaction +
wg-basic journal, SQLite backup, health gates, and rollback):

```bash
sudo wg-basic update check
sudo wg-basic update run
```

`update check` is read-only. `update run` and `update recover` require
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

When the updater cannot run, you can still install a strictly newer candidate
with `wg-basic system install --candidate` after verifying checksums from the
release manifest, then restart owned systemd units. Prefer `update run` when
available because it owns backup, migration, and rollback.

For maintainer release policy, see [release signing](release-signing.md) and the
[planning registry](../plans/registry.md).