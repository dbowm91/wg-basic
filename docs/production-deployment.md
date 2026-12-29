# Production deployment

This page describes one supported way to run wg-basic on Linux behind a reverse
proxy. It assumes you completed [installation](installation.md) with systemd
units and loopback management defaults.

## Processes and ports

| Role | systemd unit | User | Listens |
|------|----------------|------|---------|
| Privileged network control | `wg-basic-netd.service` | `wg-basic-netd` | Unix socket `/run/wg-basic/netd.sock` |
| Management API + UI | `wg-basic.service` | `wg-basic` | TCP **127.0.0.1:8000** (default) |
| WireGuard tunnel | kernel / `netd` | — | UDP **51820** (default listen port) |

Open **UDP 51820** (or your configured port) on the host firewall toward the
Internet or client networks. Do **not** expose TCP 8000 to the world unless you
accept serving the management API without TLS from `wg-basic` itself.

## Loopback + HTTPS reverse proxy (recommended)

`wg-basic serve` terminates **no TLS**. Production management HTTP should stay
on loopback while a reverse proxy terminates TLS and forwards to `127.0.0.1:8000`.

1. Choose the public origin clients and browsers will use, for example
   `https://vpn.example.com`.
2. Edit `/etc/systemd/system/wg-basic.service` `ExecStart` to pass:

   ```text
   --http-bind 127.0.0.1:8000 \
   --canonical-origin https://vpn.example.com
   ```

   With `--canonical-origin https://…`, `serve` checks `Host` and `Origin` against
   that HTTPS name and marks session cookies `Secure`. No `--allow-non-loopback`
   is required.

3. Reload and restart:

   ```sh
   systemctl daemon-reload
   systemctl restart wg-basic
   ```

4. Configure nginx, Caddy, or another proxy roughly as:

   - Listen on `443` with a valid certificate for `vpn.example.com`.
   - `proxy_pass http://127.0.0.1:8000;`
   - Forward `Host: vpn.example.com` and preserve the request `Origin` header on
     mutating API calls (login, setup, client changes).
   - Do not cache API or artifact routes.

Example nginx `location` (adjust paths to your policy):

```nginx
location / {
    proxy_pass http://127.0.0.1:8000;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
}
```

## Acknowledged non-loopback bind (discouraged)

If you must bind the management listener on a routable address **without** a
proxy, both flags are required:

```text
--http-bind 0.0.0.0:8000 \
--canonical-origin http://203.0.113.10:8000 \
--allow-non-loopback
```

Traffic is plain HTTP. Restrict source addresses with host firewall rules.
Prefer the loopback + TLS proxy layout instead.

## Session security summary

- Unsafe HTTP methods require an exact `Origin` match and the session CSRF header.
- There is no CORS: browsers cannot read responses cross-origin.
- DNS rebinding is mitigated by strict `Host` checks tied to your canonical origin.

Details: `architecture/management-http.md` and `architecture/authentication.md`.

## Optional metrics

By default, wg-basic does not expose metrics. With `--metrics` on `serve`
(systemd `ExecStart` or a drop-in), two unauthenticated aggregate endpoints
are enabled:

- `GET /metrics/json` — same JSON snapshot as before (`version`,
  `clients_total`, `clients_enabled`, `backend_reachable`).
- `GET /metrics/prometheus` — Prometheus text exposition with the same
  aggregates (`wg_basic_clients_total`, `wg_basic_clients_enabled`,
  `wg_basic_netd_reachable` — recorded reachability from management evidence, not a live probe — and `wg_basic_info{version=...}`).

There are no per-client labels, names, addresses, or keys on either route.
Without `--metrics`, both paths return `404`; if the management worker has not
published a snapshot or has stopped, both answer `503 unavailable` rather than
fabricated zero values. Keep scraping on loopback or
behind a reverse proxy that limits access; anyone who can reach these URLs
learns appliance-level totals.

## Operational pointers

- Backup and recovery: [state backup and restore](state-backup-restore.md)
- Disable, purge, and doctor: [operations runbook](operations-runbook.md)
- Client export and enrollment: [client enrollment](client-enrollment.md)