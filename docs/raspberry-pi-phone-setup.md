# Raspberry Pi, phone, and home router

This guide walks through installing wg-basic on a **64-bit Raspberry Pi**,
opening the management console from another device, wiring the VPN for
**remote access over the public internet**, and enrolling a **phone**. It
assumes a typical home network with a consumer router.

For enrollment options (download, QR, one-time link), see
[client configuration and enrollment](client-enrollment.md). For local
demo commands only, see the [README](../README.md).

## What you will configure

| Piece | Why it matters |
|---|---|
| **UDP port forward** on the home router | Phones on mobile networks must reach the Pi’s **public** IP or DNS name on the WireGuard listen port (default **51820**). |
| **Public endpoint** in wg-basic | The value clients embed must match what the internet sees (`your.ddns.net:51820` or `203.0.113.10:51820`). |
| **Client routes** | Default split tunnel reaches **VPN peers only** (for example `10.77.0.1`). To SSH or browse the Pi’s **home LAN** address (`192.168.x.x`), add that LAN prefix or choose full tunnel knowingly. |
| **Persistent keepalive** | Phones behind carrier NAT often need **25** seconds (or similar) so the tunnel stays reachable. |
| **Egress interface** | On Wi‑Fi Pis this is usually **`wlan0`**, not `eth0`. Wrong egress breaks internet-through-VPN setups. |

## 1. Install on the Pi

Use the **aarch64** Linux release artifact and SHA-256 file from the project
releases page, or build from source following [development](development.md).

A full `system install` procedure is documented in open work toward
[installation](installation.md) parity; until that merges, follow the release
notes and `wg-basic system install` steps in [development](development.md) on a
qualified Linux host.

Prerequisites on the Pi:

- 64-bit Raspberry Pi OS (or another aarch64 Linux) with kernel WireGuard and
  **nftables**.
- systemd.

## 2. Set the administrator password

The console username is **`admin`**. The password must be at least **12 UTF-8
bytes** (not 12 characters for every language).

```bash
sudo -u wg-basic wg-basic admin set-password --password-stdin \
  --state /var/lib/wg-basic/state.db
```

## 3. Start services and check health

```bash
sudo systemctl enable --now wg-basic-netd wg-basic
sudo -u wg-basic wg-basic doctor --state /var/lib/wg-basic/state.db
curl -fsS http://127.0.0.1:8000/healthz
```

`doctor` and the health endpoint should show the backend reachable once `netd`
is running.

## 4. Open the console from another device

By default the UI listens on **loopback** (`127.0.0.1:8000`). The Pi does not
expose the management port on the LAN unless you configure that separately.

**Recommended for first setup:** from a laptop on the same home Wi‑Fi, use SSH
port forwarding:

```bash
ssh -L 8000:127.0.0.1:8000 pi@<pi-lan-address>
```

Then open [http://127.0.0.1:8000](http://127.0.0.1:8000) on the laptop, sign in
as `admin`, and complete **Set up your server**.

For HTTPS and a public origin (needed for enrollment links phones can open off
LAN), plan a reverse proxy and `--canonical-origin`; see
[development](development.md) and the operations runbook.

## 5. Server setup (console)

On first login, complete **Set up your server**:

1. **Tunnel IPv4 range** — default `10.77.0.0/24` is fine for many homes.
2. **Listen port** — default `51820`; note this for the router step.
3. **Public endpoint** — replace the placeholder with your **public DNS name or
   IP** and port, for example `vpn.example.net:51820` or `203.0.113.10:51820`.
   The console warns if an example hostname is still present.
4. **Phone access goal** — choose whether phones reach **VPN peers only**,
   **VPN + home LAN**, or **full tunnel** (all device traffic). Full tunnel is
   powerful; do not select it unless you intend it.
5. **Advanced → Internet egress interface** — on Wi‑Fi Pis use **`wlan0`**.
   On Ethernet use **`eth0`**. On the Pi: `ip -4 route show default`.
6. Leave **IPv4 forwarding** and **masquerade** enabled for a typical
   internet gateway setup.

Save and confirm the server card shows your endpoint and that health moves
toward converged when `netd` is healthy.

## 6. Home router: UDP forward and public address

On the **home router**:

1. Create a **port forwarding** (virtual server) rule: **UDP** external port
   **51820** (or your listen port) → **same UDP port** on the Pi’s **LAN**
   address.
2. Ensure the **public endpoint** in wg-basic matches how clients reach you from
   the internet.

**Dynamic IP:** use dynamic DNS (DDNS) on the router or a small DDNS client on
the Pi, and put that hostname in **Public endpoint**.

**CGNAT:** some ISPs share one public IPv4 across many customers. You may have
**no inbound port forward** that works. Symptoms: handshake never completes from
mobile data even when LAN tests work. Remedies are outside wg-basic (IPv6,
business-grade service, or a tunnel/relay). wg-basic does not provide a relay.

**Host firewall:** allow **UDP** on the listen port on the Pi as well if you use
`nftables` or another firewall in front of the tunnel.

## 7. Add a phone client

1. **Add client** → name the device → **Create client** (default keepalive **25**
   seconds suits many phones).
2. **Edit** the client → review **routes** if you need LAN access beyond what
   you chose at setup.
3. Export:
   - **Show QR code** — scan from the WireGuard app on a **second screen** (not
     the same phone that displays the QR).
   - **Create one-time link** — open the URL **on the phone**; download the
     profile and import into WireGuard. The link must use an **HTTPS origin**
     the phone can reach (`--canonical-origin` behind a proxy).
   - **Download config** — transfer the file (USB, mail, cloud) and import.

See [client-enrollment.md](client-enrollment.md) for link lifetime and security.

## 8. Connect and confirm

On the phone, enable the tunnel in the WireGuard app.

In the console:

- **Last handshake** should update within a minute (sooner with keepalive).
- Test **ping** or SSH to the server **VPN address** (`10.77.0.1` by default).
- If you added a **home LAN** route, test the Pi’s LAN address
  (`192.168.x.x`).

If the tunnel is up on Wi‑Fi but not on mobile data, re-check **UDP forward**,
**public endpoint**, and **CGNAT**.

## Related documents

| Document | Topic |
|---|---|
| [Operations runbook](operations-runbook.md) | Day-two checks and disable |
| [Client enrollment](client-enrollment.md) | Routes, MTU, one-time links |
| [State backup and restore](state-backup-restore.md) | Protect `state.db` |