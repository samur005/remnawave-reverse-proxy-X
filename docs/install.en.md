# Installing Remnawave X

A practical guide for the [samur005/remnawave-reverse-proxy-X](https://github.com/samur005/remnawave-reverse-proxy-X) installer (`main` branch, script version `3.8.4-x.23`). This is a fork of the eGames installer: it can deploy official Remnawave or the **Remnawave X** edition with qWDTT.

Русская версия: [install.md](./install.md).

## Requirements

- **OS:** Debian 11/12 or Ubuntu 22.04/24.04 (the script checks this on start).
- **Privileges:** root. A fresh machine and KVM virtualization are recommended.
- **Docker and Docker Compose** are installed by the script if missing.
- **Domains:** three distinct names that resolve to this server’s IP:
  - the control panel;
  - the subscription page;
  - selfsteal / node (the camouflage site on the node).
  You can use your own domains or free names such as `panel.<IP>.sslip.io`, `sub.<IP>.sslip.io`, `node.<IP>.sslip.io`, as long as they actually resolve to the server. The selfsteal domain must not sit behind a Cloudflare proxy (DNS Only only). All three names must be unique.
- **Ports** (the script opens them in ufw):
  - SSH (22/tcp, or whatever port `sshd` listens on);
  - 80/tcp (certificate issuance);
  - 443/tcp (HTTPS and Xray);
  - for qWDTT on the node: **56000/tcp and 56000/udp** (peer), **56001/udp** (sidecar WireGuard), **56003/udp** (raw);
  - for AmneziaWG (AWG) on the node: **51820/udp** (default AWG server port);
  - optional ports used when you explicitly configure Remnawave X managed inbounds: usually **8443/tcp** (Trojan), **8388/tcp and 8388/udp** (Shadowsocks), and **8447/udp** (Hysteria2). A clean “Panel + Node” installation does not create these inbounds.
  Do not open client port `9000` on the server: it is local to the phone. If you change the qWDTT sidecar ports or the AWG server port in the panel, open those instead of the defaults.
- Port 443 must not be taken by another service.

## How to run the installer

On a clean server as root:

```bash
bash <(curl -Ls https://raw.githubusercontent.com/samur005/remnawave-reverse-proxy-X/refs/heads/main/install_remnawave.sh)
```

If GitHub is unreachable, the jsDelivr mirror:

```bash
bash <(curl -Ls https://cdn.jsdelivr.net/gh/samur005/remnawave-reverse-proxy-X@main/install_remnawave.sh)
```

The script fetches the rest of the modules from the same `main` branch. After the first install you can use the short `rr` command (`remnawave_reverse`).

In the menu choose **Install Remnawave X Components**. Options:

1. Panel and node on one server — the simplest path.
2. Panel and subscription page.
3. Panel only.
4. Subscription page only.
5. Add a node to an existing panel.
6. Node only.

The script then asks which web server to use (NGINX or Caddy) and for the domains.

## Official vs Remnawave X

On the first install (if no edition is saved yet) the script asks which images to use:

1. **Official Remnawave** — `remnawave/backend:3` and `remnawave/node:latest`. No qWDTT UI.
2. **Remnawave X with qWDTT and AmneziaWG** — `ghcr.io/samur005/backend-x:3.4.11-x.37-v63-rc11-panel-ip` and `ghcr.io/samur005/node-x:3.4.6-x.9-v62-rc1`. The panel gets qWDTT and AmneziaWG sections; the node runs the sidecars.

The Official edition uses `remnawave/subscription-page:latest`. Remnawave X uses `ghcr.io/samur005/subscription-page-x:latest` (the fork branded Remnawave X). That page includes an **AntiBS2client** card with a download link to [the GitHub releases](https://github.com/samur005/AntiBS2client-releases/releases/latest) and the app icon from the program sources. Caddy (and Nginx) forward `X-Forwarded-Proto` and `X-Forwarded-For` to the subscription page: without those headers the official page root returns 502, even if `https://<sub>/<shortUuid>` still opens.

The choice is stored in `/usr/local/remnawave_reverse/edition` (`official` or `custom`). You can change it later in the panel management menu: “Switch Official / Remnawave X images”. A plain `docker compose pull` will not replace panel and node images with the other edition: the installer rewrites `image:` lines to match the saved edition.

The pinned RC11 backend and Node-X image archives are verified for Linux amd64 (x86_64). This architecture restriction is independent of the supported architectures for the NetBird package-install feature. RC11 includes the direct cascade wizard and the administrator-operated panel IPv4 migration planner; automatic NetBird JOIN, reserve management SSH failover and live database/cache restore writes in the web panel remain gated off. See the [RC11 release notes](https://github.com/samur005/backend-X/releases/tag/3.4.11-x.37-v63-rc11-panel-ip). New Telegram backup settings default to encryption off; the existing encrypted configuration is preserved. Unencrypted exports require explicit risk acknowledgement and verification.

qWDTT and AmneziaWG require the Remnawave X edition (option 2).

Remnawave X automatically adds **Subscription → Settings → Subscription color** for both NGINX and Caddy installs. No color is enabled by default. The chosen value is stored in the database; make a database backup before reinstalling if you need to restore your settings and users. Enable subscription colors in the subscription menu of AntiBS2client for Android; Happ for Android does not apply the color.

## What to enter for the panel, subscription and node

The script asks for three domains, for example:

- panel: `panel.example.com` or `panel.203.0.113.10.sslip.io`;
- subscription: `sub.example.com` or `sub.203.0.113.10.sslip.io`;
- node selfsteal: `node.example.com` or `node.203.0.113.10.sslip.io`.

They must be different names pointing at this server. The script checks DNS and issues Let’s Encrypt certificates. If a domain’s IP does not match the server, installation stops with a hint.

## After installation

At the end the script prints the administrator **username and password** and (when cookie protection is on) the **login URL** that sets the access cookie. Save them immediately: they are shown in the terminal and are not written to a credentials file. Without that URL the panel hostname may show a camouflage site instead of the login form.

After install:

- panel: `https://<panel-domain>/`;
- subscription: `https://<subscription-domain>/`;
- node / selfsteal: `https://<node-domain>/`;
- panel stack: **`/opt/remnawave`** (`docker-compose.yml`, `.env`, Caddyfile or nginx.conf);
- a standalone node lives in **`/opt/remnanode`**.

Further management is the `rr` command: status, logs, updates, CLI, edition switch.

## Turnkey setup after install (Remnawave X only)

If you installed the **panel and node together** in the Remnawave X edition, the installer finishes the following automatically and idempotently after the panel is up:

1. A clean “Panel + Node” installation creates one Xray inbound in the node profile: VLESS Reality on `443/tcp`. The installer adds Trojan, Shadowsocks and Hysteria2 only when you explicitly run “Set up inbounds, hosts and qWDTT”.
2. Binds those inbounds to the node the installer created.
3. Adds them to the default squad and sets `includeQwdtt`.
4. Creates hosts on the node’s public domain (the one you entered), including a separate qWDTT host. Remarks distinguish location/protocol, for example `Steal · Trojan`. Private addresses (`10/8`, `172.16/12`, `192.168/16`, `127/8`) are never used.
5. Assigns the qWDTT sidecar to that node, enables the `autoVkHash` option in the panel and, if `subHost` is empty, fills it with the node’s public domain as a fallback.

If those inbounds or hosts already exist, the script does not duplicate them and does not delete anything. It does not create a test user.

If a Remnawave X panel is already installed, you can run the same turnkey setup later from the installer’s main menu (`rr`), without reinstalling: **“Set up inbounds, hosts and qWDTT”** (also available under “Manage Panel and Components”). If there is no panel on this server, the edition is Official, or there is no node, the script shows a message and returns to the menu.

### VK hashes

VK hashes are created in the panel, in the qWDTT settings. The installer does not generate hashes and does not insert or ask for session cookies (`remixsid`) during install. `autoVkHash` is only enabled as a panel option.

## RU whitelist DIRECT routing and routing rollback

For a profile on a node **inside Russia** (an entry node that sends everything else into bridges) the installer can add one routing rule: Russian services from a whitelist go straight out through `DIRECT`. The list holds `geosite` categories (`category-gov-ru`, `category-bank-ru`, `sber`, `tbank-ru`, `yandex`, `vk`, `mailru-group`, `ozon`, `wildberries`, `avito`, `category-retail-ru`, `mts-ru`, `t2-ru`, `rutube`) plus domains such as `gosuslugi.ru`, `nalog.ru`, `megafon.ru`, `beeline.ru`, `rzd.ru`. Edit it in `src/modules/provision_remnawave_x.sh` (arrays `RWX_RU_WHITELIST_GEOSITE` and `RWX_RU_WHITELIST_DOMAINS`). Foreign nodes do not need the rule.

- Turnkey setup asks “Add RU whitelist DIRECT routing?”. The default is **No** (Enter). With several profiles you pick one. Unattended: `RWX_RU_WHITELIST=yes` or `RWX_RU_WHITELIST=no`.
- Panel management menu: “Apply RU whitelist DIRECT routing to a profile” and “Rollback routing from backup”.
- The rule goes after the `geoip:private` / `geosite:private` / `bittorrent` BLOCK rules and before bridge (`vlessRoute`) and other rules. Re-running updates it in place, no duplicates. A missing `DIRECT` outbound is added as `{"tag":"DIRECT","protocol":"freedom"}`. Inbounds, outbounds and other rules are left alone. The rule uses only standard Xray fields (`domain`, `outboundTag`).
- Before every routing change the profile's previous `routing` is saved to `/opt/remnawave/backup/routing/` (profile uuid and name, time, reason). Rollback lists backups newest first, restores only `routing` (current inbounds/outbounds stay) and first saves a “pre-rollback” snapshot, so a rollback can be undone too. The same menu can remove just the whitelist rule.

## qWDTT later (if you need to add something)

qWDTT is a sidecar on the node, not an Xray inbound. It does not replace existing Reality hosts.

1. “Subscription host (fallback)” (`subHost`) is **not** each node’s domain and does not need to be edited when you add nodes. It is only a fallback peer when the host address is empty and the node address is private. The turnkey install fills it for you.
2. For distinct locations in the subscription, create **qWDTT hosts**: Hosts → New host → type **qWDTT**. Set the remark (the name/location the client sees), exactly one node in “Node (location)”, and the address and port (default 56000). The address may be left empty: the node’s public address is used. Private addresses are never put in the subscription.
3. Members of a squad with the qWDTT flag get separate `qwdtt://` lines in the regular base64 subscription — one per eligible host, with that host’s name and the node’s public peer.

## AmneziaWG (AWG)

AmneziaWG is the second Remnawave X sidecar next to qWDTT (requires the Remnawave X edition and a `node-x` image with AWG support). It is not an Xray inbound: the node runs userspace `amneziawg-go`, and client traffic leaves through the sidecar NAT, not through Xray.

- **Port:** **51820/udp** by default. The installer opens it in ufw on the node together with the qWDTT ports (also when a node is added from the menu). If an AWG server in the panel uses another port, open it manually: `ufw allow <port>/udp`.
- **Node:** the `remnanode` container already runs with `network_mode: host`, `cap_add: NET_ADMIN` and `/dev/net/tun`, which is all AWG needs; the compose file does not change. The sidecar sets up forwarding and MASQUERADE itself; IPv4 forwarding on the host is normally already enabled by Docker (`sysctl net.ipv4.ip_forward` = 1).
- Turnkey setup never assigns port 51820 to managed inbounds.

To enable it:

1. In the panel: **AmneziaWG** (Management menu) → enable AWG and save. The default version is **2.0** (supported by current AmneziaVPN and AntiBS2client; use 3.x only with a client that supports it).
2. **Servers** → “Add server” on the node. Keys, a `10.8.N.0/24` subnet and obfuscation parameters are generated; the port is 51820. If the node address is private, set a public endpoint.
3. Access: tick **“Include AmneziaWG (AWG)”** on a squad (like the qWDTT flag) or grant access manually on the AmneziaWG page.
4. Optionally, **AWG hosts**: Hosts → New host → type **AWG**, one node, a remark (location) and the public address/port. Without hosts the subscription has one profile per server.

Users get `vpn://` links (AmneziaVPN format) in the regular subscription, JSON at `/api/sub/<shortUuid>/awg` and a `.conf` file per host.

## Updates and images

- Update the installer and the stack from the `rr` menu (panel management / update). For the Remnawave X edition this pulls `ghcr.io/samur005/backend-x`, `ghcr.io/samur005/node-x` and `ghcr.io/samur005/subscription-page-x`. The Official edition still uses `remnawave/backend`, `remnawave/node` and `remnawave/subscription-page`.
- Panel images: [ghcr.io/samur005/backend-x](https://github.com/samur005/backend-X/pkgs/container/backend-x). Installer `3.8.4-x.23` selects the verified [`3.4.11-x.37-v63-rc11-panel-ip` amd64 image](https://github.com/samur005/backend-X/releases/tag/3.4.11-x.37-v63-rc11-panel-ip) for fresh installs, reinstalls and updates of Remnawave X. Update `rr` to `3.8.4-x.23` or later before running the panel update. For a newer release, update the installer and check its matching image pins. Custom Compose override files are preserved; check whether yours pins a different image.
- For installations with the palette, the installer verifies the frontend archive and mounts it on the tested panel image; no manual file replacement is needed.
- Node image: [ghcr.io/samur005/node-x](https://github.com/samur005/node-X/pkgs/container/node-x), the verified x.23 installer pins `3.4.6-x.9-v62-rc1` for Linux amd64.
- Before an update the installer copies compose and `.env` to `/opt/remnawave/backup/update-<timestamp>/` and can roll back if the stack fails to come up.

Panel, frontend and node code: [backend-X](https://github.com/samur005/backend-X), [frontend-X](https://github.com/samur005/frontend-X), [node-X](https://github.com/samur005/node-X). Upstream Remnawave docs: [docs.rw](https://docs.rw/).
