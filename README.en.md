<p align="center"><img src="docs/assets/logo.svg" width="88" alt="Meridian logo"></p>

<h1 align="center">Meridian</h1>

<p align="center">A self-hosted LAN gateway that routes domestic traffic directly and sends selected traffic through your own exits. If a tunnel fails, the gateway blocks traffic assigned to it.</p>

<p align="center"><a href="README.md">简体中文</a> · English · License <code>AGPL-3.0-only</code></p>

## Why Meridian

- **Start with one device.** Point its IPv4 gateway and DNS at Meridian. To route IPv6, also configure the client's default IPv6 route. See the [RouterOS dual-stack guide](docs/user/lan-dual-stack.md).
- **See where traffic goes.** The overview shows rolling 24-hour usage by default. Switch to the last 60 seconds or seven days to compare domestic and international traffic and the IPv4 and IPv6 shares by bytes. Connection logs show the rule and destination.
- **Detect silent failures.** When a relay still answers ping but TCP traffic repeatedly gets no replies, Meridian can reduce its weight or remove it from rotation. Recovery starts with a limited share of new connections.
- **Roll out changes in stages.** Run preflight checks before installing changes. Previewing an unsaved topology preserves the stored WSS certificates and paths.

[Quick start](#quick-start) · [Upgrade and rollback](docs/user/upgrade-rollback.md) · [Changelog](CHANGELOG.md) · [Benchmarks](docs/performance-local.md)

```mermaid
flowchart LR
  dev["LAN devices<br/>gateway and DNS point to Meridian"] --> gw["Meridian gateway<br/>Debian 13"]
  gw -->|"domestic list / chnroute"| rt["home router"] --> cn["domestic internet"]
  gw -->|"WireGuard (UDP / WSS)"| mid["optional: domestic relay → hub / dedicated line"]
  mid --> ex["overseas exits (grouped by region)"]
  gw -.->|"direct-exit template"| ex
  ex --> net["overseas internet"]
```

## A look at the panel

The panel is a web page that works on a computer and on a phone, in dark or light (following the system, or chosen by hand). The screenshots use the panel's built-in demo data (a synthetic topology and devices), not a real gateway.

- **Dynamic island at the top**: which path traffic is using, whether the gateway is in sync, and whether the leak check passes, at a glance. Pending changes, a deployment in progress or an alert add a capsule beside it that opens the right page. Each page puts its own key figure in the island, such as "14 nodes · 21 links" or "7/7 region groups connected".
- **Dock at the bottom**: a glass dock holds Overview, Topology, Exits and Logs; every other page is under "All", or ⌘K (Ctrl+K) to search on a computer.
- **Built for troubleshooting**: open a connection in the logs to see the rule it matched and where it went, then test which rule a name hits or create a rule for it in one tap. Destructive confirmations default to Cancel, and leaving half-finished edits asks first.
- **Works on a phone**: tables become cards, the topology has node and link lists to tap, and alerts always come first in the top bar.

<p align="center"><img src="docs/assets/ui/overview-dark.png" width="100%" alt="Overview (dark): dynamic island, traffic, exits, domestic relays and connection status"></p>

| Overview (light) | Topology |
|---|---|
| <img src="docs/assets/ui/overview-light.png" alt="Overview (light)"> | <img src="docs/assets/ui/topology-dark.png" alt="Topology: gateway, relays, hub group and exits; dots show each exit's link state to every hub"> |
| **Exits and region groups** | **Connection log** |
| <img src="docs/assets/ui/exits-light.png" alt="Exits: hub state, domestic relay sharing and region groups"> | <img src="docs/assets/ui/conn-log-dark.png" alt="Connection log: live connections and history, filtered by target, result and name"> |
| **Deploy** | **⌘K palette** |
| <img src="docs/assets/ui/deploy-light.png" alt="Deploy: gateway, remote nodes, pending changes and automatic deployment"> | <img src="docs/assets/ui/palette-dark.png" alt="Command palette: search and open any page"> |

<p align="center">
  <img src="docs/assets/ui/phone-overview.png" width="30%" alt="Phone: overview">
  <img src="docs/assets/ui/phone-topology.png" width="30%" alt="Phone: topology">
  <img src="docs/assets/ui/phone-exits.png" width="30%" alt="Phone: exits">
</p>

## Topologies

The first-run wizard offers four templates; diagrams are in [docs/user/topologies.md](docs/user/topologies.md):

| Template | Path | Suits |
|---|---|---|
| Direct exit | gateway → exit | the exit's line to home is already good enough |
| Single relay | gateway → domestic server (also hub) → exit | one domestic hop is needed |
| Relay + hub | gateway → relay → hub → exit, optional standby hub (gateway dials WSS directly, or via a set of standby relays) | several exits, backup paths |
| Dedicated line | gateway → relay → dedicated line (managed primary hub) → exit, optional standby hub | you have a dedicated line |

## Features and how it works

```
LAN device ─┬─ DNS (53/853 always hijacked) → SmartDNS resolves by rule, answers go into that rule's nftset
            └─ connection → nft checks the sets in rule order → sets an fwmark
                 ├─ domestic → home router, direct
                 ├─ exit / region group → source rewritten → WireGuard → relay / hub picks the exit by source
                 ├─ reject → RST / ICMP unreachable
                 └─ unclassified / tunnel down → blackhole
```

- **Routing**: an ordered rule list, first match decides (region group, exit, direct, reject), then the domestic list, chnroute and the default group. The gateway classifies by the addresses it learns from DNS.
- **Name sniffing** (optional): reads the name from TLS SNI / HTTP `Host` before choosing a path, so devices that bypass the gateway DNS are still routed by name.
- **Dual stack.** Use a static or dynamic LAN IPv6 prefix. Meridian suppresses AAAA answers for tunneled names by default. Enable them for IPv6-capable destinations only after verifying that clients route IPv6 through Meridian. Check alternative gateways and encrypted DNS separately.
- **WebRTC.** Set `settings.webrtc_group` to steer recognized international UDP STUN/TURN connections through a dual-stack region group. Local ICE candidates, encrypted relays and unrecognized flows require separate checks. See [WebRTC routing](docs/architecture.md#webrtc-出口).
- **Failover.** A persistent controller monitors UDP and WSS paths. Sustained TCP downloads can defer a scheduled bandwidth test when the path is healthy. A full test remains due within four configured intervals.
- **Cloudflare Mesh** (optional): a hub can switch between the direct path and Mesh to the same exit. The exits page shows the active path, latency, loss and why it switched.
- **Unlock probing**: probes platforms from a chosen exit and recommends exits per region, adopted after you confirm. See [docs/unlock-methods.md](docs/unlock-methods.md).
- **Logs and remote access.** Inspect [connection, DNS and link logs](docs/logging.md) and use the same rules through [WireGuard remote access](docs/remote-access.md).
- **Ad blocking.** With Dler AdBlock, open Lists → Ad blocking to review rejections from the last 24 hours. Preview the affected domain or suffix before adding a temporary or permanent exception. A separate PCDN switch lets you keep the rest of the ad list active. See the [setup and troubleshooting guide in Chinese](docs/user/adblock.md).
- **List updates.** The default sources are [chnroutes2](https://github.com/misakaio/chnroutes2) for IPv4 and [china-ip-list](https://github.com/mayaxcn/china-ip-list) for IPv6. A large drop in entries requires explicit confirmation for that list and source. Format and minimum-size checks still apply.
- **Safe install**: read-only preflight, transactional install with rollback and withdrawal; shipped binaries pinned by version and SHA-256 in `internal/artifacts/artifacts.lock`.

Details: [architecture](docs/architecture.md).

## Quick start

Use a Debian 13 host on amd64 or arm64. Replace the documentation address `192.0.2.88` with the gateway's static LAN address. These commands build the checked-out source.

```sh
git clone https://github.com/radowitz/Meridian.git && cd Meridian
sudo bash deploy/debian/install.sh --lan-addr 192.0.2.88 --build
sudo docker compose -f deploy/docker-compose.yml exec meridian meridian setup-code
```

Open `http://192.0.2.88:8787` on your LAN, create an administrator with the one-time code, and follow the [setup guide](docs/user/quickstart.md). Verify server fingerprints before deployment.

For a [published image](https://github.com/radowitz/Meridian/releases), replace `--build` with the corresponding `--version` option. Features on `main` may be newer than the image. For existing installations see [upgrade and rollback](docs/user/upgrade-rollback.md).

## Documentation

The documentation is in Chinese.

User docs ([docs/user/](docs/user/)): [quick start](docs/user/quickstart.md), [topologies](docs/user/topologies.md), [install](docs/user/install.md), [upgrade and rollback](docs/user/upgrade-rollback.md), [security model](docs/user/security.md), [FAQ](docs/user/faq.md), [troubleshooting](docs/user/troubleshooting.md).

Reference and development: [architecture](docs/architecture.md), [install reference](docs/install-debian13.md), [verification checklist](docs/verification.md), [logging](docs/logging.md), [remote access](docs/remote-access.md), [unlock probing](docs/unlock-methods.md), [test device](docs/test-device.md), [mihomo import](docs/mihomo-import.md).

## Security

The panel holds **SSH credentials for every server** and can change the gateway's data plane as root through the host agent: panel admin access equals access to all servers. There is no default password; the panel listens only on the confirmed LAN address and the host firewall allows only the LAN; credentials are protected by file permissions only, not encrypted at rest. Do not port-forward the panel to the internet. See [docs/user/security.md](docs/user/security.md).

## Verification

GitHub Actions runs the Go and panel regression tests; parts of the data plane are also tested in Linux network namespaces. For real deployments, use the [verification checklist](docs/verification.md) to check your own gateway, exits and failover paths.

## Development

```sh
go test ./...                     # netns tests need Linux root and MERIDIAN_NETNS_TEST=1; skipped here
npm --prefix web ci
npm --prefix web test             # panel tests (vitest, fake API)
npm --prefix web run build        # type check + bundle
MERIDIAN_BIND=127.0.0.1:8787 MERIDIAN_DATA=/tmp/meridian MERIDIAN_WEB_DIR=web/dist go run ./cmd/meridian
```

Examples use documentation addresses (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`, `example.invalid`). Public address classification tests also use well-known DNS addresses as inputs. Never commit deployment addresses, keys or tokens.

## License

Meridian is released under **AGPL-3.0-only** (SPDX: `AGPL-3.0-only`); full text in [LICENSE](LICENSE). If you modify it and offer the panel to others over a network, you must provide them the corresponding source. Third-party components bundled and shipped by the panel (SmartDNS is GPL-3.0) and their licenses: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
