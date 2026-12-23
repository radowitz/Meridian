package compile

import (
	"fmt"
	"strings"

	"github.com/radowitz/meridian/internal/artifacts"
	"github.com/radowitz/meridian/internal/hostra"
	"github.com/radowitz/meridian/internal/lists"
	"github.com/radowitz/meridian/internal/model"
	"github.com/radowitz/meridian/internal/validate"
)

func renderBundleReadme(t model.Topology) string {
	return strings.TrimSpace(`
Meridian 生成的数据面配置。
地址若仍是 203.0.113.0/24、198.51.100.0/24、2001:db8::/32，说明这是示例，不能直接上线。
私钥占位符 __MERIDIAN_PRIVATE_KEY__ 只在装机写入主机时替换为该节点的私钥（首次装机生成并保存，之后复用），编译产物、快照、预览和差异始终保留占位符，不要写入 git。
ULA fd66::/48 只在隧道内转发，不要指向 ROS。
IX 替换用的 WSS 会随配置一起下发并做健康探测，但在替换模式关闭时不作为默认下一跳。
`) + "\nROS=" + t.Settings.ROSIPv4 + " 网关=" + t.Settings.GatewayLANIP + "\n"
}

func renderSysctl(t model.Topology, n model.Node) string {
	ifName := sysctlIface(t, n)
	var sb strings.Builder
	sb.WriteString("# Meridian host sysctls. Does not flush other sysctls.\n")
	sb.WriteString("# Forwarding is NOT turned on here: systemd-sysctl applies this file at\n")
	sb.WriteString("# boot, before meridian.service has loaded the nft guard. meridian-up.sh\n")
	sb.WriteString("# enables forwarding from /etc/meridian/forwarding.conf after the firewall\n")
	sb.WriteString("# (and on the gateway the inet meridian_guard table) is loaded.\n")
	if n.Role == model.RoleGateway {
		// Explicitly off at boot, also overriding an earlier sysctl file,
		// so the LAN is never forwarded before the guard exists. The up
		// script skips these two lines.
		sb.WriteString("net.ipv4.ip_forward=0\n")
		sb.WriteString("net.ipv6.conf.all.forwarding=0\n")
	}
	if n.Role != model.RoleGateway {
		// A remote node shares its host with other services (Docker,
		// WARP, the operator's own). Only what Meridian needs: the
		// interface the topology names, plus all.send_redirects=0, which
		// the kernel ORs with each interface's value (without it no
		// interface can be kept from sending redirects). rp_filter is
		// max(all, interface): the interface value 2 is loose whatever
		// "all" is, so "all" and "default" are not changed here. The
		// WireGuard interfaces do not exist at boot; meridian-routes.sh
		// sets the same keys on them (and on this interface) once they are
		// up. Older versions wrote all/default keys into this file: the
		// file is rewritten whole on every install, so they are gone from
		// the next boot on.
		sb.WriteString("# Remote node: only the topology's interface and the one global that is\n")
		sb.WriteString("# required (send_redirects is ORed with all). all/default rp_filter and\n")
		sb.WriteString("# accept_redirects are left to the host.\n")
		sb.WriteString("net.ipv4.conf.all.send_redirects=0\n")
		fmt.Fprintf(&sb, "net.ipv4.conf.%s.rp_filter=2\n", ifName)
		fmt.Fprintf(&sb, "net.ipv4.conf.%s.send_redirects=0\n", ifName)
		fmt.Fprintf(&sb, "net.ipv4.conf.%s.accept_redirects=0\n", ifName)
		fmt.Fprintf(&sb, "net.ipv6.conf.%s.accept_redirects=0\n", ifName)
		return sb.String()
	}
	sb.WriteString("net.ipv4.conf.all.rp_filter=2\n")
	sb.WriteString("net.ipv4.conf.default.rp_filter=2\n")
	fmt.Fprintf(&sb, "net.ipv4.conf.%s.rp_filter=2\n", ifName)
	sb.WriteString("net.ipv4.conf.all.send_redirects=0\n")
	sb.WriteString("net.ipv4.conf.default.send_redirects=0\n")
	fmt.Fprintf(&sb, "net.ipv4.conf.%s.send_redirects=0\n", ifName)
	// Linux has no net.ipv6.conf.*.send_redirects: IPv6 redirects are sent
	// by the forwarding path without a sysctl switch, so none is written.
	fmt.Fprintf(&sb, "net.ipv6.conf.%s.accept_redirects=0\n", ifName)
	sb.WriteString("net.ipv4.conf.all.accept_redirects=0\n")
	sb.WriteString("net.ipv6.conf.all.accept_redirects=0\n")
	sb.WriteString("net.ipv6.conf.default.accept_redirects=0\n")
	if n.Role == model.RoleGateway {
		// forwarding=1 ignores accept_ra unless it is 2. This host is a
		// SLAAC client of ROS and must not advertise its own prefix.
		fmt.Fprintf(&sb, "net.ipv6.conf.%s.accept_ra=2\n", ifName)
		if t.Settings.DynamicLANIPv6 {
			sb.WriteString("# ROS advertises the delegated prefix. Meridian may advertise only a default router.\n")
		} else {
			sb.WriteString("# Do not run radvd or a DHCP server on this LAN.\n")
		}
	}
	return sb.String()
}

// renderForwarding is applied by meridian-up.sh only after the firewall is
// loaded, never by systemd-sysctl at boot (see renderSysctl).
func renderForwarding(t model.Topology, n model.Node) string {
	var sb strings.Builder
	sb.WriteString("# Meridian forwarding. Applied by meridian-up.sh after the nft batch (and\n")
	sb.WriteString("# on the gateway the LAN guard) is loaded. Not in /etc/sysctl.d on purpose.\n")
	sb.WriteString("net.ipv4.ip_forward=1\n")
	if forwards6In(t, n) {
		sb.WriteString("net.ipv6.conf.all.forwarding=1\n")
	} else {
		// An exit without IPv6 egress and without IPv6 transit forwards no
		// IPv6 at all: the switch stays as the host has it, so the host's
		// own router-advertisement handling is never affected.
		sb.WriteString("# No IPv6 forwarding: this exit has no IPv6 egress and relays no IPv6.\n")
	}
	if n.Role == model.RoleGateway {
		fmt.Fprintf(&sb, "net.ipv6.conf.%s.forwarding=1\n", sysctlIface(t, n))
	}
	return sb.String()
}

// sysctlIface is the interface the per-interface sysctls name. On the
// gateway that is always settings.lan_interface, the one source of truth the
// nft guard, the routes, the LAN wait and the verify script use too
// (validation refuses a gateway node whose own lan_interface differs).
func sysctlIface(t model.Topology, n model.Node) string {
	if n.Role == model.RoleGateway {
		return gatewayLAN(t)
	}
	// A remote node's interface is its WAN, the same name its nft NAT, its
	// IPv6 drop and its DOCKER-USER rules use (nodeWAN); the preflight checks
	// that it exists and carries the default route.
	return nodeWAN(n)
}

// forwards6 says whether the node forwards IPv6: the gateway, hubs and
// relays (ULA transit and the LAN prefix), and exits with IPv6 egress or
// acting as the dual-stack relay. Every other exit only terminates IPv6
// (group-resolver queries are DNATed to a local socket) or drops it.
func forwards6(n model.Node) bool {
	if n.Role != model.RoleExit {
		return true
	}
	return n.EgressV6 || n.DualstackRelay
}

// forwards6In is forwards6 with the topology: a relay exit also forwards
// IPv6 (the ULA resolver queries of the exits behind it).
func forwards6In(t model.Topology, n model.Node) bool {
	return forwards6(n) || model.IsRelayExit(t, n)
}

// renderGuardNFT is the gateway LAN guard alone, loaded at early boot by
// deploy/debian/meridian-guard.service (before systemd-sysctl, Docker and
// meridian.service). It is the same table meridian.nft also carries, so the
// later full load replaces it atomically with identical rules.
// gatewayLAN is settings.lan_interface, or eth0 when unset.
func gatewayLAN(t model.Topology) string {
	if t.Settings.LANInterface != "" {
		return t.Settings.LANInterface
	}
	return "eth0"
}

func renderGuardNFT(t model.Topology, tunnels []Tunnel, exits []ExitPlan, groups []GroupPlan) string {
	lan := gatewayLAN(t)
	var sb strings.Builder
	sb.WriteString("#!/usr/sbin/nft -f\n")
	sb.WriteString("# Meridian early-boot LAN guard. Loaded by meridian-guard.service before\n")
	sb.WriteString("# forwarding can be enabled. Replaces only table inet meridian_guard.\n")
	writeGuardTable(&sb, lan, gatewayTunnelIfaces(tunnels), guardLastExitMark(exits, groups...), planRemote(t), usesReject(t))
	return sb.String()
}

func renderRTTables(t model.Topology, n model.Node, exits []ExitPlan, groups []GroupPlan) string {
	var sb strings.Builder
	sb.WriteString("100\tmeridian_domestic\n")
	sb.WriteString("102\tmeridian_foreign\n")
	if n.Role == model.RoleGateway && t.Settings.DynamicLANIPv6 {
		fmt.Fprintf(&sb, "%d\tmeridian_lan6_domestic\n", tableDynamicLANDomestic)
	}
	sb.WriteString("150\tmeridian_east\n")
	meshReturn := n.Role == model.RoleExit && exitMeshReturn(t, n)
	if meshReturn {
		fmt.Fprintf(&sb, "%d\tmeridian_return_mesh\n", tableHubReturnMesh)
	}
	if n.Role == model.RoleExit && exitBackupMeshReturn(t, n) {
		fmt.Fprintf(&sb, "%d\tmeridian_return_mesh_backup\n", tableHubReturnMeshBackup)
	}
	if n.Role == model.RoleExit && (t.DualHub() || meshReturn) {
		fmt.Fprintf(&sb, "%d\tmeridian_return_primary\n", tableHubReturnPrimary)
	}
	if n.Role == model.RoleExit && t.DualHub() {
		fmt.Fprintf(&sb, "%d\tmeridian_return_backup\n", tableHubReturnBackup)
	}
	if n.Role == model.RoleGateway && t.RelaySharing() {
		writeShareRTTables(&sb, t)
	}
	for _, r := range ingressReturnsFor(t, n) {
		fmt.Fprintf(&sb, "%d\tmeridian_in_%s\n", r.Table, r.Iface)
	}
	if n.Role == model.RoleExit {
		// Tables of the exits behind this node (relay exit, carrier).
		for _, e := range exits {
			if e.Nested == n.ID || e.External && model.HubSideOf(e.Node) == n.ID {
				fmt.Fprintf(&sb, "%d\tmeridian_%s\n", e.Table, strings.ReplaceAll(e.Node.ID, "-", "_"))
			}
		}
	}
	if n.Role == model.RoleHub {
		for _, e := range exits {
			fmt.Fprintf(&sb, "%d\tmeridian_%s\n", e.Table, strings.ReplaceAll(e.Node.ID, "-", "_"))
		}
		for _, g := range groups {
			fmt.Fprintf(&sb, "%d\t%s\n", g.Table, g.tableName())
		}
	}
	_ = t
	return sb.String()
}

func renderWG(t model.Topology, tun Tunnel, self model.Node) string {
	var peer model.Node
	var selfV4, selfULA, peerV4, peerULA string
	west := self.ID == tun.West.ID
	if west {
		peer = tun.East
		selfV4, selfULA = tun.WestV4, tun.WestULA
		peerV4, peerULA = tun.EastV4, tun.EastULA
	} else {
		peer = tun.West
		selfV4, selfULA = tun.EastV4, tun.EastULA
		peerV4, peerULA = tun.WestV4, tun.WestULA
	}
	localCIDR, _ := v4PairPrefix(selfV4, peerV4)
	var sb strings.Builder
	fmt.Fprintf(&sb, "# meridian link %s mode %s iface %s\n", tun.LinkID, tun.Mode, tun.Iface())
	fmt.Fprintf(&sb, "# peer %s (%s). Table=off so this never replaces the host default route.\n", peer.ID, peer.Name)
	if tun.Standby {
		sb.WriteString("# STANDBY: bring the interface up, but do not install it as the default route.\n")
	}
	if l, ok := t.LinkByID(tun.LinkID); ok && l.DialV6 && (tun.OuterV6 || tun.DualV6) {
		// Only the dialer's file says so: how it is dialed changes nothing
		// on the listener (its file stays byte-identical).
		switch {
		case tun.Dialer().ID != self.ID:
		case tun.DualV6:
			sb.WriteString("# outer: IPv4 first; the failover controller switches the peer to the listener's IPv6 while IPv4 does not answer (link dial_v6).\n")
		default:
			sb.WriteString("# outer v6: dialed on the listener's IPv6 (link dial_v6).\n")
		}
	} else if tun.OuterV6 {
		sb.WriteString("# outer v6: the Hong Kong hub has no IPv6. This leg is past the dual-stack relay.\n")
	}
	if tun.MeshLeg() {
		fmt.Fprintf(&sb, "# Mesh leg: the outer UDP crosses the Cloudflare Mesh to the exit's Mesh address %s\n", tun.MeshAddr)
		sb.WriteString("# (through the local sidecar, mmesh). Inside, it is the same tunnel as a direct leg:\n")
		sb.WriteString("# traffic is decapsulated on the exit and leaves from the exit's own uplink.\n")
		if payload, device := validate.MeshLegMTU(meshLinkOf(t, tun)); payload < device {
			fmt.Fprintf(&sb, "# MTU %d keeps IPv6 on the interface; %d fits the Mesh path unfragmented (TCP is clamped to it).\n", device, payload)
		}
	}
	if self.V6Workaround == model.WorkaroundV4Front && self.Role == model.RoleExit {
		sb.WriteString("# v4 front: Endpoint is a v4 address in front of this v6-only host, not the hub.\n")
	}
	if tun.DialOut && peer.Role == model.RoleHub && !west {
		sb.WriteString("# NAT dial-out: this node dials the hub. The hub has no Endpoint for us.\n")
	}
	sb.WriteString("[Interface]\n")
	fmt.Fprintf(&sb, "PrivateKey = %s\n", privateKeyPlaceholder)
	fmt.Fprintf(&sb, "Address = %s, %s/64\n", localCIDR, selfULA)
	fmt.Fprintf(&sb, "MTU = %d\n", tun.MTU)
	sb.WriteString("Table = off\n")
	if self.Role == model.RoleGateway {
		// Outer packets are looked up with this mark. The gateway's policy
		// rules send it to the main table before any exit mark is considered.
		fmt.Fprintf(&sb, "FwMark = %#x\n", markUnderlay)
	}
	listens := (!tun.DialOut && !west) || (tun.DialOut && west)
	if listens {
		fmt.Fprintf(&sb, "ListenPort = %d\n", tun.WGPort)
	}
	sb.WriteString("\n[Peer]\n")
	fmt.Fprintf(&sb, "# peer-node %s\n", peer.ID)
	fmt.Fprintf(&sb, "PublicKey = %s\n", pubkey(peer))
	if endpoint := peerEndpoint(tun, self); endpoint != "" {
		fmt.Fprintf(&sb, "Endpoint = %s\n", endpoint)
	} else {
		sb.WriteString("# Endpoint omitted: the peer dials us (NAT dial-out or we are the listener).\n")
	}
	fmt.Fprintf(&sb, "AllowedIPs = %s\n", allowedIPs(t, tun, west))
	if tun.Keepalive > 0 && !listens {
		fmt.Fprintf(&sb, "PersistentKeepalive = %d\n", tun.Keepalive)
	}
	_ = peerV4
	_ = peerULA
	return sb.String()
}

func peerEndpoint(tun Tunnel, self model.Node) string {
	if tun.Mode == "wss" {
		if tun.Dialer().ID == self.ID {
			return fmt.Sprintf("127.0.0.1:%d", tun.ClientUDP)
		}
		return ""
	}
	if tun.Dialer().ID != self.ID {
		return ""
	}
	if tun.MeshLeg() {
		// The hub dials the exit's Mesh underlay address; the route to it is
		// the sidecar's (mesh_underlay), never the host's default route.
		if tun.MeshAddr == "" {
			return ""
		}
		return fmt.Sprintf("%s:%d", tun.MeshAddr, tun.WGPort)
	}
	srv := tun.Listener()
	if host := dialHost(tun); host != "" && !tun.OuterV6 {
		// A dynamic-DNS name (exits only): re-resolved by the endpoint
		// refresh when the handshake goes stale.
		return fmt.Sprintf("%s:%d", host, tun.WGPort)
	}
	if tun.OuterV6 {
		if srv.EndpointV6 == "" {
			return ""
		}
		return fmt.Sprintf("[%s]:%d", srv.EndpointV6, tun.WGPort)
	}
	if tun.DialV4() == "" {
		return ""
	}
	return fmt.Sprintf("%s:%d", tun.DialV4(), tun.WGPort)
}

func allowedIPs(t model.Topology, tun Tunnel, west bool) string {
	// The west side sends arbitrary internet destinations toward the east.
	// The east side only sends LAN, transit, and ULA back toward home.
	if west {
		return "0.0.0.0/0, ::/0"
	}
	hubs := tun.WestV4 + "/32"
	if model.IsNested(tun.East) && tun.West.ID == tun.East.ViaExit {
		// A nested exit answers the hubs' health probes, whose sources are
		// the hubs' tunnel addresses behind its relay exit.
		hubs = "10.66.0.0/16"
	}
	parts := []string{
		lanNet(t),
		transitV4Net(),
		hubs,
		"fd66::/48",
	}
	if t.Settings.LANIPv6Prefix != "" {
		parts = append(parts, t.Settings.LANIPv6Prefix)
	}
	return strings.Join(parts, ", ")
}

func renderUp(t model.Topology, n model.Node, tunnels []Tunnel, meshSeal bool, exits []ExitPlan) string {
	var sb strings.Builder
	sb.WriteString("#!/bin/bash\n")
	sb.WriteString("# Bring up Meridian on this host without flushing the rest of nftables.\n")
	sb.WriteString("# A bad line in sysctl is skipped so a wrong interface name cannot abort SSH.\n")
	sb.WriteString("# Normally run by meridian.service (boot, and activation via meridian-host).\n")
	sb.WriteString("set -euo pipefail\n")
	if n.Role != model.RoleGateway {
		sb.WriteString(wanMarker(n))
		sb.WriteString(ixHubMarker(n))
		for _, e := range externalPlans(exits, n.ID) {
			sb.WriteString(extMarker(e))
		}
	}
	if n.Role == model.RoleGateway {
		if sp := planShare(t, tunnels); sp != nil {
			sb.WriteString(shareInstallBegin(sp))
			sb.WriteString("export MERIDIAN_SHARE_PARENT=1\n")
		}
	}
	sb.WriteString(nftLoadCommands(n.Role == model.RoleGateway))
	if n.Role == model.RoleGateway {
		sb.WriteString(deriveCommands)
	}
	if n.Role == model.RoleGateway {
		// Firewall and guard are loaded; nothing has been forwarded or
		// routed yet. At boot the LAN address may still be on its way.
		sb.WriteString(lanWaitCommands(t))
	}
	// No "sysctl --system": it would re-apply the boot-time forwarding=0 of
	// 99-meridian.conf and flap forwarding on every reload. Only Meridian's
	// own keys are applied, forwarding last and only after the firewall.
	// Every install rewrites the whole file, so what is applied here is
	// exactly the compiled set; the panel reads each key back afterwards
	// (apply.SysctlReport) and shows what is not in effect. The summary
	// line makes the same visible in journalctl -u meridian.service.
	sb.WriteString("if [ -f /etc/sysctl.d/99-meridian.conf ]; then\n")
	sb.WriteString("  sysctl_ok=0; sysctl_skip=0\n")
	sb.WriteString("  while IFS= read -r line; do\n")
	sb.WriteString("    case \"$line\" in ''|'#'*|*ip_forward=*|*.forwarding=*) continue ;; esac\n")
	sb.WriteString("    if sysctl -w \"$line\" >/dev/null 2>&1; then sysctl_ok=$((sysctl_ok + 1)); else sysctl_skip=$((sysctl_skip + 1)); echo \"skip sysctl: $line\" >&2; fi\n")
	sb.WriteString("  done < /etc/sysctl.d/99-meridian.conf\n")
	sb.WriteString("  echo \"meridian-sysctl: applied $sysctl_ok, skipped $sysctl_skip from /etc/sysctl.d/99-meridian.conf\"\n")
	sb.WriteString("else\n")
	sb.WriteString("  echo \"meridian-sysctl: /etc/sysctl.d/99-meridian.conf missing; host sysctls not applied\" >&2\n")
	sb.WriteString("fi\n")
	if n.Role != model.RoleGateway {
		// Docker's FORWARD DROP: the coexistence rules go in before
		// forwarding is turned on and before any tunnel exists. A host whose
		// DROP cannot be worked around fails here, visibly, with the
		// interfaces still down (the preflight refuses such a host before
		// the first install).
		sb.WriteString(fwCompatCommands)
		if forwards6In(t, n) {
			// Before the IPv6 forwarding switch: interfaces whose IPv6
			// comes from router advertisements keep accepting them.
			if n.OS != model.OSAlpine {
				sb.WriteString(hostra.NetworkdCheck)
			}
			sb.WriteString(raKeepCommands)
		}
	}
	sb.WriteString(forwardingCommands())
	if n.Role == model.RoleGateway {
		sb.WriteString(dnsSeedCommands(t))
		sb.WriteString(`if [ ! -s /etc/meridian/dns/cert.pem ] && command -v openssl >/dev/null 2>&1; then
  openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout /etc/meridian/dns/key.pem \
    -out /etc/meridian/dns/cert.pem \
    -days 3650 -subj "/CN=meridian.lan" >/dev/null 2>&1
  chmod 600 /etc/meridian/dns/key.pem /etc/meridian/dns/cert.pem || true
fi
`)
	}
	// Only the interfaces this manifest owns, never a glob: a config left
	// behind by another (failed or rolled-back) apply is not brought up.
	// mra goes first so it holds its listen port before any tunnel without
	// a ListenPort is given a random one. wg syncconf replaces the running
	// peer set with the file's: a disabled or deleted device is gone here.
	ifaces := tunnelIfaces(tunnels)
	var rp *remotePlan
	if n.Role == model.RoleGateway {
		rp = planRemote(t)
	}
	if rp != nil {
		ifaces = append([]string{rp.Iface}, ifaces...)
	}
	// Before any WireGuard interface exists: a Mesh leg starts its handshake
	// the moment it comes up, and until the sidecar is sealed the only route
	// to the exit's Mesh address would be this host's default route.
	sb.WriteString(meshUnderlayGuard(n, tunnels))
	pre, post := dualKeepCommands(n, tunnels)
	sb.WriteString(pre)
	sb.WriteString(wgActivateCommands(ifaces, tunnelMTUs(tunnels)))
	sb.WriteString(post)
	if rp != nil {
		sb.WriteString(remoteUpCommands(rp))
	}
	// Seal the Mesh sidecar before the routes script, which installs the
	// Mesh legs' underlay routes only onto a sealed sidecar. A mesh failure
	// must not skip routes: the foreign path still has to install its
	// blackhole.
	if n.Role != model.RoleGateway {
		sb.WriteString("if [ -x /usr/local/sbin/meridian-mesh-up.sh ]; then\n")
		sb.WriteString("  /usr/local/sbin/meridian-mesh-up.sh || echo \"mesh sidecar skipped\" >&2\n")
		sb.WriteString("fi\n")
	}
	sb.WriteString(networkdKeepCommands)
	if n.Role == model.RoleGateway && planShare(t, tunnels) != nil {
		// The running failover loop may still be the previous release: its
		// next pass would find the snapshot this install publishes under a
		// version it does not know and block switching (config_changed),
		// with the switch fence up, until another complete install. It is
		// stopped here and restarted below, with the routes it belongs to.
		sb.WriteString("systemctl stop meridian-failover.service 2>/dev/null || true\n")
	}
	sb.WriteString("/usr/local/sbin/meridian-routes.sh\n")
	if n.Role == model.RoleGateway && planShare(t, tunnels) != nil {
		sb.WriteString("trap - ERR\nunset MERIDIAN_SHARE_PARENT\nflock -u 8\nexec 8>&-\n")
	}
	// No silent skip: without systemd the WSS and failover services would
	// not run while the install still looked successful.
	// (An Alpine exit starts no unit through it: validate.checkNodeOS.)
	if n.OS != model.OSAlpine {
		sb.WriteString(enableUnitFunc)
	}
	if wssBindsV6(n, tunnels) {
		sb.WriteString(wssDualStackGuard)
	}
	seen := map[string]bool{}
	for _, tun := range tunnels {
		if tun.Mode != "wss" {
			continue
		}
		var unit string
		if tun.Dialer().ID == n.ID {
			unit = "wstunnel-client-" + tun.LinkID + ".service"
		} else {
			unit = "wstunnel-meridian.service"
		}
		if seen[unit] {
			continue
		}
		seen[unit] = true
		fmt.Fprintf(&sb, "enable_unit %s\n", shQuote(unit))
	}
	if relaySpeedLegs(t, planShare(t, tunnels), n.ID) != nil && n.Role == model.RoleRelay {
		// The speed-test endpoint binds the tunnel addresses just brought
		// up; a restart picks up changed addresses (relay_speedtest.go).
		sb.WriteString("enable_unit " + SpeedSocketUnit + "\n")
		sb.WriteString("systemctl restart " + SpeedSocketUnit + "\n")
	}
	if n.Role == model.RoleGateway || n.Role == model.RoleRelay || n.Role == model.RoleHub {
		sb.WriteString("enable_unit meridian-failover.service\n")
		// enable --now does not restart a running service. The failover
		// script carries the compiled group policy (targets, switch order)
		// and resets the group tables to the compiled targets when it
		// starts, so it must restart with the routes it belongs to.
		sb.WriteString("systemctl restart meridian-failover.service\n")
	}
	if n.Role == model.RoleExit && meshSeal {
		// This exit has a Mesh leg: its sidecar's table 170 gets its route
		// once the WARP device exists, which may be some time after boot (no
		// failover loop re-seals an exit).
		sb.WriteString("enable_unit meridian-mesh-seal.timer\n")
	}
	if meshHostExitRefresh(n, tunnels) {
		// No failover loop on an exit: the timer keeps the route to the
		// hub's Mesh address following the host Mesh interface.
		sb.WriteString("enable_unit meridian-mesh-underlay.timer\n")
	}
	if n.Role == model.RoleExit && n.OS == model.OSAlpine {
		// Alpine (OpenRC): the same restart as below, through rc-service.
		sb.WriteString(smartDNSRestartOpenRC)
	} else if n.Role == model.RoleExit {
		sb.WriteString("enable_unit meridian-unlock.timer\n")
		// The exit resolver binds to tunnel addresses, which only exist once
		// the WireGuard interfaces above are up. A boot-time start before
		// that fails to bind, so restart it here. Provision installs it.
		// The resolver is the panel-delivered binary under its own unit
		// (SmartDNSUnit), never the distribution's smartdns.service.
		sb.WriteString(`if [ -f /etc/smartdns/smartdns.conf ] && [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
  if systemctl cat ` + SmartDNSUnit + ` >/dev/null 2>&1; then
    systemctl enable ` + SmartDNSUnit + ` >/dev/null 2>&1 || true
    systemctl restart ` + SmartDNSUnit + ` || echo "` + SmartDNSUnit + ` restart failed; exit resolver is down" >&2
  else
    echo "` + SmartDNSUnit + ` is not installed; exit resolver is down" >&2
  fi
fi
`)
	}
	if n.Role == model.RoleExit && len(externalPlans(exits, n.ID)) > 0 {
		// External SOCKS exits: the redirector binds the service addresses
		// the routes script just put on lo, and reads a configuration that
		// may have changed; the health service re-evaluates at once.
		sb.WriteString("enable_unit " + ExtProxyUnit + "\n")
		sb.WriteString("systemctl restart " + ExtProxyUnit + "\n")
		sb.WriteString("enable_unit " + ExtHealthUnit + "\n")
		sb.WriteString("systemctl restart " + ExtHealthUnit + "\n")
	}
	if endpointRefresh(n, tunnels) {
		sb.WriteString("enable_unit " + EndpointRefreshTimer + "\n")
	}
	sb.WriteString("echo meridian-up-complete\n")
	return sb.String()
}

const enableUnitFunc = `enable_unit() {
  if [ ! -d /run/systemd/system ] || ! command -v systemctl >/dev/null 2>&1; then
    echo "meridian-systemd-missing: cannot start $1 here; activate through meridian-host on the host" >&2
    exit 1
  fi
  systemctl enable --now "$1"
}
`

// NetworkdDropIn is the systemd-networkd drop-in meridian-up.sh writes on
// hosts that have networkd. It is not a bundle file: the gateway panel's
// container has no mount for /etc/systemd/networkd.conf.d, and the file
// only makes sense where networkd exists. Withdraw removes it.
const NetworkdDropIn = "/etc/systemd/networkd.conf.d/90-meridian.conf"

// networkdKeepCommands: systemd-networkd deletes every routing policy rule
// and route it did not create whenever it (re)starts, by default
// (ManageForeignRoutingPolicyRules=yes, ManageForeignRoutes=yes). An
// unattended systemd upgrade restarts it and Meridian's ip rules are gone.
// The drop-in turns both off. It is only written (when different), never
// followed by a networkd restart: networkd reads it at its next start, the
// very event it protects against. A write failure is reported, not fatal.
const networkdKeepCommands = `if [ -e /lib/systemd/system/systemd-networkd.service ] || [ -e /usr/lib/systemd/system/systemd-networkd.service ]; then
  nd=` + NetworkdDropIn + `
  nd_want='# meridian: keep Meridian ip rules and routes when systemd-networkd restarts
[Network]
ManageForeignRoutingPolicyRules=no
ManageForeignRoutes=no'
  if [ "$(cat "$nd" 2>/dev/null)" != "$nd_want" ]; then
    if mkdir -p "${nd%/*}" && printf '%s\n' "$nd_want" > "$nd.tmp" && chmod 0644 "$nd.tmp" && mv -f "$nd.tmp" "$nd"; then
      echo "meridian-networkd: wrote $nd (networkd not restarted; it applies at its next start)"
    else
      rm -f "$nd.tmp"
      echo "meridian-networkd: could not write $nd; a networkd restart would delete the Meridian ip rules" >&2
    fi
  fi
fi
`

// tunnelIfaces lists a node's WireGuard interfaces, sorted and unique.
// tunnelMTUs maps each WireGuard interface of tunnels to its tunnel MTU
// (Tunnel.MTU, from validate.LegMTU): the value renderWG writes as
// "MTU =" into the interface's config.
func tunnelMTUs(tunnels []Tunnel) map[string]int {
	out := map[string]int{}
	for _, tun := range tunnels {
		if name := tun.Iface(); name != "" && tun.MTU > 0 {
			out[name] = tun.MTU
		}
	}
	return out
}

// dualKeepCommands keep a dual leg (IPv4 first, IPv6 fallback, the failover
// controller switches it) on IPv6 across an install: the file dials IPv4,
// and wg syncconf would put the leg back on it, where it was not answering.
// The peer endpoint the kernel had is remembered before the interfaces are
// updated and put back after, when it was the leg's compiled IPv6 endpoint;
// the controller then tries IPv4 again on its own schedule.
func dualKeepCommands(n model.Node, tunnels []Tunnel) (string, string) {
	var pre, post strings.Builder
	for _, tun := range tunnels {
		if !tun.DualV6 || tun.Dialer().ID != n.ID {
			continue
		}
		lis := tun.Listener()
		v6 := canonicalEndpoint(lis.EndpointV6, tun.WGPort)
		v := "meridian_dual_" + strings.ReplaceAll(tun.Iface(), "-", "_")
		fmt.Fprintf(&pre, "%s=$(wg show %s endpoints 2>/dev/null | awk 'NR == 1 {print $2}' || true)\n", v, shQuote(tun.Iface()))
		fmt.Fprintf(&post, "if [ \"${%s:-}\" = %s ]; then\n", v, shQuote(v6))
		fmt.Fprintf(&post, "  wg set %s peer %s endpoint %s && echo \"meridian-dual: %s stays on IPv6 %s\"\n", shQuote(tun.Iface()), shQuote(pubkey(lis)), shQuote(v6), tun.Iface(), v6)
		post.WriteString("fi\n")
	}
	return pre.String(), post.String()
}

// wgActivateCommands brings up or updates the manifest's WireGuard
// interfaces (ifaces, in order). A missing one is created by wg-quick
// from its config (MTU included). An existing one gets "wg syncconf",
// which replaces the peer set without touching the interface or its
// sessions, but also keeps the interface MTU: so for every tunnel
// interface with a compiled MTU (mtus; the remote-access interface has
// its own "ip link set … mtu" in remoteUpCommands and is not in mtus) the
// running MTU is then set to the config's value in place, with
// "ip link set dev IF mtu N" — the interface, its keys, peers and
// sessions stay; only packets larger than the new MTU are no longer
// sent. Only the interfaces this manifest lists are touched. A failure
// stops the activation (set -e) instead of leaving a running MTU that
// silently differs from the config; the verify script (tunnel_mtu) and
// the node read-back check the same equality.
func wgActivateCommands(ifaces []string, mtus map[string]int) string {
	if len(ifaces) == 0 {
		return ""
	}
	var sb strings.Builder
	var arms []string
	for _, name := range ifaces {
		if m := mtus[name]; m > 0 {
			arms = append(arms, fmt.Sprintf("    %s) echo %d ;;\n", name, m))
		}
	}
	if len(arms) > 0 {
		sb.WriteString("# The MTU each tunnel interface's config sets (\"MTU =\"): wg syncconf keeps the\n")
		sb.WriteString("# running interface MTU, so an existing interface is aligned in place below.\n")
		sb.WriteString("wg_conf_mtu() {\n  case \"$1\" in\n")
		for _, a := range arms {
			sb.WriteString(a)
		}
		sb.WriteString("    *) echo \"\" ;;\n  esac\n}\n")
	}
	fmt.Fprintf(&sb, "for iface in %s; do\n", strings.Join(ifaces, " "))
	sb.WriteString("  conf=\"/etc/wireguard/$iface.conf\"\n")
	sb.WriteString("  if [ ! -f \"$conf\" ]; then\n")
	sb.WriteString("    echo \"meridian-wg-missing: $conf is listed in this manifest but not installed\" >&2\n")
	sb.WriteString("    exit 1\n")
	sb.WriteString("  fi\n")
	sb.WriteString("  if ip link show \"$iface\" >/dev/null 2>&1; then\n")
	sb.WriteString("    wg syncconf \"$iface\" <(wg-quick strip \"$conf\")\n")
	if len(arms) > 0 {
		sb.WriteString("    want_mtu=$(wg_conf_mtu \"$iface\")\n")
		sb.WriteString("    have_mtu=$(cat \"/sys/class/net/$iface/mtu\" 2>/dev/null || true)\n")
		sb.WriteString("    if [ -n \"$want_mtu\" ] && [ \"$have_mtu\" != \"$want_mtu\" ]; then\n")
		sb.WriteString("      ip link set dev \"$iface\" mtu \"$want_mtu\"\n")
		sb.WriteString("      echo \"meridian-wg-mtu: $iface ${have_mtu:-?} -> $want_mtu (set in place; the tunnel stays up)\"\n")
		sb.WriteString("    fi\n")
	}
	sb.WriteString("  else\n")
	sb.WriteString("    wg-quick up \"$conf\"\n")
	sb.WriteString("  fi\n")
	sb.WriteString("done\n")
	return sb.String()
}

func tunnelIfaces(tunnels []Tunnel) []string {
	seen := map[string]bool{}
	var out []string
	for _, tun := range tunnels {
		if name := tun.Iface(); name != "" && !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	sortStrings(out)
	return out
}

// LANNotReadyExit is meridian-up.sh's exit status when the LAN never became
// ready (meridian-lan-not-ready). deploy/debian/meridian.service lists it in
// RestartForceExitStatus, so only this case is retried by systemd: nothing
// but the nft batch and the guard has been applied when it is returned.
const LANNotReadyExit = 75

// LANWaitDefaultSec bounds the LAN wait. It must stay well inside the
// unit's TimeoutStartSec (checked by a test against meridian.service).
const LANWaitDefaultSec = 60

// lanWaitCommands blocks (bounded) until the gateway LAN can carry the
// routes step: settings.lan_interface exists and is up, it holds the
// configured gateway LAN IPv4 address, and the ROS IPv4 next-hop resolves
// on-link on that interface. Without this, a late DHCP lease at boot makes
// "ip route replace default via <ROS> dev <lan> table 100" fail ("Nexthop
// has invalid gateway") after forwarding was already on.
//
// IPv6 is deliberately not waited for. The routes step only uses the ROS
// link-local next-hop with an explicit device, which the kernel accepts once
// the interface exists and is up; the gateway's own RA-learned default and
// GUA are not used by the routes step, so a late RA neither blocks boot nor
// aborts the IPv4 data plane.
//
// The output is parsed in shell variables, never with a pipe into grep -q:
// under pipefail an early-exiting grep would turn a match into a failure.
func lanWaitCommands(t model.Topology) string {
	return strings.NewReplacer(
		"@LAN@", shQuote(gatewayLAN(t)),
		"@ADDR@", shQuote(lanHost(t)),
		"@ROS@", shQuote(t.Settings.ROSIPv4),
		"@WAIT@", fmt.Sprint(LANWaitDefaultSec),
		"@EXIT@", fmt.Sprint(LANNotReadyExit),
	).Replace(`lan_if=@LAN@
lan_addr=@ADDR@
ros4=@ROS@
lan_wait=${MERIDIAN_LAN_WAIT_SEC:-@WAIT@}
case "$lan_wait" in ''|*[!0-9]*) lan_wait=@WAIT@ ;; esac
lan_why=""
lan_ready() {
  local out
  out=$(ip -o link show dev "$lan_if" 2>/dev/null) || { lan_why="interface $lan_if does not exist"; return 1; }
  case "$out" in
    *'<UP,'*|*',UP,'*|*',UP>'*|*'<UP>'*) ;;
    *) lan_why="interface $lan_if is down"; return 1 ;;
  esac
  out=$(ip -4 -o addr show dev "$lan_if" 2>/dev/null) || out=""
  case "$out" in
    *" $lan_addr/"*) ;;
    *) lan_why="$lan_if does not carry $lan_addr yet"; return 1 ;;
  esac
  if [ -n "$ros4" ]; then
    out=$(ip -4 route get "$ros4" 2>/dev/null) || { lan_why="no route to ROS $ros4"; return 1; }
    case "$out" in
      *" via "*) lan_why="ROS $ros4 is not on-link"; return 1 ;;
    esac
    case "$out " in
      *" dev $lan_if "*) ;;
      *) lan_why="ROS $ros4 is not reached on $lan_if"; return 1 ;;
    esac
  fi
  return 0
}
lan_waited=0
until lan_ready; do
  if [ "$lan_waited" -ge "$lan_wait" ]; then
    echo "meridian-lan-not-ready: $lan_why after ${lan_waited}s; forwarding not enabled, routes not installed (systemd retries meridian.service)" >&2
    exit @EXIT@
  fi
  sleep 1
  lan_waited=$((lan_waited + 1))
done
`)
}

// raKeepCommands keeps router advertisements working on the host's own
// interfaces once IPv6 forwarding is on. With net.ipv6.conf.all.forwarding=1
// the kernel ignores RAs on an interface whose accept_ra is 1, so an
// RA-learned default route expires and the host silently loses IPv6. Before
// the switch, every interface that has an RA-learned route in the main
// table now (ip -6 route … proto ra), or that an earlier run recorded in
// RAState (so a late RA at boot is covered too), gets accept_ra=2 when it
// is 1. An interface with RA routes and accept_ra 0 is served by a
// userspace RA client. Keep explicit networkd RA and DHCPv6 configuration
// intact. Block observed RA routes when their manager cannot be verified.
// Values are written with the slash form so interface names with dots work.
const raKeepCommands = `MERIDIAN_RA_STATE=` + RAState + `
MERIDIAN_RA_NETWORKD_STATE=` + RANetworkdState + `
ra_now=$(ip -6 route show table main proto ra 2>/dev/null | awk '{for (i=1;i<NF;i++) if ($i=="dev") print $(i+1)}' | sort -u) || { echo "meridian-ra: cannot inspect IPv6 routes" >&2; exit 1; }
ra_old=""
if [ -f "$MERIDIAN_RA_STATE" ]; then ra_old=$(cat "$MERIDIAN_RA_STATE"); fi
ra_networkd=""
if [ -f "$MERIDIAN_RA_NETWORKD_STATE" ]; then ra_networkd=$(cat "$MERIDIAN_RA_NETWORKD_STATE"); fi
ra_remove_record() {
  if ! grep -Fxq -- "$2" "$1" 2>/dev/null; then return 0; fi
  local next
  next=$(mktemp "$1.XXXXXX")
  awk -v iface="$2" '$0 != iface' "$1" > "$next"
  if [ -s "$next" ]; then mv -f -- "$next" "$1"; else rm -f -- "$next" "$1"; fi
}
for ra_if in $(printf '%s\n%s\n%s\n' "$ra_now" "$ra_old" "$ra_networkd" | sort -u); do
  case "$ra_if" in ''|*[!A-Za-z0-9_.@-]*) exit 1 ;; esac
  ra_f=/proc/sys/net/ipv6/conf/$ra_if/accept_ra
  ra_cur=$(head -c 8 "$ra_f" 2>/dev/null) || ra_cur=""
  if [ "$ra_cur" = 0 ] && command -v meridian_networkd_ra >/dev/null && meridian_networkd_ra "$ra_if"; then
    install -d -m 700 "${MERIDIAN_RA_NETWORKD_STATE%/*}"
    grep -Fxq -- "$ra_if" "$MERIDIAN_RA_NETWORKD_STATE" 2>/dev/null || printf '%s\n' "$ra_if" >> "$MERIDIAN_RA_NETWORKD_STATE"
    ra_remove_record "$MERIDIAN_RA_STATE" "$ra_if"
    echo "meridian-ra: $ra_if retains systemd-networkd RA and DHCPv6"
    continue
  fi
  if printf '%s\n' "$ra_networkd" | grep -Fxq -- "$ra_if"; then
    if ! { [ "$ra_cur" = 1 ] || [ "$ra_cur" = 2 ]; } ||
       ! printf '%s\n' "$ra_now" | grep -Fxq -- "$ra_if"; then
      echo "meridian-ra-unmanaged: previously verified networkd RA configuration for $ra_if is missing or disabled and kernel RA is not verified" >&2
      exit 1
    fi
  fi
  case "$ra_cur" in
    2) ;;
    1)
      if ! sysctl -w "net/ipv6/conf/$ra_if/accept_ra=2" >/dev/null; then
        echo "meridian-ra-failed: could not set accept_ra=2 on $ra_if; IPv6 forwarding not enabled" >&2
        exit 1
      fi
      echo "meridian-ra: $ra_if accept_ra 1 -> 2 (keeps its router advertisements with IPv6 forwarding on)" ;;
    *)
      case " $(printf '%s ' $ra_now) " in
        *" $ra_if "*)
          echo "meridian-ra-unmanaged: $ra_if has RA-learned IPv6 routes but accept_ra=$ra_cur (a userspace RA client); IPv6 forwarding could break it, so forwarding is not enabled" >&2
          exit 1 ;;
      esac
      continue ;;
  esac
  install -d -m 700 "${MERIDIAN_RA_STATE%/*}"
  grep -Fxq -- "$ra_if" "$MERIDIAN_RA_STATE" 2>/dev/null || printf '%s\n' "$ra_if" >> "$MERIDIAN_RA_STATE"
  ra_remove_record "$MERIDIAN_RA_NETWORKD_STATE" "$ra_if"
done
`

// RAState lists the interfaces whose accept_ra meridian-up.sh set to 2
// (host state, not a bundle file; removed by withdraw and by a failed first
// install's compensation).
const RAState = "/var/lib/meridian/node/ra-accept"

// RANetworkdState records verified userspace-managed RA interfaces across boots.
const RANetworkdState = "/var/lib/meridian/node/ra-networkd"

// fwCompatCommands runs meridian-fwcompat.sh apply when the bundle has it.
const fwCompatCommands = `if [ -x ` + FWCompatPath + ` ]; then
  if ! ` + FWCompatPath + ` apply; then
    echo "meridian-fwcompat-failed: the host's FORWARD policy drops tunnel traffic and Meridian's DOCKER-USER rules could not be ensured; forwarding not enabled, tunnels not brought up" >&2
    exit 1
  fi
fi
`

// forwardingCommands turns forwarding on from /etc/meridian/forwarding.conf.
// It runs after nftLoadCommands, so on the gateway the guard is already
// verified. The global keys must succeed; a per-interface key may be skipped
// (a wrong interface name must not abort the rest).
func forwardingCommands() string {
	return `MERIDIAN_FWD=/etc/meridian/forwarding.conf
if [ ! -f "$MERIDIAN_FWD" ]; then
  echo "meridian-forwarding-missing: $MERIDIAN_FWD not found; forwarding left as is" >&2
  exit 1
fi
while IFS= read -r line; do
  case "$line" in ''|'#'*) continue ;; esac
  case "$line" in
    net.ipv4.ip_forward=*|net.ipv6.conf.all.forwarding=*)
      if ! sysctl -w "$line" >/dev/null; then
        echo "meridian-forwarding-failed: $line" >&2
        exit 1
      fi ;;
    *) sysctl -w "$line" >/dev/null 2>&1 || echo "skip sysctl: $line" >&2 ;;
  esac
done < "$MERIDIAN_FWD"
`
}

// nftLoadCommands loads the firewall first, before sysctl turns forwarding
// on and before policy routes exist. The rendered meridian.nft is a single
// atomic batch (see writeAtomicReplace), so there is no separate delete:
// either the kernel commits every table in the file or it keeps the old
// ones. The batch is checked with nft -c first. Any failure stops the
// script here, so routes and forwarding are not touched on top of a
// ruleset that did not load. On the gateway a missing file or a missing
// guard table after the load is also a failure: forwarding must not be
// turned on without the LAN guard.
//
// On the gateway the last chnroute batch the list update loaded
// (lists.SavedBatchPath) is appended to the ruleset before the check, so a
// reload does not leave chnroute empty until the next update. The saved
// file may only hold "flush set" / "add element" lines for the two
// chnroute sets; a file with anything else, or a combination nft -c
// rejects, is ignored and the compiled ruleset alone is checked and loaded.
func nftLoadCommands(gateway bool) string {
	var sb strings.Builder
	sb.WriteString("MERIDIAN_NFT=/etc/nftables.d/meridian.nft\n")
	if gateway {
		sb.WriteString(chnrouteReaddCommands)
	}
	sb.WriteString("if [ -f \"$MERIDIAN_NFT\" ]; then\n")
	sb.WriteString("  if ! nft -c -f \"$MERIDIAN_NFT\"; then\n")
	sb.WriteString("    echo \"meridian-nft-check-failed: running ruleset left unchanged; routes and forwarding not touched\" >&2\n")
	sb.WriteString("    exit 1\n")
	sb.WriteString("  fi\n")
	sb.WriteString("  if ! nft -f \"$MERIDIAN_NFT\"; then\n")
	sb.WriteString("    echo \"meridian-nft-load-failed: the batch was aborted as a whole; previous Meridian tables kept; routes and forwarding not touched\" >&2\n")
	sb.WriteString("    exit 1\n")
	sb.WriteString("  fi\n")
	if gateway {
		fmt.Fprintf(&sb, "  if ! nft list table inet %s >/dev/null 2>&1; then\n", tableGuard)
		fmt.Fprintf(&sb, "    echo \"meridian-guard-missing: inet %s is not loaded; refusing to enable forwarding\" >&2\n", tableGuard)
		sb.WriteString("    exit 1\n")
		sb.WriteString("  fi\n")
		sb.WriteString("else\n")
		sb.WriteString("  echo \"meridian-nft-missing: $MERIDIAN_NFT not found; refusing to enable forwarding without the LAN guard\" >&2\n")
		sb.WriteString("  exit 1\n")
	}
	sb.WriteString("fi\n")
	return sb.String()
}

func renderFailoverUnit() string {
	return `[Unit]
Description=Meridian tunnel failover
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/sbin/meridian-failover.sh
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
`
}

// SmartDNSUnit runs an exit's resolver: the panel-delivered SmartDNS
// binary (artifacts.HostPath) with the bundle's /etc/smartdns/smartdns.conf.
// It is a Meridian unit of the bundle (manifest-owned, removed by a
// withdraw); the distribution's smartdns package and smartdns.service are
// not used on remote nodes. The config binds only tunnel addresses, which
// exist once the WireGuard interfaces are up: before that the bind fails
// and systemd retries; meridian-up.sh restarts it after the interfaces.
// No pid file (-p -), log to the journal (-x, foreground -f).
const SmartDNSUnit = "meridian-smartdns.service"

func renderSmartDNSUnit() string {
	return fmt.Sprintf(`# Meridian exit resolver (panel-delivered SmartDNS %s).
[Unit]
Description=Meridian exit resolver (SmartDNS bound to tunnel addresses only)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=%s -f -x -p - -c /etc/smartdns/smartdns.conf
Restart=always
RestartSec=5
NoNewPrivileges=yes

[Install]
WantedBy=multi-user.target
`, artifacts.Version(artifacts.SmartDNS), artifacts.HostPath(artifacts.SmartDNS))
}

func systemdUnit(desc, exec string) string {
	return fmt.Sprintf(`[Unit]
Description=%s
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=%s
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
`, desc, exec)
}

// deriveCommands derives the ordered rule domain-sets (first match in list
// order, internal/ordered) from the installed manifest and the list files,
// and loads the rule-set CIDR sets, right after the ruleset loaded and
// before forwarding: a failure stops here with forwarding off (fail
// closed). An older host binary without the step is refused.
const deriveCommands = `if ! grep -q ` + lists.DeriveReadyMarker + ` /usr/local/bin/meridian; then
  echo "meridian-lists-derive-missing: /usr/local/bin/meridian has no lists-derive (run install.sh of this version)" >&2
  exit 1
fi
if ! /usr/local/bin/meridian lists-derive; then
  echo "meridian-lists-derive-failed: rule domain-sets not derived; forwarding not enabled" >&2
  exit 1
fi
`

// chnrouteReaddCommands builds the ruleset with the saved chnroute
// elements (see nftLoadCommands). It only changes which file
// MERIDIAN_NFT names; the check and the load stay the single nft -c / nft -f
// pair below it.
const chnrouteReaddCommands = `MERIDIAN_NFT_BASE="$MERIDIAN_NFT"
MERIDIAN_CHNROUTE_SAVED=/var/lib/meridian/lists/chnroute.nft
if [ -f "$MERIDIAN_NFT_BASE" ] && [ -s "$MERIDIAN_CHNROUTE_SAVED" ]; then
  if grep -qvE '^(flush set inet meridian chnroute6?|add element inet meridian chnroute6? \{ [0-9A-Fa-f.:/]+(, [0-9A-Fa-f.:/]+)* \})$' "$MERIDIAN_CHNROUTE_SAVED"; then
    echo "meridian-chnroute-saved-ignored: $MERIDIAN_CHNROUTE_SAVED has unexpected lines; chnroute stays empty until the next list update" >&2
  elif cat "$MERIDIAN_NFT_BASE" "$MERIDIAN_CHNROUTE_SAVED" > /var/lib/meridian/lists/.boot.nft; then
    MERIDIAN_NFT=/var/lib/meridian/lists/.boot.nft
    if ! nft -c -f "$MERIDIAN_NFT"; then
      echo "meridian-chnroute-saved-ignored: the saved chnroute elements do not load with this ruleset; loading the compiled ruleset alone" >&2
      MERIDIAN_NFT="$MERIDIAN_NFT_BASE"
    fi
  fi
fi
`
