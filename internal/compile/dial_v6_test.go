package compile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/radowitz/meridian/internal/defaults"
	"github.com/radowitz/meridian/internal/model"
	"github.com/radowitz/meridian/internal/validate"
)

// dialV6Topo: the example with the relay reachable on IPv6 and gw-access
// dialing it there (its IPv4 cannot be reached from outside).
func dialV6Topo(on bool) model.Topology {
	// IPv4 first with IPv6 fallback needs the relay-sharing controller
	// (two relays).
	t := defaults.SharedRelaysExample()
	for i := range t.Nodes {
		if t.Nodes[i].ID == "access" {
			t.Nodes[i].EndpointV6 = "2001:db8::10"
		}
	}
	for i := range t.Links {
		if t.Links[i].ID == "gw-access" {
			t.Links[i].DialV6 = on
			t.Links[i].MTU = 0
		}
	}
	return t
}

// The gateway's UDP leg to a relay with both endpoints dials IPv4 first
// (the file), at MTU 1408; the failover controller may switch it to the
// relay's IPv6 (path-quality config, the script's endpoints), sniffing lets
// both out, the preflight checks the IPv6 route; the WSS leg keeps IPv4.
func TestDialV6GatewayToRelay(t *testing.T) {
	topo := dialV6Topo(true)
	if issues := validate.Run(topo).Issues; hasCode(issues, "dial_v6") {
		t.Fatalf("refused: %+v", issues)
	}
	b := mustCompile(t, topo)
	var udp, wss string
	for p, body := range b.Files {
		if !strings.HasPrefix(p, "nodes/gw/etc/wireguard/") || !strings.Contains(body, "# meridian link gw-access mode") {
			continue
		}
		if strings.Contains(body, "mode udp") {
			udp = body
		} else {
			wss = body
		}
	}
	if !strings.Contains(udp, "Endpoint = 203.0.113.10:") || !strings.Contains(udp, "MTU = 1408") || !strings.Contains(udp, "IPv4 first") {
		t.Fatalf("udp leg:\n%s", udp)
	}
	if wss == "" || strings.Contains(wss, "2001:db8::10") || strings.Contains(wss, "outer") {
		t.Fatalf("wss leg:\n%s", wss)
	}
	// The WSS leg dials the relay's IPv6 (its server listens on both
	// families); IPv4 coming back is seen by a TCP connect to its IPv4.
	var client, server string
	for p, body := range b.Files {
		if strings.HasPrefix(p, "nodes/gw/") && strings.Contains(p, "wstunnel-client-gw-access.service") {
			client = body
		}
		if strings.HasPrefix(p, "nodes/access/") && strings.HasSuffix(p, "wstunnel-meridian.service") {
			server = body
		}
	}
	if !strings.Contains(client, "wss://[2001:db8::10]:") || !strings.Contains(server, "wss://[::]:") {
		t.Fatalf("WSS leg:\nclient %s\nserver %s", client, server)
	}
	if pq := strings.Join(strings.Fields(b.Files["nodes/gw"+SharePathConfig]), ""); !strings.Contains(pq, `"dual":{"iface":"m02","v4_probe":"203.0.113.10:8443"}`) {
		t.Fatalf("path-quality config:\n%s", pq)
	}
	fo := b.Files["nodes/gw/usr/local/sbin/meridian-failover.sh"]
	if !strings.Contains(fo, "SH_DUAL=('m02'") || !strings.Contains(fo, "'203.0.113.10:51822'") || !strings.Contains(fo, "'[2001:db8::10]:51822'") {
		t.Fatalf("failover script arrays:\n%s", fo[:min(len(fo), 3000)])
	}
	carriers, err := UplinkCarriers(topo, "gw")
	if err != nil {
		t.Fatal(err)
	}
	seen := false
	for _, c := range carriers {
		if c.LinkID == "gw-access" && c.Mode == "udp" {
			seen = true
			if c.Family != 6 || c.Peer != "2001:db8::10" || c.TunnelMTU != 1408 {
				t.Fatalf("preflight carrier %+v", c)
			}
		}
	}
	if !seen {
		t.Fatal("no udp carrier for gw-access")
	}
	sn := dialV6Topo(true)
	sn.Settings.Sniff = &model.SniffSettings{Enabled: true, Ports: []int{80, 443}}
	nft := mustCompile(t, sn).Files["nodes/gw/etc/nftables.d/meridian.nft"]
	if !strings.Contains(nft, "ip6 daddr 2001:db8::10 udp dport") || !strings.Contains(nft, "ip daddr 203.0.113.10 udp dport 51822") {
		t.Fatal("sniffing drops one family of the dual leg's outer packets")
	}
	// Off: the files are those of the plain example (with MTU unset).
	off, on := mustCompile(t, dialV6Topo(false)), b
	for p, body := range off.Files {
		if strings.HasPrefix(p, "nodes/access/") || strings.HasPrefix(p, "nodes/gw/") {
			continue
		}
		if on.Files[p] != body {
			t.Errorf("%s changed by dial_v6", p)
		}
	}
}

// Without an IPv4 endpoint, or without the relay-sharing controller (a
// single relay), the leg dials IPv6 only (nothing would switch it).
func TestDialV6WithoutIPv4(t *testing.T) {
	topo := dialV6Topo(true)
	for i := range topo.Nodes {
		if topo.Nodes[i].ID == "access" {
			topo.Nodes[i].EndpointV4 = ""
		}
	}
	single := defaults.Example()
	for i := range single.Nodes {
		if single.Nodes[i].ID == "access" {
			single.Nodes[i].EndpointV6 = "2001:db8::10"
		}
	}
	for i := range single.Links {
		if single.Links[i].ID == "gw-access" {
			single.Links[i].DialV6, single.Links[i].MTU = true, 0
		}
	}
	for _, topo := range []model.Topology{topo, single} {
		b := mustCompile(t, topo)
		conf := ""
		for p, body := range b.Files {
			if strings.HasPrefix(p, "nodes/gw/etc/wireguard/") && strings.Contains(body, "# meridian link gw-access mode udp") {
				conf = body
			}
		}
		if !strings.Contains(conf, "Endpoint = [2001:db8::10]:") || strings.Contains(b.Files["nodes/gw"+SharePathConfig], `"dual"`) {
			t.Fatalf("v6 only:\n%s", conf)
		}
	}
}

func TestDialV6Refused(t *testing.T) {
	cases := []struct {
		name, code string
		mut        func(*model.Topology)
	}{
		{"no ipv6 endpoint", "dial_v6_without_endpoint", func(t *model.Topology) {
			for i := range t.Nodes {
				if t.Nodes[i].ID == "access" {
					t.Nodes[i].EndpointV6 = ""
				}
			}
		}},
		{"no udp leg", "dial_v6_transport", func(t *model.Topology) {
			for i := range t.Links {
				if t.Links[i].ID == "gw-access" {
					t.Links[i].Transport = model.TransportWGOverWSS
				}
			}
		}},
		{"not a public address", "dial_v6_without_endpoint", func(t *model.Topology) {
			for i := range t.Nodes {
				if t.Nodes[i].ID == "access" {
					t.Nodes[i].EndpointV6 = "fe80::1"
				}
			}
		}},
		{"gateway to relay plain direct_wg", "dial_v6_transport", func(t *model.Topology) {
			for i := range t.Links {
				if t.Links[i].ID == "gw-access" {
					t.Links[i].Transport = model.TransportDirectWG
				}
			}
		}},
		{"hub dials", "dial_v6_hub", func(t *model.Topology) {
			hubs := map[string]bool{}
			for _, n := range t.Nodes {
				hubs[n.ID] = n.Role == model.RoleHub
			}
			for i := range t.Links {
				if hubs[t.Links[i].From] && t.Links[i].Transport == model.TransportDirectWG {
					t.Links[i].DialV6 = true
					return
				}
			}
			panic("no hub-dialed link in the example")
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			topo := dialV6Topo(true)
			c.mut(&topo)
			if !hasCode(validate.Run(topo).Issues, c.code) {
				t.Fatalf("want %s, got %+v", c.code, validate.Run(topo).Issues)
			}
		})
	}
}

// The listener's files do not depend on how it is dialed (with the MTU set
// as the IPv4 default), except that its WSS server listens on IPv6 too.
func TestDialV6ListenerFilesUnchanged(t *testing.T) {
	withMTU := func(on bool) model.Topology {
		topo := dialV6Topo(on)
		for i := range topo.Links {
			if topo.Links[i].ID == "gw-access" {
				topo.Links[i].MTU = 1412
			}
		}
		return topo
	}
	off, on := mustCompile(t, withMTU(false)), mustCompile(t, withMTU(true))
	for p, body := range off.Files {
		if !strings.HasPrefix(p, "nodes/access/") || on.Files[p] == body {
			continue
		}
		// Only its WSS server listens on IPv6 too (the WSS leg dials it there).
		if strings.HasSuffix(p, "wstunnel-meridian.service") && strings.Replace(strings.Replace(body, "wss://0.0.0.0:", "wss://[::]:", 1), "ExecStart=", wssDualStackPre+"ExecStart=", 1) == on.Files[p] {
			continue
		}
		// meridian-up.sh checks first that [::] takes IPv4 too.
		if strings.HasSuffix(p, "meridian-up.sh") && strings.Replace(on.Files[p], wssDualStackGuard, "", 1) == body {
			continue
		}
		t.Errorf("%s changed on the listener", p)
	}
}

// The failover script of a dual leg (gw-access, m02): it sets only the two
// compiled endpoints, checks every decision line before touching any leg,
// takes the old five-field decisions, and puts a leg back when the set or
// the switch fails (nothing published then).
func TestDualLegFailoverScript(t *testing.T) {
	topo := dialV6Topo(true)
	b, err := Compile(topo)
	if err != nil {
		t.Fatal(err)
	}
	l := newShellLabFor(t, b)
	v4, v6 := "203.0.113.10:51822", "[2001:db8::10]:51822"
	if err := os.WriteFile(filepath.Join(l.bin, "wg"), []byte(`#!/bin/bash
c=`+l.ctrl+`
case "$1 $3" in
  "show endpoints") echo "PEER	$(cat $c/ep-$2 2>/dev/null || echo '(none)')" ;;
  "set peer") echo "wg $*" >> $c/wg.log; [ ! -f $c/wg-fail ] || exit 1; echo "$6" > $c/ep-$2 ;;
esac
`), 0o755); err != nil {
		t.Fatal(err)
	}
	l.write("ep-m02", v4+"\n")
	l.write("up-m02", "")
	l.write("up-m03", "")
	dec := func(outer1, outer2 string) string {
		return "meridian-pathq 1\nupstream main\ndesignated access\nrelay access m02 500 0" + outer1 + "\nrelay access2 m03 500 0" + outer2 + "\nbackup 0\nend\n"
	}
	ep := func() string { return strings.TrimSpace(l.read("ep-m02")) }

	// IPv6 for the dual leg.
	l.write("decision", dec(" v6", " -"))
	if out, err := l.bash("share_step\n"); err != nil || ep() != v6 {
		t.Fatalf("v6 not set (%s): %v\n%s", ep(), err, out)
	}
	// An old five-field decision: accepted, the leg left as it is.
	l.write("decision", dec("", ""))
	if out, err := l.bash("share_step\ncat " + l.run + "/upstream\n"); err != nil || ep() != v6 || strings.Contains(out, "controller shell") {
		t.Fatalf("five fields: %v\n%s", err, out)
	}
	// A family for a relay without a dual leg: refused before any leg moves.
	sets := l.read("wg.log")
	l.write("decision", dec(" v4", " v6"))
	if out, _ := l.bash("share_step\ncat " + l.run + "/upstream\n"); !strings.Contains(out, "controller shell") || ep() != v6 || l.read("wg.log") != sets {
		t.Fatalf("a refused decision moved a leg (%s):\n%s", ep(), out)
	}
	// The set fails: that leg keeps its endpoint, the rest of the decision is
	// applied (table 102 follows the new designated relay).
	l.write("wg-fail", "")
	l.write("decision", "meridian-pathq 1\nupstream main\ndesignated access2\nrelay access m02 500 0 v4\nrelay access2 m03 500 0 -\nbackup 0\nend\n")
	if out, err := l.bash("share_step\n"); err != nil || ep() != v6 || !strings.Contains(out, "could not be set") || !strings.Contains(l.read("ip.log"), "default dev m03 table 102") {
		t.Fatalf("a failed set: %s %v\n%s", ep(), err, out)
	}
	os.Remove(filepath.Join(l.ctrl, "wg-fail"))
	// The switch fails after the set: the leg is put back.
	l.write("nft-fail", "")
	l.write("decision", "meridian-pathq 1\nupstream main\ndesignated access2\nrelay access m02 100 0 v4\nrelay access2 m03 900 0 -\nbackup 0\nend\n")
	if out, _ := l.bash("share_step\n"); ep() != v6 {
		t.Fatalf("a failed switch left the leg on %s\n%s", ep(), out)
	}
	if strings.Contains(l.read("wg.log"), "endpoint 198.51.100.") {
		t.Fatal("an endpoint other than the compiled ones was set")
	}
}

// However the topology spells the IPv6 endpoint, the script's constant is
// what WireGuard reports, so a successful set is not taken for a failure.
func TestDualEndpointCanonical(t *testing.T) {
	topo := dialV6Topo(true)
	for i := range topo.Nodes {
		if topo.Nodes[i].ID == "access" {
			topo.Nodes[i].EndpointV6 = "2001:0DB8:0:0:0:0:0:10"
		}
	}
	fo := mustCompile(t, topo).Files["nodes/gw/usr/local/sbin/meridian-failover.sh"]
	if !strings.Contains(fo, "SH_DUAL_V6=('[2001:db8::10]:51822'") {
		t.Fatal("the IPv6 endpoint constant is not canonical")
	}
}

// A gateway with relay sharing stops the failover loop before its routes
// are installed (a loop of the previous release would block switching on
// the new snapshot) and restarts it after.
func TestGatewayUpStopsFailoverBeforeRoutes(t *testing.T) {
	up := mustCompile(t, dialV6Topo(false)).Files["nodes/gw/usr/local/sbin/meridian-up.sh"]
	stop := strings.Index(up, "systemctl stop meridian-failover.service")
	routes := strings.Index(up, "/usr/local/sbin/meridian-routes.sh\n")
	restart := strings.Index(up, "systemctl restart meridian-failover.service")
	if stop < 0 || routes < 0 || restart < 0 || !(stop < routes && routes < restart) {
		t.Fatalf("stop %d routes %d restart %d", stop, routes, restart)
	}
}

// An install keeps a dual leg that is on IPv6 there (the file dials IPv4).
func TestDualLegKeptOnIPv6AcrossInstall(t *testing.T) {
	up := mustCompile(t, dialV6Topo(true)).Files["nodes/gw/usr/local/sbin/meridian-up.sh"]
	pre := strings.Index(up, "meridian_dual_m02=$(wg show 'm02' endpoints")
	sync := strings.Index(up, "wg syncconf")
	post := strings.Index(up, "if [ \"${meridian_dual_m02:-}\" = '[2001:db8::10]:51822' ]; then")
	if pre < 0 || sync < 0 || post < 0 || !(pre < sync && sync < post) {
		t.Fatalf("pre %d sync %d post %d", pre, sync, post)
	}
	if strings.Contains(mustCompile(t, dialV6Topo(false)).Files["nodes/gw/usr/local/sbin/meridian-up.sh"], "meridian_dual_") {
		t.Fatal("a gateway without a dual leg got the keep commands")
	}
}
