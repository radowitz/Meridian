//go:build linux

package compile

import (
	"net/netip"
	"path/filepath"

	"github.com/radowitz/meridian/internal/remoteaccess"
	"strings"
	"testing"
)

func TestNetnsDynamicLANIPv6(t *testing.T) {
	netnsPrereqs(t)
	topo, _ := raExample(t)
	topo.Settings.LANIPv6Prefix = ""
	topo.Settings.DynamicLANIPv6 = true
	topo.RemoteAccess.IPv6Prefix = "2001:db8:67::/64"
	if err := remoteaccess.RenumberV6(topo.RemoteAccess, netip.MustParsePrefix("fd67::/64")); err != nil {
		t.Fatal(err)
	}
	lan := labV6{prefix: "2001:db8:100::/64", gw: "2001:db8:100::88", cli: "2001:db8:100::50"}
	lab := newNetnsLab(t, topo, lan)
	must, in := lab.must, lab.in
	must(in("gw", "nft", "-f", lab.nftPath)...)
	must(in("gw", "nft", "add", "element", "inet", "meridian", "chnroute6", "{", "2001:db8:cccc::/64", "}")...)
	must(in("cli", "ping", "-6", "-n", "-c", "1", "-W", "2", "2001:db8:cccc::1")...)
	must(in("dev", "ping", "-4", "-n", "-c", "1", "-W", "2", "10.67.0.1")...)
	must(in("dev", "ping", "-6", "-n", "-c", "1", "-W", "2", "2001:db8:67::1")...)

	lookup := in("gw", "ip", "-6", "route", "get", "2001:db8:67::2", "from", lan.cli, "iif", lab.lan, "mark", "0x64")
	if out := must(lookup...); !strings.Contains(out, "dev mra table 100 ") {
		t.Fatalf("marked LAN traffic to the mra pool must use table 100: %s", out)
	}
	// Observe delivery on the device link independently of how mra
	// classifies an outbound packet to the dynamically learned LAN prefix.
	poolPath := filepath.Join(lab.dir, "pool-check.nft")
	mustWrite(t, poolPath, `table inet pool_check {
  counter delivered {}
  chain input {
    type filter hook input priority filter; policy accept;
    ip6 saddr 2001:db8:100::50 ip6 daddr 2001:db8:67::2 icmpv6 type echo-request counter name "delivered"
  }
}`)
	must(in("dev", "nft", "-f", poolPath)...)
	_, _ = lab.sh(in("cli", "ping", "-6", "-n", "-c", "1", "-W", "1", "2001:db8:67::2")...)
	if got := lab.counter("dev", "pool_check", "delivered"); got != 1 {
		t.Fatalf("LAN packet did not reach the mra device, counter=%d", got)
	}
	must(in("gw", "ip", "-6", "route", "add", "throw", "2001:db8:68::/64", "table", "103")...)
	must(in("gw", "bash", lab.routesPath)...)
	if out := must(in("gw", "ip", "-6", "route", "show", "table", "103")...); strings.Contains(out, "2001:db8:68::/64") || !strings.Contains(out, "throw 2001:db8:67::/64") {
		t.Fatalf("unexpected throw routes after reload: %s", out)
	}

	checkPath := filepath.Join(lab.dir, "dynamic-check.nft")
	mustWrite(t, checkPath, `table inet dynamic_check {
  counter translated {}
  chain post {
    type filter hook postrouting priority 300; policy accept;
    ct original ip6 saddr 2001:db8:100::50 ip6 saddr fd66:0:0:ff::/64 counter name "translated"
  }
}`)
	must(in("gw", "nft", "-f", checkPath)...)
	_, _ = lab.sh(in("cli", "ping", "-6", "-n", "-c", "1", "-W", "1", "2001:db8:ffff::1")...)
	if got := lab.counter("gw", "dynamic_check", "translated"); got != 1 {
		t.Errorf("foreign IPv6 did not get tunnel SNAT, counter=%d", got)
	}
	if got := lab.counter("ros", "sink", "foreign6"); got != 0 {
		t.Errorf("foreign IPv6 reached ROS, counter=%d", got)
	}

	for _, tun := range lab.tunnels {
		lookup := in("gw", "ip", "-6", "route", "get", lan.cli, "from", "2001:db8:ffff::1", "iif", tun)
		if out := must(lookup...); !strings.Contains(out, "dev "+lab.lan+" ") || strings.Contains(out, "via ") {
			t.Errorf("tunnel reply must go directly to LAN: %s", out)
		}
	}
	// Simulate expiry of the kernel's RA-learned on-link route while ROS's
	// default remains. The expired address must no longer resolve via ROS.
	must(in("gw", "ip", "-6", "route", "del", lan.prefix, "dev", lab.lan)...)
	for _, tun := range lab.tunnels {
		if out, err := lab.sh(in("gw", "ip", "-6", "route", "get", lan.cli, "from", "2001:db8:ffff::1", "iif", tun)...); err == nil {
			t.Errorf("old LAN address resolved out of %s: %s", tun, out)
		}
	}

}
