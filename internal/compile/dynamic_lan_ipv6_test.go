package compile

import (
	"os/exec"
	"strings"
	"testing"
)

func TestDynamicLANIPv6(t *testing.T) {
	topo, _ := raExample(t)
	topo.Settings.DynamicLANIPv6 = true
	topo.Settings.LANIPv6Prefix = ""
	topo.Settings.ROSv6LLA = "fe80::42"
	bundle := mustCompile(t, topo)
	const root = "nodes/gw/"
	nft := bundle.File(root + "etc/nftables.d/meridian.nft")
	for _, want := range []string{
		`iifname "eth0" ip6 saddr 2000::/3 meta mark 0x101 snat to`,
		`ip6 saddr fd67::/64 meta mark 0x101 snat to`,
		`oifname "eth0" icmpv6 type nd-redirect drop`,
		`ip6 daddr @chnroute6 meta mark set 0x64 return`,
	} {
		if !strings.Contains(nft, want) {
			t.Errorf("missing nft rule %q", want)
		}
	}
	routes := bundle.File(root + "usr/local/sbin/meridian-routes.sh")
	for _, want := range []string{
		`ip -6 route replace default via 'fe80::42' dev 'eth0' table 103`,
		`ip -6 route replace blackhole default metric 32767 table 103`,
		`iif 'eth0' to 2000::/3 fwmark 0x64 lookup 103`,
		`to 2000::/3 lookup main suppress_prefixlength 0`,
		`to 2000::/3 unreachable`,
		`ip -6 route replace fd67::/64 dev 'mra' table 100`,
	} {
		if !strings.Contains(routes, want) {
			t.Errorf("missing route or policy rule %q", want)
		}
	}
	cmd := exec.Command("bash", "-n")
	cmd.Stdin = strings.NewReader(routes)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("routes script: %v: %s", err, out)
	}

	topo.Settings.DynamicLANIPv6 = false
	bundle = mustCompile(t, topo)
	nft = bundle.File(root + "etc/nftables.d/meridian.nft")
	if strings.Contains(nft, "lan6_redirects") || strings.Contains(nft, "ip6 saddr 2000::/3") {
		t.Fatal("disabled mode installed dynamic IPv6 firewall rules")
	}
	routes = bundle.File(root + "usr/local/sbin/meridian-routes.sh")
	if strings.Contains(routes, "lookup 103") || strings.Contains(routes, "suppress_prefixlength") {
		t.Fatal("disabled mode generated dynamic routing policy")
	}
}
